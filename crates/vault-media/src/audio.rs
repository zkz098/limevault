use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ringbuf::{
    HeapCons, HeapRb,
    traits::{Producer, Split},
};

use crate::MediaError;

/// Standard stereo f32 PCM output format used across the audio pipeline.
pub const AUDIO_SAMPLE_RATE: u32 = 48_000;
pub const AUDIO_CHANNELS: u16 = 2;
/// 2-second lock-free PCM ring buffer capacity (interleaved stereo f32 samples).
pub const PCM_RINGBUF_SAMPLES: usize = (AUDIO_SAMPLE_RATE as usize) * (AUDIO_CHANNELS as usize) * 2;

const SYNC_WAIT_THRESHOLD_MS: i64 = 5;
const SYNC_DROP_THRESHOLD_MS: i64 = -60;

/// Synchronization action returned by `AudioMasterClock::sync_decision`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameSyncAction {
    /// Video frame is aligned with audio (within tolerance): present immediately.
    PresentNow,
    /// Video frame is ahead of audio: wait for the given duration before presenting.
    Wait(Duration),
    /// Video frame is >60ms behind audio: drop it so video catches up cleanly.
    DropFrame,
}

/// Sample-accurate Audio Master Clock driven by the audio output callback.
#[derive(Debug, Clone)]
pub struct AudioMasterClock {
    start_ms: Arc<AtomicU64>,
    played_samples: Arc<AtomicU64>,
    speed_milli: Arc<AtomicU32>,
    active: Arc<AtomicBool>,
    sample_rate: u32,
    channels: u16,
}

impl AudioMasterClock {
    pub fn new(sample_rate: u32, channels: u16) -> Self {
        Self {
            start_ms: Arc::new(AtomicU64::new(0)),
            played_samples: Arc::new(AtomicU64::new(0)),
            speed_milli: Arc::new(AtomicU32::new(1000)),
            active: Arc::new(AtomicBool::new(false)),
            sample_rate: sample_rate.max(1),
            channels: channels.max(1),
        }
    }

    pub fn reset(&self, start_ms: u64, active: bool) {
        self.reset_with_speed(start_ms, 1.0, active);
    }

    pub fn reset_with_speed(&self, start_ms: u64, speed: f64, active: bool) {
        let clamped = (speed.clamp(0.5, 2.0) * 1000.0).round() as u32;
        self.start_ms.store(start_ms, Ordering::SeqCst);
        self.played_samples.store(0, Ordering::SeqCst);
        self.speed_milli.store(clamped.max(500), Ordering::SeqCst);
        self.active.store(active, Ordering::SeqCst);
    }

    /// Record `interleaved_samples` consumed by the audio output device.
    pub fn advance_samples(&self, interleaved_samples: u64) {
        self.played_samples
            .fetch_add(interleaved_samples, Ordering::Relaxed);
    }

    /// Current audio playback position in milliseconds, or `None` when inactive (wall-clock fallback).
    pub fn clock_ms(&self) -> Option<u64> {
        if !self.active.load(Ordering::Relaxed) {
            return None;
        }
        let samples = self.played_samples.load(Ordering::Relaxed);
        let denom = (self.sample_rate as u64) * (self.channels as u64);
        let speed_milli = u64::from(self.speed_milli.load(Ordering::Relaxed));
        let elapsed_ms = samples.saturating_mul(speed_milli) / denom;
        Some(
            self.start_ms
                .load(Ordering::Relaxed)
                .saturating_add(elapsed_ms),
        )
    }

    /// Compare a video frame's PTS against the active audio master clock.
    pub fn sync_decision(&self, frame_pts_ms: u64) -> Option<FrameSyncAction> {
        let audio_ms = self.clock_ms()?;
        let diff = (frame_pts_ms as i64) - (audio_ms as i64);
        if diff > SYNC_WAIT_THRESHOLD_MS {
            let wait_ms = diff.min(500) as u64;
            Some(FrameSyncAction::Wait(Duration::from_millis(wait_ms)))
        } else if diff < SYNC_DROP_THRESHOLD_MS {
            Some(FrameSyncAction::DropFrame)
        } else {
            Some(FrameSyncAction::PresentNow)
        }
    }
}

/// Lock-free shared volume & mute controls read directly by audio callbacks.
#[derive(Debug)]
pub struct AudioGainState {
    volume_bits: AtomicU32,
    muted: AtomicBool,
}

impl Default for AudioGainState {
    fn default() -> Self {
        Self::new(0.85, false)
    }
}

impl AudioGainState {
    pub fn new(volume: f32, muted: bool) -> Self {
        Self {
            volume_bits: AtomicU32::new(volume.clamp(0.0, 1.0).to_bits()),
            muted: AtomicBool::new(muted),
        }
    }

    pub fn set_volume(&self, volume: f32) {
        self.volume_bits
            .store(volume.clamp(0.0, 1.0).to_bits(), Ordering::Relaxed);
    }

    pub fn volume(&self) -> f32 {
        f32::from_bits(self.volume_bits.load(Ordering::Relaxed))
    }

    pub fn set_muted(&self, muted: bool) {
        self.muted.store(muted, Ordering::Relaxed);
    }

    pub fn is_muted(&self) -> bool {
        self.muted.load(Ordering::Relaxed)
    }

    pub fn effective_gain(&self) -> f32 {
        if self.is_muted() { 0.0 } else { self.volume() }
    }
}

/// Decodes audio from an encrypted loopback stream via `ffmpeg` into a lock-free `ringbuf`
/// of stereo `f32` PCM samples (`48 kHz`). Zero plaintext touches disk.
pub struct PcmAudioFeeder {
    stop: Arc<AtomicBool>,
    child: Arc<Mutex<Option<Child>>>,
    handle: Option<JoinHandle<()>>,
}

impl PcmAudioFeeder {
    pub fn spawn(stream_url: &str, start_ms: u64) -> Result<(Self, HeapCons<f32>), MediaError> {
        Self::spawn_with_speed(stream_url, start_ms, 1.0)
    }

    pub fn spawn_with_speed(
        stream_url: &str,
        start_ms: u64,
        speed: f64,
    ) -> Result<(Self, HeapCons<f32>), MediaError> {
        let start_secs = (start_ms as f64) / 1000.0;
        let speed_clamped = speed.clamp(0.5, 2.0);
        let mut cmd = Command::new("ffmpeg");
        cmd.args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-multiple_requests",
            "1",
            "-ss",
            &format!("{start_secs:.3}"),
            "-i",
            stream_url,
            "-vn",
            "-sn",
        ]);
        if (speed_clamped - 1.0).abs() > 0.01 {
            cmd.args(["-af", &format!("atempo={speed_clamped:.3}")]);
        }
        cmd.args([
            "-ac",
            &AUDIO_CHANNELS.to_string(),
            "-ar",
            &AUDIO_SAMPLE_RATE.to_string(),
            "-f",
            "f32le",
            "pipe:1",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
        crate::no_window(&mut cmd);
        let mut child = cmd
            .spawn()
            .map_err(|e| MediaError::Video(format!("failed to spawn ffmpeg audio pipe: {e}")))?;

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| MediaError::Video("ffmpeg audio stdout pipe unavailable".into()))?;

        let rb = HeapRb::<f32>::new(PCM_RINGBUF_SAMPLES);
        let (mut prod, cons) = rb.split();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let child_slot = Arc::new(Mutex::new(Some(child)));
        let child_worker = Arc::clone(&child_slot);

        let handle = thread::spawn(move || {
            pump_pcm_stdout(stdout, &mut prod, &stop_flag);
            if let Ok(mut guard) = child_worker.lock()
                && let Some(mut child) = guard.take()
            {
                let _ = child.kill();
                let _ = child.wait();
            }
        });

        Ok((
            Self {
                stop,
                child: child_slot,
                handle: Some(handle),
            },
            cons,
        ))
    }
}

impl Drop for PcmAudioFeeder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.child.lock()
            && let Some(ref mut child) = *guard
        {
            let _ = child.kill();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn pump_pcm_stdout(
    mut stdout: std::process::ChildStdout,
    prod: &mut ringbuf::HeapProd<f32>,
    stop: &AtomicBool,
) {
    let mut raw_buf = [0u8; 16 * 1024];
    let mut sample_buf = Vec::with_capacity(4096);
    let mut carry = [0u8; 4];
    let mut carry_len = 0usize;

    while !stop.load(Ordering::Relaxed) {
        let Ok(n) = stdout.read(&mut raw_buf) else {
            break;
        };
        if n == 0 {
            break;
        }
        sample_buf.clear();
        let mut slice = &raw_buf[..n];
        if carry_len > 0 {
            let need = 4 - carry_len;
            if slice.len() < need {
                carry[carry_len..carry_len + slice.len()].copy_from_slice(slice);
                carry_len += slice.len();
                continue;
            }
            carry[carry_len..4].copy_from_slice(&slice[..need]);
            sample_buf.push(f32::from_le_bytes(carry));
            carry_len = 0;
            slice = &slice[need..];
        }

        let (chunks, rem) = slice.as_chunks::<4>();
        for b in chunks {
            sample_buf.push(f32::from_le_bytes(*b));
        }
        if !rem.is_empty() {
            carry[..rem.len()].copy_from_slice(rem);
            carry_len = rem.len();
        }

        if !push_slice_blocking(prod, &sample_buf, stop) {
            return;
        }
    }
}

fn push_slice_blocking(
    prod: &mut ringbuf::HeapProd<f32>,
    mut samples: &[f32],
    stop: &AtomicBool,
) -> bool {
    while !samples.is_empty() {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        let pushed = prod.push_slice(samples);
        if pushed > 0 {
            samples = &samples[pushed..];
        } else {
            thread::sleep(Duration::from_millis(2));
        }
    }
    true
}
