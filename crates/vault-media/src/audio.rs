use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::{
    Arc,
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
    active: Arc<AtomicBool>,
    sample_rate: u32,
    channels: u16,
}

impl AudioMasterClock {
    pub fn new(sample_rate: u32, channels: u16) -> Self {
        Self {
            start_ms: Arc::new(AtomicU64::new(0)),
            played_samples: Arc::new(AtomicU64::new(0)),
            active: Arc::new(AtomicBool::new(false)),
            sample_rate: sample_rate.max(1),
            channels: channels.max(1),
        }
    }

    pub fn reset(&self, start_ms: u64, active: bool) {
        self.start_ms.store(start_ms, Ordering::SeqCst);
        self.played_samples.store(0, Ordering::SeqCst);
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
        let elapsed_ms = samples.saturating_mul(1000) / denom;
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
    handle: Option<JoinHandle<()>>,
}

impl PcmAudioFeeder {
    pub fn spawn(stream_url: &str, start_ms: u64) -> Result<(Self, HeapCons<f32>), MediaError> {
        let start_secs = (start_ms as f64) / 1000.0;
        let mut child = Command::new("ffmpeg")
            .args([
                "-hide_banner",
                "-loglevel",
                "error",
                "-ss",
                &format!("{start_secs:.3}"),
                "-i",
                stream_url,
                "-vn",
                "-sn",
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
            .stderr(Stdio::null())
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

        let handle = thread::spawn(move || {
            pump_pcm_stdout(stdout, &mut prod, &stop_flag);
            let _ = child.kill();
            let _ = child.wait();
        });

        Ok((
            Self {
                stop,
                handle: Some(handle),
            },
            cons,
        ))
    }
}

impl Drop for PcmAudioFeeder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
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
    let mut carry = [0u8; 4];
    let mut carry_len = 0usize;

    while !stop.load(Ordering::Relaxed) {
        let Ok(n) = stdout.read(&mut raw_buf) else {
            break;
        };
        if n == 0 {
            break;
        }
        let mut slice = &raw_buf[..n];
        if carry_len > 0 {
            let need = 4 - carry_len;
            if slice.len() < need {
                carry[carry_len..carry_len + slice.len()].copy_from_slice(slice);
                carry_len += slice.len();
                continue;
            }
            carry[carry_len..4].copy_from_slice(&slice[..need]);
            push_sample_blocking(prod, f32::from_le_bytes(carry), stop);
            carry_len = 0;
            slice = &slice[need..];
        }

        let chunks = slice.chunks_exact(4);
        let rem = chunks.remainder();
        for b in chunks {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let sample = f32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            push_sample_blocking(prod, sample, stop);
        }
        if !rem.is_empty() {
            carry[..rem.len()].copy_from_slice(rem);
            carry_len = rem.len();
        }
    }
}

fn push_sample_blocking(prod: &mut ringbuf::HeapProd<f32>, sample: f32, stop: &AtomicBool) {
    while prod.try_push(sample).is_err() {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        thread::sleep(Duration::from_millis(2));
    }
}
