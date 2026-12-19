use std::sync::Arc;

use crate::{
    MediaError,
    audio::{AUDIO_CHANNELS, AUDIO_SAMPLE_RATE, AudioGainState, AudioMasterClock},
};

/// Active audio accompaniment stream handle. Automatically terminates playback on `Drop`.
pub struct AudioPlaybackHandle {
    clock: AudioMasterClock,
    #[cfg(feature = "audio-cpal")]
    _backend: crate::audio_cpal::CpalAudioBackend,
    #[cfg(not(feature = "audio-cpal"))]
    _backend: FfplayAudioBackend,
}

impl AudioPlaybackHandle {
    pub fn start(
        stream_url: &str,
        start_ms: u64,
        gain: Arc<AudioGainState>,
    ) -> Result<Self, MediaError> {
        Self::start_with_speed(stream_url, start_ms, 1.0, gain)
    }

    pub fn start_with_speed(
        stream_url: &str,
        start_ms: u64,
        speed: f64,
        gain: Arc<AudioGainState>,
    ) -> Result<Self, MediaError> {
        let clock = AudioMasterClock::new(AUDIO_SAMPLE_RATE, AUDIO_CHANNELS);
        #[cfg(feature = "audio-cpal")]
        {
            let backend = crate::audio_cpal::CpalAudioBackend::start(
                stream_url,
                start_ms,
                speed,
                gain,
                clock.clone(),
            )?;
            Ok(Self {
                clock,
                _backend: backend,
            })
        }
        #[cfg(not(feature = "audio-cpal"))]
        {
            let backend = FfplayAudioBackend::start(stream_url, start_ms, speed, &gain)?;
            Ok(Self {
                clock,
                _backend: backend,
            })
        }
    }

    /// Sample-accurate audio master clock when supported by the active backend (`audio-cpal`).
    pub fn clock(&self) -> AudioMasterClock {
        self.clock.clone()
    }

    /// Returns true if the active backend supports live lock-free volume/mute changes without restarting.
    pub const fn supports_live_gain() -> bool {
        cfg!(feature = "audio-cpal")
    }
}

#[cfg(not(feature = "audio-cpal"))]
struct FfplayAudioBackend {
    child: Option<std::process::Child>,
}

#[cfg(not(feature = "audio-cpal"))]
impl FfplayAudioBackend {
    fn start(
        stream_url: &str,
        start_ms: u64,
        speed: f64,
        gain: &AudioGainState,
    ) -> Result<Self, MediaError> {
        use std::process::{Command, Stdio};

        let vol_pct = (gain.effective_gain() * 100.0).round() as u32;
        if vol_pct == 0 {
            return Ok(Self { child: None });
        }
        let start_secs = (start_ms as f64) / 1000.0;
        let speed_clamped = speed.clamp(0.5, 2.0);
        let mut cmd = Command::new("ffplay");
        cmd.args([
            "-hide_banner",
            "-loglevel",
            "quiet",
            "-vn",
            "-nodisp",
            "-autoexit",
            "-ss",
            &format!("{start_secs:.3}"),
            "-volume",
            &vol_pct.to_string(),
        ]);
        if (speed_clamped - 1.0).abs() > 0.01 {
            cmd.args(["-af", &format!("atempo={speed_clamped:.3}")]);
        }
        cmd.arg(stream_url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        crate::no_window(&mut cmd);
        let child = cmd.spawn().ok();
        Ok(Self { child })
    }
}

#[cfg(not(feature = "audio-cpal"))]
impl Drop for FfplayAudioBackend {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
