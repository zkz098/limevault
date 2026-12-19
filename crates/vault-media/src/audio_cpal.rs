use std::sync::Arc;

use cpal::{
    SampleFormat, Stream, StreamConfig,
    traits::{DeviceTrait, HostTrait, StreamTrait},
};
use ringbuf::traits::Consumer;

use crate::{
    MediaError,
    audio::{AUDIO_CHANNELS, AUDIO_SAMPLE_RATE, AudioGainState, AudioMasterClock, PcmAudioFeeder},
};

/// Native OS audio output via `cpal` (WASAPI / CoreAudio / ALSA) fed by `PcmAudioFeeder`.
///
/// Drives `AudioMasterClock` from exact hardware-consumed sample counts and applies
/// lock-free real-time gain/mute with smooth per-sample ramping.
pub struct CpalAudioBackend {
    _stream: Stream,
    _feeder: PcmAudioFeeder,
}

impl CpalAudioBackend {
    pub fn start(
        stream_url: &str,
        start_ms: u64,
        speed: f64,
        gain: Arc<AudioGainState>,
        clock: AudioMasterClock,
    ) -> Result<Self, MediaError> {
        let host = cpal::default_host();
        let device = host
            .default_output_device()
            .ok_or_else(|| MediaError::Video("no default audio output device found".into()))?;

        let (feeder, mut cons) = PcmAudioFeeder::spawn_with_speed(stream_url, start_ms, speed)?;
        let config = StreamConfig {
            channels: AUDIO_CHANNELS,
            sample_rate: cpal::SampleRate(AUDIO_SAMPLE_RATE),
            buffer_size: cpal::BufferSize::Default,
        };

        let clock_cb = clock.clone();
        let gain_cb = Arc::clone(&gain);
        let mut smoothed_gain = gain.effective_gain();
        let ramp_step = 1.0 / ((AUDIO_SAMPLE_RATE as f32) * 0.005); // 5ms click-free ramp

        let stream = match device
            .default_output_config()
            .map(|c| c.sample_format())
            .unwrap_or(SampleFormat::F32)
        {
            SampleFormat::I16 => device
                .build_output_stream(
                    &config,
                    move |data: &mut [i16], _| {
                        let target = gain_cb.effective_gain();
                        for sample in data.iter_mut() {
                            smoothed_gain = ramp_towards(smoothed_gain, target, ramp_step);
                            let v = cons.try_pop().unwrap_or(0.0) * smoothed_gain;
                            *sample = (v.clamp(-1.0, 1.0) * (i16::MAX as f32)) as i16;
                        }
                        clock_cb.advance_samples(data.len() as u64);
                    },
                    |_| {},
                    None,
                )
                .map_err(|e| MediaError::Video(format!("cpal i16 stream error: {e}")))?,
            _ => device
                .build_output_stream(
                    &config,
                    move |data: &mut [f32], _| {
                        let target = gain_cb.effective_gain();
                        for sample in data.iter_mut() {
                            smoothed_gain = ramp_towards(smoothed_gain, target, ramp_step);
                            *sample = cons.try_pop().unwrap_or(0.0) * smoothed_gain;
                        }
                        clock_cb.advance_samples(data.len() as u64);
                    },
                    |_| {},
                    None,
                )
                .map_err(|e| MediaError::Video(format!("cpal f32 stream error: {e}")))?,
        };

        clock.reset_with_speed(start_ms, speed, true);
        stream
            .play()
            .map_err(|e| MediaError::Video(format!("cpal play error: {e}")))?;

        Ok(Self {
            _stream: stream,
            _feeder: feeder,
        })
    }
}

fn ramp_towards(current: f32, target: f32, step: f32) -> f32 {
    if (target - current).abs() <= step {
        target
    } else if target > current {
        current + step
    } else {
        current - step
    }
}
