//! Embedded subtitle track state and RAM-only cue loading for `VideoPlayerController`.

use std::sync::{Arc, Mutex};

use slint::ComponentHandle;
use vault_media::{EncryptedVideoSession, SubtitleCue, SubtitleTrackInfo, find_active_cue};

use crate::{MainWindow, MediaViewerState, i18n::tr_fmt, workers};

#[derive(Clone, Default)]
pub(crate) struct VideoSubtitleState {
    tracks: Arc<Mutex<Vec<SubtitleTrackInfo>>>,
    active_idx: Arc<Mutex<Option<usize>>>,
    active_cues: Arc<Mutex<Vec<SubtitleCue>>>,
}

impl VideoSubtitleState {
    pub(crate) fn set_tracks(&self, list: Vec<SubtitleTrackInfo>) {
        if let Ok(mut g) = self.tracks.lock() {
            *g = list;
        }
    }

    pub(crate) fn clear(&self) {
        if let Ok(mut g) = self.tracks.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.active_idx.lock() {
            *g = None;
        }
        if let Ok(mut g) = self.active_cues.lock() {
            g.clear();
        }
    }

    pub(crate) fn active_text_at(&self, pts_ms: u64) -> String {
        self.active_cues
            .lock()
            .ok()
            .and_then(|cues| find_active_cue(&cues, pts_ms).map(str::to_string))
            .unwrap_or_default()
    }

    pub(crate) fn cycle_track(
        &self,
        ui: &MainWindow,
        session: Option<Arc<EncryptedVideoSession>>,
        pos_now: u64,
    ) {
        let tracks = self
            .tracks
            .lock()
            .ok()
            .map(|g| g.clone())
            .unwrap_or_default();
        if tracks.is_empty() {
            return;
        }
        let next_idx = {
            let Ok(mut cur) = self.active_idx.lock() else {
                return;
            };
            let next = match *cur {
                None => Some(0),
                Some(i) if i + 1 < tracks.len() => Some(i + 1),
                Some(_) => None,
            };
            *cur = next;
            next
        };

        let mv = ui.global::<MediaViewerState>();
        let Some(track_pos) = next_idx else {
            if let Ok(mut cues) = self.active_cues.lock() {
                cues.clear();
            }
            mv.set_subtitle_label("".into());
            mv.set_active_subtitle_text("".into());
            return;
        };

        let track = tracks[track_pos].clone();
        mv.set_subtitle_label(format!("CC {}", track.label).into());
        let Some(sess) = session else { return };

        let cues_slot = Arc::clone(&self.active_cues);
        let ui_weak = ui.as_weak();
        workers::spawn_io(move || {
            let res = sess.load_subtitle_cues(track.index);
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = ui_weak.upgrade() else { return };
                match res {
                    Ok(cues) => {
                        let initial = find_active_cue(&cues, pos_now).unwrap_or("").to_string();
                        if let Ok(mut g) = cues_slot.lock() {
                            *g = cues;
                        }
                        ui.global::<MediaViewerState>()
                            .set_active_subtitle_text(initial.into());
                    }
                    Err(e) => {
                        ui.set_status_text(tr_fmt("Subtitle load failed: {}", &[&e]).into());
                        ui.global::<MediaViewerState>()
                            .set_subtitle_label("".into());
                    }
                }
            });
        });
    }
}
