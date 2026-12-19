//! Wires all `MediaViewerState` callbacks for Lightbox image enhancements, video/audio controls,
//! frame capture to vault, encrypted text editing, new Markdown note creation, and PDF paging.

use std::rc::Rc;

use slint::ComponentHandle;
use vault_media::{format_duration_ms, import_rgba_frame_to_vault};

use crate::{
    MainWindow, MediaViewerState,
    i18n::{tr, tr_fmt},
    state::{AppState, trigger_refresh_on_ui},
    workers,
};

const PLAYBACK_SPEEDS: [f64; 6] = [0.5, 0.75, 1.0, 1.25, 1.5, 2.0];

pub fn wire_media_viewer_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    wire_image_and_view_callbacks(ui, Rc::clone(&state));
    wire_playback_extra_callbacks(ui, Rc::clone(&state));
    wire_doc_and_note_callbacks(ui, state);
}

fn wire_image_and_view_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    let mv = ui.global::<MediaViewerState>();

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        mv.on_rotate_image_cw(move || {
            if let Some(ui) = ui_weak.upgrade() {
                st.media_viewer.rotate_cw(&ui);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        mv.on_flip_image_h(move || {
            if let Some(ui) = ui_weak.upgrade() {
                st.media_viewer.flip_h(&ui);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        mv.on_toggle_animation_play(move || {
            if let Some(ui) = ui_weak.upgrade() {
                st.media_viewer.toggle_animation_play(&ui);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        mv.on_toggle_slideshow(move || {
            if let Some(ui) = ui_weak.upgrade() {
                st.media_viewer.toggle_slideshow(&ui);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        mv.on_cycle_slideshow_interval(move || {
            if let Some(ui) = ui_weak.upgrade() {
                st.media_viewer.cycle_slideshow_interval(&ui);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        mv.on_toggle_exif_panel(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let s = ui.global::<MediaViewerState>();
                s.set_exif_panel_open(!s.get_exif_panel_open());
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        mv.on_toggle_fullscreen(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let s = ui.global::<MediaViewerState>();
                let next = !s.get_fullscreen();
                s.set_fullscreen(next);
                ui.window().set_fullscreen(next);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        mv.on_toggle_auto_next(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let s = ui.global::<MediaViewerState>();
                s.set_auto_next(!s.get_auto_next());
            }
        });
    }
}

fn wire_playback_extra_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    let mv = ui.global::<MediaViewerState>();

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        mv.on_cycle_playback_speed(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let cur_idx = *st.playback_speed_idx.borrow();
            let next_idx = (cur_idx + 1) % PLAYBACK_SPEEDS.len();
            *st.playback_speed_idx.borrow_mut() = next_idx;
            let speed = PLAYBACK_SPEEDS[next_idx];
            ui.global::<MediaViewerState>()
                .set_playback_speed_label(format_speed_label(speed).into());
            st.video_player.set_speed(&ui, speed);
            st.audio_player.set_speed(&ui, speed);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        mv.on_video_step_frame(move |delta| {
            if let Some(ui) = ui_weak.upgrade() {
                st.video_player.step_frame(&ui, delta);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        mv.on_cycle_subtitle_track(move || {
            if let Some(ui) = ui_weak.upgrade() {
                st.video_player.cycle_subtitle_track(&ui);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        mv.on_video_capture_frame(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some((frame, pos_ms)) = state.video_player.snapshot_current_frame() else {
                ui.set_status_text(tr("No decoded video frame available to capture").into());
                return;
            };
            let Some(vault) = state.vault.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            let cur_idx = ui.get_lightbox_index();
            let base = if cur_idx >= 0 {
                state
                    .gallery_model
                    .record_at(cur_idx as usize)
                    .map(|r| r.name.clone())
                    .unwrap_or_else(|| "video".into())
            } else {
                "video".into()
            };
            let stem = base.rsplit_once('.').map(|(s, _)| s).unwrap_or(&base);
            let stamp = format_duration_ms(pos_ms).replace(':', "-");
            let vpath = format!("/captures/{stem}_{stamp}.png");
            let ui_inner = ui.as_weak();
            ui.set_status_text(tr("Capturing encrypted video frame...").into());

            workers::spawn_io(move || {
                let res = import_rgba_frame_to_vault(&vault, &vpath, &frame);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_inner.upgrade() {
                        match res {
                            Ok(rec) => {
                                ui.set_status_text(
                                    tr_fmt("Captured frame '{}' into vault", &[&rec.name]).into(),
                                );
                                trigger_refresh_on_ui(&ui);
                            }
                            Err(e) => {
                                ui.set_status_text(
                                    tr_fmt("Frame capture failed: {}", &[&e]).into(),
                                );
                            }
                        }
                    }
                });
            });
        });
    }
}

fn wire_doc_and_note_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    let mv = ui.global::<MediaViewerState>();

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        mv.on_save_text_content(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let cur = ui.get_lightbox_index();
            if cur < 0 {
                return;
            }
            let Some(rec) = st.gallery_model.record_at(cur as usize) else {
                return;
            };
            let Some(vault) = st.vault.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            let mv = ui.global::<MediaViewerState>();
            let text = mv.get_text_edit_buffer().to_string();
            match vault.update_file_content(rec.uuid(), text.as_bytes()) {
                Ok(Some(_)) => {
                    mv.set_text_content(text.into());
                    mv.set_text_editing(false);
                    ui.set_status_text(tr_fmt("Re-encrypted and saved '{}'", &[&rec.name]).into());
                    st.refresh_from_vault(&ui);
                }
                Ok(None) => {}
                Err(e) => ui.set_status_text(tr_fmt("Save text failed: {}", &[&e]).into()),
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        mv.on_create_encrypted_note(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some(vault) = st.vault.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            let mv = ui.global::<MediaViewerState>();
            let raw_name = mv.get_new_note_name().to_string();
            let body = mv.get_new_note_body().to_string();
            let trimmed = raw_name.trim();
            if trimmed.is_empty() {
                ui.set_status_text(tr("Please enter a note title.").into());
                return;
            }
            let filename = if trimmed.contains('.') {
                trimmed.to_string()
            } else {
                format!("{trimmed}.md")
            };
            let vpath = format!("/notes/{filename}");
            match vault.import_reader(&vpath, "text/markdown", body.as_bytes()) {
                Ok(rec) => {
                    mv.set_new_note_modal_open(false);
                    mv.set_new_note_name("".into());
                    mv.set_new_note_body("".into());
                    ui.set_status_text(tr_fmt("Created encrypted note '{}'", &[&rec.name]).into());
                    st.refresh_from_vault(&ui);
                }
                Err(e) => ui.set_status_text(tr_fmt("Create note failed: {}", &[&e]).into()),
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        mv.on_pdf_prev_page(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let cur = ui.global::<MediaViewerState>().get_pdf_page();
                st.media_viewer.render_pdf_page(&ui, cur - 1);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        mv.on_pdf_next_page(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let cur = ui.global::<MediaViewerState>().get_pdf_page();
                state.media_viewer.render_pdf_page(&ui, cur + 1);
            }
        });
    }
}

fn format_speed_label(speed: f64) -> String {
    if (speed - 0.75).abs() < 0.01 || (speed - 1.25).abs() < 0.01 {
        format!("{speed:.2}x")
    } else {
        format!("{speed:.1}x")
    }
}
