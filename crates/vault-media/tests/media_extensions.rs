use std::io::Cursor;

use image::{
    Delay, Frame, Rgba, RgbaImage,
    codecs::gif::{GifEncoder, Repeat},
};
use tempfile::tempdir;
use vault_crypto::Argon2Params;
use vault_media::{
    AUDIO_CHANNELS, AUDIO_SAMPLE_RATE, AudioMasterClock, RgbaImageBuf, decode_animation_frames,
    encode_rgba_as_png, extract_exif_details, extract_pdf_preview_text, find_active_cue,
    flip_rgba_horizontal, import_rgba_frame_to_vault, inspect_pdf_bytes, parse_srt, rotate_rgba_cw,
};
use vault_store::Vault;

fn synthetic_animated_gif() -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut enc = GifEncoder::new(&mut out);
        enc.set_repeat(Repeat::Infinite).unwrap();
        for color in [
            Rgba([255, 0, 0, 255]),
            Rgba([0, 255, 0, 255]),
            Rgba([0, 0, 255, 255]),
        ] {
            let img = RgbaImage::from_pixel(16, 12, color);
            let frame = Frame::from_parts(img, 0, 0, Delay::from_numer_denom_ms(80, 1));
            enc.encode_frame(frame).unwrap();
        }
    }
    out
}

#[test]
fn animated_gif_decodes_frames_with_timings() {
    let gif = synthetic_animated_gif();
    let frames = decode_animation_frames(&gif, "image/gif", 640, 32)
        .unwrap()
        .expect("should decode multi-frame GIF");
    assert_eq!(frames.len(), 3);
    assert_eq!((frames[0].rgba.width, frames[0].rgba.height), (16, 12));
    assert!(frames[0].delay_ms >= 20);
}

#[test]
fn rgba_rotate_flip_and_capture_frame_to_vault_work() {
    // 2x1 image: left=red, right=blue
    let buf = RgbaImageBuf {
        width: 2,
        height: 1,
        pixels: vec![255, 0, 0, 255, 0, 0, 255, 255],
    };

    let rot90 = rotate_rgba_cw(&buf, 1);
    assert_eq!((rot90.width, rot90.height), (1, 2));
    assert_eq!(&rot90.pixels[0..4], &[255, 0, 0, 255]);
    assert_eq!(&rot90.pixels[4..8], &[0, 0, 255, 255]);

    let rot360 = rotate_rgba_cw(&rotate_rgba_cw(&rot90, 1), 2);
    assert_eq!(rot360.pixels, buf.pixels);

    let flipped = flip_rgba_horizontal(&buf);
    assert_eq!(&flipped.pixels[0..4], &[0, 0, 255, 255]);
    assert_eq!(&flipped.pixels[4..8], &[255, 0, 0, 255]);

    let png = encode_rgba_as_png(&buf).unwrap();
    let decoded = image::load_from_memory(&png).unwrap().to_rgba8();
    assert_eq!(decoded.dimensions(), (2, 1));

    let dir = tempdir().unwrap();
    let (vault, _) = Vault::init(dir.path(), b"cap-pw", Argon2Params::fast_for_tests()).unwrap();
    let rec = import_rgba_frame_to_vault(&vault, "/captures/frame_001.png", &buf).unwrap();
    assert_eq!(rec.mime_type, "image/png");
    assert!(
        rec.media
            .as_ref()
            .and_then(|m| m.thumbnail.as_ref())
            .is_some()
    );
    assert!(vault.verify_all().unwrap().is_ok());
}

#[test]
fn srt_parser_and_cue_lookup_strip_markup_and_sort() {
    let srt = "\
2\r\n\
00:00:05,000 --> 00:00:08,500\r\n\
{\\an8}Second <i>line</i>\r\n\
\r\n\
1\r\n\
00:00:01,250 --> 00:00:03,000\r\n\
<b>Hello</b> Vault\r\n";

    let cues = parse_srt(srt);
    assert_eq!(cues.len(), 2);
    assert_eq!(cues[0].start_ms, 1250);
    assert_eq!(cues[0].text, "Hello Vault");
    assert_eq!(cues[1].text, "Second line");
    assert_eq!(find_active_cue(&cues, 2000), Some("Hello Vault"));
    assert_eq!(find_active_cue(&cues, 4000), None);
    assert_eq!(find_active_cue(&cues, 6000), Some("Second line"));
}

#[test]
fn pdf_inspection_and_fallback_text_work_pure_rust() {
    let fake_pdf = b"%PDF-1.7\n1 0 obj << /Title (Secret Report) >> endobj\n\
        2 0 obj << /Type /Pages /Count 2 >> endobj\n\
        3 0 obj << /Type /Page >> stream (Confidential Summary) endstream endobj\n\
        4 0 obj << /Type /Page >> stream (Page Two Content) endstream endobj\n";

    let info = inspect_pdf_bytes(fake_pdf);
    assert_eq!(info.pdf_version.as_deref(), Some("1.7"));
    assert_eq!(info.page_count, 2);
    assert_eq!(info.title.as_deref(), Some("Secret Report"));

    let preview = extract_pdf_preview_text(fake_pdf, 500);
    assert!(preview.contains("Confidential Summary"));
    assert!(preview.contains("Page Two Content"));
}

#[test]
fn audio_master_clock_scales_with_playback_speed_and_exif_handles_plain_png() {
    let clock = AudioMasterClock::new(AUDIO_SAMPLE_RATE, AUDIO_CHANNELS);
    clock.reset_with_speed(1000, 2.0, true);
    // 1 second of real output samples at 2.0x speed = 2000ms media elapsed -> 3000ms
    clock.advance_samples((AUDIO_SAMPLE_RATE as u64) * (AUDIO_CHANNELS as u64));
    assert_eq!(clock.clock_ms(), Some(3000));

    let img = RgbaImage::from_pixel(8, 8, Rgba([10, 20, 30, 255]));
    let mut png = Vec::new();
    image::DynamicImage::ImageRgba8(img)
        .write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)
        .unwrap();
    let exif = extract_exif_details(&png);
    assert_eq!(exif.orientation, 1);
    assert!(!exif.has_details());
}

#[test]
fn find_active_cue_binary_search_handles_edges_gaps_and_overlaps() {
    let cues = parse_srt(
        "1\n00:00:01,000 --> 00:00:05,000\nBackground\n\n\
         2\n00:00:02,000 --> 00:00:03,000\nForeground\n\n\
         3\n00:00:10,000 --> 00:00:12,500\nLater\n",
    );
    assert_eq!(find_active_cue(&[], 1000), None);
    assert_eq!(find_active_cue(&cues, 999), None);
    assert_eq!(find_active_cue(&cues, 1000), Some("Background"));
    assert_eq!(find_active_cue(&cues, 2500), Some("Foreground"));
    assert_eq!(find_active_cue(&cues, 4000), Some("Background"));
    assert_eq!(find_active_cue(&cues, 7000), None);
    assert_eq!(find_active_cue(&cues, 12500), Some("Later"));
    assert_eq!(find_active_cue(&cues, 12501), None);
}
