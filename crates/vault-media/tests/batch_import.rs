use std::fs;
use std::io::Cursor;
use std::sync::atomic::{AtomicBool, Ordering};

use image::{DynamicImage, ImageFormat, RgbImage};
use tempfile::tempdir;
use vault_crypto::Argon2Params;
use vault_media::{
    BatchAlbumMode, BatchImportOptions, ScanOptions, parse_tag_list, run_batch_import,
    scan_import_sources,
};
use vault_store::Vault;

fn make_png(seed: u8) -> Vec<u8> {
    let img = RgbImage::from_fn(32, 24, |x, y| {
        image::Rgb([(x as u8).wrapping_add(seed), y as u8, seed])
    });
    let mut out = Vec::new();
    DynamicImage::ImageRgb8(img)
        .write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
        .unwrap();
    out
}

#[test]
fn parse_tag_list_handles_mixed_delimiters_and_deduplicates() {
    let tags = parse_tag_list("#Travel, 家庭，Work; travel; #2026\n ");
    assert_eq!(tags, vec!["Travel", "家庭", "Work", "2026"]);
}

#[test]
fn scan_import_sources_respects_recursive_media_only_and_ignores_junk() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("Trip");
    let sub = root.join("Beach");
    fs::create_dir_all(&sub).unwrap();
    fs::write(root.join("a.png"), make_png(1)).unwrap();
    fs::write(root.join("notes.txt"), b"hello").unwrap();
    fs::write(root.join(".hidden.png"), make_png(2)).unwrap();
    fs::write(root.join("Thumbs.db"), b"junk").unwrap();
    fs::write(sub.join("b.png"), make_png(3)).unwrap();

    let all_rec = scan_import_sources(
        std::slice::from_ref(&root),
        ScanOptions {
            recursive: true,
            media_only: false,
        },
    );
    assert_eq!(all_rec.items.len(), 3);
    assert_eq!(all_rec.filtered_out, 0);

    let media_rec = scan_import_sources(
        std::slice::from_ref(&root),
        ScanOptions {
            recursive: true,
            media_only: true,
        },
    );
    assert_eq!(media_rec.items.len(), 2);
    assert_eq!(media_rec.filtered_out, 1);
    let a_item = media_rec
        .items
        .iter()
        .find(|i| i.path.file_name().and_then(|n| n.to_str()) == Some("a.png"))
        .unwrap();
    let b_item = media_rec
        .items
        .iter()
        .find(|i| i.path.file_name().and_then(|n| n.to_str()) == Some("b.png"))
        .unwrap();
    assert_eq!(a_item.folder_album.as_deref(), Some("Trip"));
    assert_eq!(b_item.folder_album.as_deref(), Some("Trip / Beach"));

    let non_rec = scan_import_sources(
        &[root],
        ScanOptions {
            recursive: false,
            media_only: true,
        },
    );
    assert_eq!(non_rec.items.len(), 1);
}

#[test]
fn run_batch_import_deduplicates_creates_folder_albums_and_applies_tags() {
    let dir = tempdir().unwrap();
    let src_dir = dir.path().join("Holiday");
    let sub_dir = src_dir.join("Day1");
    fs::create_dir_all(&sub_dir).unwrap();
    let img1 = make_png(10);
    let img2 = make_png(20);
    fs::write(src_dir.join("one.png"), &img1).unwrap();
    fs::write(src_dir.join("one_copy.png"), &img1).unwrap();
    fs::write(sub_dir.join("two.png"), &img2).unwrap();

    let vault_dir = dir.path().join("vault");
    let (vault, _) = Vault::init(&vault_dir, b"batch-pw", Argon2Params::fast_for_tests()).unwrap();

    let scan = scan_import_sources(&[src_dir], ScanOptions::default());
    assert_eq!(scan.items.len(), 3);

    let opts = BatchImportOptions {
        skip_duplicates: true,
        album_mode: BatchAlbumMode::ByFolderName,
        tags: vec!["Summer".into(), "2026".into()],
    };
    let cancel = AtomicBool::new(false);
    let mut ticks = 0usize;
    let summary = run_batch_import(&vault, &scan.items, &opts, &cancel, |_| ticks += 1);

    assert_eq!(ticks, 3);
    assert_eq!(summary.imported, 2);
    assert_eq!(summary.skipped, 1);
    assert_eq!(summary.failed, 0);
    assert_eq!(summary.albums_created, 2);
    assert!(!summary.cancelled);

    let files = vault.list_files().unwrap();
    assert_eq!(files.len(), 2);
    for f in &files {
        let ann = vault.get_annotation(f.uuid()).unwrap();
        assert!(ann.tags.contains_key("summer"));
        assert!(ann.tags.contains_key("2026"));
    }

    // Re-running with skip_duplicates skips all 3 items
    let second = run_batch_import(&vault, &scan.items, &opts, &cancel, |_| {});
    assert_eq!(second.imported, 0);
    assert_eq!(second.skipped, 3);
}

#[test]
fn run_batch_import_honors_cancellation() {
    let dir = tempdir().unwrap();
    let src_dir = dir.path().join("CancelDir");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("1.png"), make_png(1)).unwrap();
    fs::write(src_dir.join("2.png"), make_png(2)).unwrap();

    let (vault, _) = Vault::init(
        dir.path().join("vault"),
        b"cancel-pw",
        Argon2Params::fast_for_tests(),
    )
    .unwrap();

    let scan = scan_import_sources(&[src_dir], ScanOptions::default());
    let cancel = AtomicBool::new(false);
    let summary = run_batch_import(
        &vault,
        &scan.items,
        &BatchImportOptions::default(),
        &cancel,
        |p| {
            if p.processed >= 1 {
                cancel.store(true, Ordering::Relaxed);
            }
        },
    );
    assert!(summary.cancelled);
    assert_eq!(summary.imported, 1);
}
