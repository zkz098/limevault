use std::fs;
use std::io::Cursor;
use std::sync::atomic::{AtomicBool, Ordering};

use image::{DynamicImage, ImageFormat, RgbImage};
use tempfile::tempdir;
use vault_crypto::Argon2Params;
use vault_media::{
    BatchAlbumMode, BatchImportOptions, PostImportAction, ScanOptions, parse_tag_list,
    run_batch_import, scan_import_sources,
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
        concurrency: Some(4),
        post_import: PostImportAction::Keep,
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
    for i in 0u8..12 {
        fs::write(src_dir.join(format!("{i:02}.png")), make_png(i + 1)).unwrap();
    }

    let (vault, _) = Vault::init(
        dir.path().join("vault"),
        b"cancel-pw",
        Argon2Params::fast_for_tests(),
    )
    .unwrap();

    let scan = scan_import_sources(&[src_dir], ScanOptions::default());
    let cancel = AtomicBool::new(false);
    let opts = BatchImportOptions {
        concurrency: Some(1),
        ..BatchImportOptions::default()
    };
    let summary = run_batch_import(&vault, &scan.items, &opts, &cancel, |p| {
        if p.processed >= 1 {
            cancel.store(true, Ordering::Relaxed);
        }
    });
    assert!(summary.cancelled);
    assert!(summary.imported >= 1);
    assert!(summary.imported < scan.items.len());
    assert!(vault.verify_all().unwrap().is_ok());

    // Pre-cancelled run stops immediately without importing any files
    let pre_cancel = AtomicBool::new(true);
    let empty_run = run_batch_import(&vault, &scan.items, &opts, &pre_cancel, |_| {});
    assert!(empty_run.cancelled);
    assert_eq!(empty_run.imported, 0);
}

#[test]
fn run_batch_import_parallel_workers_preserve_integrity_and_dedup() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("ParallelSet");
    let sub_a = root.join("Alpha");
    let sub_b = root.join("Beta");
    fs::create_dir_all(&sub_a).unwrap();
    fs::create_dir_all(&sub_b).unwrap();

    // 16 unique PNGs + 4 exact duplicates racing across 4 worker threads
    for i in 0u8..8 {
        fs::write(sub_a.join(format!("a_{i:02}.png")), make_png(i + 1)).unwrap();
        fs::write(sub_b.join(format!("b_{i:02}.png")), make_png(i + 100)).unwrap();
    }
    for dup in 0u8..4 {
        fs::write(sub_b.join(format!("dup_{dup:02}.png")), make_png(dup + 1)).unwrap();
    }

    let (vault, _) = Vault::init(
        dir.path().join("vault"),
        b"parallel-pw",
        Argon2Params::fast_for_tests(),
    )
    .unwrap();

    let scan = scan_import_sources(&[root], ScanOptions::default());
    assert_eq!(scan.items.len(), 20);

    let opts = BatchImportOptions {
        skip_duplicates: true,
        album_mode: BatchAlbumMode::ByFolderName,
        tags: vec!["Parallel".into()],
        concurrency: Some(4),
        post_import: PostImportAction::Keep,
    };
    let cancel = AtomicBool::new(false);
    let mut last_processed = 0usize;
    let mut last_bytes = 0u64;
    let expected_bytes = scan.total_bytes;
    let summary = run_batch_import(&vault, &scan.items, &opts, &cancel, |p| {
        assert!(p.processed > last_processed);
        assert_eq!(p.total_bytes, expected_bytes);
        assert!(p.bytes_processed >= last_bytes);
        assert!(p.bytes_processed <= p.total_bytes);
        last_processed = p.processed;
        last_bytes = p.bytes_processed;
    });

    assert_eq!(last_processed, 20);
    assert_eq!(summary.total_bytes, expected_bytes);
    assert_eq!(summary.bytes_processed, summary.total_bytes);
    assert_eq!(summary.imported, 16);
    assert_eq!(summary.skipped, 4);
    assert_eq!(summary.failed, 0);
    assert_eq!(summary.albums_created, 2);
    assert!(!summary.cancelled);

    let files = vault.list_files().unwrap();
    assert_eq!(files.len(), 16);
    for f in &files {
        let ann = vault.get_annotation(f.uuid()).unwrap();
        assert!(ann.tags.contains_key("parallel"));
    }
    let report = vault.verify_all().unwrap();
    assert!(report.is_ok(), "verify_all failed: {:?}", report.failures);
    assert_eq!(report.files_checked, 16);
}

#[test]
fn run_batch_import_shreds_only_committed_sources_and_preserves_skipped_duplicates() {
    let dir = tempdir().unwrap();
    let src_dir = dir.path().join("Sensitive");
    fs::create_dir_all(&src_dir).unwrap();
    let p_a = src_dir.join("a.bin");
    let p_b = src_dir.join("b.bin");
    fs::write(&p_a, b"secret-payload-alpha").unwrap();
    fs::write(&p_b, b"secret-payload-beta").unwrap();

    let vault_dir = dir.path().join("vault");
    let (vault, _) = Vault::init(&vault_dir, b"shred-pw", Argon2Params::fast_for_tests()).unwrap();
    // Pre-import a.bin so it will be skipped as a duplicate
    vault.import_file(&p_a, None).unwrap();

    let scan = scan_import_sources(&[src_dir], ScanOptions::default());
    let opts = BatchImportOptions {
        skip_duplicates: true,
        album_mode: BatchAlbumMode::None,
        tags: vec![],
        concurrency: Some(2),
        post_import: PostImportAction::ShredAndDelete,
    };
    let cancel = AtomicBool::new(false);
    let summary = run_batch_import(&vault, &scan.items, &opts, &cancel, |_| {});

    assert_eq!(summary.imported, 1);
    assert_eq!(summary.skipped, 1);
    assert_eq!(summary.cleaned_sources, 1);
    assert!(p_a.exists(), "skipped duplicate source must not be deleted");
    assert!(
        !p_b.exists(),
        "committed source must be shredded and removed"
    );
    assert!(vault.verify_all().unwrap().is_ok());
}

#[cfg(unix)]
#[test]
fn scan_import_sources_breaks_symlink_cycles_safely() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("loop_root");
    let sub = root.join("sub");
    fs::create_dir_all(&sub).unwrap();
    fs::write(sub.join("note.txt"), b"inside sub").unwrap();
    std::os::unix::fs::symlink(&root, sub.join("cycle_to_root")).unwrap();

    let scan = scan_import_sources(
        &[root],
        ScanOptions {
            recursive: true,
            media_only: false,
        },
    );
    assert_eq!(scan.items.len(), 1);
    assert_eq!(scan.items[0].virtual_path, "/loop_root/sub/note.txt");
}
