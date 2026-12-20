use std::io::Cursor;

use proptest::prelude::*;
use vault_media::image_pipe::{decode_thumbhash_rgba, fit_dimensions, parse_exif_datetime};
use vault_media::range_server::{parse_byte_range, parse_http_request};

proptest! {
    #[test]
    fn parse_byte_range_arbitrary_string_invariants(
        header in ".*",
        total in prop_oneof![Just(0u64), Just(1), Just(u64::MAX), any::<u64>()],
    ) {
        let res = parse_byte_range(&header, total);
        if total == 0 {
            prop_assert!(res.is_none());
        } else if let Some((start, end)) = res {
            prop_assert!(start <= end);
            prop_assert!(end < total);
        }
    }

    #[test]
    fn parse_byte_range_structured_ranges_match_rfc(
        total in 1u64..=10_000_000,
        start in 0u64..=10_000_500,
        end_opt in prop::option::of(0u64..=10_000_500),
    ) {
        let header = match end_opt {
            Some(end) => format!("bytes={start}-{end}"),
            None => format!("bytes={start}-"),
        };
        let parsed = parse_byte_range(&header, total);
        if start >= total {
            prop_assert!(parsed.is_none());
        } else {
            let expected_end = match end_opt {
                Some(end) => end.min(total - 1),
                None => total - 1,
            };
            if expected_end < start {
                prop_assert!(parsed.is_none());
            } else {
                prop_assert_eq!(parsed, Some((start, expected_end)));
            }
        }
    }

    #[test]
    fn parse_byte_range_suffix_matches_rfc(
        total in 1u64..=10_000_000,
        suffix in 0u64..=10_000_500,
    ) {
        let header = format!("bytes=-{suffix}");
        let parsed = parse_byte_range(&header, total);
        if suffix == 0 {
            prop_assert!(parsed.is_none());
        } else {
            prop_assert_eq!(parsed, Some((total.saturating_sub(suffix), total - 1)));
        }
    }

    #[test]
    fn parse_http_request_arbitrary_bytes_never_panics(
        raw in prop::collection::vec(any::<u8>(), 0..4096),
    ) {
        let mut cursor = Cursor::new(raw);
        let _ = parse_http_request(&mut cursor);
    }

    #[test]
    fn fit_dimensions_invariants(
        w in 0u32..=50_000,
        h in 0u32..=50_000,
        max_edge in 1u32..=10_000,
    ) {
        let (nw, nh) = fit_dimensions(w, h, max_edge);
        prop_assert!(nw >= 1 && nh >= 1);
        if w == 0 || h == 0 {
            prop_assert_eq!((nw, nh), (1, 1));
        } else {
            prop_assert!(nw <= max_edge);
            prop_assert!(nh <= max_edge);
            prop_assert!(nw <= w);
            prop_assert!(nh <= h);
            if w.max(h) <= max_edge {
                prop_assert_eq!((nw, nh), (w, h));
            }
        }
    }

    #[test]
    fn parse_exif_datetime_and_thumbhash_never_panic(
        dt in ".*",
        hash in prop::collection::vec(any::<u8>(), 0..256),
    ) {
        let _ = parse_exif_datetime(&dt);
        if let Some(buf) = decode_thumbhash_rgba(&hash) {
            prop_assert_eq!(buf.pixels.len(), (buf.width as usize) * (buf.height as usize) * 4);
        }
    }
}

proptest! {
    #[test]
    fn parse_srt_arbitrary_text_never_panics_and_is_sorted(
        raw in ".*",
        probe_ms in any::<u64>(),
    ) {
        use vault_media::{find_active_cue, parse_srt};

        let cues = parse_srt(&raw);
        for w in cues.windows(2) {
            prop_assert!(w[0].start_ms <= w[1].start_ms);
        }
        let _ = find_active_cue(&cues, probe_ms);
    }
}
