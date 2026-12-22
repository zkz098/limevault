#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use vault_crypto::{combine_recovery_shares, split_recovery_key, RecoveryKey, RecoveryShare};

#[derive(Debug, Arbitrary)]
enum ShamirFuzzInput {
    Raw(Vec<u8>),
    Structured {
        secret: [u8; 32],
        threshold: u8,
        total: u8,
        subset_mask: u16,
        tamper: Option<(u16, u8)>,
    },
}

fuzz_target!(|input: ShamirFuzzInput| match input {
    ShamirFuzzInput::Raw(data) => {
        let text = String::from_utf8_lossy(&data);
        let mut parsed = Vec::new();
        for part in text.split('\n').take(8) {
            if let Ok(share) = RecoveryShare::from_display_string(part) {
                parsed.push(share);
            }
        }
        if !parsed.is_empty() {
            let _ = combine_recovery_shares(&parsed);
        }
    }
    ShamirFuzzInput::Structured {
        secret,
        threshold,
        total,
        subset_mask,
        tamper,
    } => {
        let key = RecoveryKey::from_bytes(secret);
        let Ok(shares) = split_recovery_key(&key, threshold, total) else {
            return;
        };

        let mut picked = Vec::new();
        for (i, share) in shares.iter().enumerate() {
            if (subset_mask & (1u16 << (i.min(15)))) != 0 {
                let mut disp = share.to_display_string();
                if let Some((pos, byte_xor)) = tamper
                    && !disp.is_empty()
                {
                    let bytes = disp.as_bytes().to_vec();
                    let idx = usize::from(pos) % bytes.len();
                    if let Ok(mut mut_str) = String::from_utf8(bytes)
                        && let Some((char_idx, ch)) =
                            mut_str.char_indices().nth(idx % mut_str.chars().count())
                    {
                        let replacement = if ch == 'Z' { 'A' } else { 'Z' };
                        if (byte_xor & 1) == 0 {
                            mut_str.replace_range(
                                char_idx..char_idx + ch.len_utf8(),
                                &replacement.to_string(),
                            );
                        }
                        disp = mut_str;
                    }
                }
                if let Ok(reparsed) = RecoveryShare::from_display_string(&disp) {
                    picked.push(reparsed);
                }
            }
        }

        if tamper.is_none() && picked.len() >= usize::from(threshold) {
            let recovered = combine_recovery_shares(&picked).unwrap();
            assert_eq!(recovered.as_bytes(), key.as_bytes());
        } else if !picked.is_empty() {
            let _ = combine_recovery_shares(&picked);
        }
    }
});
