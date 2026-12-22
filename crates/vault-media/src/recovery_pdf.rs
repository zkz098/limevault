//! Printable A4 Emergency Recovery Kit, Shamir Share Pack, and MFA Backup PDF generator.

use vault_crypto::build_otpauth_uri;
use vault_store::SecretEntry;

use crate::{
    MediaError,
    pdf_writer::{
        MARGIN, PAGE_H, PAGE_W, assemble_pdf, draw_filled_rect, draw_footer, draw_hline,
        draw_stroked_rect, draw_text, draw_text_white, draw_vector_qr, truncate_str, wrap_chunks,
    },
};

/// Metadata for generating an Emergency Recovery Kit PDF.
#[derive(Debug, Clone)]
pub struct RecoveryKitPdfOptions {
    pub vault_label: String,
    pub created_date: String,
    pub recovery_key: String,
}

/// Printable MFA / Recovery Codes card item for the paper backup appendix.
#[derive(Debug, Clone)]
pub struct MfaBackupItem {
    pub title: String,
    pub username: String,
    pub otpauth_uri: Option<String>,
    pub recovery_codes: Vec<String>,
}

/// Convert non-trashed `SecretEntry` records with TOTP or recovery codes into printable cards.
pub fn mfa_backup_items_from_secrets(entries: &[SecretEntry]) -> Vec<MfaBackupItem> {
    entries
        .iter()
        .filter(|e| e.trashed_at.is_none() && (e.totp.is_some() || !e.recovery_codes.is_empty()))
        .map(|e| MfaBackupItem {
            title: e.title.clone(),
            username: e.username.clone(),
            otpauth_uri: e.totp.as_ref().map(build_otpauth_uri),
            recovery_codes: e.recovery_codes.clone(),
        })
        .collect()
}

/// Generate an A4 Emergency Recovery Kit PDF (Page 1: Recovery Key + QR; Pages 2..N: optional MFA appendix).
pub fn generate_recovery_kit_pdf(
    opts: &RecoveryKitPdfOptions,
    mfa_appendix: &[MfaBackupItem],
) -> Result<Vec<u8>, MediaError> {
    if opts.recovery_key.trim().is_empty() {
        return Err(MediaError::Resize(
            "recovery key cannot be empty when generating recovery PDF".into(),
        ));
    }
    let mut pages = vec![render_recovery_kit_page(opts)?];
    if !mfa_appendix.is_empty() {
        pages.extend(render_mfa_appendix_pages(
            &opts.vault_label,
            &opts.created_date,
            mfa_appendix,
        )?);
    }
    Ok(assemble_pdf(&pages))
}

/// Generate a printable Shamir M-of-N Threshold Share Pack PDF (one dedicated A4 page per share).
pub fn generate_shamir_shares_pdf(
    vault_label: &str,
    created_date: &str,
    threshold: u8,
    shares: &[String],
) -> Result<Vec<u8>, MediaError> {
    if shares.is_empty() {
        return Err(MediaError::Resize(
            "at least one Shamir share is required".into(),
        ));
    }
    let total = shares.len();
    let mut pages = Vec::with_capacity(total);
    for (idx, share) in shares.iter().enumerate() {
        pages.push(render_shamir_share_page(
            vault_label,
            created_date,
            idx + 1,
            total,
            threshold,
            share,
        )?);
    }
    Ok(assemble_pdf(&pages))
}

/// Generate a standalone printable MFA & Recovery Codes backup PDF (6 cards per A4 page).
pub fn generate_mfa_backup_pdf(
    vault_label: &str,
    created_date: &str,
    items: &[MfaBackupItem],
) -> Result<Vec<u8>, MediaError> {
    if items.is_empty() {
        return Err(MediaError::Resize(
            "no MFA or recovery code entries available to export".into(),
        ));
    }
    let pages = render_mfa_appendix_pages(vault_label, created_date, items)?;
    Ok(assemble_pdf(&pages))
}

fn render_recovery_kit_page(opts: &RecoveryKitPdfOptions) -> Result<String, MediaError> {
    let mut s = String::with_capacity(8192);
    let content_w = PAGE_W - MARGIN * 2.0;

    draw_filled_rect(&mut s, MARGIN, PAGE_H - 96.0, content_w, 54.0, 0.08);
    draw_text_white(
        &mut s,
        "F2",
        18.0,
        MARGIN + 16.0,
        PAGE_H - 66.0,
        "LIMEVAULT - EMERGENCY RECOVERY KIT",
    );
    draw_text_white(
        &mut s,
        "F1",
        9.5,
        MARGIN + 16.0,
        PAGE_H - 84.0,
        "CONFIDENTIAL PAPER BACKUP  |  STORE IN A LOCKED FIREPROOF SAFE OR BANK DEPOSIT BOX",
    );

    let meta_y = PAGE_H - 166.0;
    draw_stroked_rect(&mut s, MARGIN, meta_y, content_w, 56.0, 0.8);
    draw_text(
        &mut s,
        "F2",
        10.0,
        MARGIN + 12.0,
        meta_y + 38.0,
        "VAULT IDENTIFIER:",
    );
    draw_text(
        &mut s,
        "F3",
        10.0,
        MARGIN + 126.0,
        meta_y + 38.0,
        &truncate_str(&opts.vault_label, 48),
    );
    draw_text(
        &mut s,
        "F2",
        10.0,
        MARGIN + 12.0,
        meta_y + 16.0,
        "EXPORTED DATE:",
    );
    draw_text(
        &mut s,
        "F3",
        10.0,
        MARGIN + 126.0,
        meta_y + 16.0,
        &opts.created_date,
    );
    draw_text(&mut s, "F2", 10.0, MARGIN + 300.0, meta_y + 16.0, "FORMAT:");
    draw_text(
        &mut s,
        "F3",
        10.0,
        MARGIN + 356.0,
        meta_y + 16.0,
        "PV-EMERGENCY-V1",
    );

    let key_box_y = PAGE_H - 418.0;
    draw_stroked_rect(&mut s, MARGIN, key_box_y, content_w, 236.0, 1.2);
    draw_text(
        &mut s,
        "F2",
        12.0,
        MARGIN + 14.0,
        key_box_y + 212.0,
        "MASTER RECOVERY KEY (256-BIT)",
    );
    draw_text(
        &mut s,
        "F1",
        9.0,
        MARGIN + 14.0,
        key_box_y + 196.0,
        "Scan the QR code below or type the Base32 key into LimeVault -> Unlock with Recovery Key.",
    );
    draw_vector_qr(
        &mut s,
        opts.recovery_key.trim(),
        MARGIN + 16.0,
        key_box_y + 18.0,
        162.0,
    )?;

    let key_x = MARGIN + 198.0;
    draw_stroked_rect(
        &mut s,
        key_x,
        key_box_y + 52.0,
        content_w - 214.0,
        118.0,
        0.6,
    );
    draw_text(
        &mut s,
        "F2",
        9.0,
        key_x + 10.0,
        key_box_y + 150.0,
        "MANUAL ENTRY KEY (CASE-INSENSITIVE):",
    );
    for (idx, line) in wrap_chunks(opts.recovery_key.trim(), 29)
        .iter()
        .take(4)
        .enumerate()
    {
        draw_text(
            &mut s,
            "F3",
            12.0,
            key_x + 10.0,
            key_box_y + 124.0 - (idx as f32) * 20.0,
            line,
        );
    }
    draw_text(
        &mut s,
        "F1",
        8.5,
        key_x + 10.0,
        key_box_y + 24.0,
        "Anyone holding this key + your vault files can decrypt your vault.",
    );

    let hint_y = PAGE_H - 538.0;
    draw_stroked_rect(&mut s, MARGIN, hint_y, content_w, 102.0, 0.8);
    draw_text(
        &mut s,
        "F2",
        11.0,
        MARGIN + 14.0,
        hint_y + 80.0,
        "MASTER PASSWORD HINT (WRITE BY HAND - DO NOT PRINT PLAINTEXT PASSWORD)",
    );
    draw_hline(&mut s, MARGIN + 14.0, hint_y + 46.0, content_w - 28.0);
    draw_hline(&mut s, MARGIN + 14.0, hint_y + 20.0, content_w - 28.0);

    let steps_y = PAGE_H - 760.0;
    draw_stroked_rect(&mut s, MARGIN, steps_y, content_w, 204.0, 0.8);
    draw_text(
        &mut s,
        "F2",
        11.5,
        MARGIN + 14.0,
        steps_y + 180.0,
        "HOW TO RECOVER YOUR VAULT OFFLINE",
    );
    let instructions = [
        "1. Install LimeVault (Desktop, CLI, or Android) on a trusted device.",
        "2. Copy your encrypted vault folder (or clone it from your WebDAV/S3/Cloud backup).",
        "3. Choose 'Unlock with Recovery Key' and enter or scan the Recovery Key above.",
        "4. Immediately set a new Master Password and rotate your Recovery Key if compromised.",
        "",
        "SECURITY CHECKLIST:",
        "[ ] Print directly to a local printer (avoid cloud print spools).",
        "[ ] Delete this temporary PDF file after printing and empty your OS trash.",
        "[ ] Store this sheet in a fireproof safe; never photograph or upload it to cloud photos.",
    ];
    for (i, line) in instructions.iter().enumerate() {
        draw_text(
            &mut s,
            "F1",
            9.5,
            MARGIN + 16.0,
            steps_y + 158.0 - (i as f32) * 17.5,
            line,
        );
    }

    draw_footer(&mut s, 1, "LimeVault Emergency Recovery Kit");
    Ok(s)
}

fn render_shamir_share_page(
    vault_label: &str,
    created_date: &str,
    index: usize,
    total: usize,
    threshold: u8,
    share: &str,
) -> Result<String, MediaError> {
    let mut s = String::with_capacity(6144);
    let content_w = PAGE_W - MARGIN * 2.0;

    draw_filled_rect(&mut s, MARGIN, PAGE_H - 96.0, content_w, 54.0, 0.08);
    draw_text_white(
        &mut s,
        "F2",
        17.0,
        MARGIN + 16.0,
        PAGE_H - 66.0,
        &format!("LIMEVAULT - SHAMIR RECOVERY SHARE {index} OF {total}"),
    );
    draw_text_white(
        &mut s,
        "F1",
        9.5,
        MARGIN + 16.0,
        PAGE_H - 84.0,
        &format!(
            "THRESHOLD: ANY {threshold} OF {total} SHARES REQUIRED TO RECONSTRUCT  |  STORE SEPARATELY"
        ),
    );

    let meta_y = PAGE_H - 160.0;
    draw_stroked_rect(&mut s, MARGIN, meta_y, content_w, 50.0, 0.8);
    draw_text(
        &mut s,
        "F2",
        10.0,
        MARGIN + 12.0,
        meta_y + 30.0,
        &format!(
            "VAULT: {}    |    DATE: {}",
            truncate_str(vault_label, 34),
            created_date
        ),
    );
    draw_text(
        &mut s,
        "F1",
        9.0,
        MARGIN + 12.0,
        meta_y + 12.0,
        "A single share reveals ZERO bits of your master key. Distribute each printed page to a separate location.",
    );

    let qr_y = PAGE_H - 420.0;
    draw_stroked_rect(&mut s, MARGIN, qr_y, content_w, 244.0, 1.2);
    draw_vector_qr(
        &mut s,
        share.trim(),
        (PAGE_W - 190.0) / 2.0,
        qr_y + 34.0,
        190.0,
    )?;
    draw_text(
        &mut s,
        "F2",
        9.5,
        MARGIN + 16.0,
        qr_y + 12.0,
        &format!("SHARE #{index} QR PAYLOAD (PVS1 THRESHOLD FORMAT)"),
    );

    let txt_y = PAGE_H - 548.0;
    draw_stroked_rect(&mut s, MARGIN, txt_y, content_w, 112.0, 0.8);
    draw_text(
        &mut s,
        "F2",
        10.0,
        MARGIN + 14.0,
        txt_y + 90.0,
        "MANUAL ENTRY SHARE STRING:",
    );
    for (i, line) in wrap_chunks(share.trim(), 54).iter().take(4).enumerate() {
        draw_text(
            &mut s,
            "F3",
            11.0,
            MARGIN + 14.0,
            txt_y + 66.0 - (i as f32) * 18.0,
            line,
        );
    }

    let cust_y = PAGE_H - 670.0;
    draw_stroked_rect(&mut s, MARGIN, cust_y, content_w, 104.0, 0.8);
    draw_text(
        &mut s,
        "F2",
        10.0,
        MARGIN + 14.0,
        cust_y + 82.0,
        "CUSTODIAN / STORAGE LOCATION NOTES (WRITE BY HAND):",
    );
    draw_hline(&mut s, MARGIN + 14.0, cust_y + 48.0, content_w - 28.0);
    draw_hline(&mut s, MARGIN + 14.0, cust_y + 20.0, content_w - 28.0);

    draw_footer(
        &mut s,
        index,
        &format!("Shamir Share {index}/{total} (Threshold {threshold})"),
    );
    Ok(s)
}

fn render_mfa_appendix_pages(
    vault_label: &str,
    created_date: &str,
    items: &[MfaBackupItem],
) -> Result<Vec<String>, MediaError> {
    const PER_PAGE: usize = 6;
    let total_pages = items.len().div_ceil(PER_PAGE);
    let mut pages = Vec::with_capacity(total_pages);

    for (page_idx, chunk) in items.chunks(PER_PAGE).enumerate() {
        let mut s = String::with_capacity(8192);
        let content_w = PAGE_W - MARGIN * 2.0;

        draw_filled_rect(&mut s, MARGIN, PAGE_H - 84.0, content_w, 42.0, 0.12);
        draw_text_white(
            &mut s,
            "F2",
            14.0,
            MARGIN + 14.0,
            PAGE_H - 60.0,
            &format!(
                "MFA & RECOVERY CODES BACKUP  ({} / {})",
                page_idx + 1,
                total_pages
            ),
        );
        draw_text_white(
            &mut s,
            "F1",
            8.5,
            MARGIN + 14.0,
            PAGE_H - 75.0,
            &format!(
                "VAULT: {}  |  DATE: {}  |  SCAN ANY QR TO RESTORE TOTP",
                truncate_str(vault_label, 30),
                created_date
            ),
        );

        let card_w = (content_w - 14.0) / 2.0;
        let card_h = 216.0;
        let top_y = PAGE_H - 102.0;
        for (slot, item) in chunk.iter().enumerate() {
            let x = MARGIN + ((slot % 2) as f32) * (card_w + 14.0);
            let y = top_y - (((slot / 2) + 1) as f32) * card_h - ((slot / 2) as f32) * 12.0;
            draw_mfa_card(&mut s, x, y, card_w, card_h, item)?;
        }

        draw_footer(
            &mut s,
            page_idx + 1,
            "LimeVault MFA & Recovery Codes Appendix",
        );
        pages.push(s);
    }
    Ok(pages)
}

fn draw_mfa_card(
    s: &mut String,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    item: &MfaBackupItem,
) -> Result<(), MediaError> {
    draw_stroked_rect(s, x, y, w, h, 0.8);
    draw_text(
        s,
        "F2",
        10.5,
        x + 10.0,
        y + h - 18.0,
        &truncate_str(&item.title, 28),
    );
    draw_text(
        s,
        "F1",
        8.5,
        x + 10.0,
        y + h - 32.0,
        &truncate_str(&item.username, 34),
    );
    draw_hline(s, x + 8.0, y + h - 38.0, w - 16.0);

    if let Some(uri) = item.otpauth_uri.as_deref() {
        draw_vector_qr(s, uri, x + 10.0, y + 58.0, 110.0)?;
    } else {
        draw_stroked_rect(s, x + 10.0, y + 58.0, 110.0, 110.0, 0.5);
        draw_text(s, "F1", 8.5, x + 28.0, y + 110.0, "No TOTP QR");
    }

    let rc_x = x + 128.0;
    draw_text(s, "F2", 8.0, rc_x, y + h - 52.0, "RECOVERY CODES:");
    if item.recovery_codes.is_empty() {
        draw_text(s, "F1", 8.0, rc_x, y + h - 68.0, "(none recorded)");
    } else {
        for (i, code) in item.recovery_codes.iter().take(8).enumerate() {
            draw_text(
                s,
                "F4",
                8.0,
                rc_x,
                y + h - 66.0 - (i as f32) * 12.5,
                &truncate_str(code, 18),
            );
        }
    }

    if let Some(uri) = item.otpauth_uri.as_deref() {
        let chars: Vec<char> = uri.chars().collect();
        for (line_idx, chunk) in chars.chunks(52).take(4).enumerate() {
            let line: String = chunk.iter().collect();
            draw_text(
                s,
                "F4",
                6.0,
                x + 10.0,
                y + 34.0 - (line_idx as f32) * 8.5,
                &line,
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_kit_and_mfa_appendix_produce_valid_multipage_pdf() {
        let opts = RecoveryKitPdfOptions {
            vault_label: "Personal Vault (Primary)".into(),
            created_date: "2026-12-20".into(),
            recovery_key: "ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ23-4567-ABCD-EFGH".into(),
        };
        let mfa_items: Vec<MfaBackupItem> = (1..=7)
            .map(|i| MfaBackupItem {
                title: format!("Service {i}"),
                username: format!("user{i}@example.com"),
                otpauth_uri: Some(format!(
                    "otpauth://totp/Service{i}:user{i}?secret=JBSWY3DPEHPK3PXP&issuer=Service{i}"
                )),
                recovery_codes: vec!["1111-2222".into(), "3333-4444".into()],
            })
            .collect();

        let pdf = generate_recovery_kit_pdf(&opts, &mfa_items).unwrap();
        let text = String::from_utf8_lossy(&pdf);
        assert!(text.starts_with("%PDF-1.4\n"));
        assert!(text.contains("/Count 3"));
        assert!(text.contains("LIMEVAULT - EMERGENCY RECOVERY KIT"));
        assert!(text.contains("MFA & RECOVERY CODES BACKUP"));
        assert!(text.ends_with("%%EOF\n"));
    }

    #[test]
    fn shamir_shares_pdf_renders_one_page_per_share() {
        let shares = vec![
            "PVS1-01-02-03-AAAAAAAAAAAAAAAAAAAA".into(),
            "PVS1-02-02-03-BBBBBBBBBBBBBBBBBBBB".into(),
            "PVS1-03-02-03-CCCCCCCCCCCCCCCCCCCC".into(),
        ];
        let pdf = generate_shamir_shares_pdf("Family Vault", "2026-12-20", 2, &shares).unwrap();
        let text = String::from_utf8_lossy(&pdf);
        assert!(text.contains("/Count 3"));
        assert!(text.contains("SHAMIR RECOVERY SHARE 1 OF 3"));
        assert!(text.contains("SHAMIR RECOVERY SHARE 3 OF 3"));
    }

    #[test]
    fn recovery_kit_preserves_long_utf8_otpauth_uri_without_truncation_or_panic() {
        let opts = RecoveryKitPdfOptions {
            vault_label: "Vault".into(),
            created_date: "2026-12-22".into(),
            recovery_key: "ABCD-EFGH".into(),
        };
        let uri = "otpauth://totp/安全账户测试:user@example.com?secret=JBSWY3DPEHPK3PXP7777&issuer=ExampleCorp&digits=6";
        let mfa = vec![MfaBackupItem {
            title: "UTF8 Test".into(),
            username: "user@example.com".into(),
            otpauth_uri: Some(uri.into()),
            recovery_codes: vec![],
        }];
        let pdf = generate_recovery_kit_pdf(&opts, &mfa).unwrap();
        let text = String::from_utf8_lossy(&pdf);
        // Wrapped across 52-char lines: line 1 ends with JBSWY3, line 2 continues with DPEHPK3PXP7777.
        assert!(text.contains("JBSWY3"));
        assert!(text.contains("DPEHPK3PXP7777"));
        assert!(text.contains("ExampleCorp&digits=6"));
    }
}
