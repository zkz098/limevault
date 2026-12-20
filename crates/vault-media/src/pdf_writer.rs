//! Minimal pure-Rust PDF 1.4 vector writer (zero `unsafe`, zero external PDF dependencies).

use std::fmt::Write as _;

use qrcode::{Color as QrColor, EcLevel, QrCode};

use crate::MediaError;

pub const PAGE_W: f32 = 595.28; // A4 width in points (210mm)
pub const PAGE_H: f32 = 841.89; // A4 height in points (297mm)
pub const MARGIN: f32 = 42.0;

pub fn draw_vector_qr(
    s: &mut String,
    content: &str,
    x: f32,
    y: f32,
    size_pt: f32,
) -> Result<(), MediaError> {
    let code = QrCode::with_error_correction_level(content.as_bytes(), EcLevel::M)
        .map_err(|e| MediaError::Resize(format!("QR encode failed: {e}")))?;
    let modules = code.width();
    let quiet = 2usize;
    let total = (modules + quiet * 2) as f32;
    let cell = size_pt / total;

    let _ = writeln!(s, "1 g {x:.2} {y:.2} {size_pt:.2} {size_pt:.2} re f");
    draw_stroked_rect(s, x, y, size_pt, size_pt, 0.5);

    let _ = writeln!(s, "0 g");
    for my in 0..modules {
        for mx in 0..modules {
            if code[(mx, my)] == QrColor::Dark {
                let rx = x + ((mx + quiet) as f32) * cell;
                let ry = y + size_pt - ((my + quiet + 1) as f32) * cell;
                let _ = writeln!(s, "{rx:.2} {ry:.2} {cell:.2} {cell:.2} re f");
            }
        }
    }
    Ok(())
}

pub fn draw_filled_rect(s: &mut String, x: f32, y: f32, w: f32, h: f32, gray: f32) {
    let _ = writeln!(s, "{gray:.2} g {x:.2} {y:.2} {w:.2} {h:.2} re f 0 g");
}

pub fn draw_stroked_rect(s: &mut String, x: f32, y: f32, w: f32, h: f32, line_w: f32) {
    let _ = writeln!(s, "0 G {line_w:.2} w {x:.2} {y:.2} {w:.2} {h:.2} re S");
}

pub fn draw_hline(s: &mut String, x: f32, y: f32, w: f32) {
    let x2 = x + w;
    let _ = writeln!(s, "0.6 G 0.5 w {x:.2} {y:.2} m {x2:.2} {y:.2} l S 0 G");
}

pub fn draw_text(s: &mut String, font: &str, size: f32, x: f32, y: f32, text: &str) {
    let escaped = escape_pdf_ascii(text);
    let _ = writeln!(
        s,
        "0 g BT /{font} {size:.1} Tf {x:.2} {y:.2} Td ({escaped}) Tj ET"
    );
}

pub fn draw_text_white(s: &mut String, font: &str, size: f32, x: f32, y: f32, text: &str) {
    let escaped = escape_pdf_ascii(text);
    let _ = writeln!(
        s,
        "1 g BT /{font} {size:.1} Tf {x:.2} {y:.2} Td ({escaped}) Tj ET 0 g"
    );
}

pub fn draw_footer(s: &mut String, page_num: usize, label: &str) {
    draw_hline(s, MARGIN, 32.0, PAGE_W - MARGIN * 2.0);
    draw_text(
        s,
        "F1",
        8.0,
        MARGIN,
        20.0,
        &format!("{label}  |  Page {page_num}  |  Keep Offline & Confidential"),
    );
}

pub fn escape_pdf_ascii(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            c if c.is_ascii_graphic() || c == ' ' => out.push(c),
            _ => out.push('?'),
        }
    }
    out
}

pub fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

pub fn wrap_chunks(s: &str, width: usize) -> Vec<String> {
    if s.is_empty() || width == 0 {
        return Vec::new();
    }
    let chars: Vec<char> = s.chars().collect();
    chars
        .chunks(width)
        .map(|c| c.iter().collect::<String>())
        .collect()
}

/// Assemble a standards-compliant PDF 1.4 byte buffer with valid `xref` offsets.
pub fn assemble_pdf(page_streams: &[String]) -> Vec<u8> {
    let mut objects: Vec<String> = Vec::with_capacity(6 + page_streams.len() * 2);
    let page_kids: Vec<String> = (0..page_streams.len())
        .map(|i| format!("{} 0 R", 7 + i * 2))
        .collect();

    objects.push("<< /Type /Catalog /Pages 2 0 R >>".into());
    objects.push(format!(
        "<< /Type /Pages /Kids [{}] /Count {} >>",
        page_kids.join(" "),
        page_streams.len()
    ));
    objects.push("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".into());
    objects.push("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>".into());
    objects.push("<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold >>".into());
    objects.push("<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>".into());

    for (i, stream) in page_streams.iter().enumerate() {
        let content_id = 8 + i * 2;
        objects.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W:.2} {PAGE_H:.2}] \
             /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R /F4 6 0 R >> >> \
             /Contents {content_id} 0 R >>"
        ));
        objects.push(format!(
            "<< /Length {} >>\nstream\n{}\nendstream",
            stream.len(),
            stream
        ));
    }

    let mut pdf = Vec::with_capacity(16 * 1024);
    pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

    let mut offsets = Vec::with_capacity(objects.len() + 1);
    offsets.push(0usize);
    for (idx, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{} 0 obj\n", idx + 1).as_bytes());
        pdf.extend_from_slice(body.as_bytes());
        pdf.extend_from_slice(b"\nendobj\n");
    }

    let xref_offset = pdf.len();
    pdf.extend_from_slice(
        format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes(),
    );
    for off in offsets.iter().skip(1) {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    pdf
}
