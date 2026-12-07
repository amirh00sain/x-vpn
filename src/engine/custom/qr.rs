//! QR codes for the Custom type: drawing one (share) and reading one (scan).
//! Reading works on plain grey pixels, so the webview only has to hand over camera frames or a picked image.

use base64::{engine::general_purpose as b64, Engine as _};

/// The share link as an inline SVG (black on white, so any scanner can read it, in dark mode too).
pub fn svg(data: &str) -> Result<String, String> {
    use qrcode::{render::svg, EcLevel, QrCode};
    let code = QrCode::with_error_correction_level(data.as_bytes(), EcLevel::M)
        .or_else(|_| QrCode::with_error_correction_level(data.as_bytes(), EcLevel::L))
        .map_err(|_| "This link is too long for a QR code".to_string())?;
    let s = code
        .render::<svg::Color>()
        .min_dimensions(260, 260)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .quiet_zone(true)
        .build();
    Ok(match s.find("<svg") {
        Some(i) => s[i..].to_string(),
        None => s,
    })
}

/// Text of the first QR code found in a `w` x `h` grey image.
pub fn decode(w: usize, h: usize, gray: &[u8]) -> Option<String> {
    if w == 0 || h == 0 || gray.len() < w * h {
        return None;
    }
    let mut img = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| gray[y * w + x]);
    for g in img.detect_grids() {
        if let Ok((_, text)) = g.decode() {
            return Some(text);
        }
    }
    None
}

/// One message from the scan sheet's JavaScript: `width,height,base64(grey bytes)`.
pub fn decode_frame(msg: &str) -> Option<String> {
    let mut it = msg.splitn(3, ',');
    let w: usize = it.next()?.parse().ok()?;
    let h: usize = it.next()?.parse().ok()?;
    let raw = b64::STANDARD.decode(it.next()?).ok()?;
    decode(w, h, &raw)
}
