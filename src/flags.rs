//! Country flags as SVG, drawn in the app (no emoji, no image files, no network).
//!
//! The flags listed below are simplified drawings: the main shapes and colours are right, small emblems and stars are
//! left out. Any other code gets a dark SVG badge with its two letters.

/// SVG markup for a flag, ready for `dangerous_inner_html`. `code` is an ISO 3166 two-letter code; anything else is
/// shown as "??".
pub fn svg(code: &str) -> String {
    let c = code.trim().to_ascii_uppercase();
    let valid = c.len() == 2 && c.chars().all(|ch| ch.is_ascii_alphabetic());
    let (vb, body) = match c.as_str() {
        "IR" => ("0 0 3 2", r##"<rect width="3" height="0.6667" fill="#239f40"/><rect y="0.6667" width="3" height="0.6667" fill="#fff"/><rect y="1.3333" width="3" height="0.6667" fill="#da0000"/>"##),
        "DE" => ("0 0 3 2", r##"<rect width="3" height="0.6667" fill="#000"/><rect y="0.6667" width="3" height="0.6667" fill="#dd0000"/><rect y="1.3333" width="3" height="0.6667" fill="#ffce00"/>"##),
        "NL" => ("0 0 3 2", r##"<rect width="3" height="0.6667" fill="#ae1c28"/><rect y="0.6667" width="3" height="0.6667" fill="#fff"/><rect y="1.3333" width="3" height="0.6667" fill="#21468b"/>"##),
        "RU" => ("0 0 3 2", r##"<rect width="3" height="0.6667" fill="#fff"/><rect y="0.6667" width="3" height="0.6667" fill="#0039a6"/><rect y="1.3333" width="3" height="0.6667" fill="#d52b1e"/>"##),
        "FR" => ("0 0 3 2", r##"<rect width="1" height="2" fill="#002395"/><rect x="1" width="1" height="2" fill="#fff"/><rect x="2" width="1" height="2" fill="#ed2939"/>"##),
        "IT" => ("0 0 3 2", r##"<rect width="1" height="2" fill="#009246"/><rect x="1" width="1" height="2" fill="#fff"/><rect x="2" width="1" height="2" fill="#ce2b37"/>"##),
        "IE" => ("0 0 3 2", r##"<rect width="1" height="2" fill="#169b62"/><rect x="1" width="1" height="2" fill="#fff"/><rect x="2" width="1" height="2" fill="#ff883e"/>"##),
        "SG" => ("0 0 3 2", r##"<rect width="3" height="1" fill="#ef3340"/><rect y="1" width="3" height="1" fill="#fff"/>"##),
        "JP" => ("0 0 3 2", r##"<rect width="3" height="2" fill="#fff"/><circle cx="1.5" cy="1" r="0.6" fill="#bc002d"/>"##),
        "TR" => ("0 0 3 2", r##"<rect width="3" height="2" fill="#e30a17"/><circle cx="1.125" cy="1" r="0.5" fill="#fff"/><circle cx="1.25" cy="1" r="0.4" fill="#e30a17"/>"##),
        "US" => ("0 0 19 10", r##"<rect width="19" height="10" fill="#fff"/><rect y="0" width="19" height="0.7692" fill="#b22234"/><rect y="1.5385" width="19" height="0.7692" fill="#b22234"/><rect y="3.0769" width="19" height="0.7692" fill="#b22234"/><rect y="4.6154" width="19" height="0.7692" fill="#b22234"/><rect y="6.1538" width="19" height="0.7692" fill="#b22234"/><rect y="7.6923" width="19" height="0.7692" fill="#b22234"/><rect y="9.2308" width="19" height="0.7692" fill="#b22234"/><rect width="7.6" height="5.3846" fill="#3c3b6e"/>"##),
        "GB" => ("0 0 60 30", r##"<rect width="60" height="30" fill="#012169"/><path d="M0,0 L60,30 M60,0 L0,30" stroke="#fff" stroke-width="6"/><path d="M0,0 L60,30 M60,0 L0,30" stroke="#C8102E" stroke-width="4"/><path d="M30,0 V30 M0,15 H60" stroke="#fff" stroke-width="10"/><path d="M30,0 V30 M0,15 H60" stroke="#C8102E" stroke-width="6"/>"##),
        "CH" => ("0 0 32 32", r##"<rect width="32" height="32" fill="#d52b1e"/><rect x="14" y="6" width="4" height="20" fill="#fff"/><rect x="6" y="14" width="20" height="4" fill="#fff"/>"##),
        "SE" => ("0 0 16 10", r##"<rect width="16" height="10" fill="#006aa7"/><rect x="5" width="2" height="10" fill="#fecc00"/><rect y="4" width="16" height="2" fill="#fecc00"/>"##),
        "FI" => ("0 0 18 11", r##"<rect width="18" height="11" fill="#fff"/><rect x="5" width="3" height="11" fill="#003580"/><rect y="4" width="18" height="3" fill="#003580"/>"##),
        _ => ("0 0 3 2", ""),
    };
    if body.is_empty() {
        // Badge: the code itself, as SVG text. Only letters and digits reach the markup.
        let shown = if valid { c.as_str() } else { "??" };
        return format!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 3 2" preserveAspectRatio="xMidYMid slice"><rect width="3" height="2" fill="#2a2f3a"/><text x="1.5" y="1.25" font-size="0.9" font-family="sans-serif" font-weight="700" text-anchor="middle" fill="#e6e8ee">{shown}</text></svg>"##
        );
    }
    format!(r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="{vb}" preserveAspectRatio="xMidYMid slice">{body}</svg>"#)
}
