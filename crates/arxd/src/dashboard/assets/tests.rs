use super::{Path, mime};

#[test]
fn supported_extensions_map_to_their_content_types() {
    for (name, expected) in [
        ("index.html", "text/html; charset=utf-8"),
        ("style.css", "text/css; charset=utf-8"),
        ("script.js", "text/javascript; charset=utf-8"),
        ("assets/client.min.mjs", "text/javascript; charset=utf-8"),
        ("data.json", "application/json"),
        ("site.webmanifest", "application/manifest+json"),
        ("logo.png", "image/png"),
        ("photo.jpg", "image/jpeg"),
        ("photo.jpeg", "image/jpeg"),
        ("mark.svg", "image/svg+xml"),
        ("banner.webp", "image/webp"),
        ("favicon.ico", "image/x-icon"),
        ("body.woff", "font/woff"),
        ("body.woff2", "font/woff2"),
        ("body.ttf", "font/ttf"),
        ("notice.txt", "text/plain; charset=utf-8"),
    ] {
        assert_eq!(mime(Path::new(name)), Some(expected), "{name}");
    }
}

#[test]
fn unsupported_or_missing_extensions_have_no_content_type() {
    for name in ["license.md", "README"] {
        assert_eq!(mime(Path::new(name)), None, "{name}");
    }
}
