use super::{Path, mime};

// These content types are also asserted by the dashboard's header test.
#[test]
fn supported_extensions_map_to_their_content_types() {
    for (name, expected) in [
        ("index.html", "text/html; charset=utf-8"),
        ("script.js", "text/javascript; charset=utf-8"),
    ] {
        assert_eq!(mime(Path::new(name)), Some(expected), "{name}");
    }
}
