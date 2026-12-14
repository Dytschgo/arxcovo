//! Portable manifest parser and build-time digest tests. The Linux
//! filesystem verifier tests are in `linux_tests.rs`.
use super::*;
use sha2::{Digest as _, Sha256};
use std::ffi::OsStr;

#[path = "../../../build/release_digests.rs"]
mod build_digests;

/// Shared with `scripts/test_build_linux_release.py`, which checks that the
/// release script writes exactly these bytes for the same three digests.
const CANONICAL: &[u8] = include_bytes!("canonical.sha256");

fn sha(bytes: &[u8]) -> Digest {
    Sha256::digest(bytes).into()
}

fn canonical() -> Manifest {
    Manifest {
        b1: sha(b"arxcovo-b1"),
        lookup: sha(b"arx-lookup"),
        arxd: sha(b"arxd"),
    }
}

fn line(digest: &Digest, name: &str) -> String {
    format!("{}  {name}\n", hex::encode(digest))
}

#[test]
fn release_manifest_parses_and_renders_the_canonical_fixture() {
    assert_eq!(Manifest::parse(CANONICAL), Ok(canonical()));
    assert_eq!(canonical().render().as_bytes(), CANONICAL);
    for binary in Binary::ALL {
        assert_eq!(canonical().digest(binary), sha(binary.name().as_bytes()));
    }
    assert_eq!(
        Binary::ALL.map(Binary::name),
        ["arxcovo-b1", "arx-lookup", "arxd"]
    );
}

#[test]
fn release_manifest_refuses_every_noncanonical_form() {
    let m = canonical();
    let [b1, lookup, arxd] = [
        line(&m.b1, "arxcovo-b1"),
        line(&m.lookup, "arx-lookup"),
        line(&m.arxd, "arxd"),
    ];
    let valid = format!("{b1}{lookup}{arxd}");
    assert_eq!(Manifest::parse(valid.as_bytes()), Ok(m));
    let upper = format!("{}  arxcovo-b1\n", hex::encode_upper(m.b1));
    let mut oversized = valid.clone().into_bytes();
    oversized.resize(MANIFEST_MAX + 1, b'\n');
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("newline only", b"\n".to_vec()),
        ("wrong order", format!("{lookup}{b1}{arxd}").into_bytes()),
        ("arxd first", format!("{arxd}{b1}{lookup}").into_bytes()),
        ("two lines", format!("{b1}{lookup}").into_bytes()),
        ("four lines", format!("{valid}{arxd}").into_bytes()),
        ("duplicate line", format!("{b1}{b1}{arxd}").into_bytes()),
        ("blank fourth line", format!("{valid}\n").into_bytes()),
        ("no final newline", valid.trim_end().as_bytes().to_vec()),
        ("crlf", valid.replace('\n', "\r\n").into_bytes()),
        (
            "uppercase hex",
            format!("{upper}{lookup}{arxd}").into_bytes(),
        ),
        (
            "non-hex",
            format!("{}{lookup}{arxd}", b1.replacen('5', "g", 1)).into_bytes(),
        ),
        (
            "single space",
            format!("{}{lookup}{arxd}", b1.replacen("  ", " ", 1)).into_bytes(),
        ),
        (
            "tab separator",
            format!("{}{lookup}{arxd}", b1.replacen("  ", "\t", 1)).into_bytes(),
        ),
        (
            "binary-mode marker",
            format!("{}{lookup}{arxd}", b1.replacen("  ", " *", 1)).into_bytes(),
        ),
        (
            "path in name",
            format!(
                "{}{lookup}{arxd}",
                b1.replace("arxcovo-b1", "/usr/local/libexec/arxcovo/arxcovo-b1")
            )
            .into_bytes(),
        ),
        (
            "relative path",
            format!(
                "{}{lookup}{arxd}",
                b1.replace("arxcovo-b1", "../arxcovo-b1")
            )
            .into_bytes(),
        ),
        (
            "slash suffix",
            format!("{b1}{lookup}{}", arxd.replace("arxd", "arxd/")).into_bytes(),
        ),
        (
            "trailing garbage",
            format!("{b1}{lookup}{}", arxd.replace("arxd\n", "arxd x\n")).into_bytes(),
        ),
        (
            "trailing space",
            format!("{b1}{lookup}{}", arxd.replace("arxd\n", "arxd \n")).into_bytes(),
        ),
        ("leading space", format!(" {b1}{lookup}{arxd}").into_bytes()),
        (
            "short digest",
            format!("{}{lookup}{arxd}", &b1[2..]).into_bytes(),
        ),
        ("long digest", format!("00{b1}{lookup}{arxd}").into_bytes()),
        ("oversized", oversized),
        (
            "nul byte",
            format!("{b1}{lookup}{}", arxd.replace("arxd\n", "arxd\0\n")).into_bytes(),
        ),
    ];
    for (label, bytes) in cases {
        assert_eq!(
            Manifest::parse(&bytes),
            Err(ReleaseError::MalformedManifest),
            "{label}"
        );
    }
}

#[test]
fn release_manifest_unpinned_build_refuses_either_missing_digest() {
    let digest = Some([7_u8; 32]);
    for (b1, lookup) in [(None, None), (digest, None), (None, digest)] {
        assert_eq!(
            Pins { b1, lookup }.require(),
            Err(ReleaseError::UnpinnedReleaseBuild)
        );
    }
    assert_eq!(
        Pins {
            b1: digest,
            lookup: Some([8; 32])
        }
        .require(),
        Ok(([7; 32], [8; 32]))
    );
}

#[test]
fn release_manifest_development_build_compiles_no_digests() {
    // `cargo test` never sets the release variables; an all-zero or any other
    // placeholder would be a pinned value and must not appear.
    let unset = [
        build_digests::RELEASE,
        build_digests::B1,
        build_digests::LOOKUP,
    ]
    .iter()
    .all(|name| std::env::var_os(name).is_none_or(|value| value.is_empty()));
    if unset {
        assert_eq!(COMPILED_B1_SHA256, None);
        assert_eq!(COMPILED_LOOKUP_SHA256, None);
        assert_eq!(
            Pins::COMPILED.require(),
            Err(ReleaseError::UnpinnedReleaseBuild)
        );
    }
}

#[test]
fn release_manifest_build_digest_environment_rules() {
    let hex_a = "a".repeat(64);
    let hex_b = "0123456789abcdef".repeat(4);
    let os = |value: &str| Some(OsStr::new(value).to_owned());
    let run = |release: Option<&str>, b1: Option<&str>, lookup: Option<&str>| {
        build_digests::digests(
            release.and_then(os).as_deref(),
            b1.and_then(os).as_deref(),
            lookup.and_then(os).as_deref(),
        )
    };
    let decoded_b = {
        let mut out = [0_u8; 32];
        hex::decode_to_slice(&hex_b, &mut out).unwrap();
        out
    };
    // Development: unset or empty means None, never a placeholder.
    assert_eq!(run(None, None, None), Ok((None, None)));
    assert_eq!(run(Some(""), Some(""), Some("")), Ok((None, None)));
    assert_eq!(run(None, Some(&hex_a), None), Ok((Some([0xaa; 32]), None)));
    // Release requires both digests.
    for (b1, lookup) in [
        (None, None),
        (Some(hex_a.as_str()), None),
        (None, Some(hex_a.as_str())),
        (Some(""), Some(hex_a.as_str())),
        (Some(hex_a.as_str()), Some("")),
    ] {
        let error = run(Some("1"), b1, lookup).unwrap_err();
        assert!(error.contains("requires both"), "{error}");
    }
    assert_eq!(
        run(Some("1"), Some(&hex_a), Some(&hex_b)),
        Ok((Some([0xaa; 32]), Some(decoded_b)))
    );
    // Only unset, empty or 1 is a release flag.
    for flag in ["0", "true", "yes", " 1", "1 ", "2"] {
        let error = run(Some(flag), Some(&hex_a), Some(&hex_b)).unwrap_err();
        assert!(error.contains("ARXCOVO_RELEASE"), "{flag}: {error}");
    }
    // Digests must be exactly 64 lowercase hex digits, in either variable.
    let upper = hex_b.to_uppercase();
    let short = &hex_a[1..];
    let long = format!("{hex_a}a");
    let spaced = format!(" {}", &hex_a[1..]);
    let prefixed = format!("0x{}", &hex_a[2..]);
    let non_hex = format!("{}g", &hex_a[1..]);
    let newline = format!("{}\n", &hex_a[1..]);
    for bad in [
        upper.as_str(),
        short,
        long.as_str(),
        spaced.as_str(),
        prefixed.as_str(),
        non_hex.as_str(),
        newline.as_str(),
    ] {
        for release in [None, Some("1")] {
            let error = run(release, Some(bad), Some(&hex_b)).unwrap_err();
            assert!(error.contains("ARXCOVO_B1_SHA256"), "{bad:?}: {error}");
            let error = run(release, Some(&hex_b), Some(bad)).unwrap_err();
            assert!(error.contains("ARXCOVO_LOOKUP_SHA256"), "{bad:?}: {error}");
        }
    }
}

#[test]
fn release_manifest_build_renders_compilable_constants() {
    let none = build_digests::render(None, None);
    assert!(none.contains("pub const COMPILED_B1_SHA256: Option<[u8; 32]> = None;\n"));
    assert!(none.contains("pub const COMPILED_LOOKUP_SHA256: Option<[u8; 32]> = None;\n"));
    let mut bytes = [0_u8; 32];
    bytes[0] = 0x01;
    bytes[31] = 0xfe;
    let some = build_digests::render(Some(bytes), Some([0xab; 32]));
    let list = |bytes: [u8; 32]| {
        bytes
            .iter()
            .map(|byte| format!("0x{byte:02x}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    assert!(some.contains(&format!(
        "pub const COMPILED_B1_SHA256: Option<[u8; 32]> = Some([{}]);\n",
        list(bytes)
    )));
    assert!(some.contains(&format!(
        "pub const COMPILED_LOOKUP_SHA256: Option<[u8; 32]> = Some([{}]);\n",
        list([0xab; 32])
    )));
}

#[test]
fn release_manifest_errors_name_only_fixed_labels() {
    assert_eq!(
        ReleaseError::Untrusted(Object::Binary(Binary::Lookup)).to_string(),
        "untrusted arx-lookup"
    );
    assert_eq!(
        ReleaseError::CompiledMismatch(Binary::B1).to_string(),
        "arxcovo-b1 differs from its compiled digest"
    );
    assert_eq!(
        ReleaseError::Replaced(Object::Manifest).to_string(),
        "release.sha256 changed during verification"
    );
}
