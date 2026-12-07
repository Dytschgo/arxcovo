use super::{EnvVar, ManifestRule, check_environment};

fn env(name: &str, value: &str) -> EnvVar {
    EnvVar {
        name: name.into(),
        value: value.into(),
    }
}

#[test]
fn accepts_environment_names_within_the_grammar_and_byte_limit() {
    let longest = format!("A{}", "_".repeat(63));
    for name in ["A", "HTTP_PORT_2", &longest] {
        assert_eq!(check_environment(&[env(name, "")]), Ok(()), "{name:?}");
    }
}

#[test]
fn rejects_invalid_environment_names() {
    let too_long = "A".repeat(65);
    for name in ["", "1A", "_A", "a", "Aa", "A-B", "AÉ", &too_long] {
        assert_eq!(
            check_environment(&[env(name, "")]),
            Err(ManifestRule::Environment),
            "{name:?}"
        );
    }
}

#[test]
fn enforces_unique_names_and_the_entry_limit() {
    assert_eq!(check_environment(&[]), Ok(()));
    let mut entries: Vec<_> = (0..32)
        .map(|index| env(&format!("KEY_{index}"), "same value"))
        .collect();
    assert_eq!(check_environment(&entries), Ok(()));

    entries.push(env("EXTRA", ""));
    assert_eq!(check_environment(&entries), Err(ManifestRule::Environment));

    assert_eq!(
        check_environment(&[env("KEY", "first"), env("KEY", "second")]),
        Err(ManifestRule::Environment)
    );
}

#[test]
fn enforces_the_value_byte_limit_and_character_rules() {
    let longest = "x".repeat(256);
    for value in ["", " ~'", &longest] {
        assert_eq!(check_environment(&[env("KEY", value)]), Ok(()));
    }

    let too_long = "x".repeat(257);
    for value in ["line\nbreak", "\u{7f}", "é", "a\"b", "a\\b", &too_long] {
        assert_eq!(
            check_environment(&[env("KEY", value)]),
            Err(ManifestRule::Environment),
            "{value:?}"
        );
    }
}

#[test]
fn counts_both_names_and_values_toward_the_aggregate_byte_limit() {
    let value = "x".repeat(253);
    // Each of the 16 name/value pairs contributes 3 + 253 bytes.
    let mut entries: Vec<_> = (0..16)
        .map(|index| env(&format!("K{index:02}"), &value))
        .collect();
    assert_eq!(check_environment(&entries), Ok(()));

    entries[0].value.push('x');
    assert_eq!(check_environment(&entries), Err(ManifestRule::Environment));
}
