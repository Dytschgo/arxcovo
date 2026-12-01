use super::*;

#[test]
#[cfg(windows)]
fn malformed_unicode_drive_prefix_refuses_without_panicking() {
    for path in ["Cé:\\tool.exe", "C中:\\tool.exe", "C🦀:\\tool.exe"] {
        let request: Request = serde_json::from_value(json!({"executable":path})).unwrap();
        assert!(!request.validate());
    }
    let request: Request =
        serde_json::from_value(json!({"executable":"C:\\synthetic\\café.exe"})).unwrap();
    assert!(request.validate());
}
#[test]
fn strict_service_arguments_and_development_boundary() {
    assert!(request().validate());
    #[cfg(windows)]
    let path = r"C:\synthetic\cargo.exe";
    #[cfg(unix)]
    let path = "/synthetic/cargo";
    let good = json!({"executable":path});
    assert!(
        serde_json::from_value::<Request>(good.clone())
            .unwrap()
            .validate()
    );
    assert!(serde_json::from_value::<crate::development::Request>(good).is_err());
    for v in [
        json!({}),
        json!({"tool":"cargo","executable":path}),
        json!({"executable":"relative"}),
        json!({"tool":"cargo","cwd":"../escape"}),
        json!({"tool":"cargo","args":["\u{0}"]}),
        json!({"tool":"cargo","timeout_s":0}),
        json!({"tool":"cargo","output_bytes":8193}),
    ] {
        assert!(!serde_json::from_value::<Request>(v).unwrap().validate());
    }
    for key in [
        "mode",
        "principal",
        "identity",
        "config",
        "executor",
        "environment",
    ] {
        let mut v = json!({"tool":"cargo"});
        v[key] = json!("forbidden");
        assert!(serde_json::from_value::<Request>(v).is_err());
    }
}

#[cfg(windows)]
#[test]
fn unsafe_service_executable_paths_refuse_lexically() {
    for path in [
        r"\\server\share\tool.exe",
        r"\\?\C:\tool.exe",
        r"C:tool.exe",
        r"C:\CON.exe",
        r"C:\aux.txt\tool.exe",
        r"C:\safe\..\tool.exe",
        r"C:\tool.exe:stream",
        "C:\\bad\nname.exe",
    ] {
        assert!(!absolute_executable(path));
    }
}

#[test]
#[cfg(windows)]
fn windows_console_device_names_refuse_lexically() {
    for name in ["CONIN$", "conout$", "CONIN$.other"] {
        assert!(
            !absolute_executable(&format!(r"C:\synthetic\{name}.exe")),
            "{name}"
        );
        assert!(
            !absolute_executable(&format!(r"C:\{name}\tool.exe")),
            "{name}"
        );
    }
}
#[test]
#[cfg(windows)]
fn windows_superscript_port_names_refuse_lexically() {
    for prefix in ["COM", "lpt"] {
        for digit in ['¹', '²', '³'] {
            let name = format!("{prefix}{digit}");
            assert!(
                !absolute_executable(&format!(r"C:\synthetic\{name}.exe")),
                "{name}"
            );
            assert!(
                !absolute_executable(&format!(r"C:\{name}\tool.exe")),
                "{name}"
            );
        }
    }
}
#[test]
#[cfg(windows)]
fn windows_spaced_reserved_bases_refuse_lexically() {
    for name in ["CON ", "AUX  ", "NUL ", "COM1 ", "LPT³ ", "CONOUT$ "] {
        assert!(
            !absolute_executable(&format!(r"C:\synthetic\{name}.exe")),
            "{name}"
        );
    }
}
#[test]
#[cfg(windows)]
fn ordinary_device_like_filenames_remain_lexically_valid() {
    for name in ["CONSOLE", "CONIN$tool", "COM10", "LPT0", "COM¹tool", "café"] {
        assert!(
            absolute_executable(&format!(r"C:\synthetic\{name}.exe")),
            "{name}"
        );
    }
}

#[test]
fn shared_windows_component_rule_preserves_device_controls() {
    for p in [
        "CON", "con.txt", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM1.exe", "lpt9", "COM¹",
        "LPT²", "COM³", "plain.", "plain ", "CON .txt",
    ] {
        assert!(!super::windows_component_safe(p));
    }
    for p in [
        "COM0",
        "LPT0",
        "COM10",
        "COM0.exe",
        "LPT10.txt",
        "console",
        "com1x",
        "ordinary.txt",
    ] {
        assert!(super::windows_component_safe(p));
    }
}
