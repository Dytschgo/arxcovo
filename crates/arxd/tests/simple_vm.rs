//! The command-line half of the simple VM mode switch (ADR 0105).
#![cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]

use std::process::Command;

fn arxd(args: &[&str]) -> (Option<i32>, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_arxd"))
        .args(args)
        .output()
        .unwrap();
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn simple_vm_mode_starts_only_from_its_exact_command_line() {
    let usage = "arxd: usage: arxd --simple-vm-mode --config FILE\n";
    for args in [
        &["--simple-vm-mode"][..],
        &["--simple-vm-mode", "--config"],
        &["--simple-vm-mode", "FILE", "--config"],
        &["--simple-vm-mode", "--config", "FILE", "more"],
    ] {
        assert_eq!(arxd(args), (Some(2), usage.into()), "{args:?}");
    }
    // Anywhere else the flag is an invalid argument of the ordinary start.
    for args in [
        &["--config", "/nonexistent", "--simple-vm-mode"][..],
        &["--config", "--simple-vm-mode"],
    ] {
        let (code, stderr) = arxd(args);
        assert!(
            code != Some(0) && !stderr.contains("SIMPLE"),
            "{args:?} {stderr}"
        );
    }
    let (code, stderr) = arxd(&["--simple-vm-mode", "--config", "/nonexistent"]);
    assert_eq!(code, Some(1));
    assert!(stderr.starts_with("arxd: simple VM mode: "), "{stderr}");
}
