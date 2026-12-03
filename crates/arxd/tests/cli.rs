#[test]
fn missing_configuration_starts_no_listener() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_arxd"))
        .output()
        .expect("binary starts");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("arxd: transport-frame-or-io")
    );
}

#[tokio::test]
async fn stdio_setup_reports_argument_errors_before_loading_client_config() {
    use std::{process::Stdio, time::Duration};

    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("private client.json");
    let path = missing.to_str().unwrap();
    let usage = "arxd: usage: arxd mcp-stdio --client-config FILE\n";
    for (args, code, diagnostic) in [
        (vec!["mcp-stdio"], 2, usage),
        (vec!["mcp-stdio", "--client-config"], 2, usage),
        (vec!["mcp-stdio", "--client-conf", path], 2, usage),
        (
            vec!["mcp-stdio", "--client-config", path, "extra"],
            2,
            usage,
        ),
        (
            vec!["mcp-stdio", "--client-config", path],
            1,
            "arxd: client-config\n",
        ),
    ] {
        let output = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::process::Command::new(env!("CARGO_BIN_EXE_arxd"))
                .args(&args)
                .stdin(Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("setup error must exit promptly")
        .expect("binary starts");
        assert!(
            output.stdout.is_empty(),
            "diagnostics must not enter MCP stdout"
        );
        assert_eq!(output.status.code(), Some(code));
        assert_eq!(output.stderr, diagnostic.as_bytes());
    }
    assert!(!missing.exists(), "setup errors must not create a config");
}

/// ADR 0086 PR 3: the owner worker refuses anything but its two fixed startup
/// arguments, and with them it refuses a pipe it cannot attribute.
#[test]
fn owner_worker_requires_exact_arguments_and_a_live_pipe() {
    let pipe = r"\\.\pipe\arxcovo-owner-00000000000000000000000000000000";
    let nonce = "0".repeat(64);
    let usage = "arxd: usage: arxd owner-worker --pipe NAME --nonce HEX\n";
    for args in [
        vec!["owner-worker"],
        vec!["owner-worker", "--pipe", pipe],
        vec!["owner-worker", "--nonce", &nonce, "--pipe", pipe],
        vec![
            "owner-worker",
            "--pipe",
            r"\\.\pipe\arxcovo-arxd",
            "--nonce",
            &nonce,
        ],
        vec!["owner-worker", "--pipe", pipe, "--nonce", "short"],
        vec!["owner-worker", "--pipe", pipe, "--nonce", &nonce, "extra"],
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_arxd"))
            .args(&args)
            .output()
            .expect("binary starts");
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert_eq!(String::from_utf8(output.stderr).unwrap(), usage);
    }
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_arxd"))
        .args(["owner-worker", "--pipe", pipe, "--nonce", &nonce])
        .output()
        .expect("binary starts");
    assert!(output.stdout.is_empty());
    // Windows: no such pipe (4). Elsewhere the worker is unsupported (2).
    assert_eq!(
        output.status.code(),
        Some(if cfg!(windows) { 4 } else { 2 })
    );
}

/// Outside Windows x64 the binary only reports `UnsupportedPlatform`, so the
/// refusal is checked where `main` parses arguments.
#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn arx_vm_qualify_refuses_trailing_arguments() {
    let bin = env!("CARGO_BIN_EXE_arx-vm-qualify");
    for args in [
        &["--measure-topology", "a", "b", "c", "extra"][..],
        &["--paused-trial", "a", "b", "extra1", "extra2"][..],
        &["--init-g3-store", "root", "extra"][..],
        &["enrollment", "evidence", "extra"][..],
        &["--full-test", "enrollment", "evidence", "extra"][..],
        &["--full-docker", "enrollment", "evidence", "extra", "extra2"][..],
    ] {
        let output = std::process::Command::new(bin)
            .args(args)
            .output()
            .expect("spawn arx-vm-qualify");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        let stderr = String::from_utf8(output.stderr).expect("utf-8 stderr");
        assert!(stderr.contains("ERR_INPUT"), "{args:?} stderr:\n{stderr}");
    }
}
