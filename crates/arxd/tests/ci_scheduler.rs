//! `arxd ci` as a program: arguments, exit statuses, and a plan that reads no
//! client file.
use std::process::{Command, Output};

fn arxd(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_arxd"))
        .args(args)
        .output()
        .expect("binary starts")
}

#[test]
fn wrong_arguments_are_a_usage_error() {
    for args in [
        vec!["ci"],
        vec!["ci", "plan"],
        vec!["ci", "run", "--config"],
        vec!["ci", "start", "--config", "x"],
        vec!["ci", "run", "--file", "x"],
        vec!["ci", "run", "--config", "x", "extra"],
    ] {
        let output = arxd(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty());
        assert_eq!(
            String::from_utf8(output.stderr).unwrap(),
            "arxd: usage: arxd ci plan --config FILE | arxd ci run --config FILE\n"
        );
    }
}

#[test]
fn a_missing_or_relative_file_is_refused_without_repeating_its_path() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("private-name.json");
    for path in [missing.to_str().unwrap(), "private-name.json"] {
        for verb in ["plan", "run"] {
            let output = arxd(&["ci", verb, "--config", path]);
            assert_eq!(output.status.code(), Some(3));
            assert!(output.stdout.is_empty());
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert!(stderr.starts_with("arxd: ci: the pipeline file must be"));
            assert!(!stderr.contains("private-name"));
        }
    }
}

/// Unix can make a private file without the ACL helpers of the unit tests.
#[cfg(unix)]
#[test]
fn a_private_file_is_planned_without_its_client_files_and_a_shared_one_is_refused() {
    use std::{
        fs::{Permissions, set_permissions, write},
        os::unix::fs::PermissionsExt,
    };
    // macOS has its temporary directory behind a link.
    let root = std::env::temp_dir().canonicalize().unwrap();
    let dir = tempfile::tempdir_in(root).unwrap();
    set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
    let file = dir.path().join("pipeline.json");
    let path = file.to_str().unwrap();
    let pipeline = serde_json::json!({
        "version": 1,
        "targets": [{"name": "pc", "client_config": "/nonexistent/private.json",
            "runs_on": "local_host"}],
        "jobs": [{"name": "build", "targets": ["pc"],
            "run": {"command": {"tool": "cargo", "args": ["check"]}}}],
    });
    write(&file, pipeline.to_string()).unwrap();
    set_permissions(&file, Permissions::from_mode(0o600)).unwrap();

    let output = arxd(&["ci", "plan", "--config", path]);
    assert_eq!(output.status.code(), Some(0));
    let plan: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(plan["jobs"][0]["job"], "build");
    assert!(!plan.to_string().contains("nonexistent"));

    // The run finds out that the client file is not there.
    let output = arxd(&["ci", "run", "--config", path]);
    assert_eq!(output.status.code(), Some(1));
    let summary: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["jobs"][0]["outcome"], "refused");
    assert_eq!(summary["jobs"][0]["reason"], "no_connection");

    write(&file, "{\"version\": 1, \"version\": 1}").unwrap();
    let output = arxd(&["ci", "plan", "--config", path]);
    assert_eq!(output.status.code(), Some(3));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.starts_with("arxd: ci: pipeline refused: "));

    write(&file, pipeline.to_string()).unwrap();
    set_permissions(&file, Permissions::from_mode(0o644)).unwrap();
    let output = arxd(&["ci", "plan", "--config", path]);
    assert_eq!(output.status.code(), Some(3));
}
