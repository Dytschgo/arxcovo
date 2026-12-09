//! F-3f first-boot composition, measured on the built `arxd` binary.
//!
//! The in-process journeys (pristine startup, staged qualify, activation, loss, revoke and the
//! second boot) run against the real listener in the library tests
//! (`service/application/tests/local_intake/installed_vm/{staging,delivery,recovery}.rs`).
//! This file checks what only the shipped artifact can show: the native installed composition is
//! linked into the measured binary on native Linux x86-64 (and absent elsewhere), and an
//! unmanaged start, booted twice, refuses before any layout read and leaves no TEST state,
//! actor socket or `/run/arxcovo/installed` tree behind. A real systemd manager, KVM, cgroup v2,
//! the private `/etc/arxcovo` stage and the enrolled storage producers are **unverified on real
//! hardware** here.
#![forbid(unsafe_code)]

use std::{path::Path, process::Stdio, time::Duration};

const NATIVE: bool = cfg!(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
));

/// Markers only the native installed composition carries: its domain separators and its one
/// fail-closed storage refusal.
const COMPOSITION_MARKERS: [&[u8]; 4] = [
    b"arxcovo/linux-test/workspace-mount/v1\0",
    b"arxcovo/linux-test/staged-golden/v1\0",
    b"arxcovo/linux-test/receipt-identities/v1\0",
    b"installed storage custody closed",
];

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn measured_binary_reaches_native_composition() {
    let path = Path::new(env!("CARGO_BIN_EXE_arxd"));
    let len = std::fs::metadata(path).unwrap().len();
    assert!(len > 0 && len < (1 << 30), "binary size {len}");
    let image = std::fs::read(path).unwrap();
    for marker in COMPOSITION_MARKERS {
        assert_eq!(
            contains(&image, marker),
            NATIVE,
            "composition marker {:?} linked={} on native={NATIVE}",
            String::from_utf8_lossy(marker),
            !NATIVE
        );
    }
}

async fn unmanaged_start(cwd: &Path) -> std::process::Output {
    tokio::time::timeout(
        Duration::from_secs(10),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_arxd"))
            .args(["service", "run"])
            .current_dir(cwd)
            .env_remove("INVOCATION_ID")
            .env_remove("NOTIFY_SOCKET")
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("bounded unmanaged start")
    .expect("spawn arxd")
}

fn tree(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn two_unmanaged_boots_refuse_before_layout_and_leave_no_test_state() {
    #[cfg(unix)]
    if rustix::process::geteuid().is_root() {
        // The refusal under test is the unprivileged one; a root runner proves nothing here.
        return;
    }
    let cwd = tempfile::tempdir().unwrap();
    let installed_before = Path::new("/run/arxcovo/installed").exists();
    for boot in 0..2 {
        let output = unmanaged_start(cwd.path()).await;
        assert!(output.stdout.is_empty(), "boot {boot}");
        #[cfg(windows)]
        {
            assert_eq!(output.status.code(), Some(10), "boot {boot}");
            assert_eq!(output.stderr, b"arxd: service-manager-required\n");
        }
        #[cfg(unix)]
        {
            assert_eq!(output.status.code(), Some(4), "boot {boot}");
            assert_eq!(output.stderr, b"arxd: service-permissions\n");
        }
        assert!(
            tree(cwd.path()).is_empty(),
            "boot {boot} wrote {:?}",
            tree(cwd.path())
        );
    }
    assert_eq!(
        Path::new("/run/arxcovo/installed").exists(),
        installed_before,
        "an unmanaged start never lays out the installed actor root"
    );
}
