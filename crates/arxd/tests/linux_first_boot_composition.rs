//! F-3f checks on the built `arxd` binary. These are artifact checks, not journeys.
//!
//! The one genuine two-boot journey of the same clone (staging, qualify with v2 provenance,
//! tracked activation, Boot 1 and Boot 2, charged cleanup, signed revoke, closed surface) runs
//! against the real listener in the library tests
//! (`service/application/tests/local_intake/installed_vm/delivery.rs`,
//! `staged_two_boot_journey_of_one_clone_through_signed_revoke`), over fixture effects.
//!
//! This file checks only what the shipped artifact can show:
//! - a linkage scan: the native installed composition's markers are present in the binary on
//!   native Linux x86-64 and absent elsewhere. Linked is not exercised.
//! - two unmanaged process starts (not VM boots) each refuse before any layout read and leave no
//!   TEST state or `/run/arxcovo/installed` tree behind.
//!
//! Composition under a real systemd manager, KVM, cgroup v2, the private `/etc/arxcovo` stage,
//! the enrolled storage producers and real VM boots are **unverified on real hardware**.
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

/// Linkage scan only; native composition at runtime is **unverified on real hardware**.
#[test]
fn native_composition_markers_are_linked_only_into_the_native_linux_binary() {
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
            .args(cfg!(target_os = "linux").then_some("--unit-abi=d2-1"))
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

/// Two refused process starts, not two VM boots; real boots are **unverified on real hardware**.
#[tokio::test]
async fn two_unmanaged_process_starts_refuse_before_layout_and_leave_no_test_state() {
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
