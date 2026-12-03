use super::*;
use std::{
    io::{Read, Write},
    os::windows::fs::MetadataExt,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
};

mod qmp_stdio_fixture;

pub(super) fn open_test_epoch() -> (
    crate::vm::selection_epoch::SelectionEpoch,
    crate::vm::selection_epoch::Sample,
) {
    use crate::vm::{
        model::ClockReading,
        qualification_record::Instant2,
        selection_epoch::{Sample, SelectionEpoch},
    };
    let now = std::time::Instant::now();
    let sample = Sample {
        captured: now,
        now: Instant2 {
            utc: 1_800_000_000,
            mono_ms: 3_600_000,
        },
        boot_marker: [7; 32],
        reading: ClockReading {
            utc_ms: 1_800_000_000_000,
            monotonic: now,
        },
    };
    let epoch = SelectionEpoch::open([9; 16], sample, now).unwrap();
    (epoch, sample)
}

pub(super) fn unused_drive_root() -> String {
    let mask = unsafe { GetLogicalDrives() };
    let letter = (0u8..26)
        .rev()
        .find(|bit| (mask & (1u32 << u32::from(*bit))) == 0)
        .map(|bit| (b'A' + bit) as char)
        .expect("at least one unused Windows drive letter");
    format!(r"{letter}:\")
}

pub(super) fn assert_admission_closed() {
    use crate::vm::runtime::{CandidateRuntime, NativeCapability, NativeMutation};
    let profile = crate::config::VmRuntimeProfile::parse(
        &serde_json::to_vec(&serde_json::json!({
            "enabled": true, "owner_sid": "S-1-5-21-1-2-3-1001",
            "supervisor_sid": "S-1-5-21-1-2-3-1002", "bundle": "E:/pinned bundle",
            "volume": "D:/", "state": "D:/test_vms/state",
            "disk_ceiling_bytes": 10_737_418_240_u64, "manifest": "qemu-11.1.3-windows-x64",
        }))
        .unwrap(),
    )
    .unwrap();
    let runtime = CandidateRuntime::new(Some(&profile));
    assert!(matches!(
        runtime.capability(),
        NativeCapability::Unavailable(_)
    ));
    assert!(runtime.dispatch(NativeMutation::Boot, |_| ()).is_err());
}

// These fragments preserve libtest names. The absolute path prevents macro shadowing.
::std::include!("tests/job_fixtures.rs");
::std::include!("tests/lifecycle_and_resume.rs");
::std::include!("tests/custody_and_release.rs");
::std::include!("tests/dispatch_gate.rs");
::std::include!("tests/acl_and_token.rs");
