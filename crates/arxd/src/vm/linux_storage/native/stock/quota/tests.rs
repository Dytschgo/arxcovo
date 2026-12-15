#![forbid(unsafe_code)]

use super::*;
use crate::vm::linux_storage::{
    DirectoryIdentity,
    native::{installed::separate_view, provisioning::mounts::QuotaMount},
};

const WRITER: &str = "95 1 7:4 / /test rw,nodev,nosuid,noexec - ext4 /dev/loop4 rw,grpquota";
const VIEW: &str = "96 1 7:4 / /observer ro,nodev,nosuid,noexec - ext4 /dev/loop4 rw,grpquota";
const CAPS: &str = concat!(
    "NoNewPrivs:\t1\n",
    "CapInh:\t0000000000000000\n",
    "CapPrm:\t0000000000000000\n",
    "CapEff:\t0000000000000000\n",
    "CapBnd:\t0000000000000000\n",
    "CapAmb:\t0000000000000000\n",
);
const LIMITS: QuotaLimits = QuotaLimits {
    bytes: 8 * 1024,
    objects: 9,
};

fn limits() -> GroupQuotaLimits {
    GroupQuotaLimits {
        block_hard: 8,
        block_soft: 0,
        inode_hard: 9,
        inode_soft: 9,
    }
}

#[test]
fn matches_exact_read_only_group_quota_view_even_with_a_writer_alias() {
    let table = format!("{WRITER}\n{VIEW}\n");
    let read = |table: &[u8], id, device| {
        ext4_quota_view(
            table,
            QuotaMount {
                id,
                path: b"/observer",
            },
            device,
        )
    };
    assert!(read(table.as_bytes(), 96, (7, 4)).is_ok());
    for (id, device) in [(95, (7, 4)), (96, (7, 5)), (97, (7, 4))] {
        assert!(read(table.as_bytes(), id, device).is_err());
    }
    for row in [
        VIEW.replace(" ext4 ", " btrfs "),
        VIEW.replace("ro,nodev", "ro,rw,nodev"),
        VIEW.replace(",grpquota", ""),
        VIEW.replace(",grpquota", ",grpquota,noquota"),
        format!("{VIEW}\n{VIEW}"),
        VIEW.replace(" - ", " "),
    ] {
        assert!(read(row.as_bytes(), 96, (7, 4)).is_err(), "{row}");
    }
    let workspace = DirectoryIdentity {
        mount: 100,
        device: (7, 4),
        inode: 2,
    };
    let view = DirectoryIdentity {
        mount: 101,
        ..workspace
    };
    assert!(separate_view(view, workspace));
    assert!(!separate_view(workspace, workspace));
    assert!(!separate_view(
        DirectoryIdentity { inode: 3, ..view },
        workspace
    ));
}

#[test]
fn refuses_until_the_exact_claim_group_is_confined_without_capabilities() {
    let status = format!("{CAPS}Groups:\t5001\n");
    assert!(observer_status(&status, 5001));
    for changed in [
        status.replace("5001", "5002"),
        status.replace("5001", "5001 5002"),
        status.replace("5001", ""),
        status.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
        format!("{status}Groups:\t5001\n"),
    ] {
        assert!(!observer_status(&changed, 5001));
    }
    for field in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        let empty = format!("{field}:\t0000000000000000\n");
        assert!(!observer_status(&status.replace(&empty, ""), 5001));
        assert!(!observer_status(
            &status.replace(&empty, &format!("{field}:\t0000000000200000\n")),
            5001
        ));
    }
}

#[test]
fn requires_enforcing_state_and_exact_checked_hard_limits() {
    assert_eq!(
        enforcing_limits(Ok(true), || Ok(limits()), LIMITS).ok(),
        Some(LIMITS)
    );
    for state in [
        Ok(false),
        Err(std::io::Error::from_raw_os_error(libc::EPERM)),
    ] {
        assert!(enforcing_limits(state, || panic!("state has to qualify first"), LIMITS).is_err());
    }
    assert!(
        enforcing_limits(
            Ok(true),
            || Err(std::io::Error::from_raw_os_error(libc::EPERM)),
            LIMITS
        )
        .is_err()
    );
    for changed in [
        GroupQuotaLimits {
            block_hard: 7,
            ..limits()
        },
        GroupQuotaLimits {
            block_hard: u64::MAX,
            ..limits()
        },
        GroupQuotaLimits {
            block_soft: 7,
            ..limits()
        },
        GroupQuotaLimits {
            inode_hard: 8,
            ..limits()
        },
        GroupQuotaLimits {
            inode_soft: 8,
            ..limits()
        },
    ] {
        assert!(enforcing_limits(Ok(true), || Ok(changed), LIMITS).is_err());
    }
}
