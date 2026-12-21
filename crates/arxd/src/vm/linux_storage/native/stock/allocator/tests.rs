#![forbid(unsafe_code)]

use super::*;
use crate::vm::{linux_storage::DirectoryIdentity, runtime::FRESHNESS};
use std::cell::{Cell, RefCell};
use std::time::Duration;

const MIB: u64 = 1 << 20;
const PIN: AllocatorPin = AllocatorPin {
    directory: DirectoryIdentity {
        mount: 1,
        device: (0, 9),
        inode: 256,
    },
    fsid: [0xab; 16],
    profile: 32,
};

const ARCH: Option<&str> = Some("6.18.3-arch1-1");

fn spaces(target: u64) -> Vec<BtrfsSpaceInfo> {
    vec![
        BtrfsSpaceInfo {
            flags: 4 | PIN.profile,
            total_bytes: 2 << 30,
            used_bytes: 128 * MIB,
        },
        BtrfsSpaceInfo {
            flags: 1 << 49,
            total_bytes: target,
            used_bytes: 0,
        },
    ]
}

#[test]
fn recognizes_only_the_exact_supported_exclusive_states() {
    for (value, expected) in [
        (b"none\n".as_slice(), Balance::Idle),
        (b"none", Balance::Idle),
        (b"balance\n", Balance::Active),
        (b"balance paused\n", Balance::Paused),
    ] {
        assert!(balance(ARCH, || Ok(value.to_vec())) == expected);
    }
    for value in [
        b"".as_slice(),
        b"unknown",
        b"UNKNOWN\n",
        b"device add",
        b"device remove",
        b"device replace",
        b"resize",
        b"swap activate",
        b"convert",
        b" none",
        b"none ",
        b"none\r\n",
        b"none\n\n",
        b"none\0",
        b"\xff",
        &[b'n'; 64],
    ] {
        assert!(
            balance(ARCH, || Ok(value.to_vec())) == Balance::Unknown,
            "{value:?}"
        );
    }
    for errno in [
        libc::ENOENT,
        libc::EACCES,
        libc::ELOOP,
        libc::EIO,
        libc::EXDEV,
    ] {
        assert!(balance(ARCH, || Err(io::Error::from_raw_os_error(errno))) == Balance::Unknown);
    }
}

#[test]
fn allocator_pin_rejects_outer_replacement_and_fsid_mismatch() {
    assert_eq!(verify_pin(PIN, PIN.directory, || Ok(PIN.fsid)), Ok(()));
    let wrong = DirectoryIdentity {
        mount: PIN.directory.mount + 1,
        ..PIN.directory
    };
    assert_eq!(
        verify_pin(PIN, wrong, || panic!(
            "wrong directory must refuse before FS_INFO"
        )),
        Err(UNKNOWN)
    );
    assert_eq!(verify_pin(PIN, PIN.directory, || Ok([0; 16])), Err(UNKNOWN));
    assert_eq!(
        verify_pin(PIN, PIN.directory, || Err(io::Error::from_raw_os_error(
            libc::EIO
        ))),
        Err(UNKNOWN)
    );
}

#[test]
#[ignore = "requires a pre-enrolled R5(b) sysfs bind-mount fixture in an isolated Linux namespace"]
fn bind_mounted_idle_leaf_is_unknown_through_the_stock_kernel_status() {
    use rustix::fs::{self, Mode, OFlags};

    // Sentinel supplies an outer Btrfs directory in its disposable mount
    // namespace. That FSID's exclusive_operation is already a bind mount of
    // another sysfs mount's idle attribute. This test changes no mounts.
    let fixture = std::env::var_os("ARX_R5B_OUTER_DIR").expect("pre-enrolled Btrfs fixture");
    let outer = fs::open(
        std::path::Path::new(&fixture),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    let pin = AllocatorPin {
        directory: directory_identity(outer.as_fd()).unwrap(),
        fsid: storage::btrfs_identity(outer.as_fd()).unwrap().fsid,
        profile: PIN.profile,
    };
    let issuer = StockAllocatorIssuer::new(outer.as_fd(), MIN_STAGED_MARGIN).unwrap();
    let permit = issuer.hold(pin).unwrap();
    let uts = rustix::system::uname();
    let release = uts.release().to_str().unwrap();
    assert!(release_version(release).unwrap() >= MIN_EXCLOP_KERNEL);
    let btrfs = storage::sysfs_directory(issuer.sysfs.as_fd(), c"fs/btrfs").unwrap();
    let directory = storage::sysfs_directory(btrfs.as_fd(), &fsid_name(pin.fsid)).unwrap();
    let source = fs::openat(
        &directory,
        c"exclusive_operation",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    let mount_id = |fd| {
        let stat = storage::statx(fd, libc::STATX_MNT_ID_UNIQUE).unwrap();
        assert_ne!(stat.stx_mask & libc::STATX_MNT_ID_UNIQUE, 0);
        assert_ne!(stat.stx_mnt_id, 0);
        assert_eq!(storage::filesystem_type(fd).unwrap(), libc::SYSFS_MAGIC);
        stat.stx_mnt_id
    };
    assert_ne!(mount_id(directory.as_fd()), mount_id(source.as_fd()));
    let mut buffer = [0; 64];
    let count = rustix::io::read(&source, &mut buffer[..]).unwrap();
    assert_eq!(&buffer[..count], b"none\n");
    assert_eq!(
        storage::btrfs_exclusive_operation(directory.as_fd())
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EXDEV),
    );
    assert!(permit.status().unwrap() == (pin, Balance::Unknown));
}

#[test]
fn requires_the_first_mainline_release_with_paused_status() {
    for release in [
        None,
        Some("5.17.99"),
        Some("5.18.0-rc1"),
        Some("5.18"),
        Some("5.18.b"),
        Some("5.18.+0"),
        Some("5.18.0-"),
        Some("5.18.0-arch 1"),
        Some("4294967296.18.0"),
        Some("6.18.0+"),
        Some("6.18.0+rc1"),
        Some("6.18.0-rc1+deb13"),
        Some("6.18.15+deb13 amd64"),
        Some("6.18+deb13-amd64"),
    ] {
        assert!(balance(release, || panic!("must refuse before sysfs read")) == Balance::Unknown);
    }
    assert!(balance(Some("5.18.0"), || Ok(b"none\n".to_vec())) == Balance::Idle);
    // Arch and Debian distribution kernels carry their suffix after '-' or '+'.
    for (release, version) in [
        ("6.18.15+deb13-amd64", (6, 18, 15)),
        ("6.18.0-arch1-1", (6, 18, 0)),
        ("6.18.0-1-amd64", (6, 18, 0)),
    ] {
        assert_eq!(release_version(release), Some(version), "{release}");
        assert!(balance(Some(release), || Ok(b"none\n".to_vec())) == Balance::Idle);
    }
    assert_eq!(
        fsid_name(PIN.fsid).to_bytes(),
        b"abababab-abab-abab-abab-abababababab"
    );
}

#[test]
fn observes_the_ioctl_between_counter_passes_and_takes_independent_maxima() {
    let log = RefCell::new(Vec::new());
    let counter_passes = Cell::new(0);
    let mut info = spaces(128 * MIB);
    info[1].used_bytes = 1024;
    let sample = sample(
        PIN,
        MIN_STAGED_MARGIN,
        Instant::now(),
        || {
            log.borrow_mut().push("status");
            Ok(Balance::Idle)
        },
        || {
            log.borrow_mut().push("counters");
            let pass = counter_passes.get();
            counter_passes.set(pass + 1);
            Ok([[7, 1, 5, 2, 128 * MIB], [2, 8, 1, 9, 127 * MIB]][pass])
        },
        || {
            log.borrow_mut().push("SPACE_INFO");
            Ok(info.clone())
        },
    )
    .unwrap();
    assert_eq!(
        *log.borrow(),
        ["status", "counters", "SPACE_INFO", "counters", "status"]
    );
    assert_eq!(sample.total, info[0].total_bytes);
    assert_eq!(sample.used, info[0].used_bytes);
    assert_eq!(
        (
            sample.reserved,
            sample.pinned,
            sample.read_only,
            sample.zone_unusable
        ),
        (7, 8, 5, 9)
    );
    assert_eq!(sample.may_use, 128 * MIB);
    assert_eq!(sample.global_target, info[1].total_bytes);
    assert_eq!(
        sample.global_funded,
        info[1].total_bytes - info[1].used_bytes
    );
    assert_eq!(sample.ungranted_demand, MIN_METADATA_MARGIN);
}

#[test]
fn refuses_a_nonidle_or_unreadable_status_at_either_bracket() {
    for state in [
        Ok(Balance::Active),
        Ok(Balance::Paused),
        Ok(Balance::Unknown),
        Err(UNKNOWN),
    ] {
        for bad in [0, 1] {
            let mut index = 0;
            let answer = sample(
                PIN,
                MIN_STAGED_MARGIN,
                Instant::now(),
                || {
                    let current = index;
                    index += 1;
                    if current == bad {
                        state
                    } else {
                        Ok(Balance::Idle)
                    }
                },
                || Ok([0; 5]),
                || Ok(spaces(0)),
            );
            assert!(answer.is_err());
            assert_eq!(index, bad + 1);
        }
    }
}

#[test]
fn refuses_bad_counters_space_info_elapsed_time_and_impossible_reserves() {
    assert_eq!(counter(Ok(b"47\n".to_vec())), Ok(47));
    for invalid in [
        b"".as_slice(),
        b"-1",
        b" 1",
        b"19\n\n",
        b"18446744073709551616",
        b"\xff",
    ] {
        assert!(counter(Ok(invalid.to_vec())).is_err());
    }
    for errno in [libc::ENOENT, libc::EXDEV, libc::ELOOP, libc::EIO] {
        assert!(counter(Err(io::Error::from_raw_os_error(errno))).is_err());
    }
    let read = |info, counter_pass, age| {
        sample(
            PIN,
            MIN_STAGED_MARGIN,
            Instant::now().checked_sub(age).unwrap(),
            || Ok(Balance::Idle),
            || counter_pass,
            || info,
        )
    };
    let valid = spaces(0);
    let mut profile = valid.clone();
    profile[0].flags = 4 | 16;
    let mut underflow = valid.clone();
    underflow[1].used_bytes = 1;
    let mut dual = valid.clone();
    dual.push(valid[0]);
    for info in [
        Err(UNKNOWN),
        Ok(Vec::new()),
        Ok(profile),
        Ok(underflow),
        Ok(dual),
        Ok(spaces(u64::MAX)),
    ] {
        assert!(read(info, Ok([0; 5]), Duration::ZERO).is_err());
    }
    for invalid_pass in [0, 1] {
        let mut pass = 0;
        assert!(
            sample(
                PIN,
                MIN_STAGED_MARGIN,
                Instant::now(),
                || Ok(Balance::Idle),
                || {
                    let prior = pass;
                    pass += 1;
                    if prior == invalid_pass {
                        Err(UNKNOWN)
                    } else {
                        Ok([0; 5])
                    }
                },
                || Ok(valid.clone()),
            )
            .is_err()
        );
    }
    assert!(
        read(
            Ok(valid.clone()),
            Ok([0; 5]),
            FRESHNESS + Duration::from_millis(1)
        )
        .is_err()
    );
    assert!(read(Ok(valid), Ok([u64::MAX; 5]), Duration::ZERO).is_err());
    assert!(read(Ok(spaces(MIB)), Ok([0; 5]), Duration::ZERO).is_err());
}

#[test]
fn the_largest_margin_controls_remaining_headroom_and_refusal() {
    for (staged, target, margin) in [
        (64 * MIB, 16 * MIB, 256 * MIB),
        (436 * MIB, 16 * MIB, 436 * MIB),
        (64 * MIB, 210 * MIB, 420 * MIB),
    ] {
        let produce = |extra| {
            sample(
                PIN,
                staged,
                Instant::now(),
                || Ok(Balance::Idle),
                || Ok([extra, 0, 0, 0, target]),
                || Ok(spaces(target)),
            )
        };
        let exact = produce(0).unwrap();
        assert_eq!(exact.ungranted_demand, margin);
        let remain = exact.total - exact.used - target - margin;
        assert_eq!(allocator_headroom(&exact, remain), Some(0));
        assert_eq!(allocator_headroom(&exact, remain + 1), None);
        assert!(produce(remain).is_ok());
        assert!(produce(remain + 1).is_err());
    }
}

#[test]
fn idle_leaf_across_a_mount_boundary_is_unknown() {
    use rustix::fs::{OFlags, ResolveFlags};
    // Model the other sysfs mount with a genuine, otherwise idle attribute.
    // Only the resolve policy separates it from an ordinary idle leaf.
    let foreign = |flags: OFlags, resolve: ResolveFlags| {
        assert!(flags.contains(OFlags::CLOEXEC | OFlags::NOFOLLOW));
        if resolve.contains(ResolveFlags::NO_XDEV) {
            Err(io::Error::from_raw_os_error(libc::EXDEV))
        } else {
            Ok(b"none\n".to_vec())
        }
    };
    assert!(
        balance(ARCH, || foreign(
            OFlags::CLOEXEC | OFlags::NOFOLLOW,
            ResolveFlags::BENEATH
        )) == Balance::Idle
    );
    assert!(balance(ARCH, || storage::confined_open(OFlags::empty(), foreign)) == Balance::Unknown);
}
