#![forbid(unsafe_code)]

use super::*;
use crate::service::config::{Account, Resolver, tests::fixture};
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
};

struct NoActiveLookup;
impl Resolver for NoActiveLookup {
    fn account(&self, _: &str) -> Result<Account, Error> {
        panic!("inventory startup should not look up Linux identities")
    }
    fn workspace_safe(&self, _: &str) -> Result<bool, Error> {
        panic!("inventory startup should not open a workspace")
    }
}

fn config() -> Vec<u8> {
    let mut wire = fixture();
    wire.as_object_mut().unwrap().remove("build_account");
    wire["client"]["identity"] = "1000".into();
    wire["owner"] = serde_json::json!({
        "identity":"1000","linux_account":{"login":"owner","primary_gid":1002}
    });
    serde_json::to_vec(&wire).unwrap()
}

struct Pair {
    _root: tempfile::TempDir,
    parent: File,
    dir: PathBuf,
}

impl Pair {
    fn new() -> Self {
        // tmpfs is on the production filesystem allowlist, including under
        // containerized Linux test runners whose /tmp is an overlay.
        let root = tempfile::tempdir_in("/dev/shm").unwrap();
        let dir = root.path().join("arxcovo");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let parent = File::open(&dir).unwrap();
        write(&dir.join("arxd.json"), &config());
        Self {
            _root: root,
            parent,
            dir,
        }
    }

    fn read(&self) -> Result<(ServiceConfig, Option<ValidatedLinuxTestVmEnrollment>), Error> {
        read_pair(
            &self.parent,
            fixture_protection,
            || Ok(()),
            |inventory, selection| {
                parse_pair(
                    &Layout::for_test(Platform::Linux),
                    &NoActiveLookup,
                    inventory,
                    selection,
                )
            },
        )
    }
}

fn write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn fixture_protection(file: &File) -> Result<(), Error> {
    // Use real mode and ACL checks with the fixture writer's credentials.
    let super::super::Protection::Unix { uid, gid, mode } = os::protection(file)? else {
        return Err(Error::Permissions);
    };
    if (uid, gid, mode)
        != (
            crate::unix_ffi::effective_uid(),
            crate::unix_ffi::effective_gid(),
            0o600,
        )
    {
        return Err(Error::Permissions);
    }
    Ok(())
}

#[test]
fn absent_and_disabled_never_enter_active_validation() {
    let pair = Pair::new();
    assert!(pair.read().unwrap().1.is_none());
    let path = pair.dir.join("linux-test-vm.json");
    for bytes in [
        b"{}".as_slice(),
        br#"{"enabled":false,"test_root":"not an absolute path","golden_path":"also not absolute"}"#,
    ] {
        write(&path, bytes);
        assert!(pair.read().unwrap().1.is_none());
    }
    assert!(!pair.dir.join("activity.sqlite3").exists());
    assert!(!pair.dir.join("linux-test").exists());
}

#[test]
fn selection_checks_its_full_wire_and_reads_an_overflow_byte() {
    let pair = Pair::new();
    let path = pair.dir.join("linux-test-vm.json");
    let mut exact = b"{}".to_vec();
    exact.resize(16_384, b' ');
    write(&path, &exact);
    assert!(pair.read().unwrap().1.is_none());
    exact.push(b' ');
    write(&path, &exact);
    assert_eq!(pair.read().err(), Some(Error::Config));
    // Enlarge an already pinned empty inode. Its initial length cannot
    // substitute for reading to the overflow byte from the held descriptor.
    write(&path, b"");
    let mut leaf = Leaf::open(&pair.parent, SELECTION).unwrap().unwrap();
    write(&path, &exact);
    assert_eq!(leaf.initial.st_size, 0);
    assert_eq!(leaf.read(&fixture_protection), Err(Error::Config));
    for invalid in [
        br#"{"owner_uid":1,"owner_uid":2}"#.as_slice(),
        br#"{"unknown":false}"#,
        br#"{"enabled":false,"client_primary_gid":"1"}"#,
        br#"{"enabled":false,"allow_publishing":true}"#,
        b"{}null",
        b"[]",
    ] {
        write(&path, invalid);
        assert_eq!(pair.read().err(), Some(Error::Config));
    }
}

#[test]
fn special_files_and_untrusted_protection_fail_closed() {
    use rustix::fs::{FileType, Mode, XattrFlags, fsetxattr, mknodat};
    let pair = Pair::new();
    let path = pair.dir.join("linux-test-vm.json");
    symlink("missing-input", &path).unwrap();
    assert_eq!(pair.read().err(), Some(Error::Layout));
    fs::remove_file(&path).unwrap();
    mknodat(
        &pair.parent,
        "linux-test-vm.json",
        FileType::Fifo,
        Mode::RUSR,
        0,
    )
    .unwrap();
    assert_eq!(pair.read().err(), Some(Error::Layout));
    fs::remove_file(&path).unwrap();
    let other = pair.dir.join("another-file");
    write(&other, b"{}");
    fs::hard_link(&other, &path).unwrap();
    assert_eq!(pair.read().err(), Some(Error::Layout));
    fs::remove_file(&path).unwrap();
    write(&path, b"{}");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(pair.read().err(), Some(Error::Permissions));
    write(&path, b"{}");
    let file = File::open(&path).unwrap();
    if crate::unix_ffi::effective_uid() == 0 {
        crate::unix_ffi::fchown(file.as_fd(), 65534, 65534).unwrap();
    }
    assert_eq!(protect(&file, Policy::PrivateFile), Err(Error::Permissions));

    // An extended ACL can name an extra user even with a zero group mask.
    let acl_file = pair.dir.join("with-acl");
    write(&acl_file, b"{}");
    let acl_file = File::open(acl_file).unwrap();
    let mut acl = 2u32.to_le_bytes().to_vec();
    for (tag, permission, id) in [
        (1u16, 6u16, u32::MAX),
        (2, 4, 4242),
        (4, 0, u32::MAX),
        (16, 0, u32::MAX),
        (32, 0, u32::MAX),
    ] {
        acl.extend(tag.to_le_bytes());
        acl.extend(permission.to_le_bytes());
        acl.extend(id.to_le_bytes());
    }
    fsetxattr(
        &acl_file,
        "system.posix_acl_access",
        &acl,
        XattrFlags::empty(),
    )
    .unwrap();
    assert_eq!(fixture_protection(&acl_file), Err(Error::Permissions));
}

#[test]
fn rejects_swapped_parent_leaf_and_late_creation_under_the_pins() {
    for (replace_parent, replace_leaf) in [(true, false), (false, true), (false, false)] {
        let pair = Pair::new();
        let parent = File::open(pair.dir.parent().unwrap()).unwrap();
        let path = pair.dir.join("linux-test-vm.json");
        if replace_leaf {
            write(&path, b"{}");
        }
        let loaded = read_pair(
            &pair.parent,
            fixture_protection,
            || verify_child(&parent, &pair.parent, c"arxcovo"),
            |_, _| {
                if replace_parent {
                    fs::rename(&pair.dir, pair.dir.with_file_name("retired")).unwrap();
                    fs::create_dir(&pair.dir).unwrap();
                } else {
                    if replace_leaf {
                        fs::rename(&path, path.with_extension("old")).unwrap();
                    }
                    write(&path, b"{}");
                }
                Ok(())
            },
        );
        assert_eq!(loaded, Err(Error::Layout));
    }
}

#[test]
fn refuses_an_in_progress_owner_publication_before_reading() {
    let pair = Pair::new();
    let writer = File::open(&pair.dir).unwrap();
    flock(writer.as_fd(), libc::LOCK_EX | libc::LOCK_NB).unwrap();
    assert_eq!(pair.read().err(), Some(Error::Layout));
}
