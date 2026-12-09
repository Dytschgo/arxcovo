#![forbid(unsafe_code)]

use super::*;
use crate::service::{
    config::{Account, Resolver, tests::FakeResolver},
    linux_test_vm_enrollment::tests::owner_config,
};
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
};

#[derive(Default)]
struct Lookups {
    account: Cell<usize>,
    workspace: Cell<usize>,
}

impl Resolver for Lookups {
    fn account(&self, login: &str) -> Result<Account, Error> {
        self.account.set(self.account.get() + 1);
        assert_eq!(login, "owner");
        FakeResolver::default().account(login)
    }

    fn workspace_safe(&self, _: &str) -> Result<bool, Error> {
        self.workspace.set(self.workspace.get() + 1);
        Err(Error::Workspace)
    }
}

pub(in crate::service) struct ConfigFixture {
    _root: tempfile::TempDir,
    pub(in crate::service) layout: Layout,
    pub(super) root: File,
    pub(super) parent: File,
    pub(super) dir: PathBuf,
}

impl ConfigFixture {
    pub(in crate::service) fn new() -> Self {
        // tmpfs is on the production filesystem allowlist, including under
        // containerized Linux test runners whose /tmp is an overlay.
        let root = tempfile::tempdir_in("/dev/shm").unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let layout = Layout::linux_test_fixture(root.path());
        let dir = layout.config().parent().unwrap().to_path_buf();
        for path in [&*dir, layout.state()] {
            fs::create_dir(path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut wire = owner_config();
        wire["agents"][0]["token_sha256"] = hex::encode(Sha256::digest([b'a'; 64])).into();
        write(layout.config(), &serde_json::to_vec(&wire).unwrap());
        Self {
            root: File::open(root.path()).unwrap(),
            parent: File::open(&dir).unwrap(),
            _root: root,
            layout,
            dir,
        }
    }

    pub(in crate::service) fn write_selection(&self, bytes: &[u8]) {
        write(&self.dir.join("linux-test-vm.json"), bytes);
    }

    pub(in crate::service) fn read(
        &self,
    ) -> Result<(ServiceConfig, Option<ValidatedLinuxTestVmEnrollment>), Error> {
        self.read_with(&Lookups::default())
    }

    fn read_with(
        &self,
        lookups: &Lookups,
    ) -> Result<(ServiceConfig, Option<ValidatedLinuxTestVmEnrollment>), Error> {
        read_pair(
            &self.parent,
            fixture_protection,
            || verify_child(&self.root, &self.parent, c"arxcovo"),
            |inventory, selection| parse_pair(&self.layout, lookups, inventory, selection),
        )
    }

    fn assert_inventory_only(&self) {
        let lookups = Lookups::default();
        assert!(self.read_with(&lookups).unwrap().1.is_none());
        let extra = lookups
            .account
            .get()
            .checked_sub(1)
            .expect("inventory must validate the bound owner");
        assert_eq!(extra, 0, "unexpected TEST preflight owner lookup");
        assert_eq!(lookups.workspace.get(), 0, "unexpected workspace lookup");
    }
}

pub(super) fn write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

pub(super) fn fixture_protection(file: &File) -> Result<(), Error> {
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
    let pair = ConfigFixture::new();
    pair.assert_inventory_only();
    let path = pair.dir.join("linux-test-vm.json");
    for bytes in [
        b"{}".as_slice(),
        br#"{"enabled":false,"test_root":"not an absolute path","golden_path":"also not absolute"}"#,
    ] {
        write(&path, bytes);
        pair.assert_inventory_only();
    }
    assert!(!pair.dir.join("activity.sqlite3").exists());
    assert!(!pair.dir.join("linux-test").exists());
}

#[test]
fn selection_checks_its_full_wire_and_reads_an_overflow_byte() {
    let pair = ConfigFixture::new();
    let path = pair.dir.join("linux-test-vm.json");
    let mut exact = b"{}".to_vec();
    exact.resize(16_384, b' ');
    write(&path, &exact);
    pair.assert_inventory_only();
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
    let pair = ConfigFixture::new();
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
        let pair = ConfigFixture::new();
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
    let pair = ConfigFixture::new();
    let writer = File::open(&pair.dir).unwrap();
    flock(writer.as_fd(), libc::LOCK_EX | libc::LOCK_NB).unwrap();
    assert_eq!(pair.read().err(), Some(Error::Layout));
}

#[test]
fn public_reader_pins_the_parent_and_never_follows_a_symlink_or_swapped_leaf() {
    let pair = ConfigFixture::new();
    let verify = || verify_child(&pair.root, &pair.parent, c"arxcovo");
    let held = fstat(pair.parent.as_fd()).unwrap();
    let absent = read_public_at(&pair.parent, fixture_protection, verify).unwrap();
    assert_eq!(absent.parent, (held.st_dev, held.st_ino));
    assert!(absent.file.is_none(), "absence is proven, not assumed");

    pair.write_selection(b"{\"enabled\":false}");
    let seen = read_public_at(&pair.parent, fixture_protection, verify)
        .unwrap()
        .file
        .unwrap();
    assert_eq!(seen.bytes, b"{\"enabled\":false}");
    assert_eq!(
        (seen.mode, seen.uid, seen.gid),
        (
            0o600,
            crate::unix_ffi::effective_uid(),
            crate::unix_ffi::effective_gid()
        )
    );

    // A symlink at the leaf is refused even when it names identical bytes.
    let path = pair.dir.join("linux-test-vm.json");
    let target = pair.dir.join("elsewhere.json");
    fs::rename(&path, &target).unwrap();
    symlink(&target, &path).unwrap();
    let linked = read_public_at(&pair.parent, fixture_protection, verify);
    assert_eq!(linked.err(), Some(Error::Layout));

    // Swapping the opened leaf for a symlink mid-read refuses at the post-read verification.
    fs::remove_file(&path).unwrap();
    write(&path, b"{\"enabled\":false}");
    let swap = |file: &File| {
        fixture_protection(file)?;
        if fs::symlink_metadata(&path).unwrap().file_type().is_file() {
            fs::rename(&path, path.with_extension("old")).unwrap();
            symlink(&target, &path).unwrap();
        }
        Ok(())
    };
    let swapped = read_public_at(&pair.parent, swap, verify);
    assert_eq!(swapped.err(), Some(Error::Layout));
}
