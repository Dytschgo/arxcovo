use super::*;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::PathBuf,
    rc::Rc,
};

/// Filesystem fixture with a pinned private root. Only the fixture comparison
/// omits root ownership. The fixed resolver constructor always uses FixedAccounts.
#[derive(Clone)]
pub(in crate::service) struct AccountFixture(Rc<(File, tempfile::TempDir)>);

impl AccountFixture {
    pub(in crate::service) fn new(passwd: &[u8], group: &[u8]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path().join("etc");
        fs::create_dir(&etc).unwrap();
        fs::write(etc.join("passwd"), passwd).unwrap();
        fs::write(etc.join("group"), group).unwrap();
        use rustix::fs::{Mode, OFlags, open};
        let root = open(
            dir.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        Self(Rc::new((root.into(), dir)))
    }

    pub(in crate::service) fn path(&self, which: Database) -> PathBuf {
        let name = which.path().strip_prefix('/').unwrap();
        self.0.1.path().join(name)
    }

    pub(in crate::service) fn replace(&self, which: Database, bytes: &[u8]) {
        let name = self.path(which);
        let replacement = name.with_extension("replacement");
        fs::write(&replacement, bytes).unwrap();
        fs::rename(replacement, name).unwrap();
    }
}

impl Origin for AccountFixture {
    fn walk(&self, which: Database) -> Result<Observed, Error> {
        let root = self.0.0.try_clone().map_err(|_| Error::Layout)?;
        os::open_account_fixture(root, Path::new(which.path()))
    }

    fn check_owner(_: bool, _: &Protection) -> Result<(), Error> {
        Ok(())
    }
}

#[test]
fn account_walk_rejects_symlink_components_and_hard_links() {
    let files = AccountFixture::new(b"synthetic passwd", b"synthetic group");
    assert!(Handles::open(files.clone(), &mut || Ok(())).is_ok());

    let passwd = files.path(Database::Passwd);
    let other = passwd.with_extension("other");
    fs::rename(&passwd, &other).unwrap();
    symlink("passwd.other", &passwd).unwrap();
    assert!(matches!(files.walk(Database::Passwd), Err(Error::Layout)));
    fs::remove_file(&passwd).unwrap();
    fs::hard_link(&other, &passwd).unwrap();
    assert!(matches!(files.walk(Database::Passwd), Err(Error::Layout)));
    fs::remove_file(&other).unwrap();

    let etc = passwd.parent().unwrap();
    let moved = etc.with_file_name("other");
    fs::rename(etc, &moved).unwrap();
    symlink("other", etc).unwrap();
    assert!(matches!(files.walk(Database::Passwd), Err(Error::Layout)));
}

#[test]
fn account_walk_refuses_wrong_ownership_modes_and_access_acl() {
    for directory in [false, true] {
        for (uid, gid, mode) in [(1, 0, 0o700), (0, 1, 0o700), (0, 0, 0o722)] {
            assert!(matches!(
                FixedAccounts::check_owner(directory, &Protection::Unix { uid, gid, mode }),
                Err(Error::Permissions)
            ));
        }
    }
    let files = AccountFixture::new(b"synthetic passwd", b"synthetic group");
    let path = files.path(Database::Passwd);
    let file = File::open(&path).unwrap();
    let metadata = file.metadata().unwrap();
    if (metadata.uid(), metadata.gid()) != (0, 0) {
        assert!(matches!(
            inspect::<FixedAccounts>(&file, false),
            Err(Error::Permissions)
        ));
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o622)).unwrap();
    assert!(matches!(
        inspect::<FixedAccounts>(&file, false),
        Err(Error::Permissions)
    ));

    // An extra named user with no effective permissions still changes the ACL.
    let mut acl = 2_u32.to_le_bytes().to_vec();
    for (tag, permission, id) in [
        (1_u16, 6_u16, u32::MAX),
        (2, 0, 65000),
        (4, 0, u32::MAX),
        (16, 0, u32::MAX),
        (32, 0, u32::MAX),
    ] {
        acl.extend(tag.to_le_bytes());
        acl.extend(permission.to_le_bytes());
        acl.extend(id.to_le_bytes());
    }
    rustix::fs::fsetxattr(
        &file,
        c"system.posix_acl_access",
        &acl,
        rustix::fs::XattrFlags::empty(),
    )
    .unwrap();
    assert!(matches!(
        Handles::open(files, &mut || Ok(())),
        Err(Error::Permissions)
    ));
}

#[test]
fn account_handles_keep_the_old_inode_but_refuse_a_byte_identical_replacement() {
    let bytes = b"synthetic passwd";
    let files = AccountFixture::new(bytes, b"synthetic group");
    let held = Handles::open(files.clone(), &mut || Ok(())).unwrap();
    let original = held.objects();
    files.replace(Database::Passwd, bytes);
    let new = Handles::open(files, &mut || Ok(())).unwrap().objects();
    assert_eq!(new[2].dev, original[2].dev);
    assert_eq!(new[2].mount, original[2].mount);
    assert_ne!(new[2].ino, original[2].ino);
    assert_eq!(
        held.read(Database::Passwd, bytes.len(), &mut || Ok(()))
            .unwrap(),
        bytes
    );
    assert!(matches!(held.reopen(&mut || Ok(())), Err(Error::Identity)));
    assert!(matches!(held.verify(), Err(Error::Identity)));
}

#[test]
fn account_reads_require_the_pinned_length_and_actual_eof() {
    const LIMIT: usize = 1 << 20;
    let max = vec![b'x'; LIMIT];
    let files = AccountFixture::new(&max, b"");
    let held = Handles::open(files.clone(), &mut || Ok(())).unwrap();
    let mut check = || Ok(());
    assert!(matches!(
        held.read(Database::Group, LIMIT, &mut check),
        Err(Error::Identity)
    ));
    assert!(matches!(
        held.read(Database::Passwd, LIMIT - 1, &mut check),
        Err(Error::Identity)
    ));
    assert_eq!(held.read(Database::Passwd, LIMIT, &mut check).unwrap(), max);

    let path = files.path(Database::Passwd);
    let mut writer = OpenOptions::new().append(true).open(&path).unwrap();
    writer.write_all(b"x").unwrap();
    assert!(matches!(
        held.read(Database::Passwd, LIMIT, &mut check),
        Err(Error::Identity)
    ));
    let oversized = Handles::open(files, &mut check).unwrap();
    assert!(matches!(
        oversized.read(Database::Passwd, usize::MAX, &mut check),
        Err(Error::Identity)
    ));
    writer.set_len((LIMIT - 1) as u64).unwrap();
    assert!(matches!(
        held.read(Database::Passwd, LIMIT, &mut check),
        Err(Error::Identity)
    ));
}
