#[cfg(target_os = "linux")]
use super::super::config::AccountKind;
use super::*;
use std::{
    ffi::CString,
    fs::OpenOptions,
    os::{
        fd::{AsFd, AsRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
};
#[cfg(target_os = "linux")]
pub const PLATFORM: super::super::layout::Platform = super::super::layout::Platform::Linux;
#[cfg(target_os = "macos")]
pub const PLATFORM: super::super::layout::Platform = super::super::layout::Platform::Macos;

/// Opens the filesystem root for descriptor-relative traversal.
pub(in crate::service) fn open_root() -> std::io::Result<File> {
    traversal_directory_options().open("/")
}

fn traversal_directory_options() -> OpenOptions {
    // OpenOptions intentionally retries EINTR and enforces O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC.
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    options
}

pub(in crate::service) fn local(file: &File) -> Result<(), Error> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the borrowed file stays open and stat is a writable output buffer.
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(Error::Layout);
    }
    // SAFETY: fstatfs returned success and initialized stat.
    let stat = unsafe { stat.assume_init() };
    #[cfg(target_os = "linux")]
    let ok = matches!(
        stat.f_type as u64,
        0xef53 | 0x58465342 | 0x9123683e | 0x01021994 | 0xf2f52010
    );
    #[cfg(target_os = "macos")]
    let ok = stat.f_flags & libc::MNT_LOCAL as u32 != 0;
    if ok { Ok(()) } else { Err(Error::Layout) }
}
pub fn protection(file: &File) -> Result<Protection, Error> {
    // Mode bits cannot describe additional ACL grants. Refuse ACLs rather than
    // interpreting a private mode as sufficient evidence.
    #[cfg(target_os = "linux")]
    {
        // SAFETY: the file stays open, the name is NUL-terminated, and the
        // null buffer with size zero asks only for the attribute length.
        let n = unsafe {
            libc::fgetxattr(
                file.as_raw_fd(),
                c"system.posix_acl_access".as_ptr(),
                std::ptr::null_mut(),
                0,
            )
        };
        if n >= 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENODATA) {
            return Err(Error::Permissions);
        }
    }
    #[cfg(target_os = "macos")]
    super::macos::empty_acl(file.as_raw_fd())?;
    let m = file.metadata().map_err(|_| Error::Permissions)?;
    Ok(Protection::Unix {
        uid: m.uid(),
        gid: m.gid(),
        mode: m.mode() & 0o7777,
    })
}
pub fn open(path: &Path, directory: bool, _read: bool, trusted: bool) -> Result<Observed, Error> {
    let parts = components(path, false)?;
    let mut file = open_root().map_err(|_| Error::Layout)?;
    let mut ancestors = Vec::new();
    for (i, part) in parts.iter().enumerate() {
        local(&file)?;
        if trusted {
            super::super::layout::check_unix_ancestor(PLATFORM, &protection(&file)?)?;
        }
        let name = CString::new(part.as_str()).map_err(|_| Error::Layout)?;
        let dir = i + 1 < parts.len() || directory;
        let flags = libc::O_RDONLY
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | if dir { libc::O_DIRECTORY } else { 0 };
        let opened =
            crate::unix_ffi::openat(file.as_fd(), &name, flags).map_err(|_| Error::Layout)?;
        ancestors.push(file);
        file = File::from(opened);
    }
    local(&file)?;
    let m = file.metadata().map_err(|_| Error::Layout)?;
    let expected_type = if directory {
        m.is_dir()
    } else {
        m.is_file() && m.nlink() == 1
    };
    if !expected_type {
        return Err(Error::Layout);
    }
    let p = if trusted {
        protection(&file)?
    } else {
        Protection::Unix {
            uid: m.uid(),
            gid: m.gid(),
            mode: m.mode() & 0o7777,
        }
    };
    Ok(Observed {
        file,
        _ancestors: ancestors,
        protection: p,
    })
}

// The parent is already protected and pinned. Only the final missing directory
// is created. A racing EEXIST follows the exact same no-repair check.
#[cfg(any(target_os = "macos", test))]
fn endpoint_child(
    mut parent: Observed,
    name: &std::ffi::CStr,
    #[cfg(test)] owner: (u32, u32),
) -> Result<Observed, Error> {
    let created = match crate::unix_ffi::mkdirat(parent.file.as_fd(), name, 0o755) {
        Ok(()) => true,
        Err(error) if error.raw_os_error() == Some(libc::EEXIST) => false,
        Err(_) => return Err(Error::Permissions),
    };
    let file = File::from(
        crate::unix_ffi::openat(
            parent.file.as_fd(),
            name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
        .map_err(|_| Error::Permissions)?,
    );
    local(&file)?;
    protection(&file)?; // ACL must be known empty before any mode/owner operation.
    #[cfg(not(test))]
    let owner = (0, 0);
    if created {
        if crate::unix_ffi::fchown(file.as_fd(), owner.0, owner.1).is_err()
            || crate::unix_ffi::fchmod(file.as_fd(), 0o755).is_err()
        {
            return Err(Error::Permissions);
        }
        file.sync_all().map_err(|_| Error::Permissions)?;
        parent.file.sync_all().map_err(|_| Error::Permissions)?;
    }
    let facts = protection(&file)?;
    #[cfg(test)]
    let facts = match facts {
        Protection::Unix { uid, gid, mode } => Protection::Unix {
            uid: if uid == owner.0 { 0 } else { 1 },
            gid: if gid == owner.1 { 0 } else { 1 },
            mode,
        },
        other => other,
    };
    check_protection(PLATFORM, Policy::EndpointDirectory, true, &facts)?;
    parent._ancestors.push(parent.file);
    Ok(Observed {
        file,
        _ancestors: parent._ancestors,
        protection: facts,
    })
}
#[cfg(target_os = "macos")]
pub(super) fn ensure_endpoint_directory(layout: &Layout) -> Result<Observed, Error> {
    if layout.platform() != PLATFORM {
        return Err(Error::Layout);
    }
    let directory = layout.endpoint().parent().ok_or(Error::Layout)?;
    let parent = open(directory.parent().ok_or(Error::Layout)?, true, false, true)?;
    super::super::layout::check_unix_ancestor(PLATFORM, parent.protection())?;
    let name = CString::new(
        directory
            .file_name()
            .ok_or(Error::Layout)?
            .as_encoded_bytes(),
    )
    .map_err(|_| Error::Layout)?;
    endpoint_child(
        parent,
        &name,
        #[cfg(test)]
        (0, 0),
    )
}

// Linux retains the conservative protected local-files database requirement.
#[cfg(target_os = "linux")]
pub fn account(value: &str) -> Result<Account, Error> {
    account_from_passwd(value, false, open_passwd(), &NativeNss)
}

#[cfg(target_os = "linux")]
pub(super) fn linux_owner_account(login: &str) -> Result<Account, Error> {
    account_from_passwd(login, true, open_passwd(), &NativeNss)
}

#[cfg(target_os = "linux")]
fn open_passwd() -> Result<Observed, Error> {
    open(Path::new("/etc/passwd"), false, true, true)
}

#[cfg(target_os = "linux")]
fn account_from_passwd(
    value: &str,
    owner_binding: bool,
    passwd: Result<Observed, Error>,
    nss: &impl AccountNss,
) -> Result<Account, Error> {
    let mut passwd = passwd.map_err(|_| Error::Identity)?;
    check_protection(PLATFORM, Policy::BinaryIntegrity, true, &passwd.protection)
        .map_err(|_| Error::Identity)?;
    const MAX_PASSWD_BYTES: usize = 1024 * 1024;
    let mut data = Vec::new();
    passwd
        .file
        .by_ref()
        .take((MAX_PASSWD_BYTES + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|_| Error::Identity)?;
    if data.len() > MAX_PASSWD_BYTES {
        return Err(Error::Identity);
    }
    let text = std::str::from_utf8(&data).map_err(|_| Error::Identity)?;
    let mut found = None;
    for line in text.lines() {
        let p: Vec<_> = line.split(':').collect();
        if p.len() != 7 {
            return Err(Error::Identity);
        }
        if p[0] == value || (!owner_binding && p[2] == value) {
            if found.is_some() {
                return Err(Error::Identity);
            }
            let uid = p[2].parse::<u32>().map_err(|_| Error::Identity)?;
            let gid = p[3].parse::<u32>().map_err(|_| Error::Identity)?;
            if uid < 1000 || !usable_shell(p[6].as_bytes()) {
                return Err(Error::Identity);
            }
            found = Some((CString::new(p[0]).map_err(|_| Error::Identity)?, uid, gid));
        }
    }
    let (name, uid, gid) = found.ok_or(if owner_binding {
        Error::AccountMissing
    } else {
        Error::Identity
    })?;
    if owner_binding
        && (uid == u32::MAX || gid == 0 || gid == u32::MAX || !unique_passwd_uid(text, uid))
    {
        return Err(Error::Identity);
    }

    // Each NSS record borrows strings from the caller's bounded buffer. Leave
    // no implicit terminator for an incomplete answer.
    let mut buffer = vec![0xff; 65536];
    let record = nss.passwd(PasswdLookup::Name(&name), &mut buffer, owner_binding)?;
    if owner_binding {
        if !nss_login_matches(&record, &name, uid, gid, &buffer) {
            return Err(Error::Identity);
        }
        buffer.fill(0xff);
        let record = nss.passwd(PasswdLookup::Uid(uid), &mut buffer, true)?;
        if !nss_login_matches(&record, &name, uid, gid, &buffer)
            || !nss.primary_group_exists(gid, &mut buffer)?
        {
            return Err(Error::Identity);
        }
    } else if record.pw_uid != uid || record.pw_gid != gid {
        return Err(Error::Identity);
    }
    Ok(Account {
        identity: uid.to_string(),
        gid: Some(gid),
        kind: AccountKind::User,
        administrative: nss.administrative(&name, gid)?,
    })
}

#[cfg(target_os = "linux")]
fn usable_shell(shell: &[u8]) -> bool {
    !shell.is_empty() && !shell.ends_with(b"nologin") && !shell.ends_with(b"false")
}

#[cfg(target_os = "linux")]
fn unique_passwd_uid(passwd: &str, uid: u32) -> bool {
    passwd
        .lines()
        .filter_map(|line| line.split(':').nth(2)?.parse::<u32>().ok())
        .filter(|candidate| *candidate == uid)
        .take(2)
        .count()
        == 1
}

#[cfg(target_os = "linux")]
fn nss_string(pointer: *const libc::c_char, buffer: &[u8]) -> Option<&[u8]> {
    let offset = pointer.addr().checked_sub(buffer.as_ptr().addr())?;
    std::ffi::CStr::from_bytes_until_nul(buffer.get(offset..)?)
        .ok()
        .map(std::ffi::CStr::to_bytes)
}

#[cfg(target_os = "linux")]
fn nss_login_matches(
    record: &libc::passwd,
    name: &std::ffi::CStr,
    uid: u32,
    gid: u32,
    buffer: &[u8],
) -> bool {
    record.pw_uid == uid
        && record.pw_gid == gid
        && nss_string(record.pw_name, buffer) == Some(name.to_bytes())
        && nss_string(record.pw_shell, buffer).is_some_and(usable_shell)
}

#[cfg(target_os = "linux")]
enum PasswdLookup<'a> {
    Name(&'a std::ffi::CStr),
    Uid(u32),
}

#[cfg(target_os = "linux")]
trait AccountNss {
    fn passwd(
        &self,
        lookup: PasswdLookup<'_>,
        buffer: &mut [u8],
        strict: bool,
    ) -> Result<libc::passwd, Error>;
    fn primary_group_exists(&self, gid: u32, buffer: &mut [u8]) -> Result<bool, Error>;
    fn administrative(&self, name: &std::ffi::CStr, gid: u32) -> Result<bool, Error>;
}

#[cfg(target_os = "linux")]
struct NativeNss;

#[cfg(target_os = "linux")]
impl AccountNss for NativeNss {
    fn passwd(
        &self,
        lookup: PasswdLookup<'_>,
        buffer: &mut [u8],
        strict: bool,
    ) -> Result<libc::passwd, Error> {
        let mut record = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut result = std::ptr::null_mut();
        // SAFETY: the name, if present, is NUL-terminated. The record, buffer,
        // and result pointer are writable and live through the call.
        let status = unsafe {
            match lookup {
                PasswdLookup::Name(name) => libc::getpwnam_r(
                    name.as_ptr(),
                    record.as_mut_ptr(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    &mut result,
                ),
                PasswdLookup::Uid(uid) => libc::getpwuid_r(
                    uid,
                    record.as_mut_ptr(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    &mut result,
                ),
            }
        };
        if status != 0 || result.is_null() || (strict && result != record.as_mut_ptr()) {
            return Err(Error::Identity);
        }
        // SAFETY: a successful passwd lookup with a non-null result initializes record.
        Ok(unsafe { record.assume_init() })
    }

    fn primary_group_exists(&self, gid: u32, buffer: &mut [u8]) -> Result<bool, Error> {
        let mut record = std::mem::MaybeUninit::<libc::group>::uninit();
        let mut result = std::ptr::null_mut();
        // SAFETY: the record, buffer, and result pointer are writable and live
        // through the call.
        if unsafe {
            libc::getgrgid_r(
                gid,
                record.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            )
        } != 0
        {
            return Err(Error::Identity);
        }
        // SAFETY: the group record is read only if the successful call returned
        // the address of that record as its result.
        Ok(result == record.as_mut_ptr() && unsafe { record.assume_init() }.gr_gid == gid)
    }

    fn administrative(&self, name: &std::ffi::CStr, gid: u32) -> Result<bool, Error> {
        let mut groups = [0; 1024];
        let mut count = groups.len() as i32;
        // SAFETY: name is NUL-terminated and count is the writable array's capacity.
        if unsafe { libc::getgrouplist(name.as_ptr(), gid, groups.as_mut_ptr(), &mut count) } < 0
            || !(1..=1024).contains(&count)
        {
            return Err(Error::Identity);
        }
        let groups = &groups[..count as usize];
        let mut admin = groups.contains(&0);
        for group in [c"sudo", c"wheel"] {
            let mut record = std::mem::MaybeUninit::<libc::group>::uninit();
            let mut result = std::ptr::null_mut();
            let mut buf = vec![0; 65536];
            // SAFETY: group is NUL-terminated, and the record, buffer and result
            // pointer are writable and live through the call.
            if unsafe {
                libc::getgrnam_r(
                    group.as_ptr(),
                    record.as_mut_ptr(),
                    buf.as_mut_ptr(),
                    buf.len(),
                    &mut result,
                )
            } != 0
            {
                return Err(Error::Identity);
            }
            if !result.is_null() {
                // SAFETY: the successful lookup returned a non-null result and initialized record.
                admin |= groups.contains(&unsafe { record.assume_init() }.gr_gid);
            }
        }
        Ok(admin)
    }
}

#[cfg(target_os = "macos")]
pub use super::macos::account;

#[cfg(all(test, target_os = "linux"))]
#[path = "native_unix_owner_tests.rs"]
mod owner_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traversal_root_is_read_only_close_on_exec_and_usable_for_relative_opens() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = open_root().unwrap();
        let expected = std::fs::metadata("/").unwrap();
        let relative = crate::unix_ffi::openat(
            root.as_fd(),
            c".",
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
        .map(File::from)
        .unwrap();
        for file in [&root, &relative] {
            let observed = file.metadata().unwrap();
            assert!(observed.is_dir());
            assert_eq!(observed.dev(), expected.dev());
            assert_eq!(observed.ino(), expected.ino());
        }
        let status = crate::unix_ffi::status_flags(root.as_fd()).unwrap();
        assert_eq!(status & libc::O_ACCMODE, libc::O_RDONLY);
        // SAFETY: root owns the open descriptor and F_GETFD takes no third argument.
        let flags = unsafe { libc::fcntl(root.as_raw_fd(), libc::F_GETFD) };
        assert_ne!(flags, -1);
        assert_ne!(flags & libc::FD_CLOEXEC, 0);

        let fixture = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let directory = fixture.path().canonicalize().unwrap();
        let options = traversal_directory_options();
        assert!(options.open(&directory).is_ok());

        let regular = directory.join("regular");
        File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&regular)
            .unwrap();
        assert!(options.open(&regular).is_err(), "regular file was accepted");

        let link = directory.join("directory-link");
        symlink(&directory, &link).unwrap();
        assert!(std::fs::metadata(&link).unwrap().is_dir());
        assert!(
            options.open(&link).is_err(),
            "directory symlink was followed"
        );
    }

    fn owned_parent(path: &Path) -> Observed {
        let file = File::open(path).unwrap();
        let facts = protection(&file).unwrap();
        Observed {
            file,
            _ancestors: vec![],
            protection: facts,
        }
    }
    #[test]
    fn endpoint_creation_is_exclusive_and_never_repairs() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        assert!(
            crate::unix_ffi::effective_uid() != 0,
            "ordinary-user fixtures only"
        );
        let dir = tempfile::tempdir().unwrap();
        let owner = (
            crate::unix_ffi::effective_uid(),
            crate::unix_ffi::effective_gid(),
        );
        let mut groups = [0 as libc::gid_t; 1024];
        // SAFETY: groups is writable and the count is its capacity in elements.
        let count = unsafe { libc::getgroups(groups.len() as i32, groups.as_mut_ptr()) };
        assert!(count >= 0, "fixture groups available");
        let other = groups[..count as usize]
            .iter()
            .copied()
            .find(|g| *g != owner.1)
            .expect("fixture requires another own member group");
        let parent = owned_parent(dir.path());
        assert!(crate::unix_ffi::fchown(parent.file.as_fd(), owner.0, other).is_ok());
        let first = endpoint_child(owned_parent(dir.path()), c"run", owner).unwrap();
        let before = first.file.metadata().unwrap();
        assert!(
            before.uid() == owner.0 && before.gid() == owner.1 && before.mode() & 0o7777 == 0o755
        );
        let again = endpoint_child(owned_parent(dir.path()), c"run", owner).unwrap();
        assert!(again.file.metadata().unwrap().ino() == before.ino());
        assert!(crate::unix_ffi::fchown(first.file.as_fd(), owner.0, other).is_ok());
        assert!(endpoint_child(owned_parent(dir.path()), c"run", owner).is_err());
        assert!(first.file.metadata().unwrap().gid() == other);
        assert!(crate::unix_ffi::fchown(first.file.as_fd(), owner.0, owner.1).is_ok());
        std::fs::set_permissions(
            dir.path().join("run"),
            std::fs::Permissions::from_mode(0o775),
        )
        .unwrap();
        assert!(endpoint_child(owned_parent(dir.path()), c"run", owner).is_err());
        assert!(first.file.metadata().unwrap().mode() & 0o7777 == 0o775);
        std::fs::write(dir.path().join("file"), b"fixed").unwrap();
        assert!(endpoint_child(owned_parent(dir.path()), c"file", owner).is_err());
        symlink("run", dir.path().join("link")).unwrap();
        assert!(endpoint_child(owned_parent(dir.path()), c"link", owner).is_err());
    }
    #[test]
    fn root_and_unknown_local_accounts_refuse() {
        assert!(account("0").is_err());
        assert!(account("arxcovo-test-nonexistent").is_err());
    }
    #[test]
    fn linked_workspace_refuses() {
        let tmp = tempfile::tempdir().unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(tmp.path(), &link).unwrap();
        assert!(open(&link, true, false, false).is_err());
    }
}
