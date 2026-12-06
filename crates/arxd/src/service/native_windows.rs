use super::super::{
    config::AccountKind,
    layout::{Ace, Platform},
};
use super::{Account, Error, File, Observed, Path, Protection, components};
#[cfg(test)]
use super::{Policy, check_protection, checked};
use crate::win32::{LocalSecurity, drive_type, file_information, last_error};
use std::{
    os::windows::{
        ffi::OsStrExt,
        io::{AsHandle, AsRawHandle},
    },
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{ERROR_NONE_MAPPED, GENERIC_READ, LocalFree},
    NetworkManagement::NetManagement::{
        LG_INCLUDE_INDIRECT, LOCALGROUP_USERS_INFO_0, NetApiBufferFree, NetUserGetInfo,
        NetUserGetLocalGroups, UF_NORMAL_ACCOUNT, USER_INFO_23,
    },
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL_SIZE_INFORMATION, AclSizeInformation,
        Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT},
        DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, GetLengthSid,
        GetSecurityDescriptorControl, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
        IsValidAcl, IsValidSecurityDescriptor, IsValidSid, LookupAccountNameW, LookupAccountSidW,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PRESENT, SE_DACL_PROTECTED,
        SID_NAME_USE, SidTypeAlias, SidTypeUser,
    },
    Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING, READ_CONTROL,
    },
};
#[cfg(test)]
use windows_sys::Win32::{
    Security::{
        AccessCheck,
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        DuplicateToken, GENERIC_MAPPING, GetTokenInformation, PRIVILEGE_SET, SecurityImpersonation,
        TOKEN_DUPLICATE, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::{
        DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_ALL_ACCESS, FILE_DELETE_CHILD,
        FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_DELETE, WRITE_DAC,
        WRITE_OWNER,
    },
};
pub const PLATFORM: Platform = Platform::Windows;
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
struct Local(*mut std::ffi::c_void);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
struct Net(*mut u8);
impl Drop for Net {
    fn drop(&mut self) {
        unsafe {
            NetApiBufferFree(self.0.cast());
        }
    }
}
fn sid_string(p: PSID) -> Result<String, Error> {
    // SAFETY: callers keep the input SID storage live. Successful conversion
    // returns a NUL-terminated string owned by the local allocation.
    unsafe {
        if p.is_null() || IsValidSid(p) == 0 || GetLengthSid(p) > 68 {
            return Err(Error::Identity);
        }
        let mut out = null_mut();
        if ConvertSidToStringSidW(p, &raw mut out) == 0 {
            return Err(Error::Identity);
        }
        let _guard = Local(out.cast());
        native_string(out, 184)
    }
}

fn decode_lookup_buffer(buffer: &[u16]) -> Result<String, Error> {
    let end = buffer
        .iter()
        .position(|&unit| unit == 0)
        .ok_or(Error::Identity)?;
    String::from_utf16(&buffer[..end]).map_err(|_| Error::Identity)
}

/// # Safety
/// A non-null pointer must be aligned and readable through its first NUL or
/// through cap UTF-16 units, whichever comes first. Those units must stay live
/// and unchanged throughout the scan and decode.
unsafe fn native_string(p: *const u16, cap: usize) -> Result<String, Error> {
    if p.is_null() {
        return Err(Error::Identity);
    }
    // SAFETY: the caller guarantees the scan can reach the terminator or cap.
    unsafe {
        let mut n = 0;
        while n < cap && *p.add(n) != 0 {
            n += 1;
        }
        if n == cap {
            return Err(Error::Identity);
        }
        String::from_utf16(std::slice::from_raw_parts(p, n)).map_err(|_| Error::Identity)
    }
}
// Only an explicit native not-found result establishes absence. Access denied,
// insufficient buffers and directory-service failures establish no such fact.
fn lookup_failure(code: u32) -> Error {
    if code == ERROR_NONE_MAPPED {
        Error::AccountMissing
    } else {
        Error::Identity
    }
}
fn lookup(name: &str) -> Result<(Vec<u32>, SID_NAME_USE), Error> {
    let name = wide(name);
    let mut sid = vec![0u32; 17];
    let mut bytes = 68;
    let mut domain = vec![0u16; 257];
    let mut chars = u32::try_from(domain.len()).expect("domain buffer fits in u32");
    let mut kind = 0;
    if unsafe {
        LookupAccountNameW(
            null(),
            name.as_ptr(),
            sid.as_mut_ptr().cast(),
            &raw mut bytes,
            domain.as_mut_ptr(),
            &raw mut chars,
            &raw mut kind,
        )
    } == 0
    {
        return Err(lookup_failure(last_error()));
    }
    Ok((sid, kind))
}
pub fn account(value: &str) -> Result<Account, Error> {
    // Resolve SID inputs to a name, then require the local SAM user to have the
    // exact same SID. Domain and service accounts cannot pass that comparison.
    let (sid, kind, name) = if value.starts_with("S-") {
        let sid = LocalSecurity::sid(value).map_err(|_| Error::Identity)?;
        let mut name = vec![0u16; 257];
        let mut domain = vec![0u16; 257];
        let mut n = 257;
        let mut d = 257;
        let mut kind = 0;
        if unsafe {
            LookupAccountSidW(
                null(),
                sid.as_ptr(),
                name.as_mut_ptr(),
                &raw mut n,
                domain.as_mut_ptr(),
                &raw mut d,
                &raw mut kind,
            )
        } == 0
        {
            return Err(lookup_failure(last_error()));
        }
        if kind != SidTypeUser {
            return Err(Error::Identity);
        }
        let name = decode_lookup_buffer(&name)?;
        let (sid, kind) = lookup(&format!("{}\\{}", decode_lookup_buffer(&domain)?, name))?;
        (sid, kind, name)
    } else {
        let (sid, kind) = lookup(value)?;
        let name = value.rsplit('\\').next().ok_or(Error::Identity)?.to_owned();
        (sid, kind, name)
    };
    if kind != SidTypeUser {
        return Err(Error::Identity);
    }
    let identity = sid_string(sid.as_ptr() as PSID)?;
    if !identity.starts_with("S-1-5-21-") {
        return Err(Error::Identity);
    }
    let user = wide(&name);
    // SAFETY: user is NUL-terminated. On success, the level 23 record and its
    // SID remain live in the NetAPI allocation until the guard frees it.
    let (sam_sid, flags) = unsafe {
        let mut p = null_mut();
        let status = NetUserGetInfo(null(), user.as_ptr(), 23, &raw mut p);
        let _guard = Net(p);
        if status != 0 || p.is_null() {
            return Err(Error::Identity);
        }
        let info = p.cast::<USER_INFO_23>().read_unaligned();
        (sid_string(info.usri23_user_sid)?, info.usri23_flags)
    };
    if sam_sid != identity || flags & UF_NORMAL_ACCOUNT == 0 {
        return Err(Error::Identity);
    }

    // SAFETY: the level 0 call returns read consecutive records on success.
    // The guard keeps their NUL-terminated names live while they are copied.
    let group_names = unsafe {
        let mut p = null_mut();
        let mut read = 0;
        let mut total = 0;
        let status = NetUserGetLocalGroups(
            null(),
            user.as_ptr(),
            0,
            LG_INCLUDE_INDIRECT,
            &raw mut p,
            65536,
            &raw mut read,
            &raw mut total,
        );
        let _groups = Net(p);
        if status != 0 || read != total || read > 1024 || (read > 0 && p.is_null()) {
            return Err(Error::Identity);
        }
        (0..read as usize)
            .map(|i| {
                let group = p
                    .byte_add(i * size_of::<LOCALGROUP_USERS_INFO_0>())
                    .cast::<LOCALGROUP_USERS_INFO_0>()
                    .read_unaligned();
                native_string(group.lgrui0_name, 257)
            })
            .collect::<Result<Vec<_>, _>>()?
    };
    let mut admin = false;
    for name in group_names {
        let (sid, kind) = lookup(&name).map_err(|_| Error::Identity)?;
        if kind != SidTypeAlias {
            return Err(Error::Identity);
        }
        admin |= sid_string(sid.as_ptr() as PSID)? == "S-1-5-32-544";
    }
    Ok(Account {
        identity,
        gid: None,
        kind: AccountKind::User,
        administrative: admin,
    })
}

pub fn protection(file: &File) -> Result<Protection, Error> {
    unsafe {
        let mut owner = null_mut();
        let mut acl = null_mut();
        let mut sd = null_mut();
        if GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner,
            null_mut(),
            &raw mut acl,
            null_mut(),
            &raw mut sd,
        ) != 0
        {
            return Err(Error::Permissions);
        }
        let _guard = Local(sd);
        descriptor_protection(sd)
    }
}
pub(crate) fn descriptor_protection(sd: PSECURITY_DESCRIPTOR) -> Result<Protection, Error> {
    // SAFETY: callers keep the security descriptor and its owner and ACL
    // storage live while the Win32 queries and ACE reads borrow them.
    unsafe {
        let mut owner = null_mut();
        let mut acl = null_mut();
        let mut defaulted = 0;
        let mut present = 0;
        if IsValidSecurityDescriptor(sd) == 0
            || GetSecurityDescriptorOwner(sd, &raw mut owner, &raw mut defaulted) == 0
            || GetSecurityDescriptorDacl(sd, &raw mut present, &raw mut acl, &raw mut defaulted)
                == 0
        {
            return Err(Error::Permissions);
        }
        let owner = sid_string(owner).map_err(|_| Error::Permissions)?;
        let mut control = 0;
        let mut rev = 0;
        if GetSecurityDescriptorControl(sd, &raw mut control, &raw mut rev) == 0 {
            return Err(Error::Permissions);
        }
        let mut aces = Vec::new();
        if !acl.is_null() {
            let mut info = ACL_SIZE_INFORMATION::default();
            if IsValidAcl(acl) == 0
                || GetAclInformation(
                    acl,
                    (&raw mut info).cast(),
                    u32::try_from(std::mem::size_of_val(&info)).expect("size fits in u32"),
                    AclSizeInformation,
                ) == 0
                || info.AceCount > 1024
                || info.AclBytesInUse > 65536
            {
                return Err(Error::Permissions);
            }
            for i in 0..info.AceCount {
                let mut p = null_mut();
                if GetAce(acl, i, &raw mut p) == 0 || p.is_null() {
                    return Err(Error::Permissions);
                }
                let h = p.cast::<ACE_HEADER>().read_unaligned();
                aces.push(match h.AceType {
                    0 | 1 => {
                        let sid_offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
                        if usize::from(h.AceSize) < sid_offset + 8 {
                            return Err(Error::Permissions);
                        }
                        // Keep the address derived from the full ACE allocation.
                        // SidStart marks the beginning of a variable-length SID.
                        let sid = p.byte_add(sid_offset);
                        if IsValidSid(sid) == 0
                            || sid_offset + GetLengthSid(sid) as usize > usize::from(h.AceSize)
                        {
                            return Err(Error::Permissions);
                        }
                        if h.AceType == 1 {
                            Ace::Deny
                        } else {
                            Ace::Allow {
                                sid: sid_string(sid).map_err(|_| Error::Permissions)?,
                                mask: p.cast::<ACCESS_ALLOWED_ACE>().read_unaligned().Mask,
                                inherit_only: h.AceFlags & 8 != 0,
                            }
                        }
                    }
                    _ => Ace::Unsupported,
                });
            }
        }
        Ok(Protection::Windows {
            owner,
            protected: control & SE_DACL_PROTECTED != 0,
            dacl_present: control & SE_DACL_PRESENT != 0 && !acl.is_null(),
            aces,
        })
    }
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum OpenEntryKind {
    File,
    Directory,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum LeafMode {
    MetadataOnly,
    Read,
    Mutable,
}

pub fn open(path: &Path, directory: bool, read: bool, trusted: bool) -> Result<Observed, Error> {
    let kind = if directory {
        OpenEntryKind::Directory
    } else {
        OpenEntryKind::File
    };
    let leaf_mode = if read {
        LeafMode::Read
    } else {
        LeafMode::MetadataOnly
    };
    open_impl(path, kind, leaf_mode, trusted)
}
pub fn open_state_file(path: &Path) -> Result<Observed, Error> {
    open_impl(path, OpenEntryKind::File, LeafMode::Mutable, true)
}
#[cfg(test)]
pub(super) fn open_state_fixture(path: &Path, directory: bool) -> Result<Observed, Error> {
    // Same native access/sharing and structural checks; owned-temp ancestry is
    // deliberately not asserted to be SYSTEM-owned. No runtime policy switch.
    let (kind, leaf_mode) = if directory {
        (OpenEntryKind::Directory, LeafMode::MetadataOnly)
    } else {
        (OpenEntryKind::File, LeafMode::Mutable)
    };
    open_impl(path, kind, leaf_mode, false)
}
fn open_impl(
    path: &Path,
    kind: OpenEntryKind,
    leaf_mode: LeafMode,
    trusted: bool,
) -> Result<Observed, Error> {
    let directory = kind == OpenEntryKind::Directory;
    let read = leaf_mode == LeafMode::Read;
    let mutable_leaf = leaf_mode == LeafMode::Mutable;
    let parts = components(path, true)?;
    let text = path.to_str().ok_or(Error::Layout)?;
    let mut current = std::path::PathBuf::from(format!("{}\\", &text[..2]));
    let root = wide(current.to_str().ok_or(Error::Layout)?);
    if drive_type(&root) != 3 {
        return Err(Error::Layout);
    } // DRIVE_FIXED
    let mut ancestors = Vec::new();
    for i in 0..=parts.len() {
        if i > 0 {
            current.push(&parts[i - 1]);
        }
        let leaf = i == parts.len();
        let name: Vec<u16> = current.as_os_str().encode_wide().chain(Some(0)).collect();
        // FILE_READ_DATA (FILE_LIST_DIRECTORY on directories) makes the
        // share restrictions effective: metadata-only access does not prevent
        // rename. Ancestors share writes so unrelated sibling renames work;
        // owner/DACL checks supply namespace authority. No handle shares delete.
        // Only immutable final leaves exclude conflicting writers.
        let access = READ_CONTROL
            | FILE_READ_ATTRIBUTES
            | FILE_READ_DATA
            | if leaf && read { GENERIC_READ } else { 0 };
        let file = File::from(
            crate::win32::create_file(
                &name,
                access,
                FILE_SHARE_READ
                    | if !leaf || mutable_leaf {
                        FILE_SHARE_WRITE
                    } else {
                        0
                    },
                None,
                false,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            )
            .map_err(|_| Error::Layout)?,
        );
        let Some(info) = file_information(file.as_handle()) else {
            return Err(Error::Layout);
        };
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != (!leaf || directory)
            || (leaf && !directory && info.nNumberOfLinks != 1)
        {
            return Err(Error::Layout);
        }
        let p = protection(&file)?;
        if trusted && !leaf {
            super::super::layout::check_windows_ancestor(&p)?;
        }
        if leaf {
            return Ok(Observed {
                file,
                _ancestors: ancestors,
                protection: p,
            });
        }
        ancestors.push(file);
    }
    Err(Error::Layout)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_lookup_errors_only_confirm_explicit_absence() {
        use windows_sys::Win32::Foundation::{
            ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_SUCH_DOMAIN,
        };
        assert_eq!(lookup_failure(ERROR_NONE_MAPPED), Error::AccountMissing);
        for code in [
            0,
            ERROR_ACCESS_DENIED,
            ERROR_INSUFFICIENT_BUFFER,
            ERROR_NO_SUCH_DOMAIN,
            u32::MAX,
        ] {
            assert_eq!(lookup_failure(code), Error::Identity);
        }
    }

    #[test]
    fn account_lookup_buffers_require_a_terminator_and_valid_utf16() {
        let mut buffer = wide("Grüppe");
        buffer.push(0xd800);
        assert_eq!(decode_lookup_buffer(&buffer).unwrap(), "Grüppe");
        assert_eq!(decode_lookup_buffer(&[0]), Ok(String::new()));
        assert_eq!(decode_lookup_buffer(&[0xd800, 0]), Err(Error::Identity));
        assert_eq!(
            decode_lookup_buffer(&[u16::from(b'a')]),
            Err(Error::Identity)
        );
    }

    #[test]
    fn descriptor_reads_the_full_ace_sid_and_preserves_ace_kind() {
        let sid = "S-1-5-21-100-200-300-400";
        let descriptor =
            LocalSecurity::parse(&format!("O:SYG:SYD:P(D;;SD;;;WD)(A;OICIIO;0x6;;;{sid})"))
                .unwrap();
        let Protection::Windows {
            owner,
            protected,
            dacl_present,
            aces,
        } = descriptor_protection(descriptor.as_ptr()).unwrap()
        else {
            panic!("expected Windows protection");
        };
        assert_eq!(owner, "S-1-5-18");
        assert!(protected);
        assert!(dacl_present);
        let [
            Ace::Deny,
            Ace::Allow {
                sid: actual,
                mask,
                inherit_only,
            },
        ] = aces.as_slice()
        else {
            panic!("expected one deny and one allow ACE");
        };
        assert_eq!(actual, sid);
        assert_eq!(*mask, 6);
        assert!(*inherit_only);
    }

    #[test]
    fn reparse_leaf_and_ancestor_refuse_on_local_junction() {
        use std::os::windows::process::CommandExt;
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("target")).unwrap();
        std::fs::write(tmp.path().join("target/file"), b"fixture").unwrap();
        let cmd = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join("cmd.exe");
        assert!(
            std::process::Command::new(cmd)
                .current_dir(tmp.path())
                .raw_arg("/d /c mklink /J link target")
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(open(&tmp.path().join("target"), true, false, false).is_ok());
        assert!(open(&tmp.path().join("link"), true, false, false).is_err());
        assert!(open(&tmp.path().join("link/file"), false, true, false).is_err());
        std::fs::remove_dir(tmp.path().join("link")).unwrap();
    }
    #[test]
    fn native_access_checks_distinguish_creation_inheritance_and_control() {
        use windows_sys::Win32::{
            Foundation::CloseHandle,
            System::Threading::{GetCurrentProcess, OpenProcessToken},
        };
        unsafe {
            let mut primary = null_mut();
            assert_ne!(
                OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_QUERY | TOKEN_DUPLICATE,
                    &raw mut primary
                ),
                0
            );
            let mut token = null_mut();
            let duplicated = DuplicateToken(primary, SecurityImpersonation, &raw mut token);
            CloseHandle(primary);
            assert_ne!(duplicated, 0);
            // Entirely in-memory descriptors: no ACL or owner changes on disk.
            for (ace, allowed, ancestor_safe) in [
                ("(A;;0x00000006;;;WD)", 6, true),
                ("(A;OICIIO;FA;;;WD)", 0, true),
                ("(A;;0x00000040;;;WD)", 0x40, false),
                ("(A;;SD;;;WD)", DELETE, false),
                ("(A;;WD;;;WD)", WRITE_DAC, false),
                ("(A;;WO;;;WD)", WRITE_OWNER, false),
            ] {
                let mut sd = null_mut();
                assert_ne!(
                    ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        wide(&format!("O:SYG:SYD:{ace}")).as_ptr(),
                        SDDL_REVISION_1,
                        &raw mut sd,
                        null_mut()
                    ),
                    0
                );
                let _sd = Local(sd);
                let observed = descriptor_protection(sd).unwrap();
                assert_eq!(
                    super::super::super::layout::check_windows_ancestor(&observed).is_ok(),
                    ancestor_safe
                );
                for desired in [
                    FILE_ADD_FILE,
                    FILE_ADD_SUBDIRECTORY,
                    FILE_DELETE_CHILD,
                    DELETE,
                    WRITE_DAC,
                    WRITE_OWNER,
                ] {
                    let mapping = GENERIC_MAPPING {
                        GenericRead: FILE_GENERIC_READ,
                        GenericWrite: FILE_GENERIC_WRITE,
                        GenericExecute: FILE_GENERIC_EXECUTE,
                        GenericAll: FILE_ALL_ACCESS,
                    };
                    let mut privileges = PRIVILEGE_SET::default();
                    let mut size = u32::try_from(std::mem::size_of_val(&privileges))
                        .expect("size fits in u32");
                    let mut granted = 0;
                    let mut status = 0;
                    assert_ne!(
                        AccessCheck(
                            sd,
                            token,
                            desired,
                            &raw const mapping,
                            &raw mut privileges,
                            &raw mut size,
                            &raw mut granted,
                            &raw mut status
                        ),
                        0
                    );
                    assert_eq!(status != 0, allowed & desired != 0, "{ace}: {desired:x}");
                }
            }
            CloseHandle(token);
        }
    }
    #[test]
    fn real_current_user_is_local_or_refused_without_disclosure() {
        use windows_sys::Win32::{
            Foundation::CloseHandle,
            System::Threading::{GetCurrentProcess, OpenProcessToken},
        };
        unsafe {
            let mut token = null_mut();
            assert_ne!(
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token),
                0
            );
            let mut buf = vec![0u64; 1024];
            let mut needed = 0;
            let ok = GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast(),
                8192,
                &raw mut needed,
            );
            CloseHandle(token);
            assert_ne!(ok, 0);
            let user = &*buf.as_ptr().cast::<TOKEN_USER>();
            let pin = sid_string(user.User.Sid).unwrap();
            let mut name = vec![0u16; 257];
            let mut domain = vec![0u16; 257];
            let mut n = 257;
            let mut d = 257;
            let mut kind = 0;
            assert_ne!(
                LookupAccountSidW(
                    null(),
                    user.User.Sid,
                    name.as_mut_ptr(),
                    &raw mut n,
                    domain.as_mut_ptr(),
                    &raw mut d,
                    &raw mut kind
                ),
                0
            );
            let mut local = null_mut();
            let status = NetUserGetInfo(null(), name.as_ptr(), 23, &raw mut local);
            let _guard = Net(local);
            if status == 0 && !local.is_null() {
                let info = local.cast::<USER_INFO_23>().read_unaligned();
                if sid_string(info.usri23_user_sid).unwrap() == pin
                    && info.usri23_flags & UF_NORMAL_ACCOUNT != 0
                {
                    // Positive control when this runner really is a local SAM
                    // user. A resolver that always refuses cannot pass here.
                    assert!(account(&pin).is_ok());
                }
            }
            match account(&pin) {
                Ok(a) => {
                    assert!(a.identity == pin);
                    assert_eq!(a.kind, AccountKind::User);
                    assert_eq!(a.gid, None);
                }
                Err(e) => assert_eq!(e, Error::Identity),
            }
            assert!(account("S-1-5-18").is_err());
            assert!(account("S-1-5-32-544").is_err());
        }
    }
    #[test]
    fn current_user_file_never_satisfies_system_private_policy() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("test");
        std::fs::write(&path, b"not-config").unwrap();
        let opened = open(&path, false, true, false).unwrap();
        assert!(check_protection(PLATFORM, Policy::PrivateFile, true, &opened.protection).is_err());
        assert!(checked(&path, false, Policy::PrivateFile, true).is_err());
    }
    #[test]
    fn opened_objects_exclude_writers_and_rename_until_released() {
        let tmp = tempfile::tempdir().unwrap();
        let owned = tmp.path().join("owned");
        std::fs::create_dir(&owned).unwrap();
        let path = owned.join("test");
        std::fs::write(&path, b"fixture").unwrap();
        let opened = open(&path, false, true, false).unwrap();
        assert!(std::fs::OpenOptions::new().write(true).open(&path).is_err());
        assert!(std::fs::rename(&path, owned.join("renamed")).is_err());
        drop(opened);
        assert!(std::fs::OpenOptions::new().write(true).open(&path).is_ok());
        std::fs::rename(&path, owned.join("renamed")).unwrap();
    }
    #[test]
    fn hardlinked_file_refuses() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("test");
        std::fs::write(&path, b"fixture").unwrap();
        let alias = tmp.path().join("alias");
        std::fs::hard_link(&path, &alias).unwrap();
        assert!(open(&path, false, true, false).is_err());
        assert!(open(&alias, false, true, false).is_err());
    }
}

#[cfg(test)]
mod mutable_pin_tests {
    use super::*;
    #[test]
    fn ancestor_pins_allow_unrelated_renames_but_prevent_replacement() {
        use std::os::windows::fs::OpenOptionsExt;
        // Never rename a direct child of TEMP: development executor tests may
        // independently pin TEMP. All rename targets belong to this outer dir.
        let outer = tempfile::tempdir().unwrap();
        let ancestor = outer.path().join("ancestor");
        let protected = ancestor.join("protected");
        std::fs::create_dir_all(&protected).unwrap();
        let path = protected.join("db");
        std::fs::write(&path, []).unwrap();
        std::fs::write(ancestor.join("sibling-file"), []).unwrap();
        std::fs::create_dir(ancestor.join("sibling-dir")).unwrap();
        std::fs::write(outer.path().join("incoming-file"), []).unwrap();
        std::fs::create_dir(outer.path().join("incoming-dir")).unwrap();

        let pin = open_state_fixture(&path, false).unwrap();
        std::fs::rename(ancestor.join("sibling-file"), ancestor.join("renamed-file"))
            .expect("unrelated file rename within a pinned ancestor must succeed");
        std::fs::rename(ancestor.join("sibling-dir"), ancestor.join("renamed-dir"))
            .expect("unrelated directory rename within a pinned ancestor must succeed");
        for name in ["incoming-file", "incoming-dir"] {
            std::fs::rename(outer.path().join(name), ancestor.join(name))
                .expect("unrelated move into a pinned ancestor must succeed");
        }
        assert!(std::fs::OpenOptions::new().write(true).open(&path).is_ok());
        assert!(std::fs::rename(&protected, ancestor.join("replaced")).is_err());
        // Request DELETE on the nonempty directory itself: remove_dir alone
        // could fail just because it is nonempty, masking missing delete pins.
        assert_eq!(
            std::fs::OpenOptions::new()
                .access_mode(DELETE)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(&protected)
                .unwrap_err()
                .raw_os_error(),
            Some(32), // ERROR_SHARING_VIOLATION
        );
        assert!(std::fs::remove_file(&path).is_err());
        drop(pin);
        std::fs::OpenOptions::new()
            .access_mode(DELETE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(&protected)
            .expect("directory delete access must be released after drop");
        std::fs::remove_file(&path).unwrap();
        std::fs::rename(&protected, ancestor.join("replaced")).unwrap();
        std::fs::remove_dir(ancestor.join("replaced")).unwrap();
    }

    #[test]
    fn mutable_leaf_allows_database_writes_but_blocks_namespace_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        std::fs::write(&path, []).unwrap();
        // Explicit untrusted fixture; production open_state_file requires
        // trusted root/SYSTEM ancestry and the caller checks PrivateFile.
        let pin = open_impl(&path, OpenEntryKind::File, LeafMode::Mutable, false).unwrap();
        assert!(std::fs::OpenOptions::new().write(true).open(&path).is_ok());
        assert!(std::fs::rename(&path, dir.path().join("moved")).is_err());
        assert!(std::fs::remove_file(&path).is_err());
        drop(pin);
        std::fs::rename(&path, dir.path().join("moved")).unwrap();
    }
}
