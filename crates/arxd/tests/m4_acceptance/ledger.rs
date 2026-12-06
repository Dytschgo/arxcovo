use super::*;
use arxd::{
    config::EnrolledVmStore,
    vm::{paths::LocalPath, qemu_img::inspect_header},
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions, read_dir},
    io::{self, Read},
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};
use windows_sys::Wdk::{
    Foundation::OBJECT_ATTRIBUTES,
    Storage::FileSystem::{
        FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
        FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
    },
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, ERROR_SHARING_VIOLATION, HANDLE,
        INVALID_HANDLE_VALUE, LocalFree, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE,
        RtlNtStatusToDosError, UNICODE_STRING,
    },
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetTokenInformation, IsWellKnownSid,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
        WinBuiltinAdministratorsSid, WinLocalSystemSid,
    },
    Storage::FileSystem::*,
    System::{
        IO::IO_STATUS_BLOCK,
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

pub(super) type Id = [u8; 16];

const MAX_ARTIFACT: u64 = 200 * 1024 * 1024 * 1024;
const GENERATION_LEASE: &str = "generation.lease";
const MAX_ROOT_ENTRIES: usize = 256;
type Hash = [u8; 32];

/// Custody contract for quiet golden inventory scans.
///
/// Native acceptance and startup preflight require `Native` custody for every
/// retained golden. Pre-7c historic rows upgraded from store v15 lack
/// `vm_native_generations` / `vm_native_slots` rows and `generation.lease`;
/// they may be inspected read-only under `Historic`, never silently bound,
/// and never satisfy native TEST eligibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GoldenCustody {
    Native,
    Historic,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct InventorySummary {
    pub generations: usize,
    pub artifacts: usize,
    pub leases: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct NativeBinding {
    volume: [u8; 8],
    production: Id,
    directory: Id,
    lease: Id,
}

pub(super) fn safe<T, E>(result: std::result::Result<T, E>, label: &'static str) -> Result<T> {
    result.map_err(|_| Failure::Check(label))
}

pub(super) fn id(row: &Value, key: &'static str) -> Result<Id> {
    let hex = opaque(&row[key], 32).ok_or(Failure::Check(key))?;
    let mut id = [0; 16];
    safe(hex::decode_to_slice(hex, &mut id), key)?;
    check(id != [0; 16], key)?;
    Ok(id)
}

pub(super) fn digest(file: &File, max: u64) -> Result<(u64, Hash)> {
    let mut sha = Sha256::new();
    let copied = safe(io::copy(&mut file.take(max + 1), &mut sha), "hash_read")?;
    check(copied > 0 && copied <= max, "hash_bound")?;
    Ok((copied, sha.finalize().into()))
}

pub(super) fn config<T: for<'a> Deserialize<'a>>(file: &File) -> Result<T> {
    let mut bytes = Vec::new();
    safe(file.take(65_537).read_to_end(&mut bytes), "input_read")?;
    check(bytes.len() <= 65_536, "input_bound")?;
    safe(serde_json::from_slice(&bytes), "input_format")
}

#[derive(PartialEq, Eq)]
struct Identity {
    volume: [u8; 8],
    file: Id,
}

struct FileIdentityInfo {
    tag: FILE_ATTRIBUTE_TAG_INFO,
    standard: FILE_STANDARD_INFO,
    id: FILE_ID_INFO,
}

fn is_disk(handle: HANDLE) -> bool {
    // SAFETY: GetFileType queries a handle value without dereferencing it in Rust.
    unsafe { GetFileType(handle) == FILE_TYPE_DISK }
}

fn file_identity_info(handle: HANDLE, label: &'static str) -> Result<FileIdentityInfo> {
    let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
    let mut standard = FILE_STANDARD_INFO::default();
    let mut id = FILE_ID_INFO::default();
    // SAFETY: Each information class matches its writable output type and size.
    let valid = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileAttributeTagInfo,
            (&raw mut tag).cast(),
            struct_size_u32::<FILE_ATTRIBUTE_TAG_INFO>(),
        ) != 0
            && GetFileInformationByHandleEx(
                handle,
                FileStandardInfo,
                (&raw mut standard).cast(),
                struct_size_u32::<FILE_STANDARD_INFO>(),
            ) != 0
            && GetFileInformationByHandleEx(
                handle,
                FileIdInfo,
                (&raw mut id).cast(),
                struct_size_u32::<FILE_ID_INFO>(),
            ) != 0
    };
    check(valid, label)?;
    Ok(FileIdentityInfo { tag, standard, id })
}

fn identity(handle: HANDLE, directory: bool) -> Result<Identity> {
    check(is_disk(handle), "unsafe_file_identity")?;
    let FileIdentityInfo { tag, standard, id } =
        file_identity_info(handle, "unsafe_file_identity")?;
    check(
        tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
            && standard.Directory == directory
            && !standard.DeletePending
            && (directory || standard.NumberOfLinks == 1),
        "unsafe_file_identity",
    )?;
    Ok(Identity {
        volume: id.VolumeSerialNumber.to_be_bytes(),
        file: id.FileId.Identifier,
    })
}

fn nt_open_relative(
    parent: &File,
    name: &str,
    access: u32,
    share: u32,
    kind: u32,
) -> io::Result<File> {
    if name.is_empty() || name.contains(['\\', '/', ':']) {
        return Err(io::Error::other("not a single path component"));
    }
    let mut units: Vec<u16> = name.encode_utf16().collect();
    let bytes = u16::try_from(units.len() * 2).map_err(io::Error::other)?;
    let object = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: units.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).expect("size fits in u32"),
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &raw const object,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    let options = FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | kind;
    let mut handle = null_mut();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: The counted UTF-16 name, attributes, output storage and parent
    // handle are live for the call. A successful open transfers a fresh handle.
    unsafe {
        let status = NtCreateFile(
            &raw mut handle,
            access,
            &raw const attributes,
            &raw mut status_block,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            share,
            FILE_OPEN,
            options,
            null(),
            0,
        );
        if status < 0 {
            let code = RtlNtStatusToDosError(status);
            return Err(io::Error::from_raw_os_error(code.cast_signed()));
        }
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::other("invalid handle returned"));
        }
        Ok(File::from(OwnedHandle::from_raw_handle(handle)))
    }
}

fn probe_relative(parent: &File, name: &str) -> io::Result<Option<File>> {
    match nt_open_relative(
        parent,
        name,
        FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        0,
    ) {
        Ok(file) => Ok(Some(file)),
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                || error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND.cast_signed()) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

const DIRECTORY_ENTRY_ALIGNMENT: usize = 8;

fn listing_bounded(
    dir: &File,
    max_entries: usize,
    bound_err: &'static str,
) -> Result<Vec<(String, u32)>> {
    const CAPACITY: usize = 65_536;
    let mut storage = vec![0u8; CAPACITY + DIRECTORY_ENTRY_ALIGNMENT - 1];
    let aligned_start = storage.as_ptr().align_offset(DIRECTORY_ENTRY_ALIGNMENT);
    let buffer = &mut storage[aligned_start..][..CAPACITY];
    let capacity_u32 = u32::try_from(buffer.len()).expect("buffer length fits in u32");
    let mut found = Vec::new();
    let mut class = FileFullDirectoryRestartInfo;
    loop {
        // SAFETY: The live directory handle and aligned buffer match the
        // directory information class, and the buffer length is exact.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                dir.as_raw_handle(),
                class,
                buffer.as_mut_ptr().cast(),
                capacity_u32,
            )
        };
        if ok == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_NO_MORE_FILES.cast_signed()) {
                return Ok(found);
            }
            return Err(Failure::Check("media_inventory"));
        }
        class = FileFullDirectoryInfo;
        let mut entries: &[u8] = buffer;
        loop {
            let (name, attrs, next) = parse_directory_entry(entries)?;
            if name != "." && name != ".." {
                check(found.len() < max_entries, bound_err)?;
                found.push((name, attrs));
            }
            if next == 0 {
                break;
            }
            entries = &entries[next..];
        }
    }
}

fn parse_directory_entry(entries: &[u8]) -> Result<(String, u32, usize)> {
    let header_size = size_of::<FILE_FULL_DIR_INFO>();
    let header = entries
        .get(..header_size)
        .ok_or(Failure::Check("media_inventory"))?;
    let read_u32 = |field: usize| {
        u32::from_le_bytes(*header[field..].first_chunk().expect("field fits in header"))
    };
    let next = read_u32(std::mem::offset_of!(FILE_FULL_DIR_INFO, NextEntryOffset)) as usize;
    let entry = if next == 0 {
        entries
    } else {
        check(
            next >= header_size
                && next.is_multiple_of(DIRECTORY_ENTRY_ALIGNMENT)
                && next <= entries.len() - header_size,
            "media_inventory",
        )?;
        &entries[..next]
    };
    let length = read_u32(std::mem::offset_of!(FILE_FULL_DIR_INFO, FileNameLength)) as usize;
    let name_offset = std::mem::offset_of!(FILE_FULL_DIR_INFO, FileName);
    let name_bytes = entry[name_offset..]
        .get(..length)
        .ok_or(Failure::Check("media_inventory"))?;
    let (units, remainder) = name_bytes.as_chunks::<2>();
    check(remainder.is_empty(), "media_inventory")?;
    let name = safe(
        char::decode_utf16(units.iter().copied().map(u16::from_le_bytes)).collect(),
        "media_inventory",
    )?;
    let attrs = read_u32(std::mem::offset_of!(FILE_FULL_DIR_INFO, FileAttributes));
    Ok((name, attrs, next))
}

#[test]
fn parse_directory_entry_rejects_overlapping_filename() {
    let next_offset = std::mem::offset_of!(FILE_FULL_DIR_INFO, NextEntryOffset);
    let length_offset = std::mem::offset_of!(FILE_FULL_DIR_INFO, FileNameLength);
    let name_offset = std::mem::offset_of!(FILE_FULL_DIR_INFO, FileName);
    let name = "entry0";
    let name_bytes: Vec<_> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let name_end = name_offset + name_bytes.len();
    let next = name_end.next_multiple_of(DIRECTORY_ENTRY_ALIGNMENT);
    let mut entries = vec![0; next + size_of::<FILE_FULL_DIR_INFO>()];
    entries[next_offset..][..4].copy_from_slice(&u32::try_from(next).unwrap().to_le_bytes());
    entries[length_offset..][..4]
        .copy_from_slice(&u32::try_from(name_bytes.len()).unwrap().to_le_bytes());
    entries[name_offset..name_end].copy_from_slice(&name_bytes);
    assert_eq!(parse_directory_entry(&entries), Ok((name.into(), 0, next)));

    let overlapping_length = u32::try_from(next - name_offset + 2).unwrap();
    entries[length_offset..][..4].copy_from_slice(&overlapping_length.to_le_bytes());
    assert_eq!(
        parse_directory_entry(&entries),
        Err(Failure::Check("media_inventory"))
    );
}

#[test]
fn listing_bounded_preserves_utf16_names_and_entry_limit() {
    let fixture = tempfile::tempdir().unwrap();
    let name = "Mixed-\u{1f4be}.qcow2";
    std::fs::write(fixture.path().join(name), []).unwrap();
    std::fs::create_dir(fixture.path().join("other")).unwrap();
    let dir = open(fixture.path(), true, FILE_SHARE_READ | FILE_SHARE_WRITE).unwrap();

    let entries: BTreeMap<_, _> = listing_bounded(&dir, 2, "entry_limit")
        .unwrap()
        .into_iter()
        .collect();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[name] & FILE_ATTRIBUTE_DIRECTORY, 0);
    assert_ne!(entries["other"] & FILE_ATTRIBUTE_DIRECTORY, 0);
    assert_eq!(
        listing_bounded(&dir, 1, "entry_limit"),
        Err(Failure::Check("entry_limit"))
    );
}

fn has_exact_leaf(file: &File, name: &str) -> bool {
    // The normalized path from the held handle supplies NTFS's stored case.
    let mut path = vec![0u16; 32_768];
    let count = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            path.as_mut_ptr(),
            u32::try_from(path.len()).expect("length fits in u32"),
            VOLUME_NAME_GUID,
        )
    } as usize;
    count != 0
        && count < path.len()
        && path[..count]
            .rsplit(|unit| *unit == u16::from(b'\\'))
            .next()
            .is_some_and(|leaf| leaf.iter().copied().eq(name.encode_utf16()))
}

fn current_process_token() -> Result<OwnedHandle> {
    let mut raw_token: HANDLE = null_mut();
    // SAFETY: The output pointer is writable. OpenProcessToken transfers
    // ownership of a fresh token handle on success.
    unsafe {
        check(
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut raw_token) != 0
                && !raw_token.is_null()
                && raw_token != INVALID_HANDLE_VALUE,
            "owner_token",
        )?;
        Ok(OwnedHandle::from_raw_handle(raw_token))
    }
}

fn query_token_user(token: &OwnedHandle, buffer: &mut [usize]) -> Result<(bool, u32)> {
    let buffer_bytes = safe(u32::try_from(size_of_val(buffer)), "owner_token")?;
    let output = if buffer.is_empty() {
        null_mut()
    } else {
        buffer.as_mut_ptr().cast()
    };
    let mut written = 0u32;
    // SAFETY: An empty buffer asks Windows for the size. Otherwise, the
    // live token writes into the aligned buffer of the supplied length.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            output,
            buffer_bytes,
            &raw mut written,
        ) != 0
    };
    Ok((ok, written))
}

struct CurrentUserSid {
    buffer: Vec<usize>,
}

impl CurrentUserSid {
    fn read() -> Result<Self> {
        let token = current_process_token()?;
        let (_, needed) = query_token_user(&token, &mut [])?;
        check(needed > 0 && needed <= 65_536, "owner_token")?;
        let words = (needed as usize).div_ceil(size_of::<usize>());
        let mut buffer = vec![0usize; words];
        let (ok, written) = query_token_user(&token, &mut buffer)?;
        check(
            ok && written as usize >= size_of::<TOKEN_USER>(),
            "owner_token",
        )?;
        Ok(Self { buffer })
    }
}

struct FileSecurity {
    descriptor: PSECURITY_DESCRIPTOR,
    owner: PSID,
    dacl: *mut ACL,
}

impl FileSecurity {
    fn read(file: &File) -> Option<Self> {
        let mut descriptor = null_mut();
        let mut owner = null_mut();
        let mut dacl = null_mut();
        // SAFETY: The held file and output pointers are live for the call.
        // The descriptor owns the returned SID and ACL.
        let status = unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &raw mut owner,
                null_mut(),
                &raw mut dacl,
                null_mut(),
                &raw mut descriptor,
            )
        };
        if status != 0 {
            return None;
        }
        Some(Self {
            descriptor,
            owner,
            dacl,
        })
    }

    /// Require ownership by the current user and allow entries only for that
    /// user, SYSTEM and Administrators.
    fn is_private_to(&self, owner: &CurrentUserSid) -> bool {
        // SAFETY: TokenUser data starts with an aligned TOKEN_USER, whose SID
        // stays live in the token buffer. The descriptor owns the other SID,
        // ACL and each ACE returned by GetAce for the duration of this check.
        unsafe {
            let owner = (*owner.buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid;
            !self.owner.is_null()
                && EqualSid(self.owner, owner) != 0
                && !self.dacl.is_null()
                && (0..u32::from((*self.dacl).AceCount)).all(|index| {
                    let mut ace = null_mut();
                    if GetAce(self.dacl, index, &raw mut ace) == 0 {
                        return false;
                    }
                    let header = &*ace.cast::<ACE_HEADER>();
                    match header.AceType {
                        // A deny entry grants nothing.
                        1 => true,
                        0 => {
                            let allow = &*ace.cast::<ACCESS_ALLOWED_ACE>();
                            let sid = (&raw const allow.SidStart).cast_mut().cast();
                            EqualSid(sid, owner) != 0
                                || IsWellKnownSid(sid, WinLocalSystemSid) != 0
                                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
                        }
                        _ => false,
                    }
                })
        }
    }
}

impl Drop for FileSecurity {
    fn drop(&mut self) {
        // SAFETY: GetSecurityInfo allocates the descriptor for LocalFree.
        // LocalFree accepts null when no descriptor was acquired.
        unsafe { LocalFree(self.descriptor) };
    }
}

fn held_private(file: &File, owner: &CurrentUserSid) -> bool {
    FileSecurity::read(file).is_some_and(|security| security.is_private_to(owner))
}

fn verify_native_lease(
    root_handle: &File,
    root_id: &Identity,
    dir: &File,
    dir_id: &Identity,
    binding: &NativeBinding,
    owner: &CurrentUserSid,
) -> Result<()> {
    let lease = match nt_open_relative(
        dir,
        GENERATION_LEASE,
        FILE_GENERIC_READ | READ_CONTROL,
        0,
        FILE_NON_DIRECTORY_FILE,
    ) {
        Ok(file) => file,
        Err(error) if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION.cast_signed()) => {
            return Err(Failure::Check("native_lease_busy"));
        }
        Err(_) => return Err(Failure::Check("native_lease_open")),
    };
    let handle = lease.as_raw_handle();
    let disk = is_disk(handle);
    let FileIdentityInfo { tag, standard, id } =
        file_identity_info(handle, "native_lease_identity")?;
    check(
        tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "native_lease_reparse",
    )?;
    check(disk && !standard.Directory, "native_lease_kind")?;
    check(!standard.DeletePending, "native_lease_delete_pending")?;
    check(standard.NumberOfLinks == 1, "native_lease_links")?;
    check(standard.EndOfFile == 0, "native_lease_length")?;
    check(
        has_exact_leaf(&lease, GENERATION_LEASE),
        "native_lease_case",
    )?;
    let lease_id = Identity {
        volume: id.VolumeSerialNumber.to_be_bytes(),
        file: id.FileId.Identifier,
    };
    check(
        lease_id.volume == binding.volume
            && dir_id.volume == binding.volume
            && dir_id.file == binding.directory
            && lease_id.file == binding.lease
            && lease_id.file != dir_id.file
            && lease_id.file != binding.production,
        "native_lease_identity",
    )?;
    check(held_private(&lease, owner), "native_lease_acl")?;
    // The share-0 open excludes data handles, including byte-range lock holders.
    // Keep the lease handle open while rechecking the directory and root.
    let pinned_dir = identity(dir.as_raw_handle(), true)?;
    let pinned_root = identity(root_handle.as_raw_handle(), true)?;
    check(
        pinned_dir == *dir_id && pinned_root == *root_id,
        "native_lease_identity",
    )
}

pub(super) fn open(path: &Path, directory: bool, share: u32) -> Result<File> {
    safe(arxd::config::checked_path(path), "unsafe_local_path")?;
    let file = safe(
        OpenOptions::new()
            .read(true)
            .share_mode(share)
            .custom_flags(
                FILE_FLAG_OPEN_REPARSE_POINT
                    | if directory {
                        FILE_FLAG_BACKUP_SEMANTICS
                    } else {
                        0
                    },
            )
            .open(path),
        "local_open",
    )?;
    identity(file.as_raw_handle(), directory)?;
    Ok(file)
}

/// Hold the entire root chain without delete sharing while opening children.
pub(super) fn pin_root(root: &Path) -> Result<Vec<File>> {
    let chain: Vec<_> = root.ancestors().filter(|path| path.has_root()).collect();
    chain
        .into_iter()
        .filter(|path| !path.as_os_str().is_empty())
        .rev()
        .map(|path| open(path, true, FILE_SHARE_READ | FILE_SHARE_WRITE))
        .collect()
}

pub(super) struct Ledger {
    db: Connection,
    root: PathBuf,
    backing_root: PathBuf,
    pins: Vec<File>,
    database: File,
}

pub(super) struct LiveLedger {
    ledger: Ledger,
    store: EnrolledVmStore,
}

impl LiveLedger {
    pub fn open(configured: &Path, expected: &ExpectedVmStore) -> Result<Self> {
        let store = safe(
            EnrolledVmStore::open(configured, expected),
            "foreground_store_binding",
        )?;
        let ledger = safe(
            store.read(|root| Ledger::open_at(root, configured)),
            "foreground_store_binding",
        )??;
        Ok(Self { ledger, store })
    }

    pub fn read<T>(&self, batch: impl FnOnce(&Ledger) -> Result<T>) -> Result<T> {
        safe(
            self.store.read(|_| batch(&self.ledger)),
            "foreground_store_binding",
        )?
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Leaf {
    generation: Id,
    role: &'static str,
    key: Id,
    volume: [u8; 8],
    directory: Id,
    file: Id,
    digest: Option<Hash>,
    bytes: Option<u64>,
}

pub(super) type Pair = [Leaf; 2];

impl Leaf {
    fn path(&self, root: &Path) -> PathBuf {
        root.join(hex::encode(self.generation)).join(format!(
            "{}-{}",
            self.role,
            hex::encode(self.key)
        ))
    }
}

#[derive(PartialEq, Eq)]
pub(super) struct Claim {
    pub active: i64,
    pub snapshot: i64,
    pub staged: i64,
    pub generations: i64,
}

impl Claim {
    pub fn evidence(&self) -> Value {
        json!({"persistent":self.active,"snapshot":self.snapshot,"staging":self.staged,"generations":self.generations})
    }
}

#[derive(PartialEq, Eq)]
pub(super) struct PairProof {
    pub contents: [(u64, Hash); 2],
    pub allocated: [u64; 2],
}

impl PairProof {
    pub fn evidence(&self) -> Value {
        json!({
            "disk":{"bytes":self.contents[0].0,"sha256":hex::encode(self.contents[0].1),"allocated_bytes":self.allocated[0]},
            "vars":{"bytes":self.contents[1].0,"sha256":hex::encode(self.contents[1].1),"allocated_bytes":self.allocated[1]},
        })
    }
}

// The store constant is private. Read its declaration from the same crate
// source used to build this test, and refuse if it is no longer readable.
fn built_vm_schema_version() -> Result<u32> {
    include_str!("../../src/store/vm.rs")
        .lines()
        .find_map(|line| line.trim().strip_prefix("const VM_SCHEMA_VERSION: u32 ="))
        .and_then(|value| value.trim().strip_suffix(';'))
        .and_then(|value| value.parse().ok())
        .ok_or(Failure::Check("built_ledger_version"))
}

impl Ledger {
    fn root_handle(&self) -> Result<&File> {
        self.pins.last().ok_or(Failure::Check("root_pin"))
    }

    /// The real foreground sweeps at startup. Check a stopped store before
    /// launching it, so a wrong profile cannot sweep someone else's VMs.
    /// Requires native custody for any retained sealed golden.
    pub fn preflight(state: &Path, recipes: [(&str, &str); 2]) -> Result<()> {
        Self::preflight_with(state, recipes, GoldenCustody::Native).map(|_| ())
    }

    /// Explicit read-only observation of pre-7c historic golden layouts
    /// upgraded from store v15 without native custody rows or
    /// `generation.lease`. Never supplies native eligibility and never binds
    /// silently.
    #[cfg(test)]
    pub(super) fn observe_historic_preflight(
        state: &Path,
        recipes: [(&str, &str); 2],
    ) -> Result<InventorySummary> {
        Self::preflight_with(state, recipes, GoldenCustody::Historic)
    }

    fn preflight_with(
        state: &Path,
        recipes: [(&str, &str); 2],
        custody: GoldenCustody,
    ) -> Result<InventorySummary> {
        let _state = pin_root(state)?;
        match state.join("activity.sqlite3").symlink_metadata() {
            Ok(_) => {
                for suffix in ["-journal", "-wal", "-shm"] {
                    match state
                        .join(format!("activity.sqlite3{suffix}"))
                        .symlink_metadata()
                    {
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        _ => return Err(Failure::Check("unsettled_startup_ledger")),
                    }
                }
                let ledger = Self::open(state)?;
                ledger.quiet()?;
                let templates = ledger.goldens()?;
                check(
                    templates.len() <= recipes.len(),
                    "isolated_golden_inventory",
                )?;
                let mut seen_guests = BTreeSet::new();
                let mut selected = Vec::new();
                let mut total_charge: i64 = 0;
                for template in templates {
                    let guest = safe(
                        ledger.db.query_row(
                            "SELECT guest FROM vm_templates WHERE id=?1",
                            [template],
                            |row| row.get::<_, i64>(0),
                        ),
                        "golden_guest",
                    )?;
                    check(seen_guests.insert(guest), "isolated_golden_inventory")?;
                    let (recipe, pin) = match guest {
                        1 => recipes[0],
                        2 => recipes[1],
                        _ => return Err(Failure::Check("golden_guest")),
                    };
                    let (pair, charge) = ledger.golden(template, recipe, pin, guest)?;
                    check(charge > 0, "remaining_charges")?;
                    total_charge = total_charge
                        .checked_add(charge)
                        .ok_or(Failure::Check("remaining_charges"))?;
                    ledger.inspect(&pair, None, true)?;
                    selected.push(pair);
                }
                let summary =
                    ledger.inventory_with(&selected.iter().collect::<Vec<_>>(), custody)?;
                check(ledger.aggregate()? == total_charge, "remaining_charges")?;
                Ok(summary)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                check(
                    safe(read_dir(state), "fresh_state")?.next().is_none(),
                    "fresh_state",
                )?;
                Ok(InventorySummary {
                    generations: 0,
                    artifacts: 0,
                    leases: 0,
                })
            }
            Err(_) => Err(Failure::Check("ledger_preflight")),
        }
    }

    pub fn open(state: &Path) -> Result<Self> {
        Self::open_at(state, state)
    }

    fn open_at(state: &Path, backing_root: &Path) -> Result<Self> {
        let pins = pin_root(state)?;
        let path = state.join("activity.sqlite3");
        let database = open(&path, false, FILE_SHARE_READ | FILE_SHARE_WRITE)?;
        check(
            safe(database.metadata(), "ledger_metadata")?.len() <= 4 * 1024 * 1024,
            "ledger_size_bound",
        )?;
        for suffix in ["-journal", "-wal", "-shm"] {
            let sidecar = state.join(format!("activity.sqlite3{suffix}"));
            match sidecar.symlink_metadata() {
                Ok(_) => {
                    open(
                        &sidecar,
                        false,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    )?;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err(Failure::Check("ledger_sidecar")),
            }
        }
        let db = safe(
            Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_ONLY
                    | OpenFlags::SQLITE_OPEN_NOFOLLOW
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            ),
            "ledger_open",
        )?;
        let mut handle: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
        // SQLite retains ownership of this borrowed VFS handle.
        let rc = unsafe {
            rusqlite::ffi::sqlite3_file_control(
                db.handle(),
                c"main".as_ptr(),
                rusqlite::ffi::SQLITE_FCNTL_WIN32_GET_HANDLE,
                std::ptr::from_mut(&mut handle).cast(),
            )
        };
        check(
            rc == rusqlite::ffi::SQLITE_OK
                && identity(handle, false)? == identity(database.as_raw_handle(), false)?,
            "ledger_identity",
        )?;
        safe(db.busy_timeout(Duration::from_secs(1)), "ledger_timeout")?;
        check(
            safe(
                db.pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0)),
                "ledger_version",
            )? == built_vm_schema_version()?,
            "ledger_version",
        )?;
        Ok(Self {
            db,
            root: state.to_path_buf(),
            backing_root: backing_root.to_path_buf(),
            pins,
            database,
        })
    }

    pub fn quiet(&self) -> Result<()> {
        check(
            safe(
                self.db.query_row(
                    "SELECT (SELECT count(*) FROM vm_instances)
                  + (SELECT count(*) FROM vm_static_instances)
                  + (SELECT count(*) FROM vm_restore_points)
                  + (SELECT count(*) FROM vm_snapshot_work)
                  + (SELECT count(*) FROM vm_build_intents WHERE state<>'sealed')
                  + (SELECT count(*) FROM vm_operations WHERE status=0)
                  + (SELECT count(*) FROM vm_disk_claims)
                  + (SELECT count(*) FROM vm_native_generations
                        WHERE state<>'bound' OR disposal IS NOT NULL)
                  + (SELECT count(*) FROM vm_native_slots
                        WHERE state<>'verified' OR disposal IS NOT NULL)",
                    [],
                    |r| r.get::<_, i64>(0),
                ),
                "ledger_quiet",
            )? == 0,
            "ledger_not_isolated",
        )
    }

    pub fn goldens(&self) -> Result<Vec<Id>> {
        let mut statement = safe(
            self.db
                .prepare("SELECT id FROM vm_templates ORDER BY id LIMIT 3"),
            "ledger_goldens",
        )?;
        let ids = safe(statement.query_map([], |r| r.get(0)), "ledger_goldens")?;
        safe(ids.collect(), "ledger_goldens")
    }

    pub fn golden(&self, template: Id, recipe: &str, pin: &str, guest: i64) -> Result<(Pair, i64)> {
        let (generation, charge) = safe(
            self.db.query_row(
                "SELECT g.id,t.bytes FROM vm_templates t
             JOIN vm_build_intents b ON b.template_id=t.id
             JOIN vm_generations g ON g.build_id=b.id AND g.active=1
             JOIN vm_artifacts d ON d.generation_id=g.id AND d.role='disk' AND d.state='sealed'
             JOIN vm_artifacts v ON v.generation_id=g.id AND v.role='vars' AND v.state='sealed'
             WHERE t.id=?1 AND b.state='sealed' AND b.health_verified=1 AND b.recipe_id=?2
               AND b.recipe_digest=t.recipe_digest AND lower(hex(t.recipe_digest))=?3 AND t.guest=?4
               AND d.content_digest=t.disk_digest AND v.content_digest=t.vars_digest",
                params![template, recipe, pin, guest],
                |r| Ok((r.get(0)?, r.get(1)?)),
            ),
            "sealed_recipe_pins",
        )?;
        Ok((self.pair(generation, "sealed")?, charge))
    }

    pub fn vm_pair(&self, vm: Id) -> Result<Pair> {
        let generation = safe(
            self.db.query_row(
                "SELECT id FROM vm_generations WHERE vm_id=?1 AND active=1",
                [vm],
                |r| r.get(0),
            ),
            "active_generation",
        )?;
        self.pair(generation, "active")
    }

    pub fn point(&self, vm: Id, snapshot: Id, template: Id, provenance: Id) -> Result<(Pair, i64)> {
        let (generation, charge) = safe(
            self.db.query_row(
                "SELECT p.generation,p.charge FROM vm_restore_points p
             JOIN vm_instances i ON i.id=p.vm JOIN vm_templates t ON t.id=i.template
             WHERE p.id=?1 AND p.vm=?2 AND p.state='ready' AND t.id=?3 AND p.provenance=?4",
                params![snapshot, vm, template, provenance],
                |r| Ok((r.get(0)?, r.get(1)?)),
            ),
            "snapshot_ledger",
        )?;
        Ok((self.pair(generation, "sealed")?, charge))
    }

    fn pair(&self, generation: Id, state: &str) -> Result<Pair> {
        let leaf = |role| {
            safe(
                self.db.query_row(
                    "SELECT object_key,volume_id,directory_id,file_id,content_digest,bytes
             FROM vm_artifacts WHERE generation_id=?1 AND role=?2 AND state=?3",
                    params![generation, role, state],
                    |r| {
                        Ok(Leaf {
                            generation,
                            role,
                            key: r.get(0)?,
                            volume: r.get(1)?,
                            directory: r.get(2)?,
                            file: r.get(3)?,
                            digest: r.get(4)?,
                            bytes: r.get(5)?,
                        })
                    },
                ),
                "ledger_pair",
            )
        };
        let pair = [leaf("disk")?, leaf("vars")?];
        check(
            pair[0].key != pair[1].key && pair[0].file != pair[1].file,
            "private_pair",
        )?;
        Ok(pair)
    }

    pub fn generation(pair: &Pair) -> Id {
        pair[0].generation
    }

    pub fn inspect(&self, pair: &Pair, backing: Option<&Pair>, sealed: bool) -> Result<PairProof> {
        // The configured spelling is an expected header value only.
        let backup = backing.map(|pair| pair[0].path(&self.backing_root));
        let backup = backup
            .as_ref()
            .map(|path| {
                let text = path.to_str().ok_or(Failure::Check("backing_path"))?;
                safe(LocalPath::parse(text), "backing_path")
            })
            .transpose()?;
        let dir = open(
            &self.root.join(hex::encode(pair[0].generation)),
            true,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
        )?;
        let dir_id = identity(dir.as_raw_handle(), true)?;
        let mut proof = PairProof {
            contents: [(0, [0; 32]); 2],
            allocated: [0; 2],
        };
        for (index, leaf) in pair.iter().enumerate() {
            let mut file = open(&leaf.path(&self.root), false, FILE_SHARE_READ)?;
            let id = identity(file.as_raw_handle(), false)?;
            check(
                id.file == leaf.file
                    && id.volume == leaf.volume
                    && dir_id.volume == id.volume
                    && dir_id.file == leaf.directory,
                "artifact_identity",
            )?;
            // NTFS allocated length is independent of the qcow2 virtual size.
            let mut standard = FILE_STANDARD_INFO::default();
            check(
                unsafe {
                    GetFileInformationByHandleEx(
                        file.as_raw_handle(),
                        FileStandardInfo,
                        (&raw mut standard).cast(),
                        struct_size_u32::<FILE_STANDARD_INFO>(),
                    )
                } != 0,
                "allocated_length",
            )?;
            proof.allocated[index] =
                safe(u64::try_from(standard.AllocationSize), "allocated_length")?;
            let contents = digest(&file, MAX_ARTIFACT)?;
            if sealed {
                check(
                    leaf.bytes == Some(contents.0) && leaf.digest == Some(contents.1),
                    "sealed_content_pin",
                )?;
            }
            if index == 0 {
                safe(std::io::Seek::rewind(&mut file), "disk_rewind")?;
                let mut cluster = vec![0; 65_536];
                safe(file.read_exact(&mut cluster), "qcow_header")?;
                safe(inspect_header(&cluster, backup.as_ref()), "qcow_lineage")?;
            }
            proof.contents[index] = contents;
        }
        Ok(proof)
    }

    pub fn distinct(first: &Pair, second: &Pair) -> Result<()> {
        check(
            first[0].generation != second[0].generation
                && first.iter().all(|a| {
                    second
                        .iter()
                        .all(|b| a.key != b.key && (a.volume != b.volume || a.file != b.file))
                }),
            "aliased_pairs",
        )
    }

    /// Confirm a retired generation has left both the ledger and the physical
    /// custody root: no generation/artifact/native rows remain, and the
    /// generation directory, its `generation.lease`, and its media leaves are
    /// all physically absent. Empty or lease-only retired directories are never
    /// waived.
    pub fn gone(&self, pair: &Pair) -> Result<bool> {
        let generation = pair[0].generation;
        let retained = safe(
            self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM vm_generations WHERE id=?1)",
                [generation],
                |r| r.get::<_, bool>(0),
            ),
            "retirement_ledger",
        )?;
        if retained {
            return Ok(false);
        }
        let ledger_residue = safe(
            self.db.query_row(
                "SELECT (SELECT count(*) FROM vm_artifacts WHERE generation_id=?1)
                      + (SELECT count(*) FROM vm_native_generations WHERE generation=?1)
                      + (SELECT count(*) FROM vm_native_slots WHERE generation=?1)",
                [generation],
                |r| r.get::<_, i64>(0),
            ),
            "retirement_ledger",
        )?;
        check(ledger_residue == 0, "retired_ledger_residue")?;
        let gen_name = hex::encode(generation);
        let root = self.root_handle()?;
        let _ = identity(root.as_raw_handle(), true)?;
        let retired = safe(probe_relative(root, &gen_name), "retired_directory")?;
        if retired.is_none() {
            Ok(true)
        } else {
            if let Ok(dir) = nt_open_relative(
                root,
                &gen_name,
                FILE_GENERIC_READ | READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_DIRECTORY_FILE,
            ) {
                if matches!(probe_relative(&dir, GENERATION_LEASE), Ok(Some(_))) {
                    return Err(Failure::Check("retired_lease_still_present"));
                }
                for leaf in pair {
                    let leaf_name = format!("{}-{}", leaf.role, hex::encode(leaf.key));
                    if matches!(probe_relative(&dir, &leaf_name), Ok(Some(_))) {
                        return Err(Failure::Check("retired_media_still_present"));
                    }
                }
            }
            Err(Failure::Check("retired_directory_still_present"))
        }
    }

    pub fn release(&self, pair: &Pair, start: Id, clean: bool) -> Result<()> {
        let (epoch, disposition) = safe(
            self.db.query_row(
                "SELECT epoch,disposition FROM vm_snapshot_release WHERE generation=?1",
                [Self::generation(pair)],
                |r| Ok((r.get::<_, Id>(0)?, r.get::<_, Option<String>>(1)?)),
            ),
            "boot_release_epoch",
        )?;
        check(
            epoch == start && disposition.as_deref() == clean.then_some("clean"),
            "boot_release_epoch",
        )
    }

    pub fn charge(&self, vm: Id) -> Result<Claim> {
        safe(self.db.query_row(
            "SELECT (SELECT coalesce(sum(persistent),0) FROM vm_disk_claims WHERE vm=?1),
                    (SELECT coalesce(sum(charge),0) FROM vm_restore_points WHERE vm=?1),
                    (SELECT coalesce(sum(staging),0) FROM vm_disk_claims WHERE vm=?1)
                      + (SELECT coalesce(sum(staging+persistent),0) FROM vm_snapshot_work WHERE vm=?1),
                    (SELECT count(*) FROM vm_generations WHERE vm_id=?1)",
            [vm], |r| Ok(Claim { active:r.get(0)?,snapshot:r.get(1)?,staged:r.get(2)?,generations:r.get(3)? }),
        ), "ledger_charge")
    }

    pub fn effect(&self, vm: Id) -> Result<Value> {
        let (vms, operations, media) = safe(
            self.db.query_row(
                "SELECT (SELECT count(*) FROM vm_instances),
                    (SELECT count(*) FROM vm_operations),
                    (SELECT count(*) FROM vm_artifacts)",
                [],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            ),
            "clone_retry_ledger",
        )?;
        Ok(json!({"vms":vms,"operations":operations,"media":media,
            "generation":hex::encode(Self::generation(&self.vm_pair(vm)?)),
            "charges":self.charge(vm)?.evidence()}))
    }

    pub fn metadata_bytes(&self) -> Result<u64> {
        Ok(safe(self.database.metadata(), "ledger_metadata")?.len())
    }

    pub fn aggregate(&self) -> Result<i64> {
        safe(self.db.query_row(
            "SELECT coalesce(sum(bytes),0) FROM (
                SELECT bytes FROM vm_templates UNION ALL SELECT persistent+staging FROM vm_disk_claims
                UNION ALL SELECT staging_bytes FROM vm_build_intents
                UNION ALL SELECT persistent+staging FROM vm_static_instances
                UNION ALL SELECT charge FROM vm_restore_points
                UNION ALL SELECT persistent+staging FROM vm_snapshot_work)",
            [], |r| r.get(0),
        ), "aggregate_charge")
    }

    pub fn activity(
        &self,
        operation: Id,
        request: Id,
        principal: &str,
        action: i64,
    ) -> Result<i64> {
        safe(self.db.query_row(
            "SELECT a.id FROM vm_operations o JOIN activity a ON a.id=o.activity_id
             WHERE o.operation_id=?1 AND o.request_key=?2 AND o.principal=?3
               AND a.actor='agent' AND a.principal=o.principal AND a.action=?4 AND o.action=a.action
               AND a.status=o.status AND a.status<>0 AND a.cleanup_confirmed IS o.cleanup_confirmed",
            params![operation, request, principal, action], |r| r.get(0),
        ), "operation_activity_correlation")
    }

    pub fn expiry(
        &self,
        vm: Id,
        principal: &str,
        activity: i64,
        deadline: i64,
        expired: i64,
    ) -> Result<()> {
        let found = safe(
            self.db
                .query_row(
                    "SELECT a.id FROM vm_tombstones t JOIN activity a ON a.id=t.activity_id
             WHERE t.id=?1 AND t.principal=?2 AND t.activity_id=?3 AND t.expired_at_ms=?4
               AND a.actor='daemon' AND a.principal='arxd' AND a.vm_owner=t.principal
               AND a.vm=t.id AND a.action=7 AND a.status=1 AND a.cleanup_confirmed=1
               AND a.started_ms>=?5 AND a.finished_ms>=a.started_ms",
                    params![vm, principal, activity, expired, deadline],
                    |r| r.get::<_, i64>(0),
                )
                .optional(),
            "daemon_expiry",
        )?;
        check(found == Some(activity), "daemon_expiry")
    }

    pub fn reconciled(
        &self,
        vm: Id,
        generation: Id,
        cause: &str,
        restore: Option<Id>,
        expiry: Option<i64>,
    ) -> Result<i64> {
        safe(
            self.db.query_row(
                "SELECT a.id FROM vm_snapshot_reconciliation r
             JOIN activity a ON a.id=r.activity_id
             LEFT JOIN vm_operations o ON o.activity_id=r.source_activity
             WHERE r.vm=?1 AND r.generation=?2 AND r.cause=?3
               AND o.operation_id IS ?4 AND r.expiry_activity IS ?5
               AND a.vm=r.vm AND a.action=19 AND a.actor='daemon' AND a.principal='arxd'
               AND a.status=1 AND a.cleanup_confirmed=1",
                params![vm, generation, cause, restore, expiry],
                |r| r.get(0),
            ),
            "snapshot_reconciliation",
        )
    }
    fn verify_native_slots(&self, generation: Id, pair: &Pair) -> Result<()> {
        let slot_count = safe(
            self.db.query_row(
                "SELECT count(*) FROM vm_native_slots WHERE generation=?1",
                [generation],
                |r| r.get::<_, usize>(0),
            ),
            "native_slot_custody",
        )?;
        check(slot_count == 2, "native_slot_custody")?;
        for leaf in pair {
            let slot = safe(
                self.db
                    .query_row(
                        "SELECT state, file, bytes, content_digest, disposal
                         FROM vm_native_slots
                         WHERE generation=?1 AND role=?2 AND object_key=?3",
                        params![generation, leaf.role, leaf.key],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, Option<Id>>(1)?,
                                r.get::<_, Option<u64>>(2)?,
                                r.get::<_, Option<Hash>>(3)?,
                                r.get::<_, Option<String>>(4)?,
                            ))
                        },
                    )
                    .optional(),
                "native_slot_custody",
            )?;
            let Some((slot_state, file, bytes, digest, slot_disposal)) = slot else {
                return Err(Failure::Check("native_slot_custody"));
            };
            check(
                slot_state == "verified"
                    && slot_disposal.is_none()
                    && file == Some(leaf.file)
                    && bytes.is_some()
                    && bytes == leaf.bytes
                    && digest.is_some()
                    && digest == leaf.digest,
                "native_slot_custody",
            )?;
        }
        Ok(())
    }

    fn generation_custody(
        &self,
        pair: &Pair,
        root_id: &Identity,
        custody: GoldenCustody,
    ) -> Result<Option<NativeBinding>> {
        let generation = pair[0].generation;
        let row = safe(
            self.db
                .query_row(
                    "SELECT host=(SELECT id FROM vm_state_host WHERE singleton=1),
                            origin, protocol, volume, production, state, directory, lease, disposal
                     FROM vm_native_generations
                     WHERE generation=?1",
                    [generation],
                    |r| {
                        Ok((
                            r.get::<_, bool>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, [u8; 8]>(3)?,
                            r.get::<_, Id>(4)?,
                            r.get::<_, String>(5)?,
                            r.get::<_, Option<Id>>(6)?,
                            r.get::<_, Option<Id>>(7)?,
                            r.get::<_, Option<String>>(8)?,
                        ))
                    },
                )
                .optional(),
            "native_custody_scope",
        )?;
        match (custody, row) {
            (GoldenCustody::Native, None) => Err(Failure::Check("historic_golden_not_native")),
            (GoldenCustody::Historic, None) => {
                let slot_rows = safe(
                    self.db.query_row(
                        "SELECT count(*) FROM vm_native_slots WHERE generation=?1",
                        [generation],
                        |r| r.get::<_, usize>(0),
                    ),
                    "historic_custody_mismatch",
                )?;
                check(slot_rows == 0, "historic_custody_mismatch")?;
                Ok(None)
            }
            (GoldenCustody::Historic, Some(_)) => {
                Err(Failure::Check("native_golden_in_historic_scan"))
            }
            (
                GoldenCustody::Native,
                Some((
                    same_host,
                    origin,
                    protocol,
                    volume,
                    production,
                    state,
                    directory,
                    lease,
                    disposal,
                )),
            ) => {
                let (Some(directory), Some(lease)) = (directory, lease) else {
                    return Err(Failure::Check("native_custody_scope"));
                };
                check(
                    same_host
                        && origin == "build"
                        && protocol == 1
                        && state == "bound"
                        && disposal.is_none()
                        && volume == root_id.volume
                        && production == root_id.file
                        && directory == pair[0].directory
                        && directory == pair[1].directory
                        && volume == pair[0].volume
                        && volume == pair[1].volume
                        && lease != root_id.file
                        && lease != directory
                        && lease != pair[0].file
                        && lease != pair[1].file,
                    "native_custody_scope",
                )?;
                self.verify_native_slots(generation, pair)?;
                Ok(Some(NativeBinding {
                    volume,
                    production,
                    directory,
                    lease,
                }))
            }
        }
    }

    fn verify_inventory_counts(&self, expected_gens: usize, custody: GoldenCustody) -> Result<()> {
        for (sql, label, expected) in [
            (
                "SELECT count(*) FROM vm_artifacts",
                "artifact_inventory",
                expected_gens * 2,
            ),
            (
                "SELECT count(*) FROM vm_generations",
                "generation_inventory",
                expected_gens,
            ),
            (
                "SELECT count(*) FROM vm_templates",
                "template_inventory",
                expected_gens,
            ),
        ] {
            let count = safe(self.db.query_row(sql, [], |r| r.get::<_, usize>(0)), label)?;
            check(count == expected, label)?;
        }
        let native_gen_count = safe(
            self.db
                .query_row("SELECT count(*) FROM vm_native_generations", [], |r| {
                    r.get::<_, usize>(0)
                }),
            "native_generation_inventory",
        )?;
        let native_slot_count = safe(
            self.db
                .query_row("SELECT count(*) FROM vm_native_slots", [], |r| {
                    r.get::<_, usize>(0)
                }),
            "native_slot_inventory",
        )?;
        match custody {
            GoldenCustody::Native => {
                check(
                    native_gen_count == expected_gens,
                    "native_generation_inventory",
                )?;
                check(
                    native_slot_count == expected_gens * 2,
                    "native_slot_inventory",
                )?;
            }
            GoldenCustody::Historic => {
                check(
                    native_gen_count == 0 && native_slot_count == 0,
                    "historic_custody_mismatch",
                )?;
            }
        }
        Ok(())
    }

    fn verify_generation_dir(
        root_handle: &File,
        root_id: &Identity,
        owner: &CurrentUserSid,
        name: &str,
        expected: &ExpectedGeneration<'_>,
    ) -> Result<(usize, usize)> {
        let dir = safe(
            nt_open_relative(
                root_handle,
                name,
                FILE_GENERIC_READ | READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_DIRECTORY_FILE,
            ),
            "local_open",
        )?;
        let dir_id = identity(dir.as_raw_handle(), true)?;
        check(
            dir_id.volume == root_id.volume
                && dir_id.file == expected.pair[0].directory
                && has_exact_leaf(&dir, name),
            "generation_directory_identity",
        )?;
        if expected.lease.is_some() {
            check(held_private(&dir, owner), "generation_directory_acl")?;
        }

        let max_children = if expected.lease.is_some() { 3 } else { 2 };
        let children = listing_bounded(&dir, max_children, "unattributed_media")?;
        let mut seen_disk = false;
        let mut seen_vars = false;
        let mut seen_lease = false;
        let mut seen_artifacts = 0usize;
        let mut seen_leases = 0usize;

        for (child_name, child_attrs) in children {
            if child_name == GENERATION_LEASE {
                let Some(binding) = expected.lease else {
                    return Err(Failure::Check("unattributed_media"));
                };
                check(!seen_lease, "unattributed_media")?;
                check(
                    child_attrs & FILE_ATTRIBUTE_REPARSE_POINT == 0,
                    "native_lease_reparse",
                )?;
                check(
                    child_attrs & FILE_ATTRIBUTE_DIRECTORY == 0,
                    "native_lease_kind",
                )?;
                verify_native_lease(root_handle, root_id, &dir, &dir_id, &binding, owner)?;
                seen_lease = true;
                seen_leases += 1;
                continue;
            }
            if child_name.eq_ignore_ascii_case(GENERATION_LEASE) {
                if expected.lease.is_some() {
                    check(
                        child_attrs & FILE_ATTRIBUTE_REPARSE_POINT == 0,
                        "native_lease_reparse",
                    )?;
                    return Err(Failure::Check("native_lease_case"));
                }
                return Err(Failure::Check("unattributed_media"));
            }
            check(
                child_attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0,
                "unattributed_media",
            )?;
            let leaf = if child_name == expected.disk_name {
                check(!seen_disk, "unattributed_media")?;
                seen_disk = true;
                &expected.pair[0]
            } else if child_name == expected.vars_name {
                check(!seen_vars, "unattributed_media")?;
                seen_vars = true;
                &expected.pair[1]
            } else {
                return Err(Failure::Check("unattributed_media"));
            };
            let leaf_file = safe(
                nt_open_relative(
                    &dir,
                    &child_name,
                    FILE_GENERIC_READ | READ_CONTROL,
                    FILE_SHARE_READ,
                    FILE_NON_DIRECTORY_FILE,
                ),
                "local_open",
            )?;
            let leaf_id = identity(leaf_file.as_raw_handle(), false)?;
            check(
                leaf_id.volume == leaf.volume
                    && leaf_id.file == leaf.file
                    && has_exact_leaf(&leaf_file, &child_name),
                "artifact_identity",
            )?;
            seen_artifacts += 1;
        }
        check(seen_disk && seen_vars, "physical_inventory")?;
        if expected.lease.is_some() {
            check(seen_lease, "native_lease_missing")?;
        } else {
            check(!seen_lease, "unattributed_media")?;
        }
        Ok((seen_artifacts, seen_leases))
    }

    /// Confirm the exact native golden inventory: exact generation directory
    /// set, exact disk/VARS golden pairs, and one separately counted quiescent
    /// `generation.lease` per native-bound golden. Empty, extra, or lease-only
    /// directories are never waived, and historic rows cannot pass native
    /// eligibility.
    pub fn inventory(&self, pairs: &[&Pair]) -> Result<InventorySummary> {
        self.inventory_with(pairs, GoldenCustody::Native)
    }

    fn verify_allowlisted_root_file(
        root_handle: &File,
        root_id: &Identity,
        name: &str,
        attrs: u32,
    ) -> Result<()> {
        check(
            attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0,
            "unsafe_file_identity",
        )?;
        let meta = safe(
            nt_open_relative(
                root_handle,
                name,
                FILE_GENERIC_READ | READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_NON_DIRECTORY_FILE,
            ),
            "local_open",
        )?;
        let meta_id = identity(meta.as_raw_handle(), false)?;
        check(
            meta_id.volume == root_id.volume && has_exact_leaf(&meta, name),
            "unsafe_file_identity",
        )
    }

    pub(super) fn inventory_with(
        &self,
        pairs: &[&Pair],
        custody: GoldenCustody,
    ) -> Result<InventorySummary> {
        let root_handle = self.root_handle()?;
        let root_id = identity(root_handle.as_raw_handle(), true)?;
        let _ = identity(self.database.as_raw_handle(), false)?;
        let owner = CurrentUserSid::read()?;

        // Enumerate the held root and refuse any activity sidecar before
        // querying SQLite, so a live rollback journal is classified cleanly as
        // `unsettled_ledger_sidecar` rather than a read-only SQLite fault.
        let root_entries = listing_bounded(root_handle, MAX_ROOT_ENTRIES, "media_inventory_bound")?;
        for (name, _) in &root_entries {
            if matches!(
                name.as_str(),
                "activity.sqlite3-journal" | "activity.sqlite3-wal" | "activity.sqlite3-shm"
            ) {
                return Err(Failure::Check("unsettled_ledger_sidecar"));
            }
        }

        let mut expected_gens: BTreeMap<String, ExpectedGeneration<'_>> = BTreeMap::new();
        for &pair in pairs {
            check(
                pair[0].generation == pair[1].generation
                    && pair[0].role == "disk"
                    && pair[1].role == "vars"
                    && pair[0].key != pair[1].key
                    && pair[0].file != pair[1].file
                    && pair[0].volume == root_id.volume
                    && pair[1].volume == root_id.volume
                    && pair[0].directory == pair[1].directory
                    && pair[0].directory != root_id.file,
                "private_pair",
            )?;
            let gen_name = hex::encode(pair[0].generation);
            let lease = self.generation_custody(pair, &root_id, custody)?;
            let inserted = expected_gens.insert(
                gen_name,
                ExpectedGeneration {
                    pair,
                    disk_name: format!("disk-{}", hex::encode(pair[0].key)),
                    vars_name: format!("vars-{}", hex::encode(pair[1].key)),
                    lease,
                },
            );
            check(inserted.is_none(), "duplicate_generation")?;
        }

        self.verify_inventory_counts(pairs.len(), custody)?;

        let mut seen_gens: BTreeSet<String> = BTreeSet::new();
        let mut seen_artifacts = 0usize;
        let mut seen_leases = 0usize;

        for (name, attrs) in root_entries {
            // The TEST foreground opens the vault on this same root. Its
            // DELETE-mode rollback journal is supported; WAL/SHM are refused.
            if matches!(
                name.as_str(),
                "activity.sqlite3"
                    | "activity.lock"
                    | "vault.sqlite3"
                    | "vault.lock"
                    | "vault.sqlite3-journal"
            ) {
                Self::verify_allowlisted_root_file(root_handle, &root_id, &name, attrs)?;
                continue;
            }
            // Any non-allowlisted root entry must belong to the exact expected
            // generation directory set before opening it.
            let name_json = json!(name);
            check(opaque(&name_json, 32).is_some(), "unattributed_media")?;
            let Some(expected) = expected_gens.get(&name) else {
                return Err(Failure::Check("unattributed_media"));
            };
            check(
                attrs & FILE_ATTRIBUTE_REPARSE_POINT == 0 && attrs & FILE_ATTRIBUTE_DIRECTORY != 0,
                "unsafe_file_identity",
            )?;
            check(seen_gens.insert(name.clone()), "duplicate_generation")?;
            let (dir_artifacts, dir_leases) =
                Self::verify_generation_dir(root_handle, &root_id, &owner, &name, expected)?;
            seen_artifacts += dir_artifacts;
            seen_leases += dir_leases;
        }

        let expected_leases = match custody {
            GoldenCustody::Native => pairs.len(),
            GoldenCustody::Historic => 0,
        };
        check(seen_gens.len() == expected_gens.len(), "physical_inventory")?;
        check(seen_artifacts == pairs.len() * 2, "physical_inventory")?;
        check(seen_leases == expected_leases, "native_lease_inventory")?;
        Ok(InventorySummary {
            generations: seen_gens.len(),
            artifacts: seen_artifacts,
            leases: seen_leases,
        })
    }
}

struct ExpectedGeneration<'a> {
    pair: &'a Pair,
    disk_name: String,
    vars_name: String,
    lease: Option<NativeBinding>,
}

#[cfg(test)]
mod inventory;
#[cfg(test)]
mod store_preflight;

fn struct_size_u32<T>() -> u32 {
    u32::try_from(std::mem::size_of::<T>()).expect("size fits in u32")
}
