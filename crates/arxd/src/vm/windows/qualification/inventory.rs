//! Exact reviewed bundle inventory. Existing entries are pinned by relative
//! opens with read-only sharing. Directory ACLs supply namespace protection
//! against new entries for the paused trial.

use super::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ArtifactPin, AsRawHandle, CustodyCheckError,
    DACL_SECURITY_INFORMATION, Distribution, Duration, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS,
    EqualSid, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_GENERIC_EXECUTE,
    FILE_GENERIC_READ, File, FileIdentity, GENERIC_EXECUTE, GENERIC_READ, GetAce,
    GetSystemWindowsDirectoryW, Instant, Invalidation, IsWellKnownSid, ListingError, LocalPath,
    NativeRefusal, Node, OWNER_SECURITY_INFORMATION, PSID, PathPin, Read,
    WinBuiltinAdministratorsSid, WinLocalSystemSid, file_identity, file_identity_typed, io,
    listing_bounded, listing_bounded_with, null_mut, open_relative, read_bounded,
    verify_volume_root_typed, wide,
};
#[cfg(test)]
use super::{
    GetSecurityDescriptorDacl, LocalSid, OpenOptions, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, Path, assert_admission_closed, canonical_sid, create_directory,
    current_user, local, open_directory, open_test_epoch, succeeded, unused_drive_root, user_sid,
};
use crate::vm::public_egress::{REVIEWED_EGRESS_BUILDS, ReviewedEgressBuild};
use crate::win32::LocalSecurity;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Seek, SeekFrom},
};
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE};

const PAYLOAD_ENTRIES: usize = crate::vm::qemu_distribution::STOCK.payload_files;
const MAX_MANIFEST_BYTES: usize = 32_768;
const MAX_PAYLOAD_FILE: u64 = 512 * 1024 * 1024;
const MAX_PAYLOAD_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_DIRECTORIES: usize = 64;
const INVENTORY_TIME: Duration = Duration::from_secs(10);
const REFUSAL: NativeRefusal = NativeRefusal::DistributionUnverified;

pub(in crate::vm::windows) struct Bundle {
    pub(in crate::vm::windows) root: PathPin,
    directories: BTreeMap<String, File>,
    files: BTreeMap<String, (File, u64)>,
}

impl Bundle {
    pub(in crate::vm::windows) fn check(&self, deadline: Instant) -> Result<(), NativeRefusal> {
        self.check_typed(deadline).map_err(NativeRefusal::from)
    }

    pub(super) fn check_typed(&self, deadline: Instant) -> Result<(), Invalidation> {
        self.check_typed_with(deadline, &mut Instant::now)
    }

    fn check_typed_with(
        &self,
        deadline: Instant,
        now: &mut impl FnMut() -> Instant,
    ) -> Result<(), Invalidation> {
        let entries = std::iter::once(("", &self.root.leaf)).chain(
            self.directories
                .iter()
                .map(|(name, dir)| (name.as_str(), dir)),
        );
        let mut files = self
            .files
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        let mut dirs = self
            .directories
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        for (parent, dir) in entries {
            timely_at(deadline, now)?;
            let dir_identity = file_identity_typed(dir, true);
            timely_at(deadline, now)?;
            dir_identity
                .map_err(|error| CustodyCheckError::from(error).into_invalidation(REFUSAL))?;
            let listed = listing_bounded_with(dir, files.len() + dirs.len(), Some(deadline), now);
            timely_at(deadline, now)?;
            let listed = listed.map_err(|error| match error {
                ListingError::LimitExceeded => Invalidation::Confirmed(REFUSAL),
                ListingError::TimedOut | ListingError::Io(_) => {
                    Invalidation::Indeterminate(REFUSAL)
                }
            })?;
            for (name, attributes) in listed {
                timely_at(deadline, now)?;
                let path = if parent.is_empty() {
                    name
                } else {
                    format!("{parent}/{name}")
                };
                if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    timely_at(deadline, now)?;
                    return Err(Invalidation::Confirmed(REFUSAL));
                }
                if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
                    if !dirs.remove(path.as_str()) {
                        timely_at(deadline, now)?;
                        return Err(Invalidation::Confirmed(REFUSAL));
                    }
                } else {
                    if !files.remove(path.as_str()) {
                        timely_at(deadline, now)?;
                        return Err(Invalidation::Confirmed(REFUSAL));
                    }
                    let (file, size) = &self.files[&path];
                    let file_id = file_identity_typed(file, false);
                    timely_at(deadline, now)?;
                    file_id.map_err(|error| {
                        CustodyCheckError::from(error).into_invalidation(REFUSAL)
                    })?;
                    let meta = file.metadata();
                    timely_at(deadline, now)?;
                    let actual_size = meta
                        .map_err(|_| Invalidation::Indeterminate(REFUSAL))?
                        .len();
                    if actual_size != *size {
                        return Err(Invalidation::Confirmed(REFUSAL));
                    }
                }
            }
        }
        timely_at(deadline, now)?;
        if !files.is_empty() || !dirs.is_empty() {
            return Err(Invalidation::Confirmed(REFUSAL));
        }
        timely_at(deadline, now)
    }

    pub(in crate::vm::windows) fn identity(
        &self,
        name: &str,
    ) -> Result<FileIdentity, NativeRefusal> {
        let (file, _) = self.files.get(name).ok_or(REFUSAL)?;
        Ok(file_identity(file, false).map_err(|_| REFUSAL)?.0)
    }

    pub(super) fn open_image(&self, name: &str) -> Result<PathPin, NativeRefusal> {
        let path = self
            .root
            .path
            .join(name)
            .map_err(|_| NativeRefusal::PathCustodyUnverified)?;
        let pin = PathPin::open(&path, false, false)?;
        if pin.identity != self.identity(name)? {
            return Err(REFUSAL);
        }
        Ok(pin)
    }

    pub(in crate::vm::windows) fn directory_identity(
        &self,
        name: &str,
    ) -> Result<FileIdentity, NativeRefusal> {
        let dir = self.directories.get(name).ok_or(REFUSAL)?;
        Ok(file_identity(dir, true).map_err(|_| REFUSAL)?.0)
    }

    pub(super) fn protected(&self, owner: PSID, deadline: Instant) -> Result<(), NativeRefusal> {
        if !std::iter::once(&self.root.leaf)
            .chain(self.directories.values())
            .all(|dir| Instant::now() < deadline && protected_directory(dir, owner))
        {
            return Err(REFUSAL);
        }
        self.check(deadline)?;
        binding(&self.root)?;
        timely(deadline)
    }
}

pub(in crate::vm::windows) fn safe_dll_search() -> bool {
    match crate::win32::hklm_dword(
        &wide(r"SYSTEM\CurrentControlSet\Control\Session Manager"),
        &wide("SafeDllSearchMode"),
    ) {
        // Safe DLL search is on by default. An explicit value must enable it.
        Err(error) => error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND.cast_signed()),
        Ok(value) => value == 1,
    }
}

pub(in crate::vm::windows) fn restricted_environment(
    cwd: &LocalPath,
) -> Result<Vec<u16>, NativeRefusal> {
    let mut root = [0u16; 260];
    let size = unsafe {
        GetSystemWindowsDirectoryW(
            root.as_mut_ptr(),
            u32::try_from(root.len()).expect("path buffer fits in u32"),
        )
    } as usize;
    let reason = NativeRefusal::PathCustodyUnverified;
    if size == 0 || size >= root.len() {
        return Err(reason);
    }
    let root = String::from_utf16(&root[..size]).map_err(|_| reason)?;
    let mut env = Vec::new();
    for (key, value) in [
        ("SystemRoot", root.as_str()),
        ("TEMP", cwd.as_str()),
        ("TMP", cwd.as_str()),
        ("WINDIR", root.as_str()),
    ] {
        env.extend(format!("{key}={value}").encode_utf16().chain(Some(0)));
    }
    env.push(0);
    Ok(env)
}

/// The shared initial search namespace. The working directory remains
/// held and empty. The bundle retains every reviewed exact-case leaf.
pub(in crate::vm::windows) fn validate_launch_namespace(
    bundle: &Bundle,
    cwd: &PathPin,
    owner: PSID,
    safe_search: bool,
) -> Result<(), NativeRefusal> {
    let deadline = Instant::now() + Duration::from_secs(2);
    if !safe_search
        || !protected_directory(&cwd.leaf, owner)
        || !listing_bounded(&cwd.leaf, 0, Some(deadline)).is_ok_and(|entries| entries.is_empty())
    {
        return Err(NativeRefusal::PathCustodyUnverified);
    }
    binding(cwd)?;
    bundle.protected(owner, deadline)
}

pub(in crate::vm::windows) fn binding(pin: &PathPin) -> Result<(), NativeRefusal> {
    check_binding(pin).map_err(NativeRefusal::from)
}

pub(in crate::vm::windows) fn check_binding(pin: &PathPin) -> Result<(), Invalidation> {
    check_binding_with(pin, verify_volume_root_typed)
}

fn check_binding_with(
    pin: &PathPin,
    verify_root: impl FnOnce(&str, FileIdentity) -> Result<(), CustodyCheckError>,
) -> Result<(), Invalidation> {
    // PathPin retains every non-reparse component. Reconfirm the one
    // external lookup, the drive letter, against the held volume root.
    let root = pin.ancestors.first().unwrap_or(&pin.leaf);
    let identity = file_identity_typed(root, true)
        .map_err(|error| CustodyCheckError::from(error).into_invalidation(REFUSAL))?
        .0;
    verify_root(&pin.path.as_str()[..3], identity).map_err(|error| error.into_invalidation(REFUSAL))
}

pub(super) fn protected_directory(dir: &File, owner: PSID) -> bool {
    protected_object(dir, Some(owner))
}

pub(super) fn protected_system_object(file: &File) -> bool {
    protected_object(file, None)
}

fn protected_object(dir: &File, owner: Option<PSID>) -> bool {
    ObjectSecurity::query(dir).is_some_and(|security| security.protected(owner))
}

/// Access a principal that is not a trusted writer may hold.
const READ_ONLY_ACCESS: u32 =
    FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | GENERIC_READ | GENERIC_EXECUTE;
/// A larger DACL is refused before any entry is read.
const MAX_DACL_ENTRIES: u16 = 64;

/// The owner SID and DACL of one object. Both pointers lead into the
/// `LocalAlloc` descriptor held here, which frees it exactly once on drop.
struct ObjectSecurity {
    owner: PSID,
    dacl: *const ACL,
    _descriptor: LocalSecurity,
}

impl ObjectSecurity {
    fn query(file: &File) -> Option<Self> {
        use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
        let (mut owner, mut dacl, mut descriptor) = (null_mut(), null_mut(), null_mut());
        // SAFETY: the borrowed handle and every out pointer live through the
        // call. A failed query allocates nothing. Success transfers one
        // descriptor, owned at once, that backs the returned SID and DACL.
        unsafe {
            let status = GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &raw mut owner,
                null_mut(),
                &raw mut dacl,
                null_mut(),
                &raw mut descriptor,
            );
            if status != ERROR_SUCCESS {
                return None;
            }
            Some(Self {
                owner,
                dacl: dacl.cast_const(),
                _descriptor: LocalSecurity::from_raw(descriptor),
            })
        }
    }

    /// `owner` is the enrolled account SID, live for this call.
    fn protected(&self, owner: Option<PSID>) -> bool {
        self.policy(owner).is_some_and(|policy| policy.protected())
    }

    /// Reads the owner and every DACL entry while the descriptor is live.
    /// A null owner or DACL, an oversized DACL or an unreadable entry is
    /// `None`.
    fn policy(&self, owner: Option<PSID>) -> Option<DaclPolicy> {
        if self.dacl.is_null() || self.owner.is_null() {
            return None;
        }
        // SAFETY: the owner SID and DACL point into `self`'s descriptor, which
        // outlives this borrow, and an enrolled `owner` is a live account SID.
        // GetAce checks each index against AceCount and returns an entry
        // inside the DACL. Its header is read before the type-specific body.
        unsafe {
            let trusted_writer = |sid| {
                IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
                    || IsWellKnownSid(sid, WinLocalSystemSid) != 0
            };
            let owner_trusted = owner.is_some_and(|owner| EqualSid(self.owner, owner) != 0)
                || trusted_writer(self.owner);
            let count = (*self.dacl).AceCount;
            if count > MAX_DACL_ENTRIES {
                return None;
            }
            let mut entries = Vec::with_capacity(usize::from(count));
            for index in 0..u32::from(count) {
                let mut ace = null_mut();
                if GetAce(self.dacl, index, &raw mut ace) == 0 {
                    return None;
                }
                entries.push(match u32::from((*ace.cast::<ACE_HEADER>()).AceType) {
                    ACCESS_DENIED_ACE_TYPE => DaclEntry::Denied,
                    ACCESS_ALLOWED_ACE_TYPE => {
                        let allow = &*ace.cast::<ACCESS_ALLOWED_ACE>();
                        let sid = std::ptr::addr_of!(allow.SidStart).cast_mut().cast();
                        DaclEntry::Allowed {
                            mask: allow.Mask,
                            trusted: trusted_writer(sid),
                        }
                    }
                    _ => DaclEntry::Unsupported,
                });
            }
            Some(DaclPolicy {
                owner_trusted,
                entries,
            })
        }
    }
}

/// One DACL entry, classified while its descriptor was live.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DaclEntry {
    Denied,
    Allowed { mask: u32, trusted: bool },
    Unsupported,
}

impl DaclEntry {
    fn admitted(self) -> bool {
        match self {
            Self::Denied => true,
            Self::Allowed { mask, trusted } => mask & !READ_ONLY_ACCESS == 0 || trusted,
            Self::Unsupported => false,
        }
    }
}

/// Untrusted principals cannot change the DACL, delete children or add
/// entries. The verified `CurrentUser` token and its child have no enabled
/// administrators group. Same-account tampering is outside this boundary.
#[derive(Debug)]
struct DaclPolicy {
    /// The owner is the enrolled account, Administrators or `LocalSystem`.
    owner_trusted: bool,
    entries: Vec<DaclEntry>,
}

impl DaclPolicy {
    fn protected(&self) -> bool {
        self.owner_trusted && self.entries.iter().copied().all(DaclEntry::admitted)
    }
}

impl Bundle {
    fn add_file(&mut self, name: &str) -> Result<&File, NativeRefusal> {
        let parent = if let Some((path, _)) = name.rsplit_once('/') {
            let mut parent = &self.root.leaf;
            let mut key = String::new();
            for part in path.split('/') {
                if !key.is_empty() {
                    key.push('/');
                }
                key.push_str(part);
                if !self.directories.contains_key(&key) {
                    if self.directories.len() >= MAX_DIRECTORIES {
                        return Err(REFUSAL);
                    }
                    let dir = open_relative(parent, part, Node::Directory, false, false)
                        .map_err(|_| REFUSAL)?;
                    file_identity(&dir, true).map_err(|_| REFUSAL)?;
                    self.directories.insert(key.clone(), dir);
                }
                parent = &self.directories[&key];
            }
            parent
        } else {
            &self.root.leaf
        };
        let name_leaf = name.rsplit('/').next().ok_or(REFUSAL)?;
        let file =
            open_relative(parent, name_leaf, Node::File, false, false).map_err(|_| REFUSAL)?;
        file_identity(&file, false).map_err(|_| REFUSAL)?;
        let size = file.metadata().map_err(|_| REFUSAL)?.len();
        if self.files.insert(name.to_owned(), (file, size)).is_some() {
            return Err(REFUSAL);
        }
        Ok(&self.files[name].0)
    }

    #[cfg(test)]
    pub(in crate::vm::windows) fn empty_fixture(root: &LocalPath) -> Self {
        Self::open(root).unwrap()
    }

    fn open(root: &LocalPath) -> Result<Self, NativeRefusal> {
        Ok(Self {
            root: PathPin::open(root, true, false).map_err(|_| REFUSAL)?,
            directories: BTreeMap::new(),
            files: BTreeMap::new(),
        })
    }

    fn payload(
        &mut self,
        manifest: &[u8],
        count: usize,
        deadline: Instant,
        roles: &[(&str, ArtifactPin)],
    ) -> Result<u64, NativeRefusal> {
        let entries = parse_manifest(manifest, count).ok_or(REFUSAL)?;
        // A role must exist under its exact spelling even if all other
        // payload entries have valid hashes.
        if roles.iter().any(|&(role, pin)| {
            !entries
                .iter()
                .any(|&(name, hash)| name == role && hash == pin.sha256)
        }) {
            return Err(REFUSAL);
        }
        let mut total = 0u64;
        for (name, expected) in entries {
            timely(deadline)?;
            let mut file = self.add_file(name)?;
            let size = file.metadata().map_err(|_| REFUSAL)?.len();
            total = total
                .checked_add(size)
                .filter(|total| *total <= MAX_PAYLOAD_BYTES && size <= MAX_PAYLOAD_FILE)
                .ok_or(REFUSAL)?;
            if roles
                .iter()
                .any(|&(role, pin)| name == role && size != pin.size)
            {
                return Err(REFUSAL);
            }
            file.seek(SeekFrom::Start(0)).map_err(|_| REFUSAL)?;
            let input = BoundedFile {
                inner: file,
                deadline,
            };
            if !matches!(
                ArtifactPin {
                    size,
                    sha256: expected
                }
                .verify(input, MAX_PAYLOAD_FILE),
                Ok(true)
            ) {
                return Err(REFUSAL);
            }
        }
        self.check(deadline)?;
        Ok(total)
    }
}

fn timely(deadline: Instant) -> Result<(), NativeRefusal> {
    timely_typed(deadline).map_err(NativeRefusal::from)
}

fn timely_typed(deadline: Instant) -> Result<(), Invalidation> {
    timely_at(deadline, &mut Instant::now)
}

fn timely_at(deadline: Instant, now: &mut impl FnMut() -> Instant) -> Result<(), Invalidation> {
    (now() < deadline)
        .then_some(())
        .ok_or(Invalidation::Indeterminate(REFUSAL))
}

struct BoundedFile<'a> {
    inner: &'a File,
    deadline: Instant,
}

impl Read for BoundedFile<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if Instant::now() >= self.deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.inner.read(buffer)
    }
}

pub(in crate::vm::windows) fn collect(
    root: &LocalPath,
) -> Result<(Distribution, Bundle), NativeRefusal> {
    use crate::vm::qemu_distribution::STOCK;

    collect_exact(
        root,
        STOCK.manifest,
        STOCK.receipt,
        STOCK.payload_files,
        &[
            ("qemu-system-x86_64.exe", STOCK.system),
            ("qemu-img.exe", STOCK.image),
        ],
    )
}

/// A separate read-only inventory lane. Stock trial callers continue to use
/// `collect`; the patched proof grants no launch or TEST authority.
pub(super) struct PatchedBundle {
    pub(super) bundle: Bundle,
    pub(super) review: ReviewedEgressBuild,
}

impl PatchedBundle {
    pub(super) fn hold(
        root: &LocalPath,
        binary: crate::vm::public_egress::QualifiedEgressBinary,
        owner: PSID,
    ) -> Result<Self, NativeRefusal> {
        let pins = binary.pin();
        let review = *REVIEWED_EGRESS_BUILDS
            .iter()
            .find(|build| build.qemu == pins.qemu && build.receipt == pins.receipt)
            .ok_or(REFUSAL)?;
        let (_, bundle) = collect_exact(
            root,
            review.manifest,
            review.receipt,
            review.payload_count,
            &review.execution_roles(),
        )?;
        bundle.protected(owner, Instant::now() + INVENTORY_TIME)?;
        Ok(Self { bundle, review })
    }
}

fn collect_exact(
    root: &LocalPath,
    manifest_pin: ArtifactPin,
    receipt_pin: ArtifactPin,
    count: usize,
    roles: &[(&str, ArtifactPin)],
) -> Result<(Distribution, Bundle), NativeRefusal> {
    let deadline = Instant::now() + INVENTORY_TIME;
    let mut bundle = Bundle::open(root)?;
    let receipt =
        read_bounded(bundle.add_file("RECEIPT.txt")?, receipt_pin.size).map_err(|_| REFUSAL)?;
    let manifest = read_bounded(bundle.add_file("MANIFEST.sha256")?, manifest_pin.size)
        .map_err(|_| REFUSAL)?;
    let receipt_hash: [u8; 32] = Sha256::digest(&receipt).into();
    let manifest_hash: [u8; 32] = Sha256::digest(&manifest).into();
    if receipt.len() as u64 != receipt_pin.size
        || receipt_hash != receipt_pin.sha256
        || manifest.len() as u64 != manifest_pin.size
        || manifest_hash != manifest_pin.sha256
    {
        return Err(REFUSAL);
    }

    let payload_bytes = bundle.payload(&manifest, count, deadline, roles)?;
    Ok((
        Distribution {
            receipt: receipt_hash,
            receipt_bytes: receipt_pin.size,
            manifest: manifest_hash,
            manifest_bytes: manifest_pin.size,
            payload_files: u16::try_from(count).map_err(|_| REFUSAL)?,
            payload_bytes,
        },
        bundle,
    ))
}

fn valid_manifest_name(name: &str) -> bool {
    // Treat commas like underscores for spelling validation only. The original
    // name is used for uniqueness, held relative opens and inventory checks.
    !name.is_empty()
        && name.len() <= 180
        && !name.contains(['\\', ':'])
        && LocalPath::parse(&format!("D:\\{}", name.replace(',', "_"))).is_ok()
}

fn parse_manifest(bytes: &[u8], count: usize) -> Option<Vec<(&str, [u8; 32])>> {
    if bytes.len() > MAX_MANIFEST_BYTES || count > PAYLOAD_ENTRIES {
        return None;
    }
    let raw = std::str::from_utf8(bytes).ok()?;
    let mut entries = Vec::with_capacity(count);
    let mut seen = BTreeSet::from(["manifest.sha256".to_owned(), "receipt.txt".to_owned()]);
    for line in raw.lines() {
        let (digest, name) = line.split_once("  ")?;
        if entries.len() == count
            || !valid_manifest_name(name)
            || !seen.insert(name.to_ascii_lowercase())
        {
            return None;
        }
        entries.push((name, sha256_spelling(digest)?));
    }
    (entries.len() == count).then_some(entries)
}

fn sha256_spelling(digest: &str) -> Option<[u8; 32]> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut bytes = [0; 32];
    hex::decode_to_slice(digest, &mut bytes).ok()?;
    Some(bytes)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::fs;

    pub(super) const NAME: &str = "share/Firmware,ROM.bin";
    const BYTES: &[u8] = b"reviewed firmware fixture";

    pub(in crate::vm::windows::qualification) struct Fixture {
        pub(in crate::vm::windows::qualification) root: tempfile::TempDir,
        path: LocalPath,
        manifest: String,
        count: usize,
    }

    impl Fixture {
        pub(in crate::vm::windows::qualification) fn new() -> Self {
            Self::with_payload(NAME, BYTES)
        }

        pub(in crate::vm::windows::qualification) fn with_payload(
            name: &str,
            bytes: &[u8],
        ) -> Self {
            Self::with_payloads(&[(name, bytes)])
        }

        pub(in crate::vm::windows::qualification) fn with_payloads(
            files: &[(&str, &[u8])],
        ) -> Self {
            let root = tempfile::tempdir().unwrap();
            let path = local(root.path().to_str().unwrap()).unwrap();
            let mut manifest = String::new();
            for (name, bytes) in files {
                use std::fmt::Write;
                let file = root.path().join(name);
                fs::create_dir_all(file.parent().unwrap()).unwrap();
                fs::write(file, bytes).unwrap();
                writeln!(manifest, "{}  {name}", hex::encode(Sha256::digest(bytes))).unwrap();
            }
            fs::write(root.path().join("RECEIPT.txt"), b"receipt").unwrap();
            fs::write(root.path().join("MANIFEST.sha256"), &manifest).unwrap();
            Self {
                root,
                path,
                manifest,
                count: files.len(),
            }
        }

        pub(in crate::vm::windows::qualification) fn inspect(
            &self,
            deadline: Instant,
        ) -> Result<Bundle, NativeRefusal> {
            let mut bundle = Bundle::open(&self.path)?;
            bundle.add_file("RECEIPT.txt")?;
            bundle.add_file("MANIFEST.sha256")?;
            bundle.payload(self.manifest.as_bytes(), self.count, deadline, &[])?;
            Ok(bundle)
        }

        pub(in crate::vm::windows::qualification) fn collect_with_receipt(
            &self,
            receipt: ArtifactPin,
        ) -> Result<(Distribution, Bundle), NativeRefusal> {
            let manifest = ArtifactPin {
                size: self.manifest.len() as u64,
                sha256: Sha256::digest(self.manifest.as_bytes()).into(),
            };
            collect_exact(&self.path, manifest, receipt, self.count, &[])
        }

        fn refuse(&self) {
            assert_eq!(
                self.inspect(Instant::now() + INVENTORY_TIME).err(),
                Some(REFUSAL)
            );
        }
    }

    #[test]
    fn opening_qemu_requires_the_enrolled_image_identity() {
        const IMAGE: &str = "qemu-system-x86_64.exe";
        let fixture = Fixture::with_payload(IMAGE, b"identical image bytes");
        let replacement = Fixture::with_payload(IMAGE, b"identical image bytes");
        let deadline = Instant::now() + INVENTORY_TIME;
        let selected = fixture.inspect(deadline).unwrap();
        let replacement_bundle = replacement.inspect(deadline).unwrap();

        let image = selected.open_image(IMAGE).unwrap();
        assert_eq!(image.identity, selected.identity(IMAGE).unwrap());
        let substituted = Bundle {
            root: replacement_bundle.root,
            ..selected
        };
        assert_eq!(substituted.open_image(IMAGE).err(), Some(REFUSAL));
    }

    #[test]
    fn manifest_is_bounded_and_refuses_aliases_and_duplicate_names() {
        let digest = "a".repeat(64);
        let valid = format!("{digest}  tools/a,b.exe\r\n{digest}  z.dll\r\n");
        assert_eq!(
            parse_manifest(valid.as_bytes(), 2).unwrap()[0].0,
            "tools/a,b.exe"
        );
        for name in [
            "",
            "tools/../a,b.exe",
            "tools/./a,b.exe",
            "tools//a,b.exe",
            "tools/a,b.exe/",
            "C:/a,b.exe",
            "/a,b.exe",
            r"a\z,b.dll",
            "tools/A,B.exe",
            "tools/NUL.a,b",
            "COM1/tools/a,b.exe",
            "tools/a,b.exe.",
            "tools/a,b.exe ",
            "receipt.txt",
            "z,b.dll:ads",
        ] {
            let bad = format!("{digest}  tools/a,b.exe\n{digest}  {name}\n");
            assert!(parse_manifest(bad.as_bytes(), 2).is_none(), "{name:?}");
        }
        let too_long = format!("{digest}  {},\n", "a".repeat(180));
        assert!(parse_manifest(too_long.as_bytes(), 1).is_none());
        assert!(parse_manifest(valid.as_bytes(), 1).is_none());
        assert!(parse_manifest(&vec![b'a'; MAX_MANIFEST_BYTES + 1], 2).is_none());
    }

    pub(in crate::vm::windows::qualification) const READ_ONLY: &str =
        "D:P(A;OICI;GRGX;;;WD)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    pub(in crate::vm::windows::qualification) const WRITABLE: &str = "D:P(A;OICI;GA;;;WD)";

    mod acl_fixture {
        use super::*;

        pub(super) struct Sid {
            raw: String,
            allocation: LocalSid,
        }

        impl Sid {
            pub(super) fn parse(text: &str) -> Self {
                Self {
                    raw: text.to_owned(),
                    allocation: canonical_sid(text).unwrap(),
                }
            }

            pub(super) fn allocation_ptr(&self) -> PSID {
                self.allocation.0
            }

            /// `dacl` owned by this SID, as `GetSecurityInfo` would report it.
            pub(super) fn owning(&self, dacl: &str) -> ObjectSecurity {
                ObjectSecurity::from_sddl(&format!("O:{}{dacl}", self.raw))
            }
        }

        impl ObjectSecurity {
            /// A converted descriptor stands in for the `GetSecurityInfo` one.
            pub(super) fn from_sddl(sddl: &str) -> Self {
                use windows_sys::Win32::Security::GetSecurityDescriptorOwner;
                let descriptor = LocalSecurity::parse(sddl).unwrap();
                let raw: PSECURITY_DESCRIPTOR = descriptor.as_ptr();
                let (mut owner, mut dacl) = (null_mut(), null_mut());
                let (mut present, mut defaulted) = (0, 0);
                // SAFETY: `descriptor` owns the converted descriptor through both
                // reads and every output is writable. The SID and DACL point into
                // it and move with it into the result.
                unsafe {
                    succeeded(GetSecurityDescriptorOwner(
                        raw,
                        &raw mut owner,
                        &raw mut defaulted,
                    ))
                    .unwrap();
                    succeeded(GetSecurityDescriptorDacl(
                        raw,
                        &raw mut present,
                        &raw mut dacl,
                        &raw mut defaulted,
                    ))
                    .unwrap();
                }
                Self {
                    owner,
                    dacl: dacl.cast_const(),
                    _descriptor: descriptor,
                }
            }

            pub(super) fn is_protected(&self, enrolled_owner: &Sid) -> bool {
                self.protected(Some(enrolled_owner.allocation_ptr()))
            }
        }
    }

    use acl_fixture::Sid;

    pub(in crate::vm::windows::qualification) fn set_dacl(path: &Path, sddl: &str) {
        use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetNamedSecurityInfoW};
        let descriptor = ObjectSecurity::from_sddl(sddl);
        assert_eq!(
            // SAFETY: the terminated path is live and the DACL points into
            // `descriptor`, which outlives the call.
            unsafe {
                SetNamedSecurityInfoW(
                    wide(path).as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    descriptor.dacl,
                    null_mut(),
                )
            },
            ERROR_SUCCESS
        );
    }

    #[test]
    fn directory_policy_requires_an_enrolled_or_system_owner() {
        let owner = Sid::parse("S-1-5-21-1-2-3-1001");
        let foreign = Sid::parse("S-1-5-21-1-2-3-1002");
        let system = Sid::parse("S-1-5-18");
        let admins = Sid::parse("S-1-5-32-544");
        assert!(owner.owning(READ_ONLY).is_protected(&owner));
        assert!(system.owning(READ_ONLY).is_protected(&owner));
        assert!(admins.owning(READ_ONLY).is_protected(&owner));
        assert!(!foreign.owning(READ_ONLY).is_protected(&owner));
        // A system object has no enrolled owner to match.
        assert!(system.owning(READ_ONLY).protected(None));
        assert!(!owner.owning(READ_ONLY).protected(None));
    }

    #[test]
    fn directory_policy_refuses_unknown_ace_types() {
        let owner = Sid::parse("S-1-5-21-1-2-3-1001");
        let acl =
            owner.owning("D:P(OD;;GW;a5140930-5512-42d8-aa70-7d472a726228;;WD)(A;;GRGX;;;WD)");
        assert!(!acl.is_protected(&owner));
    }

    #[test]
    fn directory_policy_refuses_own_sid_writes_inherit_only_writes_and_null_dacl() {
        let raw = "S-1-5-21-1-2-3-1001";
        let owner = Sid::parse(raw);
        for sddl in [
            format!("D:P(A;;GRGX;;;WD)(A;;GW;;;{raw})"),
            "D:P(A;;GRGX;;;WD)(A;OICIIO;GA;;;CO)".to_owned(),
            "D:P(D;;GW;;;WD)(A;;GRGW;;;WD)".to_owned(),
            "D:NO_ACCESS_CONTROL".to_owned(),
        ] {
            assert!(!owner.owning(&sddl).is_protected(&owner), "{sddl}");
        }
    }

    #[test]
    fn directory_policy_reads_the_whole_bounded_dacl_and_needs_an_owner() {
        let owner = Sid::parse("S-1-5-21-1-2-3-1001");
        let dacl = |count| format!("D:P{}", "(A;;GRGX;;;WD)".repeat(count));
        let full = owner.owning(&dacl(usize::from(MAX_DACL_ENTRIES)));
        let policy = full.policy(Some(owner.allocation_ptr())).unwrap();
        assert_eq!(policy.entries.len(), usize::from(MAX_DACL_ENTRIES));
        assert!(policy.protected());
        let oversized = owner.owning(&dacl(usize::from(MAX_DACL_ENTRIES) + 1));
        assert!(oversized.policy(Some(owner.allocation_ptr())).is_none());
        assert!(!oversized.is_protected(&owner));
        // An empty protected DACL denies everyone, so it admits no writer.
        assert!(owner.owning("D:P").is_protected(&owner));
        // A descriptor without an owner is refused even with a read-only DACL.
        let ownerless = ObjectSecurity::from_sddl(READ_ONLY);
        assert!(ownerless.policy(Some(owner.allocation_ptr())).is_none());
        assert!(!ownerless.is_protected(&owner));
        // Writable trusted entries are classified as trusted, not refused.
        let entries = owner
            .owning("D:P(D;;GW;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;GA;;;WD)")
            .policy(Some(owner.allocation_ptr()))
            .unwrap()
            .entries;
        assert_eq!(entries[0], DaclEntry::Denied);
        assert!(matches!(
            entries[1..],
            [
                DaclEntry::Allowed { trusted: true, .. },
                DaclEntry::Allowed { trusted: true, .. },
                DaclEntry::Allowed { trusted: false, .. },
            ]
        ));
    }

    #[test]
    fn dacl_entries_admit_denials_reads_and_trusted_writers_only() {
        let write = windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_WRITE;
        assert!(DaclEntry::Denied.admitted());
        assert!(!DaclEntry::Unsupported.admitted());
        for mask in [
            0,
            FILE_GENERIC_READ,
            GENERIC_READ | GENERIC_EXECUTE,
            READ_ONLY_ACCESS,
        ] {
            for trusted in [false, true] {
                assert!(DaclEntry::Allowed { mask, trusted }.admitted(), "{mask:#x}");
            }
        }
        for mask in [write, READ_ONLY_ACCESS | 0x4, u32::MAX] {
            assert!(
                !DaclEntry::Allowed {
                    mask,
                    trusted: false
                }
                .admitted(),
                "{mask:#x}"
            );
            assert!(
                DaclEntry::Allowed {
                    mask,
                    trusted: true
                }
                .admitted(),
                "{mask:#x}"
            );
        }
    }

    #[test]
    fn dacl_policy_requires_a_trusted_owner_and_every_entry() {
        let read = DaclEntry::Allowed {
            mask: READ_ONLY_ACCESS,
            trusted: false,
        };
        let writer = DaclEntry::Allowed {
            mask: u32::MAX,
            trusted: false,
        };
        let policy = |owner_trusted, entries: &[DaclEntry]| DaclPolicy {
            owner_trusted,
            entries: entries.to_vec(),
        };
        assert!(policy(true, &[]).protected());
        assert!(policy(true, &[DaclEntry::Denied, read]).protected());
        assert!(!policy(false, &[]).protected());
        assert!(!policy(false, &[read]).protected());
        assert!(!policy(true, &[read, writer]).protected());
        assert!(!policy(true, &[DaclEntry::Unsupported, read]).protected());
    }

    #[test]
    fn distribution_opens_and_lists_only_through_held_directories() {
        let held = Fixture::new();
        let sibling = Fixture::new();
        fs::remove_file(held.root.path().join(NAME)).unwrap();
        fs::write(sibling.root.path().join("share/sibling.bin"), BYTES).unwrap();
        assert!(sibling.root.path().join(NAME).is_file());
        held.refuse();

        fs::write(held.root.path().join(NAME), BYTES).unwrap();
        let mut bundle = held.inspect(Instant::now() + INVENTORY_TIME).unwrap();
        // The advisory spelling now points at a distinct directory with
        // an extra entry. Only the held tree may answer the inventory.
        bundle.root.path = sibling.path.clone();
        assert!(bundle.check(Instant::now() + INVENTORY_TIME).is_ok());
        fs::write(held.root.path().join("share/held-only.bin"), BYTES).unwrap();
        assert!(!sibling.root.path().join("share/held-only.bin").exists());
        assert_eq!(bundle.check(Instant::now() + INVENTORY_TIME), Err(REFUSAL));
    }

    #[test]
    fn directory_acl_excludes_writers_that_can_add_unlisted_entries() {
        let user = current_user().unwrap();
        let root = tempfile::tempdir().unwrap();
        let cases = [
            (
                "read-only",
                "D:P(A;;GRGX;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)",
                true,
            ),
            ("add-file", "D:P(A;;GRGXGW;;;WD)", false),
            ("add-dir", "D:P(A;;0x4;;;WD)(A;;GRGX;;;WD)", false),
        ];
        for (name, policy, protected) in cases {
            let descriptor = LocalSecurity::parse(policy).unwrap();
            let path = root.path().join(name);
            let created = create_directory(&wide(&path), Some(&descriptor));
            let error = io::Error::last_os_error();
            drop(descriptor);
            assert!(created != 0, "{error}");
            let held = open_directory(path.to_str().unwrap()).unwrap();
            assert_eq!(
                protected_directory(&held, user_sid(&user)),
                protected,
                "{name}"
            );
        }
    }

    #[test]
    fn inventory_accepts_exact_names_and_refuses_an_unpinned_receipt() {
        let f = Fixture::new();
        assert!(f.inspect(Instant::now() + INVENTORY_TIME).is_ok());
        assert_eq!(collect(&f.path).err(), Some(REFUSAL));
    }

    #[test]
    fn inventory_refuses_extra_root_and_nested_entries() {
        for extra in ["planted.dll", "share/preexisting.txt", "share/empty"] {
            let f = Fixture::new();
            let path = f.root.path().join(extra);
            if extra.ends_with("empty") {
                fs::create_dir(path).unwrap();
            } else {
                fs::write(path, b"unlisted").unwrap();
            }
            f.refuse();
        }
    }

    #[test]
    fn inventory_refuses_missing_renamed_and_case_variant_files() {
        for replacement in [
            None,
            Some("share/another.bin"),
            Some("share/firmware,rom.bin"),
        ] {
            let f = Fixture::new();
            let original = f.root.path().join(NAME);
            if let Some(replacement) = replacement {
                let intermediate = f.root.path().join("share/temp.bin");
                fs::rename(original, &intermediate).unwrap();
                fs::rename(intermediate, f.root.path().join(replacement)).unwrap();
            } else {
                fs::remove_file(original).unwrap();
            }
            f.refuse();
        }
    }

    #[test]
    fn inventory_refuses_wrong_size_and_same_size_wrong_digest() {
        for impostor in [vec![b'x'; BYTES.len() + 1], vec![b'x'; BYTES.len()]] {
            let f = Fixture::new();
            fs::write(f.root.path().join(NAME), impostor).unwrap();
            f.refuse();
        }
    }

    #[test]
    fn patched_inventory_binds_metadata_role_and_held_namespace() {
        let fixture = Fixture::with_payload("qemu-img.exe", BYTES);
        let pin = |bytes: &[u8]| ArtifactPin {
            sha256: Sha256::digest(bytes).into(),
            size: bytes.len() as u64,
        };
        let manifest = pin(fixture.manifest.as_bytes());
        let receipt = pin(b"receipt");
        let image = pin(BYTES);
        let inspect = |manifest, receipt, image| {
            collect_exact(
                &fixture.path,
                manifest,
                receipt,
                1,
                &[("qemu-img.exe", image)],
            )
        };
        let (_, held) = inspect(manifest, receipt, image).unwrap();
        let path = fixture.root.path().join("qemu-img.exe");
        assert!(OpenOptions::new().write(true).open(&path).is_err());
        assert!(fs::rename(&path, fixture.root.path().join("other")).is_err());
        drop(held);
        assert!(inspect(pin(b"wrong manifest"), receipt, image).is_err());
        assert!(inspect(manifest, pin(b"changed"), image).is_err());
        assert!(inspect(manifest, receipt, pin(b"wrong image")).is_err());
        assert!(
            inspect(
                manifest,
                receipt,
                ArtifactPin {
                    size: image.size + 1,
                    ..image
                }
            )
            .is_err()
        );
        let wrong_case = fixture.root.path().join("QEMU-IMG.EXE");
        let intermediate = fixture.root.path().join("intermediate.exe");
        fs::rename(&path, &intermediate).unwrap();
        fs::rename(&intermediate, &wrong_case).unwrap();
        assert!(inspect(manifest, receipt, image).is_err());
        fs::rename(&wrong_case, &intermediate).unwrap();
        fs::rename(&intermediate, &path).unwrap();
        let extra = fixture.root.path().join("extra.dll");
        fs::write(&extra, BYTES).unwrap();
        assert!(inspect(manifest, receipt, image).is_err());
        fs::remove_file(extra).unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::hard_link(&path, outside.path().join("alias.exe")).unwrap();
        assert!(inspect(manifest, receipt, image).is_err());
    }

    #[test]
    fn inventory_refuses_a_junction_even_when_its_target_bytes_match() {
        let f = Fixture::new();
        let target = tempfile::tempdir().unwrap();
        fs::write(target.path().join("Firmware,ROM.bin"), BYTES).unwrap();
        let junction = f.root.path().join("share");
        fs::remove_file(f.root.path().join(NAME)).unwrap();
        fs::remove_dir(&junction).unwrap();
        let result = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(target.path())
            .output()
            .unwrap();
        assert!(result.status.success());
        f.refuse();
        fs::remove_dir(junction).unwrap();
    }

    #[test]
    fn held_payload_blocks_replacement_and_recheck_notices_new_names() {
        let f = Fixture::new();
        let deadline = || Instant::now() + INVENTORY_TIME;
        let held = f.inspect(deadline()).unwrap();
        let listed = f.root.path().join(NAME);
        let extra = f.root.path().join("share/new.bin");
        assert!(fs::remove_file(&listed).is_err());
        assert!(OpenOptions::new().write(true).open(&listed).is_err());
        fs::write(&extra, b"replacement attempt").unwrap();
        assert!(fs::rename(&extra, &listed).is_err());
        assert_eq!(held.check(deadline()), Err(REFUSAL));
        fs::remove_file(&extra).unwrap();
        assert_eq!(held.check(deadline()), Ok(()));
        drop(held);
        fs::write(&extra, b"replacement control").unwrap();
        fs::rename(extra, listed).unwrap();
        f.refuse();
    }

    #[test]
    fn limits_refuse_oversized_payload_manifest_and_elapsed_inventory() {
        let f = Fixture::new();
        assert_eq!(f.inspect(Instant::now()).err(), Some(REFUSAL));
        let deadline = Instant::now() + INVENTORY_TIME;
        let mut bundle = Bundle::open(&f.path).unwrap();
        assert_eq!(
            bundle.payload(&vec![0; MAX_MANIFEST_BYTES + 1], 1, deadline, &[]),
            Err(REFUSAL)
        );
        assert!(parse_manifest(f.manifest.as_bytes(), PAYLOAD_ENTRIES + 1).is_none());
        OpenOptions::new()
            .write(true)
            .open(f.root.path().join(NAME))
            .unwrap()
            .set_len(MAX_PAYLOAD_FILE + 1)
            .unwrap();
        f.refuse();
    }

    #[test]
    fn binding_confirms_mismatch_keeps_io_indeterminate_and_latches_reverted_drift() {
        let temp = tempfile::tempdir().unwrap();
        let dir_path = local(temp.path().to_str().unwrap()).unwrap();
        let pin = PathPin::open(&dir_path, true, false).unwrap();
        assert_eq!(check_binding(&pin), Ok(()));

        // Real Win32 mismatch: the held root handle is a subdirectory on the
        // same volume rather than the volume's root object -> Confirmed.
        let mut mismatched = PathPin::open(&dir_path, true, false).unwrap();
        mismatched.ancestors[0] = open_directory(dir_path.as_str()).unwrap();
        assert_eq!(
            check_binding(&mismatched),
            Err(Invalidation::Confirmed(REFUSAL))
        );

        // Real Win32 API/I/O failure: an unmounted drive letter fails
        // GetVolumeNameForVolumeMountPointW -> Indeterminate.
        let mut unmounted = PathPin::open(&dir_path, true, false).unwrap();
        let bad_drive = unused_drive_root();
        unmounted.path = LocalPath::parse(&format!("{bad_drive}missing")).unwrap();
        assert_eq!(
            check_binding(&unmounted),
            Err(Invalidation::Indeterminate(REFUSAL))
        );

        // I/O failure through SelectionEpoch refuses without revoking, and the
        // same epoch admits the next clean refresh.
        let (io_epoch, sample) = open_test_epoch();
        let io_result = io_epoch.refresh(
            || {
                check_binding(&unmounted)?;
                Ok(sample)
            },
            || sample.captured,
        );
        assert_eq!(io_result, Err(Invalidation::Indeterminate(REFUSAL)));
        assert!(!io_epoch.effects_revoked());
        assert!(
            io_epoch
                .refresh(
                    || {
                        check_binding(&pin)?;
                        Ok(sample)
                    },
                    || sample.captured,
                )
                .is_ok()
        );

        // Observed-then-reverted binding drift latches Confirmed and keeps the
        // epoch unusable even after the drive binding matches again.
        let (drift_epoch, sample) = open_test_epoch();
        let drifted = drift_epoch.refresh(
            || {
                check_binding(&mismatched)?;
                Ok(sample)
            },
            || sample.captured,
        );
        assert_eq!(drifted, Err(Invalidation::Confirmed(REFUSAL)));
        assert!(drift_epoch.effects_revoked());
        // Revert to the matching pin; check_binding passes, but the epoch stays revoked.
        assert_eq!(check_binding(&pin), Ok(()));
        assert_eq!(
            drift_epoch.refresh(
                || {
                    check_binding(&pin)?;
                    Ok(sample)
                },
                || sample.captured,
            ),
            Err(Invalidation::Confirmed(NativeRefusal::QualificationMissing))
        );
        assert!(drift_epoch.effects_revoked());
        assert_admission_closed();
    }

    #[test]
    fn bundle_check_confirms_drift_keeps_timeout_indeterminate_and_latches_reverted_extra_file() {
        let f = Fixture::new();
        let held = f.inspect(Instant::now() + INVENTORY_TIME).unwrap();

        // An elapsed deadline fails closed as Indeterminate without revoking.
        let (timeout_epoch, sample) = open_test_epoch();
        let timed_out = timeout_epoch.refresh(
            || {
                held.check_typed(Instant::now())?;
                Ok(sample)
            },
            || sample.captured,
        );
        assert_eq!(timed_out, Err(Invalidation::Indeterminate(REFUSAL)));
        assert!(!timeout_epoch.effects_revoked());
        assert!(
            timeout_epoch
                .refresh(
                    || {
                        held.check_typed(Instant::now() + INVENTORY_TIME)?;
                        Ok(sample)
                    },
                    || sample.captured,
                )
                .is_ok()
        );

        // A synchronous directory read that starts before the deadline and
        // crosses it during the Win32 call returns Indeterminate (TimedOut),
        // never a terminal Confirmed result — even when the directory holds an
        // extra entry exceeding `max_entries`.
        let extra = f.root.path().join("share/unexpected.bin");
        fs::write(&extra, b"extra").unwrap();
        let share_dir = open_directory(f.root.path().join("share").to_str().unwrap()).unwrap();
        let base = Instant::now();
        let deadline = base + Duration::from_secs(1);
        let mut listing_ticks = 0usize;
        let mut listing_clock = || {
            listing_ticks += 1;
            // Tick 1 passes the pre-read check; tick 2 crosses the deadline
            // immediately after GetFileInformationByHandleEx returns.
            if listing_ticks >= 2 { deadline } else { base }
        };
        assert!(matches!(
            listing_bounded_with(&share_dir, 1, Some(deadline), &mut listing_clock),
            Err(ListingError::TimedOut)
        ));
        let mut ticks = 0usize;
        let mut crossing_clock = || {
            ticks += 1;
            if ticks >= 4 { deadline } else { base }
        };
        let crossed = timeout_epoch.refresh(
            || {
                held.check_typed_with(deadline, &mut crossing_clock)?;
                Ok(sample)
            },
            || sample.captured,
        );
        assert_eq!(crossed, Err(Invalidation::Indeterminate(REFUSAL)));
        assert!(!timeout_epoch.effects_revoked());

        // Even an observed `Unsafe` handle state (a file where a directory is
        // expected) must resolve as Indeterminate rather than Confirmed if the
        // deadline elapsed before classifying the handle result.
        let clean_fixture = Fixture::new();
        let mut wrong_dir_bundle = clean_fixture
            .inspect(Instant::now() + INVENTORY_TIME)
            .unwrap();
        wrong_dir_bundle.root.leaf =
            File::open(clean_fixture.root.path().join("RECEIPT.txt")).unwrap();
        let mut unsafe_ticks = 0usize;
        let mut late_unsafe_clock = || {
            unsafe_ticks += 1;
            if unsafe_ticks >= 2 { deadline } else { base }
        };
        assert_eq!(
            wrong_dir_bundle.check_typed_with(deadline, &mut late_unsafe_clock),
            Err(Invalidation::Indeterminate(REFUSAL))
        );
        // Before the deadline, the same unsafe handle state is Confirmed.
        assert_eq!(
            wrong_dir_bundle.check_typed_with(deadline, &mut || base),
            Err(Invalidation::Confirmed(REFUSAL))
        );

        // Observed-then-reverted extra file in the bundle directory latches Confirmed.
        let (drift_epoch, sample) = open_test_epoch();
        let drifted = drift_epoch.refresh(
            || {
                held.check_typed(Instant::now() + INVENTORY_TIME)?;
                Ok(sample)
            },
            || sample.captured,
        );
        assert_eq!(drifted, Err(Invalidation::Confirmed(REFUSAL)));
        assert!(drift_epoch.effects_revoked());

        // Delete the extra file so check_typed succeeds again; the epoch stays revoked.
        fs::remove_file(&extra).unwrap();
        assert_eq!(held.check_typed(Instant::now() + INVENTORY_TIME), Ok(()));
        assert_eq!(
            drift_epoch.refresh(
                || {
                    held.check_typed(Instant::now() + INVENTORY_TIME)?;
                    Ok(sample)
                },
                || sample.captured,
            ),
            Err(Invalidation::Confirmed(NativeRefusal::QualificationMissing))
        );
        assert!(drift_epoch.effects_revoked());
    }
}
