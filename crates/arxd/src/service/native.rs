//! Protected native observations and fixed macOS service endpoint creation.
use super::layout::{Error, Protection};
#[cfg(feature = "full")]
use super::{
    config::{Account, MAX_CONFIG_BYTES, OwnerTokens, Resolver, ServiceConfig},
    layout::{Layout, Policy, check_protection},
};
#[cfg(feature = "full")]
use std::io::Read;
use std::{fs::File, path::Path};
#[cfg(unix)]
#[path = "native_unix.rs"]
pub(super) mod os;
#[cfg(windows)]
#[path = "native_windows.rs"]
mod os;

#[cfg(target_os = "linux")]
#[path = "native/linux_test_selection.rs"]
#[cfg(feature = "full")]
pub(super) mod linux_test_selection;
#[cfg(target_os = "linux")]
#[cfg(feature = "full")]
pub(crate) mod ordinary;
#[cfg(all(test, target_os = "linux"))]
#[cfg(feature = "full")]
pub(super) use linux_test_selection::tests::ConfigFixture as LinuxTestConfigFixture;
#[cfg(target_os = "linux")]
#[cfg(feature = "full")]
pub(super) use linux_test_selection::{
    PrivateStage, read_installed_config, read_private_stage, read_public_selection,
};

// Also the protected account custody of the dormant D2-2 production
// account agreement (ADR 0101), which owns the only non-test caller.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(super) mod owner_handles;

#[cfg(target_os = "macos")]
#[path = "native_macos.rs"]
mod macos;

// Exercise the same pure macOS ACL/identity contracts on every test host.
#[cfg(all(test, not(target_os = "macos")))]
#[path = "native_macos_policy.rs"]
mod macos_policy;

/// The service's macOS extended-ACL check for an opened object: Ok only when
/// no ACL is present or it has no entries; retrieval failure is an error.
#[cfg(target_os = "macos")]
pub(crate) fn macos_empty_acl(file: &File) -> Result<(), Error> {
    use std::os::fd::AsRawFd;
    macos::empty_acl(file.as_raw_fd())
}

#[cfg(feature = "full")]
pub struct NativeResolver;
#[cfg(all(windows, test))]
pub(crate) use os::descriptor_protection as windows_descriptor_protection;
#[cfg(windows)]
pub(crate) use os::protection as windows_protection;
#[cfg(feature = "full")]
impl Resolver for NativeResolver {
    fn account(&self, value: &str) -> Result<Account, Error> {
        if value.is_empty() || value.len() > 256 || value.contains('\0') {
            return Err(Error::Identity);
        }
        os::account(value)
    }
    #[cfg(target_os = "linux")]
    fn linux_owner_account(&self, login: &str) -> Result<Account, Error> {
        os::linux_owner_account(login)
    }
    #[cfg(target_os = "macos")]
    fn revision(&self, value: &str) -> Result<Option<String>, Error> {
        macos::revision(value).map(Some)
    }
    fn workspace_safe(&self, value: &str) -> Result<bool, Error> {
        os::open(Path::new(value), true, false, false)
            .map(|_| true)
            .map_err(|_| Error::Workspace)
    }
}

/// ADR 0086 configure-time owner check: the `TokenUser` of this process's own
/// live token, never a SAM lookup. Linux owner configure (ADR 0091) uses the
/// account resolver instead, because `sudo` runs as root.
#[cfg(feature = "full")]
pub struct NativeOwnerTokens;
#[cfg(feature = "full")]
impl OwnerTokens for NativeOwnerTokens {
    #[cfg(windows)]
    fn caller(&self) -> Result<String, Error> {
        crate::local::current_identity().map_err(|_| Error::Identity)
    }
    #[cfg(not(windows))]
    fn caller(&self) -> Result<String, Error> {
        Err(Error::Config)
    }
}

/// A handle and its retained ancestry are kept alive together. Observations apply
/// to this opened object; they are not authority for a later path-based open.
pub struct Observed {
    file: File,
    _ancestors: Vec<File>,
    protection: Protection,
}
impl Observed {
    #[cfg(target_os = "linux")]
    #[cfg(feature = "full")]
    pub(super) fn linux_stamp(&self) -> std::io::Result<(u64, u64, u32, u32, u32)> {
        use std::os::unix::fs::MetadataExt;
        let m = self.file.metadata()?;
        Ok((m.dev(), m.ino(), m.uid(), m.gid(), m.mode()))
    }

    #[must_use]
    pub fn protection(&self) -> &Protection {
        &self.protection
    }
}

#[cfg(feature = "full")]
fn checked(path: &Path, directory: bool, policy: Policy, read: bool) -> Result<Observed, Error> {
    let observed = os::open(path, directory, read, true)?;
    check_protection(os::PLATFORM, policy, true, &observed.protection)?;
    Ok(observed)
}

/// Observe the fixed service layout. No arbitrary path override is exposed.
///
/// # Errors
///
/// Returns [`Error::Layout`] when the layout is for another platform or a path is
/// not the fixed layout, and [`Error::Permissions`] when an opened object's
/// protection does not match.
#[cfg(feature = "full")]
pub fn observe_layout(layout: &Layout) -> Result<Vec<Observed>, Error> {
    if layout.platform() != os::PLATFORM {
        return Err(Error::Layout);
    }
    let mut result = Vec::new();
    for path in layout.private_dirs() {
        result.push(checked(path, true, Policy::PrivateDirectory, false)?);
    }
    result.push(checked(
        layout.binary().parent().ok_or(Error::Layout)?,
        true,
        Policy::BinaryIntegrity,
        false,
    )?);
    result.push(checked(
        layout.binary(),
        false,
        Policy::BinaryIntegrity,
        false,
    )?);
    result.push(checked(layout.config(), false, Policy::PrivateFile, false)?);
    #[cfg(unix)]
    result.push(checked(
        layout.endpoint().parent().ok_or(Error::Layout)?,
        true,
        Policy::EndpointDirectory,
        false,
    )?);
    Ok(result)
}

/// ADR 0086 dashboard profile inputs: the held pins and the UI snapshot.
#[cfg(feature = "full")]
pub struct ObservedDashboard {
    /// The UI root (binary integrity) and the credential state directory
    /// (private), held while the dashboard serves.
    pub pins: Vec<Observed>,
    /// Every UI file as `/relative/path` and the bytes read from the same
    /// handle whose owner and DACL passed the binary-integrity policy.
    pub files: Vec<(String, Vec<u8>)>,
}

/// ADR 0086: observe the dashboard profile's fixed UI tree and its
/// service-owned credential state. The root ACL alone does not establish
/// trust in a descendant, so every directory and file of the UI tree is
/// opened without following reparse points and checked on its own handle,
/// and each file's bytes come from that same handle. The service serves this
/// snapshot from memory and never reopens the tree by path.
///
/// # Errors
///
/// Refuses a foreign platform layout, a missing path, a reparse point, a hard
/// link, an invalid name or type, a bound overrun, or protection that fails
/// either policy on any object.
#[cfg(feature = "full")]
pub fn observe_dashboard(layout: &Layout) -> Result<ObservedDashboard, Error> {
    if layout.platform() != os::PLATFORM {
        return Err(Error::Layout);
    }
    let dist = layout.dashboard_dist();
    let pins = vec![
        checked(&dist, true, Policy::BinaryIntegrity, false)?,
        checked(
            &layout.dashboard_state(),
            true,
            Policy::PrivateDirectory,
            false,
        )?,
    ];
    let files = dashboard_files(&dist)?;
    Ok(ObservedDashboard { pins, files })
}

#[cfg(feature = "full")]
pub(super) fn dashboard_files(dist: &Path) -> Result<Vec<(String, Vec<u8>)>, Error> {
    read_tree(dist, os::PLATFORM, |path, directory| {
        os::open(path, directory, !directory, true)
    })
}

/// Walks `root` with `open`, requiring the binary-integrity policy on every
/// opened directory and file. A directory handle stays held while its
/// entries are read, so it cannot be renamed or replaced meanwhile.
#[cfg(feature = "full")]
fn read_tree(
    root: &Path,
    platform: super::layout::Platform,
    open: impl Fn(&Path, bool) -> Result<Observed, Error>,
) -> Result<Vec<(String, Vec<u8>)>, Error> {
    struct Walk<'a, F> {
        platform: super::layout::Platform,
        open: &'a F,
        entries: usize,
        bytes: u64,
        files: Vec<(String, Vec<u8>)>,
    }
    impl<F: Fn(&Path, bool) -> Result<Observed, Error>> Walk<'_, F> {
        fn verified(&self, path: &Path, directory: bool) -> Result<Observed, Error> {
            let observed = (self.open)(path, directory)?;
            check_protection(
                self.platform,
                Policy::BinaryIntegrity,
                true,
                &observed.protection,
            )?;
            Ok(observed)
        }
        fn directory(&mut self, path: &Path, prefix: &str, depth: usize) -> Result<(), Error> {
            use crate::dashboard::{
                ASSET_DEPTH, ASSET_ENTRIES, ASSET_FILE_BYTES, ASSET_FILES, ASSET_TOTAL_BYTES,
                asset_segment,
            };
            if depth > ASSET_DEPTH {
                return Err(Error::Layout);
            }
            let _held = self.verified(path, true)?;
            for entry in std::fs::read_dir(path).map_err(|_| Error::Layout)? {
                self.entries += 1;
                if self.entries > ASSET_ENTRIES {
                    return Err(Error::Layout);
                }
                let entry = entry.map_err(|_| Error::Layout)?;
                let name = entry.file_name();
                let name = name
                    .to_str()
                    .filter(|name| asset_segment(name))
                    .ok_or(Error::Layout)?;
                let kind = entry.file_type().map_err(|_| Error::Layout)?;
                let child = path.join(name);
                let key = format!("{prefix}/{name}");
                if kind.is_dir() {
                    self.directory(&child, &key, depth + 1)?;
                } else if kind.is_file() {
                    if self.files.len() >= ASSET_FILES {
                        return Err(Error::Layout);
                    }
                    let observed = self.verified(&child, false)?;
                    let size = observed.file.metadata().map_err(|_| Error::Layout)?.len();
                    if size > ASSET_FILE_BYTES.min(ASSET_TOTAL_BYTES - self.bytes) {
                        return Err(Error::Layout);
                    }
                    let mut content = Vec::new();
                    (&observed.file)
                        .take(size + 1)
                        .read_to_end(&mut content)
                        .map_err(|_| Error::Layout)?;
                    if content.len() as u64 != size {
                        return Err(Error::Layout);
                    }
                    self.bytes += size;
                    self.files.push((key, content));
                } else {
                    // Symlinks, junctions and other reparse entries.
                    return Err(Error::Layout);
                }
            }
            Ok(())
        }
    }
    let mut walk = Walk {
        platform,
        open: &open,
        entries: 0,
        bytes: 0,
        files: Vec::new(),
    };
    walk.directory(root, "", 0)?;
    Ok(walk.files)
}

/// Test-only tree reader: the real no-follow handles, type, link and bound
/// checks of [`read_tree`] with synthetic ownership, because an unprivileged
/// test cannot create SYSTEM-owned objects. Paths in `untrusted` get a
/// protection that grants Users write access (Windows) or is world-writable
/// (Unix); everything else gets a trusted protection.
#[cfg(test)]
#[cfg(feature = "full")]
pub(super) fn read_fixture_tree(
    root: &Path,
    untrusted: &[std::path::PathBuf],
) -> Result<Vec<(String, Vec<u8>)>, Error> {
    use super::layout::Ace;
    read_tree(root, os::PLATFORM, |path, directory| {
        let mut observed = os::open(path, directory, !directory, false)?;
        let writable = untrusted.iter().any(|p| p == path);
        observed.protection = match observed.protection {
            Protection::Windows { .. } => Protection::Windows {
                owner: "S-1-5-18".into(),
                protected: true,
                dacl_present: true,
                aces: vec![
                    Ace::Allow {
                        sid: "S-1-5-18".into(),
                        mask: 0x001f_01ff,
                        inherit_only: false,
                    },
                    Ace::Allow {
                        sid: "S-1-5-32-545".into(),
                        // Modify for the tampered object, read/execute otherwise.
                        mask: if writable { 0x0013_01bf } else { 0x0012_00a9 },
                        inherit_only: false,
                    },
                ],
            },
            Protection::Unix { .. } => Protection::Unix {
                uid: 0,
                gid: 0,
                mode: match (writable, directory) {
                    (true, _) => 0o777,
                    (false, true) => 0o755,
                    (false, false) => 0o644,
                },
            },
        };
        Ok(observed)
    })
}

/// Protection and bytes come from the same no-follow handle. Only the fixed
/// config is read. The existing parser performs fresh identity/pin checks.
///
/// # Errors
///
/// Returns [`Error::Layout`] or [`Error::Permissions`] when the pinned files cannot
/// be opened, and [`Error::Config`], [`Error::Rights`], [`Error::Identity`], or
/// [`Error::Workspace`] when [`ServiceConfig::parse_inventory`] refuses the bytes.
#[cfg(feature = "full")]
pub fn read_config(layout: &Layout) -> Result<ServiceConfig, Error> {
    read_config_with(layout, &NativeResolver, || pinned_inventory(layout))
}

/// `arxd.service` on Linux: [`read_config`] with the service's own owner
/// resolver, which agrees every Linux owner lookup live (ADR 0101 D2-2).
///
/// # Errors
///
/// As [`read_config`].
#[cfg(target_os = "linux")]
#[cfg(feature = "full")]
pub(in crate::service) fn read_service_config(
    layout: &Layout,
    resolver: &impl Resolver,
) -> Result<ServiceConfig, Error> {
    read_config_with(layout, resolver, || pinned_inventory(layout))
}

// Entry reads the protected installed selector without resolving users or invoking the app.
#[cfg(target_os = "linux")]
#[cfg(feature = "full")]
pub(in crate::service) fn read_service_rights(
    layout: &Layout,
) -> Result<super::config::Rights, Error> {
    let (bytes, _pins) = pinned_inventory(layout)?;
    ServiceConfig::read_service_rights(&bytes)
}

#[cfg(feature = "full")]
fn pinned_inventory(layout: &Layout) -> Result<(Vec<u8>, Vec<Observed>), Error> {
    if layout.platform() != os::PLATFORM {
        return Err(Error::Layout);
    }
    let mut parents = Vec::new();
    for path in layout.private_dirs() {
        parents.push(checked(path, true, Policy::PrivateDirectory, false)?);
    }
    let mut opened = checked(layout.config(), false, Policy::PrivateFile, true)?;
    let bytes = bounded_read(&mut opened.file, Error::Config)?;
    // Reobserve the handle after reading, never reopen the symbolic path.
    check_protection(
        os::PLATFORM,
        Policy::PrivateFile,
        true,
        &os::protection(&opened.file)?,
    )?;
    parents.push(opened);
    Ok((bytes, parents))
}
// The actual native read's parser selection shares this acquisition seam.
#[cfg(feature = "full")]
fn read_config_with<P>(
    layout: &Layout,
    resolver: &impl Resolver,
    read: impl FnOnce() -> Result<(Vec<u8>, P), Error>,
) -> Result<ServiceConfig, Error> {
    let (bytes, _pins) = read()?;
    ServiceConfig::parse_inventory(&bytes, layout, resolver)
}
#[cfg(unix)]
#[cfg(feature = "full")]
pub(crate) fn endpoint_guard(layout: &Layout) -> Result<Observed, Error> {
    checked(
        layout.endpoint().parent().ok_or(Error::Layout)?,
        true,
        Policy::EndpointDirectory,
        false,
    )
}
/// Service-only macOS creation; Linux continues requiring the manager directory.
#[cfg(target_os = "macos")]
pub(crate) fn ensure_endpoint_directory(layout: &Layout) -> Result<Observed, Error> {
    require_service_identity()?;
    os::ensure_endpoint_directory(layout)
}
/// Service state is provisioned by the owner, never repaired or ACL-relaxed here.
/// `SQLite` uses a persistent TRUNCATE journal, so every mutable file can be
/// checked before the first write. Retain namespace pins for its entire life.
#[cfg(feature = "full")]
pub(crate) fn state_guard(layout: &Layout) -> Result<Vec<Observed>, Error> {
    require_service_identity()?;
    state_members(layout)
}
#[cfg(feature = "full")]
fn state_members(layout: &Layout) -> Result<Vec<Observed>, Error> {
    let mut pins = vec![checked(
        layout.state(),
        true,
        Policy::PrivateDirectory,
        false,
    )?];
    for name in [
        "activity.lock",
        "activity.sqlite3",
        "activity.sqlite3-journal",
    ] {
        let path = layout.state().join(name);
        #[cfg(windows)]
        let observed = os::open_state_file(&path)?;
        #[cfg(unix)]
        let observed = os::open(&path, false, false, true)?;
        check_protection(
            os::PLATFORM,
            Policy::PrivateFile,
            true,
            observed.protection(),
        )?;
        if name == "activity.sqlite3" {
            // SQLite may create WAL/SHM as soon as it opens a WAL-mode DB,
            // before our TRUNCATE pragma. Refuse that header before SQLite.
            let mut header = [0u8; 20];
            let mut file = &observed.file;
            let length = file.read(&mut header).map_err(|_| Error::Permissions)?;
            rollback_database_header(&header[..length])?;
        }
        pins.push(observed);
    }
    for name in ["activity.sqlite3-wal", "activity.sqlite3-shm"] {
        match std::fs::symlink_metadata(layout.state().join(name)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(Error::Permissions),
        }
    }
    Ok(pins)
}
// Owner start keeps state policies SYSTEM-private.
#[cfg(windows)]
#[cfg(feature = "full")]
pub(crate) fn owner_start_preflight(layout: &Layout) -> Result<(), Error> {
    start_preflight_with(
        || observe_layout(layout),
        || read_config(layout),
        || state_members(layout),
    )
}
#[cfg(any(windows, test))]
#[cfg(feature = "full")]
fn start_preflight_with<L, C, S>(
    layout: impl FnOnce() -> Result<L, Error>,
    config: impl FnOnce() -> Result<C, Error>,
    state: impl FnOnce() -> Result<S, Error>,
) -> Result<(), Error> {
    let _layout = layout()?;
    let _config = config()?;
    let _state = state()?;
    Ok(())
}
#[cfg(all(test, windows))]
#[cfg(feature = "full")]
pub(crate) fn state_fixture_pins(dir: &Path) -> anyhow::Result<Vec<Observed>> {
    let mut pins = vec![os::open_state_fixture(dir, true)?];
    for name in [
        "activity.lock",
        "activity.sqlite3",
        "activity.sqlite3-journal",
    ] {
        let path = dir.join(name);
        crate::security::private(&path)?;
        let pin = os::open_state_fixture(&path, false)?;
        let Protection::Windows { owner, .. } = pin.protection() else {
            anyhow::bail!("fixture platform");
        };
        anyhow::ensure!(*owner == crate::local::current_identity()?, "fixture owner");
        pins.push(pin);
    }
    Ok(pins)
}
#[cfg(feature = "full")]
pub(super) fn rollback_database_header(header: &[u8]) -> Result<(), Error> {
    if header.is_empty()
        || (header.len() == 20 && &header[..16] == b"SQLite format 3\0" && header[18..20] == [1, 1])
    {
        Ok(())
    } else {
        Err(Error::Permissions)
    }
}
#[cfg(test)]
#[cfg(feature = "full")]
mod database_header_tests {
    use super::*;
    #[test]
    fn service_refuses_wal_before_sqlite_can_create_unprotected_companions() {
        assert_eq!(rollback_database_header(&[]), Ok(()));
        let mut header = [0u8; 20];
        header[..16].copy_from_slice(b"SQLite format 3\0");
        header[18] = 1;
        header[19] = 1;
        assert_eq!(rollback_database_header(&header), Ok(()));
        for index in [18, 19] {
            header[index] = 2;
            assert_eq!(rollback_database_header(&header), Err(Error::Permissions));
            header[index] = 1;
        }
        assert_eq!(
            rollback_database_header(&header[..19]),
            Err(Error::Permissions)
        );
        header[0] = 0;
        assert_eq!(rollback_database_header(&header), Err(Error::Permissions));
    }
}
#[cfg(feature = "full")]
pub(crate) fn require_service_identity() -> Result<(), Error> {
    #[cfg(windows)]
    let valid = crate::local::current_identity().map_err(|_| Error::Permissions)? == "S-1-5-18";
    #[cfg(unix)]
    let valid = crate::unix_ffi::effective_uid() == 0 && crate::unix_ffi::effective_gid() == 0;
    if valid {
        Ok(())
    } else {
        Err(Error::Permissions)
    }
}
#[cfg(feature = "full")]
fn bounded_read(file: &mut impl Read, io_error: Error) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    file.take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| io_error)?;
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(Error::Config);
    }
    Ok(bytes)
}

/// Reject lexical aliases before the OS sees them. In particular `Path::components`
/// normalizes dots, so it must not be used as the validator.
pub(crate) fn components(path: &Path, windows: bool) -> Result<Vec<String>, Error> {
    let s = path.to_str().ok_or(Error::Layout)?;
    if s.len() > 4096 || s.contains('\0') {
        return Err(Error::Layout);
    }
    let normalized;
    let tail = if windows {
        normalized = s.replace('\\', "/");
        let b = normalized.as_bytes();
        if b.len() < 3 || !b[0].is_ascii_alphabetic() || &b[1..3] != b":/" {
            return Err(Error::Layout);
        }
        &normalized[3..]
    } else {
        if !s.starts_with('/') || s.contains('\\') {
            return Err(Error::Layout);
        }
        &s[1..]
    };
    let mut out = Vec::new();
    if tail.is_empty() {
        return Ok(out);
    }
    for c in tail.split('/') {
        if c.is_empty()
            || c == "."
            || c == ".."
            || c.chars().any(char::is_control)
            || (windows
                && (c.ends_with([' ', '.']) || c.contains([':', '<', '>', '"', '|', '?', '*'])))
        {
            return Err(Error::Layout);
        }
        if windows {
            let stem = c.split('.').next().unwrap_or("").to_ascii_uppercase();
            if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
                || ["COM", "LPT"].iter().any(|p| {
                    stem.strip_prefix(p).is_some_and(|n| {
                        matches!(
                            n,
                            "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                        )
                    })
                })
            {
                return Err(Error::Layout);
            }
        }
        out.push(c.to_owned());
    }
    if out.len() > 128 {
        return Err(Error::Layout);
    }
    Ok(out)
}

#[cfg(test)]
#[cfg(feature = "full")]
mod tests {
    use super::*;

    /// A canonical temporary tree (macOS `/var` is a symlink the no-follow
    /// walk refuses): `index.html` and `assets/app.js`.
    fn ui_fixture() -> (tempfile::TempDir, std::path::PathBuf) {
        #[cfg(unix)]
        let tmp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        #[cfg(not(unix))]
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("dashboard");
        std::fs::create_dir_all(root.join("assets")).unwrap();
        std::fs::write(root.join("index.html"), b"<!doctype html>").unwrap();
        std::fs::write(root.join("assets").join("app.js"), b"void 0;").unwrap();
        (tmp, root)
    }
    #[test]
    fn dashboard_tree_snapshot_reads_every_file_from_its_verified_handle() {
        let (_tmp, root) = ui_fixture();
        let mut files = read_fixture_tree(&root, &[]).unwrap();
        files.sort();
        assert_eq!(
            files,
            [
                ("/assets/app.js".to_owned(), b"void 0;".to_vec()),
                ("/index.html".to_owned(), b"<!doctype html>".to_vec()),
            ]
        );
        // The snapshot is what the dashboard serves.
        assert!(crate::dashboard::Assets::from_verified(files).is_ok());
    }
    #[test]
    fn dashboard_tree_refuses_a_descendant_that_fails_integrity() {
        let (_tmp, root) = ui_fixture();
        // A protected root does not vouch for a writable file or directory.
        for tampered in [
            root.join("assets").join("app.js"),
            root.join("assets"),
            root.join("index.html"),
            root.clone(),
        ] {
            assert_eq!(
                read_fixture_tree(&root, std::slice::from_ref(&tampered)),
                Err(Error::Permissions),
                "{} must fail integrity",
                tampered.display()
            );
        }
    }
    #[test]
    fn dashboard_tree_refuses_links_names_and_bounds() {
        let (_tmp, root) = ui_fixture();
        let extra = root.join("assets").join("extra.js");
        std::fs::write(&extra, b"1").unwrap();
        std::fs::hard_link(&extra, root.join("assets").join("alias.js")).unwrap();
        assert_eq!(
            read_fixture_tree(&root, &[]),
            Err(Error::Layout),
            "hard link"
        );
        std::fs::remove_file(root.join("assets").join("alias.js")).unwrap();
        std::fs::write(root.join(".hidden"), b"1").unwrap();
        assert_eq!(read_fixture_tree(&root, &[]), Err(Error::Layout), "name");
        std::fs::remove_file(root.join(".hidden")).unwrap();
        let mut deep = root.clone();
        for _ in 0..=crate::dashboard::ASSET_DEPTH {
            deep.push("d");
        }
        std::fs::create_dir_all(&deep).unwrap();
        assert_eq!(read_fixture_tree(&root, &[]), Err(Error::Layout), "depth");
        std::fs::remove_dir_all(root.join("d")).unwrap();
        assert!(read_fixture_tree(&root, &[]).is_ok());
    }
    #[cfg(unix)]
    #[test]
    fn dashboard_tree_refuses_a_symlinked_descendant() {
        let (tmp, root) = ui_fixture();
        std::fs::write(tmp.path().join("outside.js"), b"alert(1)").unwrap();
        std::os::unix::fs::symlink(tmp.path().join("outside.js"), root.join("evil.js")).unwrap();
        assert_eq!(read_fixture_tree(&root, &[]), Err(Error::Layout));
    }
    #[cfg(windows)]
    #[test]
    fn dashboard_tree_refuses_a_junction_descendant() {
        use std::os::windows::process::CommandExt;
        let (tmp, root) = ui_fixture();
        std::fs::create_dir(tmp.path().join("outside")).unwrap();
        std::fs::write(tmp.path().join("outside").join("evil.js"), b"alert(1)").unwrap();
        let cmd = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join("cmd.exe");
        assert!(
            std::process::Command::new(cmd)
                .current_dir(&root)
                .raw_arg(format!(
                    "/d /c mklink /J linked \"{}\"",
                    tmp.path().join("outside").display()
                ))
                .output()
                .unwrap()
                .status
                .success()
        );
        assert_eq!(read_fixture_tree(&root, &[]), Err(Error::Layout));
        std::fs::remove_dir(root.join("linked")).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn service_identity_guard_matches_process_identity_without_startup() {
        // Read-only observation. Never format the current user's identifier.
        let system = crate::local::current_identity().unwrap() == "S-1-5-18";
        let expected = if system {
            Ok(())
        } else {
            Err(Error::Permissions)
        };
        assert_eq!(require_service_identity(), expected);
    }
    #[test]
    fn lexical_aliases_refuse_before_open() {
        for p in [
            "relative", "/a/../b", "/a/./b", "//a", "/a//b", "/a/", "/a\0b",
        ] {
            assert!(components(Path::new(p), false).is_err());
        }
        for p in [
            r"C:relative",
            r"\\host\share",
            r"\\?\C:\a",
            r"C:\a\..\b",
            r"C:\a:stream",
            r"C:\NUL.txt",
            r"C:\COM1",
            r"C:\a.",
        ] {
            assert!(components(Path::new(p), true).is_err());
        }
        assert!(components(Path::new(r"C:\ordinary\file"), true).is_ok());
    }
    #[test]
    fn reads_are_bounded_even_if_metadata_lies() {
        assert_eq!(
            bounded_read(&mut &vec![0; MAX_CONFIG_BYTES][..], Error::Config)
                .unwrap()
                .len(),
            MAX_CONFIG_BYTES
        );
        assert_eq!(
            bounded_read(&mut &vec![0; MAX_CONFIG_BYTES + 1][..], Error::Config),
            Err(Error::Config)
        );
    }
    #[test]
    fn policy_negatives_cover_every_required_observation() {
        use super::super::layout::{Ace, Platform};
        let win = |owner: &str, protected, dacl_present, aces| Protection::Windows {
            owner: owner.into(),
            protected,
            dacl_present,
            aces,
        };
        for p in [
            win("S-1-5-32-544", true, true, vec![]),
            win("S-1-5-18", false, true, vec![]),
            win("S-1-5-18", true, false, vec![]),
            win("S-1-5-18", true, true, vec![Ace::Unsupported]),
            win(
                "S-1-5-18",
                true,
                true,
                vec![Ace::Allow {
                    sid: "S-1-1-0".into(),
                    mask: 0,
                    inherit_only: true,
                }],
            ),
        ] {
            assert_eq!(
                check_protection(Platform::Windows, Policy::PrivateFile, true, &p),
                Err(Error::Permissions)
            );
        }
        for (uid, gid, mode, safe) in [
            (1, 0, 0o600, true),
            (0, 1, 0o600, true),
            (0, 0, 0o644, true),
            (0, 0, 0o600, false),
        ] {
            assert_eq!(
                check_protection(
                    Platform::Linux,
                    Policy::PrivateFile,
                    safe,
                    &Protection::Unix { uid, gid, mode }
                ),
                Err(Error::Permissions)
            );
        }
    }
    #[test]
    fn rights_both_directions_and_pins_revalidate() {
        use super::super::{
            config::tests::{FakeResolver, fixture, parse},
            layout::Platform,
        };
        let mut v = fixture();
        v["rights"] = "admin".into();
        assert!(parse(v.clone(), &FakeResolver::default()).is_err());
        let c = parse(
            v,
            &FakeResolver {
                admin: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            c.revalidate(&Layout::for_test(Platform::Linux), &FakeResolver::default())
                .is_err()
        );
        let c = parse(fixture(), &FakeResolver::default()).unwrap();
        for r in [
            FakeResolver {
                admin: true,
                ..Default::default()
            },
            FakeResolver {
                changed: true,
                ..Default::default()
            },
            FakeResolver {
                safe: false,
                ..Default::default()
            },
            FakeResolver {
                group: true,
                ..Default::default()
            },
        ] {
            assert!(
                c.revalidate(&Layout::for_test(Platform::Linux), &r)
                    .is_err()
            );
        }
    }
    #[cfg(windows)]
    #[test]
    fn stock_system_directory_passes_trusted_ancestor_validation() {
        let path = std::path::PathBuf::from(
            std::env::var_os("SystemRoot").expect("Windows fixture requires SystemRoot"),
        )
        .join("System32");
        // System32 is a shared ancestor, not an Arxcovo final directory.
        let opened = os::open(&path, true, false, true)
            .unwrap_or_else(|error| panic!("stock system directory refused: {error:?}"));
        super::super::layout::check_windows_ancestor(opened.protection())
            .expect("System32 itself must be safe as a namespace ancestor");
        let layout = Layout::system().unwrap();
        for shared in [
            layout.binary().parent().unwrap().parent().unwrap(),
            layout
                .config()
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .parent()
                .unwrap(),
        ] {
            let opened = os::open(shared, true, false, true)
                .expect("stock known-folder ancestor must open read-only");
            super::super::layout::check_windows_ancestor(opened.protection())
                .expect("stock known-folder namespace policy");
        }
    }
    #[test]
    fn native_workspace_rejects_missing_and_aliases() {
        let r = NativeResolver;
        assert!(r.workspace_safe("relative-secret-marker").is_err());
        let temp = tempfile::tempdir().unwrap();
        // macOS /var is a link: this intentionally refuses rather than canonicalizing.
        let result = r.workspace_safe(temp.path().to_str().unwrap());
        #[cfg(not(target_os = "macos"))]
        assert_eq!(result, Ok(true));
        #[cfg(target_os = "macos")]
        let _ = result;
        assert!(
            r.workspace_safe(temp.path().join("missing").to_str().unwrap())
                .is_err()
        );
        assert!(r.account("secret-marker\0").is_err());
    }
}

// Diagnostic evidence only: these reads never relax an ancestor policy or
// establish installed-service acceptance. Keep output to public fixed labels.
#[cfg(all(test, target_os = "macos"))]
mod stock_directory_observations {
    use super::*;
    use std::os::fd::AsRawFd;

    #[test]
    fn fixed_system_directory_observations() {
        let mut rows = Vec::new();
        let mut controls = Vec::new();
        for (label, path, directory, expected) in [
            ("root", "/", true, true),
            ("library", "/Library", true, true),
            (
                "application_support",
                "/Library/Application Support",
                true,
                true,
            ),
            ("private", "/private", true, true),
            ("var", "/private/var", true, true),
            ("runtime_parent", "/private/var/run", true, false),
            ("logs", "/Library/Logs", true, true),
            ("launch_daemons", "/Library/LaunchDaemons", true, true),
            ("bin", "/bin", true, true),
            ("launchctl", "/bin/launchctl", false, true),
        ] {
            let observed = os::open(Path::new(path), directory, false, false)
                .unwrap_or_else(|_| panic!("fixed read-only observation required"));
            let empty_acl = macos::empty_acl(observed.file.as_raw_fd()).is_ok();
            let protection = os::protection(&observed.file);
            let ancestor = directory
                && protection.as_ref().is_ok_and(|p| {
                    super::super::layout::check_unix_ancestor(os::PLATFORM, p).is_ok()
                });
            let leaf = protection.as_ref().is_ok_and(|p| {
                check_protection(os::PLATFORM, Policy::BinaryIntegrity, true, p).is_ok()
            });
            rows.push(serde_json::json!({ "target": label,
                "empty_acl_confirmed": empty_acl,
                "per_directory_ancestor_accepts": ancestor,
                "leaf_binary_integrity_accepts": leaf }));
            controls.push((
                label,
                if directory {
                    ancestor == expected
                } else {
                    leaf == expected
                },
            ));
            if label == "application_support" {
                controls.push(("application_support leaf", !leaf));
            }
        }
        controls.push((
            "old runtime protected walk",
            matches!(
                os::open(Path::new("/private/var/run/arxcovo"), true, false, true),
                Err(Error::Permissions)
            ),
        ));
        let encoded = serde_json::to_string(&rows).unwrap();
        assert!(encoded.len() <= 4096);
        assert_eq!(rows.len(), 10);
        println!("ARXCOVO_STOCK_DIRECTORY_OBSERVATIONS={encoded}");
        for (label, accepted) in controls {
            assert!(accepted, "{label}");
        }
    }
}

#[cfg(test)]
#[cfg(feature = "full")]
mod owner_preflight_tests {
    use super::*;
    use std::cell::RefCell;
    #[test]
    fn native_read_parser_makes_only_client_observations() {
        use super::super::config::{AccountKind, tests::fixture};
        struct InventoryOnly(std::cell::Cell<usize>, std::cell::Cell<bool>);
        struct Pin<'a>(&'a std::cell::Cell<bool>);
        impl Drop for Pin<'_> {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }
        impl Resolver for InventoryOnly {
            fn account(&self, value: &str) -> Result<Account, Error> {
                assert_eq!(value, "1001");
                assert!(self.1.get(), "read pins retained during parser");
                self.0.set(self.0.get() + 1);
                Ok(Account {
                    identity: value.into(),
                    gid: Some(1001),
                    kind: AccountKind::User,
                    administrative: false,
                })
            }
            fn revision(&self, _: &str) -> Result<Option<String>, Error> {
                panic!("inventory revision observation");
            }
            fn workspace_safe(&self, _: &str) -> Result<bool, Error> {
                panic!("inventory workspace observation");
            }
        }
        let resolver = InventoryOnly(std::cell::Cell::new(0), std::cell::Cell::new(true));
        read_config_with(
            &Layout::for_test(super::super::layout::Platform::Linux),
            &resolver,
            || Ok((serde_json::to_vec(&fixture()).unwrap(), Pin(&resolver.1))),
        )
        .unwrap();
        assert_eq!(resolver.0.get(), 1);
        assert!(!resolver.1.get(), "read pins released after parser");
    }
    #[test]
    fn owner_preflight_order_errors_and_pins() {
        struct Pin<'a>(&'a RefCell<Vec<&'static str>>, &'static str);
        impl Drop for Pin<'_> {
            fn drop(&mut self) {
                self.0.borrow_mut().push(self.1);
            }
        }
        #[cfg(windows)]
        let _: fn(&Layout) -> Result<(), Error> = owner_start_preflight;
        for fail in 0..=3 {
            let events = RefCell::new(vec![]);
            let op = |i, name, dropped| {
                events.borrow_mut().push(name);
                if fail == i {
                    Err(Error::Permissions)
                } else {
                    Ok(Pin(&events, dropped))
                }
            };
            let result = start_preflight_with(
                || op(1, "layout", "drop-layout"),
                || op(2, "config", "drop-config"),
                || op(3, "state", "drop-state"),
            );
            assert_eq!(
                result,
                if fail == 0 {
                    Ok(())
                } else {
                    Err(Error::Permissions)
                }
            );
            let expected = match fail {
                1 => vec!["layout"],
                2 => vec!["layout", "config", "drop-layout"],
                3 => vec!["layout", "config", "state", "drop-config", "drop-layout"],
                _ => vec![
                    "layout",
                    "config",
                    "state",
                    "drop-state",
                    "drop-config",
                    "drop-layout",
                ],
            };
            assert_eq!(*events.borrow(), expected);
        }
    }
}
