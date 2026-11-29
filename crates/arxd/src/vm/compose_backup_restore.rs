//! Local restore drill. The plan is supplied by the owner and contains the
//! complete set of state and VM roots to exclude from the output location.

use super::{file_identity, is_reparse};
use crate::config::{RootPin, vm_path};
use crate::vm::paths::{ArtifactPin, FileIdentity};
use anyhow::{Result, ensure};
use arx_guest::compose_backup::{BackupHelperError, MAX_BACKUP_BYTES, restore_sqlite_offline_with};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const MAX_PLAN_BYTES: u64 = 16 * 1024;
const OUTPUT: &str = "restored.sqlite3";
const STAGING: &str = "restore-pending.sqlite3";

#[cfg(windows)]
use crate::config::ExpectedVmStore as ExpectedRoot;

#[cfg(unix)]
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ExpectedRoot {
    device: u64,
    inode: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PinnedRoot {
    root: PathBuf,
    expected_root: ExpectedRoot,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    backup_id: String,
    size_bytes: u64,
    sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Check {
    RecentEventNonce { nonce: String },
    CalmLifeRecentConsentNonce { nonce: String },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    version: u32,
    backup: PinnedRoot,
    receipt: Receipt,
    protected_roots: Vec<PinnedRoot>,
    destination: PathBuf,
    check: Check,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Code {
    Verified,
    InvalidPlan,
    OwnerRequired,
    RootRefused,
    SourceRefused,
    ReceiptMismatch,
    InvalidSqlite,
    DestinationRefused,
    DestinationExists,
    RestoreFailed,
    RowCheckFailed,
    RowMissing,
    SourceChanged,
    CopyMismatch,
}

#[derive(Serialize)]
struct Evidence {
    version: u32,
    code: Code,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt: Option<Receipt>,
}

#[must_use]
pub fn backup_verify_restore_cli(args: &[OsString]) -> i32 {
    write_cli_evidence(args, io::stdout().lock(), || {
        crate::client_config::elevated().unwrap_or(true)
    })
}

fn write_cli_evidence(
    args: &[OsString],
    mut output: impl Write,
    elevated: impl FnOnce() -> bool,
) -> i32 {
    let result = match args {
        [flag, plan] if flag == "--plan" => {
            if elevated() {
                Err(Code::OwnerRequired)
            } else {
                verify_plan(Path::new(plan))
            }
        }
        _ => Err(Code::InvalidPlan),
    };
    let evidence = match result {
        Ok(receipt) => Evidence {
            version: 1,
            code: Code::Verified,
            receipt: Some(receipt),
        },
        Err(code) => Evidence {
            version: 1,
            code,
            receipt: None,
        },
    };
    if serde_json::to_writer(&mut output, &evidence).is_err() || writeln!(output).is_err() {
        return 1;
    }
    match evidence.code {
        Code::Verified => 0,
        Code::InvalidPlan => 2,
        _ => 1,
    }
}

fn verify_plan(plan_path: &Path) -> Result<Receipt, Code> {
    let plan_path = vm_path(plan_path).map_err(|_| Code::InvalidPlan)?;
    let (parent, leaf) = split_leaf(&plan_path).ok_or(Code::InvalidPlan)?;
    let plan_parent = HeldDir::private(parent).map_err(|_| Code::InvalidPlan)?;
    let plan_file = plan_parent.open_file(leaf).map_err(|_| Code::InvalidPlan)?;
    let mut bytes = Vec::new();
    (&plan_file)
        .take(MAX_PLAN_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Code::InvalidPlan)?;
    if bytes.len() as u64 > MAX_PLAN_BYTES {
        return Err(Code::InvalidPlan);
    }
    let plan: Plan = serde_json::from_slice(&bytes).map_err(|_| Code::InvalidPlan)?;
    let receipt_pin = plan.validate().ok_or(Code::InvalidPlan)?;
    run(plan, receipt_pin)
}

impl Plan {
    fn validate(&self) -> Option<ArtifactPin> {
        let (Check::RecentEventNonce { nonce } | Check::CalmLifeRecentConsentNonce { nonce }) =
            &self.check;
        if self.version != 1
            || !(1..=32).contains(&self.protected_roots.len())
            || !opaque_hex(&self.receipt.backup_id, 32)
            || !opaque_hex(nonce, 32)
            || !(1..=MAX_BACKUP_BYTES).contains(&self.receipt.size_bytes)
            || !lower_hex(&self.receipt.sha256, 64)
        {
            return None;
        }
        let mut sha256 = [0; 32];
        hex::decode_to_slice(&self.receipt.sha256, &mut sha256).ok()?;
        Some(ArtifactPin {
            size: self.receipt.size_bytes,
            sha256,
        })
    }
}

fn lower_hex(text: &str, width: usize) -> bool {
    text.len() == width && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn opaque_hex(text: &str, width: usize) -> bool {
    lower_hex(text, width) && text.bytes().any(|b| b != b'0')
}

fn run(plan: Plan, receipt_pin: ArtifactPin) -> Result<Receipt, Code> {
    let backup = HeldDir::pinned(&plan.backup).map_err(|_| Code::RootRefused)?;
    let protected = plan
        .protected_roots
        .iter()
        .map(HeldDir::pinned)
        .collect::<Result<Vec<_>>>()
        .map_err(|_| Code::RootRefused)?;
    let (dest_parent, dest_leaf) = destination_parts(&plan.destination)?;
    let destination = HeldDir::private(dest_parent).map_err(|_| Code::DestinationRefused)?;
    for root in &protected {
        backup
            .require_outside(root)
            .map_err(|_| Code::RootRefused)?;
        root.require_outside(&backup)
            .map_err(|_| Code::RootRefused)?;
    }
    for forbidden in std::iter::once(&backup).chain(&protected) {
        destination
            .require_outside(forbidden)
            .map_err(|_| Code::DestinationRefused)?;
    }
    let settled =
        HeldDir::private(&backup.name.join("settled")).map_err(|_| Code::SourceRefused)?;
    if settled.io_path != backup.io_path.join("settled") {
        return Err(Code::SourceRefused);
    }
    let leaf = format!("{}.sqlite3", plan.receipt.backup_id);
    let mut source = settled.open_file(&leaf).map_err(|_| Code::SourceRefused)?;
    let identity = file_identity(&source).map_err(|_| Code::SourceRefused)?;
    verify_bytes(&mut source, receipt_pin).map_err(|_| Code::ReceiptMismatch)?;

    // Do all writes using the held parent's stable name. On Windows that
    // name includes the volume GUID and cannot be rebound with a drive letter.
    let dest = destination.io_path.join(dest_leaf);
    match fs::symlink_metadata(&dest) {
        Ok(_) => return Err(Code::DestinationExists),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(Code::DestinationRefused),
    }
    create_private_dir(&dest).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            Code::DestinationExists
        } else {
            Code::DestinationRefused
        }
    })?;
    let output = HeldDir::open(&destination.name.join(dest_leaf), &dest)
        .map_err(|_| Code::DestinationRefused)?;
    let source_path = settled.io_path.join(&leaf);
    let result = verify_copy(&source_path, &output, &plan, identity, receipt_pin);

    settled.verify().map_err(|_| Code::SourceChanged)?;
    settled
        .verify_file(&leaf, &source, identity)
        .map_err(|_| Code::SourceChanged)?;
    verify_bytes(&mut source, receipt_pin).map_err(|_| Code::SourceChanged)?;
    let copy_identity = result?;
    if !sidecars_absent(&source_path) {
        return Err(Code::SourceChanged);
    }
    backup.verify().map_err(|_| Code::RootRefused)?;
    for root in &protected {
        root.verify().map_err(|_| Code::RootRefused)?;
    }
    output.publish(copy_identity, receipt_pin)?;
    Ok(plan.receipt)
}

fn verify_copy(
    source: &Path,
    output: &HeldDir,
    plan: &Plan,
    source_identity: FileIdentity,
    receipt_pin: ArtifactPin,
) -> Result<FileIdentity, Code> {
    let restored = restore_sqlite_offline_with(
        source,
        &output.io_path,
        STAGING,
        &plan.receipt.sha256,
        receipt_pin.size,
        |path| create_private_file(path).map_err(|_| BackupHelperError::StoreFailed),
    )
    .map_err(|error| match error {
        BackupHelperError::Corrupt => Code::InvalidSqlite,
        _ => Code::RestoreFailed,
    })?;
    if restored.size_bytes != receipt_pin.size || restored.digest != plan.receipt.sha256 {
        return Err(Code::CopyMismatch);
    }
    let mut copy = output.open_file(STAGING).map_err(|_| Code::CopyMismatch)?;
    let copy_identity = file_identity(&copy).map_err(|_| Code::CopyMismatch)?;
    if copy_identity == source_identity {
        return Err(Code::CopyMismatch);
    }
    verify_bytes(&mut copy, receipt_pin).map_err(|_| Code::CopyMismatch)?;
    check_row(&restored.path, &plan.check)?;
    Ok(copy_identity)
}

fn sidecars_absent(path: &Path) -> bool {
    ["-wal", "-shm", "-journal"].into_iter().all(|suffix| {
        let mut companion = path.as_os_str().to_owned();
        companion.push(suffix);
        matches!(fs::symlink_metadata(companion), Err(e) if e.kind() == io::ErrorKind::NotFound)
    })
}

fn check_row(path: &Path, check: &Check) -> Result<(), Code> {
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| Code::RowCheckFailed)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;")
        .map_err(|_| Code::RowCheckFailed)?;
    // Require an ordinary table with an integer rowid alias so both checks
    // can read the latest 64 rows without sorting the entire table.
    let table = db
        .query_row(
            "SELECT EXISTS (
                SELECT 1 FROM pragma_table_list('events')
                WHERE schema = 'main' AND type = 'table' AND wr = 0
             ) AND EXISTS (
                SELECT 1 FROM pragma_table_info('events', 'main')
                WHERE name = 'id' AND type = 'INTEGER' AND pk = 1
             ) AND NOT EXISTS (
                SELECT 1 FROM pragma_index_list('events', 'main') WHERE origin = 'pk'
             )",
            [],
            |row| row.get::<_, bool>(0),
        )
        .map_err(|_| Code::RowCheckFailed)?;
    if !table {
        return Err(Code::RowCheckFailed);
    }
    let (columns_sql, marker_sql, params): (_, _, &[&dyn rusqlite::ToSql]) = match check {
        Check::RecentEventNonce { nonce } => (
            "SELECT EXISTS (
                SELECT 1 FROM pragma_table_xinfo('events', 'main')
                WHERE name = 'payload' AND hidden = 0
             )",
            "SELECT EXISTS (
                SELECT 1 FROM (SELECT payload FROM main.events ORDER BY id DESC LIMIT 64)
                WHERE instr(substr(CAST(payload AS BLOB), 1, 65536), CAST(?1 AS BLOB)) > 0
             )",
            &[nonce],
        ),
        Check::CalmLifeRecentConsentNonce { nonce } => (
            "SELECT count(*) = 2 FROM pragma_table_xinfo('events', 'main')
             WHERE name IN ('player', 't') AND type = 'TEXT' AND hidden = 0",
            "SELECT EXISTS (
                SELECT 1 FROM (SELECT player, t FROM main.events ORDER BY id DESC LIMIT 64)
                WHERE typeof(player) = 'text' AND typeof(t) = 'text'
                  AND substr(CAST(player AS BLOB), 1, 33) = CAST(?1 AS BLOB)
                  AND substr(CAST(t AS BLOB), 1, 8) = CAST(?2 AS BLOB)
             )",
            &[nonce, &"consent"],
        ),
    };
    let columns = db
        .query_row(columns_sql, [], |row| row.get::<_, bool>(0))
        .map_err(|_| Code::RowCheckFailed)?;
    if !columns {
        return Err(Code::RowCheckFailed);
    }
    let found = db
        .query_row(marker_sql, params, |row| row.get::<_, bool>(0))
        .map_err(|_| Code::RowCheckFailed)?;
    if found { Ok(()) } else { Err(Code::RowMissing) }
}

fn verify_bytes(file: &mut File, pin: ArtifactPin) -> Result<()> {
    file.seek(SeekFrom::Start(0))?;
    ensure!(pin.verify(file, MAX_BACKUP_BYTES)?, "receipt bytes changed");
    Ok(())
}

fn split_leaf(path: &Path) -> Option<(&Path, &str)> {
    Some((path.parent()?, path.file_name()?.to_str()?))
}

fn destination_parts(path: &Path) -> Result<(&Path, &str), Code> {
    let raw = path.to_str().ok_or(Code::DestinationRefused)?;
    #[cfg(windows)]
    crate::vm::paths::LocalPath::parse(raw).map_err(|_| Code::DestinationRefused)?;
    #[cfg(unix)]
    if !raw.starts_with('/')
        || raw[1..]
            .split('/')
            .any(|part| matches!(part, "" | "." | ".."))
        || raw.bytes().any(|b| b.is_ascii_control())
    {
        return Err(Code::DestinationRefused);
    }
    split_leaf(path).ok_or(Code::DestinationRefused)
}

struct HeldDir {
    name: PathBuf,
    io_path: PathBuf,
    pin: RootPin,
}

impl HeldDir {
    fn private(path: &Path) -> Result<Self> {
        Self::private_with(path, false)
    }

    /// `publish_leaf` holds the directory so a verified file can be renamed
    /// into it. Only the restore output directory uses it; backup, settled,
    /// protected and parent pins stay read-share-only.
    fn private_with(path: &Path, publish_leaf: bool) -> Result<Self> {
        let name = vm_path(path)?;
        let pin = RootPin::acquire_with(&name, publish_leaf)?;
        #[cfg(windows)]
        let io_path = crate::config::held_volume_path(pin.directory())?;
        #[cfg(unix)]
        let io_path = name.clone();
        let dir = Self { name, io_path, pin };
        dir.verify()?;
        Ok(dir)
    }

    fn open(name: &Path, io_path: &Path) -> Result<Self> {
        let dir = Self::private_with(name, true)?;
        ensure!(dir.io_path == io_path, "directory name changed");
        Ok(dir)
    }

    fn pinned(root: &PinnedRoot) -> Result<Self> {
        let dir = Self::private(&root.root)?;
        #[cfg(windows)]
        root.expected_root.verify_directory(dir.pin.directory())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = dir.pin.directory().metadata()?;
            ensure!(
                (meta.dev(), meta.ino()) == (root.expected_root.device, root.expected_root.inode),
                "directory enrollment mismatch"
            );
        }
        Ok(dir)
    }

    fn verify(&self) -> Result<()> {
        self.pin.verify(&self.name)?;
        #[cfg(windows)]
        {
            self.pin.verify_mounted_name(&self.name)?;
            super::super::qualification::require_held_private(self.pin.directory())?;
        }
        #[cfg(unix)]
        crate::security::private(&self.name)?;
        Ok(())
    }

    fn require_outside(&self, forbidden: &Self) -> Result<()> {
        #[cfg(windows)]
        ensure!(
            !crate::config::windows_path_contains(&forbidden.io_path, &self.io_path),
            "destination inside protected root"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let root = forbidden.pin.directory().metadata()?;
            for parent in self.io_path.ancestors() {
                let meta = fs::symlink_metadata(parent)?;
                ensure!(
                    (root.dev(), root.ino()) != (meta.dev(), meta.ino()),
                    "destination inside protected root"
                );
            }
        }
        Ok(())
    }

    fn open_file(&self, leaf: &str) -> Result<File> {
        #[cfg(windows)]
        let file = {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
            };
            let file = super::super::windows::read_private_child(
                self.pin.directory(),
                leaf,
                file_identity(self.pin.directory())?.volume,
            )?;
            // SQLite opens by the anchored path. Require Win32's name lookup
            // to agree with the relative open, even on case-sensitive NTFS.
            let expected_path = self.io_path.join(leaf);
            let named = fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&expected_path)?;
            check_regular(&named)?;
            ensure!(
                file_identity(&named)? == file_identity(&file)?
                    && crate::config::held_volume_path(&named)? == expected_path,
                "aliased file path"
            );
            file
        };
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            let file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(self.io_path.join(leaf))?;
            crate::security::private_metadata(&file.metadata()?)?;
            #[cfg(target_os = "macos")]
            crate::service::native::macos_empty_acl(&file)
                .map_err(|_| anyhow::anyhow!("extended ACL on private file"))?;
            file
        };
        check_regular(&file)?;
        Ok(file)
    }

    fn publish(&self, identity: FileIdentity, pin: ArtifactPin) -> Result<(), Code> {
        self.verify().map_err(|_| Code::DestinationRefused)?;
        #[cfg(windows)]
        let mut file =
            super::super::windows::open_private_child_for_rename(self.pin.directory(), STAGING)
                .map_err(|_| Code::CopyMismatch)?;
        #[cfg(unix)]
        let mut file = self.open_file(STAGING).map_err(|_| Code::CopyMismatch)?;
        if file_identity(&file).map_err(|_| Code::CopyMismatch)? != identity
            || !sidecars_absent(&self.io_path.join(STAGING))
        {
            return Err(Code::CopyMismatch);
        }
        verify_bytes(&mut file, pin).map_err(|_| Code::CopyMismatch)?;
        // Never replaces an existing final name. On failure the staging copy
        // stays in place on every platform; it is never mistaken for evidence
        // because only the final name is.
        #[cfg(windows)]
        super::super::windows::qualification::rename_within(&file, self.pin.directory(), OUTPUT)
            .map_err(|error| publish_error(&error))?;
        #[cfg(unix)]
        tempfile::TempPath::from_path(self.io_path.join(STAGING))
            .persist_noclobber(self.io_path.join(OUTPUT))
            .map_err(|failure| {
                let code = publish_error(&failure.error);
                // Dropping the returned TempPath would delete the staging copy
                // by path; keep it so Unix matches Windows.
                let _ = failure.path.keep();
                code
            })?;
        Ok(())
    }

    fn verify_file(&self, leaf: &str, file: &File, identity: FileIdentity) -> Result<()> {
        check_regular(file)?;
        ensure!(
            file_identity(file)? == identity && file_identity(&self.open_file(leaf)?)? == identity,
            "file identity changed"
        );
        Ok(())
    }
}

fn publish_error(error: &io::Error) -> Code {
    if error.kind() == io::ErrorKind::AlreadyExists {
        Code::DestinationExists
    } else {
        Code::RestoreFailed
    }
}

fn check_regular(file: &File) -> Result<()> {
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && !is_reparse(&meta),
        "ordinary file required"
    );
    // Windows read_private_child verifies NumberOfLinks on every open.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(meta.nlink() == 1, "single-link file required");
    }
    Ok(())
}

fn create_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        let path = path
            .to_str()
            .ok_or_else(|| io::Error::other("invalid path"))?;
        crate::client_config::create_private_directory(path)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
}

fn create_private_file(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        let path = path
            .to_str()
            .ok_or_else(|| io::Error::other("invalid path"))?;
        crate::client_config::create_private_file(path)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
    }
}

#[cfg(test)]
#[path = "compose_backup_restore_tests.rs"]
mod tests;
