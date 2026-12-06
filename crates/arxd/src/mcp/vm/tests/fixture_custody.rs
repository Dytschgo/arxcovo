/// Staged fixture files with real file identities, written through the
/// reaper's own test custody so expiry and recovery proofs are the 4c2b
/// reaper's, not this module's. Pathname custody never qualifies native.
#[derive(Clone)]
struct Artifacts(Arc<FixtureCustody>);

impl Artifacts {
    fn write(&self, slot: ArtifactSlot) -> Result<ArtifactEvidence> {
        self.stage(slot, slot.role.as_bytes())
    }

    fn stage(&self, slot: ArtifactSlot, bytes: &[u8]) -> Result<ArtifactEvidence> {
        let evidence = self.0.stage(slot, bytes)?;
        protect_fixture(&self.0.path(slot.role, slot.key), false)?;
        Ok(evidence)
    }

    /// Open the slot and prove, through the held handles, that it is the
    /// recorded object in the recorded directory with the pinned content.
    /// A same-content replacement fails the identity check. On POSIX the
    /// leaf is opened relative to the verified parent descriptor.
    fn hold(
        &self,
        slot: ArtifactSlot,
        proof: ArtifactEvidence,
        delete: bool,
    ) -> Result<custody::Held> {
        let mut held = self.hold_identity(slot, proof, delete)?;
        ensure!(
            proof.pin.verify(&mut held.file, SNAPSHOT_FILE_LIMIT)?,
            "fixture artifact changed"
        );
        Ok(held)
    }

    fn hold_identity(
        &self,
        slot: ArtifactSlot,
        proof: ArtifactEvidence,
        delete: bool,
    ) -> Result<custody::Held> {
        let path = self.0.path(slot.role, slot.key);
        let (parent, name) = path
            .parent()
            .zip(path.file_name())
            .ok_or_else(|| anyhow::anyhow!("fixture slot parent"))?;
        let directory = custody::open(parent, true, false)?;
        ensure!(
            custody::identity(&directory, true)?
                == crate::vm::paths::FileIdentity {
                    volume: proof.identity.volume,
                    file: proof.directory,
                },
            "fixture directory changed"
        );
        let file = custody::open_leaf(&directory, &path, name, delete)?;
        ensure!(
            custody::identity(&file, false)? == proof.identity,
            "fixture artifact identity changed"
        );
        Ok(custody::Held {
            directory,
            file,
            name: name.to_owned(),
        })
    }

    /// Observe the stopped fixture writer's current bytes through the
    /// recorded identities. The handles stay held through stop settlement.
    fn released_pair(&self, (slots, [disk, vars]): Pair) -> Result<([custody::Held; 2], Pair)> {
        let mut held = [
            self.hold_identity(slots.disk, disk, false)?,
            self.hold_identity(slots.vars, vars, false)?,
        ];
        let observe = |file: &mut fs::File, mut evidence: ArtifactEvidence| {
            use std::io::Read;
            let mut hash = Sha256::new();
            let size = std::io::copy(&mut file.take(SNAPSHOT_FILE_LIMIT + 1), &mut hash)?;
            ensure!(
                (1..=SNAPSHOT_FILE_LIMIT).contains(&size),
                "fixture pair exceeds bound"
            );
            evidence.pin = crate::vm::paths::ArtifactPin {
                size,
                sha256: hash.finalize().into(),
            };
            Ok::<_, anyhow::Error>(evidence)
        };
        let proof = [
            observe(&mut held[0].file, disk)?,
            observe(&mut held[1].file, vars)?,
        ];
        ensure!(
            proof[1].pin.size == vars.pin.size,
            "fixture firmware variables size changed"
        );
        Ok((held, (slots, proof)))
    }

    fn verify(&self, slot: ArtifactSlot, proof: ArtifactEvidence) -> Result<()> {
        self.hold(slot, proof, false).map(drop)
    }

    /// Dispose of exactly the recorded object. Ok only when that object
    /// is proven gone; anything else leaves custody unproven and never
    /// removes a different entry.
    fn remove(&self, slot: ArtifactSlot, proof: ArtifactEvidence) -> Result<()> {
        self.remove_with(slot, proof, || {})
    }

    /// As [`Artifacts::remove`], running `between` after verification and
    /// before disposal, to witness a concurrent slot change.
    fn remove_with(
        &self,
        slot: ArtifactSlot,
        proof: ArtifactEvidence,
        between: impl FnOnce(),
    ) -> Result<()> {
        let held = self.hold(slot, proof, true)?;
        between();
        custody::dispose(&held)
    }
}

/// Handle-anchored identity for fixture objects, computed exactly as the
/// fixture custody records it. Pathname checks are evidence only.
mod custody {
    use super::*;
    use crate::vm::paths::FileIdentity;

    /// A verified leaf with its verified parent and slot name.
    pub(super) struct Held {
        #[cfg_attr(windows, allow(dead_code))]
        pub(super) directory: fs::File,
        pub(super) file: fs::File,
        #[cfg_attr(windows, allow(dead_code))]
        pub(super) name: std::ffi::OsString,
    }

    pub(super) fn open(path: &Path, directory: bool, exclusive: bool) -> std::io::Result<fs::File> {
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = exclusive;
            let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
            options.custom_flags(if directory {
                flags | libc::O_DIRECTORY
            } else {
                flags
            });
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::*;
            let directory_flag = if directory {
                FILE_FLAG_BACKUP_SEMANTICS
            } else {
                0
            };
            options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | directory_flag);
            options.share_mode(if exclusive {
                0
            } else {
                FILE_SHARE_READ | FILE_SHARE_WRITE
            });
        }
        options.open(path)
    }

    /// The slot's file, held exclusively. On Windows a disposing handle
    /// also carries DELETE so removal targets this exact object.
    #[cfg(windows)]
    pub(super) fn open_leaf(
        _: &fs::File,
        path: &Path,
        _: &std::ffi::OsStr,
        delete: bool,
    ) -> std::io::Result<fs::File> {
        if delete {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::*;
            return fs::OpenOptions::new()
                .access_mode(FILE_GENERIC_READ | DELETE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .share_mode(0)
                .open(path);
        }
        open(path, false, true)
    }

    /// The leaf, opened relative to the verified parent descriptor.
    #[cfg(unix)]
    pub(super) fn open_leaf(
        directory: &fs::File,
        _: &Path,
        name: &std::ffi::OsStr,
        _: bool,
    ) -> std::io::Result<fs::File> {
        use std::os::unix::ffi::OsStrExt;
        let name = std::ffi::CString::new(name.as_bytes())?;
        openat(directory, &name)
    }

    #[cfg(unix)]
    fn openat(directory: &fs::File, name: &std::ffi::CStr) -> std::io::Result<fs::File> {
        use rustix::fs::{Mode, OFlags};
        let fd = rustix::fs::openat(
            directory,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(fs::File::from(fd))
    }

    fn id(value: u64) -> Id {
        let mut id = [0; 16];
        id[8..].copy_from_slice(&value.to_be_bytes());
        id
    }

    #[cfg(unix)]
    pub(super) fn identity(file: &fs::File, directory: bool) -> Result<FileIdentity> {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata()?;
        ensure!(
            if directory {
                metadata.is_dir()
            } else {
                metadata.is_file() && metadata.nlink() == 1
            },
            "invalid fixture object"
        );
        Ok(FileIdentity {
            volume: metadata.dev(),
            file: id(metadata.ino()),
        })
    }

    #[cfg(windows)]
    pub(super) fn identity(file: &fs::File, directory: bool) -> Result<FileIdentity> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::*;
        let handle = file.as_raw_handle();
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // The borrowed handle remains open for the synchronous query.
        ensure!(
            unsafe {
                GetFileType(handle) == FILE_TYPE_DISK
                    && GetFileInformationByHandle(handle, &raw mut info) != 0
            },
            "invalid fixture handle"
        );
        ensure!(
            info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
                && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) == directory
                && (directory || info.nNumberOfLinks == 1),
            "invalid fixture object"
        );
        let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
        Ok(FileIdentity {
            volume: u64::from(info.dwVolumeSerialNumber),
            file: id(index),
        })
    }

    /// Mark the verified handle's own object for deletion. The handle is
    /// exclusive, so no other open can intervene before close.
    #[cfg(windows)]
    pub(super) fn dispose(held: &Held) -> Result<()> {
        use std::mem::size_of;
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::*;
        let file = &held.file;
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        // The borrowed handle remains open for the synchronous call.
        ensure!(
            unsafe {
                SetFileInformationByHandle(
                    file.as_raw_handle(),
                    FileDispositionInfo,
                    (&raw const info).cast(),
                    u32::try_from(size_of::<FILE_DISPOSITION_INFO>()).expect("size fits in u32"),
                )
            } != 0,
            "fixture disposal refused"
        );
        Ok(())
    }

    /// POSIX names are not handles, so never unlink an unproven name. Move
    /// the slot entry to a fresh private name in the verified parent,
    /// prove that name is the held object, and only then unlink it. A
    /// different object is moved back if its slot is still free, and is
    /// never deleted.
    #[cfg(unix)]
    pub(super) fn dispose(held: &Held) -> Result<()> {
        use rustix::fs::{AtFlags, renameat, statat, unlinkat};
        use std::{
            ffi::CString,
            os::unix::{ffi::OsStrExt, fs::MetadataExt},
        };
        let dir = &held.directory;
        let name = CString::new(held.name.as_bytes())?;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce)
            .map_err(|error| anyhow::anyhow!("fixture disposal nonce: {error}"))?;
        let quarantine = CString::new(format!(".arx-dispose-{}", hex::encode(nonce)))?;
        renameat(dir, &name, dir, &quarantine).map_err(|error| {
            anyhow::anyhow!("fixture disposal move: {}", std::io::Error::from(error))
        })?;
        let expected = held.file.metadata()?;
        let same = openat(dir, &quarantine)
            .and_then(|moved| moved.metadata())
            .is_ok_and(|moved| {
                moved.is_file()
                    && moved.nlink() == 1
                    && (moved.dev(), moved.ino()) == (expected.dev(), expected.ino())
            });
        if !same {
            if statat(dir, &name, AtFlags::SYMLINK_NOFOLLOW).is_err() {
                let _ = renameat(dir, &quarantine, dir, &name);
            }
            anyhow::bail!("fixture disposal target changed");
        }
        unlinkat(dir, &quarantine, AtFlags::empty()).map_err(|error| {
            anyhow::anyhow!("fixture disposal unlink: {}", std::io::Error::from(error))
        })?;
        ensure!(
            held.file.metadata()?.nlink() == 0,
            "fixture disposal unproven"
        );
        Ok(())
    }
}

#[cfg(unix)]
fn protect_fixture(path: &Path, directory: bool) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let mode = if directory { 0o700 } else { 0o600 };
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_dir() == directory
            && metadata.mode() & 0o7777 == mode
            && metadata.uid() == rustix::process::geteuid().as_raw(),
        "static fixture permissions"
    );
    Ok(())
}

#[cfg(windows)]
fn protect_fixture(path: &Path, directory: bool) -> Result<()> {
    use std::{os::windows::ffi::OsStrExt, ptr};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{Authorization::*, *},
    };
    let identity = crate::local::vm_supervisor_identity()?;
    let inheritance = if directory { "OICI" } else { "" };
    let sddl: Vec<u16> = format!("O:{identity}D:P(A;{inheritance};FA;;;{identity})")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let path_wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // The converted descriptor owns its SID and ACL pointers through SetNamedSecurityInfoW.
    unsafe {
        let mut sd = ptr::null_mut();
        ensure!(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &raw mut sd,
                ptr::null_mut()
            ) != 0,
            "static fixture descriptor"
        );
        let (mut present, mut defaulted) = (0, 0);
        let (mut owner, mut dacl) = (ptr::null_mut(), ptr::null_mut());
        let read = GetSecurityDescriptorOwner(sd, &raw mut owner, &raw mut defaulted) != 0
            && GetSecurityDescriptorDacl(sd, &raw mut present, &raw mut dacl, &raw mut defaulted)
                != 0;
        let set = read
            && SetNamedSecurityInfoW(
                path_wide.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                owner,
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            ) == 0;
        let mut checked = ptr::null_mut();
        let (mut checked_owner, mut checked_dacl) = (ptr::null_mut(), ptr::null_mut());
        let fetched = set
            && GetNamedSecurityInfoW(
                path_wide.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &raw mut checked_owner,
                ptr::null_mut(),
                &raw mut checked_dacl,
                ptr::null_mut(),
                &raw mut checked,
            ) == 0;
        let (mut control, mut revision) = (0, 0);
        let exact = fetched
            && !checked_owner.is_null()
            && !checked_dacl.is_null()
            && EqualSid(owner, checked_owner) != 0
            && GetSecurityDescriptorControl(checked, &raw mut control, &raw mut revision) != 0
            && control & SE_DACL_PROTECTED != 0
            && (*checked_dacl).AceCount == 1;
        if !checked.is_null() {
            LocalFree(checked);
        }
        LocalFree(sd);
        ensure!(exact, "static fixture owner/DACL");
    }
    crate::security::private(path)?;
    Ok(())
}

fn fixture_qcow2() -> Vec<u8> {
    let mut header = vec![0; 65_536];
    header[..4].copy_from_slice(b"QFI\xfb");
    header[4..8].copy_from_slice(&3u32.to_be_bytes());
    header[20..24].copy_from_slice(&16u32.to_be_bytes());
    header[24..32].copy_from_slice(&(1u64 << 20).to_be_bytes());
    header[36..40].copy_from_slice(&1u32.to_be_bytes());
    header[40..48].copy_from_slice(&0x3_0000u64.to_be_bytes());
    header[48..56].copy_from_slice(&0x1_0000u64.to_be_bytes());
    header[56..60].copy_from_slice(&1u32.to_be_bytes());
    header[96..100].copy_from_slice(&4u32.to_be_bytes());
    header[100..104].copy_from_slice(&112u32.to_be_bytes());
    header
}

const SNAPSHOT_VM_BYTES: u64 = 1 << 20;
const SNAPSHOT_FILE_LIMIT: u64 = 131_072;

fn fixture_snapshot_path(slot: ArtifactSlot) -> crate::vm::paths::LocalPath {
    crate::vm::paths::LocalPath::parse("D:/fixture-snapshot")
        .unwrap()
        .join(&hex::encode(slot.generation))
        .unwrap()
        .join(&format!("{}-{}", slot.role, hex::encode(slot.key)))
        .unwrap()
}

fn fixture_snapshot_overlay(golden: ArtifactSlot) -> Vec<u8> {
    let mut disk = fixture_qcow2();
    let backing = fixture_snapshot_path(golden);
    let backing = backing.as_str().as_bytes();
    disk[8..16].copy_from_slice(&144u64.to_be_bytes());
    let backing_len = u32::try_from(backing.len()).expect("fixture backing path length");
    disk[16..20].copy_from_slice(&backing_len.to_be_bytes());
    disk[112..116].copy_from_slice(&0xe279_2acau32.to_be_bytes());
    disk[116..120].copy_from_slice(&5u32.to_be_bytes());
    disk[120..125].copy_from_slice(b"qcow2");
    disk[144..144 + backing.len()].copy_from_slice(backing);
    disk
}

#[test]
fn fixture_qcow2_overlay_records_the_backing_path_length() {
    let golden = ArtifactSlot {
        generation: [0x12; 16],
        role: "disk",
        key: [0x34; 16],
    };
    let overlay = fixture_snapshot_overlay(golden);
    let backing = fixture_snapshot_path(golden);
    let offset = usize::try_from(u64::from_be_bytes(overlay[8..16].try_into().unwrap())).unwrap();
    let len = usize::try_from(u32::from_be_bytes(overlay[16..20].try_into().unwrap())).unwrap();
    assert_eq!(offset, 144);
    assert_eq!(len, backing.as_str().len());
    assert_eq!(&overlay[offset..offset + len], backing.as_str().as_bytes());
    assert_eq!(overlay[offset + len], 0);
}

fn qcow2_virtual_size(file: &mut fs::File) -> Result<u64> {
    use std::io::{Read, Seek, SeekFrom};
    file.seek(SeekFrom::Start(24))?;
    let mut bytes = [0u8; 8];
    file.read_exact(&mut bytes)?;
    file.rewind()?;
    Ok(u64::from_be_bytes(bytes))
}

struct FixtureCopy<'a> {
    controller: &'a Controller,
    work: &'a crate::store::vm::snapshot::Work,
    host: Arc<dyn Fn() -> HostObservation + Send + Sync>,
    staging_disk_path: crate::vm::paths::LocalPath,
    active: [custody::Held; 2],
    source: Option<[custody::Held; 2]>,
    golden: Option<custody::Held>,
    staging: [fs::File; 2],
}

impl FixtureCopy<'_> {
    fn files(&mut self, side: snapshot::Side) -> [&mut fs::File; 2] {
        match side {
            snapshot::Side::Staging => self.staging.each_mut(),
            snapshot::Side::Active => self.active.each_mut().map(|held| &mut held.file),
            snapshot::Side::Source => self
                .source
                .as_mut()
                .unwrap_or(&mut self.active)
                .each_mut()
                .map(|held| &mut held.file),
        }
    }
}

impl snapshot::CopyCustody for FixtureCopy<'_> {
    fn checkpoint(
        &mut self,
        _: &snapshot::CopyPlan,
        worker: &PendingOperation,
        _: &snapshot::CopyBudget<'_>,
    ) -> Result<(), snapshot::Refusal> {
        let observation = (self.host)();
        self.controller
            .snapshot_checkpoint(worker, self.work, observation, RESOURCES)
            .map_err(|_| snapshot::Refusal::Custody)
    }

    fn observe(
        &mut self,
        side: snapshot::Side,
        _: &snapshot::CopyBudget<'_>,
    ) -> Result<[snapshot::Observation; 2], snapshot::Refusal> {
        let [disk, vars] = self.files(side);
        let inspect = |file: &fs::File| -> Result<snapshot::Observation, snapshot::Refusal> {
            Ok(snapshot::Observation {
                identity: custody::identity(file, false)
                    .map_err(|_| snapshot::Refusal::Identity)?,
                size: file.metadata().map_err(|_| snapshot::Refusal::Io)?.len(),
            })
        };
        Ok([inspect(disk)?, inspect(vars)?])
    }

    fn read(
        &mut self,
        side: snapshot::Side,
        role: snapshot::FileRole,
        offset: u64,
        bytes: &mut [u8],
        _: &snapshot::CopyBudget<'_>,
    ) -> Result<(), snapshot::Refusal> {
        use std::io::{Read, Seek, SeekFrom};
        let index = usize::from(role == snapshot::FileRole::Vars);
        let file = &mut *self.files(side)[index];
        file.seek(SeekFrom::Start(offset))
            .and_then(|_| file.read_exact(bytes))
            .map_err(|_| snapshot::Refusal::Io)
    }

    fn write_staging(
        &mut self,
        role: snapshot::FileRole,
        offset: u64,
        bytes: &[u8],
        _: &snapshot::CopyBudget<'_>,
    ) -> Result<(), snapshot::Refusal> {
        use std::io::{Seek, SeekFrom, Write};
        let file = &mut self.staging[usize::from(role == snapshot::FileRole::Vars)];
        file.seek(SeekFrom::Start(offset))
            .and_then(|_| file.write_all(bytes))
            .map_err(|_| snapshot::Refusal::Io)
    }

    fn golden_header(
        &mut self,
        golden: &snapshot::Golden,
        header: &mut [u8],
        _: &snapshot::CopyBudget<'_>,
    ) -> Result<(), snapshot::Refusal> {
        use std::io::{Read, Seek};
        let file = &mut self.golden.as_mut().ok_or(snapshot::Refusal::Custody)?.file;
        file.rewind().map_err(|_| snapshot::Refusal::Io)?;
        if custody::identity(file, false).map_err(|_| snapshot::Refusal::Identity)?
            != golden.identity
            || !golden
                .pin
                .verify(&mut *file, SNAPSHOT_FILE_LIMIT)
                .map_err(|_| snapshot::Refusal::Pin)?
        {
            return Err(snapshot::Refusal::Pin);
        }
        file.rewind()
            .and_then(|()| file.read_exact(header))
            .map_err(|_| snapshot::Refusal::Io)
    }

    fn inspect(
        &mut self,
        info: &crate::vm::qemu_args::SnapshotInfo<'_>,
        output: &mut [u8],
        _: &snapshot::CopyBudget<'_>,
    ) -> Result<usize, snapshot::Refusal> {
        let path = info.path().as_str();
        if info.args() != ["info", "--output=json", "-f", "qcow2", path] {
            return Err(snapshot::Refusal::Inspection);
        }
        let active_path = fixture_snapshot_path(self.work.active.pair.0.disk);
        let source_path = fixture_snapshot_path(self.work.source.0.disk);
        let file = if self.staging_disk_path.as_str() == path {
            &mut self.staging[0]
        } else if source_path.as_str() == path && self.source.is_some() {
            &mut self.source.as_mut().unwrap()[0].file
        } else if active_path.as_str() == path {
            &mut self.active[0].file
        } else {
            return Err(snapshot::Refusal::Inspection);
        };
        let actual_size = file.metadata().map_err(|_| snapshot::Refusal::Io)?.len();
        let virtual_size = qcow2_virtual_size(file).map_err(|_| snapshot::Refusal::Inspection)?;
        let mut body = json!({
            "filename":path,
            "format":"qcow2",
            "virtual-size":virtual_size,
            "actual-size":actual_size,
            "dirty-flag":false,
        });
        if let Some(golden) = info.golden() {
            let golden = golden
                .path_for(crate::vm::paths::ArtifactRole::Golden)
                .map_err(|_| snapshot::Refusal::Inspection)?
                .as_str();
            body["backing-filename"] = json!(golden);
            body["full-backing-filename"] = json!(golden);
            body["backing-filename-format"] = json!("qcow2");
        }
        let encoded = serde_json::to_vec(&body).map_err(|_| snapshot::Refusal::Inspection)?;
        output
            .get_mut(..encoded.len())
            .ok_or(snapshot::Refusal::Inspection)?
            .copy_from_slice(&encoded);
        Ok(encoded.len())
    }

    fn flush_staging(&mut self, _: &snapshot::CopyBudget<'_>) -> Result<(), snapshot::Refusal> {
        for leaf in &self.staging {
            leaf.sync_all().map_err(|_| snapshot::Refusal::Io)?;
        }
        #[cfg(unix)]
        self.active[0]
            .directory
            .sync_all()
            .map_err(|_| snapshot::Refusal::Io)?;
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn copy_fixture_snapshot(
    artifacts: &Artifacts,
    controller: &Controller,
    work: &crate::store::vm::snapshot::Work,
    worker: &PendingOperation,
    route: Option<&runtime::publication::SnapshotRoute>,
    host: Arc<dyn Fn() -> HostObservation + Send + Sync>,
    hold: Option<(Arc<Notify>, Arc<Notify>)>,
    fault: Option<SnapshotFault>,
    cancel: &Shutdown,
    vm_cancel: &Shutdown,
) -> std::result::Result<Pair, [crate::store::vm::snapshot::StagedLeaf; 2]> {
    use crate::store::vm::snapshot::StagedLeaf;
    let mut leaves = [StagedLeaf::Untouched; 2];
    let result = copy_fixture_snapshot_inner(
        artifacts,
        controller,
        work,
        worker,
        route,
        host,
        hold,
        fault,
        cancel,
        vm_cancel,
        &mut leaves,
    )
    .await;
    result.map_err(|_| leaves)
}

#[allow(clippy::too_many_arguments)]
async fn copy_fixture_snapshot_inner(
    artifacts: &Artifacts,
    controller: &Controller,
    work: &crate::store::vm::snapshot::Work,
    worker: &PendingOperation,
    route: Option<&runtime::publication::SnapshotRoute>,
    host: Arc<dyn Fn() -> HostObservation + Send + Sync>,
    hold: Option<(Arc<Notify>, Arc<Notify>)>,
    fault: Option<SnapshotFault>,
    cancel: &Shutdown,
    vm_cancel: &Shutdown,
    leaves: &mut [crate::store::vm::snapshot::StagedLeaf; 2],
) -> Result<Pair> {
    use snapshot::{Golden, Lineage};
    let slots = work.candidate.expect("copy candidate");
    let held_pair = |(slots, [disk, vars]): Pair| {
        Ok::<_, anyhow::Error>([
            artifacts.hold(slots.disk, disk, false)?,
            artifacts.hold(slots.vars, vars, false)?,
        ])
    };
    let mut active = held_pair(work.active.pair)?;
    let mut source = (work.action == 6)
        .then(|| held_pair(work.source))
        .transpose()?;
    let (lineage, golden) = if let Some((golden_slots, [golden, _])) = work.active.golden {
        let slot = golden_slots.disk;
        (
            Lineage::Test {
                template: work.active.template,
                golden: Golden {
                    object: slot.key,
                    path: fixture_snapshot_path(slot),
                    identity: golden.identity,
                    pin: golden.pin,
                },
            },
            Some(artifacts.hold(slot, golden, false)?),
        )
    } else {
        (
            Lineage::Static {
                origin: work.active.origin,
            },
            None,
        )
    };
    let active_virtual = qcow2_virtual_size(&mut active[0].file)?;
    let source_virtual = match source.as_mut() {
        Some(opened) => qcow2_virtual_size(&mut opened[0].file)?,
        None => active_virtual,
    };
    let plan = fixture_snapshot_plan(work, slots, &lineage, active_virtual, source_virtual)?;
    if matches!(fault, Some(SnapshotFault::FailBeforeCreate)) {
        anyhow::bail!("injected snapshot fail before create");
    }
    let directory = work.active.pair.1[0].directory;
    let [(disk, disk_identity), (vars, vars_identity)] = stage_fixture_snapshot(
        (artifacts, controller, work, worker),
        (slots, &*host),
        hold,
        fault,
        (cancel, vm_cancel),
        leaves,
    )
    .await?;
    let mut custody = FixtureCopy {
        controller,
        work,
        host,
        staging_disk_path: plan.destination_paths()[0].clone(),
        active,
        source,
        golden,
        staging: [disk, vars],
    };
    let cancelled = || cancel.is_cancelled() || vm_cancel.is_cancelled();
    let mut copied = snapshot::copy_pair(
        &plan,
        worker,
        &mut custody,
        [disk_identity, vars_identity],
        &cancelled,
    )
    .map_err(|reason| anyhow::anyhow!("fixture snapshot copy: {reason:?}"))?;
    let [disk, vars] = [&copied.pair().disk, &copied.pair().vars].map(|leaf| ArtifactEvidence {
        identity: leaf.identity,
        pin: leaf.pin,
        directory,
    });
    controller.snapshot_leaf_complete(worker, work, slots.disk, disk)?;
    controller.snapshot_leaf_complete(worker, work, slots.vars, vars)?;
    copied
        .recheck()
        .map_err(|reason| anyhow::anyhow!("fixture snapshot recheck: {reason:?}"))?;
    if matches!(fault, Some(SnapshotFault::FailAfterFlushBeforeCommit)) {
        anyhow::bail!("injected snapshot fail after flush before commit");
    }
    let final_host = (custody.host)();
    controller.finish_snapshot_copy(worker, work, [disk, vars], route, final_host, RESOURCES)?;
    Ok((slots, [disk, vars]))
}

fn fixture_snapshot_plan(
    work: &crate::store::vm::snapshot::Work,
    slots: PairSlots,
    lineage: &snapshot::Lineage,
    active_virtual: u64,
    source_virtual: u64,
) -> Result<snapshot::CopyPlan> {
    use snapshot::{ActiveRelease, Compatibility, CopyPlan, Destination, Leaf, Limits, StoredPair};
    let firmware = crate::vm::paths::ArtifactPin {
        size: b"fixture firmware".len() as u64,
        sha256: Sha256::digest(b"fixture firmware").into(),
    };
    let map_leaf = |slot: ArtifactSlot, proof: ArtifactEvidence| Leaf {
        key: slot.key,
        path: fixture_snapshot_path(slot),
        identity: proof.identity,
        pin: proof.pin,
    };
    let stored = |(slots, [disk, vars]): Pair, virtual_disk_bytes: u64| StoredPair {
        compatibility: Compatibility {
            host: work.active.host,
            vm: work.vm,
            lineage: lineage.clone(),
            recipe: work.active.recipe,
            firmware,
            virtual_disk_bytes,
            vars_bytes: vars.pin.size,
        },
        generation: slots.disk.generation,
        disk: map_leaf(slots.disk, disk),
        vars: map_leaf(slots.vars, vars),
    };
    let action = if work.action == 5 {
        snapshot::Action::Capture {
            snapshot: work.target,
        }
    } else {
        snapshot::Action::Restore {
            snapshot: work.target,
        }
    };
    let [vm_points, host_points] = work.points;
    let plan = CopyPlan::new(
        snapshot::Intent {
            activity_id: work.activity,
            action,
            active: stored(work.active.pair, active_virtual),
            active_writer_epoch: work.active.epoch,
            release: ActiveRelease {
                generation: work.active.pair.0.disk.generation,
                writer_epoch: work.active.epoch,
                disposition: if work.active.clean {
                    runtime::StopDisposition::CleanRelease
                } else {
                    runtime::StopDisposition::DirtyRelease
                },
                endpoints_released: true,
            },
            selected: (work.action == 6)
                .then(|| (work.target, stored(work.source, source_virtual))),
            destination: Destination {
                generation: slots.disk.generation,
                disk_key: slots.disk.key,
                vars_key: slots.vars.key,
            },
        },
        &crate::vm::paths::LocalPath::parse("D:/fixture-snapshot").unwrap(),
        work.active.pair.1[0].identity.volume,
        Limits {
            vm_points,
            host_points,
            max_file_bytes: SNAPSHOT_FILE_LIMIT,
            max_virtual_bytes: SNAPSHOT_VM_BYTES,
            restore_growth_bytes: if work.action == 6 { source_virtual } else { 0 },
            staging_bytes: work.claim.staging,
            metadata_bytes: work.claim.metadata,
        },
    )
    .map_err(|reason| anyhow::anyhow!("fixture snapshot plan: {reason:?}"))?;
    ensure!(
        plan.additional_claim().total() == work.claim.total(),
        "fixture snapshot charge changed"
    );
    Ok(plan)
}

async fn stage_fixture_snapshot(
    (artifacts, controller, work, worker): (
        &Artifacts,
        &Controller,
        &crate::store::vm::snapshot::Work,
        &PendingOperation,
    ),
    (slots, host): (PairSlots, &(dyn Fn() -> HostObservation + Send + Sync)),
    mut hold: Option<(Arc<Notify>, Arc<Notify>)>,
    fault: Option<SnapshotFault>,
    (cancel, vm_cancel): (&Shutdown, &Shutdown),
    leaves: &mut [crate::store::vm::snapshot::StagedLeaf; 2],
) -> Result<[(fs::File, crate::vm::paths::FileIdentity); 2]> {
    use crate::store::vm::snapshot::StagedLeaf;
    if matches!(fault, Some(SnapshotFault::HoldBeforeCreate))
        && let Some((entered, release)) = hold.take()
    {
        entered.notify_one();
        tokio::select! {
            biased;
            () = cancel.cancelled() => anyhow::bail!("fixture snapshot cancelled"),
            () = vm_cancel.cancelled() => anyhow::bail!("fixture snapshot lease cancelled"),
            () = release.notified() => {}
        }
    }
    let mut create = |index: usize, slot: ArtifactSlot, directory| {
        let path = artifacts.0.path(slot.role, slot.key);
        controller.snapshot_leaf_begin(worker, work, slot)?;
        leaves[index] = StagedLeaf::Unknown;
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)?;
        if (index == 0 && matches!(fault, Some(SnapshotFault::FailAfterDiskAttemptNoId)))
            || (index == 1 && matches!(fault, Some(SnapshotFault::FailAfterVarsAttemptNoId)))
        {
            anyhow::bail!("injected snapshot attempt without recorded identity");
        }
        let identity = custody::identity(&file, false)?;
        leaves[index] = StagedLeaf::Identified(identity, directory);
        controller.snapshot_leaf_identity(worker, work, slot, identity, directory)?;
        protect_fixture(&path, false)?;
        Ok::<_, anyhow::Error>((file, identity))
    };
    controller.snapshot_checkpoint(worker, work, host(), RESOURCES)?;
    let directory = work.active.pair.1[0].directory;
    let (disk, disk_identity) = create(0, slots.disk, directory)?;
    if matches!(fault, Some(SnapshotFault::FailAfterDiskIdentified)) {
        anyhow::bail!("injected snapshot fail after disk identified");
    }
    if matches!(fault, Some(SnapshotFault::OrphanPanicAfterDiskOnly)) {
        panic!("injected snapshot orphan panic after disk identified");
    }
    let (vars, vars_identity) = create(1, slots.vars, directory)?;
    if matches!(fault, Some(SnapshotFault::OrphanPanicAfterIdentified)) {
        panic!("injected snapshot orphan panic after both leaves identified");
    }
    if let Some((entered, release)) = hold {
        entered.notify_one();
        tokio::select! {
            biased;
            () = cancel.cancelled() => anyhow::bail!("fixture snapshot cancelled"),
            () = vm_cancel.cancelled() => anyhow::bail!("fixture snapshot lease cancelled"),
            () = release.notified() => {}
        }
    }
    Ok([(disk, disk_identity), (vars, vars_identity)])
}
