//! Held handles and opens relative to them (`NtCreateFile`).
//!
//! No directory handle here shares delete, so a held directory keeps its name
//! and place. They do share write, so other programs can still save files
//! beside it.
use super::{Fault, Kind};
use crate::{
    vm::{paths::LocalPath, windows as native},
    win32,
};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{File, OpenOptions},
    io,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use windows_sys::{
    Wdk::Storage::FileSystem::{
        FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_IF,
        FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
    },
    Win32::{
        Foundation::{
            ERROR_ALREADY_EXISTS, ERROR_DIRECTORY, ERROR_FILE_EXISTS, ERROR_FILE_NOT_FOUND,
            ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES, ERROR_PATH_NOT_FOUND,
            ERROR_REPARSE_POINT_ENCOUNTERED, ERROR_SHARING_VIOLATION,
        },
        Storage::FileSystem::{
            DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
            FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
            FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            FileFullDirectoryInfo, FileFullDirectoryRestartInfo, SYNCHRONIZE,
        },
        System::WindowsProgramming::DRIVE_FIXED,
    },
};

const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
/// `FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS`.
const REPLACE: u32 = 1 | 2;
/// A virus scanner can hold a file for a moment after its owner has closed it.
const PATIENCE: Duration = Duration::from_secs(3);
const MAX_ENTRIES: usize = 100_000;

pub(in super::super) struct Dir {
    handle: File,
    path: PathBuf,
    /// The chain above an opened path, held for as long as anything below.
    above: Arc<Vec<File>>,
}

impl From<io::Error> for Fault {
    fn from(error: io::Error) -> Self {
        match error.raw_os_error().map(i32::cast_unsigned) {
            Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => Self::Missing,
            Some(ERROR_FILE_EXISTS | ERROR_ALREADY_EXISTS) => Self::Exists,
            Some(ERROR_REPARSE_POINT_ENCOUNTERED | ERROR_DIRECTORY) => Self::NotPlain,
            _ => Self::Other(error),
        }
    }
}

fn attributes(handle: &impl AsHandle) -> io::Result<u32> {
    win32::file_attribute_tag(handle.as_handle()).map(|tag| tag.FileAttributes)
}

fn one_component(name: &str) -> Result<(), Fault> {
    if matches!(name, "" | "." | "..") || name.contains(['\\', '/', ':', '\0']) {
        return Err(Fault::Other(io::ErrorKind::InvalidInput.into()));
    }
    Ok(())
}

/// The volume that `root`, such as `D:\`, names and `held` is open on.
fn local_ntfs(root: &str, held: &File) -> Result<()> {
    let name: Vec<u16> = root.encode_utf16().chain([0]).collect();
    ensure!(
        win32::drive_type(&name) == DRIVE_FIXED && native::verify_ntfs(held).is_ok(),
        "not on a local NTFS volume"
    );
    Ok(())
}

/// The object of that name itself; a link is refused, not followed.
fn open(
    dir: &File,
    name: &str,
    access: u32,
    share: u32,
    disposition: u32,
    options: u32,
) -> Result<OwnedHandle, Fault> {
    one_component(name)?;
    let name: Vec<u16> = name.encode_utf16().collect();
    let handle = win32::nt_open_child(
        dir.as_handle(),
        &name,
        access | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_ATTRIBUTE_NORMAL,
        share,
        disposition,
        options | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
    )?;
    if attributes(&handle)? & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(Fault::NotPlain);
    }
    Ok(handle)
}

fn patiently<T>(mut action: impl FnMut() -> Result<T, Fault>) -> Result<T, Fault> {
    let deadline = Instant::now() + PATIENCE;
    loop {
        match action() {
            Err(Fault::Other(error))
                if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION.cast_signed())
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            result => return result,
        }
    }
}

impl Dir {
    /// An existing directory that only this login (and the system) can use.
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_on(path, local_ntfs)
    }

    fn open_on(path: &Path, volume: fn(&str, &File) -> Result<()>) -> Result<Self> {
        let local = path
            .to_str()
            .and_then(|path| LocalPath::parse(path).ok())
            .context("not a plain path on a local drive")?;
        let (root, rest) = local.as_str().split_at(3);
        // The volume root is the only open by an absolute name.
        let mut handle = OpenOptions::new()
            .access_mode(FILE_GENERIC_READ)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(root)?;
        ensure!(
            attributes(&handle)? & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "a link is in the path"
        );
        volume(root, &handle)?;
        let mut above = Vec::new();
        for name in rest.split('\\').filter(|name| !name.is_empty()) {
            let next = native::hold_publish_directory(&handle, name)?;
            ensure!(
                attributes(&next)? & FILE_ATTRIBUTE_REPARSE_POINT == 0,
                "a link is in the path"
            );
            above.push(std::mem::replace(&mut handle, next));
        }
        let dir = Self {
            handle,
            path: local.as_str().into(),
            above: Arc::new(above),
        };
        crate::local::require_owner(&dir.path)?;
        dir.require_private()?;
        Ok(dir)
    }

    /// The held handle pins the name that this check goes by. Whoever could
    /// make a directory below an opened one is in its access list already, so
    /// only [`Self::open`] looks at the owner.
    pub fn require_private(&self) -> Result<()> {
        crate::security::private(&self.path).context("not a private directory of this login")
    }

    pub fn same_volume(&self, other: &Self) -> Result<bool> {
        let volume = |dir: &Self| win32::file_id(dir.handle.as_handle());
        Ok(volume(self)?.VolumeSerialNumber == volume(other)?.VolumeSerialNumber)
    }

    pub fn free_bytes(&self) -> Result<u64> {
        self.path
            .to_str()
            .and_then(|path| LocalPath::parse(path).ok())
            .and_then(|path| native::disk_free(&path).ok())
            .map(|(free, _)| free)
            .context("the free disk space is unknown; a local NTFS volume is needed")
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            handle: self.handle.try_clone()?,
            path: self.path.clone(),
            above: self.above.clone(),
        })
    }

    pub fn dir(&self, name: &str) -> Result<Self, Fault> {
        let handle = open(
            &self.handle,
            name,
            FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN,
            FILE_DIRECTORY_FILE,
        )?;
        Ok(Self {
            handle: handle.into(),
            path: self.path.join(name),
            above: self.above.clone(),
        })
    }

    /// Access rights are inherited from the private directory above.
    pub fn make_dir(&self, name: &str) -> Result<(), Fault> {
        open(
            &self.handle,
            name,
            FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_CREATE,
            FILE_DIRECTORY_FILE,
        )
        .map(drop)
    }

    /// Open for reading. The caller checks what kind of object it got.
    pub fn read(&self, name: &str) -> Result<File, Fault> {
        open(
            &self.handle,
            name,
            FILE_GENERIC_READ,
            SHARE_ALL,
            FILE_OPEN,
            0,
        )
        .map(File::from)
    }

    /// A new file. It can be renamed, but not written by others, while open.
    pub fn create(&self, name: &str) -> Result<File, Fault> {
        open(
            &self.handle,
            name,
            FILE_GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            FILE_CREATE,
            FILE_NON_DIRECTORY_FILE,
        )
        .map(File::from)
    }

    pub fn open_or_create(&self, name: &str) -> Result<File, Fault> {
        open(
            &self.handle,
            name,
            FILE_GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN_IF,
            FILE_NON_DIRECTORY_FILE,
        )
        .map(File::from)
    }

    pub fn kind(&self, name: &str) -> Result<Kind, Fault> {
        match open(&self.handle, name, 0, SHARE_ALL, FILE_OPEN, 0) {
            Ok(handle) if attributes(&handle)? & FILE_ATTRIBUTE_DIRECTORY == 0 => Ok(Kind::File),
            Ok(_) | Err(Fault::NotPlain) => Ok(Kind::Other),
            Err(error) => Err(error),
        }
    }

    pub fn names(&self) -> Result<Vec<Option<String>>> {
        let mut records = vec![0; 8192];
        let mut found = Vec::new();
        let mut class = FileFullDirectoryRestartInfo;
        loop {
            match win32::full_directory_info(self.handle.as_handle(), class, &mut records) {
                Ok(()) => {
                    win32::full_directory_entries(&records, MAX_ENTRIES, &mut found)
                        .map_err(win32::ListingError::into_io)?;
                }
                Err(error) if error.raw_os_error() == Some(ERROR_NO_MORE_FILES.cast_signed()) => {
                    return Ok(found.into_iter().map(|(name, _)| Some(name)).collect());
                }
                Err(error) => return Err(error.into()),
            }
            class = FileFullDirectoryInfo;
        }
    }

    fn remove(&self, name: &str, options: u32) -> Result<(), Fault> {
        patiently(|| {
            let handle = open(&self.handle, name, DELETE, SHARE_ALL, FILE_OPEN, options)?;
            // The name is free at once, even while a scanner has it open.
            let flags = FILE_DISPOSITION_FLAG_DELETE
                | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
                | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE;
            match win32::mark_delete_ex(handle.as_handle(), flags) {
                Err(error)
                    if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER.cast_signed()) =>
                {
                    Ok(win32::mark_delete(handle.as_handle())?)
                }
                result => Ok(result?),
            }
        })
    }

    pub fn remove_file(&self, name: &str) -> Result<(), Fault> {
        self.remove(name, FILE_NON_DIRECTORY_FILE)
    }

    /// Only an empty directory, and none that is still held.
    pub fn remove_dir(&self, name: &str) -> Result<(), Fault> {
        self.remove(name, FILE_DIRECTORY_FILE)
    }

    /// Without `replace`, an existing `to` is an error. With it, the name
    /// itself is replaced, so even a link there is not followed.
    pub fn rename(&self, from: &str, to: &str, replace: bool) -> Result<(), Fault> {
        one_component(to)?;
        // This directory is held, so its path still leads here. The verbatim
        // form has no length limit.
        let mut target = std::ffi::OsString::from(r"\\?\");
        target.push(self.path.join(to));
        let rename = win32::RenameInfo::new(target.as_ref(), if replace { REPLACE } else { 0 })?;
        patiently(|| {
            let options = FILE_NON_DIRECTORY_FILE;
            let handle = open(&self.handle, from, DELETE, SHARE_ALL, FILE_OPEN, options)?;
            Ok(rename.apply(handle.as_handle())?)
        })
    }

    /// QEMU keeps its disk open for as long as it lives, so nobody else can
    /// open it alone.
    pub fn in_use(&self, name: &str) -> Result<bool, Fault> {
        let options = FILE_NON_DIRECTORY_FILE;
        match open(&self.handle, name, FILE_GENERIC_READ, 0, FILE_OPEN, options) {
            Ok(_) => Ok(false),
            Err(Fault::Other(error))
                if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION.cast_signed()) =>
            {
                Ok(true)
            }
            Err(error) => Err(error),
        }
    }

    #[cfg(test)]
    pub fn path(&self) -> PathBuf {
        self.path.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_local_ntfs_volume_is_used() {
        let dir = tempfile::tempdir().unwrap();
        crate::dashboard::tests::set_owner_private(dir.path());
        assert!(Dir::open(dir.path()).is_ok());
        // Opening asks about the volume that it holds, and heeds the answer.
        let refused = Dir::open_on(dir.path(), |root, held| {
            local_ntfs(root, held)?;
            anyhow::bail!("asked about {}", root.len())
        });
        let error = refused.err().expect("refused").to_string();
        assert_eq!(error, "asked about 3");

        let root = &dir.path().to_str().unwrap()[..3];
        let held = File::create(dir.path().join("x")).unwrap();
        assert!(local_ntfs(root, &held).is_ok());
        assert!(local_ntfs(root, &File::open("NUL").unwrap()).is_err());
        let unused = (b'A'..=b'Z')
            .rev()
            .map(|letter| format!(r"{}:\", char::from(letter)))
            .find(|root| !Path::new(root).exists());
        assert!(local_ntfs(&unused.unwrap(), &held).is_err());
    }

    #[test]
    fn a_rename_stays_in_its_directory() {
        let dir = tempfile::tempdir().unwrap();
        crate::dashboard::tests::set_owner_private(dir.path());
        let held = Dir::open(dir.path()).unwrap();
        drop(held.create("a").unwrap());
        for to in ["", ".", "..", r"..\b", "c/b", "a:b", "b\0"] {
            assert!(held.rename("a", to, true).is_err(), "{to:?}");
        }
        held.rename("a", "b", false).unwrap();
        assert_eq!(held.names().unwrap(), [Some("b".to_owned())]);
    }
}
