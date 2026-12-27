//! The host's private directory belongs to the current login. Never update
//! permissions on an existing directory or open a file for replacement.
use crate::{config::checked_path, local::require_owner, security::private};
use anyhow::{Context, Result, ensure};
use serde::de::DeserializeOwned;
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::Path,
};

const MAX_FILE: usize = 16 * 1024;

pub(super) fn directory(path: &Path) -> Result<()> {
    checked_path(path)?;
    ensure!(path.is_dir(), "directory required");
    private(path)?;
    require_owner(path)
}

fn parent(path: &Path) -> Result<&Path> {
    let name = path.file_name().and_then(|s| s.to_str()).context("name")?;
    ensure!(
        !name.is_empty() && !name.contains([':', '\\', '\0']) && !name.ends_with([' ', '.']),
        "unsafe name"
    );
    #[cfg(windows)]
    {
        let base = name
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end()
            .to_ascii_lowercase();
        ensure!(
            !matches!(&*base, "nul" | "con" | "prn" | "aux" | "conin$" | "conout$")
                && !(base.chars().count() == 4
                    && (base.starts_with("com") || base.starts_with("lpt"))),
            "device name"
        );
    }
    path.parent().context("parent")
}

pub(super) fn create_directory(path: &Path) -> Result<()> {
    let parent = parent(path)?;
    checked_path(parent)?;
    ensure!(parent.is_dir(), "missing parent");
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)?;
    }
    #[cfg(windows)]
    {
        crate::client_config::create_private_directory(path.to_str().context("invalid path")?)?;
    }
    directory(path)
}

fn create(path: &Path, executable: bool) -> Result<File> {
    directory(parent(path)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        Ok(File::options()
            .mode(if executable { 0o700 } else { 0o600 })
            .create_new(true)
            .write(true)
            .open(path)?)
    }
    #[cfg(windows)]
    {
        let _ = executable;
        Ok(crate::client_config::create_private_file(
            path.to_str().context("invalid path")?,
        )?)
    }
}

fn sync_parent(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(parent(path)?)?.sync_all()?;
    #[cfg(windows)]
    let _ = path;
    Ok(())
}

fn check_file(path: &Path) -> Result<()> {
    checked_path(path)?;
    directory(parent(path)?)?;
    ensure!(path.is_file(), "regular file required");
    require_owner(path)?;
    private(path)
}

pub(super) fn read_private(path: &Path) -> Result<Vec<u8>> {
    check_file(path)?;
    let mut options = File::options();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.read(true).open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= MAX_FILE as u64,
        "invalid private file"
    );
    #[cfg(unix)]
    crate::security::private_metadata(&meta)?;
    let mut bytes = Vec::new();
    file.take(MAX_FILE as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= MAX_FILE, "file too large");
    Ok(bytes)
}

pub(super) fn parse<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = zeroize::Zeroizing::new(read_private(path)?);
    crate::local::check_json(&bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}

pub(super) fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    ensure!(bytes.len() <= MAX_FILE, "file too large");
    let mut file = create(path, false)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    check_file(path)?;
    sync_parent(path)
}

pub(super) fn remove_private(path: &Path) -> Result<()> {
    check_file(path)?;
    fs::remove_file(path)?;
    sync_parent(path)
}

pub(super) fn install_binary(root: &Path) -> Result<()> {
    let mut src = File::open(std::env::current_exe()?)?;
    let dest = root.join(if cfg!(windows) { "arxd.exe" } else { "arxd" });
    let mut output = create(&dest, true)?;
    ensure!(
        std::io::copy(&mut src, &mut output)? == src.metadata()?.len(),
        "copy incomplete"
    );
    output.sync_all()?;
    drop(output);
    check_file(&dest)?;
    sync_parent(&dest)
}
