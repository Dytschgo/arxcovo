//! A held directory and the few operations simple mode does in one.
//!
//! Every name is a single component, looked up relative to the open directory
//! and never through a link. The rules about what may be created, replaced or
//! removed are in `scratch.rs` and `transfer.rs`, the same on every platform.
use std::io;

#[cfg(target_os = "linux")]
#[path = "dir/linux.rs"]
mod platform;
#[cfg(windows)]
#[path = "dir/windows.rs"]
mod platform;

pub(super) use platform::Dir;

#[derive(Debug)]
pub(super) enum Fault {
    Missing,
    Exists,
    /// A link, or something that is not a directory where one is needed.
    NotPlain,
    Other(io::Error),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Kind {
    File,
    #[cfg(unix)]
    Socket,
    /// A directory, a link or anything else.
    Other,
}

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => f.write_str("it does not exist"),
            Self::Exists => f.write_str("it already exists"),
            Self::NotPlain => f.write_str("it is a link or not a directory"),
            Self::Other(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Fault {}
