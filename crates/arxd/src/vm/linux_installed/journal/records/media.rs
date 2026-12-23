//! Descriptors stay owned on every error path, including malformed tails. Both
//! peers check access mode and identity in role order, independently of the sender.
#![forbid(unsafe_code)]

use super::{
    Answer, Binding, RecordsProxy, Refusal, Result, Server, Verb,
    codec::{BAD, Body, Wire, exact, read, require},
    digest,
};
use crate::{
    mcp::vm::linux_test_run::{OfflineTestVm, ReleaseDisposition},
    vm::{
        linux_storage::native::installed::InstalledStorageCustody,
        linux_test_admission::{
            HeldImmutable, VerityRole,
            native::{GuestMedia, GuestMediaSource},
        },
        paths::FileIdentity,
    },
};
use rustix::fs::{FileType, OFlags, fcntl_getfl, fstat};
use std::{ffi::CString, fs::File, os::fd::OwnedFd};

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Role {
    Executable = 1,
    Code = 2,
    Birth = 3,
    Launcher = 4,
    Dispose = 5,
    Golden = 6,
}

impl Role {
    pub(super) fn parse(tag: u8) -> Result<Self> {
        match tag {
            1 => Ok(Self::Executable),
            2 => Ok(Self::Code),
            3 => Ok(Self::Birth),
            4 => Ok(Self::Launcher),
            5 => Ok(Self::Dispose),
            6 => Ok(Self::Golden),
            _ => Err(BAD),
        }
    }
    fn count(self) -> usize {
        match self {
            Self::Executable | Self::Code | Self::Launcher => 1,
            Self::Birth => 5,
            Self::Golden => 6,
            Self::Dispose => 0,
        }
    }
    fn birth(b: &Binding) -> Self {
        if b.assets.golden.is_some() {
            Self::Golden
        } else {
            Self::Birth
        }
    }

    fn manifest(self, b: &Binding, fds: &[OwnedFd]) -> Result<Vec<FileIdentity>> {
        require(fds.len() == self.count())?;
        let a = &b.assets;
        let expected = match self {
            Self::Executable => vec![a.qemu.held],
            Self::Code => vec![a.code.held],
            Self::Birth | Self::Golden => {
                require(self == Self::birth(b))?;
                let mut ids = vec![a.qemu.held, a.code.held, a.seed.held, a.disk, a.vars];
                ids.extend(a.golden.as_ref().map(|g| g.held));
                ids
            }
            Self::Launcher => vec![],
            Self::Dispose => return Err(BAD),
        };
        let mut ids = Vec::new();
        for (index, fd) in fds.iter().enumerate() {
            let stat = fstat(fd).map_err(|_| BAD)?;
            let flags = fcntl_getfl(fd).map_err(|_| BAD)?;
            let mode = if matches!(index, 3 | 4) {
                OFlags::RDWR
            } else {
                OFlags::RDONLY
            };
            require(
                FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
                    && !flags.intersects(OFlags::PATH | OFlags::APPEND)
                    && flags & OFlags::ACCMODE == mode,
            )?;
            let id = FileIdentity {
                volume: stat.st_dev,
                file: u128::from(stat.st_ino).to_le_bytes(),
            };
            require(
                !ids.contains(&id) && (self == Self::Launcher || expected.get(index) == Some(&id)),
            )?;
            ids.push(id);
        }
        Ok(ids)
    }
}

pub(super) fn offline_key(offline: &OfflineTestVm) -> Result<Vec<u8>> {
    let mut out = Body::tagged(Role::Dispose as u8);
    offline.vm().put(&mut out)?;
    let release = offline.release().map(|r| {
        let disposition: u8 = match r.disposition {
            ReleaseDisposition::Graceful => 1,
            ReleaseDisposition::Forced => 2,
            ReleaseDisposition::Recovered => 3,
        };
        (r.boot(), disposition)
    });
    release.put(&mut out)?;
    Ok(out.finish())
}

/// Storage supplies the writer and the original claim locally, never a bool
/// from the actor. The callback must complete synchronously inside both gates.
pub(super) trait DisposalCustody: Send + Sync {
    fn dispose(&self, offline: &OfflineTestVm, cutoff: std::time::Instant) -> Result<bool>;
}

/// Composed route tests: storage's answer for a disposal the records path authorized.
#[cfg(test)]
pub(super) struct ScriptedDisposal(pub(super) super::ScriptedDispose);

#[cfg(test)]
impl DisposalCustody for ScriptedDisposal {
    fn dispose(&self, offline: &OfflineTestVm, _: std::time::Instant) -> Result<bool> {
        Ok((self.0)(offline))
    }
}

impl DisposalCustody for InstalledStorageCustody {
    fn dispose(&self, offline: &OfflineTestVm, cutoff: std::time::Instant) -> Result<bool> {
        self.dispose_guest(*offline, cutoff)
            .map_err(|_| Refusal::Storage)
    }
}

impl Server<'_> {
    pub(super) fn dispose(&self, tag: u8, args: &[u8], offline: &OfflineTestVm) -> Result<Answer> {
        // Compare bytes to the service's own offline value. Never reconstruct release
        // evidence or a disposal claim from the actor's request.
        require(Role::parse(tag)? == Role::Dispose && args == &offline_key(offline)?[1..])?;
        let custody = self.sources.disposal.as_ref().ok_or(Refusal::GateClosed)?;
        require(self.ledger.auth()? == self.auth)?;
        self.ledger.journal.records(&self.auth, None)?;
        self.served.check()?;
        let settled = custody.dispose(offline, self.served.cutoff)?;
        let mut out = Body::tagged(tag);
        settled.put(&mut out)?;
        Ok((out.finish(), vec![]))
    }

    pub(super) fn media(&self, role: Role, b: &Binding) -> Result<Answer> {
        let media = self.sources.records.media()?;
        let mut out = Body::tagged(role as u8);
        let fds = match role {
            Role::Executable | Role::Code => {
                let kind = if role == Role::Executable {
                    VerityRole::Executable
                } else {
                    VerityRole::UefiCode
                };
                let (held, file) = media.held_immutable(b, kind)?;
                held.put(&mut out)?;
                vec![file.into()]
            }
            Role::Birth | Role::Golden => {
                require(role == Role::birth(b))?;
                let m = media.birth_media_until(b, self.served.cutoff)?;
                let mut files = vec![m.qemu, m.code, m.seed, m.disk, m.vars];
                files.extend(m.golden);
                files
            }
            Role::Launcher => {
                let (file, argv) = media.launcher(b)?;
                require(!argv.is_empty())?;
                argv.put(&mut out)?;
                vec![file.into()]
            }
            Role::Dispose => return Err(BAD),
        };
        for id in role.manifest(b, &fds)? {
            id.put(&mut out)?;
        }
        Ok((out.finish(), fds))
    }
}

impl RecordsProxy {
    fn request(&self, role: Role, body: Vec<u8>) -> Result<Answer> {
        let reply = self
            .channel
            .nested(
                (Verb::Media, Verb::MediaReply),
                None,
                body,
                &[],
                role.count(),
            )
            .map_err(|_| Refusal::GateClosed)?;
        require(reply.0.first() == Some(&(role as u8)))?;
        Ok(reply)
    }

    fn files<T: Wire>(&self, b: &Binding, role: Role) -> Result<(T, Vec<OwnedFd>)> {
        let mut body = Body::tagged(role as u8);
        digest(b)?.put(&mut body)?;
        let (reply, fds) = self.request(role, body.finish())?;
        let mut input = &reply[1..];
        let value = read(&mut input)?;
        for actual in role.manifest(b, &fds)? {
            require(actual == FileIdentity::get(&mut input)?)?;
        }
        require(input.is_empty())?;
        Ok((value, fds))
    }
}

impl GuestMediaSource for RecordsProxy {
    fn held_immutable(&self, b: &Binding, kind: VerityRole) -> Result<(HeldImmutable, File)> {
        let (role, asset) = match kind {
            VerityRole::Executable => (Role::Executable, &b.assets.qemu),
            VerityRole::UefiCode => (Role::Code, &b.assets.code),
        };
        let (held, mut fds) = self.files::<HeldImmutable>(b, role)?;
        require(
            held.identity == asset.held
                && held.anchor == asset.anchor
                && held.readonly_regular
                && held.measured_verity == asset.verity,
        )?;
        Ok((held, fds.pop().ok_or(BAD)?.into()))
    }
    fn birth_media(&self, b: &Binding) -> Result<GuestMedia> {
        let (_, fds) = self.files::<[u8; 0]>(b, Role::birth(b))?;
        let mut files = fds.into_iter();
        Ok(GuestMedia {
            qemu: files.next().ok_or(BAD)?,
            code: files.next().ok_or(BAD)?,
            seed: files.next().ok_or(BAD)?,
            disk: files.next().ok_or(BAD)?,
            vars: files.next().ok_or(BAD)?,
            golden: files.next(),
        })
    }
    fn launcher(&self, b: &Binding) -> Result<(File, Vec<CString>)> {
        let (argv, mut fds) = self.files::<Vec<CString>>(b, Role::Launcher)?;
        require(!argv.is_empty())?;
        Ok((fds.pop().ok_or(BAD)?.into(), argv))
    }
    fn dispose(&self, offline: &OfflineTestVm) -> Result<bool> {
        let (reply, _) = self.request(Role::Dispose, offline_key(offline)?)?;
        exact(&reply[1..])
    }
}
