//! Closed descriptor recipes and kernel observations of the received objects.
#![forbid(unsafe_code)]

use super::{invalid, wire::Role};
use crate::vm::linux_cgroup_spawn::Access;
use std::io;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) enum Layout {
    Qualifier,
    Guest,
    GuestWithGolden,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Kind {
    Regular,
    UnixStream,
    Pipe,
    Null,
}

#[derive(Clone, Copy)]
pub(super) struct Slot {
    kind: Kind,
    access: Access,
    verity: bool,
    targets: &'static [i32],
}

impl Slot {
    const fn regular(access: Access, verity: bool, targets: &'static [i32]) -> Self {
        Self {
            kind: Kind::Regular,
            access,
            verity,
            targets,
        }
    }
}

const IMAGE: Slot = Slot::regular(Access::Read, true, &[]);
const PIPE: Slot = Slot {
    kind: Kind::Pipe,
    access: Access::Write,
    verity: false,
    targets: &[2],
};
const QUALIFIER: [Slot; 4] = [
    IMAGE,
    Slot {
        kind: Kind::UnixStream,
        access: Access::ReadWrite,
        verity: false,
        targets: &[0, 1],
    },
    PIPE,
    Slot::regular(Access::Read, true, &[3]), // SeaBIOS
];

// The guest plan opens these media by pathname, and creates distinct QMP and
// guest sockets. Keep media as witnesses through exec preparation. The actor
// must verify actual opened objects and socket peers before guest resume.
const GUEST: [Slot; 9] = [
    IMAGE,
    Slot {
        kind: Kind::Null,
        access: Access::Read,
        verity: false,
        targets: &[0],
    },
    Slot {
        targets: &[1],
        ..PIPE
    },
    PIPE,
    Slot::regular(Access::Read, true, &[]),       // CODE
    Slot::regular(Access::Read, true, &[]),       // seed
    Slot::regular(Access::ReadWrite, false, &[]), // disk
    Slot::regular(Access::ReadWrite, false, &[]), // private VARS
    Slot::regular(Access::Read, true, &[]),       // optional golden
];

pub(super) const MAX_RIGHTS: usize = GUEST.len();
const _: () = {
    assert!(QUALIFIER.len() <= MAX_RIGHTS);
    assert!(MAX_RIGHTS <= 65);
};

impl Layout {
    pub(super) fn slots(self) -> &'static [Slot] {
        match self {
            Self::Qualifier => &QUALIFIER,
            Self::Guest => &GUEST[..GUEST.len() - 1],
            Self::GuestWithGolden => &GUEST,
        }
    }

    pub(in crate::vm) fn role(self) -> Role {
        match self {
            Self::Qualifier => Role::Qualifier,
            Self::Guest | Self::GuestWithGolden => Role::Guest,
        }
    }

    pub(super) fn count(self) -> usize {
        self.slots().len()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct ObjectId {
    pub(in crate::vm) device: u64,
    pub(in crate::vm) inode: u64,
    pub(in crate::vm) mount: u64,
}

#[derive(Clone, Copy)]
pub(super) struct Observation {
    id: ObjectId,
    kind: Kind,
    access: Access,
    verity: bool,
}

pub(in crate::vm) struct QualifierPins {
    pub(in crate::vm) qemu: ObjectId,
    pub(in crate::vm) qmp: ObjectId,
    pub(in crate::vm) stderr: ObjectId,
    pub(in crate::vm) bios: ObjectId,
}

pub(in crate::vm) struct GuestPins {
    pub(in crate::vm) qemu: ObjectId,
    pub(in crate::vm) stdin: ObjectId,
    pub(in crate::vm) stdout: ObjectId,
    pub(in crate::vm) stderr: ObjectId,
    pub(in crate::vm) code: ObjectId,
    pub(in crate::vm) seed: ObjectId,
    pub(in crate::vm) disk: ObjectId,
    pub(in crate::vm) vars: ObjectId,
    pub(in crate::vm) golden: Option<ObjectId>,
}

pub(in crate::vm) struct Manifest {
    layout: Layout,
    objects: Vec<ObjectId>,
}

impl Manifest {
    /// Objects come from the protected plan in recipe order. The actor
    /// retains independent pins until it has checked the exec transition.
    pub(in crate::vm) fn qualifier(pins: &QualifierPins) -> io::Result<Self> {
        Self::new(
            Layout::Qualifier,
            &[pins.qemu, pins.qmp, pins.stderr, pins.bios],
        )
    }

    pub(in crate::vm) fn guest(pins: &GuestPins) -> io::Result<Self> {
        let mut objects = vec![
            pins.qemu,
            pins.stdin,
            pins.stdout,
            pins.stderr,
            pins.code,
            pins.seed,
            pins.disk,
            pins.vars,
        ];
        let layout = if let Some(golden) = pins.golden {
            objects.push(golden);
            Layout::GuestWithGolden
        } else {
            Layout::Guest
        };
        Self::new(layout, &objects)
    }

    fn new(layout: Layout, objects: &[ObjectId]) -> io::Result<Self> {
        if objects.len() != layout.count() {
            return Err(invalid("bootstrap manifest count"));
        }
        for (index, object) in objects.iter().enumerate() {
            if object.inode == 0
                || object.mount == 0
                || objects[..index]
                    .iter()
                    .any(|prior| (prior.device, prior.inode) == (object.device, object.inode))
            {
                return Err(invalid("invalid or aliased bootstrap object"));
            }
        }
        Ok(Self {
            layout,
            objects: objects.to_vec(),
        })
    }

    pub(in crate::vm) fn layout(&self) -> Layout {
        self.layout
    }

    /// Enrolled objects in recipe order, for staging the one-use handoff.
    #[cfg(all(
        test,
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    pub(super) fn objects(&self) -> &[ObjectId] {
        &self.objects
    }

    pub(super) fn verify(&self, objects: &[Observation]) -> io::Result<()> {
        if objects.len() != self.layout.count() {
            return Err(invalid("bootstrap descriptor count"));
        }
        for ((object, expected), slot) in objects.iter().zip(&self.objects).zip(self.layout.slots())
        {
            if object.id != *expected
                || object.kind != slot.kind
                || object.access != slot.access
                || (slot.verity && !object.verity)
            {
                return Err(invalid(
                    "bootstrap descriptor differs from the enrolled role",
                ));
            }
        }
        Ok(())
    }
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(in crate::vm) mod native {
    #![forbid(unsafe_code)]

    use super::{Kind, Layout, Manifest, ObjectId, Observation, invalid};
    use crate::vm::linux_bootstrap::channel::is_unnamed_pair;
    use crate::vm::linux_cgroup_spawn::{Access, RemapEntry, RemapPlan, native::PreparedExec};
    use rustix::{
        fs::{self, AtFlags, FileType, OFlags, StatxAttributes, StatxFlags},
        io::{FdFlags, fcntl_getfd},
        net::SocketType,
    };
    use std::{
        ffi::CString,
        io,
        os::fd::{AsFd, BorrowedFd, OwnedFd},
    };

    // Linux pipefs magic. A pathname FIFO does not establish pipe custody.
    const PIPEFS_MAGIC: libc::c_long = 0x5049_5045;

    pub(in crate::vm) fn object_id(fd: BorrowedFd<'_>) -> io::Result<ObjectId> {
        Ok(identity(fd)?.0)
    }

    fn identity(fd: BorrowedFd<'_>) -> io::Result<(ObjectId, fs::Stat, bool)> {
        let stat = fs::fstat(fd)?;
        let fields = StatxFlags::INO | StatxFlags::MNT_ID;
        let stx = fs::statx(fd, c"", AtFlags::EMPTY_PATH, fields)?;
        if stx.stx_mask & fields.bits() != fields.bits()
            || stx.stx_ino != stat.st_ino
            || (stx.stx_dev_major, stx.stx_dev_minor)
                != (fs::major(stat.st_dev), fs::minor(stat.st_dev))
            || stx.stx_mnt_id == 0
            || stx.stx_ino == 0
        {
            return Err(invalid("bootstrap descriptor identity unavailable"));
        }
        // Enrollment measures the digest on the original held regular inode.
        // Recheck the immutable verity bit and that exact inode and mount.
        let verity =
            (stx.stx_attributes & stx.stx_attributes_mask).contains(StatxAttributes::VERITY);
        let id = ObjectId {
            device: stat.st_dev,
            inode: stat.st_ino,
            mount: stx.stx_mnt_id,
        };
        Ok((id, stat, verity))
    }

    fn observe(fd: BorrowedFd<'_>) -> io::Result<Observation> {
        let flags = fs::fcntl_getfl(fd)?;
        if flags.contains(OFlags::PATH) || !fcntl_getfd(fd)?.contains(FdFlags::CLOEXEC) {
            return Err(invalid("bootstrap descriptor flags"));
        }
        let access = match flags & OFlags::ACCMODE {
            OFlags::RDONLY => Access::Read,
            OFlags::WRONLY => Access::Write,
            OFlags::RDWR => Access::ReadWrite,
            _ => return Err(invalid("bootstrap descriptor access unavailable")),
        };
        let (id, stat, verity) = identity(fd)?;
        let kind = match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile => Kind::Regular,
            FileType::Fifo if fs::fstatfs(fd)?.f_type == PIPEFS_MAGIC => Kind::Pipe,
            FileType::Socket if is_unnamed_pair(fd, SocketType::STREAM)? => Kind::UnixStream,
            FileType::CharacterDevice
                if (fs::major(stat.st_rdev), fs::minor(stat.st_rdev)) == (1, 3) =>
            {
                Kind::Null
            }
            _ => return Err(invalid("bootstrap descriptor type")),
        };
        Ok(Observation {
            id,
            kind,
            access,
            verity,
        })
    }

    pub(in crate::vm) struct HeldManifest {
        layout: Layout,
        fds: Vec<OwnedFd>,
    }

    impl HeldManifest {
        pub(in crate::vm::linux_bootstrap) fn prepare(
            self,
            argv: Vec<CString>,
            envp: Vec<CString>,
        ) -> io::Result<PreparedExec> {
            prepare(self.layout, &self.fds, argv, envp)
        }
    }

    impl Manifest {
        pub(in crate::vm::linux_bootstrap) fn hold(
            &self,
            fds: Vec<OwnedFd>,
        ) -> io::Result<HeldManifest> {
            if fds.len() != self.layout().count() {
                return Err(invalid("bootstrap descriptor count"));
            }
            let observations = fds
                .iter()
                .map(|fd| observe(fd.as_fd()))
                .collect::<io::Result<Vec<_>>>()?;
            self.verify(&observations)?;
            Ok(HeldManifest {
                layout: self.layout(),
                fds,
            })
        }
    }

    fn prepare(
        layout: Layout,
        fds: &[OwnedFd],
        argv: Vec<CString>,
        envp: Vec<CString>,
    ) -> io::Result<PreparedExec> {
        let [image, ..] = fds else {
            return Err(invalid("missing held bootstrap image"));
        };
        let mut entries = Vec::new();
        let mut sources = Vec::new();
        for (slot, fd) in layout.slots().iter().zip(fds) {
            for &destination in slot.targets {
                entries.push(RemapEntry {
                    destination,
                    access: slot.access,
                });
                sources.push(fd.as_fd());
            }
        }
        PreparedExec::new(
            image.as_fd(),
            argv,
            envp,
            &RemapPlan::new(&entries)?,
            &sources,
        )
    }

    #[cfg(test)]
    pub(in crate::vm) fn prepare_fixture(
        layout: Layout,
        fds: &[OwnedFd],
        argv: Vec<CString>,
        envp: Vec<CString>,
    ) -> io::Result<PreparedExec> {
        prepare(layout, fds, argv, envp)
    }

    #[cfg(test)]
    pub(in crate::vm) fn verify_fixture_descriptors(
        manifest: &Manifest,
        fds: &[OwnedFd],
    ) -> io::Result<()> {
        // Hosted tmpfs need not support fs-verity. Only waive that one
        // predicate, keeping kernel type, flag and identity checks genuine.
        let facts = fds
            .iter()
            .map(|fd| {
                let mut fact = observe(fd.as_fd())?;
                fact.verity = true;
                Ok(fact)
            })
            .collect::<io::Result<Vec<_>>>()?;
        manifest.verify(&facts)
    }
}

#[cfg(test)]
mod tests;
