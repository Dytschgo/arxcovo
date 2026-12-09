//! One-use staged enrollment handed to the early bootstrap child (ADR 0099).
//!
//! Before `clone3`, the actor's protected provider stages this record in its owner-only
//! installed runtime directory, named by the kernel `SO_COOKIE` of the fresh child
//! `SOCK_SEQPACKET` end. The selected bootstrap child verifies its inherited fd 0, the kernel
//! peer and the directory and leaf identities, consumes the leaf by unlinking it (one use),
//! and only then decodes it here against what it observed itself: the cookie of fd 0, the
//! `SO_PEERCRED` pid of its parent actor and its own owner ids. The record carries no path, no
//! shell string and no executable name: the exec object is the enrolled manifest's first held
//! descriptor, and argv/envp come from the reviewed role plan.
//!
//! Layout (little endian): `ARXBOOT1`, role, layout, two zero bytes, attempt (16), challenge
//! (16), generation (8), plan digest (32), actor pid (4), child cookie (8), owner uid (4) and
//! gid (4), the manifest object count (1) and that many `(device, inode, mount)` triples, then
//! argv and envp, each a `u16` count of `u16`-length-prefixed strings with no NUL.
#![forbid(unsafe_code)]

use super::{
    channel::OwnerIds,
    invalid,
    manifest::{GuestPins, Layout, Manifest, ObjectId, QualifierPins},
    native::Enrollment,
    wire::{Binding, Role},
};
use rustix::process::{Gid, Pid, Uid};
use std::{ffi::CString, io};

/// Upper bound of one staged record, checked before any read is trusted.
pub(crate) const MAX_LEN: usize = 16_384;
const MAGIC: &[u8; 8] = b"ARXBOOT1";
const MAX_STRINGS: usize = 256;
const MAX_STRING: usize = 4_096;

/// The protected leaf name for the child end whose `SO_COOKIE` is `cookie`.
pub(crate) fn file_name(cookie: u64) -> String {
    format!("bootstrap-{cookie:016x}.v1")
}

/// What the bootstrap child observed itself before trusting the record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct Observed {
    pub(in crate::vm) cookie: u64,
    pub(in crate::vm) actor: u32,
    pub(in crate::vm) owner: (u32, u32),
}

#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
const fn layout_code(layout: Layout) -> u8 {
    match layout {
        Layout::Qualifier => 1,
        Layout::Guest => 2,
        Layout::GuestWithGolden => 3,
    }
}

fn layout_from(code: u8) -> io::Result<Layout> {
    match code {
        1 => Ok(Layout::Qualifier),
        2 => Ok(Layout::Guest),
        3 => Ok(Layout::GuestWithGolden),
        _ => Err(invalid("bootstrap handoff layout")),
    }
}

fn role_from(code: u8) -> io::Result<Role> {
    match code {
        1 => Ok(Role::Qualifier),
        2 => Ok(Role::Guest),
        _ => Err(invalid("bootstrap handoff role")),
    }
}

/// The staged argv and envp are exactly the reviewed role plan: the paused qualifier runs
/// `qemu-system-x86_64` with `KVM_PAUSED_ARGS` and no environment. Guest role plans are not
/// reviewed until their launcher lands, so every guest layout refuses here.
#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
pub(in crate::vm) fn reviewed(e: &Enrollment) -> bool {
    let plan = std::iter::once("qemu-system-x86_64")
        .chain(crate::vm::qemu_args::KVM_PAUSED_ARGS.iter().copied());
    e.binding.role == Role::Qualifier
        && e.manifest.layout() == Layout::Qualifier
        && e.envp.is_empty()
        && e.argv.len() == crate::vm::qemu_args::KVM_PAUSED_ARGS.len() + 1
        && e.argv
            .iter()
            .zip(plan)
            .all(|(a, b)| a.as_bytes() == b.as_bytes())
}

/// Encodes `enrollment` for staging. Used by the actor's provider, which stages it before
/// `clone3` (and by tests); refuses anything decode would refuse.
#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
pub(in crate::vm) fn encode(enrollment: &Enrollment) -> io::Result<Vec<u8>> {
    let e = enrollment;
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&[e.binding.role as u8, layout_code(e.manifest.layout()), 0, 0]);
    out.extend_from_slice(&e.binding.attempt);
    out.extend_from_slice(&e.binding.challenge);
    out.extend_from_slice(&e.binding.generation.to_le_bytes());
    out.extend_from_slice(&e.binding.plan_digest);
    let actor = u32::try_from(e.actor.as_raw_nonzero().get())
        .map_err(|_| invalid("bootstrap handoff actor"))?;
    out.extend_from_slice(&actor.to_le_bytes());
    out.extend_from_slice(&e.child_cookie.to_le_bytes());
    out.extend_from_slice(&e.owner.uid.as_raw().to_le_bytes());
    out.extend_from_slice(&e.owner.gid.as_raw().to_le_bytes());
    let objects = e.manifest.objects();
    out.push(u8::try_from(objects.len()).map_err(|_| invalid("bootstrap handoff objects"))?);
    for object in objects {
        for v in [object.device, object.inode, object.mount] {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
    for list in [&e.argv, &e.envp] {
        let count = u16::try_from(list.len()).map_err(|_| invalid("bootstrap handoff list"))?;
        out.extend_from_slice(&count.to_le_bytes());
        for s in list {
            let bytes = s.as_bytes();
            let len = u16::try_from(bytes.len()).map_err(|_| invalid("bootstrap handoff str"))?;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(bytes);
        }
    }
    // Round-trip through the decoder so staging can never write what the child refuses.
    let observed = Observed {
        cookie: e.child_cookie,
        actor,
        owner: (e.owner.uid.as_raw(), e.owner.gid.as_raw()),
    };
    decode(&out, observed)?;
    Ok(out)
}

struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if self.bytes.len() < n {
            return Err(invalid("bootstrap handoff truncated"));
        }
        let (head, tail) = self.bytes.split_at(n);
        self.bytes = tail;
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        self.take(N)?
            .try_into()
            .map_err(|_| invalid("bootstrap handoff truncated"))
    }
    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }
    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    fn strings(&mut self) -> io::Result<Vec<CString>> {
        let count = usize::from(self.u16()?);
        if count > MAX_STRINGS {
            return Err(invalid("bootstrap handoff list bound"));
        }
        (0..count)
            .map(|_| {
                let len = usize::from(self.u16()?);
                if len == 0 || len > MAX_STRING {
                    return Err(invalid("bootstrap handoff string bound"));
                }
                CString::new(self.take(len)?).map_err(|_| invalid("bootstrap handoff NUL"))
            })
            .collect()
    }
}

/// Decodes a consumed record, refusing unless it names exactly the observed child cookie,
/// parent actor and owner, a role matching its manifest layout and a valid binding.
pub(in crate::vm) fn decode(bytes: &[u8], observed: Observed) -> io::Result<Enrollment> {
    if bytes.len() > MAX_LEN {
        return Err(invalid("bootstrap handoff bound"));
    }
    let mut r = Reader { bytes };
    if r.take(MAGIC.len())? != MAGIC {
        return Err(invalid("bootstrap handoff magic"));
    }
    let [role, layout, z0, z1] = r.array::<4>()?;
    let (role, layout) = (role_from(role)?, layout_from(layout)?);
    if (z0, z1) != (0, 0) || layout.role() != role {
        return Err(invalid("bootstrap handoff role and layout"));
    }
    let binding = Binding {
        role,
        attempt: r.array()?,
        challenge: r.array()?,
        generation: r.u64()?,
        plan_digest: r.array()?,
    };
    binding.validate()?;
    let actor = r.u32()?;
    let child_cookie = r.u64()?;
    let owner = (r.u32()?, r.u32()?);
    if child_cookie == 0
        || owner.0 == 0
        || owner.1 == 0
        || observed
            != (Observed {
                cookie: child_cookie,
                actor,
                owner,
            })
    {
        return Err(invalid("bootstrap handoff differs from the observed child"));
    }
    let count = usize::from(r.u8()?);
    let objects = (0..count)
        .map(|_| {
            Ok(ObjectId {
                device: r.u64()?,
                inode: r.u64()?,
                mount: r.u64()?,
            })
        })
        .collect::<io::Result<Vec<_>>>()?;
    let manifest = manifest(layout, &objects)?;
    let (argv, envp) = (r.strings()?, r.strings()?);
    if !r.bytes.is_empty() || argv.is_empty() {
        return Err(invalid("bootstrap handoff trailing data or empty argv"));
    }
    let actor = i32::try_from(actor)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or_else(|| invalid("bootstrap handoff actor"))?;
    Ok(Enrollment {
        binding,
        manifest,
        actor,
        child_cookie,
        owner: OwnerIds {
            uid: Uid::from_raw(owner.0),
            gid: Gid::from_raw(owner.1),
        },
        argv,
        envp,
    })
}

/// Rebuilds the manifest through its validating constructors, in recipe order.
fn manifest(layout: Layout, o: &[ObjectId]) -> io::Result<Manifest> {
    match (layout, o) {
        (Layout::Qualifier, &[qemu, qmp, stderr, bios]) => Manifest::qualifier(&QualifierPins {
            qemu,
            qmp,
            stderr,
            bios,
        }),
        (
            Layout::Guest | Layout::GuestWithGolden,
            &[
                qemu,
                stdin,
                stdout,
                stderr,
                code,
                seed,
                disk,
                vars,
                ref golden @ ..,
            ],
        ) if golden.len() == usize::from(layout == Layout::GuestWithGolden) => {
            Manifest::guest(&GuestPins {
                qemu,
                stdin,
                stdout,
                stderr,
                code,
                seed,
                disk,
                vars,
                golden: golden.first().copied(),
            })
        }
        _ => Err(invalid("bootstrap handoff manifest count")),
    }
}

#[cfg(test)]
#[path = "handoff/tests.rs"]
mod tests;
