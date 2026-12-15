//! The private ADR 0101 M1 registration wire (D2-2 PR C2), defined once here and shared
//! with `arxd`, which links this library.
//!
//! One `SOCK_SEQPACKET` connection to the root-only `launch.sock` carries exactly nine
//! fixed-length records, in this order and with exactly these descriptor counts:
//!
//! | # | Direction | Record | Rights | Sender credentials |
//! |---|---|---|---|---|
//! | 1 | B1 → S | [`B1Hello`] | 0 | root, the birth child |
//! | 2 | S → B1 | [`SupervisorAttest`] | 5: S self-exe, pid/user/cgroup/mnt ns | root, the parent |
//! | 3 | B1 → S | [`B1Attest`] | 6: B1 self-exe, 4 ns, held `arxd` | root, the birth child |
//! | 4 | S → B1 | [`Go`] | 0 | root, the parent |
//! | 5 | Role 4 → S | [`ActorHello`] | 0 | owner, the same child |
//! | 6 | S → Role 4 | [`ActorChallenge`] | 0 | root, the parent |
//! | 7 | Role 4 → S | [`ActorAttest`] | 6: exec monitor, self-exe, 4 ns | owner, the same child |
//! | 8 | S → Role 4 | [`Confirm`] | 2: supervisor exec monitor, read-only generation object | root, the parent |
//! | 9 | Role 4 → S | [`Accepted`] | 0 | owner, the same child |
//!
//! Record 8's second descriptor is the supervisor's sealed fixed generation object, opened
//! read-only independently of the supervisor's sole writer mapping (never a duplicate of the
//! writer); its identity, size and generation are part of the confirmation.
//!
//! Every record starts with the 8-byte header `"ARXL" ‖ version ‖ kind ‖ 0 ‖ 0`. Every field
//! has a fixed width; integers are little-endian. A record of any other length, version,
//! kind or order, or with any other descriptor count, refuses. Records 1–4 form stage one
//! and records 5–7 stage two of the transcript; exec erases B1's view of stage one, so S
//! hands the stage-one digest to Role 4 in record 6 and record 8 binds both stages with the
//! confirmed fields. Nothing here grants authority: the result of a completed transcript
//! is only an opaque registered pair, and no P2 byte exists on this wire.
//!
//! The channel has two phases. Phase 1 is this launch registration, records 1–9, owned by
//! D2-2 C2 and defined completely here. Phase 2, `issuer-ready` (records 10–11), belongs to
//! C5 and its own separate bounded codec; it is not part of this ABI. Phase 1 has no
//! placeholder, optional or permissive record: any unsolicited traffic, including an early
//! record 10, refuses. Both sides hand the retained, watched registration socket and the
//! original evidence on in the registered pair for Phase 2 to attach to.
#![forbid(unsafe_code)]

use sha2::{Digest as _, Sha256};

/// A SHA-256 digest.
pub type Digest = [u8; 32];
/// A fresh 32-byte nonce or challenge.
pub type Nonce = [u8; 32];
/// A 16-byte identifier (launch ID, invocation, boot, installation).
pub type Id = [u8; 16];

/// The record header magic.
pub const MAGIC: [u8; 4] = *b"ARXL";
/// The only wire version.
pub const VERSION: u8 = 1;
/// The header length: magic, version, kind and two zero bytes.
pub const HEADER: usize = 8;
/// The installed registration socket, bound by the supervisor and connected to by B1.
pub const LAUNCH_SOCKET: &str = "/run/arxcovo/installed/registration/launch.sock";
/// The only `arxd` image B1 re-enters.
pub const ARXD_PATH: &str = "/usr/local/libexec/arxcovo/arxd";
/// The release manifest B1 reads as independent release evidence.
pub const MANIFEST_PATH: &str = "/usr/local/libexec/arxcovo/release.sha256";
/// The installed release directory, walked one component at a time.
pub const LIBEXEC_COMPONENTS: [&str; 4] = ["usr", "local", "libexec", "arxcovo"];
/// The largest image either side reads and hashes.
pub const IMAGE_MAX: u64 = 256 * 1024 * 1024;
/// The largest accepted release manifest.
pub const MANIFEST_MAX: usize = 512;
/// B1's exact argument vector after the entry.
pub const ATTESTOR_ARGV: [&[u8]; 2] = [b"arxcovo-b1", arx_entry::pins::UNIT_ABI_FLAG];
/// Role 4's exact argument vector, the only one B1 executes.
pub const ACTOR_ARGV: [&[u8]; 3] = [b"arxd", b"b1-actor", arx_entry::pins::UNIT_ABI_FLAG];
/// The bounding, effective and permitted sets B1 starts with: `CHOWN | SETGID | SETUID |
/// SETPCAP` (ADR 0101 S1, `0x1c1`).
pub const B1_START: u64 = 0x1c1;
/// The same sets after B1 drops `CAP_CHOWN`, before any socket traffic.
pub const B1_REGISTERING: u64 = 0x1c0;
/// The standalone body refusal status: the entry accepted the vector, the body refused.
pub const BODY_REFUSED: u8 = 7;
/// The held exec failed after every drop (distinct from 7 and from spawn's own 127).
pub const EXEC_FAILED: u8 = 126;

/// One of the nine records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Kind {
    B1Hello = 1,
    SupervisorAttest = 2,
    B1Attest = 3,
    Go = 4,
    ActorHello = 5,
    ActorChallenge = 6,
    ActorAttest = 7,
    Confirm = 8,
    Accepted = 9,
}

impl Kind {
    /// Wire order.
    pub const ALL: [Self; 9] = [
        Self::B1Hello,
        Self::SupervisorAttest,
        Self::B1Attest,
        Self::Go,
        Self::ActorHello,
        Self::ActorChallenge,
        Self::ActorAttest,
        Self::Confirm,
        Self::Accepted,
    ];

    /// The exact descriptor count: `0 / 5 / 6 / 0 / 0 / 0 / 6 / 2 / 0`.
    #[must_use]
    pub const fn rights(self) -> usize {
        match self {
            Self::SupervisorAttest => 5,
            Self::B1Attest | Self::ActorAttest => 6,
            Self::Confirm => 2,
            Self::B1Hello | Self::Go | Self::ActorHello | Self::ActorChallenge | Self::Accepted => {
                0
            }
        }
    }

    /// The exact record length, header included.
    #[must_use]
    pub const fn wire_len(self) -> usize {
        HEADER
            + match self {
                Self::B1Hello | Self::ActorHello => 32,
                Self::Accepted => Accepted::BODY,
                Self::SupervisorAttest => SupervisorAttest::BODY,
                Self::B1Attest => B1Attest::BODY,
                Self::Go => Go::BODY,
                Self::ActorChallenge => ActorChallenge::BODY,
                Self::ActorAttest => ActorAttest::BODY,
                Self::Confirm => Confirm::BODY,
            }
    }

    /// Records the supervisor sends; every other record comes from the child.
    #[must_use]
    pub const fn from_supervisor(self) -> bool {
        matches!(
            self,
            Self::SupervisorAttest | Self::Go | Self::ActorChallenge | Self::Confirm
        )
    }

    /// Records sent by the child after it dropped to the owner (Role 4); the rest carry root.
    #[must_use]
    pub const fn from_owner(self) -> bool {
        matches!(self, Self::ActorHello | Self::ActorAttest | Self::Accepted)
    }

    /// The largest record, for receive buffers.
    pub const MAX_LEN: usize = HEADER + ActorChallenge::BODY;
}

/// Why a record refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireError {
    Length,
    Magic,
    Version,
    Kind,
    Reserved,
}

fn header(kind: Kind) -> [u8; HEADER] {
    [
        MAGIC[0], MAGIC[1], MAGIC[2], MAGIC[3], VERSION, kind as u8, 0, 0,
    ]
}

/// The body of `bytes` when it is exactly one `kind` record.
///
/// # Errors
///
/// The first [`WireError`].
pub fn body(bytes: &[u8], kind: Kind) -> Result<&[u8], WireError> {
    if bytes.len() != kind.wire_len() {
        return Err(WireError::Length);
    }
    if bytes[..4] != MAGIC {
        return Err(WireError::Magic);
    }
    if bytes[4] != VERSION {
        return Err(WireError::Version);
    }
    if bytes[5] != kind as u8 {
        return Err(WireError::Kind);
    }
    if bytes[6..8] != [0, 0] {
        return Err(WireError::Reserved);
    }
    Ok(&bytes[HEADER..])
}

/// A fixed-width little-endian writer.
struct Out(Vec<u8>);

impl Out {
    fn new(kind: Kind) -> Self {
        let mut bytes = Vec::with_capacity(kind.wire_len());
        bytes.extend_from_slice(&header(kind));
        Self(bytes)
    }
    fn put(&mut self, field: &[u8]) -> &mut Self {
        self.0.extend_from_slice(field);
        self
    }
    fn u32(&mut self, value: u32) -> &mut Self {
        self.put(&value.to_le_bytes())
    }
    fn u64(&mut self, value: u64) -> &mut Self {
        self.put(&value.to_le_bytes())
    }
    fn done(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

/// A fixed-width little-endian reader over an exact body.
struct In<'a>(&'a [u8]);

impl In<'_> {
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let (head, rest) = self.0.split_at(N);
        self.0 = rest;
        head.try_into().unwrap_or([0; N])
    }
    fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.take())
    }
    fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.take())
    }
}

macro_rules! simple {
    ($name:ident, $kind:expr, $field:ident) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub struct $name {
            pub $field: [u8; 32],
        }
        impl $name {
            #[must_use]
            pub fn encode(&self) -> Vec<u8> {
                Out::new($kind).put(&self.$field).done()
            }
            /// # Errors
            ///
            /// The first [`WireError`].
            pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
                let mut r = In(body(bytes, $kind)?);
                Ok(Self { $field: r.take() })
            }
        }
    };
}

simple!(B1Hello, Kind::B1Hello, nonce);
simple!(ActorHello, Kind::ActorHello, nonce);

/// The only clock domain of registration deadlines: Linux `CLOCK_MONOTONIC`.
pub const CLOCK_MONOTONIC: u32 = 1;

/// `(device, inode)` of one namespace, as `fstat` reports it for its `nsfs` handle.
pub type NsIdentity = (u64, u64);

/// The release, unit, placement and activation facts the supervisor binds in records 2 and
/// 6. B1 and Role 4 each compare every fact they can observe themselves against an
/// independent source; the rest stay retained, authenticated evidence for later checks
/// (C3), never caller-created facts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Activation {
    /// The fresh nonzero single-use launch ID, unequal to `invocation`.
    pub launch_id: Id,
    pub invocation: Id,
    pub boot: Id,
    pub installation: Id,
    /// SHA-256 of the exact `release.sha256` bytes (the release revision).
    pub release: Digest,
    /// The `arxd.service` definition digest (fragment and drop-in): the unit revision.
    pub unit_definition: Digest,
    pub arxd: Digest,
    pub b1: Digest,
    pub closure: Digest,
    pub owner: (u32, u32),
    /// The supervisor's PID as the child sees it (its parent).
    pub supervisor_pid: u32,
    /// The birth child's PID.
    pub child_pid: u32,
    /// [`CLOCK_MONOTONIC`].
    pub clock: u32,
    /// The supervisor's start time in clock ticks.
    pub supervisor_start: u64,
    /// The absolute registration deadline in `clock` milliseconds. It bounds registration
    /// through the authenticated record 9 only, never a later session.
    pub deadline_ms: u64,
    /// `(device, inode)` of the supervisor's running image.
    pub supervisor_image: (u64, u64),
    /// `pid`, `user`, `cgroup` and `mnt`, in that order.
    pub namespaces: [NsIdentity; 4],
    /// `(mount, device, inode)` of the held `actor/process` leaf.
    pub leaf: (u64, u64, u64),
}

impl Activation {
    const BODY: usize = 16 * 4 + 32 * 5 + 4 * 5 + 8 * 2 + 16 + 16 * 4 + 24;

    fn put(&self, out: &mut Out) {
        out.put(&self.launch_id)
            .put(&self.invocation)
            .put(&self.boot)
            .put(&self.installation)
            .put(&self.release)
            .put(&self.unit_definition)
            .put(&self.arxd)
            .put(&self.b1)
            .put(&self.closure)
            .u32(self.owner.0)
            .u32(self.owner.1)
            .u32(self.supervisor_pid)
            .u32(self.child_pid)
            .u32(self.clock)
            .u64(self.supervisor_start)
            .u64(self.deadline_ms)
            .u64(self.supervisor_image.0)
            .u64(self.supervisor_image.1);
        for (dev, ino) in self.namespaces {
            out.u64(dev).u64(ino);
        }
        out.u64(self.leaf.0).u64(self.leaf.1).u64(self.leaf.2);
    }

    fn take(r: &mut In<'_>) -> Self {
        Self {
            launch_id: r.take(),
            invocation: r.take(),
            boot: r.take(),
            installation: r.take(),
            release: r.take(),
            unit_definition: r.take(),
            arxd: r.take(),
            b1: r.take(),
            closure: r.take(),
            owner: (r.u32(), r.u32()),
            supervisor_pid: r.u32(),
            child_pid: r.u32(),
            clock: r.u32(),
            supervisor_start: r.u64(),
            deadline_ms: r.u64(),
            supervisor_image: (r.u64(), r.u64()),
            namespaces: [
                (r.u64(), r.u64()),
                (r.u64(), r.u64()),
                (r.u64(), r.u64()),
                (r.u64(), r.u64()),
            ],
            leaf: (r.u64(), r.u64(), r.u64()),
        }
    }

    /// Every invariant a receiver checks before it trusts any other field: a nonzero launch
    /// ID unequal to the invocation, nonzero distinct IDs, a nonroot non-sentinel owner,
    /// distinct nonzero PIDs, the monotonic clock with a nonzero deadline and start, nonzero
    /// image, namespace and leaf identities, two distinct images and their closure.
    #[must_use]
    pub fn well_formed(&self) -> bool {
        let sentinel = |id: u32| id == 0 || id == u32::MAX;
        self.launch_id != [0; 16]
            && self.launch_id != self.invocation
            && self.invocation != [0; 16]
            && self.boot != [0; 16]
            && self.installation != [0; 16]
            && self.unit_definition != [0; 32]
            && self.release != [0; 32]
            && !sentinel(self.owner.0)
            && !sentinel(self.owner.1)
            && self.supervisor_pid != 0
            && self.child_pid != 0
            && self.supervisor_pid != self.child_pid
            && self.clock == CLOCK_MONOTONIC
            && self.supervisor_start != 0
            && self.deadline_ms != 0
            && self.supervisor_image.1 != 0
            && self.namespaces.iter().all(|ns| ns.1 != 0)
            && self.leaf.0 != 0
            && self.leaf.2 != 0
            && self.arxd != self.b1
            && self.closure == launch_closure(&self.b1, &self.arxd)
    }
}

/// Record 2.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SupervisorAttest {
    pub echo: Nonce,
    pub challenge: Nonce,
    pub activation: Activation,
}

impl SupervisorAttest {
    const BODY: usize = 64 + Activation::BODY;

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Out::new(Kind::SupervisorAttest);
        out.put(&self.echo).put(&self.challenge);
        self.activation.put(&mut out);
        out.done()
    }

    /// # Errors
    ///
    /// The first [`WireError`].
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = In(body(bytes, Kind::SupervisorAttest)?);
        Ok(Self {
            echo: r.take(),
            challenge: r.take(),
            activation: Activation::take(&mut r),
        })
    }
}

/// Record 3.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct B1Attest {
    /// Record 2's challenge.
    pub echo: Nonce,
    pub launch_id: Id,
    /// Stage one over records 1 and 2.
    pub transcript: Digest,
    /// B1's own SHA-256 of the held `arxd` it sends.
    pub arxd: Digest,
}

impl B1Attest {
    const BODY: usize = 32 + 16 + 32 + 32;

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        Out::new(Kind::B1Attest)
            .put(&self.echo)
            .put(&self.launch_id)
            .put(&self.transcript)
            .put(&self.arxd)
            .done()
    }

    /// # Errors
    ///
    /// The first [`WireError`].
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = In(body(bytes, Kind::B1Attest)?);
        Ok(Self {
            echo: r.take(),
            launch_id: r.take(),
            transcript: r.take(),
            arxd: r.take(),
        })
    }
}

/// Record 4: the bound go.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Go {
    /// Stage one over records 1–3.
    pub transcript: Digest,
    pub launch_id: Id,
    /// The child's start time in clock ticks, read by the supervisor before this go.
    pub child_start: u64,
}

impl Go {
    const BODY: usize = 32 + 16 + 8;

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        Out::new(Kind::Go)
            .put(&self.transcript)
            .put(&self.launch_id)
            .u64(self.child_start)
            .done()
    }

    /// # Errors
    ///
    /// The first [`WireError`].
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = In(body(bytes, Kind::Go)?);
        Ok(Self {
            transcript: r.take(),
            launch_id: r.take(),
            child_start: r.u64(),
        })
    }
}

/// Record 6: the supervisor's challenge to Role 4, carrying the original launch ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActorChallenge {
    /// Record 5's nonce.
    pub echo: Nonce,
    pub challenge: Nonce,
    /// Stage one over records 1–4, which Role 4 cannot see.
    pub stage_one: Digest,
    pub child_start: u64,
    pub activation: Activation,
}

impl ActorChallenge {
    const BODY: usize = 32 * 3 + 8 + Activation::BODY;

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Out::new(Kind::ActorChallenge);
        out.put(&self.echo)
            .put(&self.challenge)
            .put(&self.stage_one)
            .u64(self.child_start);
        self.activation.put(&mut out);
        out.done()
    }

    /// # Errors
    ///
    /// The first [`WireError`].
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = In(body(bytes, Kind::ActorChallenge)?);
        Ok(Self {
            echo: r.take(),
            challenge: r.take(),
            stage_one: r.take(),
            child_start: r.u64(),
            activation: Activation::take(&mut r),
        })
    }
}

/// Record 7.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActorAttest {
    /// Record 6's challenge.
    pub echo: Nonce,
    pub launch_id: Id,
    /// Stage two over records 5 and 6.
    pub transcript: Digest,
}

impl ActorAttest {
    const BODY: usize = 32 + 16 + 32;

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        Out::new(Kind::ActorAttest)
            .put(&self.echo)
            .put(&self.launch_id)
            .put(&self.transcript)
            .done()
    }

    /// # Errors
    ///
    /// The first [`WireError`].
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = In(body(bytes, Kind::ActorAttest)?);
        Ok(Self {
            echo: r.take(),
            launch_id: r.take(),
            transcript: r.take(),
        })
    }
}

/// The facts record 8 confirms besides the transcript.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Confirmed {
    pub launch_id: Id,
    /// The registration generation, also stored in the generation object.
    pub generation: u64,
    /// The registration cutoff: `Activation::deadline_ms` in the same `CLOCK_MONOTONIC`
    /// milliseconds. It bounds registration through the authenticated record 9 only.
    pub cutoff_ms: u64,
    /// `(mount, device, inode)` of the held `actor/process` leaf.
    pub leaf: (u64, u64, u64),
    pub child_start: u64,
    /// `(device, inode, size)` of the read-only generation object in record 8.
    pub generation_object: (u64, u64, u64),
}

/// Record 8. Its two descriptors are, in order, the supervisor's exec monitor and the
/// read-only generation object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Confirm {
    pub confirmation: Digest,
    pub fields: Confirmed,
}

impl Confirm {
    const BODY: usize = 32 + 16 + 8 * 9;

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let f = &self.fields;
        Out::new(Kind::Confirm)
            .put(&self.confirmation)
            .put(&f.launch_id)
            .u64(f.generation)
            .u64(f.cutoff_ms)
            .u64(f.leaf.0)
            .u64(f.leaf.1)
            .u64(f.leaf.2)
            .u64(f.child_start)
            .u64(f.generation_object.0)
            .u64(f.generation_object.1)
            .u64(f.generation_object.2)
            .done()
    }

    /// # Errors
    ///
    /// The first [`WireError`].
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = In(body(bytes, Kind::Confirm)?);
        Ok(Self {
            confirmation: r.take(),
            fields: Confirmed {
                launch_id: r.take(),
                generation: r.u64(),
                cutoff_ms: r.u64(),
                leaf: (r.u64(), r.u64(), r.u64()),
                child_start: r.u64(),
                generation_object: (r.u64(), r.u64(), r.u64()),
            },
        })
    }
}

/// Record 9: Role 4 echoes the bound confirmation and the registration cutoff.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Accepted {
    pub confirmation: Digest,
    pub cutoff_ms: u64,
}

impl Accepted {
    const BODY: usize = 32 + 8;

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        Out::new(Kind::Accepted)
            .put(&self.confirmation)
            .u64(self.cutoff_ms)
            .done()
    }

    /// # Errors
    ///
    /// The first [`WireError`].
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = In(body(bytes, Kind::Accepted)?);
        Ok(Self {
            confirmation: r.take(),
            cutoff_ms: r.u64(),
        })
    }
}

/// A running transcript hash. Each stage starts from its own domain; stage two starts from
/// the stage-one digest, so the confirmation binds every record of both stages.
#[derive(Clone)]
pub struct Transcript(Sha256);

impl Transcript {
    /// Stage one: records 1–4.
    #[must_use]
    pub fn stage_one() -> Self {
        Self(Sha256::new_with_prefix(
            b"arxcovo/launch-registration/stage-one/v1\0",
        ))
    }

    /// Stage two: records 5–7, bound to `stage_one`.
    #[must_use]
    pub fn stage_two(stage_one: &Digest) -> Self {
        let mut hasher = Sha256::new_with_prefix(b"arxcovo/launch-registration/stage-two/v1\0");
        hasher.update(stage_one);
        Self(hasher)
    }

    /// Absorbs one whole record, length-prefixed.
    pub fn absorb(&mut self, record: &[u8]) {
        self.0.update((record.len() as u64).to_le_bytes());
        self.0.update(record);
    }

    /// The digest of every record absorbed so far.
    #[must_use]
    pub fn digest(&self) -> Digest {
        self.0.clone().finalize().into()
    }
}

/// The record 8 confirmation: stage two over records 5–7 and every confirmed field.
#[must_use]
pub fn confirmation(stage_two: &Digest, fields: &Confirmed) -> Digest {
    let mut hasher = Sha256::new_with_prefix(b"arxcovo/launch-registration/confirm/v1\0");
    hasher.update(stage_two);
    hasher.update(
        Confirm {
            confirmation: [0; 32],
            fields: *fields,
        }
        .encode(),
    );
    hasher.finalize().into()
}

/// The canonical ADR 0101 launch closure (Astra D2-2 PR C review §4):
/// `SHA256("arxcovo/launch-closure/v3\0" ‖ role(3, b1, ATTESTOR_ARGV) ‖ role(4, arxd,
/// ACTOR_ARGV))`, where `role(r, h, v) = u8(r) ‖ h ‖ u8(len v) ‖ (u16be len ‖ arg)* ‖ 0`.
#[must_use]
pub fn launch_closure(b1: &Digest, arxd: &Digest) -> Digest {
    fn role(out: &mut Vec<u8>, role: u8, image: &Digest, argv: &[&[u8]]) {
        out.push(role);
        out.extend_from_slice(image);
        out.push(u8::try_from(argv.len()).unwrap_or(u8::MAX));
        for arg in argv {
            out.extend_from_slice(&u16::try_from(arg.len()).unwrap_or(u16::MAX).to_be_bytes());
            out.extend_from_slice(arg);
        }
        out.push(0);
    }
    let mut preimage = b"arxcovo/launch-closure/v3\0".to_vec();
    role(&mut preimage, 3, b1, &ATTESTOR_ARGV);
    role(&mut preimage, 4, arxd, &ACTOR_ARGV);
    Sha256::digest(&preimage).into()
}

/// SHA-256 of `bytes`.
#[must_use]
pub fn sha256(bytes: &[u8]) -> Digest {
    Sha256::digest(bytes).into()
}

/// The fixed `arxd.service` fragment B1 and Role 4 read for the unit revision.
pub const UNIT_PATH: &str = "/etc/systemd/system/arxd.service";
/// The fixed standard-rights drop-in.
pub const DROPIN_PATH: &str = "/etc/systemd/system/arxd.service.d/50-arxcovo-standard-rights.conf";
/// The largest unit text either reads.
pub const UNIT_MAX: usize = 16 * 1024;

/// The unit definition digest `arxd` pins for `arxd.service`: SHA-256 over the
/// length-prefixed (`u64` LE) parts `"unit"`, the unit ID, the fragment bytes, then each
/// drop-in path and its bytes (the `owner_agreement` encoding).
#[must_use]
pub fn unit_definition(id: &str, unit: &[u8], drop_ins: &[(&str, &[u8])]) -> Digest {
    let mut hasher = Sha256::new();
    let mut part = |bytes: &[u8]| {
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    };
    part(b"unit");
    part(id.as_bytes());
    part(unit);
    for (path, bytes) in drop_ins {
        part(path.as_bytes());
        part(bytes);
    }
    hasher.finalize().into()
}

/// The parsed `release.sha256`: exactly `<64 lowercase hex>  <name>\n` for `arxcovo-b1`,
/// `arx-lookup` and `arxd`, in that order, at most [`MANIFEST_MAX`] bytes. Returns
/// `(b1, lookup, arxd)`.
#[must_use]
pub fn parse_manifest(bytes: &[u8]) -> Option<(Digest, Digest, Digest)> {
    let body = match bytes {
        [body @ .., b'\n'] if bytes.len() <= MANIFEST_MAX => body,
        _ => return None,
    };
    let mut lines = body.split(|byte| *byte == b'\n');
    let mut out = [[0_u8; 32]; 3];
    for (slot, name) in out.iter_mut().zip(["arxcovo-b1", "arx-lookup", "arxd"]) {
        let line = lines.next()?;
        let (digits, rest) = line.split_at_checked(64)?;
        if rest.strip_prefix(b"  ")? != name.as_bytes() {
            return None;
        }
        *slot = lower_hex(digits)?;
    }
    lines.next().is_none().then_some((out[0], out[1], out[2]))
}

fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Exactly `2 * N` lowercase hex digits.
#[must_use]
pub fn lower_hex<const N: usize>(digits: &[u8]) -> Option<[u8; N]> {
    if digits.len() != 2 * N {
        return None;
    }
    let mut out = [0; N];
    for (slot, pair) in out.iter_mut().zip(digits.chunks_exact(2)) {
        *slot = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

/// The kernel boot ID text (`/proc/sys/kernel/random/boot_id`): a lowercase UUID and `\n`.
#[must_use]
pub fn parse_boot_id(text: &[u8]) -> Option<Id> {
    let text = text.strip_suffix(b"\n")?;
    if text.len() != 36 || [8, 13, 18, 23].iter().any(|&i| text[i] != b'-') {
        return None;
    }
    let digits: Vec<u8> = text.iter().copied().filter(|&b| b != b'-').collect();
    lower_hex(&digits)
}

/// One field of a `/proc/<pid>/status` text, present exactly once.
#[must_use]
pub fn status_field<'a>(status: &'a str, field: &str) -> Option<&'a str> {
    let mut values = status.lines().filter_map(|line| line.strip_prefix(field));
    let value = values.next()?.trim();
    values.next().is_none().then_some(value)
}

/// A 16-digit lowercase capability mask from a status field.
#[must_use]
pub fn status_mask(status: &str, field: &str) -> Option<u64> {
    let raw = status_field(status, field)?;
    (raw.len() == 16 && raw.bytes().all(|b| nibble(b).is_some()))
        .then(|| u64::from_str_radix(raw, 16).ok())
        .flatten()
}

/// All four IDs of a `Uid:` or `Gid:` status line equal `expected`.
#[must_use]
pub fn status_ids(status: &str, field: &str, expected: u32) -> bool {
    status_field(status, field).is_some_and(|value| {
        value
            .split_ascii_whitespace()
            .map(|id| id.parse::<u32>().ok())
            .eq([Some(expected); 4])
    })
}

/// The credential facts one `/proc/thread-self/status` reports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Credentials {
    pub threads: u32,
    /// `Some(id)` only when all four user (or group) IDs are equal.
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub groups_empty: bool,
    pub no_new_privs: bool,
    /// `Seccomp: 2`: an inherited filter.
    pub filtered: bool,
    /// `(effective, permitted, inheritable, bounding, ambient)`.
    pub caps: (u64, u64, u64, u64, u64),
}

impl Credentials {
    /// Parse one bounded status text; `None` for any missing or duplicated field.
    #[must_use]
    pub fn parse(status: &str) -> Option<Self> {
        let same = |field| {
            let ids: Vec<u32> = status_field(status, field)?
                .split_ascii_whitespace()
                .map(str::parse)
                .collect::<Result<_, _>>()
                .ok()?;
            Some((ids.len() == 4 && ids.iter().all(|id| *id == ids[0])).then(|| ids[0]))
        };
        Some(Self {
            threads: status_field(status, "Threads:")?.parse().ok()?,
            uid: same("Uid:")?,
            gid: same("Gid:")?,
            groups_empty: status_field(status, "Groups:")?.is_empty(),
            no_new_privs: match status_field(status, "NoNewPrivs:")? {
                "0" => false,
                "1" => true,
                _ => return None,
            },
            filtered: status_field(status, "Seccomp:")? == "2",
            caps: (
                status_mask(status, "CapEff:")?,
                status_mask(status, "CapPrm:")?,
                status_mask(status, "CapInh:")?,
                status_mask(status, "CapBnd:")?,
                status_mask(status, "CapAmb:")?,
            ),
        })
    }
}

/// The `0::<path>` line of a cgroup v2 `/proc/<pid>/cgroup` text with nothing else.
#[must_use]
pub fn unified_cgroup(text: &str) -> Option<&str> {
    let line = text.strip_suffix('\n')?;
    let path = line.strip_prefix("0::/")?;
    (!line.contains('\n')
        && !path.is_empty()
        && path.split('/').all(|p| !matches!(p, "" | "." | "..")))
    .then(|| &line[3..])
}

/// The unit cgroup of a supervisor placed in `<unit>/supervisor`, where `<unit>` ends in
/// `/arxd.service`.
#[must_use]
pub fn supervisor_unit(cgroup: &str) -> Option<&str> {
    let unit = cgroup.strip_suffix("/supervisor")?;
    unit.ends_with("/arxd.service").then_some(unit)
}

/// The 22nd `stat` field (start time in clock ticks), after the last `)`.
#[must_use]
pub fn stat_start_ticks(stat: &str) -> Option<u64> {
    let (_, fields) = stat.rsplit_once(')')?;
    let ticks: u64 = fields.split_ascii_whitespace().nth(19)?.parse().ok()?;
    (ticks != 0).then_some(ticks)
}

#[cfg(test)]
#[path = "protocol/tests.rs"]
mod tests;
