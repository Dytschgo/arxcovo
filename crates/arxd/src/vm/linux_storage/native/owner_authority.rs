//! Installed, reservation-specific writer custody. The supervisor owns the
//! journal and the enforcing policy. This actor holds their scoped permits.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), allow(dead_code))]

use super::{NativeAuthority, NativeFence, NativeWriter, QuotaObservation, UNCONFIRMED};
use crate::{
    store::vm::linux_test::ReleaseOwner,
    unix_ffi::{self, storage},
    vm::{
        Id,
        linux_storage::{
            DirectoryIdentity, UNKNOWN,
            clone::writer::{
                Allocation, ClaimAllocation, ClaimScope, Denied, ObjectIdentity, WriterEpoch,
            },
            native::{directory_identity, effects::file_identity, provisioning::owner_credentials},
        },
    },
};
use std::{
    cell::Cell,
    ffi::CStr,
    fs::File,
    os::fd::{AsFd, BorrowedFd},
    path::Path,
    time::Instant,
};

#[path = "owner_authority/contract.rs"]
pub(in crate::vm::linux_storage) mod contract;
#[cfg(test)]
#[path = "owner_authority/descriptors.rs"]
mod descriptors;
#[path = "owner_authority/metadata.rs"]
pub(in crate::vm::linux_storage) mod metadata;
#[path = "owner_authority/quota.rs"]
pub(in crate::vm::linux_storage) mod quota;

use crate::vm::linux_storage::native::provisioning::metadata::{MetadataFence, MetadataObserver};
use quota::QuotaClient;

use contract::{
    Assignment, DisposalIntent, EnrollmentPin, LeasePin, PriorBoot, QuotaLimits, Released,
};

const OPEN_DIRECTORY: i32 = libc::O_DIRECTORY | libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

/// The private installed issuer grants a durable exclusive assignment and
/// holds the kernel domain, credential grant and reference-exclusion policy.
/// Its permit prevents reassignment until dropped, even during observer I/O
/// and ledger commits. A failed check permanently invalidates the guard.
/// Implementations must use the authenticated supervisor boundary. This
/// returns no database handle, reusable credential or general-purpose query.
pub(in crate::vm::linux_storage) trait InstalledWriterIssuer {
    fn hold(&self, expected: &Assignment) -> Result<Box<dyn InstalledWriterLease + '_>, Denied>;
}

pub(in crate::vm::linux_storage) trait InstalledWriterLease {
    /// Revalidate the issuer/actor invocation, boot and namespaces against
    /// the installed policy, the actual storage thread's write domain, and
    /// the exact live durable assignment. Return the current protected pin.
    fn check(&self) -> Result<LeasePin, Denied>;

    /// Bind the committed reservation to the already-held lease and writer
    /// epoch. The supervisor validates the complete tuple against its journal
    /// and switches the quota channel to this exact assignment.
    fn bind(&self, epoch: WriterEpoch, allocation: Allocation) -> Result<LeasePin, Denied>;

    /// Durable exact worker/transport outcome plus independent continued
    /// exclusion of all references issued under the earlier grant.
    fn released(&self) -> Result<Released, Denied>;

    /// Read the committed flat-layout unlink intent and its current cleanup
    /// owner from the protected journal while the release fence is held.
    fn disposal_intent(&self) -> Result<DisposalIntent, Denied>;

    /// The exact previous host boot recorded by the supervisor's current
    /// journal entry. Qualification also covers mount reincarnation, prior
    /// reference loss, and attribution on the re-enrolled volume.
    fn prior_boot(&self) -> Result<PriorBoot, Denied>;

    /// The held authenticated observer can query only this lease's claim.
    fn observer(&self) -> Result<&QuotaClient<'_>, Denied>;
}

/// Private, protected descriptor enrollment. All names are installer
/// selections relative to the pinned workspace; no RPC input supplies paths.
pub(in crate::vm::linux_storage) struct OwnerDirectories<'a> {
    pub(in crate::vm::linux_storage) workspace: BorrowedFd<'a>,
    pub(in crate::vm::linux_storage) anchor_name: &'a CStr,
    pub(in crate::vm::linux_storage) anchor: BorrowedFd<'a>,
    pub(in crate::vm::linux_storage) runtime: Option<RuntimeDirectory<'a>>,
}

pub(in crate::vm::linux_storage) struct OwnerMetadata<'a> {
    pub(in crate::vm::linux_storage) observer: &'a dyn MetadataObserver,
    pub(in crate::vm::linux_storage) outer: BorrowedFd<'a>,
    pub(in crate::vm::linux_storage) fsid: Id,
    pub(in crate::vm::linux_storage) profile: u64,
}

pub(in crate::vm::linux_storage) struct RuntimeDirectory<'a> {
    pub(in crate::vm::linux_storage) name: &'a CStr,
    pub(in crate::vm::linux_storage) fd: BorrowedFd<'a>,
    pub(in crate::vm::linux_storage) identity: DirectoryIdentity,
}

/// The constructor accepts only protected role inputs. F-2b selects and
/// qualifies the actual installed issuer and observer.
pub(in crate::vm::linux_storage) struct InstalledOwnerAuthority<'a> {
    assignment: Assignment,
    directories: OwnerDirectories<'a>,
    issuer: &'a dyn InstalledWriterIssuer,
    metadata: OwnerMetadata<'a>,
    #[cfg(test)]
    fixture: bool,
}

impl<'a> InstalledOwnerAuthority<'a> {
    #[cfg(test)]
    pub(in crate::vm::linux_storage) fn with_fixture_kernel(mut self) -> Self {
        self.fixture = true;
        self
    }

    pub(in crate::vm::linux_storage) fn new(
        enrollment: EnrollmentPin,
        allocation: Option<Allocation>,
        scope: ClaimScope,
        limits: QuotaLimits,
        directories: OwnerDirectories<'a>,
        issuer: &'a dyn InstalledWriterIssuer,
        metadata: OwnerMetadata<'a>,
    ) -> Result<Self, Denied> {
        let assignment = Assignment::new(enrollment, allocation, scope, limits)?;
        if !one_component(directories.anchor_name)
            || directories.runtime.as_ref().is_some_and(|runtime| {
                !one_component(runtime.name) || runtime.name == directories.anchor_name
            })
        {
            return Err(UNCONFIRMED);
        }
        Ok(Self {
            assignment,
            directories,
            issuer,
            metadata,
            #[cfg(test)]
            fixture: false,
        })
    }
}

pub(in crate::vm::linux_storage) struct OwnerWriterFence<'a> {
    // Release the protected lease before giving another instance the flock.
    maintenance: Box<dyn MetadataFence + 'a>,
    lease: Box<dyn InstalledWriterLease + 'a>,
    directory: File,
    directories: &'a OwnerDirectories<'a>,
    pin: Cell<LeasePin>,
    invalidated: Cell<bool>,
    #[cfg(test)]
    fixture: bool,
}

impl InstalledOwnerAuthority<'_> {
    fn check_outer(&self) -> Result<(), Denied> {
        let metadata = &self.metadata;
        let enrollment = self.assignment.enrollment;
        let identity = directory_identity(metadata.outer).map_err(|_| UNCONFIRMED)?;
        #[cfg(test)]
        let identity = if self.fixture {
            enrollment.outer
        } else {
            identity
        };
        if identity != enrollment.outer
            || metadata.fsid != enrollment.outer_fsid
            || metadata.profile != enrollment.metadata_profile
        {
            return Err(UNCONFIRMED);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum DirectoryRole {
    Private,
    Claim,
}

impl NativeAuthority for InstalledOwnerAuthority<'_> {
    fn lock(&self) -> Result<Box<dyn NativeFence + '_>, Denied> {
        let directory = NativeWriter::acquire_workspace(self.directories.workspace)?;
        let lease = self.issuer.hold(&self.assignment)?;
        let pin = lease.check()?;
        pin.require(&self.assignment)?;
        self.check_outer()?;
        let metadata = &self.metadata;
        let maintenance = metadata
            .observer
            .exclude_balance(metadata.outer, metadata.fsid, metadata.profile)
            .map_err(|_| UNCONFIRMED)?;
        let fence = OwnerWriterFence {
            maintenance,
            lease,
            directory,
            directories: &self.directories,
            pin: Cell::new(pin),
            invalidated: Cell::new(false),
            #[cfg(test)]
            fixture: self.fixture,
        };
        if pin.assignment.allocation.is_some() {
            fence.check(pin.assignment.enrollment.binding)?;
        } else {
            fence.check_admission()?;
        }
        Ok(Box::new(fence))
    }
}

impl OwnerWriterFence<'_> {
    fn held(&self) -> Result<(), Denied> {
        self.check(self.pin.get().assignment.enrollment.binding)
    }

    fn check_live(&self, binding: [u8; 32]) -> Result<(), Denied> {
        let pin = self.pin.get();
        let enrollment = pin.assignment.enrollment;
        if binding != enrollment.binding || self.lease.check()? != pin {
            return Err(UNCONFIRMED);
        }
        self.maintenance.check().map_err(|_| UNCONFIRMED)?;
        let fd = self.directory.as_fd();
        if directory_identity(fd).map_err(|_| UNCONFIRMED)? != enrollment.workspace
            || self.incarnation(fd)? != enrollment.workspace_incarnation
        {
            return Err(UNCONFIRMED);
        }
        self.check_worker(fd)?;
        self.check_directory(fd, DirectoryRole::Private)?;
        self.check_anchor()?;
        if let Some(runtime) = &self.directories.runtime {
            let named = self.open_child(runtime.name)?;
            let identity = directory_identity(named.as_fd()).map_err(|_| UNCONFIRMED)?;
            if identity != runtime.identity
                || identity == enrollment.workspace
                || identity.mount != enrollment.workspace.mount
                || identity.device != enrollment.workspace.device
                || directory_identity(runtime.fd).map_err(|_| UNCONFIRMED)? != identity
            {
                return Err(UNCONFIRMED);
            }
            self.check_directory(runtime.fd, DirectoryRole::Private)?;
        }
        Ok(())
    }

    fn check_worker(&self, fd: BorrowedFd<'_>) -> Result<(), Denied> {
        #[cfg(test)]
        if self.fixture {
            return Ok(());
        }
        let assignment = self.pin.get().assignment;
        let enrollment = assignment.enrollment;
        if owner_credentials().map_err(|_| UNCONFIRMED)? != enrollment.owner
            || unix_ffi::effective_gid() != enrollment.primary_gid
            || storage::filesystem_type(fd).map_err(|_| UNCONFIRMED)? != libc::EXT4_SUPER_MAGIC
        {
            return Err(UNCONFIRMED);
        }
        check_claim_group(assignment.scope.gid)
    }

    fn check_directory(&self, fd: BorrowedFd<'_>, role: DirectoryRole) -> Result<(), Denied> {
        let assignment = self.pin.get().assignment;
        let (uid, gid, mode) = match role {
            DirectoryRole::Private => (
                assignment.enrollment.owner,
                assignment.enrollment.primary_gid,
                0o700,
            ),
            DirectoryRole::Claim => (0, assignment.scope.gid, 0o2770),
        };
        #[cfg(test)]
        if self.fixture {
            return check_directory(
                fd,
                unix_ffi::effective_uid(),
                unix_ffi::effective_gid(),
                mode,
            );
        }
        check_directory(fd, uid, gid, mode)
    }

    fn incarnation(&self, fd: BorrowedFd<'_>) -> Result<Id, Denied> {
        let mount = self.pin.get().assignment.enrollment.workspace.mount;
        #[cfg(test)]
        if self.fixture {
            return super::fixture_incarnation(fd, mount)
                .map(|id| id.0)
                .map_err(|_| UNCONFIRMED);
        }
        file_identity(fd, mount)
            .map(|id| id.0)
            .map_err(|_| UNCONFIRMED)
    }

    fn checked_sample(&self, binding: [u8; 32]) -> Result<(ClaimAllocation, Instant), Denied> {
        if self.invalidated.get() {
            return Err(UNCONFIRMED);
        }
        let result = self.check_live(binding).and_then(|()| self.observe());
        if result.is_err() {
            self.invalidated.set(true);
        }
        result
    }

    fn observe(&self) -> Result<(ClaimAllocation, Instant), Denied> {
        let pin = self.pin.get();
        let (usage, captured) = self.lease.observer()?.observe(&pin)?;
        if self.lease.check()? != pin {
            return Err(UNCONFIRMED);
        }
        self.maintenance.check().map_err(|_| UNCONFIRMED)?;
        crate::vm::runtime::fresh_observation(captured, Instant::now(), UNKNOWN)
            .map_err(|_| UNCONFIRMED)?;
        Ok((usage, captured))
    }

    fn open_child(&self, name: &CStr) -> Result<File, Denied> {
        unix_ffi::openat(self.directory.as_fd(), name, OPEN_DIRECTORY)
            .map(File::from)
            .map_err(|_| UNCONFIRMED)
    }

    fn check_anchor(&self) -> Result<(), Denied> {
        let assignment = self.pin.get().assignment;
        let workspace = assignment.enrollment.workspace;
        let scope = assignment.scope;
        let held = self.directories.anchor;
        let named = self.open_child(self.directories.anchor_name)?;
        let identity = directory_identity(held).map_err(|_| UNCONFIRMED)?;
        if identity == workspace
            || identity.mount != workspace.mount
            || identity.device != workspace.device
            || directory_identity(named.as_fd()).map_err(|_| UNCONFIRMED)? != identity
            || self.incarnation(held)? != scope.anchor
        {
            return Err(UNCONFIRMED);
        }
        self.check_directory(held, DirectoryRole::Claim)
    }
}

impl NativeFence for OwnerWriterFence<'_> {
    fn workspace_lock(&self) -> BorrowedFd<'_> {
        self.directory.as_fd()
    }

    fn check(&self, binding: [u8; 32]) -> Result<(), Denied> {
        self.checked_sample(binding).map(|_| ())
    }

    fn bind_reservation(&self, epoch: WriterEpoch, allocation: Allocation) -> Result<(), Denied> {
        self.held()?;
        let old = self.pin.get();
        if old.assignment.allocation.is_some() {
            return old.assignment.require(allocation, old.assignment.scope);
        }
        let assignment = Assignment::new(
            old.assignment.enrollment,
            Some(allocation),
            old.assignment.scope,
            old.assignment.limits,
        )?;
        self.require_usage(assignment.scope, 0, 0)?;
        let bound = self.lease.bind(epoch, allocation).and_then(|pin| {
            pin.require(&assignment)?;
            if (pin.lease, pin.generation) != (old.lease, old.generation) {
                return Err(UNCONFIRMED);
            }
            self.pin.set(pin);
            self.require_usage(assignment.scope, 0, 0)
        });
        if bound.is_err() {
            self.invalidated.set(true);
        }
        bound
    }

    fn check_admission(&self) -> Result<(), Denied> {
        let assignment = self.pin.get().assignment;
        if assignment.allocation.is_some() {
            return Err(UNCONFIRMED);
        }
        self.require_usage(assignment.scope, 0, 0)
    }

    fn check_headroom(&self, bytes: u64, objects: u64) -> Result<(), Denied> {
        self.held()?;
        let assignment = self.pin.get().assignment;
        assignment
            .limits
            .check_headroom(assignment.scope, bytes, objects)
    }

    fn require_usage(&self, scope: ClaimScope, objects: u64, bytes: u64) -> Result<(), Denied> {
        let usage = self
            .quota(scope)?
            .accounting
            .excluding(scope)
            .ok_or(UNCONFIRMED)?;
        if (usage.live_objects, usage.charged_bytes) != (objects, bytes) {
            self.invalidated.set(true);
            return Err(UNCONFIRMED);
        }
        Ok(())
    }

    fn check_boot_runtime(&self, uid: u32, gid: u32, path: &Path) -> Result<(), Denied> {
        self.held()?;
        let enrollment = self.pin.get().assignment.enrollment;
        let runtime = self.directories.runtime.as_ref().ok_or(UNCONFIRMED)?;
        if (uid, gid) != (enrollment.owner, enrollment.primary_gid) {
            return Err(UNCONFIRMED);
        }
        let named = super::super::resolve_directory(path, false).map_err(|_| UNCONFIRMED)?;
        if directory_identity(named.as_fd()).map_err(|_| UNCONFIRMED)? != runtime.identity {
            return Err(UNCONFIRMED);
        }
        self.check_directory(named.as_fd(), DirectoryRole::Private)
    }

    fn select_scope(&self, allocation: Allocation) -> Result<ClaimScope, Denied> {
        let scope = self.pin.get().assignment.scope;
        self.check_assignment(allocation, scope)?;
        Ok(scope)
    }

    fn check_assignment(&self, allocation: Allocation, scope: ClaimScope) -> Result<(), Denied> {
        self.held()?;
        self.pin.get().assignment.require(allocation, scope)
    }

    fn anchor(&self, scope: ClaimScope) -> Result<BorrowedFd<'_>, Denied> {
        let allocation = self.pin.get().assignment.allocation.ok_or(UNCONFIRMED)?;
        self.check_assignment(allocation, scope)?;
        Ok(self.directories.anchor)
    }

    fn verify_released(&self, allocation: Allocation) -> Result<(), Denied> {
        self.check_assignment(allocation, self.pin.get().assignment.scope)?;
        self.lease.released()?.require(&self.pin.get(), None)?;
        self.held()
    }

    fn verify_prepared_release(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        owner: ReleaseOwner,
    ) -> Result<(), Denied> {
        self.check_assignment(allocation, scope)?;
        self.lease
            .released()?
            .require(&self.pin.get(), Some(owner))?;
        self.held()
    }

    fn verify_disposal(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        expected: ObjectIdentity,
        owner: ReleaseOwner,
    ) -> Result<(), Denied> {
        self.check_assignment(allocation, scope)?;
        let pin = self.pin.get();
        let intent = self.lease.disposal_intent()?;
        if intent.require(&pin, expected)? != owner {
            return Err(UNCONFIRMED);
        }
        self.lease.released()?.require(&pin, Some(owner))?;
        self.held()
    }

    fn verify_prior_boot(&self, predecessor: Id) -> Result<(), Denied> {
        self.held()?;
        self.lease
            .prior_boot()?
            .require(&self.pin.get(), predecessor)?;
        self.held()
    }

    fn quota(&self, scope: ClaimScope) -> Result<QuotaObservation, Denied> {
        let assignment = self.pin.get().assignment;
        if scope != assignment.scope {
            return Err(UNCONFIRMED);
        }
        let (accounting, captured) = self.checked_sample(assignment.enrollment.binding)?;
        Ok(QuotaObservation {
            scope,
            ext4_uuid: assignment.enrollment.ext4_uuid,
            accounting,
            captured,
        })
    }
}

fn one_component(name: &CStr) -> bool {
    let bytes = name.to_bytes();
    !bytes.is_empty()
        && bytes.len() <= 255
        && !bytes.contains(&b'/')
        && !matches!(bytes, b"." | b"..")
}

fn check_directory(fd: BorrowedFd<'_>, uid: u32, gid: u32, mode: u32) -> Result<(), Denied> {
    let stat = unix_ffi::fstat(fd).map_err(|_| UNCONFIRMED)?;
    contract::directory_mode(
        stat.st_uid,
        stat.st_gid,
        stat.st_mode,
        stat.st_nlink,
        uid,
        gid,
        mode,
    )
}

pub(in crate::vm::linux_storage) fn check_claim_group(gid: u32) -> Result<(), Denied> {
    // A bounded per-thread procfs read. This worker receives exactly one
    // supplemental group. The installed permit separately proves the domain
    // prevents the guest or an unrelated actor from obtaining that grant.
    let status = crate::vm::linux_storage::native::provisioning::kernel_text(
        "/proc/thread-self/status",
        libc::PROC_SUPER_MAGIC,
        16 * 1024,
    )
    .map_err(|_| UNCONFIRMED)?;
    let groups = status
        .lines()
        .find_map(|line| line.strip_prefix("Groups:"))
        .ok_or(UNCONFIRMED)?;
    let mut groups = groups.split_ascii_whitespace();
    if groups.next().and_then(|value| value.parse().ok()) != Some(gid) || groups.next().is_some() {
        return Err(UNCONFIRMED);
    }
    for key in ["CapInh:", "CapBnd:"] {
        if status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .and_then(|value| u64::from_str_radix(value.trim(), 16).ok())
            != Some(0)
        {
            return Err(UNCONFIRMED);
        }
    }
    Ok(())
}
