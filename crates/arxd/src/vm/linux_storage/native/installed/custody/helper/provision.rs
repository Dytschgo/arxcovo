//! P0 holds the enrolled descriptors for one authenticated supervisor.
//! Every writer lease and observer is subordinate to that connection.
#![forbid(unsafe_code)]

pub(super) mod activation;
mod observer;
mod resources;

pub(super) fn observer_name(scope: Id, bound: bool) -> String {
    let role = if bound { "bound-" } else { "" };
    format!(
        "arxcovo-linux-test-quota-observer-{role}{}.service",
        hex::encode(scope)
    )
}
#[cfg(test)]
mod tests;

use super::{
    super::{StageCustodyPins, descriptors},
    UNCONFIRMED, anchor_matches, manager, media, operations, pair,
    peer::LivePeer,
    resource, responder,
    stock::{
        self, Role, census,
        channel::{Client, Endpoint, Server},
    },
    worker,
};
use crate::vm::{
    Id,
    linux_storage::{
        clone::writer::{Allocation, ClaimScope},
        native::{
            directory_identity,
            effects::file_identity,
            installed::{ProfilePins, StorageProfile, one_component},
            resolve_directory,
            stock::trim::TrimCache,
        },
    },
    paths::ArtifactPin,
};
use anyhow::{Result, ensure};
use rustix::{
    fs::{self, FileType, MemfdFlags, Mode, OFlags, ResolveFlags, SealFlags},
    net,
};
use serde::Serialize;
use std::{
    ffi::{CString, OsString},
    fs::File,
    io::{Read, Write},
    os::fd::{AsFd, AsRawFd, OwnedFd},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(5);
const READ: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOCTTY);
const BELOW: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);

pub(crate) fn p0_entry(args: &[OsString]) -> Option<i32> {
    let entry = args.first()?;
    let run = if entry == "linux-test-p0-manager" {
        run as fn() -> Result<()>
    } else if entry == "linux-test-writer-provision" {
        activation::forward
    } else if entry == "linux-test-observer-activation" {
        activation::observer_stdin
    } else {
        return None;
    };
    Some(if args.len() == 1 {
        i32::from(run().is_err())
    } else {
        2
    })
}

fn run() -> Result<()> {
    let server = Server::ready(Endpoint::P0)?;
    loop {
        if let Ok(client) = server.accept() {
            // A disputed or disconnected supervisor never poisons the next invocation.
            let _ = serve(client);
        }
    }
}

fn serve(client: Client) -> Result<()> {
    let pid = client
        .peer
        .credentials
        .pid
        .as_raw_nonzero()
        .get()
        .cast_unsigned();
    std::thread::scope(|threads| {
        let mut storage: Option<Arc<Storage>> = None;
        let mut stop = None;
        let result = client.serve_p0(|role, invocation, by| match role {
            Role::Storage => {
                let held = Arc::new(Storage::open(invocation, pid, by)?);
                let rights = held.rights()?;
                let socket = activation::connect(by)?;
                stop = Some(socket.try_clone()?);
                storage = Some(Arc::clone(&held));
                threads.spawn(move || {
                    let _ = resources::run(socket, &held);
                });
                Ok(rights)
            }
            Role::Census => Ok(vec![
                storage
                    .as_ref()
                    .ok_or(UNCONFIRMED)?
                    .inventory
                    .snapshot(by)?
                    .seal()?,
            ]),
            Role::QuotaObserver => Err(UNCONFIRMED.into()),
        });
        if let Some(socket) = stop {
            let _ = net::shutdown(socket, net::Shutdown::Both);
        }
        result
    })
}

pub(super) fn seal_record(data: &impl Serialize, maximum: usize) -> Result<OwnedFd> {
    let bytes = serde_json::to_vec(data)?;
    ensure!((1..=maximum).contains(&bytes.len()), UNCONFIRMED);
    seal(|file| Ok(file.write_all(&bytes)?))
}

fn seal(write: impl FnOnce(&mut File) -> Result<()>) -> Result<OwnedFd> {
    let mut file = File::from(fs::memfd_create(
        c"arx-provision",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?);
    write(&mut file)?;
    fs::fcntl_add_seals(
        &file,
        SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
    )?;
    Ok(fs::open(
        format!("/proc/self/fd/{}", file.as_raw_fd()),
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

fn child(dir: &OwnedFd, name: &str, flags: OFlags) -> Result<OwnedFd> {
    let name = CString::new(name)?;
    ensure!(one_component(&name), UNCONFIRMED);
    Ok(fs::openat2(
        dir,
        name.as_c_str(),
        flags | READ,
        Mode::empty(),
        BELOW,
    )?)
}

struct Storage {
    profile: ProfilePins,
    pins: StageCustodyPins,
    enrollment: responder::Manifest,
    inventory: Arc<census::Roster>,
    reader:
        std::sync::OnceLock<Arc<crate::service::linux_test_installed::launch::observer::Reader>>,
    workspace: OwnedFd,
    outer: OwnedFd,
    golden: OwnedFd,
    backing: [OwnedFd; 2],
    state: OwnedFd,
    device: OwnedFd,
    view: OwnedFd,
    // The daemon's sandbox clones every mount. Only this transferred
    // descriptor carries the mount that matches the asset anchor's pin.
    assets: OwnedFd,
    trim_cache: TrimCache,
}

impl Storage {
    fn open(invocation: Id, pid: u32, by: Instant) -> Result<Self> {
        // Receivers look up mountinfo by the authenticated P0 main PID.
        ensure!(
            rustix::thread::gettid() == rustix::process::getpid(),
            UNCONFIRMED
        );
        let (profile, pins, anchor, runtime, guest) =
            crate::service::linux_test_installed::provisioning_stage(invocation)?;
        let checked = StorageProfile::from_pins(&profile).map_err(|_| UNCONFIRMED)?;
        let (enrollment, _) = responder::manifest(false)?;
        ensure!(
            enrollment.owner == profile.owner
                && enrollment.workspace == pins.workspace_path
                && enrollment.workspace_pin == profile.workspace
                && enrollment
                    .scopes
                    .iter()
                    .any(|s| ClaimScope::from(s.claim) == checked.scope
                        && s.anchor == anchor
                        && s.runtime.as_ref().map(|r| &r.name) == runtime.as_ref()),
            UNCONFIRMED
        );
        let open = |path: &Path| resolve_directory(path, true).map_err(|_| UNCONFIRMED);
        let workspace = open(&pins.workspace_path)?;
        let outer = open(&pins.outer_path)?;
        worker::require_private(&workspace, profile.owner)?;
        ensure!(
            worker::pinned_directory(&workspace)? == checked.enrollment.workspace
                && worker::pinned_directory(&outer)? == checked.enrollment.outer,
            UNCONFIRMED
        );
        let golden = open(&pins.golden_dir.path)?;
        let state = open(&pins.state_dir.path)?;
        let view = open(&pins.quota_view.path)?;
        for (dir, pin) in [
            (&golden, &pins.golden_dir),
            (&state, &pins.state_dir),
            (&view, &pins.quota_view),
        ] {
            descriptors::check_directory(dir.as_fd(), pin).map_err(|_| UNCONFIRMED)?;
        }
        let backing = pins.backing.each_ref().map(|pin| -> Result<OwnedFd> {
            let fd = child(&outer, &pin.leaf, OFlags::empty())?;
            Ok(descriptors::check_backing(fd, pin, profile.outer.0)
                .map_err(|_| UNCONFIRMED)?
                .1)
        });
        let [image, base] = backing;
        let backing = [image?, base?];
        ensure!(
            pins.loop_path.parent() == Some(Path::new("/dev")) && pins.loop_device.0 == 7,
            UNCONFIRMED
        );
        let device = fs::openat2(
            fs::CWD,
            &pins.loop_path,
            READ,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )?;
        descriptors::check_loop(device.as_fd(), &pins, backing[0].as_fd())
            .map_err(|_| UNCONFIRMED)?;
        let assets = open(&guest.asset_root.path)?;
        descriptors::check_directory(assets.as_fd(), &guest.asset_root).map_err(|_| UNCONFIRMED)?;
        let qemu = child(&assets, &guest.assets[0].0, OFlags::empty())?;
        let image = fs::fstat(&qemu)?;
        let pin = guest.assets[0].1;
        ensure!(
            FileType::from_raw_mode(image.st_mode) == FileType::RegularFile
                && image.st_uid == 0
                && image.st_mode & 0o6022 == 0
                && (1..=512 << 20).contains(&pin.size)
                && u64::try_from(image.st_size)? == pin.size,
            UNCONFIRMED
        );
        operations::check_digest(&File::from(qemu.try_clone()?), pin.size, pin.sha256, by)?;
        let inventory = Arc::new(census::Roster::new(pid, &profile, &enrollment, qemu)?);
        Ok(Self {
            profile,
            pins,
            enrollment,
            inventory,
            reader: std::sync::OnceLock::new(),
            workspace,
            outer,
            golden,
            backing,
            state,
            device,
            view,
            assets,
            trim_cache: TrimCache::default(),
        })
    }

    fn scope(&self, id: Id) -> Result<&responder::EnrolledScope> {
        self.enrollment
            .scopes
            .iter()
            .find(|s| ClaimScope::from(s.claim).id == id)
            .ok_or_else(|| UNCONFIRMED.into())
    }

    fn roles(&self, id: Id) -> Result<Vec<OwnedFd>> {
        let scope = self.scope(id)?;
        let anchor = child(&self.workspace, &scope.anchor, OFlags::DIRECTORY)?;
        ensure!(
            anchor_matches(anchor.as_fd(), self.profile.workspace.0, scope.claim.into())?,
            UNCONFIRMED
        );
        let mut roles = vec![anchor];
        if let Some(pin) = &scope.runtime {
            let runtime = child(&self.workspace, &pin.name, OFlags::DIRECTORY)?;
            worker::require_private(&runtime, self.profile.owner)?;
            let live = directory_identity(runtime.as_fd()).map_err(|_| UNCONFIRMED)?;
            ensure!(
                (live.mount, live.device, live.inode) == pin.identity
                    && live.mount == self.profile.workspace.0
                    && file_identity(runtime.as_fd(), live.mount)
                        .map_err(|_| UNCONFIRMED)?
                        .0
                        == pin.incarnation,
                UNCONFIRMED
            );
            roles.push(runtime);
        }
        Ok(roles)
    }

    fn rights(&self) -> Result<Vec<OwnedFd>> {
        let mut scope = self.roles(self.profile.scope.0)?.into_iter();
        let mut result = vec![
            self.workspace.try_clone()?,
            self.outer.try_clone()?,
            scope.next().ok_or(UNCONFIRMED)?,
            self.golden.try_clone()?,
            self.backing[0].try_clone()?,
            self.backing[1].try_clone()?,
            self.state.try_clone()?,
            self.device.try_clone()?,
            self.view.try_clone()?,
            self.assets.try_clone()?,
        ];
        let runtime = scope.next();
        let has_runtime = runtime.is_some();
        result.extend(runtime);
        stock::check_roles(&result, has_runtime)?;
        result.push(stock::Bound::seal(
            &self.profile,
            &self.pins,
            self.inventory.roots(),
        )?);
        Ok(result)
    }

    fn selected(&self, scope: Id) -> Result<ProfilePins> {
        let s = ClaimScope::from(self.scope(scope)?.claim);
        Ok(ProfilePins {
            scope: (s.id, s.gid, s.anchor, s.baseline_objects, s.baseline_bytes),
            ..self.profile
        })
    }
}

// The installer stages read-only inputs alongside the sealed golden. No
// pathname or digest is taken from a request. Verify the *sealed copy*.
fn copy_media(dir: &OwnedFd, name: &str, pin: ArtifactPin, by: Instant) -> Result<OwnedFd> {
    let mut input = File::from(child(dir, name, OFlags::empty())?);
    let st = fs::fstat(&input)?;
    ensure!(
        FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
            && st.st_uid == 0
            && st.st_mode & 0o6022 == 0
            && st.st_nlink == 1
            && (1..=64 << 20).contains(&pin.size)
            && u64::try_from(st.st_size)? == pin.size,
        UNCONFIRMED
    );
    sealed_copy(&mut input, pin, by)
}

fn sealed_copy(input: &mut File, pin: ArtifactPin, by: Instant) -> Result<OwnedFd> {
    let result = seal(|out| {
        let mut buf = vec![0; 65536];
        let mut left = pin.size;
        while left != 0 {
            ensure!(Instant::now() < by, UNCONFIRMED);
            let n = usize::try_from(left.min(65536))?;
            input.read_exact(&mut buf[..n])?;
            out.write_all(&buf[..n])?;
            left -= u64::try_from(n)?;
        }
        Ok(())
    })?;
    operations::check_digest(&File::from(result.try_clone()?), pin.size, pin.sha256, by)?;
    Ok(result)
}
