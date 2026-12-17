//! One live export per published activation. There is no receive operation on this side.
#![forbid(unsafe_code)]
use super::{facts::Facts, *};
use crate::{
    service::{
        guest_bus::{Peer, Role},
        guest_config::Pins,
    },
    vm::{
        linux_cgroup_controls::{TRAVERSE, directory_key, open_component},
        linux_test_admission::{Cpus, Scope, ScopeRole, Sharing, TimePair},
    },
};
use rustix::{
    fs,
    net::{self, SendFlags, Shutdown, SocketFlags},
};
use std::{
    os::fd::OwnedFd,
    sync::Mutex,
    time::{Duration, Instant},
};

struct Selected {
    facts: Facts,
    peer: Option<Peer>,
}
struct State {
    listener: OwnedFd,
    selected: Option<Selected>,
}
pub(crate) struct Export {
    pins: Pins,
    source: Id,
    invocation: Id,
    state: Mutex<Option<State>>,
}

fn random() -> Result<Id> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| BAD)?;
    require(id != [0; 16])?;
    Ok(id)
}

impl Export {
    pub(crate) fn new(pins: Pins) -> anyhow::Result<Self> {
        let source = random().map_err(|_| anyhow::anyhow!("activity identity"))?;
        let invocation = crate::service::linux_test_installed::service_invocation()?;
        Ok(Self {
            pins,
            source,
            invocation,
            state: Mutex::default(),
        })
    }
    pub(crate) fn open(&self, listener: OwnedFd) -> anyhow::Result<()> {
        let mut channel = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("export lock"))?;
        anyhow::ensure!(channel.is_none(), "duplicate export");
        *channel = Some(State {
            listener,
            selected: None,
        });
        Ok(())
    }
    pub(crate) fn close(&self) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    }
    pub(super) fn verify(
        &self,
        run: &Run,
        seen: &files::Observed,
        writer: StorageWriterGrant,
    ) -> Result<()> {
        let mut guard = self.state.lock().map_err(|_| BAD)?;
        let state = guard.as_mut().ok_or(BAD)?;
        let selected = state.selected.as_ref().ok_or(BAD)?;
        if selected.facts.writer != writer
            || selected.facts.boot != run.boot
            || selected.facts.query != run.query
        {
            state.selected = None;
            return Err(BAD);
        }
        let f = &selected.facts;
        require(
            selected.peer.as_ref().is_some_and(Peer::live)
                && seen.hierarchy == f.hierarchy
                && seen.peak == f.peak
                && seen.validity == f.validity
                && seen.endpoints == f.endpoints
                && seen.activity_source == f.source
                && seen.seed_verity == f.seed,
        )
    }
}

fn hierarchy(
    scope: crate::vm::linux_test_admission::owner_custody::ScopeIdentity,
    boot: Id,
) -> Result<Hierarchy> {
    let held = File::open("/sys/fs/cgroup").map_err(|_| BAD)?;
    require(fs::fstatfs(&held).map_err(|_| BAD)?.f_type == libc::CGROUP2_SUPER_MAGIC)?;
    walk_hierarchy(held, scope.boot, scope.cgroup_namespace, boot)
}

fn walk_hierarchy(mut held: File, host_boot: Id, namespace: Id, boot: Id) -> Result<Hierarchy> {
    let (mut parent, mount) = directory_key(&held).map_err(|_| BAD)?;
    let mut scopes = vec![Scope {
        directory: parent,
        parent: None,
        role: ScopeRole::HostRoot,
        sharing: Sharing::Owner,
    }];
    for (name, role, sharing) in [
        ("system.slice", ScopeRole::Slice, Sharing::Owner),
        ("arxd.service", ScopeRole::InstalledUnit, Sharing::VmOnly),
        ("actor", ScopeRole::Delegation, Sharing::VmOnly),
        ("workloads", ScopeRole::Delegation, Sharing::VmOnly),
        (hex::encode(boot).as_str(), ScopeRole::Leaf, Sharing::VmOnly),
    ] {
        // The actor directory is search-only. Only the identity of each hop is needed.
        held = open_component(&held, name, TRAVERSE).map_err(|_| BAD)?;
        let (directory, actual) = directory_key(&held).map_err(|_| BAD)?;
        require(actual == mount)?;
        scopes.push(Scope {
            directory,
            parent: Some(parent),
            role,
            sharing,
        });
        parent = directory;
    }
    Hierarchy::from_held_path(
        host_boot,
        namespace,
        u128::from(mount).to_le_bytes(),
        scopes,
    )
}

#[test]
fn export_walks_search_only_actor_and_requires_the_selected_leaf() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let root = tempfile::tempdir().unwrap();
    let actor = root.path().join("system.slice/arxd.service/actor");
    let workloads = actor.join("workloads");
    let boot = [3_u8; 16];
    let leaf = workloads.join(hex::encode(boot));
    std::fs::create_dir_all(&leaf).unwrap();
    symlink(&leaf, workloads.join(hex::encode([4_u8; 16]))).unwrap();
    let walk = |id| walk_hierarchy(File::open(root.path()).unwrap(), [1; 16], [2; 16], id);
    std::fs::set_permissions(&actor, std::fs::Permissions::from_mode(0o111)).unwrap();
    let selected = walk(boot);
    let linked = walk([4; 16]);
    let missing = walk([5; 16]);
    std::fs::set_permissions(&actor, std::fs::Permissions::from_mode(0o700)).unwrap();
    let expected = directory_key(&File::open(leaf).unwrap()).unwrap().0;
    assert_eq!(
        selected.unwrap().scopes().last().unwrap().directory,
        expected
    );
    assert!(linked.is_err());
    assert!(missing.is_err());
}

/// B09: the leaf the actor makes before its first Binding is the one the supervisor's
/// search-only walk selects, even when it can neither list `actor` nor `actor/workloads`.
#[test]
fn export_selects_the_leaf_the_actor_made_beneath_a_search_only_parent() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let actor = root.path().join("system.slice/arxd.service/actor");
    let workloads = actor.join("workloads");
    std::fs::create_dir_all(&workloads).unwrap();
    let boot = [6_u8; 16];
    let walk = |id| walk_hierarchy(File::open(root.path()).unwrap(), [1; 16], [2; 16], id);
    assert!(walk(boot).is_err());
    super::super::proxy::boot_leaf(&File::open(&workloads).unwrap(), boot).unwrap();
    let mode = |path: &std::path::Path, bits| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).unwrap();
    };
    let leaf = workloads.join(hex::encode(boot));
    let expected = directory_key(&File::open(&leaf).unwrap()).unwrap().0;
    for bits in [0o711, 0o111] {
        mode(&actor, 0o111);
        mode(&workloads, bits);
        let selected = walk(boot);
        let other = walk([7; 16]);
        mode(&workloads, 0o700);
        mode(&actor, 0o700);
        let scopes = selected.unwrap();
        let last = scopes.scopes().last().unwrap();
        assert_eq!((last.directory, last.role), (expected, ScopeRole::Leaf));
        assert!(other.is_err());
    }
}

fn one_way(socket: &OwnedFd) -> Result<()> {
    net::shutdown(socket, Shutdown::Read).map_err(|_| BAD)
}

#[test]
fn export_rejects_writes_before_the_first_fact() {
    use rustix::net::{AddressFamily, SocketType};
    let (server, client) = net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    one_way(&server).unwrap();
    assert!(net::send(&client, b"unexpected", SendFlags::NOSIGNAL).is_err());
    assert_eq!(
        net::send(&server, b"facts", SendFlags::NOSIGNAL).unwrap(),
        5
    );
    drop(server);
    let mut data = [0; 6];
    assert_eq!(
        net::recv(&client, &mut data, net::RecvFlags::empty())
            .unwrap()
            .0,
        5
    );
    assert_eq!(&data[..5], b"facts");
    assert_eq!(
        net::recv(&client, &mut data, net::RecvFlags::empty())
            .unwrap()
            .0,
        0
    );
}

impl Installed {
    /// ADR 0101 B08-B. `arxd` holds no `CAP_DAC_*` and cannot search the owner's
    /// `2700` preparation slot. It sends only the recorded generation and seed
    /// identity on the authenticated writer link. The writer resolves and
    /// measures `prepare-<gen>/cidata.iso` and returns only the 32-byte digest.
    fn seed_verity(&self, run: &Run, cutoff: Instant) -> Result<[u8; 32]> {
        let seed = self
            .custody
            .measure_seed(
                run.clone.clone(),
                run.boot,
                run.query.subject.generation,
                run.seed,
                run.clone.seed.size,
                cutoff,
            )
            .map_err(|_| Refusal::Storage)?;
        require(seed != [0; 32])?;
        Ok(seed)
    }

    fn selection(
        &self,
        run: &Run,
        writer: StorageWriterGrant,
        export: &Export,
        cutoff: Instant,
    ) -> Result<Facts> {
        let p = &self.inputs.profile;
        let scope = self.scope.identity();
        let now = self.now()?;
        let issued = TimePair {
            utc_ms: now.utc_ms,
            monotonic: now.monotonic,
        };
        let left =
            u64::try_from(run.expires.checked_sub(now.utc_ms).ok_or(BAD)?).map_err(|_| BAD)?;
        let end = TimePair {
            utc_ms: run.expires,
            monotonic: now
                .monotonic
                .checked_add(Duration::from_millis(left))
                .ok_or(BAD)?,
        };
        let seed = self.seed_verity(run, cutoff)?;
        let pins = &export.pins;
        let peak = Peak {
            vcpus: p.workload.0,
            cpus: Cpus::parse(pins.cpus.as_bytes())?,
            guest_bytes: p.workload.1,
            leaf_overhead: Some(
                p.workload
                    .2
                    .checked_sub(pins.external_overhead)
                    .ok_or(BAD)?,
            ),
            external_overhead: Some(pins.external_overhead),
            tasks: pins.tasks,
            inodes: pins.inodes,
            disk_bytes: run.clone.disk.total().ok_or(BAD)?,
        };
        Ok(Facts {
            stage: p.stage,
            scope,
            writer,
            query: run.query.clone(),
            boot: run.boot,
            hierarchy: hierarchy(scope, run.query.boot.boot_id)?,
            peak,
            validity: Validity {
                issued,
                operation: end,
                phase: end,
                claim: end,
                lease: end,
            },
            endpoints: EndpointBinding {
                monitor: random()?,
                guest: random()?,
            },
            source: export.source,
            seed,
        })
    }

    pub(in crate::vm::linux_installed::journal::records) fn handoff(
        &self,
        q: &ReplayQuery,
        cutoff: Instant,
    ) -> Result<()> {
        let Some(export) = &self.inputs.export else {
            return require(cfg!(test));
        };
        let run = self.current(q.subject.vm)?;
        require(&run.query == q)?;
        let writer = self.grants.current()?;
        {
            let mut lock = export.state.try_lock().map_err(|_| BAD)?;
            let state = lock.as_mut().ok_or(BAD)?;
            if state.selected.as_ref().is_none_or(|s| {
                s.facts.query != *q || s.facts.boot != run.boot || s.facts.writer != writer
            }) {
                state.selected = None;
                state.selected = Some(Selected {
                    facts: self.selection(&run, writer, export, cutoff)?,
                    peer: None,
                });
            }
            let selected = state.selected.as_mut().ok_or(BAD)?;
            if selected.peer.as_ref().is_some_and(Peer::live) {
                return Ok(());
            }
            selected.peer = None;
            let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
            let socket = loop {
                require(Instant::now() < cutoff)?;
                match net::accept_with(&state.listener, flags) {
                    Ok(socket) => break socket,
                    Err(rustix::io::Errno::AGAIN) => pause(cutoff),
                    Err(_) => return Err(BAD),
                }
            };
            one_way(&socket)?;
            let peer =
                Peer::authenticate(socket, Role::Publisher(&export.pins), cutoff).ok_or(BAD)?;
            let packet = selected.facts.packet(export.invocation)?;
            require(writer == self.grants.current()? && Instant::now() < cutoff && peer.live())?;
            require(
                net::send(&peer.socket, &packet, SendFlags::NOSIGNAL).map_err(|_| BAD)?
                    == packet.len(),
            )?;
            selected.peer = Some(peer);
        }
        while Instant::now() < cutoff {
            if self.observe(&run).is_ok() {
                return Ok(());
            }
            pause(cutoff);
        }
        Err(BAD)
    }
}

fn pause(cutoff: Instant) {
    std::thread::sleep(
        cutoff
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(20)),
    );
}

#[cfg(test)]
impl Installed {
    /// ADR 0101 B08-B positive path, run by `exercise_installed`. The export's
    /// seed digest comes from the writer link for exactly the recorded
    /// identifiers, and the supervisor never searches the owner's slot.
    pub(super) fn exercise_seed_measurement(&self, q: &ReplayQuery) {
        use crate::vm::linux_storage::native::installed::InstalledStorageCustody;
        use std::fs::{Permissions, create_dir, remove_dir, set_permissions};
        use std::os::unix::fs::PermissionsExt;
        let run = self.current(q.subject.vm).unwrap();
        let generation = run.query.subject.generation;
        let expected = InstalledStorageCustody::fixture_seed_measurement(
            generation,
            run.seed,
            run.clone.seed.size,
        );
        let slot = self
            .inputs
            .profile
            .workspace
            .join(format!("prepare-{}", hex::encode(generation)));
        create_dir(&slot).unwrap();
        let cutoff = Instant::now() + Duration::from_secs(5);
        // The owner's slot mode. The root supervisor holds no CAP_DAC_* to search it.
        set_permissions(&slot, Permissions::from_mode(0o2700)).unwrap();
        assert_eq!(self.seed_verity(&run, cutoff).unwrap(), expected);
        // A same-user test models that refusal by revoking all access. The old
        // supervisor-side openat2 of `prepare-<gen>/cidata.iso` failed here.
        set_permissions(&slot, Permissions::from_mode(0o000)).unwrap();
        if rustix::process::geteuid().as_raw() != 0 {
            assert!(File::open(slot.join("cidata.iso")).is_err());
        }
        let measured = self.seed_verity(&run, cutoff).unwrap();
        assert_eq!(measured.len(), 32);
        assert_eq!(measured, expected);
        // Malformed identifiers refuse at the facade, before the queue: the
        // fixture writer would accept any device or inode, and a later call
        // still succeeds on the same writer.
        let mut wide = run.seed;
        wide.file[8] = 1;
        for seed in [
            crate::vm::paths::FileIdentity {
                volume: 0,
                ..run.seed
            },
            wide,
        ] {
            let malformed = self.custody.measure_seed(
                run.clone.clone(),
                run.boot,
                generation,
                seed,
                run.clone.seed.size,
                cutoff,
            );
            assert!(malformed.is_err());
        }
        assert_eq!(self.seed_verity(&run, cutoff).unwrap(), expected);
        // A writer refusal is a refusal, never a local fallback.
        let unrecorded = self.custody.measure_seed(
            run.clone.clone(),
            run.boot,
            [0x99; 16],
            run.seed,
            run.clone.seed.size,
            cutoff,
        );
        assert!(unrecorded.is_err());
        set_permissions(&slot, Permissions::from_mode(0o700)).unwrap();
        remove_dir(&slot).unwrap();
    }
}

#[test]
fn seed_measurement_adds_no_dac_capability_to_arxd() {
    // ADR 0101 B08-B: the export asks the authenticated writer to measure the
    // seed, so the service bound stays CHOWN, SETGID, SETUID (0xc1) plus the
    // S1 SETPCAP, and never gains CAP_DAC_OVERRIDE or CAP_DAC_READ_SEARCH.
    const CAP_DAC_OVERRIDE: u64 = 1 << 1;
    const CAP_DAC_READ_SEARCH: u64 = 1 << 2;
    const CAP_SETPCAP: u64 = 1 << 8;
    let profile =
        include_str!("../../../../../../../../packaging/linux/50-arxcovo-standard-rights.conf");
    let unit = include_str!("../../../../../../../../packaging/linux/arxd.service");
    let bounds: Vec<_> = profile
        .lines()
        .filter_map(|line| line.strip_prefix("CapabilityBoundingSet="))
        .collect();
    assert_eq!(bounds.len(), 1);
    let mut set = 0_u64;
    for name in bounds[0].split(' ') {
        set |= match name {
            "CAP_CHOWN" => 1,
            "CAP_SETGID" => 1 << 6,
            "CAP_SETUID" => 1 << 7,
            "CAP_SETPCAP" => CAP_SETPCAP,
            other => panic!("unexpected arxd capability {other}"),
        };
    }
    assert_eq!(set & !CAP_SETPCAP, 0xc1);
    assert_eq!(set, 0x1c1);
    assert_eq!(set & (CAP_DAC_OVERRIDE | CAP_DAC_READ_SEARCH), 0);
    for text in [profile, unit] {
        assert!(!text.contains("CAP_DAC_"));
        assert!(!text.contains("AmbientCapabilities"));
        assert!(!text.contains("CapabilityBoundingSet=~"));
    }
    assert!(!unit.contains("CapabilityBoundingSet"));
}
