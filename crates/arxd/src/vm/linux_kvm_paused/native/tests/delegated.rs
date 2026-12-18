#![forbid(unsafe_code)]

// Opt-in because the fixture needs a disposable cgroup2 delegation with all
// four controllers, an eligible owner actor profile and fs-verity scratch.
// It runs a held QMP test ELF and never opens KVM.
use super::super::*;
use crate::vm::{
    Id, VmPolicy,
    linux_bootstrap::native::exec_fixture,
    linux_kvm_worker::{
        Cause, Disposition, FileKey, JournalAuthority, Observer, Owner, Receipt, Supervisor,
    },
    linux_test_admission::{
        Counts, Cpus, HostSample, Owner as InstallingOwner, Peak, Rate, Refusal, ScopeAccounting,
        owner_custody::{Invocation, fixtures::attest_scope},
    },
    paths::FileIdentity,
    qemu_distribution::test_linux_distribution,
};
use rusqlite::{Connection, OpenFlags};
use serde_json::Value;
use std::{
    cell::{Cell, RefCell},
    env,
    ffi::OsString,
    fs::OpenOptions,
    os::unix::ffi::OsStringExt,
    path::{Path, PathBuf},
    process::Command,
    rc::Rc,
    thread,
};

const CGROUP: &str = "/sys/fs/cgroup";
const DELEGATION: &str = "ARX_QUALIFIER_TEST_DELEGATION";
const FIXTURE_ENV: &str = "ARX_CGROUP_SPAWN_FIXTURE";
const BOOTSTRAP_TEST: &str =
    "vm::linux_kvm_paused::native::tests::delegated::qualified_bootstrap_fixture";
const MEMORY: u64 = 64 * 1024 * 1024;
const TASKS: u64 = 8;
const HOLD: Duration = Duration::from_secs(10);

pub(in crate::vm::linux_kvm_paused::native) fn bootstrap_args(
    env: CString,
) -> (Vec<CString>, Vec<CString>) {
    let args = [
        "arxd-fixture",
        "--exact",
        BOOTSTRAP_TEST,
        "--test-threads=1",
    ]
    .map(|arg| CString::new(arg).unwrap())
    .into();
    (args, vec![env])
}

#[test]
fn qualified_bootstrap_fixture() {
    let Ok(config) = env::var(FIXTURE_ENV) else {
        return;
    };
    let fields: Vec<_> = config.split(',').collect();
    let [
        parent,
        cookie,
        attempt,
        challenge,
        generation,
        digest,
        progress,
        objects @ ..,
    ] = fields.as_slice()
    else {
        panic!("missing fixture enrollment");
    };
    let objects: Vec<_> = objects
        .chunks_exact(3)
        .map(|fields| ObjectId {
            device: fields[0].parse().unwrap(),
            inode: fields[1].parse().unwrap(),
            mount: fields[2].parse().unwrap(),
        })
        .collect();
    let &[qemu, qmp, stderr, bios] = objects.as_slice() else {
        panic!("incorrect fixture asset count");
    };
    let manifest = Manifest::qualifier(&QualifierPins {
        qemu,
        qmp,
        stderr,
        bios,
    })
    .unwrap();
    let binding = WireBinding {
        role: Role::Qualifier,
        attempt: hex::decode(attempt).unwrap().try_into().unwrap(),
        challenge: hex::decode(challenge).unwrap().try_into().unwrap(),
        generation: generation.parse().unwrap(),
        plan_digest: hex::decode(digest).unwrap().try_into().unwrap(),
    };
    let parent = rustix::process::Pid::from_raw(parent.parse().unwrap()).unwrap();
    let owner = OwnerIds {
        uid: rustix::process::getuid(),
        gid: rustix::process::getgid(),
    };
    let wait = ChannelWait::new(HostInstant::now() + HOLD, &|| false);
    let progress = (!progress.is_empty())
        .then(|| PathBuf::from(OsString::from_vec(hex::decode(progress).unwrap())));
    match exec_fixture(
        &manifest,
        binding,
        parent,
        cookie.parse().unwrap(),
        owner,
        &wait,
        progress.as_deref(),
    ) {
        Ok(never) => match never {},
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
            ) =>
        {
            if progress
                .as_ref()
                .is_some_and(|dir| dir.join("ready-sent").exists())
            {
                thread::sleep(HOLD);
            }
        }
        Err(error) => panic!("fixture handshake: {error}"),
    }
}

const QMP_ELF: &str = r#"
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    char bios;
    if (read(3, &bios, 1) != 1 || bios != 'B') return 1;
    puts("{\"QMP\":{\"version\":{\"qemu\":{\"major\":11,\"minor\":1,\"micro\":4},"
         "\"package\":\"\"},\"capabilities\":[]}}");
    fflush(stdout);
    char line[256];
    while (fgets(line, sizeof(line), stdin)) {
        if (strstr(line, "\"qmp_capabilities\"")) puts("{\"return\":{},\"id\":1}");
        else if (strstr(line, "\"query-accelerators\""))
            puts("{\"return\":{\"enabled\":\"kvm\",\"present\":[\"kvm\",\"tcg\"]},\"id\":2}");
        else if (strstr(line, "\"query-status\""))
            puts("{\"return\":{\"running\":false,\"status\":\"prelaunch\"},\"id\":3}");
        else return 2;
        fflush(stdout);
    }
    for (;;) pause();
}
"#;

fn command(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "fixture tool failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

struct SealedAsset(File, Asset);

impl SealedAsset {
    fn open(path: &Path) -> Self {
        command(Command::new("fsverity").arg("enable").arg(path));
        Self::read(path)
    }

    fn read(path: &Path) -> Self {
        let measurement = command(Command::new("fsverity").arg("measure").arg(path));
        let digest = measurement
            .split_ascii_whitespace()
            .next()
            .unwrap()
            .strip_prefix("sha256:")
            .unwrap();
        let file = File::open(path).unwrap();
        let object = object_id(file.as_fd()).unwrap();
        let mut hasher = Sha256::new();
        io::copy(&mut from_start(&file), &mut hasher).unwrap();
        let asset = Asset {
            file: FileKey {
                device: object.device,
                inode: object.inode,
            },
            size: file.metadata().unwrap().len(),
            sha256: hasher.finalize().into(),
            verity_sha256: hex::decode(digest).unwrap().try_into().unwrap(),
        };
        Self(file, asset)
    }

    fn enroll(&self) -> EnrolledFile {
        EnrolledFile {
            file: self.0.try_clone().unwrap(),
            pin: ArtifactPin {
                size: self.1.size,
                sha256: self.1.sha256,
            },
            verity_sha256: self.1.verity_sha256,
        }
    }
}

fn scope_for(procfs: &File, delegated: &Path) -> (Scope, ScopeIdentity) {
    let pid = rustix::process::getpid();
    let process = pid_directory(procfs, pid).unwrap();
    let start = read_stat(&process).unwrap().start;
    let image = object_id(
        process::held(&process, "exe", OFlags::PATH)
            .unwrap()
            .as_fd(),
    )
    .unwrap();
    let namespace = |name| process::namespace(&process, name).unwrap();
    let boot = process::boot_id(procfs).unwrap();
    let actor_image = FileIdentity {
        volume: image.device,
        file: u128::from(image.inode).to_le_bytes(),
    };
    let owner = Owner {
        uid: rustix::process::getuid().as_raw(),
        gid: rustix::process::getgid().as_raw(),
    };
    let service = Invocation {
        id: [1; 16],
        process: [2; 16],
        image: actor_image,
    };
    let scope = Scope {
        host: [3; 16],
        boot,
        policy_generation: 1,
        unit: delegated.file_name().unwrap().to_str().unwrap().to_owned(),
        invocation: service.id,
        delegation: delegated
            .strip_prefix(CGROUP)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned(),
        parent: leaf::key(&File::open(delegated).unwrap()).unwrap(),
        cgroup_namespace: namespace("ns/cgroup"),
        pid_namespace: namespace("ns/pid"),
        owner,
        owner_provenance: None,
    };
    let identity = ScopeIdentity {
        enrollment: [4; 16],
        issuer_epoch: [5; 16],
        service,
        actor: Invocation {
            id: [6; 16],
            process: birth_id(pid_u32(pid).unwrap(), start),
            image: actor_image,
        },
        boot,
        pid_namespace: u128::from(scope.pid_namespace).to_le_bytes(),
        user_namespace: u128::from(namespace("ns/user")).to_le_bytes(),
        cgroup_namespace: u128::from(scope.cgroup_namespace).to_le_bytes(),
        mount_namespace: u128::from(namespace("ns/mnt")).to_le_bytes(),
        policy_generation: 1,
        workload_policy: [7; 32],
        writer_epoch: [8; 16],
        owner: InstallingOwner {
            uid: owner.uid,
            primary_gid: owner.gid,
            peer: [9; 16],
            session: [10; 16],
        },
    };
    (scope, identity)
}

fn status_field<'a>(status: &'a str, field: &str) -> &'a str {
    status
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .unwrap()
        .trim()
}

fn process_status(dir: &File) -> String {
    process::read_text(process::held(dir, "status", OFlags::RDONLY).unwrap(), 65536).unwrap()
}

type PermitHook = (usize, Box<dyn FnOnce()>);

#[derive(Default)]
struct Switches {
    writer_epoch: Cell<Option<Id>>,
    attest_fail: Cell<bool>,
    no_filter: Cell<bool>,
    no_affinity: Cell<bool>,
    delay_ready: Cell<bool>,
    ambiguous_anchor: Cell<bool>,
    release_ack_lost: Cell<bool>,
    watchdog_armed: Cell<bool>,
    prior_anchor: RefCell<Option<(AttemptId, Scope)>>,
    confirmed_absent: Cell<bool>,
    permit_hook: RefCell<Option<PermitHook>>,
}

struct Provider {
    scope: Scope,
    owner: ScopeIdentity,
    qemu: SealedAsset,
    bios: SealedAsset,
    bootstrap: SealedAsset,
    delegated: PathBuf,
    actor_status: String,
    directory: PathBuf,
    switches: Rc<Switches>,
}

impl ControlFence for Provider {
    type Permit<'a> = ();

    fn permit(&self) -> Result<(), Refusal> {
        let fire = {
            let mut slot = self.switches.permit_hook.borrow_mut();
            match slot.as_mut() {
                Some((remaining, _)) if *remaining > 0 => {
                    *remaining -= 1;
                    None
                }
                Some(_) => slot.take().map(|(_, hook)| hook),
                None => None,
            }
        };
        if let Some(hook) = fire {
            hook();
        }
        Ok(())
    }
}

impl InstalledQualifier for Provider {
    fn owner_scope(&self) -> Result<InstalledOwnerScope, Error> {
        if self.switches.attest_fail.get() {
            return Err(Error::Stale);
        }
        let mut owner = self.owner;
        if let Some(epoch) = self.switches.writer_epoch.get() {
            owner.writer_epoch = epoch;
        }
        attest_scope(&owner, &owner).map_err(|_| Error::Stale)
    }

    fn journal_scope(&self) -> Result<Scope, Error> {
        Ok(self.scope.clone())
    }

    fn resources(
        &self,
        name: &str,
        hierarchy: &Hierarchy,
        child: Option<&Birth>,
    ) -> Result<Resources, Error> {
        let parse = |s: &str| Cpus::parse(s.trim().as_bytes()).map_err(|_| Error::Stale);
        let text = |path| std::fs::read_to_string(path).map_err(|_| Error::Stale);
        let possible = text(PathBuf::from("/sys/devices/system/cpu/possible"))?;
        let online = text(PathBuf::from("/sys/devices/system/cpu/online"))?;
        let cpus = text(self.delegated.join("cpuset.cpus.effective"))?;
        let first = cpus.trim().split(['-', ',']).next().ok_or(Error::Stale)?;
        let available = text(PathBuf::from("/proc/meminfo"))?;
        let mem_available_kib = status_field(&available, "MemAvailable:")
            .split_ascii_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let sample = |file: &str| {
            text(self.delegated.join(name).join(file)).map(|s| s.trim().parse().unwrap())
        };
        let used = Counts {
            bytes: sample("memory.current")?,
            tasks: sample("pids.current")?,
        };
        let leaf_id = hierarchy.scopes().last().ok_or(Error::Stale)?.directory;
        let accounting = hierarchy
            .scopes()
            .iter()
            .map(|scope| ScopeAccounting {
                directory: scope.directory,
                outstanding: Counts::default(),
                bandwidth: Rate {
                    quota: 0,
                    period: 1,
                },
                materialized: (scope.directory == leaf_id).then_some((used, used)),
            })
            .collect();
        let child_affinity = child
            .filter(|_| !self.switches.no_affinity.get())
            .map(|birth| {
                parse(status_field(
                    &process_status(birth.directory()),
                    "Cpus_allowed_list:",
                ))
            })
            .transpose()?;
        Ok(Resources {
            generation: self.scope.policy_generation,
            host: HostSample {
                possible_cpus: parse(&possible)?,
                online: parse(&online)?,
                owner_eligible: parse(status_field(&self.actor_status, "Cpus_allowed_list:"))?,
                child_affinity,
                mem_available_kib,
                page_size: 4096,
                outstanding_host_bytes: 0,
                materialized_host_bytes: 0,
                accounting,
            },
            peak: Peak {
                vcpus: 1,
                cpus: parse(first)?,
                guest_bytes: MEMORY,
                leaf_overhead: Some(0),
                external_overhead: Some(0),
                tasks: TASKS,
                disk_bytes: 0,
                inodes: 0,
            },
            policy: VmPolicy::default(),
            recipe_ram: MEMORY,
        })
    }

    fn assets(&self, _: &Plan) -> Result<AssetEnrollment, Error> {
        Ok(AssetEnrollment {
            qemu: self.qemu.enroll(),
            bios: self.bios.enroll(),
            bootstrap: self.bootstrap.enroll(),
            bootstrap_closure: self.bootstrap.1.sha256,
            qemu_closure: self.qemu.1.sha256,
            runtime_generation: 1,
            firmware_generation: 1,
            distribution: test_linux_distribution(),
        })
    }

    fn stage_bootstrap(&self, _: Enrollment) -> Result<(), Error> {
        Ok(())
    }

    fn bootstrap_fixture_env(
        &self,
        enrollment: &Enrollment,
        pins: &QualifierPins,
    ) -> Option<CString> {
        use std::fmt::Write as _;
        let binding = enrollment.binding;
        let progress = if self.switches.delay_ready.get() {
            hex::encode(self.directory.as_os_str().as_encoded_bytes())
        } else {
            String::new()
        };
        let mut env = format!(
            "{FIXTURE_ENV}={},{},{},{},{},{},{progress}",
            enrollment.actor.as_raw_nonzero(),
            enrollment.child_cookie,
            hex::encode(binding.attempt),
            hex::encode(binding.challenge),
            binding.generation,
            hex::encode(binding.plan_digest)
        );
        for object in [pins.qemu, pins.qmp, pins.stderr, pins.bios] {
            write!(env, ",{},{},{}", object.device, object.inode, object.mount).unwrap();
        }
        Some(CString::new(env).unwrap())
    }

    fn arm_watchdog(
        &self,
        _: WorkerBinding,
        _: &File,
        _: Arc<WatchSlot>,
        _: Instant,
    ) -> Result<(), Error> {
        self.switches.watchdog_armed.set(true);
        Ok(())
    }

    fn observe_workload(&self, birth: &Birth) -> Result<Option<WorkloadSample>, Error> {
        let image = birth.image().map_err(|_| Error::Stale)?;
        let qemu = image.inode == self.qemu.1.file.inode && image.device == self.qemu.1.file.device;
        let consumed_bios = if qemu {
            let fdinfo = process::held(birth.directory(), "fdinfo/3", OFlags::RDONLY)
                .map_err(|_| Error::Stale)?;
            let info = process::read_text(fdinfo, 4096).map_err(|_| Error::Stale)?;
            if status_field(&info, "pos:") != "1" {
                return Ok(None);
            }
            Some(birth.object("fd/3").map_err(|_| Error::Stale)?)
        } else {
            None
        };
        let status = process_status(birth.directory());
        let filters = |status| {
            status_field(status, "Seccomp_filters:")
                .parse::<u32>()
                .unwrap()
        };
        let filtered =
            filters(&status) > filters(&self.actor_status) && !self.switches.no_filter.get();
        Ok(Some(WorkloadSample {
            process: birth.key(),
            policy: self.owner.workload_policy,
            loaded_closure: if qemu {
                self.qemu.1.sha256
            } else {
                self.bootstrap.1.sha256
            },
            consumed_bios,
            qualifier_filter: filtered.then_some(QUALIFIER_POLICY_SHA256),
        }))
    }

    fn termination_isolated(&self, _: &Birth) -> bool {
        true
    }

    fn reconcile_anchors(
        &self,
        original: &Scope,
        current: &Scope,
        plan: &Plan,
        _: bool,
    ) -> Result<(), Error> {
        if self.switches.ambiguous_anchor.get() || current.boot != self.owner.boot {
            return Err(Error::Stale);
        }
        if let Some((id, scope)) = &*self.switches.prior_anchor.borrow()
            && (*id != plan.attempt || scope != original || scope.boot == current.boot)
        {
            return Err(Error::Stale);
        }
        Ok(())
    }

    fn release_anchors(
        &self,
        original: &Scope,
        current: &Scope,
        plan: &Plan,
        holds_none: bool,
    ) -> Result<(), Error> {
        self.reconcile_anchors(original, current, plan, holds_none)?;
        self.switches.prior_anchor.borrow_mut().take();
        if self.switches.release_ack_lost.replace(false) {
            return Err(Error::Stale);
        }
        self.switches.confirmed_absent.set(true);
        Ok(())
    }
}

struct JournalDirectory(PathBuf);

impl JournalAuthority for JournalDirectory {
    type Permit<'a> = ();

    fn journal_permit(&self, directory: &Path) -> Result<(), Error> {
        (directory == self.0).then_some(()).ok_or(Error::Storage)
    }
}

struct Fixture {
    directory: tempfile::TempDir,
    delegated: PathBuf,
    switches: Rc<Switches>,
    plan: Plan,
}

type Actor = Supervisor<NativeQualifierHost<Provider>, JournalDirectory>;

impl Fixture {
    fn new(delegated: PathBuf) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        std::fs::copy(env::current_exe().unwrap(), root.join("bootstrap")).unwrap();
        std::fs::write(root.join("qmp.c"), QMP_ELF).unwrap();
        command(
            Command::new("cc")
                .args(["-Wall", "-Wextra", "-Werror", "-o"])
                .arg(root.join("qmp"))
                .arg(root.join("qmp.c")),
        );
        std::fs::write(root.join("bios"), b"B").unwrap();
        let qemu = SealedAsset::open(&root.join("qmp"));
        let bios = SealedAsset::open(&root.join("bios"));
        SealedAsset::open(&root.join("bootstrap"));
        let fresh = || {
            let mut id = [0; 16];
            getrandom::fill(&mut id).unwrap();
            id
        };
        let plan = Plan {
            attempt: AttemptId(fresh()),
            claim: fresh(),
            charge: MEMORY,
            limits: Limits {
                pids: TASKS,
                memory: MEMORY,
                swap: 0,
            },
            qemu: qemu.1,
            bios: bios.1,
            runtime_generation: 1,
            firmware_generation: 1,
            policy_sha256: QUALIFIER_POLICY_SHA256,
            worker_generation: 1,
            challenge: fresh(),
        };
        Self {
            directory,
            delegated,
            switches: Rc::default(),
            plan,
        }
    }

    fn open(&self) -> Actor {
        let procfs = File::open("/proc").unwrap();
        let (scope, owner) = scope_for(&procfs, &self.delegated);
        let actor_status =
            process_status(&pid_directory(&procfs, rustix::process::getpid()).unwrap());
        let root = self.directory.path();
        let provider = Provider {
            scope,
            owner,
            actor_status,
            delegated: self.delegated.clone(),
            qemu: self.asset("qmp"),
            bios: self.asset("bios"),
            bootstrap: self.asset("bootstrap"),
            switches: Rc::clone(&self.switches),
            directory: root.to_path_buf(),
        };
        let host = NativeQualifierHost::new(
            provider,
            File::open(CGROUP).unwrap(),
            procfs,
            OpenOptions::new().write(true).open("/dev/null").unwrap(),
            Handle::current(),
        )
        .unwrap();
        Supervisor::open(host, JournalDirectory(root.to_path_buf()), root, MEMORY).unwrap()
    }

    fn asset(&self, name: &str) -> SealedAsset {
        let path = self.directory.path().join(name);
        SealedAsset::read(&path)
    }

    fn launch(&self, actor: &mut Actor) -> Observer {
        actor
            .start(self.plan.clone(), Instant::now() + HOLD)
            .unwrap()
    }

    fn db(&self, access: OpenFlags) -> Connection {
        Connection::open_with_flags(self.directory.path().join("attempts.sqlite3"), access).unwrap()
    }

    fn evidence(&self) -> (Value, bool) {
        self.db(OpenFlags::SQLITE_OPEN_READ_ONLY)
            .query_row(
                "SELECT evidence, charged FROM attempt WHERE id = ?1",
                [self.plan.attempt.0],
                |row| {
                    Ok((
                        serde_json::from_str(&row.get::<_, String>(0)?).unwrap(),
                        row.get(1)?,
                    ))
                },
            )
            .unwrap()
    }

    fn leaf(&self) -> PathBuf {
        self.delegated.join(self.plan.attempt.leaf())
    }

    /// Report only structured allowlisted fields on timeout; never log raw
    /// attempt JSON records or plan challenges.
    fn diagnostic_summary(&self) -> String {
        let (evidence, charged) = self.evidence();
        let phase = evidence["phase"].as_str().unwrap_or("unknown");
        let gate = evidence["gate"].as_str().unwrap_or("unknown");
        let disposition = evidence["terminal"]["disposition"]
            .as_str()
            .unwrap_or("none");
        let cause_value = if evidence["terminal"]["cause"].is_null() {
            &evidence["stop"]["cause"]
        } else {
            &evidence["terminal"]["cause"]
        };
        let cause = cause_value
            .as_str()
            .or_else(|| cause_value.get("Peer").and_then(Value::as_str))
            .unwrap_or("none");
        format!(
            "phase={phase}, gate={gate}, charged={charged}, disposition={disposition}, cause={cause}"
        )
    }

    async fn until(&self, actor: &mut Actor, phase: &str) {
        let until = Instant::now() + HOLD;
        loop {
            if self.evidence().0["phase"] == phase {
                return;
            }
            assert!(actor.step().unwrap().is_none(), "terminal before {phase}");
            assert!(
                Instant::now() < until,
                "stalled before {phase}: {}",
                self.diagnostic_summary()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn finish(&self, actor: &mut Actor) -> Receipt {
        let until = Instant::now() + HOLD;
        loop {
            if let Some(receipt) = actor.step().unwrap() {
                return receipt;
            }
            assert!(
                Instant::now() < until,
                "cleanup stalled: {}",
                self.diagnostic_summary()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

fn test_delegation() -> PathBuf {
    let path = PathBuf::from(env::var_os(DELEGATION).expect("set ARX_QUALIFIER_TEST_DELEGATION"));
    assert_eq!(path.canonicalize().unwrap(), path);
    assert!(
        path.strip_prefix(CGROUP)
            .is_ok_and(|suffix| !suffix.as_os_str().is_empty())
    );
    assert!(path.join("cgroup.procs").is_file());
    path
}

#[tokio::test]
#[ignore = "needs an owning actor, a disposable delegated cgroup2 and fs-verity scratch"]
async fn native_qualifier_runs_setup_ready_go_and_releases_the_exact_leaf() {
    let fixture = Fixture::new(test_delegation());
    let mut actor = fixture.open();
    let _observer = fixture.launch(&mut actor);
    fixture.until(&mut actor, "Ready").await;
    assert!(fixture.switches.watchdog_armed.get());
    fixture.until(&mut actor, "Observing").await;
    assert_eq!(
        fixture.finish(&mut actor).await.disposition(),
        Disposition::Qualified
    );
    assert!(!fixture.evidence().1);
    assert!(!fixture.leaf().exists());
}

#[tokio::test]
#[ignore = "needs an owning actor, a disposable delegated cgroup2 and fs-verity scratch"]
async fn native_gates_refuse_writer_turnover_and_missing_live_evidence() {
    let delegated = test_delegation();
    for (phase, after_go, switch) in [
        ("LeafBound", false, "epoch"),
        ("Ready", false, "epoch"),
        ("ChildBound", false, "filter"),
        ("Ready", false, "filter"),
        ("Ready", false, "affinity"),
        ("GoIntent", true, "affinity"),
    ] {
        let fixture = Fixture::new(delegated.clone());
        let mut actor = fixture.open();
        let _observer = fixture.launch(&mut actor);
        fixture.until(&mut actor, phase).await;
        if after_go {
            assert!(actor.step().unwrap().is_none());
            assert!(actor.step().unwrap().is_none());
            assert_eq!(fixture.evidence().0["gate"], "Sent");
        }
        match switch {
            "epoch" => fixture.switches.writer_epoch.set(Some([99; 16])),
            "filter" => fixture.switches.no_filter.set(true),
            "affinity" => fixture.switches.no_affinity.set(true),
            _ => unreachable!(),
        }
        fixture.until(&mut actor, "Stopping").await;
        let before_birth = phase == "LeafBound";
        assert_eq!(fixture.switches.watchdog_armed.get(), !before_birth);
        assert_eq!(fixture.evidence().0["child"].is_null(), before_birth);
        if switch == "epoch" {
            // Keep the retired writer epoch retired through exit and settlement:
            // group signaling stays withheld, the original pidfd is still reaped,
            // unresolved leaf ownership stays charged, and the supervisor is not wedged.
            let receipt = fixture.finish(&mut actor).await;
            assert_eq!(receipt.disposition(), Disposition::Quarantined);
            assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
            if !before_birth {
                let until = Instant::now() + HOLD;
                while fixture.evidence().0["reap"].is_null() {
                    assert_eq!(actor.step().unwrap(), Some(receipt));
                    assert!(
                        Instant::now() < until,
                        "reap stalled: {}",
                        fixture.diagnostic_summary()
                    );
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                assert_eq!(fixture.evidence().0["reap"]["code"], "Exited");
            }
            assert!(fixture.evidence().1);
            assert!(!fixture.switches.confirmed_absent.get());
            assert!(fixture.leaf().exists());
            let mut next_plan = fixture.plan.clone();
            next_plan.attempt = AttemptId([0xaa; 16]);
            next_plan.claim = [0xbb; 16];
            assert_eq!(
                actor.start(next_plan, Instant::now() + HOLD).err(),
                Some(Error::Capacity)
            );
            // Fixture teardown, after verifying the actor never removed the leaf.
            std::fs::remove_dir(fixture.leaf()).unwrap();
        } else {
            assert_eq!(
                fixture.finish(&mut actor).await.disposition(),
                if after_go {
                    Disposition::Failed
                } else {
                    Disposition::Undispatched
                }
            );
            assert!(!fixture.leaf().exists());
        }
    }
}

#[tokio::test]
#[ignore = "needs an owning actor, a disposable delegated cgroup2 and fs-verity scratch"]
async fn native_ready_foreign_member_is_sticky_and_original_child_is_reaped() {
    let fixture = Fixture::new(test_delegation());
    fixture.switches.delay_ready.set(true);
    let mut actor = fixture.open();
    let _observer = fixture.launch(&mut actor);
    fixture.until(&mut actor, "ChildBound").await;
    let until = Instant::now() + HOLD;
    let root = fixture.directory.path();
    while !root.join("ready-prepared").exists() {
        assert!(actor.step().unwrap().is_none());
        assert!(Instant::now() < until);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let leaf = fixture.leaf();
    let original_pid = fixture.evidence().0["child"]["pid"].as_u64().unwrap();
    let mut foreign = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    std::fs::write(leaf.join("cgroup.procs"), foreign.id().to_string()).unwrap();
    std::fs::write(root.join("allow-ready"), b"").unwrap();
    while !root.join("ready-sent").exists() {
        assert!(Instant::now() < until);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // The next tick sees foreign membership while polling the queued Ready.
    assert!(actor.step().unwrap().is_none());
    assert!(foreign.try_wait().unwrap().is_none());
    foreign.kill().unwrap();
    foreign.wait().unwrap();
    let pids = std::fs::read_to_string(leaf.join("cgroup.procs")).unwrap();
    assert_eq!(pids.trim(), original_pid.to_string());

    let receipt = fixture.finish(&mut actor).await;
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    let until = Instant::now() + HOLD;
    while fixture.evidence().0["reap"].is_null() {
        assert_eq!(actor.step().unwrap(), Some(receipt));
        assert!(Instant::now() < until);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(fixture.evidence().1);
    assert!(!fixture.switches.confirmed_absent.get());
    assert!(leaf.exists());
    // Fixture teardown, after verifying the actor never removed the leaf.
    std::fs::remove_dir(leaf).unwrap();
}

#[tokio::test]
#[ignore = "needs an owning actor, a disposable delegated cgroup2 and fs-verity scratch"]
async fn native_new_boot_recovery_keeps_charge_until_prior_anchor_absence() {
    let fixture = Fixture::new(test_delegation());
    let mut actor = fixture.open();
    let observer = fixture.launch(&mut actor);
    drop(observer);
    drop(actor);

    // Seed an old-boot reservation without rebooting the test machine.
    let mut evidence = fixture.evidence().0;
    let mut original: Scope = serde_json::from_value(evidence["scope"].clone()).unwrap();
    original.boot[0] ^= 0x40;
    evidence["scope"] = serde_json::to_value(&original).unwrap();
    fixture
        .db(OpenFlags::SQLITE_OPEN_READ_WRITE)
        .execute(
            "UPDATE attempt SET evidence = ?1 WHERE id = ?2",
            rusqlite::params![evidence.to_string(), fixture.plan.attempt.0],
        )
        .unwrap();
    *fixture.switches.prior_anchor.borrow_mut() = Some((fixture.plan.attempt, original));

    let mut actor = fixture.open();
    let id = fixture.plan.attempt;
    fixture.switches.ambiguous_anchor.set(true);
    assert_eq!(actor.replay(id).unwrap(), None);
    assert!(fixture.evidence().1);
    fixture.switches.ambiguous_anchor.set(false);
    fixture.switches.release_ack_lost.set(true);
    assert_eq!(actor.replay(id).unwrap(), None);
    assert!(fixture.evidence().1);
    // Transient current-scope attestation loss must leave the outstanding
    // prior-boot release intent pending and charged rather than quarantining.
    fixture.switches.attest_fail.set(true);
    assert_eq!(actor.replay(id).unwrap(), None);
    assert!(fixture.evidence().1);
    assert_ne!(fixture.evidence().0["phase"], "Terminal");
    assert!(!fixture.switches.confirmed_absent.get());
    fixture.switches.attest_fail.set(false);
    let receipt = actor.replay(id).unwrap().unwrap();
    assert_eq!(receipt.disposition(), Disposition::RecoveredRelease);
    assert!(fixture.switches.confirmed_absent.get());
    assert!(!fixture.evidence().1);
    assert_eq!(actor.replay(id).unwrap(), Some(receipt));
    assert_eq!(actor.next_housekeeping(None).unwrap(), None);
}

#[tokio::test]
#[ignore = "needs an owning actor, a disposable delegated cgroup2 and fs-verity scratch"]
async fn native_same_boot_recovery_foreign_between_bind_and_populated_quarantines() {
    let fixture = Fixture::new(test_delegation());
    let mut actor = fixture.open();
    let observer = fixture.launch(&mut actor);
    fixture.until(&mut actor, "LeafBound").await;
    drop(observer);
    drop(actor);

    let leaf = fixture.leaf();
    let mut foreign = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    let foreign_pid = foreign.id().to_string();
    let target_procs = leaf.join("cgroup.procs");
    // In replay(LeafBound): permit #0 = attest_scope, #1 = reconcile_holds,
    // #2 = bind_leaf (empty), #3 = populated (inject foreign right before!).
    *fixture.switches.permit_hook.borrow_mut() = Some((
        3,
        Box::new(move || {
            std::fs::write(&target_procs, &foreign_pid).unwrap();
        }),
    ));

    let mut actor = fixture.open();
    let id = fixture.plan.attempt;
    let receipt = actor.replay(id).unwrap().unwrap();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
    assert!(foreign.try_wait().unwrap().is_none());
    foreign.kill().unwrap();
    foreign.wait().unwrap();
    assert_eq!(actor.replay(id).unwrap(), Some(receipt));
    assert!(fixture.evidence().1);
    assert!(!fixture.switches.confirmed_absent.get());
    assert!(leaf.exists());
    std::fs::remove_dir(leaf).unwrap();
}
