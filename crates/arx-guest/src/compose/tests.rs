//! Compose broker unit tests with a fake engine and an in-memory store. No
//! Docker, VM, registry or real secret is involved.

mod deployment;
mod journal;
mod queries;
mod rotation;
mod routes;
mod staging;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

use super::*;

const CHALLENGE: &str = "0123456789abcdef0123456789abcdef";
const GENERATION: u64 = 7;
const PROJECT: &str = "calm-life";
const SLOT: &str = "admin_password";

fn op(n: u32) -> String {
    format!("{n:032x}")
}

fn image() -> String {
    format!("registry.example.test/calm/web@sha256:{}", "a".repeat(64))
}

fn manifest() -> Value {
    json!({
        "schema": 1,
        "project_id": PROJECT,
        "services": [{
            "name": "web",
            "image": image(),
            "platform": "linux/amd64",
            "uid": 1000,
            "gid": 1000,
            "http_port": 8080,
            "health_path": "/healthz",
            "read_only_rootfs": true,
            "environment": [
                {"name": "PORT", "value": "8080"},
                {"name": "DATA_DIR", "value": "/data"},
                {"name": "ADMIN_PASSWORD_FILE", "value": "/run/secrets/admin_password"}
            ],
            "mounts": [{"volume": "data", "target": "/data", "read_only": false}],
            "secrets": [SLOT],
            "limits": {"cpu_millis": 500, "memory_mib": 512, "pids": 128}
        }],
        "volumes": [{"name": "data", "uid": 1000, "gid": 1000}],
        "secrets": [SLOT]
    })
}

fn multi_service_secret_manifest() -> Value {
    json!({
        "schema": 1,
        "project_id": PROJECT,
        "services": [
            {
                "name": "web",
                "image": image(),
                "platform": "linux/amd64",
                "uid": 1000,
                "gid": 1000,
                "http_port": 8080,
                "health_path": "/healthz",
                "read_only_rootfs": true,
                "environment": [],
                "mounts": [],
                "secrets": [SLOT],
                "limits": {"cpu_millis": 250, "memory_mib": 256, "pids": 64}
            },
            {
                "name": "api",
                "image": image(),
                "platform": "linux/amd64",
                "uid": 1000,
                "gid": 1000,
                "http_port": null,
                "health_path": null,
                "read_only_rootfs": true,
                "environment": [],
                "mounts": [],
                "secrets": [SLOT],
                "limits": {"cpu_millis": 250, "memory_mib": 256, "pids": 64}
            },
            {
                "name": "worker",
                "image": image(),
                "platform": "linux/amd64",
                "uid": 1000,
                "gid": 1000,
                "http_port": null,
                "health_path": null,
                "read_only_rootfs": true,
                "environment": [],
                "mounts": [],
                "secrets": [],
                "limits": {"cpu_millis": 100, "memory_mib": 128, "pids": 32}
            }
        ],
        "volumes": [],
        "secrets": [SLOT]
    })
}

fn plain(id: &str, volumes: &[&str]) -> Value {
    json!({
        "schema": 1,
        "project_id": id,
        "services": [{
            "name": "app",
            "image": format!("registry.example.test/app@sha256:{}", "b".repeat(64)),
            "platform": "linux/amd64",
            "uid": 2000,
            "gid": 2000,
            "http_port": null,
            "health_path": null,
            "read_only_rootfs": false,
            "environment": [],
            "mounts": volumes.iter().map(|volume| json!({
                "volume": volume, "target": format!("/{volume}"), "read_only": false
            })).collect::<Vec<_>>(),
            "secrets": [],
            "limits": {"cpu_millis": 100, "memory_mib": 64, "pids": 32}
        }],
        "volumes": volumes.iter().map(|volume| json!({
            "name": volume, "uid": 2000, "gid": 2000
        })).collect::<Vec<_>>(),
        "secrets": []
    })
}

fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

#[derive(Clone, Debug)]
struct FakeMount {
    mount_type: String,
    source: String,
    destination: String,
    rw: bool,
}

#[derive(Clone, Debug)]
struct FakeNetwork {
    id: String,
    name: String,
    project_label: Option<String>,
}

struct Fault {
    needle: &'static str,
    result: RunResult,
    apply: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StoreFault {
    BeforeRename,
    AfterRename,
}

#[derive(Clone)]
struct Container {
    id: String,
    service: String,
    state: &'static str,
    revision: u64,
    mounts: Vec<FakeMount>,
}

/// Extracts read-only secret bind mounts for each service from rendered Compose YAML.
fn parse_rendered_secret_mounts(yaml: &str) -> BTreeMap<String, Vec<FakeMount>> {
    let mut slot_files: BTreeMap<String, String> = BTreeMap::new();
    let mut service_slots: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut section = "";
    let mut current_service: Option<String> = None;
    let mut in_service_secrets = false;
    let mut pending_source: Option<String> = None;
    let mut current_top_secret: Option<String> = None;

    for raw_line in yaml.lines() {
        let line = raw_line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') {
            section = line.trim_end_matches(':');
            current_service = None;
            in_service_secrets = false;
            pending_source = None;
            current_top_secret = None;
            continue;
        }
        let indent = line.bytes().take_while(|b| *b == b' ').count();
        let trimmed = line.trim();
        match section {
            "services" => {
                if indent == 2 && trimmed.ends_with(':') {
                    let name = trimmed.trim_end_matches(':').trim_matches('"').to_owned();
                    current_service = Some(name);
                    in_service_secrets = false;
                    pending_source = None;
                } else if indent == 4 && trimmed.ends_with(':') {
                    in_service_secrets = trimmed == "secrets:";
                    pending_source = None;
                } else if in_service_secrets && indent >= 6 {
                    if let Some(rest) = trimmed.strip_prefix("- source:") {
                        pending_source = Some(rest.trim().trim_matches('"').to_owned());
                    } else if let Some(rest) = trimmed.strip_prefix("target:")
                        && let (Some(svc), Some(src)) =
                            (current_service.as_ref(), pending_source.take())
                    {
                        let target = rest.trim().trim_matches('"').to_owned();
                        service_slots
                            .entry(svc.clone())
                            .or_default()
                            .push((src, target));
                    }
                }
            }
            "secrets" => {
                if indent == 2 && trimmed.ends_with(':') {
                    let slot = trimmed.trim_end_matches(':').trim_matches('"').to_owned();
                    current_top_secret = Some(slot);
                } else if indent == 4
                    && let Some(rest) = trimmed.strip_prefix("file:")
                    && let Some(slot) = current_top_secret.as_ref()
                {
                    slot_files.insert(slot.clone(), rest.trim().trim_matches('"').to_owned());
                }
            }
            _ => {}
        }
    }

    let mut result: BTreeMap<String, Vec<FakeMount>> = BTreeMap::new();
    for (svc, slots) in service_slots {
        let mut mounts = Vec::new();
        for (slot, target) in slots {
            if let Some(source) = slot_files.get(&slot) {
                mounts.push(FakeMount {
                    mount_type: "bind".to_owned(),
                    source: source.clone(),
                    destination: target,
                    rw: false,
                });
            }
        }
        result.insert(svc, mounts);
    }
    result
}

struct Docker {
    disk: Arc<Mutex<Disk>>,
    images: BTreeSet<String>,
    arch: Option<&'static str>,
    pull_fails: bool,
    volumes: BTreeMap<String, String>,
    containers: BTreeMap<String, Vec<Container>>,
    networks: BTreeMap<String, FakeNetwork>,
    keep_network_on_down: bool,
    services: BTreeMap<String, Vec<String>>,
    revision_services: BTreeMap<(String, u64), Vec<String>>,
    next_container_id: u64,
    next_network_id: u64,
    /// Optional per-service mount overrides applied on the next container creation
    /// (for testing stale mounts or RW mounts even after container ID replacement).
    override_mounts_once: BTreeMap<String, Vec<FakeMount>>,
    /// When set, `up --force-recreate` only replaces services listed here.
    recreate_subset_once: Option<BTreeSet<String>>,
    output_canary: Option<String>,
    unhealthy: BTreeSet<u64>,
    faults: Vec<Fault>,
    block: Option<(&'static str, mpsc::Receiver<()>)>,
    calls: Vec<Invocation>,
    probes: Vec<(u16, String)>,
}

fn exited(code: i32, stdout: impl Into<Vec<u8>>) -> RunResult {
    RunResult::Exited {
        code,
        stdout: stdout.into(),
    }
}

impl Docker {
    fn new(disk: Arc<Mutex<Disk>>) -> Self {
        Self {
            disk,
            images: BTreeSet::new(),
            arch: None,
            pull_fails: false,
            volumes: BTreeMap::new(),
            containers: BTreeMap::new(),
            networks: BTreeMap::new(),
            keep_network_on_down: false,
            services: BTreeMap::new(),
            revision_services: BTreeMap::new(),
            next_container_id: 0,
            next_network_id: 0,
            override_mounts_once: BTreeMap::new(),
            recreate_subset_once: None,
            output_canary: None,
            unhealthy: BTreeSet::new(),
            faults: Vec::new(),
            block: None,
            calls: Vec::new(),
            probes: Vec::new(),
        }
    }

    fn fresh_id(&mut self) -> String {
        self.next_container_id += 1;
        format!("{:012x}", self.next_container_id)
    }

    fn fresh_network_id(&mut self) -> String {
        self.next_network_id += 1;
        format!("a{:063x}", self.next_network_id)
    }

    fn ensure_project_network(&mut self, project: &str) {
        let name = network_name(project);
        if self.networks.values().any(|n| n.name == name) {
            return;
        }
        let id = self.fresh_network_id();
        self.networks.insert(
            id.clone(),
            FakeNetwork {
                id,
                name,
                project_label: Some(project.to_owned()),
            },
        );
    }

    fn declared_services(&self, project: &str, revision: u64) -> Vec<String> {
        self.revision_services
            .get(&(project.to_owned(), revision))
            .or_else(|| self.services.get(project))
            .cloned()
            .unwrap_or_default()
    }

    fn mounts_for_file(
        &mut self,
        project: &str,
        revision: u64,
        file: &str,
    ) -> BTreeMap<String, Vec<FakeMount>> {
        let yaml = {
            let disk = self.disk.lock().unwrap();
            let leaf = file.rsplit('/').next().unwrap_or("");
            if leaf == "compose.yaml" {
                disk.revisions.get(&(project.to_owned(), revision)).cloned()
            } else if let Some(rest) = leaf
                .strip_prefix("rot-")
                .and_then(|s| s.strip_suffix(".yaml"))
            {
                disk.rotations
                    .get(&(project.to_owned(), revision, rest.to_owned()))
                    .cloned()
            } else {
                None
            }
        };
        let mut parsed = yaml
            .as_deref()
            .map(parse_rendered_secret_mounts)
            .unwrap_or_default();
        for (svc, mounts) in std::mem::take(&mut self.override_mounts_once) {
            parsed.insert(svc, mounts);
        }
        parsed
    }

    fn noise(&self) -> String {
        self.output_canary.clone().unwrap_or_default()
    }

    fn exec(&mut self, argv: &[String]) -> RunResult {
        let tokens: Vec<&str> = argv.iter().map(String::as_str).collect();
        assert_eq!(&tokens[..2], ["--config", DOCKER_CONFIG]);
        match &tokens[2..] {
            [
                "image",
                "inspect",
                "--format",
                "{{.Os}}/{{.Architecture}}",
                image,
            ] => {
                if self.images.contains(*image) {
                    exited(0, format!("{}\n", self.arch.unwrap_or("linux/amd64")))
                } else {
                    exited(1, self.noise())
                }
            }
            [
                "image",
                "pull",
                "--platform",
                "linux/amd64",
                "--quiet",
                image,
            ] => {
                if self.pull_fails {
                    exited(1, self.noise())
                } else {
                    self.images.insert((*image).to_owned());
                    exited(0, self.noise())
                }
            }
            ["volume", "ls", "--format", "json"] => {
                let extra = self.output_canary.as_deref();
                let lines: String = self
                    .volumes
                    .iter()
                    .map(|(name, token)| {
                        let labels = if token.is_empty() {
                            String::new()
                        } else {
                            format!("{VOLUME_LABEL}={token}")
                        };
                        let mut obj = json!({
                            "Name": name,
                            "Labels": labels,
                        });
                        if let Some(canary) = extra {
                            obj["Driver"] = json!(canary);
                        }
                        format!("{obj}\n")
                    })
                    .collect();
                exited(0, lines)
            }
            ["volume", "inspect", "--format", "{{.Mountpoint}}", name] => {
                if self.volumes.contains_key(*name) {
                    exited(0, format!("/var/lib/docker/volumes/{name}/_data\n"))
                } else {
                    exited(1, self.noise())
                }
            }
            ["volume", "inspect", "--format", format, name] => {
                assert_eq!(*format, "{{index .Labels \"org.arxcovo.volume\"}}");
                match self.volumes.get(*name) {
                    Some(label) => exited(0, format!("{label}\n")),
                    None => exited(1, self.noise()),
                }
            }
            [
                "volume",
                "create",
                "--driver",
                "local",
                "--label",
                label,
                name,
            ] => {
                let token = label.strip_prefix("org.arxcovo.volume=").unwrap();
                self.volumes
                    .entry((*name).to_owned())
                    .or_insert_with(|| token.to_owned());
                exited(0, self.noise())
            }
            ["network", "ls", "--no-trunc", "--format", "json"] => {
                let extra = self.output_canary.as_deref();
                let lines: String = self
                    .networks
                    .values()
                    .map(|net| {
                        let labels = match &net.project_label {
                            Some(p) => format!("{PROJECT_LABEL}={p}"),
                            None => String::new(),
                        };
                        let mut obj = json!({
                            "ID": net.id,
                            "Name": net.name,
                            "Labels": labels,
                        });
                        if let Some(canary) = extra {
                            obj["Scope"] = json!(canary);
                        }
                        format!("{obj}\n")
                    })
                    .collect();
                exited(0, lines)
            }
            ["network", "rm", id] => {
                if self.networks.remove(*id).is_some() {
                    exited(0, self.noise())
                } else {
                    exited(1, self.noise())
                }
            }
            [
                "container",
                "inspect",
                "--format",
                "{{.Id}}\n{{json .Mounts}}",
                id,
            ] => {
                let extra = self.output_canary.as_deref();
                let found = self
                    .containers
                    .values()
                    .flatten()
                    .find(|c| c.id == *id)
                    .cloned();
                match found {
                    Some(container) => {
                        let mounts: Vec<Value> = container
                            .mounts
                            .iter()
                            .map(|m| {
                                let mut obj = json!({
                                    "Type": m.mount_type,
                                    "Source": m.source,
                                    "Destination": m.destination,
                                    "RW": m.rw,
                                });
                                if let Some(canary) = extra {
                                    obj["Propagation"] = json!(canary);
                                }
                                obj
                            })
                            .collect();
                        let mounts_json = serde_json::to_string(&mounts).unwrap();
                        exited(0, format!("{}\n{mounts_json}\n", container.id))
                    }
                    None => exited(1, self.noise()),
                }
            }
            ["container", "stop", id] => {
                let mut found = false;
                for list in self.containers.values_mut() {
                    for container in list {
                        if container.id == *id {
                            container.state = "exited";
                            found = true;
                        }
                    }
                }
                if found {
                    exited(0, self.noise())
                } else {
                    exited(1, self.noise())
                }
            }
            ["container", "rm", id] => {
                let mut removed = false;
                for list in self.containers.values_mut() {
                    if let Some(pos) = list.iter().position(|c| c.id == *id) {
                        assert_ne!(
                            list[pos].state, "running",
                            "container rm without --force requires stopped container"
                        );
                        list.remove(pos);
                        removed = true;
                    }
                }
                if removed {
                    exited(0, self.noise())
                } else {
                    exited(1, self.noise())
                }
            }
            [
                "compose",
                "--ansi",
                "never",
                "--project-name",
                name,
                "--project-directory",
                dir,
                "--file",
                file,
                "--env-file",
                "/dev/null",
                rest @ ..,
            ] => {
                let project = name.strip_prefix("arx-").unwrap().to_owned();
                let is_compose_yaml = *file == format!("{dir}/compose.yaml");
                let is_rot_yaml =
                    file.starts_with(&format!("{dir}/rot-")) && file.ends_with(".yaml");
                assert!(
                    is_compose_yaml || is_rot_yaml,
                    "unexpected compose file {file}"
                );
                let revision: u64 = dir
                    .rsplit('/')
                    .next()
                    .and_then(|leaf| leaf.strip_prefix('r'))
                    .unwrap()
                    .parse()
                    .unwrap();
                match rest {
                    [
                        "up",
                        "--detach",
                        "--no-build",
                        "--pull",
                        "never",
                        "--force-recreate",
                        "--no-deps",
                        targets @ ..,
                    ] => {
                        let subset = self.recreate_subset_once.take();
                        let mounts_by_svc = self.mounts_for_file(&project, revision, file);
                        let new_ids: Vec<(String, String)> = targets
                            .iter()
                            .filter(|s| subset.as_ref().is_none_or(|sub| sub.contains(**s)))
                            .map(|service| ((*service).to_owned(), self.fresh_id()))
                            .collect();
                        self.ensure_project_network(&project);
                        let list = self.containers.entry(project).or_default();
                        for (service, id) in new_ids {
                            let mounts = mounts_by_svc.get(&service).cloned().unwrap_or_default();
                            list.retain(|container| container.service != service);
                            list.push(Container {
                                id,
                                service,
                                state: "running",
                                revision,
                                mounts,
                            });
                        }
                        exited(0, self.noise())
                    }
                    ["up", "--detach", "--no-build", "--pull", "never"] => {
                        assert!(is_compose_yaml, "normal up must use compose.yaml");
                        let services = self.declared_services(&project, revision);
                        let mounts_by_svc = self.mounts_for_file(&project, revision, file);
                        let new_ids: Vec<(String, String)> = services
                            .into_iter()
                            .map(|service| (service, self.fresh_id()))
                            .collect();
                        self.ensure_project_network(&project);
                        // Real Docker Compose `up` without `--remove-orphans`
                        // replaces declared services and leaves retired ones.
                        let list = self.containers.entry(project).or_default();
                        for (service, id) in new_ids {
                            let mounts = mounts_by_svc.get(&service).cloned().unwrap_or_default();
                            list.retain(|container| container.service != service);
                            list.push(Container {
                                id,
                                service,
                                state: "running",
                                revision,
                                mounts,
                            });
                        }
                        exited(0, self.noise())
                    }
                    ["stop"] => {
                        let services = self.declared_services(&project, revision);
                        for container in self.containers.entry(project).or_default() {
                            if services.contains(&container.service) {
                                container.state = "exited";
                            }
                        }
                        exited(0, self.noise())
                    }
                    ["down"] => {
                        let services = self.declared_services(&project, revision);
                        if let Some(list) = self.containers.get_mut(&project) {
                            list.retain(|container| !services.contains(&container.service));
                        }
                        let still_has_containers = self
                            .containers
                            .get(&project)
                            .is_some_and(|list| !list.is_empty());
                        if !still_has_containers && !self.keep_network_on_down {
                            let net_name = network_name(&project);
                            self.networks.retain(|_, net| {
                                !(net.name == net_name
                                    && net.project_label.as_deref() == Some(project.as_str()))
                            });
                        }
                        exited(0, self.noise())
                    }
                    ["ps", "--all", "--format", "json"] => {
                        let extra = self.output_canary.as_deref();
                        let lines: String = self
                            .containers
                            .get(&project)
                            .into_iter()
                            .flatten()
                            .map(|container| {
                                let mut obj = json!({
                                    "ID": container.id,
                                    "Service": container.service,
                                    "State": container.state,
                                    "Health": "",
                                    "Labels": format!(
                                        "org.arxcovo.project={project},org.arxcovo.revision={}",
                                        container.revision
                                    ),
                                });
                                if let Some(canary) = extra {
                                    obj["Status"] = json!(canary);
                                }
                                format!("{obj}\n")
                            })
                            .collect();
                        exited(0, lines)
                    }
                    other => panic!("unexpected compose arguments {other:?}"),
                }
            }
            other => panic!("unexpected docker argv {other:?}"),
        }
    }
}

struct FakeRunner(Arc<Mutex<Docker>>);

impl CommandRunner for FakeRunner {
    fn run(&mut self, invocation: &Invocation) -> RunResult {
        let joined = invocation.argv.join(" ");
        let blocker = {
            let mut docker = self.0.lock().unwrap();
            docker.calls.push(invocation.clone());
            let hit = docker
                .block
                .as_ref()
                .is_some_and(|(needle, _)| joined.contains(*needle));
            if hit {
                docker.block.take().map(|(_, receiver)| receiver)
            } else {
                None
            }
        };
        if let Some(receiver) = blocker {
            receiver.recv_timeout(Duration::from_secs(10)).unwrap();
        }
        let mut docker = self.0.lock().unwrap();
        if let Some(index) = docker
            .faults
            .iter()
            .position(|fault| joined.contains(fault.needle))
        {
            let fault = docker.faults.remove(index);
            if fault.apply {
                docker.exec(&invocation.argv);
            }
            return fault.result;
        }
        docker.exec(&invocation.argv)
    }

    fn probe_http(&mut self, port: u16, path: &str) -> bool {
        let mut docker = self.0.lock().unwrap();
        docker.probes.push((port, path.to_owned()));
        let running = docker
            .containers
            .values()
            .flatten()
            .filter(|container| container.state == "running")
            .map(|container| container.revision)
            .max();
        running.is_some_and(|revision| !docker.unhealthy.contains(&revision))
    }

    fn pause(&mut self, _: Duration) {}
}

/// Secret bytes and their immutable inode witness.
type StoredSecret = (Vec<u8>, SecretFileWitness);

#[derive(Default)]
struct Disk {
    state: Option<Vec<u8>>,
    // Only snapshots that completed the directory sync survive a simulated crash.
    save_snapshots: Vec<Vec<u8>>,
    load_overrides: VecDeque<Option<Vec<u8>>>,
    revisions: BTreeMap<(String, u64), String>,
    rotations: BTreeMap<(String, u64, String), String>,
    secrets: BTreeMap<(String, String), StoredSecret>,
    next_ino: u64,
    prepared: BTreeMap<String, (u32, u32)>,
    fail_save_state: bool,
    save_faults: VecDeque<Option<StoreFault>>,
    fail_write_secret: bool,
    write_secret_faults: VecDeque<StoreFault>,
    fail_write_rotation: bool,
    fail_prepare_volume: bool,
    secret_writes: usize,
}

impl Disk {
    fn next_witness(&mut self, owner: (u32, u32)) -> SecretFileWitness {
        self.next_ino += 1;
        SecretFileWitness {
            dev: 77,
            ino: self.next_ino,
            uid: owner.0,
            gid: owner.1,
        }
    }
}

struct MemoryStore(Arc<Mutex<Disk>>);

impl ComposeStore for MemoryStore {
    fn install_routes(&mut self, _: &super::routing::RoutingTable) -> Result<(), StoreError> {
        Ok(())
    }

    fn load_state(&mut self) -> Result<Option<Vec<u8>>, StoreError> {
        let mut disk = self.0.lock().unwrap();
        Ok(disk
            .load_overrides
            .pop_front()
            .unwrap_or_else(|| disk.state.clone()))
    }

    fn save_state(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        let mut disk = self.0.lock().unwrap();
        if let Some(maybe_fault) = disk.save_faults.pop_front()
            && let Some(fault) = maybe_fault
        {
            if fault == StoreFault::AfterRename {
                disk.state = Some(bytes.to_vec());
            }
            return Err(StoreError);
        }
        if disk.fail_save_state {
            return Err(StoreError);
        }
        disk.state = Some(bytes.to_vec());
        disk.save_snapshots.push(bytes.to_vec());
        Ok(())
    }

    fn write_revision(
        &mut self,
        project: &str,
        revision: u64,
        yaml: &str,
    ) -> Result<(), StoreError> {
        self.0
            .lock()
            .unwrap()
            .revisions
            .insert((project.to_owned(), revision), yaml.to_owned());
        Ok(())
    }

    fn write_rotation(
        &mut self,
        project: &str,
        revision: u64,
        operation_id: &str,
        yaml: &str,
    ) -> Result<(), StoreError> {
        let mut disk = self.0.lock().unwrap();
        if disk.fail_write_rotation {
            return Err(StoreError);
        }
        disk.rotations.insert(
            (project.to_owned(), revision, operation_id.to_owned()),
            yaml.to_owned(),
        );
        Ok(())
    }

    fn write_secret(
        &mut self,
        project: &str,
        instance: &str,
        owner: (u32, u32),
        bytes: &[u8],
    ) -> Result<SecretFileWitness, StoreError> {
        let mut disk = self.0.lock().unwrap();
        if disk
            .secrets
            .contains_key(&(project.to_owned(), instance.to_owned()))
        {
            return Err(StoreError);
        }
        if let Some(fault) = disk.write_secret_faults.pop_front() {
            if fault == StoreFault::AfterRename {
                disk.secret_writes += 1;
                let witness = disk.next_witness(owner);
                disk.secrets.insert(
                    (project.to_owned(), instance.to_owned()),
                    (bytes.to_vec(), witness),
                );
            }
            return Err(StoreError);
        }
        if disk.fail_write_secret {
            return Err(StoreError);
        }
        disk.secret_writes += 1;
        let witness = disk.next_witness(owner);
        disk.secrets.insert(
            (project.to_owned(), instance.to_owned()),
            (bytes.to_vec(), witness),
        );
        Ok(witness)
    }

    fn stat_secret(
        &mut self,
        project: &str,
        instance: &str,
        owner: (u32, u32),
    ) -> Option<SecretFileWitness> {
        self.0
            .lock()
            .unwrap()
            .secrets
            .get(&(project.to_owned(), instance.to_owned()))
            .filter(|(_, w)| (w.uid, w.gid) == owner)
            .map(|(_, w)| *w)
    }

    fn compare_secret(
        &mut self,
        project: &str,
        instance: &str,
        owner: (u32, u32),
        bytes: &[u8],
    ) -> SecretMatch {
        let disk = self.0.lock().unwrap();
        match disk.secrets.get(&(project.to_owned(), instance.to_owned())) {
            None => SecretMatch::Missing,
            Some((stored, w)) if (w.uid, w.gid) == owner && stored.as_slice() == bytes => {
                SecretMatch::Match(*w)
            }
            Some(_) => SecretMatch::Mismatch,
        }
    }

    fn prepare_volume(&mut self, name: &str, owner: (u32, u32)) -> Result<(), StoreError> {
        let mut disk = self.0.lock().unwrap();
        if disk.fail_prepare_volume {
            return Err(StoreError);
        }
        disk.prepared.insert(name.to_owned(), owner);
        Ok(())
    }
}

struct FixedClock;

impl Clock for FixedClock {
    fn now_unix(&self) -> u64 {
        1_800_000_000
    }
}

struct Harness {
    svc: ComposeService,
    docker: Arc<Mutex<Docker>>,
    disk: Arc<Mutex<Disk>>,
}

impl Harness {
    fn new() -> Self {
        Self::on(Arc::new(Mutex::new(Disk::default())))
    }

    fn on(disk: Arc<Mutex<Disk>>) -> Self {
        let docker = Arc::new(Mutex::new(Docker::new(Arc::clone(&disk))));
        docker
            .lock()
            .unwrap()
            .services
            .insert(PROJECT.to_owned(), vec!["web".to_owned()]);
        Self::on_shared(disk, docker)
    }

    fn on_shared(disk: Arc<Mutex<Disk>>, docker: Arc<Mutex<Docker>>) -> Self {
        let svc = ComposeService::new(
            Box::new(FakeRunner(Arc::clone(&docker))),
            Box::new(MemoryStore(Arc::clone(&disk))),
            Box::new(FixedClock),
        )
        .unwrap();
        Self { svc, docker, disk }
    }

    fn hello(&self) -> ComposeResponse {
        self.hello_gen(GENERATION)
    }

    fn hello_gen(&self, generation: u64) -> ComposeResponse {
        self.svc.handle(ComposeRequest::ComposeHello {
            version: COMPOSE_PROTOCOL_VERSION,
            challenge: CHALLENGE.to_owned(),
            generation,
            capabilities: COMPOSE_CAPABILITIES.map(str::to_owned).to_vec(),
        })
    }

    fn stage(&self, manifest: &[u8]) -> String {
        let digest = sha256_hex(manifest);
        let chunks = manifest.len().div_ceil(STAGE_CHUNK) as u32;
        let begun = self.svc.handle(ComposeRequest::ComposeStageBegin {
            id: 1,
            digest: digest.clone(),
            total_bytes: manifest.len() as u32,
            chunks,
        });
        let ComposeResponse::ComposeStageProgress { next_index, .. } = begun else {
            panic!("stage begin refused: {begun:?}");
        };
        if next_index == 0 {
            for (index, chunk) in manifest.chunks(STAGE_CHUNK).enumerate() {
                let progress = self.svc.handle(ComposeRequest::ComposeStageChunk {
                    id: 2,
                    digest: digest.clone(),
                    index: index as u32,
                    data: encode_base64(chunk),
                });
                assert!(
                    matches!(progress, ComposeResponse::ComposeStageProgress { .. }),
                    "{progress:?}"
                );
            }
        }
        let committed = self.svc.handle(ComposeRequest::ComposeStageCommit {
            id: 3,
            digest: digest.clone(),
        });
        assert!(
            matches!(committed, ComposeResponse::ComposeReleaseStaged { .. }),
            "{committed:?}"
        );
        digest
    }

    fn put_secret(
        &self,
        operation: u32,
        digest: &str,
        epoch: u64,
        value: &[u8],
    ) -> ComposeResponse {
        self.put_secret_as(operation, GENERATION, PROJECT, digest, SLOT, epoch, value)
    }

    #[allow(clippy::too_many_arguments)]
    fn put_secret_as(
        &self,
        operation: u32,
        generation: u64,
        project_id: &str,
        digest: &str,
        slot: &str,
        epoch: u64,
        value: &[u8],
    ) -> ComposeResponse {
        self.svc.handle(ComposeRequest::ComposeSecretPut {
            id: 4,
            operation_id: op(operation),
            generation,
            project_id: project_id.to_owned(),
            digest: digest.to_owned(),
            slot: slot.to_owned(),
            epoch,
            data: SecretText::new(encode_base64(value)),
        })
    }

    fn deploy(
        &self,
        operation: u32,
        project: &str,
        revision: u64,
        digest: &str,
    ) -> ComposeResponse {
        self.svc.handle(ComposeRequest::ComposeDeploy {
            id: 5,
            operation_id: op(operation),
            project_id: project.to_owned(),
            revision,
            digest: digest.to_owned(),
        })
    }

    fn lifecycle(&self, operation: u32, project: &str, kind: OperationKind) -> ComposeResponse {
        let (id, operation_id, project_id) = (6, op(operation), project.to_owned());
        self.svc.handle(match kind {
            OperationKind::Start => ComposeRequest::ComposeStart {
                id,
                operation_id,
                project_id,
            },
            OperationKind::Stop => ComposeRequest::ComposeStop {
                id,
                operation_id,
                project_id,
            },
            OperationKind::Down => ComposeRequest::ComposeDown {
                id,
                operation_id,
                project_id,
            },
            other => panic!("not a lifecycle request: {other:?}"),
        })
    }

    fn reconcile(&self, operation: u32) -> ComposeResponse {
        self.svc.handle(ComposeRequest::ComposeReconcile {
            id: 11,
            operation_id: op(operation),
        })
    }

    fn settle(&self) {
        assert!(self.svc.wait_idle(Duration::from_secs(5)), "operation hung");
    }

    fn operation(&self, operation: u32) -> OperationView {
        match self.svc.handle(ComposeRequest::ComposeOperation {
            id: 9,
            operation_id: op(operation),
        }) {
            ComposeResponse::ComposeOperationState { operation, .. } => operation,
            other => panic!("unexpected reply {other:?}"),
        }
    }

    fn status(&self, project: &str) -> ProjectView {
        match self.svc.handle(ComposeRequest::ComposeStatus {
            id: 10,
            project_id: project.to_owned(),
        }) {
            ComposeResponse::ComposeProjectStatus { project, .. } => project,
            other => panic!("unexpected reply {other:?}"),
        }
    }

    /// Hello, stage, secret and a successful revision-1 deploy as op 1.
    fn deployed(&self) -> String {
        self.hello();
        let digest = self.stage(&bytes(&manifest()));
        assert!(matches!(
            self.put_secret(90, &digest, 1, b"first value"),
            ComposeResponse::ComposeSecretAccepted { recreate: None, .. }
        ));
        self.deploy(1, PROJECT, 1, &digest);
        self.settle();
        assert_eq!(self.operation(1).state, OperationState::Succeeded);
        digest
    }

    fn calls(&self) -> Vec<Vec<String>> {
        self.docker
            .lock()
            .unwrap()
            .calls
            .iter()
            .map(|call| call.argv.clone())
            .collect()
    }

    fn count(&self, needle: &str) -> usize {
        self.calls()
            .iter()
            .filter(|argv| argv.join(" ").contains(needle))
            .count()
    }
}

fn rejected(response: &ComposeResponse) -> Option<RejectCode> {
    match response {
        ComposeResponse::ComposeRejected { code, .. } => Some(*code),
        _ => None,
    }
}

fn compose_argv_file(revision: u64, file: &str, tail: &[&str]) -> Vec<String> {
    let dir = format!("/var/lib/arx-compose/v1/projects/calm-life/r{revision}");
    let mut argv: Vec<String> = [
        "--config",
        "/var/lib/arx-compose/docker-config",
        "compose",
        "--ansi",
        "never",
        "--project-name",
        "arx-calm-life",
        "--project-directory",
        dir.as_str(),
        "--file",
        file,
        "--env-file",
        "/dev/null",
    ]
    .iter()
    .map(|arg| (*arg).to_owned())
    .collect();
    argv.extend(tail.iter().map(|arg| (*arg).to_owned()));
    argv
}

fn compose_argv(revision: u64, tail: &[&str]) -> Vec<String> {
    let file = format!("/var/lib/arx-compose/v1/projects/calm-life/r{revision}/compose.yaml");
    compose_argv_file(revision, &file, tail)
}

fn golden_yaml_for(instance: &str) -> String {
    format!(
        r#"# Generated by arx-guest from a validated project. Layout v1.
name: "arx-calm-life"
services:
  "web":
    image: "registry.example.test/calm/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    platform: "linux/amd64"
    user: "1000:1000"
    read_only: true
    privileged: false
    restart: "no"
    ipc: "private"
    security_opt:
      - "no-new-privileges:true"
    cap_drop:
      - "ALL"
    cpus: "0.500"
    mem_limit: "512m"
    pids_limit: 128
    environment:
      "ADMIN_PASSWORD_FILE": "/run/secrets/admin_password"
      "DATA_DIR": "/data"
      "PORT": "8080"
    ports:
      - "127.0.0.1:20000:8080/tcp"
    networks:
      - "arx-project"
    volumes:
      - type: "volume"
        source: "arx-v_calm-life_data"
        target: "/data"
        read_only: false
        volume:
          nocopy: true
    secrets:
      - source: "admin_password"
        target: "/run/secrets/admin_password"
    labels:
      "org.arxcovo.project": "calm-life"
      "org.arxcovo.revision": "1"
    logging:
      driver: "none"
networks:
  "arx-project":
    name: "arx_calm-life_net"
    driver: "bridge"
    labels:
      "org.arxcovo.project": "calm-life"
volumes:
  "arx-v_calm-life_data":
    external: true
    name: "arx-v_calm-life_data"
secrets:
  "admin_password":
    file: "/run/arx-compose/secrets/calm-life/{instance}"
"#
    )
}
