//! The owner-private pipeline file. All of it is checked before any target is
//! contacted. A refusal names a job or target only after that name was checked,
//! and never repeats another value from the file.
use crate::development::Request;
use serde::{Deserialize, Deserializer};
use std::{collections::BTreeSet, fmt, num::NonZeroU64, path::PathBuf};

const VERSION: u32 = 1;
/// Below the eight connections that one daemon's local listener accepts.
const MAX_PARALLEL: usize = 7;
const MAX_TARGETS: usize = 16;
const MAX_JOBS: usize = 64;
const MAX_NAME: usize = 48;
/// What a delegated build accepts for its arguments and for its output.
const MAX_REMOTE_BYTES: usize = 4096;
/// Inputs, and also artifacts, of one job.
const MAX_FILES: usize = 8;
const MAX_FILE_PATH: usize = 240;
const MAX_FILE_NAME: usize = 64;
/// The only guest directory for files. `nobody` can write there.
const GUEST_DIR: &str = "/tmp/";

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Refusal(String);

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

type Result<T> = std::result::Result<T, Refusal>;

fn require(holds: bool, reason: impl FnOnce() -> String) -> Result<()> {
    if holds {
        Ok(())
    } else {
        Err(Refusal(reason()))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    version: u32,
    #[serde(default = "default_parallel")]
    max_parallel: usize,
    targets: Vec<Target>,
    jobs: Vec<FileJob>,
}

fn default_parallel() -> usize {
    2
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileJob {
    name: String,
    #[serde(default)]
    needs: Vec<String>,
    targets: Vec<String>,
    run: Work,
    #[serde(default = "default_timeout")]
    timeout_s: u32,
    #[serde(default, deserialize_with = "present")]
    inputs: Option<Vec<FileCopy>>,
    #[serde(default, deserialize_with = "present")]
    artifacts: Option<Vec<FileCopy>>,
}

/// `None` is only for a field that is not there; `null` is refused.
fn present<'de, D: Deserializer<'de>>(
    list: D,
) -> std::result::Result<Option<Vec<FileCopy>>, D::Error> {
    Vec::deserialize(list).map(Some)
}

/// One file that a VM job gets or gives back.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FileCopy {
    /// Relative to the transfer directory of the simple-mode daemon.
    pub(super) host: String,
    pub(super) guest: String,
}

fn default_timeout() -> u32 {
    60
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Target {
    pub(super) name: String,
    pub(super) client_config: PathBuf,
    pub(super) runs_on: RunsOn,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum RunsOn {
    /// The computer of the daemon that the client file names.
    LocalHost,
    /// An alias in a per-login host catalog, or the controller's own "local".
    ConnectedHost(String),
    /// An enrolled Linux host that this daemon forwards builds to.
    RemoteHost(Remote),
    /// A fresh throwaway VM of a daemon in simple VM mode.
    SimpleVm(Vm),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Remote {
    pub(super) node: NonZeroU64,
    pub(super) workspace: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Vm {
    #[serde(default = "default_vcpus")]
    pub(super) vcpus: u32,
    #[serde(default = "default_memory")]
    pub(super) memory_mib: u32,
    pub(super) image: Option<String>,
}

fn default_vcpus() -> u32 {
    2
}
fn default_memory() -> u32 {
    2048
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Work {
    /// An approved tool and its arguments. No shell is involved.
    Command(Command),
    /// Only the name crosses the link. The worker chooses the whole recipe.
    Build(String),
    /// A `/bin/sh` script, only for a VM.
    Script(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Command {
    pub(super) tool: String,
    #[serde(default)]
    pub(super) args: Vec<String>,
    #[serde(default)]
    pub(super) cwd: String,
    #[serde(default = "default_output")]
    pub(super) output_bytes: usize,
}

fn default_output() -> usize {
    4096
}

/// What can do only one job at a time, whatever the file calls it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Resource {
    ThisHost,
    Connected(String),
    Node(NonZeroU64),
    /// Simple VM mode allows one throwaway VM per computer.
    LocalVm,
}

impl Target {
    pub(super) fn resource(&self) -> Resource {
        match &self.runs_on {
            RunsOn::LocalHost => Resource::ThisHost,
            RunsOn::ConnectedHost(alias) if alias == "local" => Resource::ThisHost,
            RunsOn::ConnectedHost(alias) => Resource::Connected(alias.clone()),
            RunsOn::RemoteHost(remote) => Resource::Node(remote.node),
            RunsOn::SimpleVm(_) => Resource::LocalVm,
        }
    }

    pub(super) fn kind(&self) -> &'static str {
        match self.runs_on {
            RunsOn::LocalHost => "local_host",
            RunsOn::ConnectedHost(_) => "connected_host",
            RunsOn::RemoteHost(_) => "remote_host",
            RunsOn::SimpleVm(_) => "simple_vm",
        }
    }

    fn check(&self) -> Result<()> {
        let name = &self.name;
        require(self.client_config.is_absolute(), || {
            format!("target {name}: client_config must be an absolute path")
        })?;
        match &self.runs_on {
            RunsOn::LocalHost => Ok(()),
            RunsOn::ConnectedHost(alias) => require(crate::hosts::valid_name(alias), || {
                format!("target {name}: expected a lowercase host alias")
            }),
            RunsOn::RemoteHost(remote) => require(workspace(&remote.workspace), || {
                format!("target {name}: workspace must be 1 to 48 of A-Z, a-z, 0-9, - and _")
            }),
            RunsOn::SimpleVm(vm) => {
                require((2..=4).contains(&vm.vcpus), || {
                    format!("target {name}: vcpus must be 2 to 4")
                })?;
                require((1024..=4096).contains(&vm.memory_mib), || {
                    format!("target {name}: memory_mib must be 1024 to 4096")
                })?;
                require(vm.image.as_deref().is_none_or(image), || {
                    format!(
                        "target {name}: image must be 1 to 32 of a-z, 0-9 and -, without - at either end; leave it out for the default image"
                    )
                })
            }
        }
    }

    /// Whether this target can do `work` at all.
    fn accepts(&self, job: &str, work: &Work, timeout_s: u32) -> Result<()> {
        let name = &self.name;
        match (&self.runs_on, work) {
            (RunsOn::ConnectedHost(_), Work::Build(build)) => require(
                crate::hosts::valid_name(build) && (1..=3600).contains(&timeout_s),
                || format!("job {job}: expected a build name and timeout_s 1 to 3600"),
            ),
            (RunsOn::ConnectedHost(_), _) => Err(Refusal(format!(
                "job {job}: connected host {name} needs an owner-defined build"
            ))),
            (_, Work::Build(_)) => Err(Refusal(format!(
                "job {job}: named builds need a connected_host target"
            ))),
            (RunsOn::SimpleVm(_), Work::Script(script)) => require(
                arx_guest::simple::valid_script(script, timeout_s).is_ok(),
                || {
                    format!(
                        "job {job}: a script must be 1 to 4096 bytes without NUL, with timeout_s 1 to 1800"
                    )
                },
            ),
            (RunsOn::SimpleVm(_), Work::Command(_)) => Err(Refusal(format!(
                "job {job}: target {name} is a VM and needs a script, not a command"
            ))),
            (_, Work::Script(_)) => Err(Refusal(format!(
                "job {job}: target {name} is a host and needs a command; scripts run only in VMs"
            ))),
            (place, Work::Command(command)) => {
                let request = Request {
                    tool: command.tool.clone(),
                    args: command.args.clone(),
                    cwd: command.cwd.clone(),
                    timeout_s: timeout_s.into(),
                    output_bytes: command.output_bytes,
                };
                require(request.validate(), || {
                    format!(
                        "job {job}: the command needs an approved tool, a relative cwd, timeout_s 1 to 3600 and output_bytes 2 to 8192"
                    )
                })?;
                let argument_bytes: usize = command.args.iter().map(String::len).sum();
                require(
                    !matches!(place, RunsOn::RemoteHost(_))
                        || (command.cwd.is_empty()
                            && command.output_bytes <= MAX_REMOTE_BYTES
                            && argument_bytes <= MAX_REMOTE_BYTES),
                    || {
                        format!(
                            "job {job}: on remote target {name} a command has no cwd, at most 4096 bytes of arguments and output_bytes up to 4096"
                        )
                    },
                )
            }
        }
    }
}

fn workspace(value: &str) -> bool {
    (1..=48).contains(&value.len())
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
}

fn image(value: &str) -> bool {
    (1..=32).contains(&value.len())
        && value
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value != "default"
}

/// A name that is the same plain file on Windows and on Linux: not hidden, no
/// device, and no other spelling that Windows would take for it.
fn plain_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or_default();
    let stem = stem.to_ascii_uppercase();
    let numbered = ["COM", "LPT"].iter().any(|port| {
        stem.strip_prefix(port)
            .is_some_and(|rest| matches!(rest.as_bytes(), [b'0'..=b'9']))
    });
    (1..=MAX_FILE_NAME).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        && !name.starts_with(['.', '-'])
        && !name.ends_with('.')
        && !numbered
        && !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
}

fn plain_path(path: &str) -> bool {
    path.len() <= MAX_FILE_PATH && path.split('/').all(plain_name)
}

/// Whether two checked paths are the same, or one is a directory of the other.
/// Windows does not tell upper from lower case, so nothing here does.
fn overlap(one: &str, other: &str) -> bool {
    let (one, other) = (one.to_ascii_lowercase(), other.to_ascii_lowercase());
    let (short, long) = if one.len() <= other.len() {
        (one, other)
    } else {
        (other, one)
    };
    long.strip_prefix(short.as_str())
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn separate(paths: &[&str]) -> bool {
    paths
        .iter()
        .enumerate()
        .all(|(at, path)| paths[..at].iter().all(|earlier| !overlap(earlier, path)))
}

impl FileJob {
    /// What this job's own lists must hold, whatever the other jobs have.
    fn check_files(&self) -> Result<()> {
        let name = &self.name;
        require(
            matches!(self.run, Work::Script(_))
                || (self.inputs.is_none() && self.artifacts.is_none()),
            || format!("job {name}: only a VM job can have inputs or artifacts, even empty ones"),
        )?;
        let inputs = self.inputs.as_deref().unwrap_or_default();
        let artifacts = self.artifacts.as_deref().unwrap_or_default();
        require(
            inputs.len() <= MAX_FILES && artifacts.len() <= MAX_FILES,
            || format!("job {name}: at most {MAX_FILES} inputs and {MAX_FILES} artifacts"),
        )?;
        let files = || inputs.iter().chain(artifacts);
        require(files().all(|file| plain_path(&file.host)), || {
            format!(
                "job {name}: a host path must be relative, at most {MAX_FILE_PATH} bytes, with / between plain names of A-Z, a-z, 0-9, ., - and _"
            )
        })?;
        let in_tmp = |file: &FileCopy| file.guest.strip_prefix(GUEST_DIR).is_some_and(plain_path);
        require(files().all(in_tmp), || {
            format!(
                "job {name}: a guest path must be below {GUEST_DIR}, with / between plain names of A-Z, a-z, 0-9, ., - and _"
            )
        })?;
        // A new VM has no directories there yet, and a copy makes none.
        require(
            inputs
                .iter()
                .all(|file| !file.guest[GUEST_DIR.len()..].contains('/')),
            || format!("job {name}: an input must be directly in {GUEST_DIR}"),
        )?;
        let guests: Vec<_> = files().map(|file| file.guest.as_str()).collect();
        let hosts: Vec<_> = inputs.iter().map(|file| file.host.as_str()).collect();
        require(separate(&guests) && separate(&hosts), || {
            format!("job {name}: two of its files have the same or overlapping paths")
        })
    }
}

/// Every job's files, and that no artifact meets another file of the pipeline.
fn check_files(jobs: &[FileJob]) -> Result<()> {
    for job in jobs {
        job.check_files()?;
    }
    let mut placed: Vec<&str> = Vec::new();
    for job in jobs {
        for file in job.artifacts.iter().flatten() {
            require(
                placed.iter().all(|other| !overlap(other, &file.host)),
                || {
                    format!(
                        "job {}: an artifact overlaps another artifact of this pipeline",
                        job.name
                    )
                },
            )?;
            placed.push(&file.host);
        }
    }
    for job in jobs {
        let mut inputs = job.inputs.iter().flatten();
        require(
            inputs.all(|file| placed.iter().all(|other| !overlap(other, &file.host))),
            || {
                format!(
                    "job {}: an input overlaps an artifact of this pipeline",
                    job.name
                )
            },
        )?;
    }
    Ok(())
}

/// A job whose needs and targets are positions in its [`Pipeline`].
pub(super) struct Job {
    pub(super) name: String,
    pub(super) needs: Vec<usize>,
    /// In the order of preference.
    pub(super) targets: Vec<usize>,
    pub(super) work: Work,
    pub(super) timeout_s: u32,
    /// Copied into the VM before the script. Only a script has any.
    pub(super) inputs: Vec<FileCopy>,
    /// Copied out of the VM after the script succeeded.
    pub(super) artifacts: Vec<FileCopy>,
    /// One more than the highest stage it needs, from 1.
    pub(super) stage: usize,
}

pub(super) struct Pipeline {
    pub(super) max_parallel: usize,
    pub(super) targets: Vec<Target>,
    pub(super) jobs: Vec<Job>,
}

impl Pipeline {
    pub(super) fn parse(bytes: &[u8]) -> Result<Self> {
        // serde would silently take the last of two equal keys.
        crate::local::check_json(bytes)
            .map_err(|_| Refusal("not JSON, nested too deeply, or a key is there twice".into()))?;
        let file: File = serde_json::from_slice(bytes).map_err(|error| {
            // serde's own text can repeat a value from the file.
            Refusal(format!(
                "a field is missing, unknown or of the wrong type at line {}, column {}",
                error.line(),
                error.column()
            ))
        })?;
        Self::check(file)
    }

    fn check(file: File) -> Result<Self> {
        require(file.version == VERSION, || {
            format!("version must be {VERSION}")
        })?;
        require((1..=MAX_PARALLEL).contains(&file.max_parallel), || {
            format!("max_parallel must be 1 to {MAX_PARALLEL}")
        })?;
        require((1..=MAX_TARGETS).contains(&file.targets.len()), || {
            format!("there must be 1 to {MAX_TARGETS} targets")
        })?;
        require((1..=MAX_JOBS).contains(&file.jobs.len()), || {
            format!("there must be 1 to {MAX_JOBS} jobs")
        })?;
        let target_names: Vec<_> = file.targets.iter().map(|t| t.name.as_str()).collect();
        let job_names: Vec<_> = file.jobs.iter().map(|j| j.name.as_str()).collect();
        unique_names("target", &target_names)?;
        unique_names("job", &job_names)?;
        for target in &file.targets {
            target.check()?;
        }
        let mut links = Vec::with_capacity(file.jobs.len());
        for job in &file.jobs {
            let name = &job.name;
            require(!job.targets.is_empty(), || {
                format!("job {name} has no target")
            })?;
            let needs = positions(name, "needs", &job.needs, &job_names)?;
            let targets = positions(name, "targets", &job.targets, &target_names)?;
            for target in &targets {
                file.targets[*target].accepts(name, &job.run, job.timeout_s)?;
            }
            links.push((needs, targets));
        }
        check_files(&file.jobs)?;
        let stages =
            stages(&links).ok_or_else(|| Refusal("the needs of the jobs form a circle".into()))?;
        let jobs = file
            .jobs
            .into_iter()
            .zip(links)
            .zip(stages)
            .map(|((job, (needs, targets)), stage)| Job {
                name: job.name,
                needs,
                targets,
                work: job.run,
                timeout_s: job.timeout_s,
                inputs: job.inputs.unwrap_or_default(),
                artifacts: job.artifacts.unwrap_or_default(),
                stage,
            })
            .collect();
        Ok(Self {
            max_parallel: file.max_parallel,
            targets: file.targets,
            jobs,
        })
    }
}

fn unique_names(kind: &str, names: &[&str]) -> Result<()> {
    let mut seen = BTreeSet::new();
    for name in names {
        require(
            (1..=MAX_NAME).contains(&name.len())
                && name
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"-_".contains(&c)),
            || format!("a {kind} name must be 1 to {MAX_NAME} of a-z, 0-9, - and _"),
        )?;
        require(seen.insert(name), || {
            format!("{kind} {name} is there twice")
        })?;
    }
    Ok(())
}

/// The positions in `known` of the names that `job` lists in `field`.
fn positions(job: &str, field: &str, names: &[String], known: &[&str]) -> Result<Vec<usize>> {
    let mut found = Vec::with_capacity(names.len());
    for name in names {
        let position = known
            .iter()
            .position(|known| known == name)
            .ok_or_else(|| Refusal(format!("job {job}: {field} has a name that does not exist")))?;
        require(!found.contains(&position), || {
            format!("job {job}: {field} has {name} twice")
        })?;
        found.push(position);
    }
    Ok(found)
}

/// `None` when some jobs need each other.
fn stages(links: &[(Vec<usize>, Vec<usize>)]) -> Option<Vec<usize>> {
    let mut stages: Vec<Option<usize>> = vec![None; links.len()];
    // Each round settles at least one more job, unless the rest is a circle.
    for _ in links {
        for (job, (needs, _)) in links.iter().enumerate() {
            stages[job] = needs.iter().try_fold(1, |highest: usize, need| {
                stages[*need].map(|stage| highest.max(stage + 1))
            });
        }
    }
    stages.into_iter().collect()
}
