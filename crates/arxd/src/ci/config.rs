//! The owner-private pipeline file. All of it is checked before any target is
//! contacted. A refusal names a job or target only after that name was checked,
//! and never repeats another value from the file.
use crate::development::Request;
use serde::Deserialize;
use std::{collections::BTreeSet, fmt, num::NonZeroU64, path::PathBuf};

const VERSION: u32 = 1;
/// Below the eight connections that one daemon's local listener accepts.
const MAX_PARALLEL: usize = 7;
const MAX_TARGETS: usize = 16;
const MAX_JOBS: usize = 64;
const MAX_NAME: usize = 48;
/// What a delegated build accepts for its arguments and for its output.
const MAX_REMOTE_BYTES: usize = 4096;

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
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Resource {
    ThisHost,
    Node(NonZeroU64),
    /// Simple VM mode allows one throwaway VM per computer.
    LocalVm,
}

impl Target {
    pub(super) fn resource(&self) -> Resource {
        match &self.runs_on {
            RunsOn::LocalHost => Resource::ThisHost,
            RunsOn::RemoteHost(remote) => Resource::Node(remote.node),
            RunsOn::SimpleVm(_) => Resource::LocalVm,
        }
    }

    pub(super) fn kind(&self) -> &'static str {
        match self.runs_on {
            RunsOn::LocalHost => "local_host",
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

/// A job whose needs and targets are positions in its [`Pipeline`].
pub(super) struct Job {
    pub(super) name: String,
    pub(super) needs: Vec<usize>,
    /// In the order of preference.
    pub(super) targets: Vec<usize>,
    pub(super) work: Work,
    pub(super) timeout_s: u32,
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
