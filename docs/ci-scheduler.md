# Run a pipeline on your own hosts and VMs

`arxd ci` reads one private file, works out which jobs can run together, and
sends each job to one of your own computers or to a fresh temporary VM. It is a
client of `arxd` daemons that already run. It opens no listener and changes no
daemon. The reasons are in
[ADR 0106](adr/0106-ci-scheduler.md).

The test suite uses fake daemons and a local daemon without an executor.
Real builds on hosts, forwarded builds and VM jobs are **unverified on real
hardware**.

```text
arxd ci plan --config FILE    check the file and show the order; contacts nothing
arxd ci run  --config FILE    run it once
```

`FILE` is an absolute path. The file and its directory must be readable only by
you, like a client configuration, and the file at most 16 KiB. Do not take it
from a repository that others can change: it decides which commands run.

## Example

```json
{
  "version": 1,
  "max_parallel": 3,
  "targets": [
    {"name": "pc", "client_config": "D:\\ArxcovoPrivate\\pc-client.json",
     "runs_on": "local_host"},
    {"name": "vm", "client_config": "D:\\ArxcovoPrivate\\simple-vm-client.json",
     "runs_on": {"simple_vm": {"vcpus": 2, "memory_mib": 2048}}}
  ],
  "jobs": [
    {"name": "fmt", "targets": ["pc"], "timeout_s": 300,
     "run": {"command": {"tool": "cargo", "args": ["fmt", "--check"]}}},
    {"name": "check", "needs": ["fmt"], "targets": ["pc"], "timeout_s": 1800,
     "run": {"command": {"tool": "cargo", "args": ["check", "--quiet", "--locked"]}}},
    {"name": "guest-smoke", "targets": ["vm"], "timeout_s": 120,
     "run": {"script": "set -eu\nuname -a\ntest \"$(id -u)\" -ne 0"}}
  ]
}
```

`fmt` and `guest-smoke` start together; `check` follows `fmt`.

On an enrolled Linux host whose client file has the `delegated` profile, another
Linux host is a target like this:

```json
{"name": "builder", "client_config": "/home/owner/.config/arx/client.json",
 "runs_on": {"remote_host": {"node": 2, "workspace": "arxcovo"}}}
```

## Fields

| Field | Meaning |
|---|---|
| `max_parallel` | Jobs at the same time, 1 to 7. Default 2. |
| `targets[].client_config` | The client file that `arxd mcp-stdio` would use. |
| `targets[].runs_on` | `"local_host"`, `{"remote_host": {"node", "workspace"}}` or `{"simple_vm": {"vcpus", "memory_mib", "image"}}`. |
| `jobs[].needs` | Jobs that must succeed first. |
| `jobs[].targets` | Where it may run, in order of preference. |
| `jobs[].timeout_s` | Default 60. At most 3600 on a host and 1800 in a VM. |
| `run.command` | `tool`, `args`, `cwd` and `output_bytes` (default 4096). Hosts only. |
| `run.script` | A `/bin/sh` script of at most 4096 bytes. VMs only. |

At most 16 targets and 64 jobs. Names are 1 to 48 of a-z, 0-9, `-` and `_`. An
unknown or repeated field, a repeated name, an unknown reference or a circle of
needs refuses the whole file before anything runs.

A command names an approved tool (`cargo`, `rustc`, `rustup`, `git`, `python3`,
`python`, `node`, `qemu-system-x86_64`, `qemu-img`) and its arguments. There is
no shell on a host. On a remote host there is no `cwd`, `output_bytes` is at most
4096, and the target's grant must allow exactly this workspace, tool, arguments,
`timeout_s` and `output_bytes`.

## How jobs are placed

- A job takes the first of its targets that is free. This computer, each remote
  node, and the temporary VM of simple VM mode each do one job at a time, also
  when several targets name the same one.
- A job is sent once. It is never sent again and never moved to another target.
  A remote job whose node is not offered is refused; it does not run here instead.
- After an `unknown` end on a host, or a VM that was not confirmed removed, that
  target gets no more work in this run.
- A VM job creates its own VM without internet, runs its script as `nobody`, and
  deletes that VM by its ID whatever the result. It never touches a VM that it
  did not create, nor the static VM. If another temporary VM is there, the job is
  refused.

## Result

`run` prints a JSON summary with names from your file, fixed words and numbers.
Output, arguments, paths, addresses and IDs are never in it.

| `outcome` | Meaning |
|---|---|
| `succeeded` | The target confirmed success. |
| `failed` | The target confirmed another end, or the VM never got ready. |
| `refused` | The work never started. |
| `unknown` | It may have run, or may still run. Look before you run it again. |
| `skipped` | It was not run: `dependency`, `target_unavailable` or `interrupted`. |

`vm_cleanup` is `removed` or `unconfirmed`. Unconfirmed cleanup fails the
pipeline and skips dependent jobs on every target, even if the script passed.
Check `simple_vm_status` on that daemon.

Exit status: 0 when every job succeeded and every VM was removed, 1 otherwise, 2
for wrong arguments, 3 for a refused file.

Ctrl-C (or SIGTERM on Linux and macOS) starts no new job, reports running host
commands as `unknown`, and still removes this run's VM. That can take a few
minutes when the daemon does not answer.

## Limits of this version

- A VM starts from its image. No source code is copied in, and it is offline, so
  VM jobs suit self-contained checks and images that already have what they need.
- Command output is not shown. Read the daemon's activity, or run the command
  again yourself.
- The Windows foreground daemon stops a command whose output passes
  `output_bytes`, at most 8192. Such a job is `failed` with `output_limit`; use a
  quiet flag.
- An interrupted run does not stop a host command that already started. Its own
  `timeout_s` ends it.
- If `arxd ci` itself is killed, its VM stays until its lifetime ends: the
  script's limit plus nine minutes.
- An `unknown` forwarded build is not looked up again. Use
  `delegated_build_status`.
- Two target names are recognised as the same computer only as described above. A
  remote node that is really this computer is not.
- There is no trigger, history, artifact, secret or GitHub Actions connection.
