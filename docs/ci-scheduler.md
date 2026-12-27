# Run a pipeline on your own hosts and VMs

`arxd ci` reads one private file, works out which jobs can run together, and
sends each job to one of your own computers or to a fresh temporary VM. It is a
client of `arxd` daemons that already run. It opens no listener and changes no
daemon. The reasons are in
[ADR 0106](adr/0106-ci-scheduler.md).

On Windows, the foreground daemon compiled TypeScript and ran a dependent
test over a named pipe. On Linux KVM, a temporary VM built and ran a Python
program offline. On both platforms, the scheduler skipped jobs that depended
on a failed job. Interrupting a Linux VM run removed the VM.

On Windows, the scheduler ran TypeScript on the host alongside Python in
an offline WHPX guest, returned the guest's bytecode and ran a dependent
check. A separate [connected-host run](#use-connected-hosts) sent named
builds from one Windows controller to Windows, macOS and Linux. Forwarding
granted commands between enrolled cluster nodes is a separate path and
remains **unverified on real hardware**.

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

## Use connected hosts

After [pairing workers](connected-hosts.md), a single pipeline can send
builds from any controller to Windows, macOS and Linux. Every target
uses the **controller's** private client file. The target alias is the one
you chose with `host connect`, or `local` for the controller itself.

```json
{
  "version": 1,
  "max_parallel": 3,
  "targets": [
    {"name": "desktop", "client_config": "/private/host/client.json",
     "runs_on": {"connected_host": "local"}},
    {"name": "apple", "client_config": "/private/host/client.json",
     "runs_on": {"connected_host": "mini"}},
    {"name": "server", "client_config": "/private/host/client.json",
     "runs_on": {"connected_host": "linux"}}
  ],
  "jobs": [
    {"name": "windows", "targets": ["desktop"], "timeout_s": 600,
     "run": {"build": "unit"}},
    {"name": "mac", "targets": ["apple"], "timeout_s": 600,
     "run": {"build": "unit"}},
    {"name": "linux", "targets": ["server"], "timeout_s": 600,
     "run": {"build": "unit"}},
    {"name": "package", "targets": ["desktop"], "timeout_s": 600,
     "needs": ["windows", "mac", "linux"], "run": {"build": "package"}}
  ]
}
```

Use your own absolute client path on the controller, including escaped
backslashes on Windows. Configure `unit` on each worker and `package` on
the local host first. The scheduler sends a name and timeout only. Each
worker controls its own executable, arguments, checkout and cache.
Stage the same trusted revision on all machines yourself. This does not
copy a repository, register a GitHub runner or replace required CI checks.

The three tests can overlap. Two labels for the same host alias share one
slot. A worker also refuses a second simultaneous build. A lost reply
holds that target for the rest of the run. Nothing is resubmitted.

To measure a pipeline, keep the revision, tasks, dependencies and caches
the same. Run once with `max_parallel` set to `1`, twice with it set to
`3`, then once more at `1`. Compare the two averages of `duration_ms`.
Use each job's `started_ms` and `duration_ms` to check for overlap.
Adding job times double-counts work that ran at the same time. Record
which machines already had build outputs and which actually recompiled.

## Build on two Linux hosts

This example submits from an enrolled Linux computer. Both targets use
the submitting computer's client file with the `delegated` profile. Node 2
checks the project while node 3 runs its library tests. Only if both jobs
succeed does node 2 build it.

```json
{
  "version": 1,
  "max_parallel": 2,
  "targets": [
    {"name": "builder", "client_config": "/home/example/private/delegated.json",
     "runs_on": {"remote_host": {"node": 2, "workspace": "project"}}},
    {"name": "tester", "client_config": "/home/example/private/delegated.json",
     "runs_on": {"remote_host": {"node": 3, "workspace": "project"}}}
  ],
  "jobs": [
    {"name": "check", "targets": ["builder"], "timeout_s": 600,
     "run": {"command": {"tool": "cargo", "args": ["check", "--quiet", "--locked", "--offline"]}}},
    {"name": "test", "targets": ["tester"], "timeout_s": 600,
     "run": {"command": {"tool": "cargo", "args": ["test", "--quiet", "--locked", "--offline", "--lib"]}}},
    {"name": "build", "needs": ["check", "test"], "targets": ["builder"], "timeout_s": 1200,
     "run": {"command": {"tool": "cargo", "args": ["build", "--quiet", "--locked", "--offline"]}}}
  ]
}
```

Save the file privately and check the order with `arxd ci plan --config FILE`.
The planner works offline. For an actual run, replace the client path and
node numbers with yours. Give each node an authorized `project` workspace
with the same checkout and the dependencies already cached. The scheduler
does not synchronize checkouts. Each [target grant](adr/0049-target-authorized-build.md)
must allow that exact workspace, command, arguments, time limit and the
default output limit of 4096 bytes. Only `run` checks discovery and grants.

## Fields

| Field | Meaning |
|---|---|
| `max_parallel` | Jobs at the same time, 1 to 7. Default 2. |
| `targets[].client_config` | The client file that `arxd mcp-stdio` would use. |
| `targets[].runs_on` | `"local_host"`, `{"connected_host":"alias"}`, `{"remote_host": {"node", "workspace"}}` or `{"simple_vm": {"vcpus", "memory_mib", "image"}}`. |
| `run.build` | An owner-defined name on a connected host. No additional arguments. |
| `jobs[].needs` | Jobs that must succeed first. |
| `jobs[].targets` | Where it may run, in order of preference. |
| `jobs[].timeout_s` | Default 60. At most 3600 on a host and 1800 in a VM. |
| `run.command` | `tool`, `args`, `cwd` and `output_bytes` (default 4096). Hosts only. |
| `run.script` | A `/bin/sh` script of at most 4096 bytes. VMs only. |
| `jobs[].inputs`, `jobs[].artifacts` | [Files](#files-for-a-vm-job) as `{"host", "guest"}`, copied before and after the script. VMs only. |

At most 16 targets and 64 jobs. Names are 1 to 48 of a-z, 0-9, `-` and `_`. An
unknown or repeated field, a repeated name, an unknown reference or a circle of
needs refuses the whole file before anything runs.

A command names an approved tool (`cargo`, `rustc`, `rustup`, `git`, `python3`,
`python`, `node`, `qemu-system-x86_64`, `qemu-img`) and its arguments. There is
no shell on a host. On a remote host there is no `cwd`, `output_bytes` is at most
4096, and the target's grant must allow exactly this workspace, tool, arguments,
`timeout_s` and `output_bytes`.

## Files for a VM job

A VM job can name files to copy in before its script and files to copy out
after it. Without these lists nothing is copied. This needs a simple-mode daemon
whose private configuration sets `simple_vm_mode.transfer_dir`
([ADR 0105](adr/0105-simple-vm-mode.md)). Every `host` path is relative to that
directory, which only you can use. The scheduler does not read or write these
files itself; it asks the daemon.

This job compiles a small Python program without internet and brings the result
back. Put this in `src/hello.py` in the transfer directory:

```python
print("hello from the VM")
```

```json
{
  "version": 1,
  "targets": [
    {"name": "vm", "client_config": "D:\\ArxcovoPrivate\\simple-vm-client.json",
     "runs_on": {"simple_vm": {}}}
  ],
  "jobs": [
    {"name": "compile", "targets": ["vm"], "timeout_s": 120,
     "inputs": [{"host": "src/hello.py", "guest": "/tmp/hello.py"}],
     "run": {"script": "set -eu\npython3 -I -B -c 'import py_compile; py_compile.compile(\"/tmp/hello.py\", cfile=\"/tmp/hello.pyc\", doraise=True)'\ntest \"$(python3 -I -B /tmp/hello.pyc)\" = \"hello from the VM\""},
     "artifacts": [{"host": "out/hello.pyc", "guest": "/tmp/hello.pyc"}]}
  ]
}
```

Save it as a private file and run
`arxd ci run --config D:\ArxcovoPrivate\compile.json`. Afterwards
`out/hello.pyc` is in the transfer directory. The image must have `python3`.
A `.pyc` file runs only with the Python version that made it.

- **Limits.** At most 8 inputs and 8 artifacts per job, each one regular file of
  at most 64 MiB. Directories and wildcards are not copied; to move a tree,
  pack it into one file and unpack it in the script.
- **Paths.** Names have 1 to 64 of A-Z, a-z, 0-9, `.`, `-` and `_`. They do not
  start with `.` or `-`, end with `.`, or name a Windows device such as `nul`. A
  relative path has at most 240 bytes. Guest paths are below `/tmp/`, and an input
  is directly in it. Files arrive with mode 0644, owned by `nobody`; start a
  copied script with `sh /tmp/NAME`.
- **No overlaps.** Two files of a job never have the same path, and an artifact's
  host path never meets another artifact or an input of the whole pipeline. Upper
  and lower case count as the same. So a job cannot take the artifact of another
  job of the same file as its input.
- **Nothing is overwritten.** An artifact whose host file exists is refused, but
  only after the script has run. Move old results away before you run again.
- **Artifacts come only from a script that ended with 0.** They are copied one
  after another. When one fails, the earlier ones stay in the transfer
  directory.
- **One attempt.** The answer to each copy must name the same path, a size within
  the limit and a SHA-256. Anything else ends the job, and its VM is removed. The
  daemon and the guest compare the size and the digest of the content. The
  scheduler does not know the file, so it checks only that the answer is complete.
- An artifact is data from a VM. Look at it before you run it on a host.

A host job with `inputs` or `artifacts`, even empty, refuses the whole file.
The example passed on Linux KVM. A separate job returned three artifacts
including a 64 MiB file with the same digest as its input. Interrupting either
copy direction removed the VM and left no partial file. On Windows WHPX,
a scheduled job returned one 158-byte Python bytecode file to the host.
Large files and interrupted copies on Windows remain
**unverified on real hardware**.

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
| `failed` | The target confirmed another end, or the VM or its inputs never got ready. |
| `refused` | The work never started. |
| `unknown` | It may have run, or may still run. Look before you run it again. |
| `skipped` | It was not run: `dependency`, `target_unavailable` or `interrupted`. |

With the reason `copy_in` an input was not confirmed and the script never ran.
With `copy_out` the script passed, so `exit_code` is 0, but an artifact is
missing (`failed`) or may be there (`unknown`). Look in the transfer directory
before you run it again.

`vm_cleanup` is `removed` or `unconfirmed`. Unconfirmed cleanup fails the
pipeline and skips dependent jobs on every target, even if the script passed.
Check `simple_vm_status` on that daemon.

Exit status: 0 when every job succeeded and every VM was removed, 1 otherwise, 2
for wrong arguments, 3 for a refused file.

Ctrl-C (or SIGTERM on Linux and macOS) starts no new job, reports running host
commands as `unknown`, and still removes this run's VM. That can take a few
minutes when the daemon does not answer.

## Limits of this version

- A VM starts from its image and is offline. Its image and the listed inputs must
  have everything that the script needs, such as compilers and dependencies.
- Command output is not shown. Read the daemon's activity, or run the command
  again yourself.
- The Windows foreground daemon stops a command whose output passes
  `output_bytes`, at most 8192. Such a job is `failed` with `output_limit`; use a
  quiet flag.
- An interrupted run does not stop a host command that already started. Its own
  `timeout_s` ends it.
- If `arxd ci` itself is killed, its VM stays until its lifetime ends: the
  script's limit plus nine minutes, and 70 seconds for each listed file.
- An `unknown` forwarded build is not looked up again. Use
  `delegated_build_status`.
- Two target names are recognised as the same computer only as described above. A
  remote node that is really this computer is not.
- This command has no trigger, history, artifact store or credentials for a
  forge. [GitHub Actions runners](actions-runners.md) use a separate command.
