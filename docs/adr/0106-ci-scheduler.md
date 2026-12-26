# 0106: Build scheduler as a client

Status: owner-directed, 2026-12-26. Extended for VM files on 2026-12-27.

The owner wants builds to run in parallel on their own hosts and VMs. Arxcovo
schedules them first; GitHub Actions comes later.

## Decision

`arxd ci plan|run --config FILE` is a foreground command that acts as an ordinary
client of daemons that already run. It adds no listener, service, store, tool or
authority. Each target names an installed client file, and the scheduler goes
through the same bridge as `arxd mcp-stdio`: private file checks, kernel peer
identity, then the credential. `local::bridge` therefore takes any byte streams
inside the crate; for the command itself nothing changed.

- **Hosts** use `run_command`. A remote Linux host needs its node to be listed by
  `discover_build_targets`, and the request always names the node and workspace
  (ADR 0049). There is no way back to the local host.
- **VMs** use simple VM mode (ADR 0105). Each job creates one offline VM, runs
  without root, and deletes exactly the ID that its own create call returned.
- **The pipeline file** is private to the owner and declarative. It has no shell
  for hosts, no variables and no includes, and is checked completely before the
  first connection. It is not read from a repository, because whoever writes it
  chooses commands that run as the owner.

## Outcomes

A job is sent at most once. An answer counts only for what it proves:

- `refused` needs proof that nothing started: no session, an invalid-arguments
  answer, an audited refusal, or an error that daemons give only before a start.
- A lost, late or unclear answer is `unknown`. It is never retried or moved,
  because the first command may still run. Its host then gets no more work in
  this run.
- Deleting a VM is the one repeated call, since repeating it for the same ID is
  harmless. If the create answer is lost, the VM is reported as unconfirmed and
  not looked for: status shows the daemon's current VM, which can be another
  caller's. Its lifetime ends it.

## Not chosen

- A scheduler inside the daemon would give a service new authority and state.
- The MCP library's client half would be a new production feature for a few
  request shapes. A small bounded client is enough.
- Falling back to another target after a failure hides which computer did what,
  and can run a job twice.

## VM files

A build can use explicit file lists on temporary VMs through the existing
simple-mode transfer directory. The daemon checks the paths and content. The
scheduler checks each receipt, never overwrites a host file and removes the VM
after any copy failure. It has no file access on behalf of the target. Keeping
each input separate from every output prevents racing a producer or reusing a
stale artifact from an earlier run.

## Left out

Console output, artifact storage, triggers, history and GitHub Actions are
outside this command.
