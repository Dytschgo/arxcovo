# 0109. One GitHub Actions job per temporary VM

Owner-directed on 2026-12-26, after [Arxcovo's scheduler](0106-ci-scheduler.md).

## Decision

A foreground controller looks for one job in a private organization repository.
The owner pins the repository, actors, protected branch, workflow content and
restricted runner group. Each attempt needs a unique routing label. The
controller records the claim before boot and checks eligibility again before
asking GitHub for a just-in-time registration. It never retries an uncertain
registration. A crash or unconfirmed cleanup blocks the next invocation.

An ordinary-login `arxd actions-vm` worker owns a separate
[temporary VM](0105-simple-vm-mode.md) and its state lock. It starts no
listener and offers no MCP tool. A live job requires explicit egress through
the existing public web proxy and a pinned runner. Use a verified upstream
archive inside stock Ubuntu or an owner-prepared image. The archive uses the
guest file protocol in bounded parts. Both the host and the guest verify it,
and only the guest unpacks it. The controller keeps
the GitHub App key and installation token. Only the single-use registration
crosses the worker pipe and private guest port. An unprivileged guest process
reads it once from temporary memory-backed storage. The VM is removed before
the worker can report success. Offline probes require no GitHub account.

## Consequences

GitHub schedules by label. It cannot bind a runner to a job ID. A workflow
change or a competing job after admission is still a risk, so only trusted
workflows qualify. This public repository, forks and pull requests cannot
request a runner. A controller can serve one job at a time. It never runs a
workflow on a host executor. See the [setup and recovery guide](../actions-runners.md).
