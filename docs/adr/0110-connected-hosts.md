# 0110. Connected hosts under the current login

Owner direction, 2026-12-27. Windows, Linux and macOS machines should
take trusted builds and host private services managed by agents.

## Decision

`arxd host` installs a separate foreground profile in a new private
directory. The same binary works as controller and worker. Local clients
use the authenticated pipe or socket and MCP framing already used by
[the scheduler](0106-ci-scheduler.md). There is no network listener until
the owner chooses a private address. A worker issues a one-use, 15-minute
invitation. TLS 1.3 authenticates both sides using that worker's CA.
Successful pairing binds a new controller certificate to the grant. The
worker checks it for every request, including after reading the message.
Revoking a controller closes admission. Work already accepted can finish.

The worker owns all recipes. A peer gets only the builds and services
shared with its alias. The protocol carries names, a service action or a
build deadline. It cannot submit programs, files, environments, other
targets or agent credentials. Local and remote builds use the same single
slot. Only a confirmed exit and cleanup can count as success. Uncertain
work is never retried. The optional static service has only the four
existing status, start, stop and health operations.

This profile is for trusted local software. It shares the eligible
owner's file access and cannot safely run untrusted repositories. A Windows
Job or Unix process group supervises ordinary child processes. Unix
programs must stay in their group and tolerate abrupt stops. No workload
may assume a sandbox or guaranteed cleanup after a host crash.

## Scope

This is direct pairing between a controller and individual workers.
It grants no [cluster membership](0049-target-authorized-build.md),
replicated state, installed service authority, generic remote command,
public listener or [GitHub runner](0109-actions-runner.md). The
[installed executor requirements](0094-installing-owner-execution-accounts.md)
and VM isolation rules still apply to their respective paths. The local
host catalog lets us use Mac hardware and warm caches today while keeping
the privileged installers and cluster independent.
