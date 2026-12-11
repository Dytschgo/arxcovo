# ADR 0080 · Linux installed cluster service boundary

The Linux standard-rights unit starts a root supervisor with
`CAP_SETUID CAP_SETGID CAP_CHOWN`. The dedicated cluster worker needs the
daemon-owned `0600` installation file and the `0700` cluster layout. The
worker can open those objects under its own identity.

The installed parent's S1 bounding set is `0x1c1`. Its ordinary cluster worker
inherits that bound after the creating context has dropped effective and permitted
SETPCAP. The separate build broker remains at `0xc1`.
[Amended by ADR 0101](0101-limited-root-service-handshake.md#strict-mask-predicates).

## Decision

The root supervisor resolves the fixed local `arxd-cluster` account and
checks the launch UID, GID, and intent. It walks only the ordinary service
roots with descriptor-relative, no-follow metadata lookups. For a workspace
behind a build-account directory that root cannot search, a short-lived
thread performs the same metadata walk with the configured build UID and
primary GID as its Linux filesystem IDs. The thread exits with those
credentials. The supervisor sends the ordinary paths and device and inode
identities of their existing components in a bounded startup frame on FD 3.

The worker clears supplementary groups and permanently changes its real,
effective, and saved UID and GID before exec. It authenticates the root parent
on the inherited control socket. The worker opens the private installation
and walks the protected namespace relative to pinned descriptors. It checks
role and intent, layout ownership and modes, and POSIX ACLs. It compares both
path containment and device and inode aliases with the ordinary observations.
A shared ancestor must refer to the same object in both walks. The owner
keeps the installed layout and ordinary roots fixed during startup.

This replaces ADR 0047's parent read and digest handoff for installed
activation. The worker still stamps the private bytes and pinned identities
for its later private-policy checks. Cluster readiness, ordinary drain,
and cluster close use the existing supervised lifecycle. The original
systemd unit and capability set suffice.

The owner `service configure` checks the same static file and layout rules
with its administrative credentials before writing the service setting.
A worker-side configuration refusal fails startup before the service
reports ready. The owner command enables boot before starting the unit.
After a failed start, `service stop` disables boot and the owner can correct
or remove the cluster setting. Foreground activation keeps its current
identity and listener rules.

## Verification

The Linux tests exercise the worker handoff, disjointness across private
and ordinary paths, malformed frames, and configuration refusal before
activation. Service artifact checks pin the systemd capability set.
Installed cluster onboarding is **unverified on real hardware**.
