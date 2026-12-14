# Onboarding the Mac mini and the Linux host (owner runbook)

Status: 2026-11-28 baseline, updated for [ADR 0094](adr/0094-installing-owner-execution-accounts.md). Use the installing owner's eligible account for setup; no separate standalone build account is required. Existing dedicated configurations remain compatible and are not converted automatically. The runbook was written against main `4eb24e29` plus the
launchd parser and the Linux cluster owner commands (`service cluster-config`
and the `service configure` cluster options). The pre-onboarding checklist
below was checked against main `a6e7205c`, which includes ADR 0080. It covers
the two hosts arriving around 2026-12-01: an Apple Silicon **Mac mini (macOS)**
and an **x86_64 Linux host (Ubuntu or Debian with systemd 254 or newer)**.
Every command was checked against the source named next to it. None of them
has been run on either machine yet: real Mac mini and Linux host onboarding
is **unverified on real hardware**. Record each real result in docs/PROGRESS.md.

Steps marked **(admin)** need `sudo`; run them from the installing owner's
eligible login. Linux owner-profile setup uses the existing non-root login. The
installed Linux owner executor remains unavailable (`owner_session_absent`) until
its authenticated backend is wired and reviewed. Linux owners may belong to `wheel`
or `sudo`; future qualification must verify effective child `NoNewPrivileges` and
that workload-side `sudo` and set-ID programs cannot elevate. Historical account-check
rows below do not require a separate standalone build account; `arxcovo` remains
only where a cluster-private role is explicitly named. Existing dedicated
configurations remain compatible and do not migrate or fall back automatically.
See [ADR 0094](adr/0094-installing-owner-execution-accounts.md). Everything else
runs as your normal login. Never paste a password, token, join envelope or client
file into chat, an issue, a command line or a log. Replace `<...>` placeholders with your own
local values; do not commit them.

## What works today and what does not

| Capability | Linux host | Mac mini | Source |
| --- | --- | --- | --- |
| Binary layout and `service install/start/stop/status/uninstall` | Implemented and unit tested | Implemented and unit tested; launchd absence pinned from hosted macOS evidence, loaded-job grammar synthetic | `service/owner_plan.rs`, `owner_unix.rs`, `owner_query.rs` |
| `service configure` and `client-config new` | Linux owner profile is configurable; execution reports `owner_session_absent` | macOS owner profile unsupported; fresh onboarding stops before configure/client config | `service/owner_cli.rs`, `config.rs`, ADR 0091/0094 |
| Local MCP (`arxd mcp-stdio`) to the installed service | Implemented | Implemented | `main.rs` |
| Agent commands in the owner profile (installed service) | Owner profile is configurable; execution remains unavailable with `owner_session_absent` until the authenticated owner backend is wired and reviewed | No reviewed owner executor is available | ADR 0091, ADR 0094, `service/executor.rs` |
| Cluster join (join code, cluster CA, mutual TLS, Raft) | Implemented in source for Linux; foreground and supervised worker; container-tested only | **Not available**: the cluster runtime is Linux-only, and macOS refuses a `cluster` service setting | `service/cluster_runtime.rs`, `cluster/consensus/bound_start.rs`, `service/config.rs` |
| Owner CLI that writes the cluster installation file and the service `cluster` setting | Supports foreground and installed systemd activation with standard rights (Linux step 6d). Installed onboarding is **unverified on real hardware** | Refused (`cluster-config-unsupported`, `service-config`) | `service/cluster_install.rs`, `cluster_runtime/install.rs`, `config.rs` |
| Test VMs (QEMU/KVM on Linux, HVF on Mac) | M4 is Windows/WHPX first; Linux KVM path unverified | QEMU HVF and Apple Virtualization.framework guests: post-v1 | KICKOFF, ROADMAP |
| Installed boot behaviour, real launchd/systemd output on these machines | **unverified on real hardware** | **unverified on real hardware** | ADR 0014 |

Linux owner-profile configuration and lifecycle can be inspected, but command
execution remains unavailable (`owner_session_absent`) until its backend is wired
and qualified. A fresh Mac stops after an optional disabled service install: do
not start it or connect MCP without an owner profile. Windows owner-profile
execution follows the separate [G2 runbook](g2-acceptance.md) and remains
**unverified on real hardware** until that owner-present acceptance passes.

## Before you start (both machines)

Run the [pre-onboarding read-only checklist](#pre-onboarding-read-only-checklist)
before `service install`, `service configure`, `service cluster-config`, or
`service start`. It changes nothing on the host.

1. Download or build the `arxd` binary for the target from a reviewed main
   commit. Note the commit hash; you will record it with the result.
2. Use your own eligible installing-owner account for standalone service setup. Do not create a separate standalone build account. On Linux, `service configure --owner-account <your-login>` records the existing non-root owner profile under ADR 0091; agent execution remains unavailable with `owner_session_absent` until its backend is wired. No automatic conversion of a legacy dedicated configuration occurs. Cluster-private build roles later in this guide are distinct deployment roles and retain ADR 0046/0094 rules.
3. Check reachability between the new host and an existing host. Over Tailscale
   (if both machines are in your tailnet):

   ```sh
   tailscale status
   tailscale ping <other-host-name>
   ```

   Over the LAN, use `ping <other-host-lan-address>`. Cluster peer and
   enrollment ports come from the private cluster file (Linux step 6). After
   the founder is listening, an optional live check is
   `nc -vz <other-host-address> <port>`. That command opens a TCP connection,
   so it sits outside the read-only checklist below, and it passes only once
   something is listening. It has no `arxd` token. Do not open those ports to
   the internet. A cluster join needs both Linux hosts on one LAN subnet;
   Tailscale addresses cannot satisfy the join route check (Linux step 6c
   and checklist item 5).

## Pre-onboarding read-only checklist

The checklist preserves source-level checks for explicit legacy dedicated
configurations and cluster deployment roles. For current standalone setup, check
the installing owner's account; on Linux it must be the configured non-root owner
from ADR 0091. Do not infer executor availability from passing account checks.

Use this list on the Linux host and on the Mac mini before the owner commands
that enforce these rules. Rows naming `arxcovo` as a standalone build account are
legacy-configuration checks; do not create that account for standalone owner
execution. Rows for `arxd-cluster` and other cluster roles remain deployment-specific.
Account and directory rows apply once those objects
exist. The systemd unit and the launchd plist have one expectation before
`service install` and another after it. Every command is read-only. Rows
marked **(admin)** are privileged reads; they do not create, change, or
delete anything. Placeholders stay in `<angle-brackets>`. Never paste
passwords, tokens, client files, join envelopes, raw `launchctl print`
output, account UIDs, host names, or host addresses into chat, an issue, or
a log.

Each row has three parts: the command, the output on a prepared host, and the
exact `arxd` failure. Owner failures print `arxd: <token>` on stderr and exit
with the code in `service/owner_cli.rs`. Where the source has no token, the
row says so and names the function that was checked. A row that names
`service configure` or `service cluster-config` means the complete command in
Linux host step 5, Linux host step 6c or step 6d, or a retained legacy macOS
configure operation (fresh Mac owner configuration is unsupported). A
flag-less copy of either verb is a different failure: `owner_cli.rs` `parse`
and `parse_cluster_config` print `arxd: usage` (exit 2). Real output on these
two machines is **unverified on real hardware**.

### 1. Account, UID, shell, and admin or control-group rules

Linux lookup is `service/native_unix.rs` `account`. It reads the protected
local `/etc/passwd`, then requires NSS `getpwnam_r` to return the same UID
and GID. The UID must be at least 1000. This function has no special
exclusion for 65534. An empty shell, or a shell ending in `nologin` or
`false`, is a separate `Error::Identity`. Membership of GID 0, or of the
numeric GID of the group `sudo` or `wheel`, sets `administrative`
(`getgrouplist`, which includes the primary GID) and is also separate from
the UID floor. A missing `wheel` group is not administrative. The complete
command in Linux host step 6c maps that resolver error, and an
administrative `arxd-cluster` or build account, to `cluster-config-account`
(`service/cluster_runtime/install.rs` `resolve`). `cluster_install.rs`
`ids_valid` rejects a cluster UID or GID of `0` or `4294967295`
(`u32::MAX`). `Roles::qualify` in `service/cluster_owner.rs` requires four
distinct UIDs under that same rule, the operator in the control group, and
the agent and build accounts outside it. The control GID itself must not be
`0` or `4294967295`.

`config.rs` `from_request` resolves the build account, the client account,
and, only when the cluster options are present, `arxd-cluster`. It does not
resolve `arxd-operator`. An invalid operator UID or shell therefore has no
ordinary `service configure` token. Step 6c `resolve` does observe the
operator and prints `arxd: cluster-config-account` (exit 3).

macOS lookup is `service/native_macos.rs` `observe` and
`service/native_macos_policy.rs` `classify`. The record must be a local
OpenDirectory user (`AppleMetaNodeLocation` `/Local/Default`, no
`OriginalNodeName`), with a 36-character `GeneratedUID` that is not all
zeros, UID in the range 501 up to but not including 2147483647, and an
explicit rejection of UID 65534 (`classify`). That 65534 rejection is
macOS-only. The primary GID is other than 0, and the shell is exactly
`/bin/zsh`, `/bin/bash`, `/bin/sh`, `/bin/ksh`, `/bin/csh`, or `/bin/tcsh`.
`administrative` is
membership of the group at GID 80, which must be named `admin`.

#### Linux

Run the lookup for `arxcovo`, `arxd-cluster`, `arxd-operator`, and
`<your-login>`, except where a row names one account.

**Local passwd line, UID, and login shell.**

- Command: `getent -s files passwd <account>` and `getent passwd <account>`.
  When the files service is not available, use
  `grep -E '^<account>:' /etc/passwd` for the files line.
- Expected: the files line and the NSS `getent passwd` line each have seven
  colon-separated fields, and field 3 (UID) and field 4 (GID) are the same
  on both lines. Field 3 is at least 1000. Field 7 of the files line, which
  is the shell `account()` reads, is non-empty and does not end in `nologin`
  or `false`. `id <account>` shows that same UID. An empty files lookup
  beside an NSS line is an NSS-only account.
- If wrong for `<your-login>`, Linux host step 5 refuses the standalone owner
  identity with `arxd: service-identity` (exit 3). For cluster setup, step 6c
  (`service cluster-config`) reports `arxd: cluster-config-account` (exit 3)
  if it cannot resolve an eligible `arxcovo`, `arxd-cluster`, `arxd-operator`,
  or cluster MCP login. Once step 6c succeeds, step 6d configures the
  cluster service with the standard-rights build profile.

**Build account and `arxd-cluster` are outside `sudo`, `wheel`, and GID 0.**

- Command: `id -G arxcovo`, `id -G arxd-cluster`, and
  `getent group sudo wheel`
- Expected: neither `id -G` list contains `0`. When a `sudo` or `wheel` line
  exists, neither list contains that line's field 3. Ubuntu and Debian often
  have no `wheel` group; a missing `wheel` line is the prepared case
  (`getgrnam_r` treats a missing group as not administrative).
- If either `arxcovo` or `arxd-cluster` is administrative, step 6c reports
  `arxd: cluster-config-account` (exit 3). Correct the account and rerun
  step 6c before configuring the standard-rights cluster service with
  `--build-account arxcovo` in step 6d. Standalone step 5 checks the eligible
  installing owner, who may belong to `sudo` or `wheel` under the
  standard-rights owner profile.

**`arxd-cluster` primary GID matches the installation file.**

- Command, before the installation file exists: `id -g arxd-cluster`,
  `id -gn arxd-cluster`, and `getent group arxd-cluster`. After
  `/etc/arxcovo-cluster/cluster.json` exists, read only the stored number.
  The privileged command walks `/`, `etc`, `arxcovo-cluster`, and
  `cluster.json` one component at a time, does not follow a symlink, reads
  at most 16385 bytes, and refuses a file larger than 16384 bytes, the same
  bound as `Settings::vetted_layout`. It prints one validated integer, or
  the fixed word `invalid-cluster-config`. It does not print the file.

  ```sh
  id -g arxd-cluster
  sudo python3 -I -B -c '
  import os, json, stat
  fd = None
  try:
      fd = os.open("/", os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
      for name, last in (("etc", False), ("arxcovo-cluster", False), ("cluster.json", True)):
          flags = os.O_RDONLY | os.O_NOFOLLOW | (os.O_NONBLOCK if last else os.O_DIRECTORY)
          nxt = os.open(name, flags, dir_fd=fd)
          os.close(fd)
          fd = nxt
      if not stat.S_ISREG(os.fstat(fd).st_mode):
          raise OSError
      data = os.read(fd, 16385)
      if len(data) > 16384:
          raise OSError
      v = json.loads(data)["daemon_gid"]
      if not (isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 0xFFFFFFFF):
          raise OSError
      print(v)
  except Exception:
      print("invalid-cluster-config")
  finally:
      if fd is not None:
          try:
              os.close(fd)
          except OSError:
              pass
  '
  ```
- Expected: step 6a uses `useradd --user-group`, so `id -gn` prints
  `arxd-cluster` and `id -g` equals field 3 of `getent group arxd-cluster`
  and field 4 of the files passwd line. That name is the runbook convention.
  Once the file exists, the privileged command prints one decimal integer
  and `id -g arxd-cluster` equals that integer. `invalid-cluster-config`
  means the probe refused the file. Do not compare that word with `id -g`.
  The service worker keeps this primary GID and clears supplementary groups
  (`cluster_runtime.rs` `Child::spawn`, ADR 0047).
- If wrong: primary GID 0 is administrative, so the complete step 6c command
  prints `arxd: cluster-config-account` (exit 3). A live primary GID that
  differs from the stored `daemon_gid` fails `Settings::installed`
  `launch_matches` (`self.daemon_gid == gid`). `Child::preflight` maps that
  refusal to exit code `Config`, and the complete step 6d configure command
  prints `arxd: service-config` (exit 3). `qualify_parent` compares the live
  account GID with the GID being written; those two match at that moment.
  The stored field is what rejects the later change. A non-admin primary
  group whose numeric GID still equals the stored `daemon_gid` is not
  rejected by group name. Private-directory GID is not required to equal
  the daemon primary GID (`vetted_layout` checks the daemon UID and mode
  `0700` only).

**`arxd-operator` holds the `arxd-control` GID; the build account and the agent do not.**

- Command: `getent group arxd-control`, `id -G arxd-operator`,
  `id -g arxd-operator`, `id -G arxcovo`, and `id -G <your-login>`
- Expected: field 3 of the group line is one decimal GID. That GID appears
  in `id -G arxd-operator`, including when `id -g arxd-operator` prints it
  as the primary GID. The same GID is absent from the `id -G` lines for
  `arxcovo` and `<your-login>`. Names after the last colon are supplementary
  members only, so a primary-group member can be absent from that list and
  still pass. `Roles::qualify` uses `getgrouplist`, which includes the
  primary GID. The operator may be an administrator. The agent account is
  the login that runs `mcp-stdio`; the check on it is this GID, not
  administrator membership (`resolve` allows an administrative agent).
- If wrong: the complete command in Linux host step 6c prints
  `arxd: cluster-config-account` (exit 3), from `Roles::qualify`. There is
  no ordinary `service configure` token for the operator.

**Four distinct UIDs.**

- Command: `id -u arxd-cluster`, `id -u arxd-operator`, `id -u <your-login>`,
  and `id -u arxcovo`
- Expected: four different decimal UIDs, each at least 1000, and none of
  them `0` or `4294967295`.
- If wrong: the complete command in Linux host step 6c prints
  `arxd: cluster-config-account` (exit 3), from `resolve`,
  `cluster_install.rs` `ids_valid`, and `Roles::qualify`.

**Build home is outside `/home`.**

- Command: `getent passwd arxcovo`
- Expected: field 6, the home directory, is outside `/home`. This guide uses
  `/var/lib/arxcovo-cluster-build`. The standard-rights drop-in sets `ProtectHome=yes`
  (`packaging/linux/50-arxcovo-standard-rights.conf`, ADR 0009), which hides
  `/home` from the service and from build children.
- If wrong: home placement under `/home` has no owner-CLI token. A build
  workspace that overlaps a Linux layout path, including the endpoint
  socket `/run/arxcovo/arxd.sock`, makes the complete step 5 command print
  `arxd: service-workspace` (exit 3). `config.rs` `validate_inventory`
  returns `Error::Workspace` when `layout.workspace_disjoint` fails, and
  that return happens before `execution_preflight`. The endpoint-parent
  check inside `workspace_disjoint` is macOS-only, so a workspace elsewhere
  under `/run/arxcovo` does not fail this rule only for using that
  directory. Item 2 states the separate installed-cluster check of
  `/run/arxcovo` itself.

**Effective sudo policy for the build account and `arxd-cluster`.**

- Command (admin, read-only): `sudo -l -U <account>`, once for `arxcovo`
  and once for `arxd-cluster`
- Expected: sudo reports that the account is not allowed to run sudo. That
  sentence is the prepared denial. A report that the account is unknown, or
  that sudo cannot read its policy, is a lookup error; correct the lookup
  before treating the account as prepared. Leave the output on the machine.
  Do not copy the host name or any privilege list.
- If wrong: `account()` reads the local passwd database and numeric group
  membership. It does not read sudoers, so there is no owner-CLI token for
  this policy. The GID check above is the token `arxd` does print.

#### Mac mini

Setup commands use the installing owner's eligible login. There is no reviewed
macOS owner executor in this release, so do not provision a separate build
account or treat service configuration/status as execution acceptance. The
account identity checks that follow are historical dedicated-config compatibility
checks only.

**UID, primary group, shell, generated UID, and local directory node.**

- Command: `id <account>` and
  `dscl . -read /Users/<account> UniqueID PrimaryGroupID GeneratedUID UserShell AppleMetaNodeLocation OriginalNodeName`
  for `arxcovo` and for `<your-login>`
- Expected: `UniqueID` is at least 501, below 2147483647, and not 65534.
  `PrimaryGroupID` is not 0. `GeneratedUID` is 36 characters, with hyphens
  at the UUID positions, and is not all zeros. `UserShell` is one
  of `/bin/zsh`, `/bin/bash`, `/bin/sh`, `/bin/ksh`, `/bin/csh`, or
  `/bin/tcsh`. `AppleMetaNodeLocation` is `/Local/Default`. There is no
  `OriginalNodeName` value. On a local account, `dscl` reports that the key
  is absent; that absence is the prepared record, and the other keys in the
  same read are still the record to compare. `id` shows the same UID.
  `classify` also refuses a name that starts with `_`, the name `root`, an
  empty name, and a name that contains a control character or `:`.
- If wrong: a retained legacy macOS configure operation prints
  `arxd: service-identity` (exit 3). The complete macOS cluster-config
  command prints `arxd: cluster-config-unsupported` (exit 7) before it
  observes any account. This host has no operator account, so an operator
  UID or shell is not a configure input here.

**Build user is outside the `admin` group (GID 80) and outside primary GID 0.**

- Command: `dscl . -read /Groups/admin PrimaryGroupID` and
  `dseditgroup -o checkmember -m arxcovo admin` and `id arxcovo`
- Expected: `PrimaryGroupID: 80`. `dseditgroup` reports that `arxcovo` is not
  a member of `admin`. `id arxcovo` omits `admin`, gid 80, `wheel`, and gid 0.
- If wrong: membership of `admin` on a retained legacy macOS configure operation
  (`--rights standard`) prints `arxd: service-rights` (exit 3). Primary GID
  0, or a GID 80 group that is not named `admin`, prints
  `arxd: service-identity` (exit 3). Supplementary `wheel` membership is a
  preparation rule; `native_macos.rs` does not query `wheel`.

**Build and client UIDs differ.**

- Command: `id -u arxcovo` and `id -u <your-login>`
- Expected: two different decimal UIDs, each at least 501, below 2147483647,
  and not 65534.
- If wrong: the retained legacy macOS configure command prints
  `arxd: service-identity` (exit 3). `validate_inventory` compares
  `w.client.identity` with `w.build_account.identity` on every platform,
  including macOS, and returns `Error::Identity` when they are equal. A
  missing account or a record `classify` refuses uses the same token.

**Effective sudo policy for `arxcovo`.**

- Command (admin, read-only): `sudo -l -U arxcovo`
- Expected: sudo reports that `arxcovo` is not allowed to run sudo. An
  unknown-account report or an unreadable-policy report is a lookup error,
  as on Linux. Do not copy the host name or any privilege list.
- If wrong: `native_macos.rs` decides `administrative` from the `admin`
  group only, so this policy has no separate owner-CLI token.

### 2. Directory modes, ownership, and POSIX ACL absence

GNU `stat -c '%a'` prints `755`, `700`, and `2710`. Those are the numeric
modes `0755`, `0700`, and `02710`.

#### Linux cluster layout

Two layers are easy to mix. Linux host step 6b is the runbook default:
`/etc/arxcovo-cluster` and `/var/lib/arxcovo-cluster` are `0755 root:root`,
the private directories are `0700 arxd-cluster:arxd-cluster`, and `control`
is `2710 arxd-cluster:arxd-control`. The token-producing checks are narrower.

`Settings::vetted_layout` in `service/cluster_runtime.rs` requires each
private directory, and the parent of the custody directory, to be owned by
the `arxd-cluster` UID with mode exactly `0700`. It does not check that
directory's group name or GID. The control directory must be owned by that
UID, with GID equal to the control-group GID, and mode exactly `02710`.
`install.rs` `qualify_parent` requires `/etc/arxcovo-cluster` to be a
directory owned by root and not group- or world-writable. Exact `0755` and
group `root` are the step 6b default; another root-owned mode that is not
group- or world-writable still passes. Ancestors must be directories owned
by root or `arxd-cluster` and not group- or world-writable unless they are
root-owned and sticky (`stable_ancestors`, `qualify_ancestor`).
`no_extended_acl` and `cluster_owner.rs` `no_acl` refuse
`system.posix_acl_access` and `system.posix_acl_default`. Opens use
`O_NOFOLLOW`, so a symlink fails the layout. A failure of these checks on
the complete command in Linux host step 6c prints
`arxd: cluster-config-layout` (exit 3). The same object-identity overlap
inside `Settings::installed` makes the complete step 6d configure command
print `arxd: service-config` (exit 3).

`/home` is the `ProtectHome=yes` rule from item 1. It is not a layout token.

The private directory `pki` is mode `0700` and owned by `arxd-cluster`, so
an unprivileged `stat`, `getfacl`, or `ls` cannot reach
`/var/lib/arxcovo-cluster/pki/custody` through that parent. The reads below
are marked **(admin)**.

**Runbook modes, read as root.**

- Command (admin): `sudo stat -c '%a %U:%G' /etc/arxcovo-cluster /var/lib/arxcovo-cluster /var/lib/arxcovo-cluster/workspace /var/lib/arxcovo-cluster/state /var/lib/arxcovo-cluster/credentials /var/lib/arxcovo-cluster/wrap /var/lib/arxcovo-cluster/history /var/lib/arxcovo-cluster/pki /var/lib/arxcovo-cluster/pki/custody /var/lib/arxcovo-cluster/control`
- Expected on the host step 6b prepares: `/etc/arxcovo-cluster` and
  `/var/lib/arxcovo-cluster` print `755 root:root`. The private directories,
  including `pki` and `pki/custody`, print `700 arxd-cluster:arxd-cluster`.
  `control` prints `2710 arxd-cluster:arxd-control`.
- If wrong: a private directory or the custody parent whose UID is not the
  daemon UID, or whose mode is not exactly `0700`, prints
  `arxd: cluster-config-layout` (exit 3) from the complete step 6c command.
  The same token covers a control directory whose UID, control GID, or mode
  `02710` does not match. A parent mode that is still root-owned and not
  group- or world-writable does not, by itself, print that token.

**`pki/custody` is invisible without privilege.**

- Command: `ls -ld /var/lib/arxcovo-cluster/pki/custody`, then the admin read
  `sudo ls -ld /var/lib/arxcovo-cluster/pki/custody`
- Expected: once `pki` exists as mode `0700`, the unprivileged `ls` prints
  `Permission denied`. That result does not prove the child's mode. The
  admin `ls` prints one directory line that starts with `d`, has no `+`
  after the mode, and has no `->`.
- If wrong: `No such file or directory` from the admin `ls` means the
  directory is absent. A line that starts with `l`, contains `->`, or has a
  `+` is a symlink or a POSIX ACL. Either failure prints
  `arxd: cluster-config-layout` (exit 3) from the complete step 6c command.

**Ancestor chain.**

- Command (admin): `sudo ls -ld / /var /var/lib /var/lib/arxcovo-cluster /var/lib/arxcovo-cluster/pki /var/lib/arxcovo-cluster/pki/custody /etc /etc/arxcovo-cluster /var/lib/arxcovo-cluster/control`
  and `sudo namei -l /var/lib/arxcovo-cluster/pki/custody /etc/arxcovo-cluster/cluster.json /var/lib/arxcovo-cluster/control/owner.sock`
- Expected: every component `sudo ls -ld` prints is a directory line (`d`),
  owned by `root` or `arxd-cluster`, with no `+` and no `->`. A component
  other than the private directories and `control` is not group- or
  world-writable unless it is root-owned and the sticky bit is set.
  `namei -l` shows that same chain, including the final component. The
  installation file and `owner.sock` may be absent before step 6c and step
  6e; `namei` then stops at the missing leaf, and the directories above it
  are still the chain to check.
- If wrong: `arxd: cluster-config-layout` (exit 3) from the complete step 6c
  command (`stable_ancestors`, `qualify_ancestor`, `O_NOFOLLOW`).

**Search permission from the mode and the numeric GID.**

`install.rs` `Access::worker` walks as the daemon UID with its primary GID
only, because the worker clears supplementary groups. `Access::permits`
requires that identity to search the configuration parent, every private
directory, and the control directory. The operator identity uses
`account_groups` (current groups, including the primary GID) and must search
the control directory only. It does not need to search the `0700` private
directories.

Read the modes already printed and the GIDs from item 1. A `0755` ancestor
is searchable through the other-execute bit. A `0700` private directory is
searchable by its owner, the daemon UID. A `2710` control directory is
owner-executable for the daemon and group-executable for the control GID,
which must appear in `id -G arxd-operator`. A `sudo -u` probe is a poor
match for this check: sudo can keep supplementary groups, so it can allow a
search the worker identity would refuse. There is no separate token for the
probe. A mode that fails `Access::permits` or `cluster_owner.rs`
`route_qualified` prints `arxd: cluster-config-layout` (exit 3) from the
complete step 6c command. Step 6d repeats the daemon search through
`Access::worker` and prints `arxd: service-config` (exit 3) when it fails.

**No POSIX ACL and no symlink.**

- Command (admin): `sudo getfacl -p` on the same paths as the mode command,
  and `sudo ls -ld` on those paths. `getfacl -p` keeps the `# file:` header
  for each path. `sudo ls -ld` is the ACL signal when `getfacl` is not
  installed.
- Expected: each `getfacl -p` block has only `user::`, `group::`, and
  `other::`. There is no named user or group entry, no `mask:`, and no
  `default:` entry. Each `sudo ls -ld` line starts with `d`, has no `+`,
  and has no `->`.
- If wrong: `arxd: cluster-config-layout` (exit 3) from the complete step
  6c command.

**Disjoint paths and device/inode identity.**

`pki/custody` is nested under `pki` on purpose. `pki` is the custody parent.
`vetted_layout` checks that parent's UID and mode `0700` on its own. It is
not a peer of the custody directory in the no-overlap set.

The peer set is the installation file
`/etc/arxcovo-cluster/cluster.json`, the six private leaves `workspace`,
`state`, `credentials`, `wrap`, `pki/custody`, and `history`, and the
owner-socket parent `control`. `cluster_install::check` compares those
spellings, and nothing else, before it looks at the filesystem.
`Settings::vetted_layout` then requires the installation file to be a
file, the six leaves and `control` to be directories, and every one of
those objects to have its own device/inode. `OrdinaryRoots::disjoint`
compares that protected set with the ordinary service roots
`/etc/arxcovo`, `/var/lib/arxcovo`,
`/run/arxcovo`, and `/usr/local/libexec/arxcovo`, including each root's
ancestors. The same device/inode on a genuine shared ancestor (`/`,
`/etc`, `/var`, `/var/lib`) is allowed when both walks saw that same
object. A cluster leaf whose object is in an ordinary prefix is refused.
An ordinary root that exists is refused when its own object equals a
protected path or one of that path's ancestors: that is an ordinary
endpoint aliasing a protected cluster component. Step 6c does
not observe `/var/lib/arxcovo-cluster-build/work`. `publish` leaves that workspace
for step 6d.

Stat the leaves, the installation file, the custody parent, and the
ordinary prefixes separately, so one missing path cannot hide the others.
Before `service install`, `No such file or directory` for an ordinary root
is acceptable. Before step 6c, the same message for `cluster.json` is
acceptable.

- Command (admin):

  ```sh
  sudo readlink -f \
    /var/lib/arxcovo-cluster/workspace \
    /var/lib/arxcovo-cluster/state \
    /var/lib/arxcovo-cluster/credentials \
    /var/lib/arxcovo-cluster/wrap \
    /var/lib/arxcovo-cluster/pki/custody \
    /var/lib/arxcovo-cluster/history \
    /var/lib/arxcovo-cluster/control
  sudo stat -c '%d:%i %n' \
    /var/lib/arxcovo-cluster/workspace \
    /var/lib/arxcovo-cluster/state \
    /var/lib/arxcovo-cluster/credentials \
    /var/lib/arxcovo-cluster/wrap \
    /var/lib/arxcovo-cluster/pki/custody \
    /var/lib/arxcovo-cluster/history \
    /var/lib/arxcovo-cluster/control
  sudo readlink -f /etc/arxcovo-cluster/cluster.json
  sudo stat -c '%d:%i %n' /etc/arxcovo-cluster/cluster.json
  sudo stat -c '%a %u %d:%i %n' /var/lib/arxcovo-cluster/pki
  sudo stat -c '%F %d:%i %n' \
    / /etc /etc/arxcovo-cluster \
    /var /var/lib /var/lib/arxcovo-cluster /var/lib/arxcovo-cluster/pki \
    /etc/arxcovo /var/lib/arxcovo \
    /run /run/arxcovo \
    /usr /usr/local /usr/local/libexec /usr/local/libexec/arxcovo
  sudo namei -l \
    /etc/arxcovo \
    /var/lib/arxcovo \
    /run/arxcovo \
    /usr/local/libexec/arxcovo
  ```

  Before step 6d, also observe the build workspace and its ancestors. This
  is the prefix `Child::qualify_parent` adds. Step 6c does not observe it.

  ```sh
  sudo namei -l /var/lib/arxcovo-cluster-build/work
  sudo stat -c '%F %d:%i %n' \
    / \
    /var \
    /var/lib \
    /var/lib/arxcovo-cluster-build \
    /var/lib/arxcovo-cluster-build/work
  ```

- Expected: each `readlink -f` line for a path that exists is that same
  path. A different line means a symlink is in the chain; the loader opens
  with `O_NOFOLLOW` and refuses it. The seven leaf `device:inode` values
  are unique, and none of those paths is the same as another or a directory
  under another. `pki/custody` staying under `pki` is the prepared layout,
  not an overlap. After `cluster.json` exists, its `device:inode` differs
  from every leaf and from `control`. `pki` prints mode `700` and the
  daemon UID. Each existing ordinary root and ancestor prints `directory`
  as its file type, never `symbolic link`. `LayoutPass::open` rejects a
  symlink, and `OrdinaryRoots::observe` uses that open. In each `namei -l`
  listing, ignore the `f:` header. Every component line starts with `d`,
  not `l`, and no line contains `->`. `/`, `/etc`, `/var`, and `/var/lib`
  may show the same `device:inode` on the cluster prefix and on an ordinary
  prefix. No leaf
  `device:inode` equals a component of `/etc/arxcovo`, `/var/lib/arxcovo`,
  `/run/arxcovo`, `/usr/local/libexec/arxcovo`, or the ancestors of those
  roots. No existing ordinary root's own `device:inode` equals a protected
  path or one of that path's ancestors, including `pki` and the
  installation file. Before step 6d, `/var/lib/arxcovo-cluster-build/work` and
  every ancestor in that second command are real directories on the same
  terms: `namei -l` shows `d`, not `l`, on every component, and `stat` prints
  `directory`. No protected path's `device:inode` (the installation file,
  the six private leaves, or `control`) equals any line of that second
  `stat`, including `/var/lib/arxcovo-cluster-build`, and the workspace's own
  `device:inode` does not equal a protected path or one of its ancestors.
  `/`, `/var`, and `/var/lib` may
  still match the cluster prefix. `/var/lib/arxcovo-cluster` does not overlap
  `/var/lib/arxcovo`: both
  `cluster_install::overlaps` and `cluster_runtime.rs` `overlaps` are
  component-wise. `/home` is not one of these paths.
- If wrong: a lexical overlap among the installation file, the six private
  leaves, and `control`, as those paths are spelled in the step 6c command,
  prints `arxd: cluster-config-argument` (exit 3) from `cluster_install::check`,
  before any filesystem check. A symlink, two leaves with one device/inode,
  a symlink on an ordinary service root or one of its ancestors, a cluster
  leaf that aliases an ordinary prefix component, an existing ordinary root
  whose object equals a protected path or ancestor, or a shared ancestor
  whose device/inode differs between the cluster walk and the ordinary
  walk, prints `arxd: cluster-config-layout` (exit 3) from `vetted_layout`
  and `OrdinaryRoots::disjoint`. Step 6c does not observe the build workspace.
  Before step 6d, a missing `/var/lib/arxcovo-cluster-build/work`, or a symlink on
  it or an ancestor, fails `NativeResolver::workspace_safe` in
  `ServiceConfig::from_request`, and the complete step 6d command prints
  `arxd: service-workspace` (exit 3) before cluster preflight. With a real
  workspace, a protected path whose `device:inode` equals any workspace
  prefix component, or a workspace equal to a protected path or ancestor,
  fails `OrdinaryRoots::disjoint` in `Settings::installed` and prints
  `arxd: service-config` (exit 3). A build workspace that overlaps
  `/etc/arxcovo`, `/var/lib/arxcovo`, `/usr/local/libexec/arxcovo`, or the
  endpoint socket `/run/arxcovo/arxd.sock` prints `arxd: service-workspace`
  (exit 3) from `validate_inventory`. `workspace_disjoint` checks that
  socket path on Linux. Its endpoint-parent check is macOS-only, so a
  workspace elsewhere under `/run/arxcovo` does not fail the lexical rule
  only for sitting in that directory. The installed-cluster comparison
  observes the endpoint parent `/run/arxcovo` as an ordinary root, which is
  the `cluster-config-layout` / `service-config` check above.

#### Mac mini service directories

`layout.rs` private directories, checked as `Policy::PrivateDirectory`, are
`/Library/Application Support/Arxcovo/config`,
`/Library/Application Support/Arxcovo/state`, and `/Library/Logs/Arxcovo`.
`owner_plan.rs` `guards` verifies them with `required: false` before
`service install` creates them, and verifies an existing
`/Library/Application Support/Arxcovo/run` as `Policy::EndpointDirectory`
(`0755`, also `required: false`). A missing config, state, log, or `run`
directory is acceptable at that install guard. `service start` then runs
`owner_unix.rs` `Fs::preflight` before `Expect::Installed`. Preflight
verifies config, state, and `/Library/Logs/Arxcovo` with `required: true`.
A missing one of those three prints `arxd: service-layout` (exit 7). `run`
stays optional. The `Application Support/Arxcovo` directory and `libexec`
are ancestors.

`check_unix_ancestor` accepts a macOS ancestor with UID 0, a mode whose
`mode & 07022` is 0, and any GID, including a nonzero GID. `0755 root:wheel`
is the example Mac mini step 2 installs. Another root-owned mode without
set-id or group/other write, and another group, can pass. Linux ancestors
still require GID 0; that rule is not the macOS one. A leaf private
directory that exists must be mode exactly `0700`, UID 0, and GID 0
(`root:wheel`). The endpoint directory, when it exists, must be mode exactly
`0755` with the same owner. `Fs::ancestor` and `check` also reject an ACL on
the opened directory.

- Command:

  ```sh
  stat -f '%Lp %u:%g %HT' \
    "/Library/Application Support/Arxcovo" \
    "/Library/Application Support/Arxcovo/libexec"
  ls -lde \
    "/Library/Application Support/Arxcovo" \
    "/Library/Application Support/Arxcovo/libexec"
  stat -f '%Lp %u:%g %HT' \
    "/Library/Application Support/Arxcovo/config"
  stat -f '%Lp %u:%g %HT' \
    "/Library/Application Support/Arxcovo/state"
  stat -f '%Lp %u:%g %HT' \
    "/Library/Logs/Arxcovo"
  stat -f '%Lp %u:%g %HT' \
    "/Library/Application Support/Arxcovo/run"
  ls -lde \
    "/Library/Application Support/Arxcovo/config" \
    "/Library/Application Support/Arxcovo/state" \
    "/Library/Logs/Arxcovo" \
    "/Library/Application Support/Arxcovo/run"
  ```

- Expected: each ancestor `stat` line is `755 0:<gid> Directory`. Mac mini
  step 2 installs `755 0:0 Directory` (`wheel` is GID 0). A nonzero `<gid>`
  still passes `check_unix_ancestor` when the UID is 0 and `mode & 07022` is
  0. Each ancestor `ls -lde` line is one directory, with no extra ACL line.
  Before `service install` provisions them, `config`, `state`,
  `/Library/Logs/Arxcovo`, and `run` may be absent (`No such file or
  directory` from that path's own `stat`). The install guard allows that.
  When `config`, `state`, and the log directory exist, each prints
  `700 0:0 Directory`. When `run` exists, it prints `755 0:0 Directory`.
  Each present `ls -lde` line is one directory, with no extra ACL line.
- If wrong: at `service install`, a missing private directory is not the
  failure. At `service start`, a missing `config`, `state`, or
  `/Library/Logs/Arxcovo` prints `arxd: service-layout` (exit 7) from
  `Fs::preflight`, and that return happens before `Expect::Installed`. An
  ancestor or a present directory that fails the mode, owner, or ACL check
  prints `arxd: service-permissions` (exit 4). A symlink open
  (`O_NOFOLLOW`) is the same permissions token. The fixed binary path in
  item 4 is what runs those checks.

### 3. systemd version and unit or drop-in presence (Linux)

The unit embedded by `service install` is `packaging/linux/arxd.service`. It
sets `DelegateSubgroup=supervisor`, which needs systemd 254 or newer
(`packaging/README.md`, ADR 0009), and `Delegate=cpu cpuset memory pids` for the
M1 actor subtree ([ADR 0101](adr/0101-limited-root-service-handshake.md)), so the
host's unified cgroup hierarchy must offer all four controllers to the unit. The standard-rights drop-in is
`packaging/linux/50-arxcovo-standard-rights.conf`, installed at
`/etc/systemd/system/arxd.service.d/50-arxcovo-standard-rights.conf`. ADR 0080
keeps that capability set for the installed cluster worker, and the D2-2 unit
adds `CAP_SETPCAP` for the limited-root supervisor
([ADR 0101](adr/0101-limited-root-service-handshake.md); bound `0x1c1`):
`CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_CHOWN CAP_SETPCAP`.

`arxd` does not parse `systemctl --version`. Its manager query is
`systemctl show --property=LoadState,ActiveState,FragmentPath,DropInPaths arxd.service`
(`owner_query.rs` `SYSTEMD_QUERY`). `owner_query::systemd` evaluates in this
order. All four fields must be present; a missing field is `Query::Unknown`.
`ActiveState` is next: `active` and `reloading` are `running`, `activating`
is `starting`, `deactivating` is `stopping`, `inactive` is `stopped`, and
`failed` is `failed`. Any other active state is `Unknown` and stops there,
including when `LoadState` is `masked`. Only after a recognized active state
does `LoadState=masked` become `Query::Foreign`. A load state other than
`loaded`, `not-found`, or `masked` is then `Unknown`, before the fragment
or drop-in path is read. Only a `loaded` or `not-found` unit reaches the
path check. An empty `DropInPaths` is accepted. A non-empty fragment must be
`/etc/systemd/system/arxd.service`, and a non-empty drop-in must be
`/etc/systemd/system/arxd.service.d/50-arxcovo-standard-rights.conf`. Any
other non-empty path is `Query::Foreign` for those two load states only.
`not-found` with both paths empty
and `inactive` is `Query::Absent`. `loaded` with the exact fragment is
`Query::Ours` for that active state, even when `DropInPaths` is empty.

Unix `service status` runs only from the fixed installed executable, including
before the unit exists. `owner_unix.rs` `Manager::new` requires
`current_exe` to equal `layout.binary()`
(`/usr/local/libexec/arxcovo/arxd` on Linux) and then verifies that path.
The status command in this item is
`sudo /usr/local/libexec/arxcovo/arxd service status`. A copy at another
path prints `arxd: service-layout` (exit 7) before the manager query.

**Version.**

- Command: `systemctl --version`
- Expected: the first line reports systemd 254 or a newer release.
- If wrong: there is no token from the version command itself.
  `owner_query.rs` `systemd` classifies
  `sudo /usr/local/libexec/arxcovo/arxd service status` in this order:
  1. A missing required field, unrecognized manager output, or an
     `ActiveState` outside the six values above prints
     `arxd: service-manager` (exit 1). That result wins even when
     `LoadState` is `masked`.
  2. With all four fields present and a recognized active state,
     `LoadState=masked` prints `arxd: service-foreign-registration`
     (exit 1).
  3. A `LoadState` other than `loaded`, `not-found`, or `masked`, for
     example `error`, prints `arxd: service-manager` (exit 1) before the
     fragment or drop-in path is considered. `LoadState=error`,
     `ActiveState=inactive`, and an unexpected fragment path are still
     `service-manager`.
  4. A non-empty fragment or drop-in other than the two paths above prints
     `arxd: service-foreign-registration` (exit 1) only when `LoadState`
     is `loaded` or `not-found`.

**Unit and drop-in files.**

- Command: `stat -c '%a %U:%G' /etc/systemd/system/arxd.service /etc/systemd/system/arxd.service.d/50-arxcovo-standard-rights.conf` and `ls -ld` on those two paths
- Expected before `service install`: both paths are absent (`stat` and
  `ls` say `No such file or directory`). Expected after install: both
  `stat` lines are `644 root:root`. Each `ls -ld` line is a regular file
  (`-`), with link count 1, no `+`, and no `->`.
- If wrong: an absent file is `Artifact::Absent` (`owner_unix.rs`
  `artifact`). Before install, an absent unit together with an absent
  manager query is the `not-installed` row below, not a foreign
  registration. An opened file that is not a regular file, has a link count
  other than 1, is not `root:root`, is not mode `0644`, has a POSIX ACL, or
  whose bytes differ from the embedded unit or drop-in is
  `Artifact::Foreign`. `bytes` maps a protection failure to that result even
  when the bytes match. `service status` and the other owner verbs then
  print `arxd: service-foreign-registration` (exit 1). A symlink or other
  open that fails `openat` with `O_NOFOLLOW` prints
  `arxd: service-permissions` (exit 4). A missing drop-in file is `Absent`,
  not `Foreign`. With the unit loaded, the exact fragment, an empty
  `DropInPaths`, and `ActiveState=inactive`, `service status` still prints
  `stopped`.

**Capability line, after install.**

- Command: `grep -F 'CapabilityBoundingSet=' /etc/systemd/system/arxd.service.d/50-arxcovo-standard-rights.conf`
- Expected: `CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_CHOWN CAP_SETPCAP`
- If wrong: the opened drop-in bytes differ from `owner_plan::DROPIN`, so
  the owner command prints `arxd: service-foreign-registration` (exit 1).
  A missing drop-in file is the absent-file case above, not this byte check.

**Manager state.**

- Command: `systemctl show --property=LoadState,ActiveState,FragmentPath,DropInPaths arxd.service`
  and `sudo /usr/local/libexec/arxcovo/arxd service status`
- Expected before install: `LoadState=not-found`, `ActiveState=inactive`,
  and empty `FragmentPath` and `DropInPaths`. `service status` prints
  `not-installed`. Expected after install and before `service start`:
  `LoadState=loaded`, `ActiveState=inactive`, `FragmentPath` equal to the
  unit path, and `DropInPaths` either empty or equal to the drop-in path.
  `service status` prints `stopped`. A missing drop-in with empty
  `DropInPaths` is still `stopped`. Record that single token. The prose from
  `systemctl status` is not the contract; `linux_status` is.
- If wrong: when the unit file is identical and the query is ours, the six
  active states print `running` (`active` or `reloading`), `starting`,
  `stopping`, `stopped`, or `failed`. Unrecognized manager output prints
  `arxd: service-manager` (exit 1). An opened unit or drop-in that is
  different or unsafe prints `arxd: service-foreign-registration` (exit 1).
  The complete `service start` command in Linux host step 5 runs
  `Fs::preflight` before `Expect::Installed`. Preflight verifies the binary,
  the private directories, the config file, and the state directory. A
  missing config or state directory at that stage prints
  `arxd: service-layout` (exit 7), and `service-not-installed` is not
  reached. After preflight succeeds, `Expect::Installed` requires the
  primary registration. A missing unit, or a Linux query that is still
  `Absent`, then prints `arxd: service-not-installed` (exit 1).

### 4. launchd plist and binary layout (Mac mini)

Paths are `owner_query.rs` `PLIST_PATH` and `layout.rs`: the plist is
`/Library/LaunchDaemons/com.arxcovo.arxd.plist` and the binary is
`/Library/Application Support/Arxcovo/libexec/arxd`. Never paste raw
`launchctl print` output. `arxd service status` is the read-only manager
check. The absence tuple that `owner_query::launchd` accepts (exit 113, empty
stdout, and the two-line stderr in `service-install.md`) stays on the
machine.

**Plist.**

- Command: `ls -le "/Library/LaunchDaemons/com.arxcovo.arxd.plist"` and `stat -f '%Lp %Su:%Sg %l' "/Library/LaunchDaemons/com.arxcovo.arxd.plist"`
- Expected before `service install`: the path is absent. Expected after
  install: `stat` prints `644 root:wheel 1`. `ls -le` shows one regular file,
  no `->`, and no ACL line. The link count `%l` is 1.
- If wrong: an opened plist that is not a regular file with one hard link,
  owner `root:wheel`, mode `0644`, and no ACL entries prints
  `arxd: service-foreign-registration` (exit 1), even when the bytes match
  (`owner_unix.rs` `artifact` / `bytes`). A symlink or other path that fails
  `open` itself prints `arxd: service-permissions` (exit 4).

**Binary.**

- Command: `stat -f '%Lp %u:%g %l %HT' "/Library/Application Support/Arxcovo/libexec/arxd"`,
  `ls -le "/Library/Application Support/Arxcovo/libexec/arxd"`, and
  `xattr -l "/Library/Application Support/Arxcovo/libexec/arxd"`
- Expected after the binary is installed: `stat` prints
  `755 0:0 1 Regular File`. `ls -le` shows one regular file, no `->`, and no
  ACL line under it. `xattr -l` has no `arxd` token. A
  `com.apple.quarantine` line is not read by `arxd`; `native_macos.rs`
  `empty_acl` is the ACL check, which is what `ls -le` shows.
- If wrong: a path that is not there cannot be launched. The shell reports
  that absence, and that report has no `arxd` token. Once a process is
  running, `Fs::verify` distinguishes the in-process cases. A required
  object that is missing (`ENOENT`, including a missing required ancestor)
  prints `arxd: service-layout` (exit 7). An open or symlink failure
  (`O_NOFOLLOW`) prints `arxd: service-permissions` (exit 4). An opened
  file that is not a regular file, has a link count other than 1, is not
  UID 0 and GID 0, fails `mode & 07022 == 0`, or has an ACL prints
  `arxd: service-permissions` (exit 4) (`layout.rs` `check_protection`,
  `owner_unix.rs` `check`). Ancestor modes and groups that still pass
  `check_unix_ancestor` can differ from the `0755 root:wheel` example in
  item 2. Clear a quarantine attribute only after you have inspected the
  file, as the install step describes. Only this fixed path can run Unix
  `service status`: `Manager::new` requires `current_exe` to equal
  `layout.binary()` before it queries launchd. A copy elsewhere prints
  `arxd: service-layout` (exit 7).

**launchd job, without pasting `launchctl print`.**

- Command: `sudo "/Library/Application Support/Arxcovo/libexec/arxd" service status`
- Expected before install, with the plist absent: `not-installed`. Expected
  after install and before `service start`: `stopped`.
- If wrong: recognized `launchctl print` structure and a recognized state
  (`running`, `spawn scheduled`, `starting`, `not running`, or `waiting`)
  whose plist path, program, or arguments differ prints
  `arxd: service-foreign-registration` (exit 1) (`owner_query.rs` `launchd`).
  Unrecognized structure or state prints `arxd: service-manager` (exit 1).
  Only `status` is strictly read-only; the other verbs re-query launchd and
  can leave a partial change, as the Mac mini section describes.

### 5. Tailscale `/32` versus a LAN subnet (Linux cluster join)

`cluster_install::endpoint` accepts a private IPv4 address, `100.64.0.0/10`,
or an IPv6 unique-local address, so a Tailscale address can pass the shape
check. An arbitrary `/32` is not evidence that the address is Tailscale.
When Tailscale is installed on this host, identify the overlay address
before comparing prefixes, and do not record it. A LAN-only joiner skips
that lookup.

`cluster_runtime.rs` `interfaces` keeps addresses on interfaces with `IFF_UP`
and derives a prefix from the netmask. `install.rs` `reachable` requires
`--peer` to be one of those addresses. For a joiner, `covers` then requires
`--issuer-peer` to lie in that interface's prefix. A `/32` contains only its
own address, so it cannot contain a different founder address. `covers`
allows a prefix of 31 or 32 to match a host inside that prefix, and for a
wider prefix it also rejects the network and broadcast addresses. The
founder file has no issuer, so an overlay address on an up interface can
pass `reachable` for a founder. A joiner still fails when the founder
address is outside that prefix. `arxd` uses `getifaddrs`. It does not consult
the kernel routing table and it does not dial the founder.

Run this on the joiner. Keep the LAN address you will pass as `--peer`, and
the founder's LAN address, on the machine.

**Up-interface prefixes.**

- Command: `ip -o addr show up`
- Expected: the address you will pass as `--peer` is on an `UP` interface
  whose prefix, such as `/24`, contains the founder address. Do not write
  the address down in chat, an issue, or a log.
- If wrong: the complete command in Linux host step 6c prints
  `arxd: cluster-config-address` (exit 3) from `reachable` when `--peer` is
  not an up-interface address, or when the founder address is outside that
  interface's prefix. An issuer equal to this host's `--peer` or
  `--enrollment` fails earlier, in `cluster_install::check`, and prints
  `arxd: cluster-config-argument` (exit 3).

**Overlay address, only if Tailscale is installed.**

- Command: `tailscale ip -4`, and only when the `tailscale` command is
  installed on this host. Then compare that address with the `ip -o addr
  show up` list above.
- Expected on a prepared LAN-only host: the `tailscale` command is absent,
  the daemon is stopped, or the command prints no overlay address. Skip the
  overlay comparison. That result has no `arxd` token. When the command
  does print an address, that address is on an `UP` interface in the `ip`
  list. A `/32` prefix contains only its own address, so it is not the
  joiner `--peer` for a founder that uses a different address. Do not
  record the overlay address.
- If wrong: choosing that `/32` as the joiner `--peer` is the
  `cluster-config-address` failure in the previous row. An absent CLI, a
  stopped daemon, or a missing overlay address is not that token.

**Kernel route, operational only.**

- Command: `ip route get <founder-lan-ip>`
- Expected: the printed device is the LAN interface that holds `--peer`, and
  the founder address falls inside that interface's prefix.
- If wrong: this command has no `arxd` token. A route that leaves through
  the overlay interface is an operational network mismatch. The token in
  the previous row is the up-interface prefix check, not this routing-table
  lookup.

**Later live connectivity.** `nc -vz <founder-lan-ip> <port>` is the
optional check in [Before you start](#before-you-start-both-machines) step 3.
It opens a TCP connection and passes only once the founder is listening, so
it is not part of this read-only list. A refused connection has no `arxd`
token. Restore that reachability before `cluster-control join`.

## Linux host (x86_64, systemd 254 or newer)

Fixed paths (`service/layout.rs`, `owner_query.rs`):

| Item | Path |
| --- | --- |
| Binary | `/usr/local/libexec/arxcovo/arxd`, `root:root 0755` |
| Unit | `/etc/systemd/system/arxd.service` |
| Standard-rights drop-in | `/etc/systemd/system/arxd.service.d/50-arxcovo-standard-rights.conf` |
| Release set | `/usr/local/libexec/arxcovo/arxcovo-b1` and `/usr/local/libexec/arxcovo/arx-lookup`, `root:root 0755`; `/usr/local/libexec/arxcovo/release.sha256`, `root:root 0644` |
| Account lookup unit | `/etc/systemd/system/arx-lookup.service` (pulled in and ordered by `arxd.service` through `Wants=`/`After=`) |
| Lookup account policy | `/etc/sysusers.d/arx-lookup.conf` (static `arx-lookup` system account) |
| Config | `/etc/arxcovo/arxd.json` (private, root) |
| State | `/var/lib/arxcovo` |
| Local endpoint | `/run/arxcovo/arxd.sock` (systemd creates `/run/arxcovo` if absent and preserves it across stops and restarts) |

The D2-2 unit runs `/usr/local/libexec/arxcovo/arxd service run --unit-abi=d2-2`.
Before READY it verifies the installed release against the `arxcovo-b1` and
`arx-lookup` digests compiled into `arxd` and the root-owned `release.sha256`,
then loads its configuration through the live `arx-lookup` owner agreement
([ADR 0101](adr/0101-limited-root-service-handshake.md)). A refused release or
agreement fails the start. After the service exits, systemd runs the matching `stop-cleanup` action. It
removes the public socket only if it still matches this activation’s protected
pin. A disputed endpoint blocks startup. Restarting does not clear private
TEST files under `/run/arxcovo/installed`.

1. Confirm systemd is new enough: `systemctl --version` must show 254 or later.
2. Configure the existing owner's non-root profile. The profile name must resolve through the protected local account checks described in ADR 0091. The root supervisor remains separate from the workload account; execution reports `owner_session_absent` until the installed owner backend is implemented and reviewed. Do not create a separate standalone build account:

   The owner profile requires a local non-root login with a valid shell; membership in `wheel` or `sudo` is allowed for the owner. The root supervisor remains separate from the workload account. Before Linux owner execution can be reported available, qualify effective child `NoNewPrivileges` and prove workload-side `sudo` and set-ID programs cannot elevate.

3. **(admin)** Install the matched release set and register the service.
   `scripts/build-linux-release.py` writes the three binaries and their
   `release.sha256` to one directory; install all four together, never one
   binary from another build. `service install` first verifies that release,
   then installs `/etc/sysusers.d/arx-lookup.conf`, runs `systemd-sysusers`
   for the static `arx-lookup` account, and installs `arx-lookup.service`
   beside `arxd.service`. Install never starts the daemon and leaves it off at
   boot.

   ```sh
   sudo install -o root -g root -m 0755 -D arxd /usr/local/libexec/arxcovo/arxd
   sudo install -o root -g root -m 0755 arxcovo-b1 arx-lookup /usr/local/libexec/arxcovo/
   sudo install -o root -g root -m 0644 release.sha256 /usr/local/libexec/arxcovo/release.sha256
   sudo /usr/local/libexec/arxcovo/arxd service install
   ```

4. As yourself, **without sudo**, create the private client file. It prints
   `claude-code=<hash>`; the hash is not secret, the file is.

   ```sh
   /usr/local/libexec/arxcovo/arxd client-config new --principal claude-code --out "$HOME/.arxcovo/client.json"
   ```

5. **(admin)** Configure, start and check:

   ```sh
   sudo /usr/local/libexec/arxcovo/arxd service configure --owner-account <your-login> --client-account <your-login> --rights standard --workspace <owner-workspace> --env PATH=/usr/local/bin:/usr/bin:/bin --env HOME=<owner-home> --agent claude-code=<hash>
   sudo /usr/local/libexec/arxcovo/arxd service start
   sudo /usr/local/libexec/arxcovo/arxd service status
   ```

   On Linux, `start` verifies the release again, checks that PID 1 loads
   `arx-lookup.service` from its pinned file with no drop-in (a missing,
   masked, foreign or modified lookup refuses before anything starts), starts
   `arxd.service` (and with it `arx-lookup.service`), and enables it at boot
   only after the start succeeded. A failed start skips `enable` and does not disable the service:
   an earlier enablement stays as it was. A failed `enable` after a successful
   start reports the error and leaves the service running. `arxd.service`
   refuses an owner config written before the owner login was bound (a
   UID-only `owner` without `linux_account`) before it opens its store or
   socket: run the `service configure --owner-account` command above to bind
   it, then `start` again.

   The owner profile is configurable, but `execution.available` remains false with
   `owner_session_absent` until the authenticated owner executor is wired and
   reviewed. `status` prints one token: `running`, `starting`, `stopping`, `stopped`,
   `failed` or `not-installed`. Errors print `arxd: <token>` with a fixed exit
   code; see [service-install.md](service-install.md). Add `--env
   CARGO_HOME=...` and `--env RUSTUP_HOME=...` for the installing owner. This
   standalone owner profile cannot be combined with cluster settings. If this
   host will run the installed cluster service, skip this entire standalone
   configure/start/status block. Complete the separate cluster provisioning,
   configuration, and lifecycle path in steps 6a–6e instead.

6. **Cluster setup (Linux only).** The cluster runtime is Linux-only, so the
   first Linux host creates the cluster (the *founder*). A later Linux host
   joins it (a *joiner*). The Mac mini and Windows refuse every cluster
   command and setting. Four distinct local accounts are involved (ADR 0046):

   | Role | Account in this guide | Rule enforced in source |
   | --- | --- | --- |
   | Daemon | `arxd-cluster` (fixed name) | own primary group, not in `sudo`/`wheel` (`Child::spawn`) |
   | Operator | `arxd-operator` | member of the control group `arxd-control` |
   | Agent (local MCP) | `<your-login>` | not in `arxd-control` |
   | Cluster build worker | `arxcovo` | cluster-private deployment role, not in `arxd-control`, not an administrator |

   Every account needs a UID of 1000 or more and a login shell. The native
   account lookup (`service/native_unix.rs` `account`) refuses system accounts
   and `nologin`/`false` shells. `useradd` leaves the password locked unless
   you set one.

   a. **(admin)** Create the control group and cluster-private service
      accounts, including the isolated cluster build worker. Do this only for
      the installed cluster deployment; it is not standalone host provisioning.

      ```sh
      sudo groupadd arxd-control
      sudo useradd --user-group --create-home --home-dir /var/lib/arxcovo-cluster-build --shell /bin/sh arxcovo
      sudo install -d -o arxcovo -g arxcovo -m 0700 /var/lib/arxcovo-cluster-build/work
      sudo useradd --user-group --create-home --shell /bin/sh arxd-cluster
      sudo useradd --user-group --create-home --shell /bin/bash --groups arxd-control arxd-operator
      ```

      Keep `arxcovo` out of `sudo`, `wheel`, and administrative groups. Install
      only reviewed tools that the cluster worker needs. This account is a
      cluster-private execution role retained by ADR 0094, not the standalone
      installing-owner profile.

   b. **(admin)** Create the private layout. Keep it outside `/home`, because
      the service drop-in hides `/home`. Keep it outside `/etc/arxcovo` and
      `/var/lib/arxcovo`, because the cluster paths must stay disjoint from the
      service roots and from the build workspace.

      ```sh
      sudo install -d -o root -g root -m 0755 /etc/arxcovo-cluster /var/lib/arxcovo-cluster
      sudo install -d -o arxd-cluster -g arxd-cluster -m 0700 \
        /var/lib/arxcovo-cluster/workspace /var/lib/arxcovo-cluster/state \
        /var/lib/arxcovo-cluster/credentials /var/lib/arxcovo-cluster/wrap \
        /var/lib/arxcovo-cluster/history /var/lib/arxcovo-cluster/pki
      sudo install -d -o arxd-cluster -g arxd-cluster -m 0700 /var/lib/arxcovo-cluster/pki/custody
      sudo install -d -o arxd-cluster -g arxd-control -m 2710 /var/lib/arxcovo-cluster/control
      stat -c '%a %U:%G' /var/lib/arxcovo-cluster/control
      ```

      The last command must print `2710 arxd-cluster:arxd-control`. If the
      setgid bit is missing, run
      `sudo chmod 2710 /var/lib/arxcovo-cluster/control` and check again.
      Do not add POSIX ACLs to these directories.

   c. **(admin)** Write the private installation file. Pick a LAN address of
      this host and two free TCP ports, for example `7400` (peer) and `7401`
      (enrollment). On the founder:

      ```sh
      sudo /usr/local/libexec/arxcovo/arxd service cluster-config \
        --out /etc/arxcovo-cluster/cluster.json --role founder \
        --workspace /var/lib/arxcovo-cluster/workspace --state /var/lib/arxcovo-cluster/state \
        --credentials /var/lib/arxcovo-cluster/credentials --wrap /var/lib/arxcovo-cluster/wrap \
        --custody /var/lib/arxcovo-cluster/pki/custody --history /var/lib/arxcovo-cluster/history \
        --owner-socket /var/lib/arxcovo-cluster/control/owner.sock \
        --peer <this-host-lan-ip>:7400 --enrollment <this-host-lan-ip>:7401 \
        --operator-account arxd-operator --control-group arxd-control \
        --agent-account <your-login> --build-account arxcovo
      ```

      On a joiner, use `--role joiner` and add
      `--issuer-peer <founder-lan-ip>:7400` (the founder's peer address).
      The command prints `daemon-uid=<UID>`, the `arxd-cluster` UID used by
      `cluster-control` below. It never replaces an existing file: delete the
      old file yourself first if you must start over.

      What the command checks before it writes (`service/cluster_install.rs`,
      `service/cluster_runtime/install.rs`):
      - it runs as root, and resolves the four accounts and the group. The
        operator must be in `arxd-control`; the agent and build accounts must
        not be;
      - every path is absolute and canonical, and the paths do not overlap.
        `--owner-socket` is at most 100 bytes, uses only
        `A-Z a-z 0-9 / _ - .` and is not directly under `/`;
      - `--peer` and `--enrollment` use the same address and different ports.
        The address is a private IPv4 address, `100.64.0.0/10` or an IPv6
        unique-local address, and it is on an up interface of this host;
      - a joiner's issuer lies inside the subnet of that interface. Joining
        therefore needs both hosts on one LAN subnet. A Tailscale address is a
        `/32` interface, which cannot contain the founder's address;
      - the complete layout passes the runtime's own loader
        (`Settings::vetted`) with the installed service roots as ordinary
        roots: directory owners and modes as in step b, no symlinks, disjoint
        objects. A founder file gets a fresh random cluster ID;
      - the output directory (`/etc/arxcovo-cluster`, `root:root 0755` in
        step b) is owned by root and writable by nobody else, sticky or not.
        Its ancestors are owned by root or `arxd-cluster` and are not
        writable by others unless root-owned and sticky. The command walks
        them without following symlinks before it creates anything;
      - `arxd-cluster` can search every directory leading to the file, to
        each private directory and to the control directory. The operator
        can search every directory leading to the control directory. Root
        could open a layout that these accounts cannot reach, so the
        command checks their owner, group and other search bits itself.
        It refuses any access or default POSIX ACL on those directories and
        on the file, so the bits alone decide. `arxd-cluster` is checked
        with its primary group only, because the service worker clears
        supplementary groups (ADR 0047). The operator is checked with its
        current groups, including `arxd-control`. `service configure`
        repeats the daemon check before it records a cluster setting. Step
        b grants this through the `0755` parents and the `2710` control
        directory.

      It then writes the content as an unnamed file in the output directory
      (Linux `O_TMPFILE`, available on ext4, XFS, Btrfs and tmpfs), owned by
      `arxd-cluster` with mode `0600`. It checks that file with the runtime
      loader, then links it once at the final name. The link never replaces
      an existing file. A refusal before the link leaves nothing behind. On
      a filesystem without `O_TMPFILE` the command refuses with
      `cluster-config-io`.
      Refusals print `arxd: <token>` with a fixed exit code:
      `cluster-config-argument`, `cluster-config-account`,
      `cluster-config-address` and `cluster-config-layout` exit 3;
      `cluster-config-owner-required` exits 4; `cluster-config-exists` and
      `cluster-config-io` exit 1; `cluster-config-unsupported` exits 7 on
      macOS and Windows. A malformed command line prints `arxd: usage`
      (exit 2).

   d. <a id="linux-step-6d"></a>**(admin) Configure and start the installed cluster service.** Do not append cluster flags to step 5's `--owner-account` profile; the CLI rejects that combination. If an owner profile is already installed, first follow [Profile and identity changes](service-install.md#profile-and-identity-changes) to uninstall it and remove its retained config. Stop the service if it is running, then use this separate cluster-private `--build-account` profile with both cluster options. Use `create-founder` on the founder and `join` on the joiner:

      Founder configure command:

      ```sh
      sudo /usr/local/libexec/arxcovo/arxd service configure \
        --build-account arxcovo --client-account <your-login> --rights standard \
        --workspace /var/lib/arxcovo-cluster-build/work \
        --env PATH=/usr/local/bin:/usr/bin:/bin \
        --env HOME=/var/lib/arxcovo-cluster-build --agent claude-code=<hash> \
        --cluster-config /etc/arxcovo-cluster/cluster.json \
        --cluster-intent create-founder
      ```

      Joiner configure command:

      ```sh
      sudo /usr/local/libexec/arxcovo/arxd service configure \
        --build-account arxcovo --client-account <your-login> --rights standard \
        --workspace /var/lib/arxcovo-cluster-build/work \
        --env PATH=/usr/local/bin:/usr/bin:/bin \
        --env HOME=/var/lib/arxcovo-cluster-build --agent claude-code=<hash> \
        --cluster-config /etc/arxcovo-cluster/cluster.json \
        --cluster-intent join
      ```

      Then start and check the service:

      ```sh
      sudo /usr/local/libexec/arxcovo/arxd service start
      sudo /usr/local/libexec/arxcovo/arxd service status
      ```

      After this first service start, complete step 6e. Only after founder
      initialization or join succeeds, return here to recover the installed
      cluster profile. Do not invoke standalone step 5. Stop the service,
      configure the same cluster profile with the recovery intent for this
      host, then start and check it again:

      Founder recovery commands:

      ```sh
      sudo /usr/local/libexec/arxcovo/arxd service stop
      sudo /usr/local/libexec/arxcovo/arxd service configure \
        --build-account arxcovo --client-account <your-login> --rights standard \
        --workspace /var/lib/arxcovo-cluster-build/work \
        --env PATH=/usr/local/bin:/usr/bin:/bin \
        --env HOME=/var/lib/arxcovo-cluster-build --agent claude-code=<hash> \
        --cluster-config /etc/arxcovo-cluster/cluster.json \
        --cluster-intent recover-founder
      sudo /usr/local/libexec/arxcovo/arxd service start
      sudo /usr/local/libexec/arxcovo/arxd service status
      ```

      For a joiner, use this recovery configure command instead:

      ```sh
      sudo /usr/local/libexec/arxcovo/arxd service stop
      sudo /usr/local/libexec/arxcovo/arxd service configure \
        --build-account arxcovo --client-account <your-login> --rights standard \
        --workspace /var/lib/arxcovo-cluster-build/work \
        --env PATH=/usr/local/bin:/usr/bin:/bin \
        --env HOME=/var/lib/arxcovo-cluster-build --agent claude-code=<hash> \
        --cluster-config /etc/arxcovo-cluster/cluster.json \
        --cluster-intent recover-joiner
      sudo /usr/local/libexec/arxcovo/arxd service start
      sudo /usr/local/libexec/arxcovo/arxd service status
      ```

      The standard-rights drop-in grants the parent `CAP_SETUID CAP_SETGID
      CAP_CHOWN`. The worker reads the `0600` cluster file and searches the
      `0700` private directories as `arxd-cluster` after clearing its
      supplementary groups. [ADR 0080](adr/0080-linux-installed-cluster-service-boundary.md)
      describes the handoff. Installed onboarding is **unverified on real hardware**.

      `configure` checks the account, file, layout, and intent against the
      installed service and ordinary workspace before writing the setting.
      A refusal prints `service-config` (exit 3). Startup repeats the
      checks. If the start fails, inspect `journalctl -u arxd`. The owner
      command can report `service-manager` (exit 1) after enabling start at
      boot. Run `sudo /usr/local/libexec/arxcovo/arxd service stop` to turn
      off start at boot. Do not use standalone step 5 to repair or remove this
      cluster profile. For a deliberate profile change, follow [Profile and
      identity changes](service-install.md#profile-and-identity-changes) and
      retain cluster data separately from the service configuration.

      For foreground diagnostics, run the daemon as the cluster account
      with the same file and intent. Stop it with Ctrl-C (SIGINT).

      ```sh
      sudo -u arxd-cluster /usr/local/libexec/arxcovo/arxd \
        --cluster-config /etc/arxcovo-cluster/cluster.json --cluster-intent create-founder
      ```

   e. **Mint and join.** On the founder, log in as the operator (for example
      `sudo -iu arxd-operator`) and run:

      ```sh
      /usr/local/libexec/arxcovo/arxd service cluster-control mint --socket /var/lib/arxcovo-cluster/control/owner.sock --daemon-uid <founder-daemon-uid>
      ```

      The join envelope appears only on that controlling terminal. On the
      joiner, with its daemon started with intent `join`, the operator runs:

      ```sh
      /usr/local/libexec/arxcovo/arxd service cluster-control join --socket /var/lib/arxcovo-cluster/control/owner.sock --daemon-uid <joiner-daemon-uid>
      ```

      Paste the envelope at the hidden prompt, then press Enter. The envelope
      carries the cluster CA pin and checksum. The new node gets its
      mutual-TLS identity and enters Raft through admission (ADR 0040, 0042,
      0046). Never paste the envelope into chat, an issue or a log.

   Joining has been exercised only in the three-container CI acceptance.
   Installed service activation, real Linux host onboarding and installed
   multi-host join are **unverified on real hardware**.

## Mac mini (Apple Silicon, macOS)

Fixed paths (`service/layout.rs`, `owner_query.rs`, ADR 0015):

| Item | Path |
| --- | --- |
| Binary | `/Library/Application Support/Arxcovo/libexec/arxd`, `root:wheel 0755` |
| Plist | `/Library/LaunchDaemons/com.arxcovo.arxd.plist` (label `com.arxcovo.arxd`) |
| Config | `/Library/Application Support/Arxcovo/config/arxd.json` |
| State | `/Library/Application Support/Arxcovo/state` |
| Log | `/Library/Logs/Arxcovo/arxd.log` |
| Local endpoint | `/Library/Application Support/Arxcovo/run/arxd.sock` |

macOS does not support the installing-owner profile in this release. Do not
create a dedicated `arxcovo` account for a fresh host. Existing explicit legacy
configurations retain their meaning and are not migrated automatically; that
legacy path is separate from new owner-profile onboarding.

If a non-executing service-layout inspection is required, use the installing
owner's own login for setup and keep the job stopped:

1. **(admin)** Install the reviewed binary at the fixed path and register the
   launchd job. `service install` leaves it disabled and does not start it.

   ```sh
   sudo install -d -o root -g wheel -m 0755 "/Library/Application Support/Arxcovo/libexec"
   sudo install -o root -g wheel -m 0755 arxd "/Library/Application Support/Arxcovo/libexec/arxd"
   sudo "/Library/Application Support/Arxcovo/libexec/arxd" service install
   ```

2. **Stop here for a fresh Mac host.** Do not configure an owner or dedicated
   build account, run `service start`, create an MCP client file, or connect
   Claude Code. There is no reviewed macOS owner executor, so installation or
   status cannot establish command execution. Leave the job disabled until a
   reviewed owner-profile implementation is delivered.

3. For an already configured legacy installation, preserve its existing
   configuration and identity. Do not auto-convert it to an owner profile or
   create a replacement account. Legacy configurations retain their existing
   compatibility meaning; they are not a new-host setup route.

## Connect Claude Code (Linux; Windows through G2)

On Linux, register the stdio bridge in unelevated Claude Code only after the
owner accepts inventory-only behavior; command execution remains unavailable
until its backend is qualified. A fresh macOS host must stop before MCP setup.
For Windows owner-profile acceptance, follow [G2](g2-acceptance.md) and its
owner-present prerequisites. The bridge command is:

```text
claude mcp add --scope user arxcovo -- "<ABSOLUTE_ARXD_BINARY>" mcp-stdio --client-config "<PRIVATE_CLIENT_FILE>"
```

Then call `list_hosts` with `{}`. Expect host inventory (OS, architecture, CPUs,
RAM, disk). Linux owner profile currently reports `execution.available: false`
with `owner_session_absent`; its installed owner backend is not wired. macOS
fresh onboarding stops before MCP because no owner profile is supported. Do not
treat service status or configuration as execution acceptance. Do not loosen file
modes to make the client connect.

## Stop, uninstall and upgrade

- `sudo <binary> service stop` stops the daemon and keeps it off at boot.
- `sudo <binary> service uninstall` disables, stops, proves the stop and then
  removes the unit or plist. It keeps the config, state, workspace, client credentials, Windows owner record,
  and any deployment-specific principal. Changing profile or owner identity also
  requires removing the retained config after uninstall; see [Profile and identity
  changes](service-install.md#profile-and-identity-changes). A fresh Mac install
  does not create a build account.
- Before replacing the binary with one whose unit, drop-in, or plist differs, run
  `service uninstall` with the **old** binary, then `service install` and
  `service start` with the new one; otherwise install refuses with
  `service-foreign-registration`.
  On Linux, follow this order in both directions across D2-1 and D2-2: stop
  with the outgoing binary, let `uninstall` prove its post-stop and remove its
  files, replace the whole release set (`arxd`, `arxcovo-b1`, `arx-lookup` and
  `release.sha256`), then `install` and `start` with the incoming binary. A
  pre-D2-1 binary rejects the tagged unit, a D2-1 binary rejects the old bare
  command and the `d2-2` tag, and a D2-2 binary rejects the `d2-1` tag and its
  `0xc1` bound, even with identical standard rights. A D2-2 uninstall also
  stops `arx-lookup.service` and removes `arx-lookup.service` and
  `/etc/sysusers.d/arx-lookup.conf`; the static `arx-lookup` account stays.
  A failed `arx-lookup.service` (failed, or inactive with an unsuccessful
  result) is no proof that it shut down, so uninstall refuses before any
  removal: confirm no `arx-lookup` process remains, run
  `sudo systemctl reset-failed arx-lookup.service`, then retry. Before installing D2-2 over a D2-1 host, remove any `arx-lookup.service`
  copied by hand, or install refuses it as foreign. After interruption,
  restore a matching binary, release set and unit before restarting. The old
  unit does not preserve the private runtime tree. On Sentinel, the root
  steps stay one-use Path A operations. These paths are **unverified on real
  hardware**.

## Evidence to record per machine

Record the binary commit, OS version, date, and for every command actually
performed the exit code and single status or error token. Fresh Mac onboarding stops after the optional disabled `service install`; do
not run `configure`, `start`, client-config or MCP there. Existing legacy macOS configurations retain their own separate history.
For Windows owner dispatch, use the G2 evidence collector and its owner-present
acceptance record. On Linux, record `owner_session_absent` until the owner
backend is implemented and qualified. For cluster onboarding, record the separate
cluster-private account provisioning and configure/start/status results. Never record raw `launchctl print` output, UIDs, account
names, IP addresses, client files or join envelopes.
