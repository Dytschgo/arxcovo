# Onboarding the Mac mini and the Linux host (owner runbook)

Status: 2026-11-28. The runbook was written against main `4eb24e29` plus the
launchd parser and the Linux cluster owner commands (`service cluster-config`
and the `service configure` cluster options). The pre-onboarding checklist
below was checked against main `a6e7205c`, which includes ADR 0080. It covers
the two hosts arriving around 2026-12-01: an Apple Silicon **Mac mini (macOS)**
and an **x86_64 Linux host (Ubuntu or Debian with systemd 254 or newer)**.
Every command was checked against the source named next to it. None of them
has been run on either machine yet: real Mac mini and Linux host onboarding
is **unverified on real hardware**. Record each real result in docs/PROGRESS.md.

Steps marked **(admin)** need `sudo`. Everything else runs as your normal
login. Never paste a password, token, join envelope or client file into chat,
an issue, a command line or a log. Replace `<...>` placeholders with your own
local values; do not commit them.

## What works today and what does not

| Capability | Linux host | Mac mini | Source |
| --- | --- | --- | --- |
| Binary layout and `service install/start/stop/status/uninstall` | Implemented and unit tested | Implemented and unit tested; launchd absence pinned from hosted macOS evidence, loaded-job grammar synthetic | `service/owner_plan.rs`, `owner_unix.rs`, `owner_query.rs` |
| `service configure` and `client-config new` | Implemented | Implemented; standard rights only | `service/owner_cli.rs`, `config.rs` |
| Local MCP (`arxd mcp-stdio`) to the installed service | Implemented | Implemented | `main.rs` |
| Agent commands as the dedicated build account (installed service) | Not available: the installed executor is inert and reports `execution.available: false` | Not available: no macOS UID-sweep executor; post-v1 | `service/executor.rs` (`Execution::configured`) |
| Cluster join (join code, cluster CA, mutual TLS, Raft) | Implemented in source for Linux; foreground and supervised worker; container-tested only | **Not available**: the cluster runtime is Linux-only, and macOS refuses a `cluster` service setting | `service/cluster_runtime.rs`, `cluster/consensus/bound_start.rs`, `service/config.rs` |
| Owner CLI that writes the cluster installation file and the service `cluster` setting | Supports foreground and installed systemd activation with standard rights (Linux step 6d). Installed onboarding is **unverified on real hardware** | Refused (`cluster-config-unsupported`, `service-config`) | `service/cluster_install.rs`, `cluster_runtime/install.rs`, `config.rs` |
| Test VMs (QEMU/KVM on Linux, HVF on Mac) | M4 is Windows/WHPX first; Linux KVM path unverified | QEMU HVF and Apple Virtualization.framework guests: post-v1 | KICKOFF, ROADMAP |
| Installed boot behaviour, real launchd/systemd output on these machines | **unverified on real hardware** | **unverified on real hardware** | ADR 0014 |

So the first useful milestone on each machine is: the service installs, starts,
reports `running`, and Claude Code reaches it through `mcp-stdio` with
`list_hosts`. Agent command execution and multi-host joining follow later.

## Before you start (both machines)

Run the [pre-onboarding read-only checklist](#pre-onboarding-read-only-checklist)
before `service install`, `service configure`, `service cluster-config`, or
`service start`. It changes nothing on the host.

1. Download or build the `arxd` binary for the target from a reviewed main
   commit. Note the commit hash; you will record it with the result.
2. Decide the build account name. This guide uses `arxcovo`, matching
   [service-install.md](service-install.md). It must be a standard account,
   never an administrator, and it must have no sudo rule.
3. Check reachability between the new host and an existing host. Over Tailscale
   (if both machines are in your tailnet):

   ```sh
   tailscale status
   tailscale ping <other-host-name>
   ```

   Over the LAN, use `ping <other-host-lan-address>`. Cluster peer and
   enrollment ports come from the private cluster file (Linux step 6); once
   they are chosen, check them with `nc -vz <other-host-address> <port>`.
   Do not open those ports to the internet. A cluster join needs both Linux
   hosts on one LAN subnet; Tailscale addresses cannot satisfy the join route
   check (Linux step 6c and checklist item 5).

## Pre-onboarding read-only checklist

Use this list on the Linux host and on the Mac mini before the owner commands
that enforce these rules. Account and directory rows apply once those objects
exist. The systemd unit and the launchd plist have one expectation before
`service install` and another after it. Every command is read-only: there is
no `sudo` mutation, and placeholders stay in `<angle-brackets>`. Never paste
passwords, tokens, client files, join envelopes, raw `launchctl print` output,
account UIDs, or host addresses into chat, an issue, or a log.

Each row has three parts: the command, the output on a prepared host, and the
exact `arxd` failure. Owner failures print `arxd: <token>` on stderr and exit
with the code in `service/owner_cli.rs`. Where the source has no token, the
row says so and names the function that was checked. Real output on these two
machines is **unverified on real hardware**.

### 1. Account, UID, shell, and admin or control-group rules

Linux lookup is `service/native_unix.rs` `account`: UID below 1000, an empty
shell, or a shell ending in `nologin` or `false` returns `Error::Identity`.
Membership of GID 0 or of the groups `sudo` or `wheel` sets `administrative`.
`service cluster-config` maps that resolver error, and an administrative
`arxd-cluster` or build account, to `cluster-config-account`
(`service/cluster_runtime/install.rs` `resolve`). `Roles::qualify` in
`service/cluster_owner.rs` requires four distinct UIDs, the operator in the
control group, and the agent and build accounts outside it.

macOS lookup is `service/native_macos.rs` `account` and
`service/native_macos_policy.rs` `classify`. The record must be a local
OpenDirectory user (`node` `/Local/Default`, no `OriginalNodeName`), with UID
at least 501 and below 2147483647, primary GID other than 0, and shell exactly
`/bin/zsh`, `/bin/bash`, `/bin/sh`, `/bin/ksh`, `/bin/csh`, or `/bin/tcsh`.
`administrative` is membership of the group at GID 80, which must be named
`admin`.

#### Linux

Run the `id` and `getent` commands for `arxcovo`, `arxd-cluster`,
`arxd-operator`, and `<your-login>`, except where a row names one account.

**UID and login shell.**

- Command: `id <account>` and `getent passwd <account>`
- Expected: `id` shows `uid=<uid>(<account>)` with `<uid>` at least 1000.
  `getent` prints seven colon-separated fields. Field 3 is that same UID.
  Field 7 is non-empty and does not end in `nologin` or `false`.
- If wrong: `sudo <binary> service configure` prints `arxd: service-identity`
  (exit 3). `sudo <binary> service cluster-config` prints
  `arxd: cluster-config-account` (exit 3).

**Build account and `arxd-cluster` are outside `sudo`, `wheel`, and GID 0.**

- Command: `id arxcovo`, `id arxd-cluster`, and `getent group sudo wheel arxd-control`
- Expected: neither `groups=` list contains `sudo`, `wheel`, or group id 0.
  A `sudo` or `wheel` line that exists does not name either account. Ubuntu
  and Debian often have no `wheel` group; a missing `wheel` line is the
  prepared case (`getgrnam_r` treats a missing group as not administrative).
- If wrong: `service cluster-config` prints `arxd: cluster-config-account`
  (exit 3). `service configure --rights standard` for an administrative build
  account prints `arxd: service-rights` (exit 3), from `config.rs`
  `execution_preflight`. An administrative `arxd-cluster` on
  `service configure --cluster-config` prints `arxd: service-identity`
  (exit 3), from `config.rs` `from_request`.

**`arxd-cluster` has its own primary group.**

- Command: `id -gn arxd-cluster` and `getent group arxd-cluster`
- Expected: `id -gn` prints `arxd-cluster`. That group's numeric GID equals
  field 4 of `getent passwd arxd-cluster`. The service worker keeps this
  primary GID and clears supplementary groups (`cluster_runtime.rs`
  `Child::spawn`, ADR 0047).
- If wrong: primary GID 0 is administrative, so `service cluster-config`
  prints `arxd: cluster-config-account` (exit 3). After the installation file
  exists, a changed primary GID makes `service configure` print
  `arxd: service-config` (exit 3), from `Child::preflight` and
  `qualify_parent`. Another non-admin primary group is still the wrong
  prepared host: the worker will `setgid` to whatever primary GID is recorded.

**`arxd-operator` is in `arxd-control`; the build account and the agent are not.**

- Command: `getent group arxd-control` and `id arxd-operator`, `id arxcovo`,
  `id <your-login>`
- Expected: the `arxd-control` member list contains `arxd-operator` and omits
  `arxcovo` and `<your-login>`. The operator may be an administrator. The
  agent account is the login that runs `mcp-stdio`; the check on it is this
  group, not administrator membership (`resolve` allows an administrative
  agent).
- If wrong: `service cluster-config` prints `arxd: cluster-config-account`
  (exit 3), from `Roles::qualify`.

**Four distinct UIDs.**

- Command: `id -u arxd-cluster`, `id -u arxd-operator`, `id -u <your-login>`,
  and `id -u arxcovo`
- Expected: four different decimal UIDs, each at least 1000, and none of them
  `0`.
- If wrong: `service cluster-config` prints `arxd: cluster-config-account`
  (exit 3), from `ids_valid` and `Roles::qualify`.

**Build home is outside `/home`.**

- Command: `getent passwd arxcovo`
- Expected: field 6, the home directory, is outside `/home`. This guide uses
  `/var/lib/arxcovo-build`. The standard-rights drop-in sets `ProtectHome=yes`
  (`packaging/linux/50-arxcovo-standard-rights.conf`, ADR 0009), which hides
  `/home` from the service and from build children.
- If wrong: home placement under `/home` has no owner-CLI token. A build
  workspace that overlaps `/etc/arxcovo` or `/var/lib/arxcovo` makes
  `service configure` print `arxd: service-identity` (exit 3), because
  `execution_preflight` maps `workspace_disjoint` failure to
  `PreflightFailed` and then to `Error::Identity`.

**No sudoers rule for the build account or `arxd-cluster`.**

- Command (admin, read-only): `sudo grep -R -n -E -e '<account>' -- /etc/sudoers /etc/sudoers.d`
  once for `arxcovo` and once for `arxd-cluster`
- Expected: no output. Leave any matching line on the machine; do not copy it.
- If wrong: `account()` reads the local passwd database and group membership.
  A sudoers rule is outside that lookup, so there is no owner-CLI token for
  the file. The group check above is the token `arxd` does print.

#### Mac mini

**UID, primary group, shell, and local directory node.**

- Command: `id <account>` and
  `dscl . -read /Users/<account> UniqueID PrimaryGroupID UserShell OriginalNodeName`
  for `arxcovo` and for `<your-login>`
- Expected: `UniqueID` is at least 501. `PrimaryGroupID` is not 0. `UserShell`
  is one of `/bin/zsh`, `/bin/bash`, `/bin/sh`, `/bin/ksh`, `/bin/csh`, or
  `/bin/tcsh`. There is no `OriginalNodeName` value. On a local account,
  `dscl` reports that the key is absent; that absence is the prepared record.
  `id` shows the same UID.
- If wrong: `sudo <binary> service configure` prints `arxd: service-identity`
  (exit 3). `classify` also refuses UID 65534, a name that starts with `_`,
  the name `root`, and a directory node other than `/Local/Default`. macOS
  `service cluster-config` prints `arxd: cluster-config-unsupported` (exit 7)
  before it observes any account.

**Build user is outside the `admin` group (GID 80) and outside primary GID 0.**

- Command: `dscl . -read /Groups/admin PrimaryGroupID` and
  `dseditgroup -o checkmember -m arxcovo admin` and `id arxcovo`
- Expected: `PrimaryGroupID: 80`. `dseditgroup` reports that `arxcovo` is not
  a member of `admin`. `id arxcovo` omits `admin`, gid 80, `wheel`, and gid 0.
- If wrong: membership of `admin` with `--rights standard` prints
  `arxd: service-rights` (exit 3). Primary GID 0, or a GID 80 group that is
  not named `admin`, prints `arxd: service-identity` (exit 3). Supplementary
  `wheel` membership is a preparation rule; `native_macos.rs` does not query
  `wheel`.

**Build and client UIDs differ.**

- Command: `id -u arxcovo` and `id -u <your-login>`
- Expected: two different decimal UIDs, each at least 501.
- If wrong: a missing account or a record `classify` refuses prints
  `arxd: service-identity` (exit 3). `service configure` stores the two
  identities and does not compare them to each other on macOS. The prepared
  host still uses the standard build account and the separate login that
  runs `mcp-stdio`.

**No sudoers rule for `arxcovo`.** Same read-only `sudo grep` as on Linux,
with `<account>` set to `arxcovo`. Expected: no output. `native_macos.rs`
decides `administrative` from the `admin` group only, so a sudoers rule has
no separate owner-CLI token.

### 2. Directory modes, ownership, and POSIX ACL absence

Modes below are what `stat` prints (`755`, `700`, `2710`), which are the
numeric modes `0755`, `0700`, and `2710`.

#### Linux cluster layout

`Settings::vetted_layout` in `service/cluster_runtime.rs` requires each
private directory, and the parent of the custody directory, to be mode
`0700` and owned by the `arxd-cluster` UID. The control directory must be
mode `2710`, owned by that UID, with group equal to the control-group GID.
`install.rs` `qualify_parent` requires `/etc/arxcovo-cluster` to be a
directory owned by root and not group- or world-writable. Ancestors must be
owned by root or `arxd-cluster` and not group- or world-writable unless they
are root-owned and sticky (`stable_ancestors`). `no_extended_acl` and
`cluster_owner.rs` `no_acl` refuse `system.posix_acl_access` and
`system.posix_acl_default`. Opens use `O_NOFOLLOW`. A failure of these layout
checks prints `arxd: cluster-config-layout` (exit 3). The paths must also stay
disjoint from the ordinary service roots `/etc/arxcovo`, `/var/lib/arxcovo`,
`/usr/local/libexec/arxcovo`, and `/run/arxcovo` (same token). `/home` is the
`ProtectHome=yes` rule from item 1, not a separate layout token.

- Command: `stat -c '%a %U:%G' /etc/arxcovo-cluster /var/lib/arxcovo-cluster /var/lib/arxcovo-cluster/workspace /var/lib/arxcovo-cluster/state /var/lib/arxcovo-cluster/credentials /var/lib/arxcovo-cluster/wrap /var/lib/arxcovo-cluster/history /var/lib/arxcovo-cluster/pki /var/lib/arxcovo-cluster/pki/custody /var/lib/arxcovo-cluster/control`
- Expected: `/etc/arxcovo-cluster` and `/var/lib/arxcovo-cluster` print
  `755 root:root`. The seven private directories, including `pki/custody`,
  print `700 arxd-cluster:arxd-cluster`. `control` prints
  `2710 arxd-cluster:arxd-control`.
- If wrong: `arxd: cluster-config-layout` (exit 3).

**No POSIX ACL and no symlink.**

- Command: `getfacl -p /etc/arxcovo-cluster /var/lib/arxcovo-cluster /var/lib/arxcovo-cluster/workspace /var/lib/arxcovo-cluster/state /var/lib/arxcovo-cluster/credentials /var/lib/arxcovo-cluster/wrap /var/lib/arxcovo-cluster/history /var/lib/arxcovo-cluster/pki /var/lib/arxcovo-cluster/pki/custody /var/lib/arxcovo-cluster/control` and `ls -ld` on those same paths. `ls -ld` is the ACL signal when `getfacl` is not installed.
- Expected: each `getfacl -p` block has only the owner, group, and other
  entries (`user::`, `group::`, `other::`). There is no named user or group
  entry, no `mask:`, and no `default:` entry. Each `ls -ld` line starts with
  `d`, has no `+` after the mode, and has no `->`.
- If wrong: `arxd: cluster-config-layout` (exit 3).

**Disjoint from the service roots and from `/home`.**

- Command: `stat -c '%n %F' /etc/arxcovo-cluster /var/lib/arxcovo-cluster /home`
- Expected: both cluster paths print `directory`. Neither path is `/home` or
  a directory under `/home`. Before `service install`, `/etc/arxcovo` and
  `/var/lib/arxcovo` may be absent. When they exist, the cluster paths are
  not equal to them and not nested inside them, and they are not nested
  inside the cluster paths. The guide's build home `/var/lib/arxcovo-build`
  is a sibling of `/var/lib/arxcovo`, not a child of it.
- If wrong: overlap with a service root prints `arxd: cluster-config-layout`
  (exit 3) from `cluster-config`, and a build workspace with that overlap
  prints `arxd: service-identity` (exit 3) from `service configure`. A path
  under `/home` follows the `ProtectHome=yes` note in item 1.

#### Mac mini service directories

`check_unix_ancestor` in `service/layout.rs` allows a root-owned macOS
ancestor whose mode has no set-id bit and no group or other write
(`mode & 07022 == 0`). `0755` `root:wheel` matches. `Fs::ancestor` in
`service/owner_unix.rs` also rejects an ACL on the opened directory.

- Command: `stat -f '%Lp %Su:%Sg' "/Library/Application Support/Arxcovo" "/Library/Application Support/Arxcovo/libexec"` and `ls -lde "/Library/Application Support/Arxcovo" "/Library/Application Support/Arxcovo/libexec"`
- Expected: both `stat` lines are `755 root:wheel`. Each `ls -lde` line is a
  single directory line with no extra ACL line under it.
- If wrong: `sudo <binary> service install` or `service start` prints
  `arxd: service-permissions` (exit 4) while walking to the binary.

### 3. systemd version and unit or drop-in presence (Linux)

The unit embedded by `service install` is `packaging/linux/arxd.service`. It
sets `DelegateSubgroup=supervisor`, which needs systemd 254 or newer
(`packaging/README.md`, ADR 0009). The standard-rights drop-in is
`packaging/linux/50-arxcovo-standard-rights.conf`, installed at
`/etc/systemd/system/arxd.service.d/50-arxcovo-standard-rights.conf`. ADR 0080
keeps that capability set for the installed cluster worker:
`CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_CHOWN`.

`arxd` does not parse `systemctl --version`. Its manager query is
`systemctl show --property=LoadState,ActiveState,FragmentPath,DropInPaths arxd.service`
(`owner_query.rs` `SYSTEMD_QUERY`). `owner_query::systemd` returns `Unknown`
unless `LoadState` is `loaded` or `not-found` and the fragment and drop-in
paths are empty or exactly the two paths above. `Unknown` becomes
`Error::Manager`. `masked`, or any other fragment or drop-in path, becomes
`Query::Foreign`.

**Version.**

- Command: `systemctl --version`
- Expected: the first line reports systemd 254 or a newer release.
- If wrong: there is no token from the version command itself. A unit that
  does not load as ours makes `sudo <binary> service status` print
  `arxd: service-manager` (exit 1). A masked unit, or a fragment or drop-in
  path other than the two paths above, prints
  `arxd: service-foreign-registration` (exit 1).

**Unit and drop-in files.**

- Command: `stat -c '%a %U:%G' /etc/systemd/system/arxd.service /etc/systemd/system/arxd.service.d/50-arxcovo-standard-rights.conf` and `ls -ld` on those two paths
- Expected before `service install`: both paths are absent (`stat` and
  `ls` fail for each missing path). Expected after install: both `stat`
  lines are `644 root:root`. Each `ls -ld` line is a regular file (`-`),
  with no `+` and no `->`.
- If wrong: `bytes` requires a regular file, one hard link, owner and group
  root:root, mode `0644`, and no POSIX ACL. A failure of that check, or
  bytes other than the embedded unit or drop-in, makes `service status`,
  `service start`, and the other owner verbs print
  `arxd: service-foreign-registration` (exit 1) (`owner_unix.rs` `artifact`).
  A symlink fails `openat` with `O_NOFOLLOW` and prints
  `arxd: service-permissions` (exit 4).

**Capability line, after install.**

- Command: `grep -F 'CapabilityBoundingSet=' /etc/systemd/system/arxd.service.d/50-arxcovo-standard-rights.conf`
- Expected: `CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_CHOWN`
- If wrong: the drop-in bytes differ from `owner_plan::DROPIN`, so the owner
  command prints `arxd: service-foreign-registration` (exit 1).

**Manager state.**

- Command: `systemctl status arxd.service` and `sudo <binary> service status`
- Expected before install: `systemctl status` reports that the unit is not
  found, and `arxd service status` prints `not-installed`. Expected after
  install and before `service start`: systemd shows the unit inactive, and
  `arxd service status` prints `stopped`. Record that single token. The
  prose from `systemctl status` is not the contract; `linux_status` is.
- If wrong: `arxd: service-manager` (exit 1) or
  `arxd: service-foreign-registration` (exit 1), as above. A loaded unit
  whose `ActiveState` is not one of `active`, `reloading`, `activating`,
  `deactivating`, `inactive`, or `failed` is `service-manager`.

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

- Command: `stat -f '%Lp %Su:%Sg' "/Library/Application Support/Arxcovo/libexec/arxd"` and `xattr -l "/Library/Application Support/Arxcovo/libexec/arxd"`
- Expected after the binary is installed: `stat` prints `755 root:wheel`.
  `xattr -l` prints no `com.apple.quarantine` line.
- If wrong: `Policy::BinaryIntegrity` requires UID 0, GID 0, and
  `mode & 07022 == 0` (`layout.rs` `check_protection`). A binary that fails
  that check prints `arxd: service-permissions` (exit 4) from `Fs::verify`.
  `arxd` does not read `com.apple.quarantine`; `native_macos.rs` `empty_acl`
  is the ACL check. Clear a quarantine attribute only after you have
  inspected the file, as the install step describes.

**launchd job, without pasting `launchctl print`.**

- Command: `sudo <binary> service status`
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
check. The route check is separate. `cluster_runtime.rs` `interfaces` keeps
addresses on interfaces with `IFF_UP` and derives a prefix from the netmask.
`reachable` requires `--peer` to be one of those addresses. For a joiner,
`covers` then requires `--issuer-peer` to lie in that interface's prefix. A
`/32` contains only its own address, so it cannot contain the founder's
address. `covers` allows a prefix of 31 or 32 to match a host inside that
prefix, and for a wider prefix it also rejects the network and broadcast
addresses. The founder file has no issuer; it still requires `--peer` on an
up interface.

Run this on the joiner, using the LAN address you will pass as `--peer` and
the founder's LAN peer address. `ip route get` and `nc` are manual checks.
`arxd` uses `getifaddrs`, not the routing table and not a TCP connect.

- Command: `ip -o addr show up`
- Expected: the address you will pass as `--peer` is on an `UP` interface
  with a LAN prefix such as `/24`. A separate `UP` interface with a `/32`
  prefix is a Tailscale address; that address cannot be `--peer` for a
  joiner whose founder uses a different address.
- If wrong: `service cluster-config` prints `arxd: cluster-config-address`
  (exit 3) from `install.rs` `reachable`.

- Command: `ip route get <founder-lan-ip>`
- Expected: the printed device is the LAN interface from the previous
  command, and the founder address falls inside that interface's prefix.
- If wrong: same token when the founder address is outside the prefix of
  the interface that holds `--peer`. A route that merely leaves through a
  `/32` interface is that failure.

- Command: `nc -vz <founder-lan-ip> <peer-port>`
- Expected: the command exits 0 and reports the port reachable. Use the
  peer port you will put in `--issuer-peer`, such as the guide's `7400`.
- If wrong: `cluster-config` does not dial the founder, so a refused
  connect has no `arxd` token. Restore reachability before
  `cluster-control join`. An issuer that fails `covers` still prints
  `arxd: cluster-config-address` (exit 3). An issuer equal to this host's
  `--peer` or `--enrollment` prints `arxd: cluster-config-argument` (exit 3).

## Linux host (x86_64, systemd 254 or newer)

Fixed paths (`service/layout.rs`, `owner_query.rs`):

| Item | Path |
| --- | --- |
| Binary | `/usr/local/libexec/arxcovo/arxd`, `root:root 0755` |
| Unit | `/etc/systemd/system/arxd.service` |
| Standard-rights drop-in | `/etc/systemd/system/arxd.service.d/50-arxcovo-standard-rights.conf` |
| Config | `/etc/arxcovo/arxd.json` (private, root) |
| State | `/var/lib/arxcovo` |
| Local endpoint | `/run/arxcovo/arxd.sock` (systemd creates `/run/arxcovo` at each start) |

1. Confirm systemd is new enough: `systemctl --version` must show 254 or later.
2. **(admin)** Create the build account and its workspace (home outside
   `/home`, because the drop-in hides `/home` from builds):

   ```sh
   sudo useradd --create-home --home-dir /var/lib/arxcovo-build --shell /bin/sh arxcovo
   sudo -u arxcovo mkdir /var/lib/arxcovo-build/work
   ```

   Do not use `--system` or a `nologin` shell. The native account lookup
   (`service/native_unix.rs` `account`) accepts only UIDs of 1000 or more with
   a login shell, so `service configure` would refuse such an account with
   `service-identity`. The password stays locked; never add a sudo rule.

3. **(admin)** Install the binary and register the service. Install never
   starts the daemon and leaves it off at boot.

   ```sh
   sudo install -o root -g root -m 0755 -D arxd /usr/local/libexec/arxcovo/arxd
   sudo /usr/local/libexec/arxcovo/arxd service install
   ```

4. As yourself, **without sudo**, create the private client file. It prints
   `claude-code=<hash>`; the hash is not secret, the file is.

   ```sh
   /usr/local/libexec/arxcovo/arxd client-config new --principal claude-code --out "$HOME/.arxcovo/client.json"
   ```

5. **(admin)** Configure, start and check:

   ```sh
   sudo /usr/local/libexec/arxcovo/arxd service configure --build-account arxcovo --client-account <your-login> --rights standard --workspace /var/lib/arxcovo-build/work --env PATH=/usr/local/bin:/usr/bin:/bin --env HOME=/var/lib/arxcovo-build --agent claude-code=<hash>
   sudo /usr/local/libexec/arxcovo/arxd service start
   sudo /usr/local/libexec/arxcovo/arxd service status
   ```

   `status` prints one token: `running`, `starting`, `stopping`, `stopped`,
   `failed` or `not-installed`. Errors print `arxd: <token>` with a fixed exit
   code; see [service-install.md](service-install.md). Add `--env
   CARGO_HOME=...` and `--env RUSTUP_HOME=...` once tools are installed for
   `arxcovo`.

6. **Cluster setup (Linux only).** The cluster runtime is Linux-only, so the
   first Linux host creates the cluster (the *founder*). A later Linux host
   joins it (a *joiner*). The Mac mini and Windows refuse every cluster
   command and setting. Four distinct local accounts are involved (ADR 0046):

   | Role | Account in this guide | Rule enforced in source |
   | --- | --- | --- |
   | Daemon | `arxd-cluster` (fixed name) | own primary group, not in `sudo`/`wheel` (`Child::spawn`) |
   | Operator | `arxd-operator` | member of the control group `arxd-control` |
   | Agent (local MCP) | `<your-login>` | not in `arxd-control` |
   | Build | `arxcovo` | not in `arxd-control`, not an administrator |

   Every account needs a UID of 1000 or more and a login shell. The native
   account lookup (`service/native_unix.rs` `account`) refuses system accounts
   and `nologin`/`false` shells. `useradd` leaves the password locked unless
   you set one.

   a. **(admin)** Create the control group and the two cluster accounts:

      ```sh
      sudo groupadd arxd-control
      sudo useradd --user-group --create-home --shell /bin/sh arxd-cluster
      sudo useradd --user-group --create-home --shell /bin/bash --groups arxd-control arxd-operator
      ```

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

   d. <a id="linux-step-6d"></a>**(admin) Start the installed cluster service.** Stop the service if
      it is running. Repeat your step 5 `service configure` command with
      these two options appended:

      ```sh
      --cluster-config /etc/arxcovo-cluster/cluster.json --cluster-intent create-founder
      ```

      Then start the service:

      ```sh
      sudo /usr/local/libexec/arxcovo/arxd service start
      sudo /usr/local/libexec/arxcovo/arxd service status
      ```

      Use `join` on a joiner. After the first successful founder start or
      join, stop the service and repeat `configure` with `recover-founder`
      or `recover-joiner` before starting it again.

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
      off start at boot. Correct the settings or repeat step 5
      `configure` without the two cluster options to remove the setting.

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
| Local endpoint | `/Library/Application Support/Arxcovo/run/arxd.sock` (the service creates `run`) |

1. **(admin)** Create a **standard** user `arxcovo` in System Settings › Users
   & Groups and a workspace folder under its home. Do not add it to `admin`
   or give it a sudoers rule; macOS supports standard rights only.
2. **(admin)** Install the binary:

   ```sh
   sudo install -d -o root -g wheel -m 0755 "/Library/Application Support/Arxcovo/libexec"
   sudo install -o root -g wheel -m 0755 arxd "/Library/Application Support/Arxcovo/libexec/arxd"
   ```

   `/Library/Application Support/Arxcovo` must stay `0755` so your login can
   reach the endpoint folder. If Gatekeeper quarantines a downloaded binary,
   inspect it before clearing the attribute yourself.
3. **(admin)** Register the daemon. Install first checks that the job is not
   loaded, runs `launchctl disable system/com.arxcovo.arxd`, then writes the
   plist, and finally confirms that `launchctl print` reports the job absent
   (`owner_plan.rs`). It does not load or start it.

   ```sh
   sudo "/Library/Application Support/Arxcovo/libexec/arxd" service install
   ```

4. As yourself, **without sudo**:

   ```sh
   "/Library/Application Support/Arxcovo/libexec/arxd" client-config new --principal claude-code --out "$HOME/.arxcovo/client.json"
   ```

5. **(admin)** Configure, start and check:

   ```sh
   sudo "/Library/Application Support/Arxcovo/libexec/arxd" service configure --build-account arxcovo --client-account <your-login> --rights standard --workspace <arxcovo-workspace> --env PATH=/usr/bin:/bin:/usr/sbin:/sbin --env HOME=<arxcovo-home> --agent claude-code=<hash>
   sudo "/Library/Application Support/Arxcovo/libexec/arxd" service start
   sudo "/Library/Application Support/Arxcovo/libexec/arxd" service status
   ```

   `start` runs `launchctl enable system/com.arxcovo.arxd` and then
   `launchctl bootstrap system /Library/LaunchDaemons/com.arxcovo.arxd.plist`
   when the job is not loaded. macOS status tokens: `not-installed`,
   `stopped`, `starting` (`spawn scheduled` or `starting`), `running`.
   `stopped` is ambiguous on purpose: it covers both a job that is not loaded
   while the matching plist is installed, and a loaded job whose launchd state
   is `not running` or `waiting`. The parser does not read launchd's last exit
   code, so `stopped` says nothing about why the daemon is not running.

   If `status` keeps printing `stopped` after `start`, the job is probably
   loaded but not running: `start` skips `bootstrap` for a loaded job. Run
   `service stop` and then `service start`, and check
   `/Library/Logs/Arxcovo/arxd.log` for why it exited.

   If `status` prints `arxd: service-manager` while the job is loaded, the real
   `launchctl print` output did not match the synthetic loaded grammar; status
   changes nothing. `stop` and `uninstall` re-query launchd at several points.
   A failure at the first query changes nothing, but a later failure can leave
   a partial stop: `disable` may already have run (the job will not start at
   boot), or `bootout` may already have stopped the job while the plist stays
   in place. Rerunning the same command is safe once the cause is fixed.
   Report the macOS version; the fix is a reviewed fixture, not a manual
   workaround.

   `arxd: service-foreign-registration` has two sources (`owner_unix.rs`
   `observe`). The first is an opened file at
   `/Library/LaunchDaemons/com.arxcovo.arxd.plist` whose bytes differ from
   Arxcovo's plist, or that fails the file-protection check even when its
   bytes match. The opened descriptor must be a regular file on a local
   filesystem with one hard link, owner and group `root:wheel`, mode `0644`,
   no ACL entries, and readable within the size limit. An opened file with
   a wrong mode such as `0600`, the wrong owner or group, or an opened
   non-regular descriptor reports `service-foreign-registration`. A path that
   fails `open` itself, other than a missing file (`ENOENT`), reports
   `service-permissions`, including a symlink (`O_NOFOLLOW`) and a
   Unix-domain socket. The second source is a launchd job with this label
   whose recognized `launchctl print` output (recognized structure and
   state, `owner_query.rs:396`) has a plist path, program, or arguments
   that differ from Arxcovo's. Unrecognized structure or state reports
   `service-manager` once the query is reached. Only `status` is
   strictly read-only. The other verbs check first and change nothing when
   that first check reports it, but they check again later (`owner_plan.rs`),
   and nothing is rolled back: `install` can report it at its final check,
   after it has created the private directories and state, run `disable` and
   published the plist; `start` can report it before `bootstrap`, after
   `enable` has run; `stop` and `uninstall` can report it before `bootout`,
   after `disable` has run, or after `bootout` has already stopped the job,
   and they never remove the plist in that case. Inspect the conflicting
   file or job yourself before rerunning.
6. Cluster join: not available on macOS in this version. The cluster runtime is
   Linux-only (`cluster/consensus/bound_start.rs`), `--cluster-config` exits
   with the config error on macOS, and the service refuses a `cluster`
   setting on macOS (`service/config.rs`). The Mac mini can run as a
   standalone host reached through its own `mcp-stdio` client.

## Connect Claude Code (both machines)

Register the stdio bridge in an unelevated Claude Code on that machine, using
the fixed binary path for the OS and quoting paths with spaces:

```text
claude mcp add --scope user arxcovo -- "<ABSOLUTE_ARXD_BINARY>" mcp-stdio --client-config "<PRIVATE_CLIENT_FILE>"
```

Then call `list_hosts` with `{}`. Expect host inventory (OS, architecture, CPUs,
RAM, disk) and `execution.available: false` with a fixed reason: dedicated
execution is not implemented for the installed service yet. Do not loosen file
modes to make the client connect.

## Stop, uninstall and upgrade

- `sudo <binary> service stop` stops the daemon and keeps it off at boot.
- `sudo <binary> service uninstall` disables, stops, proves the stop and then
  removes the unit or plist. It keeps the config, state, workspace and build
  account.
- Before replacing the binary with one whose unit or plist differs, run
  `service uninstall` with the **old** binary, then `service install` and
  `service start` with the new one; otherwise install refuses with
  `service-foreign-registration`.

## Evidence to record per machine

Record the binary commit, OS version, date, and for each of `install`,
`configure`, `start`, `status`, `stop`, `start` again and `uninstall`: the
exit code and the single status or error token. On the Mac mini, also record
whether `status` printed `running` (this is the first real check of the
loaded-job grammar). Never record raw `launchctl print` output, UIDs, account
names, IP addresses, client files or join envelopes.
