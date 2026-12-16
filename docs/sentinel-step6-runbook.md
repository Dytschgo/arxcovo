# Sentinel Step 6 qualification runbook (draft)

Status: **draft plan, not authorized and not executable yet.** Prepared against
`main` `6d64cb27cb420ee2a0f031350438f6cedc90c8d5` (2026-12-16) from source,
documents and a non-root, read-only
[dry run](#14-what-the-non-root-dry-run-found) on Sentinel. No card or root
command was run there.

Every installed Linux host path, KVM, Sentinel, `LH-07`, `LH-08` and every Path A
card below is **unverified on real hardware**.

This document grants **no authority** to run anything on Sentinel. Each root card
needs Dylan to type `Authorized` for that one card, in the exact Sentinel execution
thread.

**The plan cannot run end to end today.** Some components it needs do not exist in
this repository. Read [Owner escalations](#owner-escalations-required-before-first-card)
first.

Related: [readiness runbook (LH-06)](sentinel-test-vm-readiness.md),
[operator evidence](linux-test-operator-evidence.md),
[Linux hosts plan](linux-hosts-plan.md),
[ADR 0088](adr/0088-homelab-agent-sudo-via-secret-cards.md),
[ADR 0093](adr/0093-sentinel-scoped-passwordless-sudo.md),
[ADR 0100](adr/0100-linux-test-v1-composition-and-userspace-producers.md),
[ADR 0101](adr/0101-limited-root-service-handshake.md),
[ADR 0102](adr/0102-installed-guest-records-and-media.md).

Placeholders: `<sentinel-host>`, `<owner-user>`, `<owner-group>`, `<release-dir>`,
`<card-dir>`, `<secret-file>` and names in the same form. Real values, raw host
paths, IDs and command output stay owner-private.

## 1. Scope, honesty boundary and prerequisites

### 1.1 Entry gate: Step 5 PASS on one frozen commit

No card opens until the [Step 5 whole-path review](linux-test-step5-checklist.md#5-step-5--step-6-sign-off-record)
records **PASS** on one final frozen commit. The record must name:

| Item | Required content |
| --- | --- |
| Frozen commit | Full SHA |
| Proof 1 (static SQLite) | Run link on that commit |
| Proof 2 (paired NSS) | Run link on that commit |
| Proof 3 (ELF entry) | Run link on that commit |
| Shipping `arxd` | SHA-256 of the exact file to be installed |
| Shipping `arxcovo-b1` | SHA-256 of the exact file to be installed |
| Launch closure | [Closure digest](../packaging/linux/test-private/stage-manifest.md#launch-closure-assetslaunch_closure) over those two images |
| `arx-lookup`, `release.sha256` | SHA-256 of each, from the same build |

The installed bytes must be the reviewed bytes. No reproducible-build guarantee is
recorded, so a rebuild on Sentinel counts as a new artifact until its digests equal
the record. Either transfer the reviewed files, or have Step 5 record the digests
(and `verify_entry` results) of the Sentinel build.

At the base commit of this draft, Step 5 is not signed off.
[#1021](https://github.com/Dytschgo/arxcovo/pull/1021) (ready for review, head
`c94da46c89351b43e2e8396baaa9ac34bc63ff20` when this was written) carries the two
ADR 0102 code gaps (capture time and seed fs-verity sealing) and is not merged.
Several [escalations](#owner-escalations-required-before-first-card) would change
`arxd` or its unit, so settle them **before** the freeze or Step 5 runs again.

### 1.2 Rules for every root step

From [ADR 0088](adr/0088-homelab-agent-sudo-via-secret-cards.md):

- One root step, one card. Never a booked batch. The next card is requested only
  after the previous card's evidence is reviewed.
- The coordinator tells oversight before opening a card. Each card expires after
  **15 minutes**.
- Dylan types `Authorized` in the Sentinel execution thread for that card.
- The password is used once, on the stdin of one `sudo -S`. It is never stored,
  logged, echoed or passed as an argument.
- The script is rendered with its private values, independently reviewed, and
  hash-pinned. The host checks SHA-256 before `sudo` starts it.
- `sudo -k` follows. `sudo -n true` must then fail. `/etc/sudoers.d` is compared
  before and after. No card creates a sudoers entry or a sudo-capable account.
- An audit line goes to `D:\Temp\arx-homelab\`: UTC time, host alias, card ID,
  script hash, exit code, sudo-cleared result, sudoers comparison. Full output
  goes to owner-only logs.
- A failed card stops. No agent retry. Report the evidence.

The [ADR 0093](adr/0093-sentinel-scoped-passwordless-sudo.md) grant covers the one
exact `service status` command and nothing else. Do not assume it is deployed. It
pins the `arxd` digest, so it stops matching after an upgrade. No card here edits it.

The scripts below are **outlines**. No card script exists in this repository, and
ADR 0088's six historical blocks do not cover any of these steps.

#### Common invocation

`<card-script>` is `<card-dir>/<card-id>.sh`, `<card-sha256>` its reviewed digest.
`<loader>` is this fixed text, reviewed with each card. It copies the script into
root custody and checks the digest again, so a later change to the owner-writable
file cannot run.

```sh
set -euo pipefail; umask 077; f=$(mktemp /run/arx-card.XXXXXX); trap "rm -f -- \"\$f\"" EXIT
cat -- "$1" > "$f"; echo "$2  $f" | sha256sum -c --quiet; bash "$f"
```

Remote command, run once with `<secret-file>` (the card's one-use secret) on stdin:

```sh
ssh <owner-user>@<sentinel-host> '
  echo "<card-sha256>  <card-script>" | sha256sum -c --quiet || exit 70
  sudo -k
  sudo -S -p "" /usr/bin/bash -c '"'"'<loader>'"'"' _ "<card-script>" "<card-sha256>"
  rc=$?
  sudo -k
  if sudo -n true 2>/dev/null; then echo sudo_cleared=FAIL; rc=71; else echo sudo_cleared=pass; fi
  exit $rc' < "<secret-file>"
```

The leading `sudo -k` matters: with cached credentials the password line would
reach the root script's stdin instead.

The quoting above shows the order of operations. The rendered command is part of
the reviewed card and is tested with a harmless script and no password first.

Every card script starts with this envelope:

```sh
set -euo pipefail; umask 077; export LC_ALL=C PATH=/usr/bin
snap() {
  find /etc/sudoers.d -mindepth 1 -printf '%f %y %U:%G %m %s\n' | sort
  find /etc/sudoers.d -type f -exec sha256sum {} + | sort
}
before=$(snap)
trap 'rc=$?; if [ "$before" = "$(snap)" ]; then echo sudoers_d=unchanged; else echo sudoers_d=CHANGED; rc=72; fi; exit $rc' EXIT
[ "$(cat /etc/machine-id | sha256sum | cut -c1-64)" = "<machine-id-sha256>" ] || exit 73
```

### 1.3 Non-root dry run (no card, no password)

Run as the installing owner (non-root UID, expected `1000`) from the reviewed
checkout, after the [LH-06 target match](sentinel-test-vm-readiness.md#non-root-observations)
passes. Record `pass`, `refuse` or `unknown` per row. Any `refuse` or `unknown` on
a row a card depends on blocks that card.

| # | Check | How (read-only unless noted) | Pass |
| --- | --- | --- | --- |
| D1 | Identity | `id -u`, `id -g`, `id -G` | Non-root, equals the enrolled owner |
| D2 | Release build | `python3 -I -B scripts/build-linux-release.py --out-dir <release-dir> --target-dir <build-dir>`, both owner directories on disk, not the `/tmp` tmpfs | Exit 0, both entry audits pass |
| D3 | Digests | `sha256sum` of the four release files | Equal the [Step 5 record](#11-entry-gate-step-5-pass-on-one-frozen-commit) |
| D4 | systemd profile | Manager `Version`; `pacman -Q systemd`, `systemd-libs`, `filesystem`, one at a time | `262.1-1-arch`; `262.1-1`, `262.1-1`, `2025.10.12-1` |
| D5 | Environment profile | `systemctl show-environment`; `/etc/locale.conf`; `sha256sum` of the `10-arch` generator; no other system environment generator | Exactly [row 2](adr/0101-limited-root-service-handshake.md#two-profile-systemd-table-2026-12-14), including `PATH` and `LANG` |
| D6 | Pending upgrades | `pacman -Qu` against the current local database. Never `-Sy` | No pending change to the three held packages |
| D7 | Kernel | `uname -r` | `>= 5.18.0` (`MIN_EXCLOP_KERNEL`) |
| D8 | Filesystems | `findmnt` and `stat -f` per [readiness](sentinel-test-vm-readiness.md#effective-limits-data-mount-and-workload-separation); kernel Btrfs, ext4 quota and fs-verity support for the approved mounts | Matches the approved layout. Unproven support is `unknown` |
| D9 | cgroup v2 | `findmnt /sys/fs/cgroup`; unit and ancestor `cgroup.controllers` | cgroup2 with `cpu cpuset memory pids` delegable |
| D10 | KVM | [Login visibility](sentinel-test-vm-readiness.md#kvm-visibility-and-access). Then, only if the coordinator allows opening the device, one `KVM_GET_API_VERSION` ioctl as the owner | API `12`. This is login access, not confined child access |
| D11 | Bus and account sources | `dbus-broker` and `systemd-userdbd` state through bus reads; `/etc/nsswitch.conf`; `stat /run/systemd/userdb/io.systemd.Multiplexer` | Both active; `passwd: files systemd`, `group: files [SUCCESS=merge] systemd` |
| D12 | Capacity | `df` for build, state and data targets; `free -b` | Disk cap and outer reserve hold. Host `MemAvailable` covers the 16 GiB owner reserve plus the staged guest and overhead memory. The [trace guest](#3-outside-guest-kernel-trace-for-the-shipping-credential-history) size decided under [E8](#decision-m-guest-memory-e8) plus emulator overhead is actually available |
| D13 | Current service | `GetUnit`, `GetUnitFileState`, [path collector](../scripts/sentinel-installed-paths.py) | Outgoing generation identified |
| D14 | Card scripts | For each rendered script: `bash -n`, `sha256sum`, then its `--check` mode | Syntax passes; every precondition readable without root passes |

Each card script must have a `--check` mode that runs before the envelope, changes
nothing, needs no root and prints one `pass`, `refuse` or `unknown` line per
precondition. A precondition that only root can read stays `unknown` until the card
and is checked first inside it.

### 1.4 What the non-root dry run found

Run on 2026-12-16 as the installing owner, with no `sudo` and no host-state
writes. Raw readings stay owner-private, and every row must be rechecked before
its card.

**Passed:** the systemd and environment profile matches
[row 2](adr/0101-limited-root-service-handshake.md#two-profile-systemd-table-2026-12-14)
exactly; the host kernel meets the `5.18.0` floor; `/dev/kvm` answers from the
owner login; the cgroup v2 controllers are enabled; `dbus-broker` and userdbd are
active; `exclusive_operation` reads `none`; the trim timer is disabled.

**Not run:** the release build, so there are no artifact digests or entry audits
from Sentinel.

| Gap | Finding | Handled by |
| --- | --- | --- |
| 1 | No `IgnorePkg` hold, and the local sync database predates newer published `systemd` releases | [Decision P](#decision-p-package-path-e9), [S6-01](#s6-01--hold-systemd-systemd-libs-filesystem) |
| 2 | An older `arxd.service` generation is installed and active | [1.5](#15-step-6-on-this-host-is-an-upgrade), [S6-03](#s6-03--retire-the-outgoing-arxd-generation), E10 |
| 3 | The pinned 32 GiB trace guest does not fit the host alongside its own use and the owner reserve | [Decision M](#decision-m-guest-memory-e8) |
| 4 | Missing: QEMU x86_64 system emulator, `edk2-ovmf`, `fsverity-utils`, `quota-tools`, `musl` and the `x86_64-unknown-linux-musl` Rust target | [Decision P](#decision-p-package-path-e9), [S6-02](#s6-02--install-named-missing-packages) |
| 5 | No dedicated ext4 TEST volume with group quota and `nodiscard`, and no `0750` outer Btrfs directory | [S6-05](#s6-05--provision-the-test-storage-volume) |
| 6 | `/tmp` is a tmpfs too small for a release build | A disk-backed build directory (D2), or option (c) in Decision P |

### 1.5 Step 6 on this host is an upgrade

This is an ADR 0101
[matched-generation upgrade](adr/0101-limited-root-service-handshake.md#matched-generation-upgrade-and-release-pins-2026-12-14),
**not a fresh install**. S6-02 and every later card assume an existing service,
configuration and state that must be preserved or retired in order.

The installed generation is older than `main`: its binary is dynamically linked,
there is no `arx-lookup`, and its unit has no post-stop cleanup. It therefore
cannot produce the activation-bound completion evidence that upgrade step 2
requires, and ADR 0101 says to refuse without it. S6-03 cannot pass until Dylan
decides E10.

## 2. The observation publisher and the other external contracts

### 2.1 What ADR 0102 requires

The [publisher contract](adr/0102-installed-guest-records-and-media.md#publisher-contract)
asks for all of:

- (a) a root-owned observer outside the guest and actor control, with no
  unrestricted access to journals, sockets or keys, and with publication limited
  to a temporary file and `linux-test-guest.v1`;
- (b) private boot and writer facts from an **authenticated** supervisor export or
  stage and activation handoff, including post-selection `replay_query`,
  `boot_epoch`, `activity_source` and `seed_verity_measurement`;
- (c) refresh every one to two seconds (reader limit five seconds), ten minutes of
  continuous owner inactivity, and outstanding cgroup demand;
- (d) the exact record, at most 4096 bytes, in the guest record codec;
- (e) atomic `0400 root:root` replacement with file and directory `fsync`;
- (f) fail-closed handling.

ADR 0102 is recorded as accepted by the
[#1020 R2 review](https://github.com/Dytschgo/arxcovo/pull/1020); its status line
still reads Proposed.

### 2.2 Can an existing stock Arch tool provide it? No

| Candidate | Covers | Missing |
| --- | --- | --- |
| `systemd-logind` idle hints | Part of (c), for sessions that report idleness | (b), (d), (e). Headless and SSH sessions do not give a dependable continuous-inactivity record |
| systemd cgroup accounting, `systemd-cgtop` | Raw samples for (c) | Reservation-level outstanding demand, (b), (d), (e) |
| `auditd`, eBPF or metrics agents | Events and samples | (b), (d), (e); no network probe receipt in the required form |
| Shell script with `install` and `mv` under a timer | Part of (e) | (b), exact codec, probe receipts, continuity across restarts |

No single tool or combination of stock tools satisfies all six. **A new reviewed
artifact is required.** A repository search also found no surface that exports the
private facts for (b): [ADR 0102](adr/0102-installed-guest-records-and-media.md#external-observations)
says the same. So the publisher alone is not enough; `arxd` needs a change too.

### 2.3 Proposed design (needs owner approval, see E1 to E3)

| Piece | Proposal |
| --- | --- |
| Source | A small standalone Rust crate in this repository, sharing the record codec with `arxd` so the two cannot drift |
| Install path | `/usr/local/libexec/arxcovo/arxcovo-guest-publisher`, root:root `0755`, with its own SHA-256 pin. It is not part of the three-binary `release.sha256` |
| Sampler unit | `arxcovo-guest-sampler.service`: tracks owner inactivity and cgroup demand, runs the network probes, holds the supervisor handoff. No write access to the state directory |
| Publisher unit | `arxcovo-guest-publisher.service`: receives one bounded candidate record on a private socket from the sampler, validates its shape, and does only the (e) sequence |
| Hardening (both) | `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, empty or minimal `CapabilityBoundingSet=` (measured, not assumed), `SystemCallFilter=`, no network for the publisher unit, no access to `/run/arxcovo` sockets or the SQLite files |
| Lifetime | Started and stopped on their own. **No drop-in and no dependency edit on `arxd.service`**: peers pin its exact single drop-in |
| Cards | [S6-08](#s6-08--install-the-observation-publisher) to install; removal in [S6-14](#s6-14--teardown-and-retained-custody) |

The unit sandbox settings must be checked against what the sampler reads; some
protections hide the cgroup or session facts it needs.

#### §(a): limiting directory rename rights

The record's directory is the staged storage `state_dir`, which also holds the
storage layout records recovery reads. File modes cannot limit create and rename to
two names.

| Option | Mechanism | Cost |
| --- | --- | --- |
| **A. Within ADR 0102** | Separate publisher step, as above. It is the only process with directory write access, takes no paths or names as input, and has two fixed names compiled in. Add `ReadWritePaths=` for that directory only, plus a Landlock ruleset and syscall filter | The limit to two names rests on **reviewed code**, not on the kernel. A compromised publisher could rename over storage state |
| **B. Dedicated subdirectory** | The record lives in a root-owned `guest/` subdirectory of the state directory; only that subdirectory is writable | Kernel-enforced. Changes the reader path and ADR 0102 §(e), so it needs an ADR amendment and new `arxd` bytes |

**Recommendation: B.** New `arxd` bytes are needed for (b) anyway, and B removes a
trust assumption instead of documenting it. A is the fallback if Dylan wants no
ADR change. Do not use a separate mount for B: the reader refuses cross-mount
resolution.

#### §(b): authenticated handoff of post-selection facts

A stage-time file cannot carry facts that exist only after the service selects a
boot. Proposed shape:

1. The supervisor listens on a private root-only `SOCK_SEQPACKET` socket under its
   runtime directory. It only sends; it accepts no values.
2. It authenticates the peer (`SO_PEERCRED`, pidfd, unit, invocation, executable
   digest pinned in the stage), and the publisher authenticates the supervisor the
   same way.
3. For each selection the supervisor sends one bounded message: stage digest, scope
   identity, writer grant, replay query, boot epoch, hierarchy, peak, validity,
   endpoints, `activity_source`, `seed_verity_measurement`, bound to the stage,
   activation, boot and writer epoch.
4. A new boot, writer epoch, activation or a dropped connection discards the facts.
   The publisher stops publishing and the reader refuses on age.

This is a new `arxd` endpoint and wire message. ADR 0102 names the requirement but
not the protocol, and ADR 0101's
[stop rule](adr/0101-limited-root-service-handshake.md#stop-rule-for-both-exceptions)
refers wire changes to the owner. `activity_source` and the seed measurement need
a defined origin in that design. Both sealing the seed and measuring it stay with
the in-repo writer; the publisher only echoes.

#### §(c): open definition

The owner's agent sessions on Sentinel run under the installing owner's own login
([ADR 0093](adr/0093-sentinel-scoped-passwordless-sudo.md), ADR 0091). `LH-07`
drives the VM from such a session. If any owner-login process counts as activity,
ten idle minutes can never coincide with the run. Dylan must define which signals
count as owner activity on a headless host (E3).

### 2.4 External root resource provisioner and related private components

The in-repo code expects private counterparts that are not in this repository:

| Component | Contract in the code | Note |
| --- | --- | --- |
| Resource provisioner | Baseline provisioning; `BoundObserver` (supplies `setup`), `RetireAdmission`, `CloneMedia`; sealed seed, VARS and linked disk | From [#1011](https://github.com/Dytschgo/arxcovo/pull/1011); see the [readiness note](sentinel-test-vm-readiness.md#effective-limits-data-mount-and-workload-separation) |
| Writer manager activation | Starts `arxd linux-test-writer-manager` with a control channel on stdin and the provisioning channel on stdout; installs `/run/arxcovo/writer-manager.v1.json` | `custody/helper/responder.rs` |
| Writer and quota observer units | Per-scope writer units; `arxd linux-test-quota-observer` with its view, leases and endpoint | Observer mount namespace is [N1](#1008-n1-to-n4) |
| Stage installer | Publishes the [five-file stage set](../packaging/linux/test-private/stage-manifest.md#stage-set) | Called the "private U installer" |
| Signing key custody | `linux-test activate` and `revoke` need records signed by the release `recovery_key` | Who holds the private key is not recorded here |

Without them, TEST stays closed: missing baseline provisioning refuses before the
first create, and a partial provisioner can fence the writer until restart.

### 2.5 Shipping P0 manager endpoint

`HostStorageProducers::stock` needs a **connected `AF_UNIX` `SOCK_SEQPACKET` socket
on `arxd.service`'s standard input**, with a root peer that answers the `Storage`
and `Census` requests (nine descriptors, the optional runtime directory, the writer
manager socket and a sealed bound record). The packaged
[`arxd.service`](../packaging/linux/arxd.service) sets no `StandardInput=`, so it
gets `/dev/null` and P0 closes TEST
([#1015](https://github.com/Dytschgo/arxcovo/pull/1015) review nit 5).

Reading the code and systemd's documented options, **no configuration-only way to
supply this socket was found** (not tested):

- the launch checks require `arxd.service` to have exactly one drop-in
  ([`unit_query.rs`](../crates/arxd/src/service/owner_agreement/unit_query.rs)), so
  a second drop-in refuses;
- `Sockets=` adds `LISTEN_*` variables, which entry validation forbids;
- `StandardInput=socket` with a single socket unit passes a listening socket,
  which the code refuses; accepted connections need a template unit;
- `StandardInput=file:` connects a stream socket, not seqpacket.

So the shipping service probably cannot reach P0, P1, B1 or P3 on any host. This
blocks the Option 2 trace itself, not only `LH-07`. It needs a design decision
(E4), most likely new `arxd` behavior, such as connecting to a root-owned socket,
with an ADR.

### Owner escalations required before first card

> **Bring these to Dylan first. Nothing below is approved.**
>
> | # | Decision needed | Why | Recommendation |
> | --- | --- | --- | --- |
> | **E1** | Approve a new publisher artifact **and** a supervisor export endpoint in `arxd` | No stock tool fits; no export surface exists. This is a new subsystem, which ADR 0102's [runbook gate](adr/0102-installed-guest-records-and-media.md#step-6-runbook-gate) sends to the owner | Approve, with an ADR for the handoff protocol |
> | **E2** | §(a) confinement: A or B | A relies on code review; B needs an ADR 0102 amendment | B |
> | **E3** | Define "owner activity" on Sentinel | Agent sessions run as the owner | Interactive owner sessions and input only, with agent service processes excluded by unit |
> | **E4** | How the shipping service gets its P0 endpoint | No delivery path found; blocks the Option 2 trace | New ADR before any Sentinel work beyond S6-01 |
> | **E5** | Who builds the provisioner, manager activation, observer and writer units and stage installer, and who holds the signing key | None is in this repository | Reviewed artifacts in this repository, so they can be hash-pinned |
> | **E6** | Approve the [trace tool and method](#3-outside-guest-kernel-trace-for-the-shipping-credential-history), and confirm Sentinel may host the pinned guest | ADR 0101 requires an emulator-level observer; none exists | QEMU TCG with the gdbstub, as a new reviewed tool |
> | **E7** | Freeze order | E1, E2 (B), E4 and #1021 change reviewed bytes; option (c) in E9 changes `.github/` | Land them before the Step 5 frozen commit |
> | **E8** | [Guest memory](#decision-m-guest-memory-e8) for the trace | The host cannot give ADR 0101's 32 GiB guest and keep its own use and the owner reserve | M2 if a private capacity reading shows a smaller guest fits, otherwise M1 |
> | **E9** | [Package and upgrade path](#decision-p-package-path-e9) | Tools are missing, and no safe `pacman` step exists without a choice | (b), plus (c) if its workflow lands before the freeze |
> | **E10** | How to retire the installed older generation | It cannot produce the completion evidence ADR 0101 requires | Amend ADR 0101 with a one-time rule: disable, stop, reboot on its own card, verify that nothing of that generation remains, then uninstall |

## 3. Outside-guest kernel trace for the shipping credential history

The [Option 2 gate](adr/0101-limited-root-service-handshake.md#step-5-shipping-credential-history-gate-option-2-2026-12-16)
and the [acceptance row](adr/0101-limited-root-service-handshake.md#acceptance)
require this trace, with TEST closed, before TEST opens.

### 3.1 What counts

ADR 0101 [requires](adr/0101-limited-root-service-handshake.md#privileged-interval-and-independent-evidence)
an observer **outside the guest, in the QEMU system emulator, with the pinned
kernel's symbols**, started before PID 1 launches the service.

Therefore these do **not** qualify, and this runbook does not use them:

- eBPF, ftrace or perf on the Sentinel host tracing the host's own `arxd.service`
  (not outside a guest);
- the same host tools around a KVM guest (they see VM exits, not guest system
  calls or credential commits);
- any tracer inside the guest, or a log written by `arxd` or B1.

### 3.2 Method on Sentinel (proposed, E6)

- **Guest:** Arch, `-smp 8 -m 32G` (memory size subject to
  [E8](#decision-m-guest-memory-e8)), Linux 6.18, matching
  [row 2](adr/0101-limited-root-service-handshake.md#two-profile-systemd-table-2026-12-14)
  exactly: `systemd 262.1-1` and `systemd-libs`, `filesystem 2025.10.12-1` with the
  audited `10-arch` generator, `LANG=en_US.UTF-8`, `dbus-broker` and userdbd as in
  D11. Sealed, digest-pinned image. No root on Sentinel is needed to run it.
- **Emulator:** `qemu-system-x86_64 -accel tcg`, started paused (`-S`) with the
  gdbstub on an owner-private Unix socket. No KVM, so the observer is the emulator
  itself. Using KVM with the gdbstub would be a different reading of the ADR and
  needs an owner decision.
- **Symbols:** `vmlinux` with debug information for that exact kernel build, pinned
  by build ID and SHA-256. Boot with `nokaslr`, and record the command line; no
  `locale.*` or `systemd.setenv=` arguments.
- **Observer (new tool):** a reviewed script or program on the host side of the
  gdbstub. All-stop breakpoints give a complete ordered record without a ring
  buffer. It follows task births and both child execs, and records per original TID
  and image: syscall ABI and number, credential arguments **as copied by the
  kernel** (both capability words for `capset`), results, `prctl`, ID and group
  changes, securebits, credential commits and exec fixups. Candidate probe points
  (`security_capset`, `commit_creds`, `cap_bprm_creds_from_file`, task wake-up and
  syscall entry for every ABI) must be confirmed against the pinned symbols.
- **Fail conditions:** a missed or unreadable event, unknown ABI, unexpected call,
  unverified branch, extra thread or observer restart fails the run.

### 3.3 Run

1. Inside the guest, install the exact reviewed `arxd`, `arxcovo-b1`,
   `arx-lookup`, manifest, units and drop-in, plus the real shipping P0 and P1
   producers (E4, E5) and a stage with **the same workload, network and hierarchy
   policy digests and policy generation** as the planned Sentinel stage. Install **no**
   shipping record.
2. Start the observer, then boot. Start the service through PID 1.
3. Submit the authenticated staged qualify as the guest owner
   (`arxd service linux-test qualify`).
4. Required order: PID 1 exec and entry validation, P0, P1, B1 first root exec and
   final actor exec, P2, issuer-ready, P3, then `publication_gate()` refuses
   because `shipping-credential-history.v1` does not exist. No separate
   non-deploying mode is used.
5. Confirm: no grant registry, heartbeat, actor slot bind, TEST publication,
   dispatch or guest VM. The run may stop here, before KVM.

By source reading, the path to P3 does not read `linux-test-guest.v1`. That has not
been executed. Record the time from issuer-ready to P3 completion against the
10 s `PROVISIONAL` join deadline; emulation and breakpoints may exceed it, which is
a finding to report, not something to patch in the guest. If any extra pre-P3 mode or state turns out to be needed, stop and
return to Dylan.

### 3.4 Negative cases (separate runs, modified non-shipping bytes)

Each must be rejected by the independent checker, and none may produce a record:

| Case | Inserted fault |
| --- | --- |
| N-cred-1 | Securebits change in the privileged path |
| N-cred-2 | Legacy `KEEP_CAPS` operation |
| N-cred-3 | Transient inheritable addition |
| N-cred-4 | Ambient raise |
| N-load | `PT_INTERP` in a launch image |
| N-env | Injected environment key, and a loader variable such as `LD_PRELOAD` |
| N-record | The CI-only fixture's passing record presented for the shipping bytes: deployment refuses |

The first four must be rejected even when every final capability set is clean.

### 3.5 The passing record

The record binds exact digests. It is written by the reviewer after an independent
check of the trace, never by a service path.

```json
{"version":1,"provenance":"shipping","pins":{"arxd":"<hex64>","arxcovo_b1":"<hex64>",
"launch_closure":"<hex64>","environment":"<hex64>","workload_policy":"<hex64>",
"network_policy":"<hex64>","hierarchy_policy":"<hex64>","policy_generation":<n>},
"digest":"<hex64>"}
```

- `digest` = SHA-256 of `"arxcovo shipping credential history v1\0"` ‖ the seven
  digests as raw bytes, in the order shown ‖ `policy_generation` as `u64`
  big-endian.
- `environment` = SHA-256 of `262.1-1-arch\0LANG=en_US.UTF-8\0PATH=/usr/local/sbin:/usr/local/bin:/usr/bin\0`.
- `launch_closure` follows the [stage manifest](../packaging/linux/test-private/stage-manifest.md#launch-closure-assetslaunch_closure).

Check these against
[`shipping_record.rs`](../crates/arxd/src/service/linux_test_installed/shipping_record.rs)
at the frozen commit. The private trace evidence is kept with the record's SHA-256.
A guest trace qualifies the measured artifacts only; it is not installed Sentinel
or KVM evidence.

## 4. Card-by-card Path A plan

Order. `N` steps use no root.

| Order | Step | Root | Blocked by |
| --- | --- | --- | --- |
| 1 | N-dry: [dry run](#13-non-root-dry-run-no-card-no-password) | no | Step 5 PASS |
| 2 | S6-01 package hold | card | [Decision memo](#decision-memo-package-path-and-guest-memory) answered (E8, E9) |
| 3 | S6-02 missing packages | card | E9; under (a), Dylan's own upgrade first |
| 4 | N-trace: [guest trace](#3-outside-guest-kernel-trace-for-the-shipping-credential-history) | no | E4, E5, E6, E8 |
| 5 | S6-03 retire the outgoing generation | card | E10 |
| 6 | S6-04 install the release set and units | card | |
| 7 | S6-05 provision the TEST storage volume | card | E5 |
| 8 | S6-06 sysfs bind-mount test | card | S6-05 |
| 9 | S6-07 private producers and units | card | E4, E5 |
| 10 | S6-08 observation publisher | card | E1, E2, E3 |
| 11 | S6-09 start and verify the service | card | |
| 12 | S6-10 publish the stage (no record) | card | E5 |
| 13 | N-closed: qualify on host, expect refusal at the gate | no | |
| 14 | S6-11 install the shipping record | card | N-trace PASS, N-closed |
| 15 | S6-12 restart and restage | card | |
| 16 | N-LH-07: qualify, activate, first boot | no | E1 to E5 |
| 17 | S6-13 installed receipt | card | |
| 18 | N-LH-08: held-VM restart and cleanup | no | |
| 19 | S6-14 teardown and retained custody | card | |

If `N-trace` cannot run, stop after S6-02. Installing further cannot open TEST.

S6-03 onward changes a host that may hold other workloads. Existing static VMs,
their backups and unrelated services are outside scope and are never touched.

### Decision memo: package path and guest memory

Dylan answers both decisions before S6-01 is issued. They are independent.

#### Decision P: package path (E9)

**The ordering risk.** The host's sync database predates newer published
`systemd` releases, and `pacman.conf` has no `IgnorePkg`. Arch does not support
partial upgrades, so `pacman -Sy <package>` without `-u` is not an option.
`pacman -Syu` is Dylan's own step. A `-Syu` run with
`IgnorePkg = systemd systemd-libs filesystem` upgrades everything else around a
held `systemd 262.1`, so packages that use `libsystemd` may be rebuilt against a
newer version than the one held and then fail.

Every option starts with S6-01. Gap numbers are from [1.4](#14-what-the-non-root-dry-run-found).

| Option | Steps | Removes | Leaves and risks |
| --- | --- | --- | --- |
| **(a) Upgrade the host** | S6-01; Dylan runs `pacman -Syu` himself; any reboot is its own owner step; rerun D4 to D7, D11 and D13; S6-02 | Gaps 1 and 4 (the Rust target is added without root) | Gap 6. The `libsystemd` skew above. The profile table pins no host kernel, so check the new kernel against the `5.18.0` floor and the other rows again |
| **(b) Dated archive snapshot** | S6-01; S6-02 downloads from the [Arch Linux Archive](https://archive.archlinux.org/) snapshot matching the current sync database, without refreshing it | Gaps 1 and 4, with no partial-upgrade library skew | Gap 6. The host stays un-updated. Fails if installed packages already lag that database, or a package comes from a non-Arch repository. Not tried |
| **(c) Build the release in CI** (with (a) or (b)) | A reviewed workflow builds and publishes the release files; transfer them and check digests | Gap 6 and the `musl` part of gap 4; installed bytes are the Step 5 reviewed bytes | Does not remove gap 1 or the runtime tools in gap 4. No such workflow exists today. Only `arxd` and `arxcovo-b1` are static musl; `arx-lookup` links the builder's glibc and must be checked on the host. The S6-06 test binary needs the same route or a host toolchain |

No option here removes gaps 2, 3 or 5.

**Recommendation: (b), plus (c)** if the workflow lands before the freeze. It
keeps the audited profile and needs no upgrade or reboot. Without (c), build on
the host in a disk-backed directory.

#### Decision M: guest memory (E8)

ADR 0101 [pins](adr/0101-limited-root-service-handshake.md#acceptance) an 8 vCPU,
32 GiB guest. The host cannot supply that alongside its own use and the owner
reserve. Its figures stay owner-private. Inside the guest the real deployment
check needs `MemAvailable` of at least 19 GiB (16 GiB reserve plus 3 GiB staged
demand).

| Option | Meaning | Cost |
| --- | --- | --- |
| **M1. Keep 32 GiB, add capacity** | Add host memory, or run the trace on another owner-approved host | Hardware or a second host. Another host departs from ADR 0101's placement on Sentinel |
| **M2. Amend ADR 0101 to a smaller guest** | A size that still leaves 19 GiB available inside the guest | ADR amendment and review. Whether the host can also keep its reserve must be measured first |
| **M3. Keep 32 GiB on this host** | Rely on lazy allocation and swap | Unverified. Can cut into the owner reserve, provoke out-of-memory kills of other workloads and slow the run past the 10 s `PROVISIONAL` deadline |

**Recommendation: M2** if a private capacity reading shows a fitting size,
otherwise M1.

Neither answer changes the installed check: at `LH-07` the host's own
`MemAvailable` must still cover 16 GiB plus the staged guest and overhead memory.

### S6-01 — Hold `systemd`, `systemd-libs`, `filesystem`

- **Purpose:** keep the audited profile ([ADR 0101](adr/0101-limited-root-service-handshake.md#two-profile-systemd-table-2026-12-14),
  [readiness](sentinel-test-vm-readiness.md#platform-package-and-service-state)).
- **Preconditions:** E8 and E9 answered; D4, D5, D6 pass. No `pacman` transaction
  of any kind runs on this host before this card.
- **Outline:**

  ```sh
  [ "$(pacman -Q systemd systemd-libs filesystem)" = "$(printf 'systemd 262.1-1\nsystemd-libs 262.1-1\nfilesystem 2025.10.12-1')" ]
  [ -z "$(pacman-conf IgnorePkg)" ]   # an existing list means: stop and re-render
  [ ! -e /etc/pacman.conf.arx-s6-01 ]
  cp -a /etc/pacman.conf /etc/pacman.conf.arx-s6-01
  sed -i '/^\[options\]$/a IgnorePkg = systemd systemd-libs filesystem' /etc/pacman.conf
  pacman-conf IgnorePkg
  ```

- **Evidence:** the three names listed by `pacman-conf`; versions unchanged; no
  package transaction ran. An upgraded version means `refuse`: a new audited
  profile row is needed, not a downgrade.
- **Rollback:** `cp -a /etc/pacman.conf.arx-s6-01 /etc/pacman.conf` on its own card.

### S6-02 — Install named missing packages

- **Purpose:** gap 4: the QEMU x86_64 system emulator, `edk2-ovmf`,
  `fsverity-utils`, `quota-tools` and, unless option (c) applies, `musl`.
- **Preconditions:** S6-01; E9; under (a), Dylan's upgrade and the rechecks are
  done; exact package list and resulting transaction reviewed.
- **Outline:** `pacman -S --needed --noconfirm -- <reviewed-packages>`. No `-y`,
  no `-u`. Under (b), add `--config <card-dir>/pacman-snapshot.conf`, a reviewed
  copy that keeps the hold and signature checks and points the Arch repositories
  at `https://archive.archlinux.org/repos/<yyyy>/<mm>/<dd>/$repo/os/$arch`. An
  unexpected upgrade, a missing file or a dependency on a held package fails the
  card.
- **Evidence:** `pacman -Q` for each name; held versions unchanged; transaction
  log lines.
- **Rollback:** `pacman -Rns --noconfirm -- <packages-added-by-this-card>` after
  review of its removal list.

### S6-03 — Retire the outgoing `arxd` generation

- **Purpose:** [matched-generation upgrade](adr/0101-limited-root-service-handshake.md#matched-generation-upgrade-and-release-pins-2026-12-14),
  steps 1 to 3, of the [older installed generation](#15-step-6-on-this-host-is-an-upgrade).
- **Preconditions:** E10 decided and its ADR change accepted; D13; `N-trace` PASS;
  maintenance window; owner console recovery available; the service has no active
  work and no TEST claim.
- **Blocked as written:** the outgoing unit has no post-stop cleanup, so the
  completion evidence below does not exist and the card must refuse before
  `service uninstall`. E10 replaces that line. Whether the outgoing binary's
  `stop`, `status` and `uninstall` verbs behave as outlined is also unverified.
- **Outline:** back up the outgoing binaries, units, drop-in, `/etc/arxcovo` and
  `/var/lib/arxcovo` into a new root-only `<backup-dir>`, record digests, then:

  ```sh
  /usr/local/libexec/arxcovo/arxd service stop
  /usr/local/libexec/arxcovo/arxd service status
  systemctl show arxd.service -p ActiveState -p Result -p InvocationID
  # continue only with completion evidence for this activation's post-stop
  /usr/local/libexec/arxcovo/arxd service uninstall
  ```

- **Evidence:** `ActiveState=inactive` and `Result=success` **plus** post-stop
  completion evidence bound to the stopped activation. `inactive`/`success` alone
  refuses. Config and state present and unchanged.
- **Rollback:** reinstall the outgoing generation from `<backup-dir>` with its own
  `service install` and restore the recorded enable and active state. No deletion
  of state, storage or backups.

### S6-04 — Install the release set, units and drop-in

- **Purpose:** install the four reviewed files and the units (upgrade steps 4 and 5,
  without start).
- **Preconditions:** S6-03 (or a verified absent install); D3.
- **Outline:**

  ```sh
  for f in arxcovo-b1 arx-lookup arxd release.sha256; do [ -f "<release-dir>/$f" ] && [ ! -L "<release-dir>/$f" ]; done
  install -d -o root -g root -m 0755 /usr/local/libexec/arxcovo
  install -o root -g root -m 0755 <release-dir>/arxcovo-b1 <release-dir>/arx-lookup <release-dir>/arxd /usr/local/libexec/arxcovo/
  install -o root -g root -m 0644 <release-dir>/release.sha256 /usr/local/libexec/arxcovo/
  printf '%s  %s\n' <sha-b1> arxcovo-b1 <sha-lookup> arx-lookup <sha-arxd> arxd <sha-manifest> release.sha256 |
    (cd /usr/local/libexec/arxcovo && sha256sum -c --strict)
  /usr/local/libexec/arxcovo/arxd service install
  ```

  `service install` writes `arx-lookup.service`, its sysusers fragment,
  `arxd.service` and the [standard-rights drop-in](../packaging/linux/50-arxcovo-standard-rights.conf),
  and leaves the service disabled. Carry forward the reviewed configuration; a
  `service configure` change, if needed, is rendered into this card.
- **Evidence:** installed digests equal the record; unit and drop-in digests equal
  the frozen commit; `arx-lookup` is locked with no sudo; unit disabled and
  inactive; no second drop-in.
- **Rollback:** `service uninstall` with the incoming binary, restore
  `<backup-dir>`, then the S6-03 rollback (same order, source and target swapped).

### S6-05 — Provision the TEST storage volume

- **Purpose:** provision the dedicated ext4 `nodiscard` and group-quota TEST
  volume, as an image on a pinned loop device, inside a `0750` outer Btrfs
  directory: the staged storage objects from
  [ADR 0100 pins](adr/0100-linux-test-v1-composition-and-userspace-producers.md#private-stage-pins-step-3c-1).
  This card is required on this host: its root filesystem is Btrfs mounted
  `discard=async` and cannot serve as the TEST workspace. The `nodiscard` rules
  apply to the ext4 workspace mount and its pinned mount unit; the card does not
  change the root mount's options.
- **Preconditions:** S6-02 (quota tools); D7, D8, D12; approved target and cap; E5
  rendered.
- **Outline (exact commands depend on E5):**
  - outer Btrfs directory: root owner, `<owner-group>`, mode `0750`, no access or
    default ACL, holding only the workspace image (`root`, `0600`) and golden image
    (`root`, `0400`). Mode `0711` refuses;
  - ext4 workspace on the pinned loop device, `nodiscard`, group quota with hard
    byte and inode limits; separate read-only quota view; state and asset
    directories;
  - a pinned mount unit with `nodiscard` in `Options=`, effective on the mount;
  - refuse to format or overwrite any existing non-empty file, device or mount.
    Every target path must be absent before creation;
  - record the trim timer and job inventory without enabling anything.
- **Evidence:** `stat` and `getfacl` for each object; `findmnt` mount IDs,
  `ro`/`rw` and options; `quotaon -p`; `exclusive_operation` reads `none`; cap,
  charge and outer reserve recorded separately; the loaded-or-disabled `fstrim`
  state (N2).
- **Rollback:** unmount and detach only objects this card created, verified by
  recorded identity, and only while no claim, charge or evidence depends on them.
  Otherwise keep them and report. Never delete a disputed or charged object.

### S6-06 — Btrfs exclusive-operation and sysfs bind-mount test

- **Purpose:** [#1008](https://github.com/Dytschgo/arxcovo/pull/1008) N4 and the
  `MIN_EXCLOP_KERNEL` `5.18.0` check.
- **Preconditions:** S6-05; the `arxd` library test binary built non-root from the
  frozen commit (`cargo test --no-run`) with its SHA-256 recorded; D7.
- **Outline:** copy the pinned test binary into a root-only directory, then in a
  disposable mount namespace:

  ```sh
  unshare --mount --propagation private -- bash -euc '
    mount -t sysfs sysfs <private-sys2>
    mount --bind <private-sys2>/fs/btrfs/<outer-fsid>/exclusive_operation /sys/fs/btrfs/<outer-fsid>/exclusive_operation
    ARX_R5B_OUTER_DIR=<outer-dir> <test-binary> --ignored --exact <full-test-path>::bind_mounted_idle_leaf_is_unknown_through_the_stock_kernel_status
  '
  cat /sys/fs/btrfs/<outer-fsid>/exclusive_operation
  ```

- **Evidence:** exactly **1 test ran and passed** (0 tests is a failure); the
  bind-mounted leaf read `Balance::Unknown`; `exclusive_operation` values before
  and after; kernel release; host mount table unchanged.
- **Rollback:** the namespace ends with the process. Remove the copied binary.

### S6-07 — Private producers and units (blocked: E4, E5)

- **Purpose:** P0 endpoint, writer manager and its manifest, writer and quota
  observer units, resource provisioner.
- **Preconditions:** reviewed artifacts with pinned digests; the E4 ADR accepted and
  its bytes included in Step 5; S6-05.
- **Outline:** install each pinned file to its ADR-defined path, root-owned;
  `systemd-analyze verify` on each unit; `systemctl daemon-reload`; start nothing
  that the design does not require before `arxd`. No new drop-in on `arxd.service`
  beyond what the reviewed release itself verifies.
- **Evidence:** digests, ownership and modes; unit properties; observer mount
  namespace plan (N1, confirmed live in S6-09); provisioner serves `BoundObserver`
  with `setup`, `RetireAdmission` and `CloneMedia`.
- **Rollback:** stop and remove only the files and units this card installed, then
  `daemon-reload`.

### S6-08 — Install the observation publisher

- **Purpose:** [ADR 0102](adr/0102-installed-guest-records-and-media.md#step-6-runbook-gate) (a) to (f).
- **Preconditions:** E1 to E3 decided; artifact reviewed; S6-07.
- **Outline:** install the binary and both units from [2.3](#23-proposed-design-needs-owner-approval-see-e1-to-e3),
  verify digests, `daemon-reload`, leave them stopped until the stage exists. If
  option B, create the `guest/` subdirectory root:root `0700`.
- **Evidence:** digests; `systemctl show` of each confinement property; a negative
  check that the publisher unit cannot open the SQLite files or `/run/arxcovo`
  sockets, and cannot write outside its allowed directory.
- **Rollback:** stop, disable and remove the two units and the binary,
  `daemon-reload`. Absent publisher means the service refuses release.

### S6-09 — Start the service and verify the loaded unit

- **Purpose:** ordinary READY with TEST closed. Start and stop stay on Path A
  ([ADR 0093](adr/0093-sentinel-scoped-passwordless-sudo.md)).
- **Preconditions:** S6-04, S6-07; public selection absent or disabled; publishing off.
- **Outline:** `/usr/local/libexec/arxcovo/arxd service start`, then read
  properties and `/proc` state.
- **Evidence:**
  - Manager `Version` `262.1-1-arch`; `DropInPaths` exactly the one reviewed file;
    `NeedDaemonReload=no`; `FileDescriptorStoreMax=0`; `NoNewPrivileges=yes`;
    `Delegate` controllers `cpu cpuset memory pids`, subgroup `supervisor`;
  - the inherited descriptor set is exactly `{0, 1, 2}` (the fd 0 object is whatever
    E4 decides); both units active;
  - `CapBnd` `0x1c1` on every thread; `CapEff` within `0xc1`; NNP set;
  - **[#1016](https://github.com/Dytschgo/arxcovo/pull/1016) note 1:** the launch
    slot error is discarded in `bootstrap.rs`, so a failure closes TEST silently.
    With the endpoint present, the main TID's `CapPrm` must include bit 8
    (`0x1c1`) and every other thread's must be within `0xc1`. A main TID at `0xc1`
    means the slot degraded: `refuse`, keep the journal, do not continue;
  - **note 2:** confirm that a partial `launch_slot` publication fails closed with
    eligibility left `Closed`: closed-roster masks and TEST launch refused. It has
    no real kernel test, and a healthy start does not exercise it. No safe way to
    induce it on Sentinel is defined here, so it stays `unknown` unless observed;
  - quota observer running in the mount namespace that shows the pinned view (N1).
- **Rollback:** `service stop` and verify post-stop as in S6-03; restore the earlier
  enable state.

### S6-10 — Publish the stage set without a shipping record

- **Purpose:** a coherent v3 stage for the running invocation and boot.
- **Preconditions:** S6-09; reviewed stage inputs with real pins (no fixture
  values); TEST VM enrollment done; no file at
  `/etc/arxcovo/shipping-credential-history.v1`.
- **Outline:** run the reviewed stage installer (E5). It writes five `0600 root:root`
  siblings under the publisher lock, preparation last, with fresh transaction,
  nonce, invocation, boot and deadlines. It refuses to overwrite an unexpected set.
- **Evidence:** owner, mode, link count and SHA-256 of each file; `expected_elf`,
  B1 pin and `launch_closure` equal the Step 5 record; policy digests and generation
  equal the traced guest stage; `allow_publishing` false; record absent.
- **Rollback:** the installer's attributable restore. A spent nonce stays spent.

Then **N-closed** (owner, no root): `arxd service linux-test qualify` from the
directory holding the reviewed `client.json`. Required: the run reaches P3 and
refuses TEST publication. Record the refusal, that no grant, dispatch or VM exists,
and the **`PROVISIONAL` 10 s** timing: elapsed time from issuer-ready to P3
completion, from the start of the join, and any expiry message. A run that expires
is a finding; changing the constant is a code change and a new freeze.

### S6-11 — Install the shipping record

- **Purpose:** open the Option 2 gate, and only for the traced digests.
- **Preconditions:** `N-trace` PASS independently checked, including every negative
  case; `N-closed` PASS; host digests, environment (D4, D5), policy digests and
  generation equal the record's pins.
- **Outline:**

  ```sh
  d=/etc/arxcovo; t=$d/.shipping-record.stage; n=$d/shipping-credential-history.v1
  [ ! -e "$n" ] && [ ! -e "$t" ]
  echo "<record-sha256>  <card-dir>/shipping-record.json" | sha256sum -c --quiet
  install -o root -g root -m 0400 <card-dir>/shipping-record.json "$t"
  echo "<record-sha256>  $t" | sha256sum -c --quiet
  sync "$t"; mv -T --no-clobber "$t" "$n"; sync "$d"
  stat -c '%U:%G %a %h %s' "$n"; sha256sum "$n"
  ```

- **Evidence:** `root:root 400 1`, at most 16 KiB, digest equal; the CI fixture
  record was never written to this host.
- **Rollback:** move the file to `<backup-dir>` and sync the directory. The next
  activation refuses publication. If TEST is already public, first `revoke` with a
  signed record.

### S6-12 — Restart and restage

- **Purpose:** the S6-10 activation spent its launch slot and nonce. A
  [successor-bound stage](adr/0101-limited-root-service-handshake.md#restart-requires-a-successor-bound-stage)
  is required.
- **Preconditions:** S6-11; selection inactive; predecessor exit verifiable.
- **Outline:** `service stop`, verify post-stop, `service start`, rerun the S6-10
  installer for the new invocation and boot, then start the publisher units. If a
  private socket name survived, TEST stays closed until a reboot: report it, do not
  remove it, and a reboot needs its own card.
- **Evidence:** new invocation; ordinary READY; masks as S6-09; fresh preparation;
  publisher refreshing at most every 2 s with a `0400 root:root` single-link record.
- **Rollback:** stop the publisher units and the service; restore the earlier
  enable state.

Then **N-LH-07** (no root), following the
[receipts](sentinel-test-vm-readiness.md#installed-acceptance-receipts) and
[proof order](linux-test-operator-evidence.md#what-each-result-proves):

1. `qualify`: LH-02 paused KVM witness, then LH-03 storage probe. `activate` with
   the signed record.
2. Ten minutes of owner inactivity as defined by E3.
3. From Claude Code on the installed local MCP route, compare the TEST tool set and
   create a fresh Ubuntu TEST VM.

Pass: the QEMU process for that create operation uses the pinned executable and
KVM, with a guest-readiness response tied to this VM and first boot. A QMP handshake
alone is not readiness. If the create fails, including a worker spawn failure
before any staging, treat the allocation as charged and `recovering`
([#1011 nit 4](#1011-nit-4)): record its disposition and keep storage in place.

### S6-13 — Installed candidate receipt (read-only)

- **Purpose:** the [protected observations](sentinel-test-vm-readiness.md#installed-paths-before-lh-07)
  the owner cannot read.
- **Preconditions:** S6-12, LH-07 recorded.
- **Outline:** `stat` and `getfacl -n` on the named objects under
  `/run/arxcovo/installed`, `/etc/arxcovo` custody and the observer mount
  namespace. No socket connect, no database open, no write.
- **Evidence:** owners, modes and exact ACLs as tabled. `registration/launch.sock`
  is retired after record 9, so record it `unknown` unless observed in that window.
- **Rollback:** none; the card changes nothing.

Then **N-LH-08** (no root), same route: observe the VM stopped; restart the **same**
VM; require the same VM, a distinct boot and fresh readiness (the first boot's
response refuses). Then dispose of the TEST VM and record child release, allocation
disposition and claims closed or retained. Keep the cleanup receipt separate. Keep
the sampler and publisher running while the boot needs live evidence.

### S6-14 — Teardown and retained custody

- **Purpose:** remove TEST activation, keep what custody requires.
- **Preconditions:** `revoke` accepted; receipts reviewed; no live guest; claims
  accounted for. An unresolved claim means keep storage and producers in place.
- **Outline:** stop the publisher units, then the service; verify post-stop; restore
  the stage set with its installer; move the shipping record to `<backup-dir>`
  unless Dylan keeps TEST enabled; start the service with TEST closed. Removing
  components, storage or the package hold each needs its own card.
- **Evidence:** ordinary READY with four tools and TEST closed; public selection
  unchanged or disabled; publishing off; no child of the TEST run alive; retained
  claims listed; sudo cleared.
- **Rollback:** restore the moved record and stage, then repeat S6-12. To return to
  the outgoing release, use the S6-04 and S6-03 rollbacks.

## 5. Review items carried into the evidence

### #1016 notes 1 to 3

| Note | Where | Pass |
| --- | --- | --- |
| 1. `launch_slot(..).ok()` discards the error | S6-09 | Capability mask shows eligibility; degradation is `refuse`. Add logging before the freeze if possible |
| 2. Partial `launch_slot` publication has no kernel test | S6-09 | Fails closed with eligibility `Closed`; `unknown` if not observed |
| 3. Record tests replace the root-owned predicates | S6-11, S6-13, `N-trace` | Real `root:root 0400` custody accepted on host; a wrong owner or mode refuses in the guest |

### #1011 nit 4

| Note | Where | Pass |
| --- | --- | --- |
| A worker spawn failure sets `recovering=1` even before any staging | N-LH-07, S6-14 | Any failed create is recorded with its retained charge and `recovering` state; teardown counts it as an unresolved claim |

### #1008 N1 to N4

| Nit | Where | Pass |
| --- | --- | --- |
| N1 observer mount namespace | S6-09 | Pinned read-only view's mount ID visible to the observer |
| N2 loaded but disabled `fstrim` | S6-05 | State recorded; not started during the run |
| N3 `5.18.0` floor also refuses backports | D7 | Kernel at or above `5.18.0` |
| N4 ignored sysfs test | S6-06 | One test ran and passed |

### Still unknown after this plan

Every row stays `unknown` until a card or run records it. A Step 5 pass, hosted CI,
TCG proofs and a guest trace give no installed-hardware credit. Record the outcome
of each card with the
[redacted template](sentinel-test-vm-readiness.md#redacted-preflight-evidence-template).
