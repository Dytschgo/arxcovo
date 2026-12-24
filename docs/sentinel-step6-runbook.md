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

**The plan cannot run yet.** Step 5 has not passed on a frozen commit, and no card
script exists. Read [Owner decisions and open items](#owner-decisions-and-open-items)
first.

**Updated 2026-12-17.** Code for the E1 to E6 artifacts merged after this draft's base
([#1025](https://github.com/Dytschgo/arxcovo/pull/1025),
[#1028](https://github.com/Dytschgo/arxcovo/pull/1028),
[#1030](https://github.com/Dytschgo/arxcovo/pull/1030),
[#1031](https://github.com/Dytschgo/arxcovo/pull/1031),
[#1033](https://github.com/Dytschgo/arxcovo/pull/1033)). Where a section below says
"not yet built" or "does not exist yet", it describes the base commit. Card commands
have not been re-rendered against the merged artifacts. None of them has run on
Sentinel, and all remain **unverified on real hardware**. E11-A and E10-Backup are
folded in below, as are Decision B03 → 3A (a single-vCPU trace guest) and four
card-rendering corrections to the card order, the manager units, the `/run` custody
and the [publisher](#23-design-adr-0103).

**Updated again 2026-12-17.** Dylan's M2 decision sizes the `N-trace` guest at
**1 vCPU / 4 GiB**. The evidence order and cold-idle waits are corrected (`R2-06`), and
S6-06, S6-07, S6-08, `N-closed` and the recovery signing and withdrawal commands are
synced with [#1046](https://github.com/Dytschgo/arxcovo/pull/1046),
[#1047](https://github.com/Dytschgo/arxcovo/pull/1047),
[#1048](https://github.com/Dytschgo/arxcovo/pull/1048),
[#1049](https://github.com/Dytschgo/arxcovo/pull/1049) and
[#1050](https://github.com/Dytschgo/arxcovo/pull/1050). All of it remains
**unverified on real hardware**.

**Updated a third time 2026-12-17.** Synced with
[#1053](https://github.com/Dytschgo/arxcovo/pull/1053) (`sign-readback`),
[#1054](https://github.com/Dytschgo/arxcovo/pull/1054) (in-process trim verification) and
[#1055](https://github.com/Dytschgo/arxcovo/pull/1055) (`setpriv` units and shipping-trace
transitions), with two clarifications on the cold-idle wait and the N1 evidence. All of it
remains **unverified on real hardware**.

**Updated a fourth time 2026-12-17**, against `main` `9dbfc5b86`. Synced with
[#1058](https://github.com/Dytschgo/arxcovo/pull/1058) (writer manifest renderer),
[#1059](https://github.com/Dytschgo/arxcovo/pull/1059) (P0-held directories),
[#1060](https://github.com/Dytschgo/arxcovo/pull/1060) (trace guest builder),
[#1061](https://github.com/Dytschgo/arxcovo/pull/1061) (stock Arch trim evidence),
[#1062](https://github.com/Dytschgo/arxcovo/pull/1062) (shipping-trace evidence and manifest),
[#1063](https://github.com/Dytschgo/arxcovo/pull/1063) (LH-02 assets and the `qualifier` pin) and
[#1064](https://github.com/Dytschgo/arxcovo/pull/1064) (their Python tests in CI), with the
runbook blockers `X04` and `X13` to `X18` of the pre-freeze review.

**Updated 2026-12-18.** [#1067](https://github.com/Dytschgo/arxcovo/pull/1067) settled
the `X06` contracts for Wave 7A, part 7 of 7. The Rust implementation is
**still pending**. This runbook includes the pinned qualifier closure and the BIOS
rehearsal gate. No card has been rendered or run, and all of it remains
**unverified on real hardware**.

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
| `arxcovo-b1` fs-verity digest | `fsverity digest --hash-alg=sha256 --block-size=4096` of that file, equal to the stage's `assets.b1_attestor.verity_sha256` |
| Launch closure | [Closure digest](../packaging/linux/test-private/stage-manifest.md#launch-closure-assetslaunch_closure) over those two images |
| `arx-lookup`, `release.sha256` | SHA-256 of each, from the same build |

The installed bytes must be the reviewed bytes. Under decision
[D1](#decision-p-package-path-e9) the release files are built and digest-pinned
in GitHub CI and transferred byte for byte. Nothing is built on Sentinel.

At the base commit of this draft, Step 5 is not signed off.
[#1021](https://github.com/Dytschgo/arxcovo/pull/1021), which closes the two
ADR 0102 code gaps (capture time and seed fs-verity sealing), merged after that
base as `df8ca7257e9b8250cdcc3dd59875f289fed91916`, so the frozen commit must
include it. Under decision D4 the Proof 2 pin refresh and the one-off Proof 2 and
Proof 3 runs are held until every piece that touches `arxd` has landed. Then the
commit is frozen once.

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
- An audit line goes to `<audit-dir>`: UTC time, host alias, card ID,
  script hash, exit code, sudo-cleared result, sudoers comparison. Full output
  goes to owner-only logs.
- A failed card stops. No agent retry. Report the evidence.
- A card never uses an owner-writable file in place. It copies each input into a
  root-owned `0700` directory, checks the pinned SHA-256 there and uses only that
  copy. Configuration text is embedded in the card script itself.

The [ADR 0093](adr/0093-sentinel-scoped-passwordless-sudo.md) grant covers the one
exact `service status` command and nothing else. Do not assume it is deployed. It
pins the `arxd` digest, so it stops matching after an upgrade. No card here edits it.

**Exception for Session 2 (2026-12-21).** Under the
[ADR 0093 amendment](adr/0093-sentinel-scoped-passwordless-sudo.md#amendment-2026-12-21-session-2-single-approval-runner),
one Path A card installs a separate, time-limited drop-in,
`/etc/sudoers.d/arxcovo-session2`, and the runner advances the reviewed Session 2
cards one at a time. Everything outside
[that workflow](#session-2-single-approval-workflow) still follows the rules above.

**Exception for the undo (2026-12-24).** Under the
[ADR 0088 amendment](adr/0088-homelab-agent-sudo-via-secret-cards.md#amendment-2026-12-24-one-combined-undo-card),
one [combined undo card](#combined-undo-card) runs the recovery steps back to the old
service without a person's look between them; that look stays required for every other card.

**Path A runs only in Codex execution threads.** Claude Code's shell harness blocks
the `rm -f` cleanup in the loader below, so root cards, including
`S6-session2-grant-install` and every recovery card, run only in a Codex execution
thread. The loader itself is unchanged.

The scripts below are **outlines**. No card script exists in this repository, and
ADR 0088's six historical blocks do not cover any of these steps.

#### Service state (ADR 0093)

Every card that installs, starts, stops, restarts or uninstalls records
`ActiveState` and `UnitFileState` **before and after**, and states the target for
both. On Linux, `service install` leaves the unit disabled, `service start`
starts and then enables, and `service stop` disables and then stops
([`owner_plan.rs`](../crates/arxd/src/service/owner_plan.rs)). A restart keeps
the prior boot-enable state. If the recorded prior state is disabled, a
successful `service start` still changes it to enabled, so the card must then run
`systemctl disable arxd.service` (without `--now`) and verify that the service is
still active. That step is unverified on real hardware.

| Partial progress | State to expect | Recovery, on its own card |
| --- | --- | --- |
| `start` fails | Not enabled by this run; prior enablement kept | Record both states; restore the recorded target; no retry |
| `start` succeeds, `enable` fails | Active, not enabled | Enable, or stop, according to the recorded target |
| `disable` succeeds, `stop` fails | Active, disabled | Restore enablement; report before any further step |
| Restart: `stop` succeeds, `start` fails | Stopped, disabled | Restore the recorded enablement without starting; report |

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

Run as the installing owner (non-root UID, expected `<owner-uid>`) from the reviewed
checkout, after the [LH-06 target match](sentinel-test-vm-readiness.md#non-root-observations)
passes. Record `pass`, `refuse` or `unknown` per row. Any `refuse` or `unknown` on
a row a card depends on blocks that card.

| # | Check | How (read-only unless noted) | Pass |
| --- | --- | --- | --- |
| D1 | Identity | `id -u`, `id -g`, `id -G` | Non-root, equals the enrolled owner |
| D2 | Transferred release | Download the CI-built files into the owner-only `<release-dir>`; `sha256sum -c release.sha256`; `objdump -T` on `arx-lookup` for its required glibc versions. No build on Sentinel | Manifest matches; the host glibc satisfies `arx-lookup` |
| D3 | Digests | `sha256sum` of the four release files | Equal the [Step 5 record](#11-entry-gate-step-5-pass-on-one-frozen-commit) |
| D4 | systemd profile | Manager `Version`; `pacman -Q systemd`, `systemd-libs`, `filesystem`, one at a time | `262.1-1-arch`; `262.1-1`, `262.1-1`, `2025.10.12-1` |
| D5 | Environment profile | `systemctl show-environment`; `/etc/locale.conf`; `sha256sum` of the `10-arch` generator; no other system environment generator | Exactly [row 2](adr/0101-limited-root-service-handshake.md#two-profile-systemd-table-2026-12-14), including `PATH` and `LANG` |
| D6 | Pending upgrades | `pacman -Qu` against the current local database. Never `-Sy` | No pending change to the three held packages |
| D7 | Kernel | `uname -r` | `>= 5.18.0` (`MIN_EXCLOP_KERNEL`) |
| D8 | Filesystems | `findmnt` and `stat -f` per [readiness](sentinel-test-vm-readiness.md#effective-limits-data-mount-and-workload-separation); kernel Btrfs, ext4 quota and fs-verity support for the approved mounts | Matches the approved layout. Unproven support is `unknown` |
| D9 | cgroup v2 | `findmnt /sys/fs/cgroup`; unit and ancestor `cgroup.controllers` | cgroup2 with `cpu cpuset memory pids` delegable |
| D10 | KVM | [Login visibility](sentinel-test-vm-readiness.md#kvm-visibility-and-access). Then, only if the coordinator allows opening the device, one `KVM_GET_API_VERSION` ioctl as the owner | API `12`. This is login access, not confined child access |
| D11 | Bus and account sources | `dbus-broker` and `systemd-userdbd` state through bus reads; `/etc/nsswitch.conf`; `stat /run/systemd/userdb/io.systemd.Multiplexer` | Both active; `passwd: files systemd`, `group: files [SUCCESS=merge] systemd` |
| D12 | Capacity | `df` for state and data targets; `free -b`; `nproc` | Disk cap and outer reserve hold. **Before the card sequence starts:** `MemAvailable >= 4 GiB + host and VM overhead + 16 GiB` for the [4 vCPU, 4 GiB TEST VM](#decision-m-guest-memory-e8), else **abort**. At least 8 logical CPUs (one halving). This row does not cover the trace guest: `N-trace` has its own [fresh memory check](#33-run) |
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
| 2 | An older `arxd.service` generation is installed and active | [1.5](#15-step-6-on-this-host-is-an-upgrade), [S6-03](#s6-03--retire-the-legacy-generation-e10) |
| 3 | ADR 0101's 32 GiB trace guest does not fit the host alongside its own use and the owner reserve | [Decision M](#decision-m-guest-memory-e8), E11 |
| 4 | Missing: QEMU x86_64 system emulator, `edk2-ovmf`, `fsverity-utils`, `quota-tools`, `musl` and the `x86_64-unknown-linux-musl` Rust target | [Decision P](#decision-p-package-path-e9), [S6-02](#s6-02--install-the-four-pinned-packages) |
| 5 | No dedicated ext4 TEST volume with group quota and `nodiscard`, and no `0750` outer Btrfs directory | [S6-05](#s6-05--provision-the-test-storage-volume) |
| 6 | `/tmp` is a tmpfs too small for a release build | D1: nothing is built on Sentinel |

### 1.5 Step 6 on this host is an upgrade

This is an ADR 0101
[matched-generation upgrade](adr/0101-limited-root-service-handshake.md#matched-generation-upgrade-and-release-pins-2026-12-14),
**not a fresh install**. S6-02 and every later card assume an existing service,
configuration and state that must be preserved or retired in order.

The installed generation is older than `main`: its binary is dynamically linked,
there is no `arx-lookup`, and its unit has no post-stop cleanup. It therefore
cannot produce the activation-bound completion evidence that upgrade step 2
requires. On 2026-12-16 Dylan approved a narrow one-time exception for this one
legacy pre-D2-2 install (E10). It applies to nothing else. How to back up, clear
and roll back the legacy files is settled by
[E10-Backup](#s6-03--retire-the-legacy-generation-e10).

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
[#1020 R2 review](https://github.com/Dytschgo/arxcovo/pull/1020).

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

### 2.3 Design (ADR 0103)

Dylan approved E1 to E3 on 2026-12-16.
[ADR 0103](adr/0103-installed-guest-observation-publisher-and-handoff.md) defines the
design and [#1030](https://github.com/Dytschgo/arxcovo/pull/1030) implemented it. No
installed part of it has run; it is **unverified on real hardware**.

| Piece | Design |
| --- | --- |
| Source | A standalone crate in this repository, sharing the record codec with `arxd` so the two cannot drift |
| Install path | `/usr/local/libexec/arxcovo/arxcovo-guest-publisher`, root:root `0755`, with its own stage pin. It is not part of the three-binary `release.sha256` |
| Units | One [`arxcovo-guest-publisher.service`](../packaging/linux/guest-publisher/arxcovo-guest-publisher.service), a single process with the probe VM as its only child, and one [`arxcovo-guest-publisher.socket`](../packaging/linux/guest-publisher/arxcovo-guest-publisher.socket) for the probe's DNS witness on `127.0.0.55:53`. No drop-ins |
| Work | Tracks owner inactivity and cgroup demand, runs the network probe, holds the supervisor export connection and does the ADR 0102 §(e) replacement |
| Confinement | Root with empty capability sets and `NoNewPrivileges=yes`. Its only writable path is `guest/`; the export directory and the storage observation mounts are read-only |
| Lifetime | Started and stopped on its own. **No drop-in and no dependency edit on `arxd.service`**: peers pin its exact single drop-in |
| Cards | [S6-08](#s6-08--install-the-observation-publisher) to install; removal in [S6-14](#s6-14--teardown-and-retained-custody) |

The unit sandbox settings must be checked on the target against what the publisher
reads; some protections hide the cgroup or session facts it needs.

#### §(a): limiting directory rename rights

**Decided: a dedicated subdirectory** (D3, E2 Option B). The record lives in a
root-owned `guest/` subdirectory of the state directory, and the publisher's mount
namespace makes only that subdirectory writable. The
[ADR 0102 amendment](adr/0102-installed-guest-records-and-media.md#a-trusted-publisher-identity)
and the reader path landed with #1030. Do not use a separate mount: the reader refuses
cross-mount resolution.

#### §(b): authenticated handoff of post-selection facts

ADR 0103 defines the
[supervisor boot-fact export](adr/0103-installed-guest-observation-publisher-and-handoff.md#supervisor-boot-fact-export):
a one-way, root-only `SOCK_SEQPACKET` socket at
`/run/arxcovo/installed/guest-export/facts.sock`, bound only after P3 and the
publication step, with mutual authentication and at most one fact set per connection.
A new boot, writer epoch or activation closes the connection. Sealing the seed and
measuring it stay with the in-repo writer; the publisher only echoes.

#### §(c): owner activity (decided)

The owner's agent sessions on Sentinel run under the installing owner's own login
([ADR 0093](adr/0093-sentinel-scoped-passwordless-sudo.md), ADR 0091). D3 decides
that only interactive owner sessions and input count as owner activity, and agent
units are excluded.
[ADR 0103](adr/0103-installed-guest-observation-publisher-and-handoff.md#owner-activity-e3)
defines how each is detected and how unknown input fails closed.

### 2.4 External root resource provisioner and related private components

The in-repo code expects private counterparts that are not in this repository:

| Component | Contract in the code | Note |
| --- | --- | --- |
| Resource provisioner | Baseline provisioning; `BoundObserver` (supplies `setup`), `RetireAdmission`, `CloneMedia`; sealed seed, VARS and linked disk. **It vouches for the seed content** | From [#1011](https://github.com/Dytschgo/arxcovo/pull/1011); see the [readiness note](sentinel-test-vm-readiness.md#effective-limits-data-mount-and-workload-separation) |
| Writer manager activation | Starts `arxd linux-test-writer-manager` with a control channel on stdin and the provisioning channel on stdout; reads `/run/arxcovo/writer-manager.v1.json` but does **not** install it: a card renders and installs it ([S6-07](#s6-07--private-producers-and-units)) | `custody/helper/responder.rs` |
| Writer and quota observer units | Per-scope writer units; `arxd linux-test-quota-observer` with its view, leases and endpoint | Its mount table check is [N1](#1008-n1-to-n4) |
| Stage installer | Publishes the [five-file stage set](../packaging/linux/test-private/stage-manifest.md#stage-set) | Called the "private U installer" |
| Signing key custody | `linux-test activate` and `revoke` need records signed by the release `recovery_key` | Root-only seed custody; see [recovery signing and stage withdrawal](#recovery-signing-and-stage-withdrawal-path-a) |

D3 requires **every E1 to E6 artifact** to be built in this repository, reviewed
and hash-pinned: the publisher and supervisor export, the `guest/` confinement and
owner-activity code, the P0 socket, these five components and the trace observer.
They are built in CI. None existed at this draft's base commit; the update notes at the
top list what has merged since.

Seed trust: [`media.rs`](../crates/arxd/src/vm/linux_storage/native/installed/custody/helper/media.rs)
checks the seed's size (at most 64 MiB), its seals and a digest that the
provisioner itself supplies. None of these establishes where the seed came from
([#1011 nit 5](https://github.com/Dytschgo/arxcovo/pull/1011#issuecomment-7753126467)).
The provisioner's review must cover seed content and provenance.

Create failures differ by when they happen
([readiness note](sentinel-test-vm-readiness.md#effective-limits-data-mount-and-workload-separation),
[`runtime.rs`](../crates/arxd/src/service/linux_test_installed/runtime.rs)):

- **Before Tx 1** (preflight refusal, or missing baseline provisioning): no new
  charge.
- **After Tx 1**, including a worker spawn failure: custody is uncertain. Keep
  storage, producers and claim, and record the ledger state only if observed. A
  writer fence lasts until a daemon restart.

#### Recovery signing and stage withdrawal (Path A)

[#1049](https://github.com/Dytschgo/arxcovo/pull/1049) added three root-only commands and
[#1053](https://github.com/Dytschgo/arxcovo/pull/1053) added a fourth, `sign-readback`,
under the
[ADR 0101 addendum](adr/0101-limited-root-service-handshake.md#addendum-root-only-path-a-recovery-signing-and-stage-withdrawal--r2-07ar2-08a-2026-12-17).
Each takes no arguments and runs only as its own Path A card. The daemon never touches
the seed. None of them has run on a real host.

Cards name the binary by its full path. Arch's sudo `secure_path` does not include
`/usr/local/libexec/arxcovo`, so a bare `sudo arxd` does not find it.

| Command | Stdin | Effect |
| --- | --- | --- |
| `sudo /usr/local/libexec/arxcovo/arxd service sign-activation` | Activation payload | Prints the signature |
| `sudo /usr/local/libexec/arxcovo/arxd service sign-revocation` | Revocation payload | Prints the signature |
| `sudo /usr/local/libexec/arxcovo/arxd service sign-readback` | [Readback payload](#signed-readback) | Prints the signature |
| `sudo /usr/local/libexec/arxcovo/arxd service withdraw-stage` | Ignored | Removes the one-use preparation and prints a receipt |

**Signing input and output.** Stdin is the raw payload JSON object, at most 16,384
bytes **including** one optional trailing LF. It starts with `{` and ends with `}`:
no leading whitespace, no CRLF and no extra newline. Stdout is 128 lowercase hex
digits and a newline. The card feeds the command from a root-custody copy of the
reviewed payload, never from the `sudo -S` password line.

The card then wraps **the exact same payload bytes**, without the optional trailing
LF, and the signature, **without its trailing newline**, into
`{"verb":"activate","payload":<exact payload bytes>,"signature":"<stdout>"}` (or
`"verb":"revoke"`). The owner sends that envelope, without root, to
`arxd service linux-test activate` or `revoke`. Re-serializing or reformatting the
payload breaks the signature.

**Withdrawal.** `arxd.service`, `arxcovo-p0-manager.service` and
`arxcovo-writer-manager.service` must be `inactive`/`dead` with `Result=success`, no
PID, no job and an empty cgroup. A failed unit blocks withdrawal until its post-stop
evidence has been reviewed. Only `linux-test-preparation.json` is removed; the other
four stage records, the seed and all retained custody and VM data stay. Stdout is one
JSON line:

```text
{"operation":"withdraw-stage","status":"withdrawn"|"absent","file":"linux-test-preparation.json","length":N|null,"sha256":"<hex>"|null,"transaction_id":"<hex>"|null,"host_boot_id":"<hex>","utc_ms":N}
```

**Exit codes** for all four: `0` success, `2` usage, `6` refused
(`arxd: service <verb>: refused: <token>` on stderr, with token `owner-required`,
`input`, `seed`, `record`, `manager` or `stage`; the signers use only the first four),
`8` stdout could not be written.

##### Activation and revocation bindings

The payload is one object,
`{"purpose":"activate"|"revoke","version":1,"bindings":{...}}`, plus
`"activation_digest":"<64 hex>"` **on revocation only** (required there, rejected on
activation). `bindings` has exactly **15 fields**, all required. Unknown fields are
rejected at both levels
([`record.rs`](../crates/arxd/src/service/owner_cli/linux_test/record.rs),
`deny_unknown_fields`). Hex is lowercase, exact width and nonzero.

| `bindings` field | Form | Source |
| --- | --- | --- |
| `transaction_id` | 32 hex | Readback |
| `deployment_id` | 32 hex | Reviewed stage inputs, `deployment` |
| `candidate_digest` | 64 hex | Readback |
| `policy_clearance_digest` | 64 hex | Reviewed release input, `policy_fingerprint` |
| `running_elf_digest` | 64 hex | SHA-256 of the installed `arxd`: the release `expected_elf` and Step 5 record |
| `host_boot_id` | 32 hex | Readback |
| `service_invocation_id` | 32 hex | Readback |
| `principal` | string | Enrolled client: preparation `enrolled_peer`, equal to the candidate |
| `uid` | integer | Same; not `0` or `4294967295` |
| `gid` | integer | Same; not `0` or `4294967295` |
| `lh02_receipt_id` | 32 hex | Readback |
| `lh03_receipt_id` | 32 hex | Readback |
| `expires_utc_ms` | integer | Chosen on the signing card, bounded by the readback's `receipts_expire_utc_ms` |
| `expires_monotonic_ms` | integer | Chosen on the signing card (`CLOCK_MONOTONIC`), bounded by `receipts_expire_monotonic_ms` |
| `release_nonce` | 64 hex | Fresh random value for **each** record, activation and revocation alike |

So the readback supplies six fields directly and bounds the two expiries.

**Lifetime.** A record is refused unless `now` is earlier than both `bindings.expires_*`,
and TEST stays active only while that holds **and** both receipts are unexpired
([`release.rs`](../crates/arxd/src/service/linux_test_installed/release.rs)). Each receipt
expires at the **preparation deadline** (UTC and monotonic). On expiry the service
withdraws the activation. So the activation expiries and the preparation deadline must
both cover the **whole `LH-07` and `LH-08` window**. A revocation record needs unexpired
`bindings.expires_*` of its own.

##### Signed readback

The receipt ids that activation binds, and the activation digest that revocation binds,
come only from a signed, read-only readback. It has two steps.

1. **Sign (root, Path A card):** `sudo /usr/local/libexec/arxcovo/arxd service sign-readback`. No arguments. Stdin
   follows the rule above (at most 16,384 bytes including the optional single trailing
   LF, `{` to `}`, no leading whitespace, CRLF or extra newline):

   ```text
   {"purpose":"readback","version":1,"challenge":"<64 lowercase hex, nonzero>","expires_utc_ms":<ms>,"expires_monotonic_ms":<ms>}
   ```

   Both expiries must be later than now and at most 60,000 ms ahead, on UTC and on
   `CLOCK_MONOTONIC`. Stdout is 128 lowercase hex digits and a newline. Exit codes are
   `0`, `2`, `6` and `8`, and the refusal tokens are `owner-required`, `input`, `seed`
   and `record`. The daemon never touches the seed. Because of the 60 s window the
   payload cannot be a fixed copy reviewed in advance: the card must generate the
   challenge and both expiries when it runs, and the owner must send the request before
   they expire. That card is not rendered yet. A person cannot reliably relay a
   signature by hand inside 60 s, so render signing and the send as one automated
   sequence, with the send still run as the enrolled non-root client.
2. **Request (enrolled non-root client, from the directory holding `client.json`):**
   `arxd service linux-test readback`, with stdin:

   ```text
   {"verb":"readback","payload":<exact payload bytes>,"signature":"<128 hex>"}
   ```

   Send the exact signed payload bytes, without the trailing LF. `readback` cannot open a
   runtime, so it is refused if none is open. An already-open runtime can answer before a
   qualification (`phase` `none`, for recovery). In the fresh staged workflow, `qualify`
   is still required to obtain the `lh02_receipt_id` and `lh03_receipt_id` pair.

**Reply:** stdout is `read`, then one JSON line with exit code `0`. The line holds:

| Field | Content |
| --- | --- |
| `challenge` | Echoed; the CLI rejects a mismatch |
| `transaction_id` | Current release transaction |
| `phase` | `none`, `reserved`, `qualified`, `intent`, `committed`, `published`, `inverse_pending`, `inverse_drained`, `restored` or `unconfirmed` |
| `candidate_digest`, `service_invocation_id`, `host_boot_id` | Preparation bindings |
| `lh02_receipt_id`, `lh03_receipt_id` | What `sign-activation` binds |
| `receipts_expire_utc_ms`, `receipts_expire_monotonic_ms` | Earliest expiry of the pair; activate before it |
| `activation_digest` | Set once an activation exists; used by `sign-revocation` |

Fields that do not apply yet are `null`. Each challenge is answered once, so every
readback needs a new challenge and a new `sign-readback` card.

Before using the receipt IDs, confirm in the reviewed installed stage record that
`assets.qualifier_closure` is the `exe`-only SHA-256 of the installed pinned
`qemu-system-x86_64` and equals `assets.qemu.sha256`. Use the S6-08 digest evidence
alongside the signed readback.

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
blocks the Option 2 trace itself, not only `LH-07`. D3 decides on a pinned,
root-only `SOCK_SEQPACKET` P0 socket under ADR 0104. Neither the ADR nor the code
exists yet.

**Since this section was written**, the P0 manager and socket have merged. P0 passes the
held guest asset directory (index 9) alongside state and golden
([#1059](https://github.com/Dytschgo/arxcovo/pull/1059)), so `arxd` keeps its private
mount namespace and revalidates all three against their pins.

### Owner decisions and open items

> Dylan decided D1 to D4, E10, E10-Backup and E11-A on 2026-12-16. **A decision
> authorizes no card.**
> D3 requires every E1 to E6 artifact to be in-repo, reviewed and hash-pinned.
>
> | # | Item | Status | Outcome |
> | --- | --- | --- | --- |
> | **E1** | Publisher artifact and supervisor export | Decided (D3) | In-repo publisher and authenticated read-only supervisor export socket, under ADR 0103 |
> | **E2** | §(a) confinement | Decided (D3) | Option B: dedicated root-owned `guest/` subdirectory, ADR 0102 amendment |
> | **E3** | "Owner activity" | Decided (D3) | Interactive owner sessions and input only; agent units excluded |
> | **E4** | P0 endpoint | Decided (D3) | Pinned root-only `SOCK_SEQPACKET` socket, under ADR 0104 |
> | **E5** | Private components | Decided (D3) | Provisioner, writer-manager activation, observer and writer units, stage installer and `recovery_key` custody, all in-repo, reviewed and hash-pinned |
> | **E6** | [Trace tool](#3-outside-guest-kernel-trace-for-the-shipping-credential-history) | Decided (D3) | QEMU TCG with a gdbstub observer: in-repo, reviewed, SHA-256 verified before each trace. *2026-12-21:* the transport is a read-only [TCG plugin](#32-method-on-sentinel-approved-in-d3-not-yet-run); same checks |
> | **E7** | Freeze order | Decided (D4) | Order A: hold the Proof 2 pin refresh and the one-off Proof 2 and 3 runs until every `arxd`-touching piece lands, then freeze once |
> | **E8** | [Guest size](#decision-m-guest-memory-e8) | Decided (D2, amended by E11-A and M2) | **1 vCPU and 4 GiB** for the trace guest (M2, 2026-12-17), which stops at P3 before TEST opens; 4 vCPU and **4 GiB** for the `LH-07`/`LH-08` TEST VM. Recorded in [ADR 0101](adr/0101-limited-root-service-handshake.md#sentinel-test-vm-capacity--option-e11-a-2026-12-16) |
> | **E9** | [Package path](#decision-p-package-path-e9) | Decided (D1) | Options (b) and (c) |
> | **E10** | [Legacy generation](#s6-03--retire-the-legacy-generation-e10) | Approved | One-time exception for this install only: record, stop and disable, back up and relocate (E10-Backup), reboot, install D2-2. ADR 0101 amendment in [#1023](https://github.com/Dytschgo/arxcovo/pull/1023) |
> | **E11** | The 16 GiB reserve and the CPU halving were applied twice | Decided (E11-A), fixed in [#1030](https://github.com/Dytschgo/arxcovo/pull/1030) | The 16 GiB owner reserve stays; TEST VM 4 vCPU / 4 GiB; pre-card `MemAvailable` check. See [Decision M](#decision-m-guest-memory-e8) |
> | **E12** | [Installer conflict and legacy rollback](#inventory-backup-and-rollback-e10-backup) | Decided (E10-Backup) | A separate card moves the legacy unit, colliding drop-ins and binary into a root-owned backup; rollback restores those exact files |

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

### 3.2 Method on Sentinel (approved in D3, not yet run)

- **Guest:** Arch, `-smp 1 -m 4G` ([D2, B03 → 3A, M2](#decision-m-guest-memory-e8)),
  Linux 6.18, matching
  [row 2](adr/0101-limited-root-service-handshake.md#two-profile-systemd-table-2026-12-14)
  exactly: `systemd 262.1-1` and `systemd-libs`, `filesystem 2025.10.12-1` with the
  audited `10-arch` generator, `LANG=en_US.UTF-8`, `dbus-broker` and userdbd as in
  D11. Sealed, digest-pinned image. No root on Sentinel is needed to run it.
- **Emulator:** the pinned `/usr/bin/qemu-system-x86_64` (QEMU 11.1.2), started by the
  [observer](../tools/shipping_trace/README.md) itself with
  `-accel tcg,tb-size=512 -cpu max,-la57 -smp 1 -m 4G -plugin ...`. **No KVM and no
  `-icount`.** The observer runs inside the emulator, as
  [ADR 0101](adr/0101-limited-root-service-handshake.md#clarification-tcg-plugin-transport-for-n-trace-2026-12-21)
  describes. The all-stop gdbstub is too slow for the service's own deadlines, so it
  is not used for `N-trace`.
- **Symbols:** `vmlinux` with debug information for that exact kernel build, pinned
  by build ID and SHA-256.
- **Kernel provenance (Debian backports `6.18.15+deb13-amd64`):** the Arch
  `2026/10/22` `linux-lts` `6.18.57-2` package ships without `.debug_info`, and
  `debuginfod.archlinux.org` returned HTTP 404 for it, so no matching Arch `vmlinux`
  with symbols exists. `N-trace` therefore pairs the pinned Arch `2026/10/22` userspace
  (`systemd 262.1-1`, `systemd-libs 262.1-1`, `filesystem 2025.10.12-1`, audited
  `10-arch` generator) with the signature-verified Debian backports
  `linux-image-6.18.15+deb13-amd64` kernel and its matching `-dbg` `vmlinux`: GNU Build
  ID `18349a80333ba7cd9748c558b4cff732311bbb7c`, `vmlinux` SHA-256
  `dcb94567ae1b6f316ea2cd2134a55e08f6fe2ce8c19a5689a89c56a5dda4ac3d`. The config was
  confirmed to have `FS_VERITY=y`, `QFMT_V2=m`, `EXT4_FS=m`, and virtio, cgroups and
  seccomp support. [#1083](https://github.com/Dytschgo/arxcovo/pull/1083) updated
  `tools/shipping_trace/symbols.py` so that `start_kernel` in the Linux 6.18 `.init.text`
  section (`SHT_PROGBITS`, `SHF_ALLOC | SHF_EXECINSTR`), inside a `PT_LOAD` segment,
  validates without aliasing to `rest_init`.
- **Kernel command line:** Boot with `nokaslr systemd.firstboot=no` and record
  the command line. The first-boot flag skips interactive setup on the fresh
  Arch trace image. Omit `locale.*` and `systemd.setenv=` arguments.
- **Observer:** the reviewed, in-repo `tools/shipping_trace`: a read-only TCG plugin and
  the Python verifier that alone decides. Every file has a pinned SHA-256. Verify those
  digests before each trace and record them with the trace evidence. The plugin numbers
  every record and passes them through a 256 MiB buffer. A full buffer, a gap, a missing
  trailer or any internal error fails the run, so nothing can be lost silently. It follows task births and both child execs, and records per original TID
  and image: syscall ABI and number, credential arguments **as copied by the
  kernel** (both capability words for `capset`), results, `prctl`, ID and group
  changes, securebits, credential commits and exec fixups. Candidate probe points
  (`security_capset`, `commit_creds`, `cap_bprm_creds_from_file`, task wake-up and
  syscall entry for every ABI) must be confirmed against the pinned symbols.
- **Exec filename:** the check is on the **kernel's own copy** at `do_execveat_common`.
  The path in user memory is not read at syscall entry, because a fresh `clone3` child may
  not have that page mapped yet.
- **Fail conditions:** a missed or unreadable event, unknown ABI, unexpected call,
  unverified branch, extra thread or observer restart fails the run.

#### Merged trace tooling

The Round 6 Stage 3 run produced a shipping trace in a pure-TCG guest (provenance
[below](#round-6-plugin-qemu-pin-and-stage-3-provenance)); nothing here has run on
installed Sentinel KVM hardware. The
[trace README](../tools/shipping_trace/README.md) is the authority for arguments.

- **Guest image**
  ([`build-linux-trace-guest-image.py`](../scripts/build-linux-trace-guest-image.py),
  [#1060](https://github.com/Dytschgo/arxcovo/pull/1060)): non-root only; offline, from a
  SHA-256-approved pin manifest naming `1..=512` packages (epochs allowed), the pinned
  `vmlinux`, `vmlinuz` and initramfs. `--qemu-bin`, `--qemu-img-bin` and `--firmware-dir`
  select private tools. `--measure-overhead` runs a timing probe, not evidence. It builds
  **base media only**: provisioning, units, fs-verity and the TEST volume are separate
  steps, and its `workspace.ext4` is empty rehearsal media that does **not** meet the
  [TEST volume predicates](#test-storage-volume-predicates).
- **Manifest**
  ([`generate_manifest.py`](../tools/shipping_trace/generate_manifest.py),
  [#1062](https://github.com/Dytschgo/arxcovo/pull/1062)): Linux only; reads pinned release
  images into sealed `memfd` copies; bounds musl `__clone` and `__unmapself`, which have no
  size, fail closed; resolves the four `#[inline(never)]` marker functions.
- **Observer plugin**
  ([`build_plugin.py`](../tools/shipping_trace/build_plugin.py)): non-root, on Sentinel,
  with no new packages. It refuses unless these inputs match, builds twice and requires
  identical bytes:

  | Input | SHA-256 |
  | --- | --- |
  | `/usr/bin/gcc` (`16.2.1+r23+gd564253eb6c8-1`) | `8aac907d6fbf40394b424b5fa4a2ad1aa291dac7d3a0315c5b415c1f5ace1287` |
  | `/usr/bin/ld` (binutils `2.47-4`) | `4d83828f709f0eade25bcae2f4a2508c47db2f01b58daaca5c1c4cefce897847` |
  | `/usr/include/qemu-plugin.h` (`11.1.2-1`) | `335d4e472067e914add598b60d1f7cf0dc029cd48f62f66656d6a88c54d8d9f9` |
  | `/usr/include/glib-2.0/glib.h` (glib2 `2.90.1-1`) | `39e27b80c444380f44063a3b24822c70416325c951b33b52a80e8d57d6fe6ca1` |
  | `/usr/lib/glib-2.0/include/glibconfig.h` | `d429121996bceac5c91cce9e3648cb89f384ac31a6600ae5f1acfd4dd7ca74d3` |

  The digests of the plugin, its source and `/usr/bin/qemu-system-x86_64` are in the pin
  file the build writes. A package update on Sentinel makes the build refuse until the
  table is reviewed again.

  #### Round 6 plugin, QEMU, pin and Stage 3 provenance

  The build above has run and the Round 6 `N-trace` Stage 3 passed (2026-12-21). **Every
  guest observation below came from pure-TCG QEMU `11.1.2`, not from installed Sentinel
  KVM hardware: unverified on real hardware.** Condition 3 requires both commits:

  | Item | Value |
  | --- | --- |
  | Artifacts commit (Round 6, [#1091](https://github.com/Dytschgo/arxcovo/pull/1091)) | `e7e042f1fcca1364439ef00a7f821325ef62a5ba` (`HEAD:crates` tree `acad53de1ac3430740f0e07bc72bed073991bf77`) |
  | Observer commit ([#1093](https://github.com/Dytschgo/arxcovo/pull/1093)) | `b91806f688665e6915d09a6f68c2fd08ca2acfa5` |
  | `shipping_trace_plugin.c` (`source`) | `f3bde8f36b4791f8cd3c1f03c46fc35414168926a300a3369d0d5ea63f319723` |
  | Reproducible `shipping_trace_plugin.so` (`plugin`, 44,472 B, ABI 7) | `e2a812aa37144386b0f06f38f4ca7ee80a3126116ce827a08e39c384a645eb14` |
  | `/usr/bin/qemu-system-x86_64` (`qemu`, `11.1.2`, 28,944,632 B) | `a2250f5e2b3b07c754473c0817df1cccf6c3c2443fc616dc474c4c311fa6ef1c` |
  | `plugin-pins.v1.json` (`pins_sha256`) | `4dcc631f9ebeda9d658d696b0f4dc3fb1121c3c262bcd00353eed4c6b408a771` |
  | Approved manifest v2 (`manifest_sha256`) | `cf0a1e54463d8118403fe0036074d32cbd5dab8137884c6ceff930b19478c869` |
  | Stage 3 positive evidence bundle (`bundle_sha256`) | `09df31f7094d34667165bbd91dfa95db4a9d847c547c2e39fc14ff40992ca10b` |
  | Independent Opus evidence approval (`approval_sha256`) | `4d3aa8afbc6bde1256a2714b90e1602974acf6f1f96dc75febcb609c71b476cf` |
  | Published `shipping-credential-history.v1` (`0400`, 718 B) | `842db3622b0297da30b48a3706a93320a3c74430af06a5adebe9725888c805ee` |

  - **Positive run:** `1,027,940` of `1,048,576` events, `19` of `64` worker births,
    `provisional_to_p3_ms = 3933`, a real-time `630.71 s` cold idle, all three
    `PR_GET_AUXV` calls exactly `416`, and markers `handoff -> closed -> registered -> p3`.
  - **Live negative gate:** eight live negative runs (`N-env` x2, `N-load` x2,
    `N-cred-1` to `N-cred-4`) and the live isolated `N-record` were each refused for the
    exact expected reason. An independent Opus audit passed them with 0 blockers.
  - **Boundary:** this qualifies the measured artifacts in a TCG guest only. Everything
    past `S6-02` stays **unverified on real hardware**.
- **`PR_GET_AUXV`:** the manifest plan needs
  `{"rust": "pr_get_auxv_dynamic", "select": "all"}` under `"157"` for `main`, `b1` and
  `actor`. The verifier does not count these calls. It checks the exact shape of each one:
  option `0x41555856`, size 512, trailing arguments `0, 0`, result 416 under the pinned
  kernel, a reviewed site and the right phase for that role, and unchanged credentials and
  seccomp filter.
- **Syscalls:** `setxattr` (188) and `fsetxattr` (190) are accepted only from the ordinary
  thread or a worker, after the handoff, at reviewed sites and with unchanged credentials,
  and each must return before P3. `membarrier` (324) is **not** approved; add it only if the
  pinned release disassembly shows it is reached, through a separate review.
- **Workers:** `worker_births {min, max}` at reviewed `__clone` sites with the pthread flag
  sets replaces the exact ordered worker list. List both exit sites (`__unmapself` and
  `pthread_exit`) under `sites.worker["60"]`.
- **Publication:** a passing run writes only an owner-private `0600` evidence bundle and
  prints its SHA-256. A separate `--publish` step needs an independent reviewer's approval
  file (owner-owned, single link, exactly `0600`) and its digest supplied separately.
- **No cluster configuration** goes into the trace guest (the image builder refuses it).
  **Do not type guest commands in an owner TTY session:** interactive input resets the
  owner idle wait.

### 3.3 Run

A stage binds the current boot, the current manager invocation and an unspent
nonce ([`stage.rs`](../crates/arxd/src/service/native/linux_test_selection/stage.rs),
[stage manifest](../packaging/linux/test-private/stage-manifest.md#stage-set)), so
it cannot be prepared before the service runs.

1. **Prepare offline, untraced.** Put the exact reviewed `arxd`, `arxcovo-b1`,
   `arx-lookup`, manifest, units, drop-in and the real P0 and P1 producers in the
   guest image, on a filesystem with fs-verity support. On the installed B1 inode:

   ```sh
   fsverity enable --hash-alg=sha256 --block-size=4096 /usr/local/libexec/arxcovo/arxcovo-b1
   fsverity measure /usr/local/libexec/arxcovo/arxcovo-b1   # must equal the pinned digest
   ```

   The guest also needs the [TEST storage volume](#test-storage-volume-predicates) with
   every predicate met, and the protected
   [qualifier journal directory](#qualifier-journal-directory), before `qualify`.

   The release's shipping-trace manifest must list reviewed `sites.worker["60"]` exit
   offsets for any ordinary worker thread that exits with `SYS_exit(0)` before P3
   ([trace README](../tools/shipping_trace/README.md),
   [#1055](https://github.com/Dytschgo/arxcovo/pull/1055)); the run refuses an
   unlisted one.

   Leave `arxd.service` disabled. Prepare the stage inputs with **the same
   workload, network and hierarchy policy digests and policy generation** as the
   planned Sentinel stage. Publish **no** stage and install **no** shipping record.
2. **Trace first.** Verify every observer file against its reviewed digest, without
   root, rebuild the plugin and record the digests with the trace evidence:

   ```sh
   sha256sum -c --strict <observer-files.sha256>
   umask 077 && mkdir -m 700 "$BUILD"
   python3 -I -B tools/shipping_trace/build_plugin.py --out-dir "$BUILD" \
     --expect-pins-sha256 "$APPROVED_PINS_SHA256"
   ```

   A mismatch stops the run. Then, **immediately before starting QEMU**, take a
   fresh host reading without root. Require
   `MemAvailable >= 20 GiB + measured emulator overhead` (the 4 GiB guest plus the
   full 16 GiB owner reserve), and **abort** if the value cannot be read or is too
   low:

   ```sh
   need_kib=$(( (4 + 16) * 1024 * 1024 + <trace-emulator-overhead-kib> ))
   avail_kib=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
   [ -n "$avail_kib" ] && [ "$avail_kib" -ge "$need_kib" ] || { echo refuse; exit 75; }
   ```

   The trace runs outside TEST admission, so
   [`VmPolicy`](../crates/arxd/src/vm/policy.rs) cannot enforce the host reserve
   for it; this check is the only guard. The overhead figure is a measured one: fix
   it before the run and record it with the reading. Measure it with the plugin loaded:
   its 256 MiB buffer and the 512 MiB translation cache count. The trace guest and the TEST VM run one after the
   other, never at the same time. Repeat the check before every trace run,
   including each [negative case](#34-negative-cases-separate-runs-modified-non-shipping-bytes).
   Then start the
   [plugin observer](../tools/shipping_trace/README.md#with-the-tcg-plugin). It starts
   QEMU itself and observes from reset, before PID 1 launches `arxd.service`. Keep about
   1 GB free for its private stream.

   **`N-trace` fails closed on memory (M2).** An out-of-memory event, a boot
   timeout or guest memory pressure, at any point in the run, aborts it. Publish no
   record, keep the evidence and send a memo to the owner. Never retry with an
   8 GiB guest and never use any of the 16 GiB owner reserve without the owner's
   approval. `N-trace` is also where 4 GiB itself is first verified; no hosted
   Arch-guest pipeline checks it.
3. Repeat `fsverity measure` on the installed B1. If it fails or differs, stop:
   the run claims nothing about P3.
4. Start `arxd.service` through PID 1 and wait for ordinary READY, TEST closed.
5. **Now** publish the fresh stage, bound to this boot, this invocation and a new
   nonce. *Steps 4 and 5 are superseded for the stage v4 installer, pending final
   card rendering: see
   [superseded start order](#superseded-start-order-in-s6-09-s6-10-and-s6-12).*
6. Qualify the **same activation** as the guest owner
   (`arxd service linux-test qualify`), with `shipping-credential-history.v1`
   absent. A restart or reboot voids the run.
   **Cold idle sampler**
   ([Decision 1A](adr/0101-limited-root-service-handshake.md#decision-1a-addendum-2026-12-17-owner-approved-split-pre-p3-readiness-from-live-test-vm-admission)):
   a qualify before idle has matured refuses and leaves P0 unconsumed. The sampler
   starts with the first composition attempt that finds a stage, not when
   `arxd.service` starts, and the installer restarts the services **before** it
   publishes the preparation
   ([`install.rs`](../crates/arxd/src/service/native/linux_test_selection/stage/install.rs)).
   So count at least **10 minutes of observed `systemd-logind` inactivity from the
   first refused composition attempt** (the first `qualify` against the published
   stage), then retry `qualify`, **without restarting `arxd.service`**: a restart
   resets the sampler. The stage's preparation deadline must cover the wait.
7. Required order: PID 1 exec and entry validation, P0, P1, B1 first root exec and
   final actor exec, P2, issuer-ready, P3, then `publication_gate()` refuses
   because the record does not exist. No separate non-deploying mode is used.
8. Confirm: no grant registry, heartbeat, actor slot bind, TEST publication,
   dispatch or guest VM. The run may stop here, before KVM.

By source reading, the path to P3 does not read `linux-test-guest.v1`. Under
[E11-A](adr/0101-limited-root-service-handshake.md#sentinel-test-vm-capacity--option-e11-a-2026-12-16)
this run stops at P3 before TEST opens, so it admits no VM. Neither has been
executed. Record the time from issuer-ready to P3 completion against the 10 s
`PROVISIONAL` join deadline; emulation and observation may exceed it, which is a
finding to report, not something to patch in the guest. If any extra pre-P3 mode
or state turns out to be needed, stop and return to Dylan.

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
at the frozen commit. The private trace evidence, including the verified observer
digest, is kept with the record's SHA-256.
A guest trace qualifies the measured artifacts only; it is not installed Sentinel
or KVM evidence.

## 4. Card-by-card Path A plan

Order. `N` steps use no root.

| Order | Step | Root | Blocked by |
| --- | --- | --- | --- |
| 1 | N-dry: [dry run](#13-non-root-dry-run-no-card-no-password) | no | Step 5 PASS |
| 2 | S6-01 package hold | card | |
| 3 | S6-02 four pinned packages | card | Package files fetched and pinned |
| 4 | N-trace: [guest trace](#3-outside-guest-kernel-trace-for-the-shipping-credential-history) | no | E4 to E6 artifacts in the guest image; observer digest verified; [fresh memory check](#33-run): 20 GiB + measured emulator overhead, else abort; 1 vCPU / 4 GiB guest |
| 5 | N-legacy inventory | no | |
| 6 | S6-03a stop and disable the legacy service | card | N-legacy, N-trace PASS |
| 7 | S6-03b back up and relocate the legacy files | card | S6-03a |
| 8 | S6-03c **reboot Sentinel** | card | S6-03b |
| 9 | S6-04 install the release set and units | card | S6-03b backup verified; S6-03c |
| 10 | S6-05 provision the TEST storage volume | card | E5 built |
| 11 | S6-06 sysfs bind-mount test | card | S6-05; audited CI test harness |
| 12 | S6-07 private producers, manager units and `/run` custody | card | E4, E5 built |
| 13 | S6-08 observation publisher | card | Audited CI publisher bundle; S6-07 |
| 14 | S6-09 start and verify the service. *2026-12-24:* in grant `G2`, `S6-09` only holds the cleanup timer. `S6-10` makes the first start of the new `arxd` service | card | [Order superseded](#superseded-start-order-in-s6-09-s6-10-and-s6-12) |
| 15 | S6-10 publish the stage (no record) | card | E5 built; [order superseded](#superseded-start-order-in-s6-09-s6-10-and-s6-12) |
| 16 | N-closed: qualify on host, expect refusal at the gate | no | 10-minute cold-idle wait from the first refused attempt |
| 17 | S6-11 install the shipping record | card | N-trace PASS, N-closed |
| 18 | S6-12 restart and restage | card | [Order superseded](#superseded-start-order-in-s6-09-s6-10-and-s6-12) |
| 19 | N-LH-07: qualify, activate, first boot | no | 4 GiB TEST VM; D12 memory check; 10-minute cold-idle wait from the first refused attempt; a [`sign-readback`](#signed-readback) card and a [`sign-activation`](#recovery-signing-and-stage-withdrawal-path-a) card (root) |
| 20 | S6-13 installed receipt | card | |
| 21 | N-LH-08: held-VM restart and cleanup | no | |
| 22 | S6-14 teardown and retained custody | card | |
| 23 | S6-14-restore-timer: restore the recorded `snapper-cleanup.timer` state | card | S6-14 complete; separate final audited card in Session 2 |

If `N-trace` cannot run, stop after S6-02. Installing further cannot open TEST.
`N-trace` comes **before** the legacy retirement: the legacy service stays running
until it passes. S6-03a (stop and disable), S6-03b (the E10-Backup relocation) and
S6-03c (reboot) are three separate cards.

S6-03a onward changes a host that may hold other workloads. Existing static VMs,
their backups and unrelated services are outside scope and are never touched.

### Sentinel T3 service and the two-session split

Everything here is **unverified on real hardware** except where it says a check passed.
`S6-03c-verify` is a label for the post-reboot checks of `S6-03c`, not a separate card.
`S6-14-restore-timer` is a separate final card in Session 2, audited on its own and
distinct from `S6-14`: it restores the recorded `snapper-cleanup.timer` state after the
teardown.

**T3 user service (`t3code.service`).** Agent coordination on Sentinel runs as a systemd
**user** service, installed without `sudo` by `~/.local/bin/t3 service install`, with user
lingering enabled. The unit runs `~/.t3/runtime/versions/<version>/t3 __service-launcher`
and that process spawns `cloudflared` itself, so neither depends on a graphical session.
Remote coordination therefore survives a desktop logout and restarts on its own after the
`S6-03c` reboot once the disk is unlocked. The detached switch passed its pre-logout checks.

**Why Step 6 splits into two sessions.** Sentinel's Wayland desktop does not call
`logind` `SetIdleHint`, so its session reports `IdleHint=no` and
`IdleSinceHintMonotonic=0`. [`guest_bus.rs`](../crates/arxd/src/service/owner_agreement/guest_bus.rs) counts a
logged-in desktop session as active, so the 10-minute cold-idle waits in
[3.3](#33-run), S6-10 and S6-12 can never mature while it exists.

| Session | Cards | Boundary |
| --- | --- | --- |
| 1 | `S6-03a` to `S6-03c-verify` | Attended: includes the S6-03c reboot and the LUKS disk unlock. |
| 2 | `S6-05` to `S6-14-restore-timer` | One uninterrupted boot, from idle start through `N-LH-08`. |

Between them, after the S6-03c reboot and the post-reboot checks, the owner logs out of the
desktop once, back to the greeter (`Relogin=false`). Session 2 starts only when the
post-logout checks pass and `loginctl` shows zero active `user` sessions, sustained over
the observation window. From idle start through `N-LH-08` there is no local input on
Sentinel and nothing is streamed from it. Every Path A approval and sudo secret in
Session 2 arrives remotely. A reboot or a returning desktop session voids the idle clock.

### Session 2 single-approval workflow

> **Do not run Session 2 from this section yet.** On 2026-12-24 Dylan accepted the
> [ADR 0093 amendment](adr/0093-sentinel-scoped-passwordless-sudo.md#amendment-2026-12-24-several-grants-instead-of-one)
> that splits this session into several grants, for the first two of them, `G1` and `G2`.
> From [PR #1125](https://github.com/Dytschgo/arxcovo/pull/1125) on, the runner builds only
> these, not the single grant below. The steps, card order and recovery table in this section
> are for the single grant and have not been rewritten. After `G2` the test volume and its
> quota view are detached, not mounted. No card is approved: each grant needs Dylan's own
> typed approval.

Dylan decided on 2026-12-21 that Session 2 uses **one** Path A approval under the
[ADR 0093 amendment](adr/0093-sentinel-scoped-passwordless-sudo.md#amendment-2026-12-21-session-2-single-approval-runner).
Session 1 (`S6-03a` to `S6-03c-verify`, `S6-04`) stays one card per step. The runner,
its grant and this whole workflow are **unverified on real hardware**.

1. **Before the approval.** Render every Session 2 root card, `S6-05` through
   `S6-14-restore-timer`, with its `NAME=` issuance placeholders, and get each one
   independently reviewed. This includes the `sign-readback`, `sign-activation`,
   `sign-revocation`, `withdraw-stage` and record-move cards between them. Scan the
   review copies with `render_grant.py audit-cards` and adjust only the flagged lines.
   Each adjusted line accepts the single pinned `/etc/sudoers.d/arxcovo-session2`
   digest and still refuses any other entry. The standard `/etc/sudoers.d`
   before/after trap is always flagged: replace it with the static line from
   `render_grant.py review-trap`. At exit it reads the pinned digest from
   `<state-dir>/grant.sha256` (written by the install card, `root:root` `0400`, in
   the `0700` state directory), so a card that finishes after expiry may see that
   one entry removed and still exits `72` on any other change. The line holds no
   digest, so the build has one direction only: adjust the review cards, hash them
   into the plan, build the runner on the Session 2 boot with `build_runner.py`,
   render the drop-in and install card with `render_grant.py render`, review
   `S6-session2-grant-install.sh`, pin its digest and run its `--check` without root.
2. **The one approval.** Notify the babysitter, then Dylan types `Authorized` for
   `S6-session2-grant-install` in the Codex execution thread. The card runs once
   through the [loader](#common-invocation), with the usual `sudo -k` and
   `sudo -n true` checks. It is the only Session 2 card that uses a password.
3. **Each root card.** The agent writes the issued card to
   `<issued-dir>/<card-id>-issued.sh` (`0600`, owner) with fresh issuance values and
   a fresh `CARD_NONCE_HEX`. Then it runs
   `sudo -n -- /usr/local/libexec/arxcovo-session2/session2-runner next`. The runner
   runs only the next card in the plan, after the line diff, `bash -n` and `--check`.
   After `next` has finished with the card and released the lock, it copies the
   card's log to its standard output as one framed copy (accepted on 2026-12-24).
   Take a value a later step needs (a signed envelope, a digest, a receipt) only when
   `card_output.py` accepts the copy and exits `0`, as in the
   [runner README](../tools/session2_runner/README.md#using-a-hand-off-value) pipeline.
   Otherwise do not use the value. The copy reaches the agent session and its
   transcript, as per-card Path A output does, and reaches whichever process under the login called `next`.
4. **Non-root steps.** `N-closed`, `N-LH-07` and `N-LH-08` run between the `next`
   calls exactly as written below, with their cold-idle waits. They use no root.
5. **The end.** After the separate `S6-14-restore-timer` card succeeds, the runner revokes the grant
   itself, audited as `S6-session2-grant-revoke`, and exits `0`. Confirm with
   `sudo -n -k -l` (must refuse, or list no rule that names `<runner-path>`) and the usual
   `sudo -n true`. Do not ask `sudo -l -- <command>`: for a login with a general sudo rule it
   can say yes to a command that still needs the password.
6. **Any stop.** A refusal, a failed card, a runtime overrun, expiry or a reboot
   revokes the grant on its own. The audit names the `recovery_card`. Recovery
   cards are never in the plan: each one needs its own Path A card and its own
   `Authorized`, except inside the [combined undo card](#combined-undo-card).
   If the runner cannot revoke, use the fallback
   `S6-session2-grant-revoke` card (Path A).

#### Mid-segment expiry recovery

The grant lasts at most 4 hours from install. That deadline governs **starting** work:
once it passes, the timer removes the drop-in at once and no new card can start. A card
that is already running is governed instead by its own `max_runtime_seconds`. It is not
killed at expiry. It finishes, or it is stopped (`SIGTERM`, then `SIGKILL` once the
5 s grace runs out while any member of its process group is still alive) only after it
exceeds that limit. A card that finishes successfully after the drop-in was removed
still counts as completed: the runner excuses exactly the removal of the pinned
`arxcovo-session2` entry from `/etc/sudoers.d` (`sudoers_d_status`
`session2_grant_revoked`) and still aborts on any other change. The audit then shows
`revoked_by_timer`, `revoked_by_timer_after_inflight_finish`,
`revoked_after_inflight_finish` or `aborted_mid_card` with the card and its
`recovery_card`. A reboot gives `revoked_on_reboot`.

**A dropped caller does not orphan a card.** `next` ignores `SIGHUP`, `SIGINT` and
`SIGTERM` while a card runs. While it runs, the card's output goes to a root-only log,
`<state-dir>/output/<card-id>.<nonce-prefix>.log`, never directly to the caller's
terminal; after the card has exited, `next` copies that log, capped at 1 MiB, to its
own standard output (accepted on 2026-12-24 with the
[ADR 0093 amendment](adr/0093-sentinel-scoped-passwordless-sudo.md#amendment-2026-12-24-several-grants-instead-of-one)). There are two phases. *While the card runs:* if `next` dies anyway (for example
`SIGKILL`), the next `next`, the expiry timer or `revoke` finds the stale `in_flight`
record. It removes the grant, lets the card run to its own limit, stops its verified
process group, records `aborted_mid_card` with `failed_card` and `recovery_card`, and
revokes. A stop of the whole cgroup, such as a restart of the T3 user service, bypasses
that signal shielding; it lands in the same fail-closed settle and recovery path.
*During the copy:* the copy starts only after `next` has finished with the card and
released the lock, and it changes nothing `next` recorded. It is not evidence of the
outcome (`result` in the frame is only the exit code `next` is about to return). The
root-only `state.json` and `audit.jsonl` are the record, as far as they could be written.
The exit status and the `cards.log` line are advisory: neither alone shows that the grant
was removed. If `next` dies or its reader closes or stalls during the copy, the output is
lost to the caller and stays in the root-only log; a one-use value lost this way cannot be
produced again in this plan, so stop with `revoke` and recover through Path A. Each start is also rechecked under the lock right
before the card is launched: expiry marker absent, state not expired, same boot, the
pinned drop-in present as `root:root` `0440`, and last the deadline, whose checked time
becomes the recorded start. Otherwise the card never starts, its nonce is not used and the
grant is revoked (`refused_expired`). The timer and boot-cleanup units write the revoke
marker in their first step, before they remove the drop-in.

**Continuing after a stop.** A fresh plan, build and `S6-session2-grant-install` card
are needed (Path A). The new plan carries a `continuation` block naming the earlier
plan and audit digests, the earlier plan's full card list and the cards it completed,
which must be an exact prefix of that list. Its `cards` must be exactly the remaining
suffix, starting at the first card that did not complete; a lone
`S6-14-restore-timer` is a valid continuation. The new install card archives the
earlier `<state-dir>` and `<log-dir>` into a new root-only (`0700`) timestamped
directory under `<state-dir>-archive/`, writes `.ARCHIVE.sha256` with the digest of
every archived file and records the archive and its manifest digest in the new audit.
It first refuses any symlink or special file anywhere in either tree, any state entry
that is not `root:root`, and any log entry not owned by root with the root or
cards-log group, as well as an archive root
that is not `root:root` `0700`. It copies into a hidden `.staging-*` directory,
verifies the copy and its manifest, publishes it with one rename and only then removes
the originals; an interruption before the rename leaves the originals in place. It
never overwrites evidence, and it refuses while a grant is installed or the old state
still records a card in flight. Settle that card with `revoke` first.

`snapper-cleanup.timer` is not an X03A-allowed timer, so it stays **held** for
Session 2: stopped (`ActiveState=inactive`), with its pre-Session-2 `ActiveState` and
`UnitFileState` recorded in the private card set. Only the `S6-14-restore-timer` card
or, in recovery, `S6-14-restore-timer-prestage` restores those recorded values. If the
private card set starts the hold later than `S6-05`, rows before the hold read "as
recorded" and the prestage card has nothing to restore there. In the table, **Held**
means stopped with the recorded values kept, and **every** named recovery card is its
own independently authorized Path A card with its own `Authorized`. The one exception is a
return to the old service with the [combined undo card](#combined-undo-card). It runs its
steps in its own order, not in the order of this table.

The `S6-14` teardown path applies only where TEST may have been activated. Its
prerequisite is a **confirmed** TEST revocation, taken while the service still runs:
a [`sign-readback`](#signed-readback) card for `activation_digest`, a
[`sign-revocation`](#recovery-signing-and-stage-withdrawal-path-a) card, then `revoke`
printing `revoked` with exit `0`. If `revoke` prints `unconfirmed` (exit `8`), keep
custody, keep the timer held and stop for Dylan.

| Stop during or after | Observable progress | Host state left | `snapper-cleanup.timer` | Recovery, in order (each its own Path A card) |
| --- | --- | --- | --- | --- |
| Install, before the first `next` | No card ran | Nothing changed by a Session 2 card | Held | Abandon: `S6-14-restore-timer-prestage`. Continue: new install card |
| `S6-05` | Volume or mount units as far as the card got | TEST volume partly provisioned; services unchanged | Held | `S6-05` rollback card (S6-05 rollback rule); then `S6-14-restore-timer-prestage` if abandoning |
| `S6-06` | Copied test binary present in `<root-copy-dir>`; private namespace ended with the process | Host mount table unchanged; services unchanged | Held | `S6-06` rollback card: remove the copied `arxd-s606-tests` binary; then `S6-05` rollback card and `S6-14-restore-timer-prestage` if abandoning |
| `S6-07`, `S6-08` | Producers, units, `/run` custody or publisher as far as the card got | Services as after S6-04 | Held | That card's rollback card (removes only what it created), or `S6-rollback-legacy`; then `S6-14-restore-timer-prestage` |
| `S6-09`, `S6-10` | Services possibly stopped for the installer, or a mixed stage with no preparation. *2026-12-24:* in grant `G2`, `S6-09` only holds the cleanup timer. `S6-10` makes the first start of the new `arxd` service | No shipping record; TEST closed | Held | `S6-10-stop-recovery` (stop all three, keep evidence); restage only on a fresh card |
| `N-closed` (no card in flight) | Stage published, no shipping record | Services running; TEST closed | Held | Nothing in flight. Continue with a new install card, or `S6-10-stop-recovery`, the `withdraw-stage` card, then `S6-14-restore-timer-prestage` |
| `S6-11`, before the record move | `.shipping-record.stage` may exist; `shipping-credential-history.v1` absent | No shipping record; TEST closed | Held | `S6-11` stage-removal card (remove `/etc/arxcovo/.shipping-record.stage` only); then continue, or abandon as in the `N-closed` row |
| `S6-11`, after the record move | `shipping-credential-history.v1` present (`root:root 400 1`) | Record installed; not yet restaged; TEST closed | Held | `S6-11` rollback card (move the record to `<backup-dir>`, sync); then abandon as in the `N-closed` row |
| `S6-12` in flight | Services stopped, or installer partly run | Record installed; mixed or partial stage; TEST closed | Held | `S6-10-stop-recovery`; the `withdraw-stage` card; the `S6-11` rollback card; then `S6-14-restore-timer-prestage` |
| `S6-12` done, before activation is accepted (includes `sign-readback`, `sign-activation`) | No accepted activation in a signed readback | Successor stage published; TEST not activated | Held | A killed signing card changed only its own signed output: discard it. Then `S6-10-stop-recovery`, the `withdraw-stage` card, the `S6-11` rollback card, `S6-14-restore-timer-prestage` |
| `N-LH-07`, `S6-13`, `N-LH-08` (activation accepted), guest live or not known to be stopped | Signed readback shows TEST activated; the TEST VM may still run | TEST may be public; a guest may hold storage and claims | Held | Keep custody and every service as is. First observe the guest stopped and confirm no live guest, review the receipts and account for every claim; then confirmed TEST revocation (`sign-readback` card, `sign-revocation` card, `revoke` = `revoked`/`0`). Only then the next row. An unresolved claim keeps storage and producers in place and stops for Dylan |
| `N-LH-07`, `S6-13`, `N-LH-08` (activation accepted), no live guest confirmed | Signed readback shows TEST activated; guest stopped or disposed; receipts reviewed; claims accounted for | TEST may be public | Held | Confirmed TEST revocation (`sign-readback` card, `sign-revocation` card, `revoke` = `revoked`/`0`); then the `S6-14` stop step, the `withdraw-stage` card and the `S6-14` record-move card; then `S6-14-restore-timer-prestage` |
| `sign-revocation` | Revocation not yet signed, or signed but `revoke` not run | TEST may be public; services running | Held | A fresh `sign-revocation` card, then `revoke` = `revoked`/`0`; then the `S6-14` stop step, the `withdraw-stage` card and the `S6-14` record-move card; then `S6-14-restore-timer-prestage` |
| `S6-14` stop step | TEST revoked; services stopping or stopped; stage not withdrawn | Record installed | Held | Finish the stop under `S6-10-stop-recovery`; the `withdraw-stage` card; the `S6-14` record-move card; then `S6-14-restore-timer-prestage` |
| `withdraw-stage` | Withdrawal receipt absent or partial | Services stopped; record installed | Held | A fresh `withdraw-stage` card (keep its receipt); then the `S6-14` record-move card and `S6-14-restore-timer-prestage` |
| `S6-14` record-move card | Withdrawal receipt kept; record in `/etc/arxcovo` or already in `<backup-dir>`; service stopped or started with TEST closed | Stage withdrawn | Held | A fresh `S6-14` record-move card for whatever it did not finish (move the record unless Dylan keeps TEST enabled, start with TEST closed, restore the prior boot-enable state); then `S6-14-restore-timer-prestage` |
| After `S6-14`, before `S6-14-restore-timer` | Teardown complete; READY with TEST closed | Services running, TEST closed | Held | `S6-14-restore-timer-prestage` |
| `S6-14-restore-timer` in flight | Teardown complete | Services running, TEST closed | Restored if the card finished; unknown if it was killed | Finished: none. Killed or failed: `S6-14-restore-timer-prestage` |
| Return to the legacy release, only while the new `arxd` service has never been started, and only until the stage installer in `S6-10` has made its first change | Per the row where it stopped | Per the row where it stopped | Held until restored | `S6-10-stop-recovery` first if `G2` stopped after the handover and before the stage installer in `S6-10` has made its first change; then the [combined undo card](#combined-undo-card), which proves "never started" itself from evidence on the host and refuses if that is missing or unclear. After that first change there is no prepared way back |

### Decision memo: package path and guest memory

Both were decided on 2026-12-16. Gap numbers are from
[1.4](#14-what-the-non-root-dry-run-found).

#### Decision P: package path (E9)

**Decided (D1): options (b) and (c).**

- S6-01 sets `IgnorePkg = systemd systemd-libs filesystem`.
- S6-02 installs **only** the QEMU x86_64 system emulator, `edk2-ovmf`,
  `fsverity-utils` and `quota-tools`, from the `2026-10-22`
  [Arch Linux Archive](https://archive.archlinux.org/) snapshot, as
  `.pkg.tar.zst` files with pinned SHA-256 values and signatures. No `-Syu` and
  no partial `-Sy`.
- `arxd`, `arxcovo-b1`, `arx-lookup` and `release.sha256` are built and
  digest-pinned in GitHub CI and transferred byte for byte. Nothing is built on
  Sentinel.

Why no sync: Arch does not support partial upgrades, `pacman -Syu` is Dylan's own
step, and upgrading around a held `systemd 262.1` can break packages that use
`libsystemd`.

Still open in practice: the host stays un-updated; a missing dependency that
would upgrade an installed package refuses and returns to Dylan; no CI workflow
builds the release yet; only `arxd` and `arxcovo-b1` are static musl, so
`arx-lookup` needs the D2 glibc check. This path removes gaps 1, 4 and 6. It has
not been tried.

#### Decision M: guest memory (E8)

**Decided (D2, Option 2-A), amended by
[E11-A](adr/0101-limited-root-service-handshake.md#sentinel-test-vm-capacity--option-e11-a-2026-12-16),
Decision B03 → 3A and Dylan's M2 decision (both 2026-12-17):**

| Guest | Size | Stops at |
| --- | --- | --- |
| Outside-guest shipping trace guest | **1 vCPU / 4 GiB** | The trace stops at P3, before TEST opens |
| ADR 0101 qualification guest | 4 vCPU / 8 GiB | [Acceptance rows](adr/0101-limited-root-service-handshake.md#acceptance) |
| Live `LH-07`/`LH-08` TEST VM | 4 vCPU / **4 GiB** | Installed acceptance |

The 16 GiB owner RAM reserve stays intact everywhere. `N-trace` requires
`MemAvailable >= 20 GiB + measured emulator overhead` in its own
[fresh check](#33-run) and fails closed on an out-of-memory event, a boot timeout or
guest memory pressure: abort and memo, never revert to 8 GiB.

**Pre-card check (no root).** Before requesting the first card, verify
`MemAvailable >= 4 GiB + host and VM overhead + 16 GiB`. If unmet, **abort** and do
not start the card sequence.

**E11 is fixed** in [#1030](https://github.com/Dytschgo/arxcovo/pull/1030): one 16 GiB
reserve and one CPU halving, applied only by admission
([`VmPolicy`](../crates/arxd/src/vm/policy.rs));
`Capacity.managed_bytes` is actual used bytes, not the quota; and `owner_idle` comes
from the real E3 signal
([`deployment.rs`](../crates/arxd/src/service/linux_test_installed/native/deployment.rs)).

ADR 0101's [acceptance row](adr/0101-limited-root-service-handshake.md#acceptance) still
asks the 8 GiB qualification guest for 3 GiB after subtracting 16 GiB. It cannot meet
that, so rows needing VM admission inside that guest stay unpassed. All of this is
**unverified on real hardware**.

### S6-01 — Hold `systemd`, `systemd-libs`, `filesystem`

- **Purpose:** keep the audited profile ([ADR 0101](adr/0101-limited-root-service-handshake.md#two-profile-systemd-table-2026-12-14),
  [readiness](sentinel-test-vm-readiness.md#platform-package-and-service-state)).
- **Preconditions:** D4, D5, D6 pass. No `pacman` transaction of any kind runs on
  this host before this card.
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

### S6-02 — Install the four pinned packages

- **Purpose:** gap 4: `qemu-system-x86_64` (package `qemu-system-x86`),
  `edk2-ovmf`, `fsverity-utils`, `quota-tools`. No `musl` or Rust target.
- **Preconditions:** S6-01. Without root, download each package and its `.sig`
  from `https://archive.archlinux.org/repos/2026/10/22/` into `<package-dir>` and
  record each SHA-256. The reviewed list is the four plus only the dependencies
  not yet installed, each pinned. Any package already installed at another version
  refuses.
- **Outline:** the reviewed configuration is embedded here and has no repository
  section, so pacman cannot fetch or upgrade anything else.

  ```sh
  d=$(mktemp -d /run/arx-pkg.XXXXXX)
  for f in <package-files>; do cp -- "<package-dir>/$f" "$d/$f"; cp -- "<package-dir>/$f.sig" "$d/$f.sig"; done
  (cd "$d" && sha256sum -c --strict --quiet) <<'SUMS'
  4207178fd53c7cb134d2d11639b873fdd3f8cc5d06aec67816d842a549752a1e  qemu-system-x86-11.1.2-1-x86_64.pkg.tar.zst
  <sha256>  <other-package-file>
  SUMS
  cat > "$d/pacman.conf" <<'CONF'
  [options]
  Architecture = x86_64
  IgnorePkg = systemd systemd-libs filesystem
  SigLevel = Required DatabaseOptional
  LocalFileSigLevel = Required
  CONF
  for f in <package-files>; do pacman-key --verify "$d/$f.sig" "$d/$f"; done
  for n in <package-names>; do if pacman -Qq "$n" >/dev/null 2>&1; then exit 74; fi; done
  (cd "$d" && pacman --config "$d/pacman.conf" -U --noconfirm -- <package-files>)
  rm -rf -- "$d"
  ```

  The QEMU line is the package pin in
  [`qemu_distribution.rs`](../crates/arxd/src/vm/qemu_distribution.rs) (6,805,790
  bytes). The other lines are filled at rendering, one per remaining package.
- **Evidence:** file SHA-256 values and signature results; `pacman -Q` for each
  name; held versions unchanged; transaction log lines.
- **Rollback:** `pacman -Rns --noconfirm -- <packages-added-by-this-card>` after
  review of its removal list.

### S6-03 — Retire the legacy generation (E10)

A narrow, one-time exception to ADR 0101
[upgrade step 2](adr/0101-limited-root-service-handshake.md#matched-generation-upgrade-and-release-pins-2026-12-14),
approved by Dylan on 2026-12-16 for **this one legacy pre-D2-2 install only**. It
is not a general bypass: every other upgrade and rollback keeps the
matched-generation rule, except the [combined undo card](#combined-undo-card) within its
limit (2026-12-24). The ADR 0101 amendment merged in
[#1023](https://github.com/Dytschgo/arxcovo/pull/1023). If this text and
[ADR 0101](adr/0101-limited-root-service-handshake.md#one-time-legacy-pre-d2-2-retirement--e10-2026-12-16)
differ, no card opens until this text is changed.

**Approved (E10, extended by
[E10-Backup](adr/0101-limited-root-service-handshake.md#legacy-retirement-backup--e10-backup-2026-12-16)):**
inventory without root, stop and disable, back up and relocate, reboot, install D2-2.
In this runbook the sequence starts only after `N-trace` has passed: `N-trace`,
`N-legacy`, S6-03a, S6-03b, S6-03c, then S6-04.
Each root step is its own Path A card with Dylan typing `Authorized`. **No card deletes
persistent state, databases or logs.** Every step here is **unverified on real
hardware**.

#### Inventory, backup and rollback (E10-Backup)

Disabling leaves the legacy unit file in place. The D2-2 installer refuses a unit or
drop-in whose bytes differ from its own
([`owner_unix.rs`](../crates/arxd/src/service/owner_unix.rs), lines 655 to 677 and
953 to 963), and it installs to the same unit name and paths. S6-03b therefore moves
the legacy unit, any colliding drop-ins and the legacy binary out of the way into a
timestamped, root-owned backup directory, with exact paths and SHA-256 recorded before
and after. Persistent state, the database and logs stay where they are, untouched.

**N-legacy (no root), before anything stops:** record path, size and SHA-256 of
every readable legacy object (binaries, unit files, drop-ins, enablement links),
plus `ActiveState` and `UnitFileState`. Root-only objects are recorded by S6-03a.

**Rollback (own card):** restore the exact backed-up files to their recorded paths
after checking their SHA-256, then `systemctl daemon-reload` and
`systemctl enable --now <legacy-unit-name>`. This card is for a return before S6-04 has begun.
*2026-12-24:* once S6-04 has begun, the way back is the
[combined undo card](#combined-undo-card), only while the new `arxd` service has never been
started, and only until the stage installer in `S6-10` has made its first change. At its first
ordinary start the new service changes `activity.sqlite3` from schema 5 to 6. The legacy
release cannot open that file, and there is no prepared way back.

#### S6-03a — Stop and disable the legacy service

- **Preconditions:** N-legacy; `N-trace` PASS; maintenance window; owner console
  recovery available; no active work and no TEST claim.
- **Outline:**

  ```sh
  inventory() {
    find /usr/local/libexec/arxcovo /etc/arxcovo /var/lib/arxcovo -xdev -printf '%p %y %s %U:%G %m\n' | sort
    find /usr/local/libexec/arxcovo /etc/arxcovo /var/lib/arxcovo -xdev -type f -exec sha256sum {} + | sort -k2
  }
  systemctl show arxd.service -p ActiveState -p UnitFileState -p InvocationID
  inventory
  /usr/local/libexec/arxcovo/arxd service stop   # disables, then stops
  systemctl show arxd.service -p ActiveState -p UnitFileState -p Result
  inventory
  ```

- **Evidence:** both inventories (the stopped one is authoritative for files a
  running service changes); `inactive` and `disabled`.
- **Rollback (own card):** re-enable the legacy unit with its own
  `arxd service start`, which starts and then enables it.

#### S6-03b — Back up and relocate the legacy files

- **Preconditions:** S6-03a evidence reviewed; unit inactive and disabled. The card
  names every file to move, from the inventories.
- **Outline:**

  ```sh
  b=<backup-dir>/legacy-$(date -u +%Y%m%dT%H%M%SZ)
  [ ! -e "$b" ]
  install -d -o root -g root -m 0700 "$b"
  files="<legacy-unit-file> <colliding-drop-in-files> /usr/local/libexec/arxcovo/arxd"
  for f in $files; do [ -f "$f" ]; [ ! -L "$f" ]; done
  sha256sum -- $files | tee "$b/SHA256SUMS.before"   # must equal the inventory
  echo "<inventory-sums-sha256>  $b/SHA256SUMS.before" | sha256sum -c --quiet
  for f in $files; do install -d -m 0700 "$b$(dirname "$f")"; mv -n -- "$f" "$b$f"; [ ! -e "$f" ]; done
  for f in $files; do sha256sum -- "$b$f"; done | tee "$b/SHA256SUMS.after"
  systemctl daemon-reload
  ```

- **Evidence:** backup path; every original and backup path; matching SHA-256 before
  and after; persistent state, database and logs unchanged against the stopped
  inventory.
- **Rollback:** the [E10-Backup rollback](#inventory-backup-and-rollback-e10-backup).

#### S6-03c — Reboot Sentinel

**This card reboots Sentinel.** Every workload and session on the host is
interrupted. The reboot clears `/run`.

- **Preconditions:** S6-03b evidence reviewed; Dylan confirms that every workload
  on the host may be interrupted (agents do not stop or reconfigure existing
  VMs); console access is available if boot needs input, such as a disk unlock.
- **Outline:** `shutdown -r +1 'Step 6 S6-03c reboot'`, so the card can finish
  its sudo checks before the host goes down.
- **Evidence:** then without root: a new boot ID; legacy unit absent; no `arxd`
  process; no `/run/arxcovo`; state directories present. Rerun D4 to D11.
- **Rollback:** a reboot cannot be undone. The legacy unit can be restored with the
  [E10-Backup rollback](#inventory-backup-and-rollback-e10-backup).

### S6-04 — Install the release set, units and drop-in

- **Purpose:** install the four reviewed files and the units (upgrade steps 4 and 5,
  without start).
- **B1 verity digest:** `<b1-verity-sha256>` is the fs-verity digest, not the file's
  SHA-256, and
  [`verify-linux-release-package.py`](../scripts/verify-linux-release-package.py) does not
  print it. Compute it from the reviewed B1 bytes (`fsverity digest
  --hash-alg=sha256 --block-size=4096`) and record it before rendering.
- **Preconditions:** the legacy files are moved by
  [S6-03b](#s6-03b--back-up-and-relocate-the-legacy-files) and the reboot is done
  (or a verified absent install); S6-02; D3; the
  [combined undo card](#combined-undo-card) has passed its tests, audit and review.
- **Outline:**

  ```sh
  d=$(mktemp -d /run/arx-rel.XXXXXX)
  for f in arxcovo-b1 arx-lookup arxd release.sha256; do
    [ -f "<release-dir>/$f" ]
    [ ! -L "<release-dir>/$f" ]
    cp -- "<release-dir>/$f" "$d/$f"
  done
  sums() { printf '%s  %s\n' <sha-b1> arxcovo-b1 <sha-lookup> arx-lookup <sha-arxd> arxd <sha-manifest> release.sha256; }
  sums | (cd "$d" && sha256sum -c --strict)
  install -d -o root -g root -m 0755 /usr/local/libexec/arxcovo
  install -o root -g root -m 0755 "$d/arxcovo-b1" "$d/arx-lookup" "$d/arxd" /usr/local/libexec/arxcovo/
  install -o root -g root -m 0644 "$d/release.sha256" /usr/local/libexec/arxcovo/
  sums | (cd /usr/local/libexec/arxcovo && sha256sum -c --strict)
  b1=/usr/local/libexec/arxcovo/arxcovo-b1
  fsverity enable --hash-alg=sha256 --block-size=4096 "$b1"
  [ "$(fsverity measure "$b1" | cut -d' ' -f1)" = "sha256:<b1-verity-sha256>" ]
  /usr/local/libexec/arxcovo/arxd service install
  rm -rf -- "$d"
  ```

  `service install` writes `arx-lookup.service`, its sysusers fragment,
  `arxd.service` and the [standard-rights drop-in](../packaging/linux/50-arxcovo-standard-rights.conf),
  and leaves the service disabled. Carry forward the reviewed configuration; a
  `service configure` change, if needed, is rendered into this card.
- **Evidence:** installed digests equal the record; `fsverity measure` of the
  installed B1 equals the pinned digest (without it, launch refuses:
  [`launch.rs`](../crates/arxd/src/service/linux_test_installed/launch.rs)); unit
  and drop-in digests equal the frozen commit; `arx-lookup` is locked with no
  sudo; `ActiveState` and `UnitFileState` before and after (target: inactive,
  disabled; *2026-12-24:* no card before S6-10 starts the service); no second drop-in.
- **Rollback:** `S6-04-rollback`, then the
  [E10-Backup rollback](#inventory-backup-and-rollback-e10-backup), both as parts of the
  combined undo card below.

**Why not `arxd service uninstall`.** If S6-04 is interrupted while the installer writes a
unit file, a half-written file can remain. `service uninstall` then refuses and changes
nothing. That refusal is intended
([ADR 0014](adr/0014-unix-owner-lifecycle-corrections.md)). That the installer can leave such
a file is a small product defect that fails closed ([roadmap](ROADMAP.md)).
`S6-04-rollback` handles this case as a part of the [combined undo card](#combined-undo-card).
It touches only files it can identify by digest, or as an exact beginning of our own file, and
the temporary file of `service configure`. It recognises that one by its exact name: `.arxd-`,
32 hexadecimal digits, `.tmp`. It sets all of them aside. It is valid only while the new
`arxd` service has never been started, and only until the stage installer in `S6-10` has made
its first change. For that case alone,
[ADR 0101](adr/0101-limited-root-service-handshake.md#matched-generation-upgrade-and-release-pins-2026-12-14)
allows the reviewed combined undo card instead of `service uninstall` (accepted by Dylan on
2026-12-24).

#### Combined undo card

Dylan accepted the design of this one card, "back to the old service", on 2026-12-24
([ADR 0088 amendment](adr/0088-homelab-agent-sudo-via-secret-cards.md#amendment-2026-12-24-one-combined-undo-card)).
No card is approved, and it does not exist yet. It is **unverified on real hardware**.

- **Steps, in this order:** where their traces exist, `S6-06-rollback`,
  `S6-14-restore-timer-prestage` and `S6-05-rollback`; then `S6-04-rollback`,
  `S6-rollback-legacy` and `S6-04-old-service`. Each step keeps all its automatic checks.
- **Start of the old service:** only if every recorded fingerprint matches. Otherwise the
  card stops and starts nothing.
- **New files** are set aside, never deleted.
- **After an interruption** the same card can be run again. Each repeat is a new typed
  approval.
- **Limit:** it works only while the new `arxd` service has never been started, and only until
  the stage installer in `S6-10` has made its first change. After that there is no prepared
  way back to the old release. The card proves "never started" itself from evidence on the host. It
  refuses if that evidence is missing or unclear. The order of the cards alone is not enough.
  `S6-04` runs the `arxd` program for `service install`; that is no start of the service.
- **A stop inside `S6-10`:** `S6-10` first copies its input files and then starts the stage
  installer. A stop during the copying is still inside the limit. From the installer's first
  change on, the card refuses. It tells the two apart by evidence on the host, and refuses if
  that is missing or unclear. It sets the copied input files aside and never deletes them.
- **Approvals:** 1 in most cases. 2 when the session stops in grant `G2` after the handover
  and before the stage installer in `S6-10` has made its first change: `S6-10-stop-recovery`
  stays a separate card, and a person reads its findings first.
- **Before S6-04 is issued,** this card must pass its own tests, with an interruption after
  every part, an audit and an independent review of a redacted copy.

### S6-05 — Provision the TEST storage volume

- **Purpose:** provision the dedicated ext4 `nodiscard` and group-quota TEST
  volume, as an image on a pinned loop device, inside a `0750` outer Btrfs
  subvolume mounted at `/srv/outer`: the staged storage objects from
  [ADR 0100 pins](adr/0100-linux-test-v1-composition-and-userspace-producers.md#private-stage-pins-step-3c-1).
  This card is required on this host: its root filesystem is Btrfs mounted
  `discard=async` and cannot serve as the TEST workspace. The `nodiscard` rules
  apply to the ext4 workspace mount and its pinned mount unit; the card does not
  change the root mount's options.
- **Preconditions:** S6-02 (quota tools); D7, D8, D12; approved target and cap; E5
  rendered.
- **Outline (exact commands depend on E5):**
  - **first, before either image exists:** `/srv/outer` is its own mount point of a
    dedicated, **non-top-level** Btrfs subvolume (`FSROOT` is not `/`), persisted by
    a pinned mount unit; the stage's storage profile pins that mount. A plain
    directory under an existing mount, Btrfs or not, refuses. Require
    `fsroot=$(findmnt -M /srv/outer -no FSROOT)` to succeed, be non-empty and not
    be `/`, else stop and report.
    [S6-08](#s6-08-storage-observation-anchors) depends on it;
  - outer Btrfs subvolume root: root owner, `<owner-group>`, mode `0750`, no access
    or default ACL, holding only the workspace image (`root`, `0600`) and golden
    image (`root`, `0400`). Mode `0711` refuses;
  - ext4 workspace on the pinned loop device, `nodiscard`, group quota with hard
    byte and inode limits; separate read-only quota view; state and asset
    directories, meeting every
    [volume predicate](#test-storage-volume-predicates);
  - a pinned mount unit with `nodiscard` in `Options=`, effective on the mount;
  - refuse to format or overwrite any existing non-empty file, device or mount.
    Every target path must be absent before creation;
  - record the trim timer and job inventory without enabling anything.
- **Evidence:** `stat` and `getfacl` for each object;
  `findmnt -M /srv/outer -no FSROOT,SOURCE,OPTIONS` and its mount unit; `findmnt`
  mount IDs, `ro`/`rw` and options; `quotaon -p`; `exclusive_operation` reads `none`; cap,
  charge and outer reserve recorded separately; every
  [volume predicate](#test-storage-volume-predicates); the
  [trim state](#trim-preflight) (N2).
- **Rollback:** unmount and detach only objects this card created, verified by
  recorded identity, and only while no claim, charge or evidence depends on them.
  Otherwise keep them and report. Never delete a disputed or charged object.

#### TEST storage volume predicates

These apply to **both** this card and the trace guest image: the writer manager checks
them when composition first binds the store, so `qualify` fails closed without them
([`installed.rs`](../crates/arxd/src/vm/linux_storage/native/installed.rs),
[`lease.rs`](../crates/arxd/src/vm/linux_storage/native/lease.rs),
[`descriptors.rs`](../crates/arxd/src/vm/linux_storage/native/installed/custody/descriptors.rs)).
Refusals are opaque, so verify each one on the card.

**Size.** The workspace backing image must be exactly **96 GiB** (`96 << 30` bytes), and
the stage hard bound at most that. The outer filesystem keeps at least 50 GiB available
besides it. The ext4 filesystem must have **at least 50 GiB free plus the claim** (plus
9 MiB state reserve and existing charges), or LH-03 refuses. The trace builder's
`--workspace-mib` stops at 32768 MiB, so the trace volume has to be created separately.

**Creation order** (the outline commands are not rendered):

1. create the empty workspace image on the outer subvolume and set NOCOW (`chattr +C`)
   **before** writing any data;
2. allocate the full length (`fallocate`); holes or shared extents refuse;
3. attach the loop device with **offset 0** and `--sizelimit` equal to the exact image
   length, writable and unencrypted;
4. run `mkfs.ext4` with `-E nodiscard,lazy_itable_init=0,lazy_journal_init=0` and the
   **quota** and **verity** features, with group quota. The default discard would punch
   holes. Backing allocation was lost after reboot with default lazy inode-table and
   journal initialization in the non-root throwaway-VM rehearsal. Eager initialization
   retained all `103,079,215,104` bytes with zero FIEMAP holes across reboot;
5. mount `nodev,nosuid,noexec,nodiscard,grpquota`; set the workspace root to the
   installing owner and primary group, mode `0700`; directly under it create **two** claim
   anchor directories, one for the VM scope (`storage_profile.scope`, directory name
   `storage_profile.roles.anchor`) and one for the designated-probe scope
   (`custody.designated_probe.scope`), each `root:<that scope's claim gid>`, mode `02770`.
   The two scopes need distinct IDs, GIDs, anchor identities and directory names, and
   neither GID is the owner's primary group. Set the quota limits for **each** group, and
   measure **both** anchors: they are the `vm` and `probe` entries of the
   [writer manifest](#writer-manifest) descriptor;
6. **after formatting**, recheck NOCOW and complete allocation;
7. enable fs-verity on the golden disk **before** its filesystem is mounted read-only; the
   golden directory sits on an ext4 filesystem with the verity feature, mounted
   `ro,nodev,nosuid,noexec`.

| Predicate | Required | Verification evidence |
| --- | --- | --- |
| Backing files | Regular, `root`, single link, on the outer filesystem; workspace `0600`, golden `0400`; size a multiple of 512 | `stat` |
| NOCOW and allocation | Workspace NOCOW and fully allocated, in at most 4096 extents, before and after formatting | `lsattr`, `filefrag -v` |
| Loop devices | Backed by the pinned inode; offset 0; size limit equals the image length; golden loop read-only | `losetup -l -O NAME,BACK-FILE,OFFSET,SIZELIMIT,RO` |
| ext4 features | Workspace: actual `quota` (with a group quota inode) and `verity`; golden: `verity` | `dumpe2fs -h` |
| Workspace mount | `nodev,nosuid,noexec`, `grpquota`, no `discard`, no `noquota` | `findmnt`, `quotaon -p` |
| Quota view | Separate read-only mount of the same device, `nodev,nosuid,noexec`, `grpquota` | `findmnt -o ID,MAJ:MIN,OPTIONS` |
| Quota limits | Group accounting and enforcement on; for **each** of the VM and probe claim groups, block and inode hard limits equal the staged `quota_bytes` and `quota_objects`; soft limits 0 or equal | quota report, one row per group |
| Golden media | `<hex id>.disk` with the pinned size and measured fs-verity; VARS with its pinned size and SHA-256 | `fsverity measure`, `sha256sum` |
| Ownership | Workspace root and **both** claim anchors as in step 5; outer root as in the outline | `stat`, `getfacl -n` |

#### Trim preflight

For **both** `fstrim.timer` and `fstrim.service`, record `LoadState`, `UnitFileState` and
`ActiveState` without changing host policy
([#1061](https://github.com/Dytschgo/arxcovo/pull/1061),
[ADR 0100](adr/0100-linux-test-v1-composition-and-userspace-producers.md)). Each must be
inactive and masked, `not-found` or disabled. `loaded`, `static`, inactive is also
accepted, for `fstrim.service` **only**. Also record the enabled and active timer and job
inventory: active timers are inspected too, including their targets' commands and
activation dependencies. The live ext4 mount options may omit the default `nodiscard` when
the pinned mount unit has `nodiscard`, its digest matches and no `discard` is present.

### S6-06 — Btrfs exclusive-operation and sysfs bind-mount test

- **Purpose:** [#1008](https://github.com/Dytschgo/arxcovo/pull/1008) N4 and the
  `MIN_EXCLOP_KERNEL` `5.18.0` check.
- **Artifact:** the `s606` job of
  [`linux-release-package.yml`](../.github/workflows/linux-release-package.yml)
  builds the CI Linux library test binary and uploads it as its own artifact,
  `arxcovo-linux-s606-test-harness-<frozen-sha>`, holding `arxd-s606-tests` and
  `manifest.json`. The manifest is compact sorted-key JSON with the fields `binary`,
  `bytes`, `commit`, `sha256` and `test`. CI only lists the ignored test; it never
  runs the fixture.
- **Preconditions:** S6-05; D7; the artifact of the frozen commit, transferred and
  checked against its manifest (`commit` equals the frozen SHA; `bytes` and `sha256`
  equal the file; `test` equals the path below).
- **Outline:** copy the pinned test binary into a root-only directory (mode `0700`)
  and `chmod 0700` the copied `arxd-s606-tests` itself (the artifact download does
  not keep the execute bit), then in a disposable mount namespace:

  ```sh
  unshare --mount --propagation private -- bash -euc '
    mount -t sysfs sysfs <private-sys2>
    mount --bind <private-sys2>/fs/btrfs/<outer-fsid>/exclusive_operation /sys/fs/btrfs/<outer-fsid>/exclusive_operation
    ARX_R5B_OUTER_DIR=<outer-dir> <root-copy-dir>/arxd-s606-tests --ignored --exact vm::linux_storage::native::stock::allocator::tests::bind_mounted_idle_leaf_is_unknown_through_the_stock_kernel_status
  '
  cat /sys/fs/btrfs/<outer-fsid>/exclusive_operation
  ```

- **Evidence:** exactly **1 test ran and passed** (0 tests is a failure); the
  bind-mounted leaf read `Balance::Unknown`; `exclusive_operation` values before
  and after; kernel release; host mount table unchanged.
- **Rollback:** the namespace ends with the process. Remove the copied binary.

### S6-07 — Private producers and units

- **Purpose:** P0 endpoint, writer manager and its manifest, writer and quota
  observer units, resource provisioner.
- **Preconditions:** reviewed artifacts with pinned digests; the E4 ADR accepted and
  its bytes included in Step 5; S6-05.
- **Outline:** install each pinned file to its ADR-defined path, root-owned;
  `systemd-analyze verify` on each **rendered** unit (the writer and observer files in
  the repository are templates with `@...@` placeholders, which the stage installer
  renders); `systemctl daemon-reload`; start nothing
  that the design does not require before `arxd`. No new drop-in on `arxd.service`
  beyond what the reviewed release itself verifies.
- **Writer and quota observer launch
  ([#1055](https://github.com/Dytschgo/arxcovo/pull/1055),
  [ADR 0100](adr/0100-linux-test-v1-composition-and-userspace-producers.md)):** both units
  use one
  `ExecStart=!/usr/bin/setpriv --reuid=@OWNER_UID@ --regid=@OWNER_GID@ --groups=@CLAIM_GID@ --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs -- /usr/local/libexec/arxcovo/arxd <entry>`,
  with `CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_SETPCAP` (bound `0x1c0`),
  `NoNewPrivileges=yes`, an empty `AmbientCapabilities=` and **no
  `SupplementaryGroups=`**. A stage reinstall needs no manual reload or helper restart:
  after the Path A stop, the
  [installer](../crates/arxd/src/service/native/linux_test_selection/stage/install.rs)
  installs the units, reloads systemd, starts the two managers and then `arxd`, and only
  then binds and publishes the preparation. Leave the per-scope writer and observer helper
  units to their managers, which require them inactive before starting them. An extra
  `arxd` restart after publication would invalidate the invocation binding.
- **Trim verification
  ([#1054](https://github.com/Dytschgo/arxcovo/pull/1054)):** stock trim verification
  queries `org.freedesktop.systemd1` in process over `/run/dbus/system_bus_socket`. It no
  longer starts `/usr/bin/timeout` or `/usr/bin/systemctl`.
- **`/proc` visibility pre-check (read-only):** `arxd` and the quota observer both
  read the P0 manager's `/proc/<p0_pid>/mountinfo` (world-readable, `0444`): the
  mount table of P0's private mount namespace, not their own. Before installing
  anything, confirm that the `/proc` mount-options lookup succeeds and is not empty,
  that `/proc` is not mounted with `hidepid` and that `arxd.service` has no
  `ProtectProc` that would block the read:

  ```sh
  opts=$(findmnt -M /proc -no OPTIONS) && [ -n "$opts" ] || { echo refuse; exit 75; }
  case "$opts" in *hidepid*) echo refuse; exit 75 ;; esac
  [ "$(systemctl show arxd.service -p ProtectProc --value)" = default ]
  ```

- **Manager units:** preinstall the reviewed bytes of
  [`arxcovo-p0-manager.service`](../packaging/linux/arxcovo-p0-manager.service) and
  [`arxcovo-writer-manager.service`](../packaging/linux/arxcovo-writer-manager.service)
  in `/etc/systemd/system`, then `daemon-reload` so both are loaded. Leave them
  stopped. The stage installer's
  [stopped-state check](../packaging/linux/test-private/stage-manifest.md#stop-before-replace-and-publish-last)
  requires `arxcovo-p0-manager.service`, `arxcovo-writer-manager.service` and
  `arxd.service` all loaded, inactive and dead. The installer then starts the
  managers and `arxd` itself.
- **`/run` custody after the reboot:** S6-03c clears `/run`, and the repository's
  units do not create the two objects below. Provision them explicitly before the
  installer starts any consumer, and again after any later reboot:
  - `/run/arxcovo` and `/run/arxcovo/installed`, `root:root` `0755`, and
    `installed/runtime`, owned by the installing owner and primary group, mode
    `0700`, with no ACL
    ([actors](../packaging/linux/test-private/actors.md));
  - the writer manifest `/run/arxcovo/writer-manager.v1.json`, `root:root` `0400`,
    one link, at most 16 KiB, as
    [`responder.rs`](../crates/arxd/src/vm/linux_storage/native/installed/custody/helper/responder.rs)
    reads it.

  <a id="writer-manifest"></a>**Writer manifest.** Render it offline with
  [`render-linux-writer-manifest.py`](../scripts/render-linux-writer-manifest.py)
  ([#1058](https://github.com/Dytschgo/arxcovo/pull/1058),
  [#1063](https://github.com/Dytschgo/arxcovo/pull/1063)):

  - `--stage-pins`: the complete v4 `linux-test-host.json`, **including** `qualifier` and the
    installer-filled fields. The renderer refuses unless `assets.qualifier_closure`
    equals `assets.qemu.sha256`.
  - `--candidate`: `linux-test-candidate.json`;
  - `--objects`: the renderer's strict descriptor of the S6-05 measurements
    (`version`, `workspace`, `vm`, `probe`; see its `--help`), taken on the same boot as
    the stage;
  - `--output <absolute path>` writes a private staging file; `--print-sha256` prints the
    digest. It installs nothing and authenticates nothing.

  The writer manager reads the manifest **when it starts**, and the stage installer starts
  it, so the file must already be installed; the card therefore has to assemble the filled
  host record from the reviewed inputs. `/run` is tmpfs: after every reboot, render again
  and install it `root:root` `0400`. That card is not rendered yet.
- <a id="qualifier-journal-directory"></a>**Qualifier journal directory:** create
  `/var/lib/arxcovo/linux-test-qualifier`, `root:root` `0700` with no ACL, **before**
  qualification (in the trace guest too). `arxd` only opens it, never creates it
  ([`qualifier.rs`](../crates/arxd/src/vm/linux_storage/native/installed/custody/qualifier.rs)),
  so a missing directory closes TEST at P3. The code requires an existing real directory,
  not a symlink, and holds its identity; owner and mode are this runbook's requirement,
  matching the state root. It holds the KVM attempt journal: **preserve it** across
  restarts, restages and recovery.
- **Evidence:** digests, ownership and modes; unit properties; `LoadState`,
  `ActiveState` and `SubState` of all three services; the plan for both readers of
  P0's mount table (N1, confirmed live at N-closed); provisioner serves
  `BoundObserver` with `setup`, `RetireAdmission` and `CloneMedia`.
- **Rollback:** stop and remove only the files and units this card installed, then
  `daemon-reload`.

### S6-08 — Install the observation publisher

- **Purpose:** [ADR 0102](adr/0102-installed-guest-records-and-media.md#step-6-runbook-gate) (a) to (f),
  with the single publisher of
  [ADR 0103](adr/0103-installed-guest-observation-publisher-and-handoff.md#artifact-and-unit).
- **Artifact:** the audited, CI-built `linux-guest-publisher-<sha>` artifact from
  [`linux-release-package.yml`](../.github/workflows/linux-release-package.yml), where
  `<sha>` is the frozen commit. Its `publisher` job (added in
  [#1041](https://github.com/Dytschgo/arxcovo/pull/1041)) builds, verifies and uploads
  it. Nothing is built on Sentinel. Until the frozen commit's artifact exists and has
  been audited, this card cannot be rendered.
- **Preconditions:** the artifact audited against its digest manifest and the stage's
  [publisher pins](../packaging/linux/test-private/stage-manifest.md#publisherpin); S6-07.
  The two `/srv/outer` checks that open the
  [anchor host setup](#s6-08-storage-observation-anchors) pass **before the card
  writes anything**.
- **Outline:**
  - from the artifact, install `arxcovo-guest-publisher`,
    `arxcovo-guest-publisher.service`, `arxcovo-guest-publisher.socket`,
    `guest-resolv.conf` (under `/etc/arxcovo`), and `probe.kernel` and
    `probe.initramfs` (under `/usr/lib/arxcovo/test-assets`). Place the
    [held asset set](#s6-08-held-asset-set) in that directory too. Verify every
    digest, then `daemon-reload`;
  - create `/var/lib/arxcovo/guest`, `root:root` `0700`;
  - render the export directory `/run/arxcovo/installed/guest-export`, `root:root`
    `0700` with no ACL, so the unit's read-only bind has a source. It is under
    `/run`, so create it again after a reboot;
  - render the two storage observation anchors
    ([below](#s6-08-storage-observation-anchors));
  - leave the service and socket stopped until the stage files exist, because the
    unit binds them.
- **Evidence:** digests; `systemctl show` of each confinement property; owner, mode,
  device and mount options of the export directory; the
  [anchor checks](#s6-08-storage-observation-anchors); a
  negative check that the publisher unit cannot open the SQLite files or other
  `/run/arxcovo` sockets, and cannot write outside `guest/`.
- **Rollback:** stop and disable the service and socket, remove only what this card
  installed, created or mounted (including the outer anchor's persistence entry and
  its subvolume), `daemon-reload`. Absent publisher means the service refuses
  release.

#### S6-08 held asset set

The anchor `guest.asset_anchor` is `/usr/lib/arxcovo/test-assets`. It must hold all four
reviewed files, each a single-link regular file (no symlink or mount crossing) whose name
is the stage's `guest.leaves` value
([ADR 0100](adr/0100-linux-test-v1-composition-and-userspace-producers.md),
[publisher pins](../packaging/linux/test-private/stage-manifest.md#publisherpin)):

| `guest.leaves` key | Leaf name | Pin (`assets`) |
| --- | --- | --- |
| `qemu` | `qemu-system-x86_64` (required exactly) | `assets.qemu` |
| `seabios` | the stage's value | `assets.seabios` |
| `ovmf_code` | the stage's value | `assets.ovmf_code` |
| `bootstrap` | the stage's value | `assets.bootstrap` |

Each pin gives **length, SHA-256 and fs-verity** digest, so the filesystem needs verity and
each file has it enabled; record `stat`, `sha256sum` and `fsverity measure`. The golden
disk is sealed the same way before its read-only mount.

- **Qualifier closure.** Set `assets.qualifier_closure` to the lowercase `exe`-only
  SHA-256 of the exact `usr/bin/qemu-system-x86_64` member of the pinned Arch QEMU
  package. Compute it offline. Verify that the installed pinned QEMU leaf has that
  same SHA-256 and record it as `assets.qemu.sha256`, so the two pins are equal
  ([stage manifest](../packaging/linux/test-private/stage-manifest.md#linux-test-hostjson),
  [ADR 0100, 2026-12-18, contract 1](adr/0100-linux-test-v1-composition-and-userspace-producers.md#1-loaded-executable-closures-exe-only-pinned-rule)).
- **Modes:** install all of them `root:root`, not group or other writable. `probe.kernel` and
  `probe.initramfs` must have **no write bit at all** (for example `0444`); the publisher
  binary is exactly `0755`
  ([`publisher/stage.rs`](../crates/arxd/src/vm/linux_installed/journal/records/installed/publisher/stage.rs)).
- **Bootstrap:** it is executed as `arxd --linux-test-bootstrap` (`guest.launcher_argv`),
  so use a copy of the reviewed release `arxd`, executable and not writable. The stage
  code does not tie `assets.bootstrap` to `expected_elf`, so the card must require its
  SHA-256 to equal the reviewed `arxd`.

The non-root Sentinel dress rehearsal must pass both
[ADR 0100, contract 7](adr/0100-linux-test-v1-composition-and-userspace-producers.md#7-bios-consumption-witness-objectid-plus-qmp-prelaunch)
checks with the pinned QEMU and SeaBIOS before freeze.

- **Positive qualifier path.** The same QEMU process must hold the pinned SeaBIOS
  `ObjectId` at `fd/3` before and after QMP reports `prelaunch`, with
  `running: false` and KVM present and enabled.
- **Empty-fd-3 negative.** Run the pinned QEMU with the reviewed `KVM_PAUSED_ARGS`
  and an empty regular file on fd 3. QEMU must exit before any `prelaunch` reply.

Stop and report to the owner if either check fails. The witness is **unverified on
real hardware**.

#### S6-08 storage observation anchors

Neither anchor lives inside `/srv/outer`, which holds **exactly the two images**
([#1050](https://github.com/Dytschgo/arxcovo/pull/1050)).

| Anchor | Host object | Inside the publisher's namespace |
| --- | --- | --- |
| Outer | Empty sibling Btrfs subvolume, mounted read-only at `/srv/arxcovo-guest-observe/outer` | Same path |
| Workspace | Plain empty directory `/srv/test/guest-observe`. **Do not mount it on the host:** the `ext4_mount` check would refuse an alias | `arxcovo-guest-publisher.service` binds it read-only as `/srv/arxcovo-guest-observe/workspace` |

**Precondition:** `/srv/outer` is the dedicated subvolume mount that
[S6-05](#s6-05--provision-the-test-storage-volume) pinned. The `fsroot` checks below must
pass before anything is written; if one fails, stop and report. With `FSROOT` `/`, the
sibling subvolume would appear inside `/srv/outer`.

Host setup:

```sh
(
set -euo pipefail
refuse() { echo "refuse: $*" >&2; exit 75; }
mount_id() {  # ID of the one mount that contains $1
  local id
  id="$(findmnt -rn -o ID -T "$1")" || return 1
  [[ $id =~ ^[0-9]+$ ]] || return 1
  printf '%s\n' "$id"
}
top=/run/arxcovo-s608-top
sub=$top/@arxcovo-guest-observe
anchor=/srv/arxcovo-guest-observe
workspace=/srv/test/guest-observe

fsroot="$(findmnt -M /srv/outer -no FSROOT)" || refuse fsroot
[ -n "$fsroot" ] || refuse fsroot-empty
[ "$fsroot" != / ] || refuse top-level
src="$(findmnt -M /srv/outer -no SOURCE)" || refuse source
dev=${src%%\[*}
[ -b "$dev" ] || refuse device
for p in "$top" "$anchor" "$workspace"; do
  if [ -e "$p" ] || [ -L "$p" ]; then refuse "exists: $p"; fi
done
run_mnt="$(mount_id /run)" || refuse run-mount

created=0 mounted=0 dir_id="" mnt_id=""
cleanup() {
  status=$?
  set +e
  if [ "$mounted" = 1 ]; then
    if [ -n "$mnt_id" ] && cand_mnt_id="$(findmnt -M "$top" -no ID)" &&
      [[ $cand_mnt_id =~ ^[0-9]+$ ]] && [ "$cand_mnt_id" = "$mnt_id" ]; then
      if umount "$top"; then mounted=0; else echo "left mounted: $top" >&2; fi
    else
      echo "left for inspection, mount identity not confirmed: $top" >&2
    fi
  fi
  if [ "$created" = 1 ] && [ "$mounted" = 0 ]; then
    if [ -n "$dir_id" ] && cand_dir_id="$(stat -c %d:%i "$top")" &&
      [[ $cand_dir_id =~ ^[0-9]+:[0-9]+$ ]] && [ "$cand_dir_id" = "$dir_id" ]; then
      if rmdir "$top"; then created=0; else echo "left: $top" >&2; fi
    else
      echo "left for inspection, directory identity not confirmed: $top" >&2
    fi
  fi
  if [ "$status" -ne 0 ]; then echo "failed: inspect the objects this card created" >&2; fi
  exit "$status"
}
trap cleanup EXIT

mkdir -m 0700 "$top" || refuse mkdir-top
created=1
cand_dir_id="$(stat -c %d:%i "$top")" || refuse top-directory-identity
[[ $cand_dir_id =~ ^[0-9]+:[0-9]+$ ]] || refuse top-directory-ambiguous
dir_id=$cand_dir_id
mount -t btrfs -o subvolid=5,nodev,nosuid,noexec "$dev" "$top" || refuse mount-top
mounted=1
cand_mnt_id="$(findmnt -M "$top" -no ID)" || refuse top-mount-identity
[[ $cand_mnt_id =~ ^[0-9]+$ ]] || refuse top-mount-ambiguous
[ "$cand_mnt_id" != "$run_mnt" ] || refuse top-not-mounted
mnt_id=$cand_mnt_id
top_root="$(findmnt -M "$top" -no FSROOT)" || refuse top-fsroot
[ "$top_root" = / ] || refuse top-root
if [ -e "$sub" ] || [ -L "$sub" ]; then refuse "exists: $sub"; fi
btrfs subvolume create "$sub" || refuse create
chown 0:0 "$sub" || refuse chown
chmod 0555 "$sub" || refuse chmod
btrfs property set -ts "$sub" ro true || refuse read-only
now="$(findmnt -M "$top" -no ID)" || refuse top-mount-identity
[ "$now" = "$mnt_id" ] || refuse top-mount-changed
umount "$top" || refuse umount-top
mounted=0
now="$(mount_id "$top")" || refuse top-lookup
[ "$now" = "$run_mnt" ] || refuse still-mounted
now="$(stat -c %d:%i "$top")" || refuse top-directory-identity
[ "$now" = "$dir_id" ] || refuse top-directory-changed
rmdir "$top" || refuse rmdir-top
created=0
[ ! -e "$top" ] || refuse top-remains

install -d -o0 -g0 -m0555 "$anchor" || refuse mkdir-anchor
install -d -o0 -g0 -m0555 "$anchor/outer" || refuse mkdir-outer
mount -t btrfs -o subvol=/@arxcovo-guest-observe,ro,nodev,nosuid,noexec "$dev" "$anchor/outer" || refuse mount-outer
outer_root="$(findmnt -M "$anchor/outer" -no FSROOT)" || refuse outer-identity
[ "$outer_root" = /@arxcovo-guest-observe ] || refuse outer-root
# persist the outer mount through fstab or a mount unit
install -d -o0 -g0 -m0555 "$workspace" || refuse mkdir-workspace   # plain directory; do NOT mount it on the host
test_mnt="$(mount_id /srv/test)" || refuse test-mount
now="$(mount_id "$workspace")" || refuse workspace-lookup
[ "$now" = "$test_mnt" ] || refuse workspace-mounted
)
```

The setup runs in a subshell so that its `EXIT` trap never replaces the
[card envelope's](#12-rules-for-every-root-step) trap: a failure exits the subshell
non-zero, `set -e` then ends the card with that status, and the envelope still compares
`sudoers.d`. Do not put the subshell behind `||`, `&&` or `if`, which would turn off
`set -e` inside it. A mount ID or directory identity is recorded only after its lookup
succeeds with the exact shape. Cleanup releases only what this run created, and only while
a successful, well-formed reread matches the record. An unrecorded or unmatched mount stays,
with the directory under it, for inspection, as do a created subvolume, directory or anchor
mount. Mount absence is proved by looking up
the **containing** mount and comparing its ID, so a failed or ambiguous `findmnt` refuses.

**Host checks, during S6-08:**

```sh
for p in /srv/arxcovo-guest-observe/outer /srv/test/guest-observe; do
  stat -c '%n %i %u:%g %a' "$p" || { echo refuse; exit 75; }
  python3 -I -c 'import os, sys; sys.exit(0 if next(os.scandir(sys.argv[1]), None) is None else 1)' "$p" || { echo "refuse: anchor not empty or unreadable"; exit 75; }
done
findmnt -no UUID,FSROOT,OPTIONS /srv/arxcovo-guest-observe/outer
python3 -c 'import os
for p in ("/srv/arxcovo-guest-observe/outer","/srv/outer","/srv/test/guest-observe","/srv/test"):
    s=os.statvfs(p); print(p, s.f_bavail*s.f_frsize, s.f_files, s.f_ffree, s.f_favail, bool(s.f_flag & os.ST_RDONLY))'
```

`fstatvfs` on either anchor reports whole-filesystem headroom:

- **Outer:** inode `256`, `0:0`, mode `555`, empty, a filesystem UUID matching
  `storage_profile.outer_fsid` in the reviewed stage inputs, mounted read-only. On real Btrfs
  `f_files == f_ffree == f_favail == 0`, so **do not compare inode counts** with
  `/srv/outer`. `f_bavail * f_frsize` matches `/srv/outer`.
- **Workspace:** `0:0`, mode `555`, empty, `f_files > 0`,
  `f_favail <= f_ffree <= f_files`, and both bytes (`f_bavail * f_frsize`) and
  inodes match `/srv/test`. It is read-only only inside the publisher's namespace,
  not on the host.

**In-namespace check.** It needs a running publisher (`MainPID`), so it runs once
`arxcovo-guest-publisher.service` is started (S6-12), on a root card:

```sh
pid=$(systemctl show arxcovo-guest-publisher.service -p MainPID --value)
nsenter -t "$pid" -m python3 -c 'import os
for p in ("/srv/arxcovo-guest-observe/outer","/srv/arxcovo-guest-observe/workspace"):
    s=os.statvfs(p); print(p, s.f_bavail*s.f_frsize, s.f_files, s.f_ffree, s.f_favail, bool(s.f_flag & os.ST_RDONLY))'
```

Both rows must read `True` for read-only, with the values above.

### Superseded start order in S6-09, S6-10 and S6-12

**The draft order in S6-09, S6-10 and S6-12 is superseded pending final card
rendering.** Those drafts start `arxd` first and then install or restage. The stage v4
installer ([ADR 0104 rule 1](adr/0104-installed-p0-manager-socket.md#running-generation))
requires `arxd.service`, `arxcovo-p0-manager.service` and
`arxcovo-writer-manager.service` to be stopped. It verifies all three inactive and dead
with empty cgroups before any write, fails closed if one is active, then reloads systemd,
starts the managers and then `arxd`, and binds the new invocation.

Both manager units are [preinstalled and loaded](#s6-07--private-producers-and-units)
before that check, and the installer starts them and `arxd` itself.

So every stage v4 installation or restaging, including any stage restore,
and the S6-14 [`withdraw-stage`](#recovery-signing-and-stage-withdrawal-path-a),
needs a **Path A stop of all three services first**, with the usual evidence and recorded
[service state](#service-state-adr-0093). Do not render or run these cards from the draft
order. Unverified on real hardware.

When the S6-10 and S6-12 cards are rendered, count the 10-minute `systemd-logind`
cold-idle wait from the **first refused composition attempt** after the installer
finishes, not from the service start: the installer restarts the services before it
publishes the preparation.

### S6-09 — Start the service and verify the loaded unit

> **Dated note, 2026-12-24.** In grant `G2`, `S6-09` only holds the cleanup timer
> ([card table](../tools/session2_runner/plan_schema.py)). It starts and enables no Arxcovo service.
> `S6-10` makes the first start of the new `arxd` service and does not enable it at boot. The
> text below is the older draft and has not been rewritten. Unverified on real hardware.

- **Purpose:** ordinary READY with TEST closed. Start and stop stay on Path A
  ([ADR 0093](adr/0093-sentinel-scoped-passwordless-sudo.md)).
- **Preconditions:** S6-04, S6-07; public selection absent or disabled; publishing off.
- **Outline:** record `ActiveState` and `UnitFileState` before the stage v4 installer
  starts `arxd.service`. Its plain `systemctl start` leaves enablement unchanged.
  If the legacy unit was recorded enabled (N-legacy), run
  `systemctl enable arxd.service` (without `--now`). Verify `UnitFileState` matches
  the recorded legacy state, record both states again and read properties and `/proc` state.
- **Evidence:**
  - Manager `Version` `262.1-1-arch`; `DropInPaths` exactly the one reviewed file;
    `NeedDaemonReload=no`; `FileDescriptorStoreMax=0`; `NoNewPrivileges=yes`;
    `Delegate` controllers `cpu cpuset memory pids`, subgroup `supervisor`;
  - the inherited descriptor set is exactly `{0, 1, 2}` (the fd 0 object is whatever
    ADR 0104 defines); both units active;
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
  - no quota observer receipt here: qualification is lazy, so the observer is
    recorded at [N-closed](#n-closed), where qualification first runs (N1).
- **Rollback:** `service stop`, verify post-stop with completion evidence (ADR 0101
  upgrade step 2), restore the recorded enable state.

### S6-10 — Publish the stage set without a shipping record

- **Superseded order:** a Path A stop of all three services comes before the installer
  ([see above](#superseded-start-order-in-s6-09-s6-10-and-s6-12)).
- **Cold-idle wait:** starts at the first refused composition attempt after this card
  ([N-closed](#n-closed)).
- **Purpose:** a coherent v4 stage for the running invocation and boot.
- **Preconditions:** S6-09; reviewed stage inputs with real pins (no fixture
  values); TEST VM enrollment done; no file at
  `/etc/arxcovo/shipping-credential-history.v1`.
- **Outline:** run the reviewed stage installer (E5),
  `/usr/local/libexec/arxcovo/arxd linux-test-stage-install`, on a root card with the three
  services stopped. It takes no arguments and reads the reviewed inputs in
  `/etc/arxcovo/linux-test-input`. It publishes the five `0600 root:root` siblings, the
  preparation last
  ([`install.rs`](../crates/arxd/src/service/native/linux_test_selection/stage/install.rs)).
- **Inputs and responsibility:** the preparation's **only installer-generated random
  value is the nonce** (a first installation also creates the recovery seed,
  `/etc/arxcovo/linux-test-recovery.seed`). The installer also binds the release, candidate,
  preimage, boot and invocation. The **transaction ID and both
  deadlines come from the reviewed inputs**, and the preparation transaction must equal the
  release record's.
- **Freshness:** **every** install and restage, including S6-12 and the S6-14 rollback,
  needs a **new transaction ID** in both inputs (a consumed one refuses) and **new
  deadlines computed on the current boot** (UTC and `CLOCK_MONOTONIC`, not `/proc/uptime`).
  They must be long enough for the cold-idle wait, signing and all of `LH-07` and
  `LH-08`: see [lifetimes](#activation-and-revocation-bindings).
- **`qualifier` pin:** the reviewed host record must carry
  `qualifier: {charge_bytes, limits: {pids, memory, swap}}` exactly as derived from the
  paused KVM arguments: `charge_bytes` and `memory` `536870912` (`-m 256M` plus 256 MiB
  overhead), `swap` `0`, `pids` `64`. Any mismatch keeps TEST closed at P3
  ([stage manifest](../packaging/linux/test-private/stage-manifest.md),
  [#1063](https://github.com/Dytschgo/arxcovo/pull/1063)).
- **Qualifier closure pin.** Require `assets.qualifier_closure == assets.qemu.sha256`
  in the reviewed host record, using the [S6-08 digest](#s6-08-held-asset-set).
  Storage custody refuses a mismatch at P3.
- **Before the run:** verify the current public selection (absent or disabled) against the
  reviewed expectation, since the installer records whatever it finds as the preimage; and
  keep a verified root-only backup, with digests, of any existing stage siblings.
- **Partial failure:** the installer withdraws the previous preparation first, then
  replaces the four siblings one at a time. It has **no automatic restoration**: a failure
  can leave a mixed set, no preparation and services running. It is not a usable stage.
  Keep the evidence, stop all three services under Path A, and restage with fresh inputs on
  a separately authorized card.
- **Evidence:** owner, mode, link count and SHA-256 of each file; `expected_elf`,
  B1 pin and `launch_closure` equal the Step 5 record; policy digests and generation
  equal the traced guest stage; `allow_publishing` false; record absent.
- **Rollback:** restore nothing from a spent preparation: **never put one back**, and a
  spent nonce and transaction stay spent. After a completed install, the one-use
  preparation is removed only with
  [`withdraw-stage`](#recovery-signing-and-stage-withdrawal-path-a) on its own card.

#### N-closed

Then **N-closed** (owner, no root): `arxd service linux-test qualify` from the
directory holding the reviewed `client.json`.

- **Cold idle first.** The installer restarted the services before it published this
  preparation, so no composition attempt has found the stage yet. Run a first `qualify`:
  it refuses and starts the sampler. That expected refusal is not the N-closed result.
  Count at least **10 minutes of observed `systemd-logind` inactivity from that first
  refused attempt**, then run `qualify` again, without restarting `arxd.service` (the
  rule in [3.3 step 6](#33-run)).
- **Required output**, with exit code `8` (the `<N>` values are milliseconds):

  ```text
  unconfirmed
  phase=p3_complete reason=publication_gate_refused provisional_to_p3_ms=<N> issuer_ready_to_p3_ms=<N> join_to_p3_ms=<N>
  ```

  This is the pass: the run reached P3 and refused TEST publication.
- **Earlier failures** have their own tokens and are not a pass:
  `phase=open reason=open_failed`, `phase=join reason=join_failed` and
  `phase=join reason=join_expired` (exit `8`), and
  `phase=open reason=open_unavailable` (exit `6`). A bare `unconfirmed` with no
  evidence line is not a pass either; a run that reached P3 in 10 s or more prints exactly
  that bare `unconfirmed`, so treat it as a timing finding.
- **Record** the output and exit code, that no grant, dispatch or VM exists, and
  the **`PROVISIONAL` 10 s** timing from the three fields. `join_expired` is a
  finding; changing the constant is a code change and a new freeze.
- **P0 mount table (N1).** Qualification composes the storage producers, so both
  readers first run here. `arxd` and `arxcovo-linux-test-quota-observer` each read
  **P0's** `/proc/<p0_pid>/mountinfo`, the opener's table, not their own. Require
  live evidence that both can read it and that each observes the pinned workspace
  and quota view there. A matching mount ID in the observer's own namespace is
  neither necessary nor sufficient. If a non-root read cannot establish this for
  both, record `unknown` and settle it on a reviewed read-only card. S6-11 does not
  open while N1 is `unknown`.
- **Quota-view validation is not the two-row evidence.** The observer's own check
  ([`stock/quota.rs:73`](../crates/arxd/src/vm/linux_storage/native/stock/quota.rs))
  validates only the quota view's mount row, against the pinned workspace device. N1
  needs independent evidence of **both** mount rows, the workspace and the quota view,
  so a successful quota readback alone does not pass it.

### S6-11 — Install the shipping record

- **Purpose:** open the Option 2 gate, and only for the traced digests.
- **Preconditions:** `N-trace` PASS independently checked, including every negative
  case; [`N-closed`](#n-closed) PASS, with its N1 evidence established, not `unknown`;
  host digests, environment (D4, D5), policy digests and generation equal the
  record's pins.
- **Outline:**

  ```sh
  d=/etc/arxcovo; t=$d/.shipping-record.stage; n=$d/shipping-credential-history.v1
  [ ! -e "$n" ]
  [ ! -e "$t" ]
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
  signed record: take `activation_digest` from a [signed readback](#signed-readback),
  then use a
  [`sign-revocation`](#recovery-signing-and-stage-withdrawal-path-a) card.

### S6-12 — Restart and restage

- **Superseded order:** do not `service start` before restaging. Stop all three
  services under Path A, then run the installer, which starts them
  ([see above](#superseded-start-order-in-s6-09-s6-10-and-s6-12)).
- **Cold-idle wait:** starts again at the first refused composition attempt after this
  card, not at the restart (step 1 of N-LH-07 below).
- **Purpose:** the S6-10 activation spent its launch slot and nonce. A
  [successor-bound stage](adr/0101-limited-root-service-handshake.md#restart-requires-a-successor-bound-stage)
  is required.
- **Preconditions:** S6-11; selection inactive; predecessor exit verifiable.
- **Outline:** record `ActiveState` and `UnitFileState`; stop all three services under
  Path A and verify post-stop; **without** a `service start`, rerun the S6-10 installer
  with a fresh transaction ID and fresh deadlines (it starts the managers and `arxd`);
  restore the prior boot-enable state ([rule](#service-state-adr-0093)); record both again;
  then start the publisher socket and service. If a private
  socket name survived, TEST stays closed until a reboot: report it, do not remove
  it, and a reboot needs its own card.
- **Evidence:** new invocation; ordinary READY; masks as S6-09; fresh preparation;
  both unit states unchanged from before the restart; publisher active and its socket
  active: an `Accept=no` systemd socket (`arxcovo-guest-publisher.socket`) reports
  `ActiveState=active` and `SubState=running`, not `listening`, once
  `arxcovo-guest-publisher.service` is running; the S6-08 [in-namespace anchor check](#s6-08-storage-observation-anchors);
  **no `linux-test-guest.v1` exists yet**. A record before any boot is selected is
  premature and fails the card. No connected supervisor export is expected yet:
  `facts.sock` is bound only after P3 and successful publication, so that receipt
  belongs to N-LH-07.
- **Partial progress and rollback:** follow the
  [service state table](#service-state-adr-0093); stop the publisher service and
  socket first and restore the recorded states.

Then **N-LH-07** (no root), following the
[receipts](sentinel-test-vm-readiness.md#installed-acceptance-receipts) and
[proof order](linux-test-operator-evidence.md#what-each-result-proves):

1. **Cold idle first.** S6-12 restarted `arxd.service` and published a fresh
   preparation after that restart, so the sampler is new and has not started. Run a
   first `qualify`: it refuses and starts the sampler. Count at least **10 minutes of
   observed `systemd-logind` inactivity from that first refused attempt**, then run
   `qualify` again, without restarting `arxd.service` (the rule in
   [3.3 step 6](#33-run)).
2. `qualify`: LH-02 paused KVM witness, then LH-03 storage probe. Then take
   `lh02_receipt_id` and `lh03_receipt_id` from a [signed readback](#signed-readback)
   (its own `sign-readback` card), fill all 15
   [activation bindings](#activation-and-revocation-bindings), and `activate`
   with the signed record before the receipts expire: the owner sends the envelope from
   a [`sign-activation`](#recovery-signing-and-stage-withdrawal-path-a) card.
3. **Supervisor export receipt.** Only after P3 and successful publication, record
   that `facts.sock` is bound and the publisher's export connection is up. A refused
   or failed publication never binds it. If a non-root read cannot establish it,
   record `unknown` and observe it with S6-13 while the boot runs.
4. Ten minutes of owner inactivity as defined by E3.
5. From Claude Code on the installed local MCP route, compare the TEST tool set and
   create a fresh Ubuntu TEST VM of 4 vCPU and 4 GiB
   ([E11-A](adr/0101-limited-root-service-handshake.md#sentinel-test-vm-capacity--option-e11-a-2026-12-16)).
   Set its lifetime explicitly, as below.

**VM lifetime (`ttl_s`).** Pass `ttl_s` on `vm_create`: 60 seconds to 30 days,
default 7 days. The installed route has no extend or delete tool, so this value is
final, and expiry is the only way this route disposes of the VM. Do not use the
default: it would outlast the activation, and `N-LH-08` could not finish. Fix the value
on the run sheet before Create, so that both hold:

- **Long enough.** It covers the first boot, S6-13, the stop, the restart and every
  check on the restarted VM. At **every** `vm_start`, at least **10 minutes** of
  lifetime must remain. If less remains, do not start the VM: stop and report. Every
  Start must be fully recorded (`vm_operation` no longer reads `pending`) before the
  lifetime ends.
- **Short enough.** It ends, with time left for disposal, before the activation, both
  receipts and the preparation deadline expire ([lifetimes](#activation-and-revocation-bindings)).
  Disposal needs an active release. The VM must also expire **and** be disposed before
  the 4-hour Session 2 grant ends ([mid-segment expiry](#mid-segment-expiry-recovery)),
  with room left to **start** every remaining card before that: the signing and
  teardown cards, `S6-14`, and the last one, `S6-14-restore-timer`.

If no value satisfies both, do not create the VM. Report it instead.

Pass: the QEMU process for that create operation uses the pinned executable and
KVM, with a guest-readiness response tied to this VM and first boot. A QMP handshake
alone is not readiness.

Publisher checks: the first bound `linux-test-guest.v1` record appears **after boot
selection and before admission**, is `0400 root:root` with one link, and keeps
refreshing at most every 2 s through the running checks.

A failed create is classified by [when it failed](#24-external-root-resource-provisioner-and-related-private-components):
a refusal before Tx 1 leaves no new charge; any failure after Tx 1, including a
worker spawn failure, keeps uncertain custody. Record the ledger state only if
observed, and keep storage and producers in place.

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

Then **N-LH-08** (no root), same route: observe the VM stopped; then, before the
restart, check the remaining lifetime under the
[VM lifetime rule](#s6-12--restart-and-restage); only then restart the **same** VM.
Require the same VM, a distinct boot and fresh readiness (the first boot's
response refuses). The new selection discards the old boot's facts: the first
record bound to the new boot follows selection and precedes admission, none bound
to the old boot follows it, and refresh stays continuous while the boot runs. Then let the TEST VM expire, which
disposes of it, and record child release, allocation disposition and claims closed or
retained. Keep the cleanup receipt separate. Keep
the publisher running while the boot needs live evidence.

#### Refused Start and locked cases

Under the [ADR 0096 addition (2026-12-23)](adr/0096-linux-test-storage-custody.md),
one case recovers without a card: a Start is refused before reservation, with the
worker session still alive, on the same host boot, with the service running and its
release active, with the store free enough for the local cancellation (at most
250 ms), and fully recorded before the VM's lifetime ends. An actor call that
errors is a locked case below. Record `vm_start` `failed`, no guest attempt, no media
and no child. Do not restart that VM. A second
Create is refused until expiry: `state_unavailable` on the native route, or `disk` if
the disk cap refuses first. At expiry, record one confirmed cleanup, one disposal and
one discharge. Then a fresh Create with a new request key must be admitted.

**Lifetime ended first (known limit, accepted 2026-12-23).** If the VM's lifetime ends
while its refused Start is still being processed or recorded, the service can fence.
**Stop the run**, even if the service stays open.

**Store busy during the refusal (known limit, accepted 2026-12-23).** The local
cancellation has at most 250 ms from when it starts. If the store stays busy until that
time is up, the Start can be left without a release proof and the service can fence.
**If it fences, stop the run: Step 6 ends here.**

**In both limits, and if they overlap:** a fenced service accepts no new VM. VM tools
that answer `unknown tool or arguments` are a sign of the fence. Do not assume how the
Start was recorded or whether the disk was freed. Record
the Start operation and the VM's state if the tools still report them, and whether the
tools still answer. Keep the store and all remaining rows. Do not restart the service to
clear the fence. Get a separately reviewed recovery plan.

**Start at its 30-second limit.** This is existing behaviour, not one of the known limits.
A Start whose actor call is still outstanding when its 30-second budget ends can also
complete without a release proof and fence the service. If it fences, **stop the run** and
follow the same steps.

Treat every other case as locked. There is no supported forced clearance, and a reboot is
not a recovery step. In each case: **stop the run, keep the evidence and
get a separately reviewed recovery plan.** No agent retry, and no root card clears it. Do
not rely on the disk being freed or staying charged, or on a new Create being admitted. A
local cancellation may already have committed and expiry may still record its claim.

| Locked case | Evidence to keep |
| --- | --- |
| Daemon crash after the Start receipt | Store, permission, run row, allocation, charge |
| Host reboot (S6-03c or any other) with a Pending permission, or a Cancelled one whose disposal did not finish | The same; do not edit the writer row or the permission |
| Failed worker session (transport error, lane timeout, journal answer after its cutoff) | Permission, run row, allocation, charge, expiry claim state |
| Release withdrawn or actor lost before disposal | Charge, claim and tombstone state |
| A Start transfer that stays stuck | Store, permission, run row, allocation, charge |

A reserved attempt, including one whose reservation reply was lost, goes only
through ordinary attempt reconciliation. See the
[operator route](linux-test-operator-evidence.md#cancelled-start-and-locked-cases).

### S6-14 — Teardown and retained custody

- **Purpose:** remove TEST activation, keep what custody requires.
- **Preconditions:** `revoke` accepted (its `activation_digest` comes from a
  [signed readback](#signed-readback) and its signature from a
  [`sign-revocation`](#recovery-signing-and-stage-withdrawal-path-a) card, both while
  the service still runs); `revoke` must print `revoked` with exit `0` (`unconfirmed`,
  exit `8`, means the inverse is not confirmed: keep custody and stop); receipts reviewed;
  no live guest; claims accounted for. An
  unresolved claim means keep storage and producers in place.
- **Outline:** record both unit states; stop the publisher service and socket, then
  `arxd.service`, `arxcovo-p0-manager.service` and `arxcovo-writer-manager.service`;
  verify post-stop, each `inactive`/`dead` with `Result=success` (a failed unit
  blocks the next step until its evidence is reviewed). On its own card, run
  [`withdraw-stage`](#recovery-signing-and-stage-withdrawal-path-a) and keep its
  receipt. Then, on a further card, move the shipping record to `<backup-dir>`
  unless Dylan keeps TEST enabled; start the service with TEST closed and
  [restore the prior boot-enable state](#service-state-adr-0093). Removing
  components, storage or the package hold each needs its own card.
- **Evidence:** ordinary READY with four tools and TEST closed; public selection
  unchanged or disabled; publishing off; no child of the TEST run alive; retained
  claims listed; sudo cleared.
- **Rollback:** restore the moved record, then repeat S6-12, which publishes a
  fresh stage with a new transaction ID and new deadlines (a withdrawn or spent preparation
  is never put back). There is no
  prepared way back to the legacy release from here
  ([limit](#combined-undo-card)).

## 5. Review items carried into the evidence

### #1016 notes 1 to 3

| Note | Where | Pass |
| --- | --- | --- |
| 1. `launch_slot(..).ok()` discards the error | S6-09 | Capability mask shows eligibility; degradation is `refuse`. Add logging before the freeze if possible |
| 2. Partial `launch_slot` publication has no kernel test | S6-09 | Fails closed with eligibility `Closed`; `unknown` if not observed |
| 3. Record tests replace the root-owned predicates | S6-11, S6-13, `N-trace` | Real `root:root 0400` custody accepted on host; a wrong owner or mode refuses in the guest |

### #1011 nits 4 and 5

| Note | Where | Pass |
| --- | --- | --- |
| Nit 4: a worker spawn failure after Tx 1 marks the claim `recovering` by source, even before any staging | N-LH-07, S6-14 | Custody kept as uncertain; ledger state recorded only if observed; teardown counts the claim as unresolved |
| Nit 5: the seed pin rests on the provisioner. Size (at most 64 MiB), seals and a matching supplied digest do not establish provenance | Provisioner review (E5), S6-07 | Seed source and content reviewed independently; the assumption is recorded |

### #1008 N1 to N4

| Nit | Where | Pass |
| --- | --- | --- |
| N1 observer mount view | N-closed | `arxd` and the quota observer both read P0's `/proc/<p0_pid>/mountinfo` and observe the pinned workspace and quota view there. `unknown` blocks S6-11 |
| N2 loaded but disabled `fstrim` | S6-05 | State recorded; not started during the run |
| N3 `5.18.0` floor also refuses backports | D7 | Kernel at or above `5.18.0` |
| N4 ignored sysfs test | S6-06 | One test ran and passed |

### Still unknown after this plan

Every row stays `unknown` until a card or run records it. A Step 5 pass, hosted CI,
TCG proofs and a guest trace give no installed-hardware credit. Record the outcome
of each card with the
[redacted template](sentinel-test-vm-readiness.md#redacted-preflight-evidence-template).
