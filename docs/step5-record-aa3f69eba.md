# Step 5 record for `aa3f69eba`

Prepared on 2026-12-24 for the [Step 5 checklist](linux-test-step5-checklist.md) and
[Step 6 runbook section 1.1](sentinel-step6-runbook.md#11-entry-gate-step-5-pass-on-one-frozen-commit).

## Verdict

**PASS, prepared for the coordinator's signature; signed when the coordinator merges this
record after an independent review.**

**Limits of this verdict:**

- Guest memory pressure was not measured in the trace. Only the absence of out-of-memory
  text was checked.
- Proof 3 built its own binaries. It did not test the shipped files.
- `arxd` is not byte-reproducible. Another build of the same commit has another digest.
- Nothing ran on the installed host or with real VMs. Every installed Linux, KVM, Sentinel,
  LH-07 and LH-08 path is **unverified on real hardware**.
- The host stage does not exist yet, so `arxcovo-b1` was not compared with it. That check
  moves to Step 6, see [Conditions for Step 6](#conditions-for-step-6).
- **The first start of this `arxd` changes the service database for good.** After it, the
  legacy release cannot open its database again, even with TEST closed. No backup is planned
  and the owner has not decided. See [One-way database changes](#one-way-database-changes).
- Some acceptance rows were executed only in part. See [Open gaps](#open-gaps).
- Step 5 authorizes no card and no root step. TEST stays closed.

Prepared by: Claude `claude-opus-5-6`, a delegate that built none of the reviewed code.

Signed by: coordinator, on merge.

### Conditions for Step 6

1. **B1 matches the host stage. Mandatory before the stage installer card, `S6-10`, may
   run.** The stage's `assets.b1_attestor.verity_sha256` must equal the `arxcovo-b1` fs-verity
   digest [below](#files-to-install). The earlier card `S6-04` installs B1 and compares its
   measured fs-verity with the pinned digest, but no host stage exists then. The draft cards of
   2026-12-24 check only the SHA-256 against the stage (taken over). `arxd` compares the
   fs-verity value at launch and refuses a mismatch
   (`S/service/linux_test_installed/launch.rs:373`), but that is after the install.
2. **The `hidepid` and `ProtectProc` check covers all four rendered quota observer units**,
   not only `arxd.service`: admission and bound, each for the VM scope and the probe scope. See
   [Quota observers](#quota-observers-and-hidden-proc).
3. **The bound observer has never run as a unit.** Its first run is the first real VM create.
   Treat its result as `unknown` until then.
4. **Database decision before the first start of this `arxd`.** Either the owner accepts losing
   the simple return to the legacy release, or a database backup is planned and made before
   that start. See [One-way database changes](#one-way-database-changes).

### Two rows that were open

The first version of this record had the verdict `unknown` because of these two rows.

| Row | Why it was open | How it was closed |
| --- | --- | --- |
| **O1.** `arxcovo-b1` fs-verity digest equals the stage value ([runbook 1.1](sentinel-step6-runbook.md#11-entry-gate-step-5-pass-on-one-frozen-commit)) | The digest had one source and was not compared with a stage. | `pass` for the digest only. The equality with the host stage is **not** shown here. It is condition 1 above. |
| **O2.** Path A for every root step ([checklist section 4](linux-test-step5-checklist.md#privacy-and-path-a-hygiene)) | The row demanded one card per root step. The owner-approved amendments of 2026-12-21 had changed that rule. | `pass`. The checklist row now follows ADR 0088 and ADR 0093 as they stand when a step runs. |

## How to read this record

- `pass`, `refuse` and `unknown` are the only results. Only `pass` satisfies a row.
- **Checked** means the preparer read the source, log or file, or ran the command.
- **Taken over** means someone else checked it and the preparer did not repeat it.
- Line numbers are at the frozen commit. `S` stands for `crates/arxd/src`.
- Test names were matched to `PASS` lines in the Ubuntu job log of the frozen commit.

## Sign-off table

| Field | Value |
| --- | --- |
| Reviewed commit | `aa3f69ebaa19139bed0c127d379b6861a4f2d732`, `crates` tree `a2dadf8efd3072f38a513b4f8ef1b8dcd3d0b136` |
| Pre-entry matrix all `Done` at that commit | `pass`, see [below](#pre-entry-matrix) |
| Product/code review | `pass`. Claude `claude-opus-5-6`: PASS, no blockers, on `0f888f5c9` (same `crates` tree). Verdict read by the preparer. No public link; the reviews are recorded in [PROGRESS](PROGRESS.md), Batch 85. |
| Security review, different family | `pass`. Gemini `gemini-4-neon`: PASS, no blockers, same tree. The code came from Claude and Codex builders. Verdict read by the preparer. No public link. |
| Difference from the reviewed tree | `pass`. After `0f888f5c9`, [#1118](https://github.com/Dytschgo/arxcovo/pull/1118) changed only Proof 2 pins and their tests, and [#1119](https://github.com/Dytschgo/arxcovo/pull/1119) only this checklist and ADR 0101. |
| Hosted checks, required | `pass`. [Main CI 51494657394](https://github.com/Dytschgo/arxcovo/actions/runs/51494657394): `verify (ubuntu-latest)` and `verify (windows-latest)` succeeded. |
| `agent-review` | `pass`, on [#1119](https://github.com/Dytschgo/arxcovo/pull/1119#issuecomment-8016976587). The status is on the PR head `71b79f9a3`, carried from the reviewed head `c7bfe6d78`. `71b79f9a3` has the same full tree as the frozen commit, which carries no status of its own. `c7bfe6d78` is older and lacks #1118. |
| Advisory macOS | **No result.** [Run 51494657391](https://github.com/Dytschgo/arxcovo/actions/runs/51494657391) failed because its `rust` and `ui` jobs were cancelled. It is not a required check. |
| Executed and skipped Linux tests | **4,944 run, 4,944 passed, 48 skipped** ([job 159138571835](https://github.com/Dytschgo/arxcovo/actions/runs/51494657394/job/159138571835)). Two of the passing tests skipped part of their work, see [Open gaps](#open-gaps). |
| Linux authority-fence probes | `pass`. 22 tests, none skipped, including four compiler probes and the caller census ([job 159138572301](https://github.com/Dytschgo/arxcovo/actions/runs/51494657394/job/159138572301)) |
| Static SQLite (Proof 1) | `pass`, [51496547274](https://github.com/Dytschgo/arxcovo/actions/runs/51496547274) |
| Paired NSS (Proof 2) | `pass`, [51496539028](https://github.com/Dytschgo/arxcovo/actions/runs/51496539028), 661 s of 780 s |
| ELF entry (Proof 3) | `pass`, [51496542806](https://github.com/Dytschgo/arxcovo/actions/runs/51496542806), **on its own binaries** |
| `verify_entry` on the shipping files | `pass` for `arxd` (3 role gates) and `arxcovo-b1` (1 role gate), [release run 51496551620](https://github.com/Dytschgo/arxcovo/actions/runs/51496551620). The digests are in the next section. |
| Frozen-set diff | `pass`. Every changed hunk maps to an exception, see [below](#frozen-set-diff). |
| A1 | **Fixed** in [#1101](https://github.com/Dytschgo/arxcovo/pull/1101) |
| A2 | **Fixed** in #1101 |
| B1 (fix 8) | **Fixed** in #1101 |
| Guest trace | PASS, **taken over**, see [below](#guest-trace) |
| Other unresolved risks | See [below](#unresolved-risks) |
| Open gaps | See [below](#open-gaps) |
| Step 5 verdict | PASS, prepared for the coordinator's signature. Signed on merge, with the [limits](#verdict) and [conditions](#conditions-for-step-6) above. |

## Files to install

All SHA-256 values were computed by the preparer from the release files and match the log of
[release run 51496551620](https://github.com/Dytschgo/arxcovo/actions/runs/51496551620).

| Item | Value |
| --- | --- |
| `arxd` (43,150,576 bytes) | `db6b2c54b5e3dec29e187915fabd08c6ca274514017174d88580721dfaa55fd5` |
| `arxcovo-b1` (755,352 bytes) | `10fb26f7188f751de6365ba16c31e73bac0abf2cd35213c1de292455e2253bf9` |
| `arx-lookup` (1,034,832 bytes) | `11edd60ea89f8bb97f820b89f4ee418f48ef72979aca634e66a43e3145d28c8f` |
| `release.sha256` (225 bytes) | `1b457566cc1139b9d0a6f8ff9e65c87db5d550e86aacb212466ccaad83f99d29` |
| Launch closure v3 | `577e453317342d78ae717e160889e1777be937974cc13ff4fac9d477e5e6de05` |
| `arxcovo-b1` fs-verity (SHA-256, 4,096-byte blocks, no salt) | `60f09477218d6183aa34c4da8179d2fc14044845ed8ea7c6fb53ebfa65ac198f` |

- **Closure.** Recomputed from the two images. The script also reproduces the reference
  value in the [stage manifest](../packaging/linux/test-private/stage-manifest.md).
- **fs-verity.** The preparer had no `fsverity` tool. The value comes from a script that
  matched the published xfstests `generic/575` values for files of 0, 4,096 and 65,536 bytes.
  - Second source, **taken over**: on a Linux host the independent trace reviewer got the same
    value from `fsverity digest` and from a separate Merkle computation.
  - Trace stage, **taken over**: an indirect match. That stage field is filled by measuring
    the installed B1, and the log of the positive run shows this value. The stage JSON was not
    kept, only its digest.
  - Host stage: it is made during Step 6 and was not compared.
- **Which bytes were tested.** Main CI built `arxcovo-b1` separately and got the identical
  digest. So the 27 privileged transition cases and 6 smoke vectors in that job ran on the
  shipped `arxcovo-b1` bytes. No hosted proof started the shipped `arxd`; `verify_entry` only
  read it.

## Proof history

- **Proof 3 used its own build:** `arxd` `c4941593cdb45d379165072d1a257748412a9668fa8aad17dcc7e70644ccc62f`,
  `arxcovo-b1` `be4cb5b4463d2b3e8a6b6235662b76541ad9737a548811600eee2ab71a58ce0d`,
  `arx-lookup` `1f459fd0e37ba80ca71f781ce0d9ef480627d0630bfb7c60a8fc7456a958b21f`. Proof 1
  also built its own `arxd`.
- Proofs 2 and 3 ran under software emulation without KVM.
- **The first freeze candidate, `8fc493d1c`, failed and stays on record.** Proof 2
  [51489524614](https://github.com/Dytschgo/arxcovo/actions/runs/51489524614) failed with
  `B transport deadline`. Its rerun
  [51491724350](https://github.com/Dytschgo/arxcovo/actions/runs/51491724350) was refused at
  admission, because one commit may be dispatched only once. The preparer confirmed both
  failures; the reasons are taken over from PROGRESS.

## Owner confirmation of frozen-file changes

On 2026-12-24 Dylan accepted three points, **after the fact**. All three changes were already
merged and in this build.

1. **[#1047](https://github.com/Dytschgo/arxcovo/pull/1047), `provisioning.rs`.** Dylan had
   approved the storage fix on 2026-12-17, but was not told then that the file was frozen.
2. **#1047, where the mount table comes from.** `arxd` and the quota observer read P0's mount
   table from the kernel. The approved option text had P0 supply it. This adds no new rights.
3. **[#1032](https://github.com/Dytschgo/arxcovo/pull/1032), `native/installed.rs` and its test
   file.** The babysitter had approved this change. Dylan had not.

The confirmation covers nothing else. It installs nothing and permits no admin step.

### Frozen-set diff

Run at the frozen commit with the checklist's command against
`1f1289745be9060d2bfbfe4ccf9d79963344b4ab`: 5 files, +218/−29. Line numbers are in the base.

| File | Hunks | Covered by |
| --- | --- | --- |
| `owner_custody/native.rs` | 148, 151, 153, 160 | ADR 0101 row `InstalledIssuer::child` |
| `native/installed.rs` | 62; 80, 83; 89, 100, 102, 109 | Rows `Channel`, `connect` and `exchange` |
| `native/installed.rs` | 208; after 294 | #1032, point 3 |
| `native/installed/tests.rs` | after 232 (58 lines) | #1032, point 3 |
| `native/scope.rs` | 78; 87; 96; 103, 125, 135, 143; 175, 181, 192, 211 | The five `scope.rs` rows |
| `provisioning.rs` | 34; after 91 | Step 3e exception, approved 2026-12-12 |
| `provisioning.rs` | 82–87; 109–113; 390; Step 3e's `mountinfo()` removed | #1047, points 1 and 2 |

**No changed frozen file or hunk falls outside these rows.** The other frozen files are
unchanged. The stop-rule lines, `native/installed.rs` 239–269 and `provisioning.rs` base lines
354–366, have no hunk.

## Pre-entry matrix

| Gate | Result | Evidence at the frozen commit |
| --- | --- | --- |
| Proofs 1, 2 and 3 | `pass` | Runs above. Hosted evidence only. |
| D2-1, D2-2 | `pass` | `packaging/linux/50-arxcovo-standard-rights.conf` sets exactly the four capabilities of `0x1c1`. `packaging/linux/arxd.service` passes `--unit-abi=d2-2`. `S/service/unix/bootstrap.rs:31` keeps `0xc1` for ordinary threads. The artifact test ran 12 tests: 9 passed, 3 skipped. |
| D2-3 | `pass` | Its seven items were re-run or re-reviewed here: the three proofs, `verify_entry`, seccomp and securebits tests, entry vectors, B1 refusals and both reviews. |
| Step 3c-1 | `pass` | A1, A2 and B1 are fixed, see below. |
| Step 3c-2 (B2) | `pass` | Caller census and compiler probes passed. Recorded cross-family security review: [#998](https://github.com/Dytschgo/arxcovo/pull/998#issuecomment-7731850427), PASS. |
| Step 3c-3 and V24 | `pass` | Migration, Tx 1, Tx 2 and reopen tests passed, see [ADR 0100 coverage](#adr-0100-steps). |
| Step 3d | `pass` | [#1007](https://github.com/Dytschgo/arxcovo/pull/1007) and [#1012](https://github.com/Dytschgo/arxcovo/pull/1012) together reopen restart media through authenticated custody. `released_clone_reopens_through_the_queue_without_holding_sqlite` and `restart_media::reopen_checks_the_complete_layout_and_never_follows_a_substituted_leaf` passed. |
| Step 3e | `pass` | Allocator, quota and trim tests passed. The launch and publication gate is closed in code, see the next table. |
| Step 4 operator documents | `pass`, with a note | [ADR 0099](adr/0099-installing-owner-linux-test-custody.md) is Accepted and the 21 collector tests passed. Two dated statements in the documents are out of date, see [Unresolved risks](#unresolved-risks). |

The checklist's only open code gate was built in
[#1015](https://github.com/Dytschgo/arxcovo/pull/1015) and
[#1016](https://github.com/Dytschgo/arxcovo/pull/1016):

| Item | Result | Evidence |
| --- | --- | --- |
| `require_actor_launch` | `pass` | `S/service/unix/bootstrap.rs:463` now requires a real launch slot. Called at `launch.rs:1129` and `native/compose.rs:590` and `:611`. |
| `registered_pair` | `pass` | `native/compose.rs:585` registers and re-checks a live pair. `stage_launch_tuple_is_never_a_registered_pair` passed. |
| `join_issuer_ready` | `pass` | `peer.rs:742`, called at `actor.rs:641`. 26 issuer-ready tests passed. |
| `PUBLICATION_CLOSED` | `pass` | `native/compose.rs:331` opens publication only after `shipping_record::verify_installed` succeeds. |
| Shipping record verifier | `pass` | `shipping_record.rs:101-171`. Four tests passed. They refuse a missing record, a wrong value in each of the eight pinned fields, and a CI fixture record. |

The files in this table without a path are under `S/service/linux_test_installed`.

## A1, A2 and B1

The checklist describes older code and older test names. #1101 changed the behaviour. The
preparer read the current code and tests.

| Item | Disposition | What the code does now | Test that ran and passed |
| --- | --- | --- | --- |
| A1 | Fixed | A clock failure hides the public release at once, even when a lock is busy (`release.rs:614`). Shutdown then writes the withdrawal (`release.rs:634`, `runtime/drain.rs:248`). | `fix8_a1_contended_clock_withdrawal_is_persisted_at_shutdown`, both lock cases |
| A2 | Fixed | The observer retries the failed write a limited number of times (`release.rs:437`, `:1003`). Nothing is restored before the write succeeds. | `fix8_a2_observer_retries_failed_witness_inverse_write` |
| B1 | Fixed | A poisoned lock hides the public release and fences custody (`release.rs:1008-1021`). | `fix8_b1_poison_withdraws_visibility_and_fences_dispatch`, both lock cases |

- **No commit after closure:** `pass`. The three
  `revoke_priority::withdrawal` tests, `clock_failure_waits_for_admitted_checkpoint_before_closing_release`
  and the five `step3c1_*` tests passed.
- **Startup reconciliation:** `pass`. `reconcile_startup_inverse` (`release.rs:1113`) turns a
  leftover `active` row into an obligation. The A1 and B1 tests reopen the store and require
  drain, restoration and readback first.
- **Not covered by a test:** failed writes on the activate-rollback and revoke paths, and
  running out of retries. ROADMAP lists both.

## Section 4 audit

| Row | Result | Evidence |
| --- | --- | --- |
| Authority-fence suite, Linux | `pass` | 22 tests, none skipped |
| Windows compile-fail gate | `pass` | [Job 159138571695](https://github.com/Dytschgo/arxcovo/actions/runs/51494657394/job/159138571695): `check.py` ran 1 compile and 9 compile-fail cases |
| 3c-2 probes and masked census | `pass` | Same Linux suite |
| Frozen-set diff | `pass` | Above |
| Reviews of B2 and 3c-1 | `pass`, taken over | B2: [#998](https://github.com/Dytschgo/arxcovo/pull/998). 3c-1: [#873](https://github.com/Dytschgo/arxcovo/pull/873) merged with A1, A2 and B1 accepted by the owner. #1101 fixed them and passed two reviews. |
| `verify_entry` on shipping bytes | `pass` | Release run. The preparer read the log and did not repeat the check. |
| Source review of what the tool cannot prove | `pass`, taken over | [#964](https://github.com/Dytschgo/arxcovo/pull/964#issuecomment-7684794216), PASS. Checked: since the D2-3 commit `a4cc2b8ca`, `crates/arx-entry` only moved fixed strings into named constants with the same values. |
| Entry-verifier tests | `pass` | 121 tests and 15 compiled-ELF tests |
| Proof 3 vectors and six lifecycle cases | `pass` | Proof 3, on its own build |
| Static SQLite checks | `pass` | Proof 1, on its own build |
| No external loader; one release pin | `pass` | Release run. `interrupted_upgrade_and_rollback_use_production_service_entry` and `a_mismatched_release_refuses_before_any_thread_receipt_or_runtime` passed. |
| `0x1c1` and `0xc1` masks, mixed pairs refuse | `pass` | `the_installed_standard_bound_is_the_ordinary_set_plus_setpcap`, `closed_service_refuses_permitted_setpcap_and_other_bounds`, `matching_tag_still_checks_live_bound_inventory_and_final_census` |
| E8 and P8 dropped | `pass` | `main_preparation_removes_p8_and_rechecks_both_words_before_clone`, `only_the_eligible_main_status_may_show_p8_and_never_e8` |
| NNP, securebits, seccomp | `pass` | 12 seccomp filter tests, four bootstrap seccomp tests and the hosted filter test. Its user-namespace part was skipped. |
| B1 to five zero sets, exact groups | `pass` | 27 privileged cases on the shipped `arxcovo-b1` bytes, plus role credential tests |
| `ARXENRL1` `0440`, exact ACL, replacement detected | `pass` | `distinct_enrolled_uid_has_exact_kernel_acls_with_packaged_umask`, `exact_acl_and_atomic_publication_distinguish_equal_bytes`, `a_substituted_or_symlinked_record_name_is_refused` |
| `service/` `0710`, `actor.sock` `0620` | `pass` | Same ACL test, on a real file system with a different UID in the ACL |
| `registration/` `0700`, `launch.sock` `0600` | `pass` | `S/service/linux_test_installed/filesystem.rs:573` and `:588`; `registration_listener_is_root_only_seqpacket_and_never_reclaims_a_leaf` |
| No descriptor store, only `{0, 1, 2}` | `pass` | The entry code reads the loaded unit and refuses a nonzero value (`crates/arx-entry/src/ground.rs:817`). `descriptor_store_must_be_disabled` and `inherited_descriptors_refuse` passed. |
| V23 and V24 | `pass` | `v23_upgrades_v22_and_reopens_with_existing_writer_history`, `v24_migrates_existing_v23_grants_and_retains_start_outcomes_across_reopen` |
| Missing producers refuse | `pass` | `S/vm/linux_storage/native/installed/custody.rs:116`; `storage_without_stock_producers_refuses_without_searching_the_workspace`. That this happens before any listener exists was read in source, not tested. |
| Quota view limited to the pinned read-only view | `pass` | `writer_allows_only_the_pinned_read_only_quota_view`, `quota_view_must_be_a_separate_read_only_ext4_mount_before_any_readback` |
| Btrfs `exclusive_operation` | `pass` | Eight allocator tests and `balance_even_when_paused_and_absent_or_torn_observations_refuse`. The real bind-mount case did not run. |
| Ext4 group quota | `pass` | Three stock quota tests and four record tests |
| Trim exclusion | `pass` | 70 trim tests |
| No-delete fence, one discharge | `pass` | Two `foreground_delete_fence_*` tests; `v24_lost_removal_and_terminal_replies_do_not_repeat_unlink_or_discharge` |
| Privacy | `pass` | Checked: a pattern scan of the frozen tree for private keys, access tokens and shared-range addresses found only test values. The security review covers the rest. |
| Publishing off | `pass` | `S/service/linux_test_vm_enrollment.rs:112`; `enrollment_requires_standalone_and_forbids_publishing` |
| Path A for every root step | `pass` | The row as reworded on 2026-12-24. Step 5 authorizes no root step and no card. Checked: both amendments of 2026-12-21 are marked as accepted by the owner. |
| Offline collector tests | `pass` | 21 tests |
| ADR 0101 acceptance rows | `pass` | Mapped [below](#adr-0101-acceptance-rows). Several rows ran only in part; the rest is deferred. |
| CI storage fixture absent from shipping bytes | `pass` | Test-only marker strings and the CI fixture domain are absent from both release files. Fixture records refuse. |
| ADR 0100 steps and 3c-3 checks | `pass` | Mapped [below](#adr-0100-steps) to a named test or an open gap. Many are only partly covered. |
| `verify` jobs, `agent-review`, macOS link | `pass` | Sign-off table. The macOS run is linked and has no result. |

Two limits of these tests:

- The ACL and socket tests run as the test user. Ownership by `root:root` was read in source.
- The upgrade and rollback test calls the production service entry, but models the installed
  files and the unit in one process. No systemd is involved.

## Quota observers and hidden `/proc`

**Question.** Could `hidepid` or `ProtectProc=` stop the quota observers from reading P0's
mount table?

- **What the units set.** No packaged unit sets `ProtectProc=`, `ProcSubset=` or a `/proc`
  mount option. One template,
  [`arxcovo-linux-test-quota-observer.service`](../packaging/linux/arxcovo-linux-test-quota-observer.service),
  renders four units: the admission and the bound observer, each for the VM scope and the
  probe scope (`stage/install/units.rs:43-62`).
- **What an observer needs.** Its own `/proc/self/status` and `/proc/thread-self/status`, and
  `/proc/<P0 pid>/mountinfo` (`custody/helper/stock.rs:70-75`,
  `provisioning/mounts/source.rs:24-58`). It opens no `exe`, `environ` or `ns` entry of P0.
- **With default `/proc` settings it works, by source.** A stricter setting makes the observer
  refuse. It fails closed.
- **Admission observer.** It must read this file before P3. The trace reached P3, so the read
  worked in the trace guest. This is a conclusion from the taken-over trace result.
- **Bound observer: `unknown` at run time.** It starts only when a VM is created, after P3. No
  trace or CI run has started it as a unit.
- **Installed host: `unknown`.** The S6-07 pre-check settles `hidepid`. It reads `ProtectProc`
  only for `arxd.service`. **It must also require `ProtectProc=default` for all four rendered
  observer units.** The first real create settles the bound observer.

This is not a checklist row. It is handed to Step 6 as conditions 2 and 3.

## Guest trace

**Taken over from the coordinator. The preparer did not check it.** The second attempt on
2026-12-24 passed. Each run was started once, in 27 min 46 s on a quiet host. The traced files
were reported to be byte for byte the release files above.

| Item | Value |
| --- | --- |
| Events | 1,025,120 of the unchanged `EVENT_LIMIT` 1,048,576 |
| Positive bundle | `1a4ed2a8966f51242fd619753ab9a62a8e9905ff46dc24776ec5ff094bdecf6b` |
| Manifest | `460541db150ec5191a84d477c41c7fe1f09adab5185a947310eda6c77aa744b7` |
| Evidence index | `16f595ecb14282a31d6f633ca014b491ec1c235f715f8c0db993b7c243748a5d` |
| Wrong record (`N-record`) | Refused, as required |
| Eight negatives | Rejected for the intended reasons |
| Independent evidence review, Claude `claude-opus-5-6` | PASS, no blockers, `7c3180904d10f1eea79e73f75f99ed1eb4eaf47ae1b7c0bf8b3168c53f3d90ee` |

**Limits:**

- Guest memory pressure was not measured, although decision M2 names it as an abort reason.
- In `N-cred-4` the kernel refused the ambient raise. The checker rejected the attempt, not an
  actual raise.
- The raw streams are deleted by design. Stream-level checks rest on the pinned observer.
- The storage start left at most 0.86 s of its 5 s deadline under tracing.
- The first attempt was refused. Unrelated work was overloading the host. That is the likely
  cause, not a proven one.
- The draft shipping record
  (`d96ca59b37a4f0c604a407dba0dc361e570456ca2837e858283d1199ab11f76c`) is private and not
  installed.

## Acceptance coverage

"Deferred" means: **deferred to Linux hardware qualification, unverified on real hardware**.
The preparer read the body of every test named in the two tables below. Where a test covers
only part of a row, the table says so. "Not found" means: the preparer searched the executed
tests by name and source and found none. Some of these parts could run in hosted CI, but no
such test exists.

### ADR 0101 acceptance rows

| Row | Executed in CI | Deferred |
| --- | --- | --- |
| Hosted boundary before Step 3e | Missing-producer refusal and in-process P1 to P3 tests | The Arch guest and its two builds, including the order "refuse before any listener" |
| Continuity and local writes | `hosted_original_pidfd_binds_both_held_execs_and_go_is_single_use`, `binding_errors_replay_and_wrong_credentials_close_the_stage`, queued grant replies, 20 gate tests | Birth in a real delegated cgroup, a fresh B2 observation after the child exec, the repeat with a lost monitor |
| D2-2 entry proof | Proof 3 vectors, 117 `arx-entry` tests | Arch row on a real host |
| D2-2 lifecycle | Six lifecycle cases in Proof 3 (Ubuntu row) | Full Arch lifecycle |
| Ordinary bootstrap | `ordinary_work_waits_for_drop_and_explicit_main_thread_release`, `failed_credential_readback_runs_no_ordinary_work` | Installed start |
| Launch eligibility | 7 eligibility and 10 controller tests | Installed launch |
| Credential history | Refusals in the trace checker's 182 tests | Trace: taken over, above |
| Shipping history before deployment | Four record tests | Record not installed. Sentinel is Step 6. |
| M1 stage and role ID | 22 stage tests, including mixed and legacy versions | Installed stage |
| Cold start and successor | **Parts only.** `cold_open_and_restart_preserve_p0_until_the_service_sampler_matures` tests one function with scripted readings. `a_restarted_service_refuses_the_old_actor` replays an old actor's hello. | The whole journey with generated units: crash, restart, restage, successor |
| Actor readiness | 26 issuer-ready tests, `a_paused_actor_retires_at_the_bounded_cutoff` | Installed actor |
| Listener ownership | Clean stop, crash before record 9 and foreign-leaf tests in `filesystem.rs` | PID 1 restart and reboot |
| B1 launcher and final entry | 27 privileged cases, 39 refusal-harness tests | Real M1 boundary |
| S1 predicates | Mask, roster, mixed-pair and interrupted-upgrade tests | Installed upgrade |
| Four namespaces | **Parts only, on fixture values.** `the_expected_scope_maps_every_record_field` checks the field mapping. `any_moved_live_role_or_crossed_identity_refuses_the_observation` changes only the cgroup namespace, and `stale_invocation_owner_shell_and_missing_fences_refuse_scope` only the PID namespace. | Four real equal pairs, a substitute for each namespace (user and mount: not found), a sibling in the right leaf |
| Queued authority reply | **Grant reply only:** `a_reply_queued_across_a_revocation_is_refused_with_both_peers_live`, `a_reply_queued_or_fragmented_past_the_cutoff_is_refused` | The same cuts for a child reply (not found), the installed child producer |
| Production child, revocation | **Does not meet the row.** `validity_lost_between_bind_and_return_rejects_the_completed_proof` tests only the guard object, without a child observation. | The whole row: both cuts through `InstalledIssuer::child` on real KVM |
| Revocation at the local effect | `a_registered_go_needs_the_operation_and_a_withdrawal_at_the_cut_sends_nothing`, `withdrawal_at_status_or_each_cont_poll_is_refused_or_quarantined_never_resent`. Loss of the supervisor is modelled as a failed census. | Real QEMU, a really killed supervisor |
| Exec and namespace continuity | Seccomp and exec-monitor unit tests: filter decisions and monitor state | Live perf and user-namespace parts were skipped. The actor's own child and a fresh witness after it. |
| Enrollment access, ACL shape, substitution | ACL, publication and record tests | Real second login. A failed file or parent sync while the record is published: not found. |
| Socket permissions | ACL, foreign-inode and handoff tests | Real second login |
| Process and unit substitution | Wrong-peer, registration and unit-substitution tests | Real unit replacement |
| Interrupted authentication and fences | Loss, stop and epoch tests; census and compiler probes | Installed interruption |

### ADR 0100 steps

These tests use scripted storage helpers, a scripted manager or seeded rows. No test uses the
real units. "**Partly open**" rows are repeated under [Open gaps](#open-gaps).

| Step or check | Executed tests |
| --- | --- |
| 3c-1 | `probe_to_vm_turnover_and_same_boot_restart_keep_the_exact_held_assignment`, `prior_boot_matrix_drains_each_recovery_before_advancing_to_normal_p1`, `gated_acquire_preserves_epoch_for_every_open_phase_including_quarantine`, `guarded_commit_completes_while_the_authenticated_helper_awaits_its_effect` |
| 3c-2 | `accepted::accepted_peer_and_ledger`: a missing or wrong P1 epoch refuses before a ledger exists. `startup_pre_recovery_rejects_missing_or_mismatched_storage_epoch` tests something else, the stored boot epoch at recovery. |
| 3c-3 | `tx1_rejects_epoch_lease_scope_capacity_and_late_revocation_without_rows`, `tx2_refuses_stale_authority_changed_checkpoints_and_unsealed_evidence`, `unlocked_setup_or_stage_failure_preserves_the_charge_and_confirmed_prefix` |
| 3d | `every_record_and_media_role_round_trips_before_and_after_reservation`, `wrong_count_discards_every_right_before_interpreting_a_reply`, `frames_carry_at_most_their_attached_descriptors_and_never_unseen_ones` |
| 3e | Allocator, quota, observer and trim tests. **Partly open:** they test the modules. The step asks for the production entry points. |
| Normal entry | `live_qualification_creates_one_private_claim_then_reacquires_and_settles_it`. **Partly open:** it calls the custody function directly. The authenticated entry is tested apart, with scripted effects (`staged_qualify_opens_once_and_leaves_dispatch_closed`). No test joins both and yields both LH receipts. |
| Crash cuts | `a_qualify_that_dies_after_reservation_can_never_replay_its_preparation` (release spend), `v24_reservation_and_cancellation_survive_commit_cuts_and_lost_replies`, `v24_live_plan_and_publication_cuts_never_repeat_probe_dispatch`, `v24_lost_removal_and_terminal_replies_do_not_repeat_unlink_or_discharge`, `qualification_publication_is_durably_fail_closed_and_always_turns_over` |
| Terminal write interrupted | `settled_qualification_keeps_joined_evidence_through_pruning_and_reopen` |
| P1 cleanup on reopen | `v24_reopens_each_cleanup_cut_with_the_same_owner_and_a_fresh_sweep`, `v24_preplan_cancels_once_without_storage_even_after_lost_baseline_reply`, `reopened_private_flat_claims_use_only_the_recovery_verb_before_normal_bootstrap`. **Partly open:** the turnover cuts between the epoch commit and a lost bind reply, with the new helper alive or gone, were not found. |
| Start submission, sent but unanswered | `pending_start_refuses_resubmission_and_cancellation_on_the_same_boot`, `v24_pre_spawn_refusals_preserve_the_last_helper_for_the_next_sweep`, `start_submitter_keeps_the_manifest_lock_across_exec`. **Partly open:** they test the ledger rows and the lock. A killed responder, and late, queued or cancelled jobs after a lost reply, were not found. |
| Resolved start, unit drainage | `failed_writer_needs_the_exact_drained_readback_and_authenticated_invocation`, `only_a_drained_inactive_or_failed_unit_is_settled`, `a_unit_that_did_not_end_is_stopped_once_and_read_back`. **Partly open:** they test the decision on scripted readbacks, not a real unit, cgroup or the cleanup that follows. |
| P1 refusals and reopening | `v24_refused_writer_pin_rolls_back_its_epoch_and_grant_across_reopen`, `cleanup_owner_check_refuses_every_missing_or_changed_owner_field`, `reopened_private_flat_claims_use_only_the_recovery_verb_before_normal_bootstrap`. **Partly open:** a bare fence flag, an incomplete resource reconciliation and a reopen on another boot after the first plan were not found for this private claim. |
| Cleanup lease, ordinary verbs and stale authority | `cleanup_lease_refuses_ordinary_verbs_and_stale_authority_in_worker_loop`: all nine ordinary effects and five changed authorities. **Partly open:** a wrong epoch and an expired lease in that loop, the changed authority at activation, and the repeat at confirmation were not found. |
| Admission authority | `qualification_capability_expires_with_either_clock_and_cannot_reload_a_spend`, `stage_rejects_mixed_host_pins`. **Partly open:** no single test was found that varies every listed value one at a time. |
| Admission lock order | **Partly open.** `real_grant_acquisition_holds_admission_and_leaves_store_available_to_both_peer_steps` covers the P1 grant: both peer steps run outside a store transaction. `qualification_waits_for_held_public_commit` covers the final qualification commit against a create, in both orders. **No executed test covers the required case:** the reservation path waits for `VmStore` while the release database lock is taken independently. By source reading the order is obeyed, see below. |
| Isolation | `qualification_charge_is_private_and_preplan_rows_survive_reopen`. **Partly open:** no test was found that checks every excluded consumer by name. |
| Scope reuse | `historical_scope_and_both_independent_aliases_refuse_before_charge`. **Partly open:** the historical scope is a seeded row, not the result of a cleanup, and its receipt is not read again. |
| Prior-boot rows | `flat_recovery_requires_each_crash_rows_identity_intent_and_usage`, `pending_recovery_only_syncs_absence_and_settles_after_confirmation`, `preparing_and_prepared_keep_clone_progress_durable_across_lost_replies`, and the matrix test under 3c-1. **Partly open:** the case with unknown members was not found. |

**Lock order by source reading.** `qualify_probe` (`S/vm/linux_storage/native/installed/custody/session/qualification.rs:316-433`)
takes the release lock and drops it again before it waits for `VmStore`. The probe effect runs
outside any store transaction. The reservation then locks `VmStore` first and takes the release
lock only in the commit guard (`S/store/vm/connection.rs:473-485`,
`S/service/linux_test_installed/release/journal.rs:73-97`). So this is a missing test, not a
known fault.

## Open gaps

Compiled-only or skipped work does not count as executed.

- **48 skipped tests did not run.** The log does not name them.
- **Two passing Linux tests skipped a part**, because the runner denies it:
  `exec_monitor_hosted` skipped its live perf part (`errno=13`), and
  `supervisor_seccomp_hosted` skipped its user-namespace part (`errno=13`).
- **Marked `#[ignore]` in source, so compiled only in this job:** the real bind-mounted
  `exclusive_operation` leaf, guest birth in a delegated cgroup, and five paused-KVM tests that
  need a delegated cgroup and fs-verity.
- **ADR 0100, partly open:** admission lock order, admission authority, isolation, normal
  entry, P1 cleanup on reopen, start submission, resolved start, P1 refusals, cleanup lease,
  scope reuse, prior-boot rows and step 3e. The table above says what is missing in each.
- **Admission lock order:** no executed test lets the reservation path wait for `VmStore`
  while the release database lock is taken independently.
- **ADR 0101, parts without any test:** a queued or late child reply, a substituted user or
  mount namespace, and a failed sync while the enrollment record is published.
- `accepted_peer_and_ledger` ends early, and still passes, on a kernel without pidfd
  identities. The log does not show which branch ran. Other tests that need the same kernel
  feature passed in the same job, so the full branch very likely ran.
- The A1, A2 and B1 write failures that no test covers.
- Every "deferred" entry above, the bound observer as a unit, and `MIN_EXCLOP_KERNEL` on
  Sentinel.

## Unresolved risks

| Risk | Severity | Decision |
| --- | --- | --- |
| #1114 leaves some refused Starts locked. No forced clearance exists. | Known limit | Accepted by Dylan, 2026-12-23. See [ADR 0096](adr/0096-linux-test-storage-custody.md). |
| Three root-only faults in the Session 2 runner | P3 | Accepted by Dylan, 2026-12-22. See [ROADMAP](ROADMAP.md#known-issues--later-release). |
| Stopping the service during a Start quarantines that boot until the next service start. | Fails closed | Review note. Do not stop the service during a Start in Step 6. |
| Two one-way database changes. The legacy release cannot open its database after the first start of this `arxd`. | Rollback limit | **Open. The owner has not decided.** [Condition 4](#conditions-for-step-6), details [below](#one-way-database-changes). |
| A panic inside the release observer's worker is raised again at `runtime.rs:745` and makes the shutdown drain fail. | Fails closed | Review note, not fixed |
| `ProtectProc` is not checked for the four quota observer units. | Fails closed | [Condition 2](#conditions-for-step-6) |
| The storage start and the event limit had little margin in the trace. | May refuse a future trace | Open. No limit was changed. |
| Two dated statements in the operator documents are out of date: the publication gate is now built, and the resource provisioner is now in this repository (`custody/helper/provision/resources.rs:395-441`). | Documentation | Not corrected here: each is a longer paragraph, not a one-line fix. They are in `linux-test-operator-evidence.md:52-70` and `:79-95` and `sentinel-test-vm-readiness.md:398-420`. Correct them before Step 6 relies on them. |

### One-way database changes

| Database | Change | When | Who can no longer open it |
| --- | --- | --- | --- |
| `<state_dir>/activity.sqlite3` | Schema 5 to 6 (`S/store.rs:182`) | At the first ordinary start (`S/service/application.rs:274`), even with TEST closed | Every release that knows only schema 5 or lower. That includes the legacy release on the host (its schema is taken over from [PROGRESS](PROGRESS.md), Batch 85). |
| `<state_dir>/linux-test/vm/activity.sqlite3` | To schema 26 (`S/store/vm.rs:82`) | When the TEST runtime first opens (`S/service/linux_test_installed/runtime/open.rs:46-67`), not at an ordinary start with TEST closed | Every build before [#1114](https://github.com/Dytschgo/arxcovo/pull/1114). Those stop at schema 25. |

- There is no downgrade. The rows are carried over, but the older program refuses the file.
- Going back would need a copy of the database made before the first start, with the service
  stopped. Restoring it loses every row written since.
- The runbook plans no such backup. Its card `S6-03b` backs up only the legacy unit, drop-ins
  and binary, and it calls the legacy release's access to the later state "not established".

The Session 2 cards are outside this record. This record does not approve them.
