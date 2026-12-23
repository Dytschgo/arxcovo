# Ratchet scoreboard

`metrics/baseline.json` is a versioned snapshot keyed by metric ID. A measured
row includes a value, unit, direction, noise band in that unit, weight, source,
and source commit. An unmeasured row has a reason and null value, band, and
commit. Initial weights are equal. The four static metrics have zero bands
because they use fixed input and a pinned toolchain. The provisional timing
bands are 60 seconds for p50, 120 seconds for p90, and 30 minutes for weekly
red time.

## Collection rules

- **Main push CI wall time.** Query `ci.yml` runs on `main` via `gh api`,
  anchored to the main checkout's run. Use the latest 20 successful first
  attempts at or before the cutoff. Both percentiles share the run IDs
  recorded on the p50 row. Each duration
  is `updated_at − run_started_at` in seconds, the same wall-time fields the
  CI budget tool uses before queue credit. p50 and p90 use nearest rank
  (sort the sample and select rank `ceil(n × percentile)`).
  This includes any time spent waiting for the Ubuntu offline harness worker
  before the required gates finish.
- **Windows Rust job wall time.** Independently sample the latest 20
  completed main push first attempts with usable timestamps for both Windows
  Rust shards (or the single job on older runs). For runs with a shared
  Windows build, take the longest of the build-to-shard paths, the Windows
  checks job and, where present, the separate Windows authority fence job.
  The NTFS skip metric still uses only the nextest logs.
  Include cancelled and timed-out jobs at their elapsed
  wall time; `ci_windows_rust_job_cancels` reports their count in that sample.
  A job counts as started only with a valid job `started_at` and runner
  assignment, or a step with a valid `started_at`. Exclude runs with an unstarted
  worker on the Windows Rust path from both percentiles and the cancel count. List observations with unusable times
  in the p50 row details. If fewer than 20 usable observations remain, return
  all three Windows rows as unmeasured with the reason. p50 and
  p90 use nearest rank. These are scoreboard metrics only;
  the current fixed baseline has no rows for them, so they are not guarded yet.
  Add a guard after a baseline exists, either in the next ratchet base
  measurement or in a follow-up after enough main runs are collected.
- **Windows runnable NTFS tests omitted.** `windows_ci_tests_skipped` is the
  highest count of otherwise-runnable NTFS tests omitted on ReFS in the five
  latest completed main pushes at the cutoff. Use each push's latest completed
  attempt and the Windows Rust shards it ran or reused, summing their counts.
  A window with only NTFS jobs is unmeasured because it cannot confirm that
  ReFS runs the NTFS partition.
  Zero requires a readable ReFS job that completes both partitions and no
  positive ReFS counts left in the window.
  The collector requests a short-lived job log URL from GitHub and downloads
  at most 4 MiB from storage without forwarding the GitHub token. The two
  requests and body read share a 30-second deadline. The collector requires
  exactly one decimal `Content-Length` within the limit, rejects any
  `Transfer-Encoding`, and reads the declared length in bounded blocks.
  Fetch failures report the operation and
  HTTP status when available. The parser reads production output after the
  runner self-test. It accepts the
  legacy scratch filesystem line and the restored runner's line with a volume
  GUID. It validates the coverage line and the
  [#533 warning](https://github.com/Dytschgo/arxcovo/issues/533) against the
  NTFS partition size. Each executed partition needs a start and a completion
  summary matching its inventory. The GitHub runner's teardown line must
  follow them. Old logs without a production report supply no observation.
  Missing ReFS evidence or a failed log read or parse leaves the row unmeasured.
- **Windows Rust ignores.** Each worker counts distinct binary ID and test
  name pairs marked `ignored` in the full nextest JSON listing of the verified
  Windows build. The two workers report the same full inventory, so the
  collector records one per-run `rust_ignored` count in the skip sample details
  when both reports agree on the count and identity digest. The skip command
  prints the same count separately. Missing or inconsistent ignore evidence
  leaves the count unmeasured.
  Source annotations outside the Windows build and tests removed by platform
  `cfg` do not enter that inventory. A Windows `cfg_attr(..., ignore)` on a
  discovered test does. The TLS case
  `authenticated_sender_mismatch_and_assumed_founder_control` has complementary
  Windows and non-Windows ignore attributes, yielding one identity in the
  Windows ignore inventory. The ordinary Windows shards omit it.
  An ignored child such as `cluster::log_store::tests::crash_child` can be
  launched by a parent, and the separate Windows three-node diagnostic can
  select ignored cases explicitly. Use evidence from those invocations for
  execution credit. The ordinary Windows execution receipts cover the four
  runnable slices.
- **Main red time.** Sum minutes in the seven days ending at the cutoff.
  Use the highest-numbered completed main push workflow run observed at each
  point, including reruns of that run. A product failure starts or continues
  red time, and a success ends it. An attempt with a job cancelled before
  any steps ran is ignored when its other jobs show only cancellations,
  successes, skips, or the dependent `verify` gate failure. A separate
  failing step, timeout, or other failure still counts. Ignored run/attempt
  pairs are recorded on the red-time row. Pending and ignored attempts
  leave the previous result in effect. A late result for an older push
  cannot override a newer completed push. Use an eligible completed result
  before the window to seed its initial state. Collection fails when history
  cannot establish that state or supply the full wall-time sample.
- **Known issues.** Read top-level unordered list items under the exact
  `## Known issues / later release` heading in `docs/ROADMAP.md` until the
  next level-one or level-two heading. Nested list items, continuations, and
  fenced examples are ignored. An item beginning with the word `Fixed`
  after optional emphasis is closed. An open item declares `P1`, `P2`, or
  `P3` (optionally bracketed or emphasized) at the start of the item or
  immediately after its leading bold title. Later severity mentions are
  evidence text. Each open item contributes 10, 3, or 1 points respectively.
  Missing severity defaults to P3 and is counted in `details.defaulted`.
- **Rust source.** Use `cargo metadata --locked --no-deps --format-version 1`
  to locate workspace members and scan their Git-tracked `.rs` files.
  Count the tokens `unsafe {`, skipping Rust comments, whitespace and
  literals. `unsafe fn`, `unsafe impl` and `unsafe extern` declarations
  do not add a block. This lexical count also covers platform-gated source
  and blocks written in macros. Count files with strictly more than 2,000
  physical lines, including a last line without a newline.
- **Clippy.** Compile all workspace targets with the repository's pinned
  toolchain on `x86_64-pc-windows-msvc`. Obtain the pedantic lint IDs from
  `clippy-driver -W help` and count emitted warnings in that group from
  Cargo JSON. Deduplicate identical diagnostics at the same primary spans
  within a package, so a library warning repeated by its test target counts
  once. Platform-gated code follows the Windows configuration for this
  metric. Project allowances still apply.
- **Mutation score.** `collect_mutants.py` defines each measured scope: the
  mutated files and the tests that judge them. The first scope is
  `vm-policy`: `crates/arxd/src/vm/policy.rs` (the owner-PC resource fence:
  owner idle, CPU and RAM reserve, disk cap, free-space floor and lease
  bounds), judged by `cargo test -p arxd --test vm_policy`. The second is
  `public-egress`: `crates/arxd/src/vm/public_egress.rs` (the static VM
  egress fence: policy grammar and fingerprint, frozen deny tables, CIDR
  fencing, the per-flow matcher, route and uplink checks, per-VM mode
  binding, binary qualification, admission, and the Windows and shared
  policy and executable custody), judged by `cargo test -p arxd --test
  vm_public_egress --test vm_public_egress_policy`. The third is `vm-paths`:
  `crates/arxd/src/vm/paths.rs` (the VM path fence and artifact custody:
  drive-local path spelling, reserved device names, root containment and
  overlap, artifact role binding and writability, and size-and-SHA-256
  pins), judged by `cargo test -p arxd --test vm_paths --test vm_runtime`.
  It compiles the same on every platform, so it has no exclusions.

  A scope can instead be judged by its package's own unit tests, for
  `pub(crate)` code that only `cargo test --lib` reaches. Its `lib_tests`
  names one module path ending in `::` (for example `security::tests::`), and
  its `tests` list stays empty; a scope never has both. The sweep passes
  `--cargo-arg=--lib`, so both the Build and the Test phase compile and run
  only the library's unit-test binary. It also passes
  `--cargo-test-arg=<filter>`, which cargo-mutants 27.1.0 adds to the Test
  phase only, so each mutant runs just that module's tests. The summarizer
  accepts only exactly those phases (`cargo test --no-run --lib`, then
  `cargo test --lib <filter>`).

  A filter that matches no test still passes its baseline, and every mutant
  would then count as missed, so a library judge must prove from its
  baseline log (`mutants.out/log/baseline.log`) that its tests ran. The log
  must hold the scope's one Test command and exactly one libtest run. Its
  per-test lines must agree with the libtest totals, at least one test must
  pass, and every selected test name must start with the module path.
  libtest matches the filter as a substring, so a look-alike module such as
  `other::security::tests::` is refused, not counted. `run` checks this after
  the sweep and fails the shard. The workflow uploads each shard's log, and
  `summarize` takes a log path per shard (`--baseline-log`, in shard order).
  Each populated shard must supply that log and every baseline must run the
  same tests. The summary and the metric row record
  `lib_tests` and `lib_tests_passed`, and the reader refuses a library summary
  whose `lib_tests_passed` is below one. Scopes without `lib_tests` take no
  baseline log and keep their commands and summaries byte for byte. Their
  summaries may not carry either field, even as null. The plan job cannot
  check a filter, because it has no Rust toolchain and the tests may be
  compiled only for the sweep's Windows target.

  The fourth scope is `windows-security`: `crates/arxd/src/security.rs` (the
  owner-only file DACL check on Windows, which admits only the current user,
  SYSTEM and Administrators, treats deny ACEs as inert and refuses other ACE
  types, plus the DPAPI user-scope blob form and the bounded current-user
  unprotect), judged by `cargo test -p arxd --lib security::tests::`. Its
  `vm_acl` functions are `unsafe fn`, which cargo-mutants does not mutate.
  The `cluster-join-receipt` scope measures `crates/arxd/src/cluster/join_receipt.rs`
  with `cargo test -p arxd --lib cluster::join_receipt::tests::`. It covers
  bounded receipt decoding, founder and joiner origin rules, and binding to
  trusted history and the root certificate. All production items in this file
  are compiled on Windows, so the scope needs no platform exclusions.

  `compose-backup-custody` measures the owner retirement and managed
  namespace custody functions in `vm/compose_backup_owner.rs` and
  `vm/compose_backup.rs`, judged by `cargo test -p arxd --lib
  vm::compose_backup::`. The Windows scope includes the shared custody
  logic. Its `compose-backup-custody-unix` companion measures the Unix
  implementations on Linux, including descriptor-relative opens and the
  interrupted cleanup slot. Both scopes measure the host driver's ledger
  namespace binding, enrolled byte cap, and final capacity check before
  staging. Both scopes pin the source files because cargo-mutants uses the
  same labels for platform variants. The two delete-fence scopes cover agent
  dispatch. `snapshot-admission-fence` measures
  `crates/arxd/src/vm/controller/snapshots.rs` with `cargo test -p arxd --lib
  vm::controller::` across four Windows shards, covering snapshot delete-fence
  refusal of owned Compose backups, static publication quiesce, custody
  shutdown, active/offline and disk reservation gates, TEST-only native effect
  authority, and snapshot worker invariants. `vault-mcp-fence` measures
  `crates/arxd/src/vault/mcp.rs` with `cargo test -p arxd --lib vault::` across
  three Windows shards, covering vault MCP tool schemas, `list_activity` audit
  schema extension, dispatch routing, explicit null and unknown-field rejection,
  argument bounds, and structured reply framing. `vault-cursor-fence` measures
  `crates/arxd/src/vault/read.rs` with `cargo test -p arxd --lib vault::` across
  three Windows shards, covering bounded vault pagination (`1..=20`, default 20),
  owner-scoped script, version, and audit queries, row projection, and
  HMAC-authenticated, domain-separated, owner-bound, constant-time pagination
  cursors. `vault-files-fence` measures `crates/arxd/src/vault/files.rs` with
  `cargo test -p arxd --lib vault::` across three Windows shards, pinning the
  source file to exclude `cfg(unix)` blocks in `options`, `identity`, and
  `sqlite_identity` while covering private directory and lock binding, sidecar
  refusal (`-wal`/`-shm`), reparse-safe opens, single-link Windows file
  identity, and SQLite main-database handle qualification.
  `service-owner-profile-fence` measures
  `crates/arxd/src/service/config_owner_linux.rs` with `cargo test -p arxd --lib
  service::config::` across four Windows shards, covering Windows local/domain
  and Entra ID owner SID validation, form-only owner VM-config path checks,
  Linux owner UID and primary GID validation, static owner-profile checks, and
  Linux owner configure request validation without platform exclusions.
  `dashboard-session-fence` measures `crates/arxd/src/dashboard/session.rs`
  with `cargo test -p arxd --lib dashboard::session::` across four Windows
  shards, covering cookie validation and SHA-256 keying, idle and absolute
  expiry, per-client and global exponential login backoff, `MAX_CLIENTS` and
  `MAX_SESSIONS` bounds and rotation, the single-slot `hash_slot` concurrency
  fence, constant-time CSRF verification, renewal, and revocation without
  platform exclusions.

  `cluster-checked-clock` measures `millis`, `observation`, `validate`, and
  the `CheckedClock` implementation of `sample_ms` in
  `crates/arxd/src/cluster/consensus/checked_clock.rs` across three Windows
  shards. The `cluster::consensus::checked_clock::tests::` library judge
  covers duration conversion, UTC range checks, and the sampling bracket.

  `cluster-enrollment-code-fence` measures
  `crates/arxd/src/cluster/enrollment/code.rs` with `cargo test -p arxd --lib
  cluster::enrollment::` across three Windows shards, covering join-code
  generation and RNG failure handling, domain-separated SHA-256 `RedeemProof`
  and `CodeVerifier` derivation, redacting `Debug` impls on `JoinSecret`,
  `RedeemProof`, and `JoinCode`, bounded `arxj2-` transfer encoding and
  parsing, ASCII whitespace trimming, the 264-hex-digit check, and
  domain-separated 4-byte SHA-256 checksum verification without platform
  exclusions.
  `cluster-enrollment-transfer-fence` measures
  `crates/arxd/src/cluster/enrollment/transfer.rs` with `cargo test -p arxd
  --lib cluster::enrollment::transfer::` across five Windows shards, covering
  bounded one-paste `arxje1-` envelope framing, lowercase-hex and
  domain-separated SHA-256 checksum verification, `MAX_PASTE` and `MAX_ROOT`
  bounds, canonical inner `JoinCode` round-trip verification, CA root
  fingerprint binding, endpoint address/port/scope/flowinfo/special-IP
  rejection, IPv4/IPv6 `LocalRoute` CIDR and longest-prefix-match route
  fencing, and redacting `Debug` on `OwnerPaste` without platform exclusions.
  `cluster-enrollment-registry-fence` measures
  `crates/arxd/src/cluster/enrollment/registry.rs` with `cargo test -p arxd
  --lib cluster::enrollment::` across three Windows shards, covering
  `FoundMembers::new` wire-limit capping (`MAX_FOUND_WIRE = 64`),
  `PeerRefusal` formatting, `authorize_peer` and `bound_key` cluster/member/
  key-binding refusals, `found` founder-count (`1..=MAX_MEMBERS`), strict
  ascending node IDs, `next_node_id` bound, duplicate-key rejection,
  idempotent replay vs `AlreadyFounded`, and `remove` `UnknownNode`,
  idempotent replay, and `LastMember` refusals without platform exclusions.
  `cluster-enrollment-anchor-fence` measures
  `crates/arxd/src/cluster/enrollment/anchor.rs` with `cargo test -p arxd
  --lib cluster::enrollment::anchor::` across three Windows shards, covering
  `AnchorQueryRefused` uniform refusal formatting, `EnrollmentState::pending_voters`
  founded, cluster, time-skew, expiry, and unspent checks, canonical
  `BoundVoters::observe`, `decode`, `encode`, and `contains` membership and
  duplicate-key checks, and domain-separated SHA-256 `JoinAnchor` derivation
  without platform exclusions.
  `cluster-enrollment-codec-fence` measures
  `crates/arxd/src/cluster/enrollment/codec.rs` with `cargo test -p arxd --lib
  cluster::enrollment::` across eight Windows shards, covering `Reader` byte,
  integer, and flag bounds, `EnrollmentState` encode/decode invariants
  (`MAX_TIME_MS`, `MAX_RECORDS`, encoded byte bound, strict ascending code IDs
  and member node IDs, unique `(actor, request)` and consumed nodes,
  expiry/tombstone/skew/pending windows, `MAX_PENDING`, `MAX_MEMBERS`, and
  founded/member/record/key consistency), `encode_command`/`decode_command`
  tags (`1`, `2` unsupported, `4`, `5`, `6`) and `MAX_FOUND_WIRE` bound, and
  `validate_origins` log-position checks without platform exclusions.
  `cluster-pki-verify-fence` measures
  `crates/arxd/src/cluster/pki/verify.rs` with `cargo test -p arxd --lib
  cluster::pki::` across four Windows shards, covering `VerifyRefusal`
  formatting and error conversion, `peer_identity` size, trailing-byte,
  single-URI SAN, and SPKI checks, `PeerVerifier` intermediate/size bounds,
  cluster/registry/target-node authorization, TLS 1.3-only server and mandatory
  client certificate verification (with TLS 1.2 refusal, SNI disabled, and
  session resumption/tickets disabled), `AuthenticatedPeer` handshake,
  protocol-version, and single-certificate identity extraction, and
  `check_sender` node-ID matching without platform exclusions.
  `cluster-pki-ca-fence` measures `crates/arxd/src/cluster/pki/ca.rs` with
  `cargo test -p arxd --lib cluster::pki::` across six Windows shards, covering
  `ClusterCa::generate` clock, validity, and P-256 CA creation,
  `ClusterCa::load` DER bounds, root-fingerprint, X.509 self-issued,
  `BasicConstraints` (`path_len_constraint == Some(0)`), `KeyUsage` (`0x60`),
  ECDSA-P256-SHA256 algorithm/parameter/TBS-signature, no-SAN, self-signature,
  key/SPKI binding, and CA expiry checks, `spki_digest`, `fingerprint`,
  `cert_der`, `leaf_validity`/`leaf_fits` window bounds, and `sign_leaf`
  ticket-CSR binding, serial formatting, leaf extensions, and `MAX_CSR` cap
  without platform exclusions.
  `cluster-membership-fence` measures `crates/arxd/src/cluster/membership.rs`
  with `cargo test -p arxd --lib cluster::membership::` across four Windows
  shards, covering `valid_address` length (`1..=200`) and ASCII character-set
  checks, `Membership::new` config/node/voter count (`1..=2` configs, `1..=16`
  nodes/voters), nonzero ID, and node-table coverage checks,
  `configs`/`nodes`/`into_parts` accessors, canonical `encode` with the
  4096-byte cap, and strict ascending, canonical round-trip `decode` with
  trailing-byte and `Reader` bounds without platform exclusions.
  `cluster-pki-csr-fence` measures `crates/arxd/src/cluster/pki/csr.rs` with
  `cargo test -p arxd --lib cluster::pki::` across two Windows shards, covering
  `CsrError` display formatting, `ProvenCsr::parse` empty and `MAX_CSR` size
  bounds, DER parsing and trailing-byte checks, Ed25519 and ECDSA P-256/SHA-256
  key and signature algorithm/parameter allowlisting, `rcgen` signature
  verification and error mapping, SPKI byte-equality verification, and
  `KeyDigest` derivation and `digest` accessor without platform exclusions.

  The `cluster-startup-plan` scope measures `endpoint`, `Plan::parse`, and
  `Plan::validate` in `crates/arxd/src/cluster/startup_plan.rs` across four
  Windows shards. Its library judge is `cluster::startup_plan::tests::`.
  The scope covers the JSON size cap, canonical listener addresses, and
  layout path validation, including overlap between plan paths.

  `dashboard-cpu-history` measures the in-memory aggregation in
  `crates/arxd/src/dashboard/cpu_history.rs` with `cargo test -p arxd
  --lib dashboard::cpu_history::tests::` across four Windows shards.
  The label filter selects the range dimensions and series, minute and
  bucket means, and ring initialization, indexing, recording, and lookup.
  Fixtures cover UTC boundaries, backward clock corrections, 24-hour
  retention and gaps, sample and bucket coverage, and rounding. The HTTP
  route and response functions are outside the scope.

  `dashboard-terminal-output` measures the pure `output_frames` projection in
  `crates/arxd/src/dashboard/streams/terminal.rs` across two Windows shards.
  The library judge is `dashboard::streams::`, which includes the existing
  terminal protocol fixtures. The projection withholds output and exit codes
  unless cleanup and execution identity are confirmed, chunks output on
  UTF-8 boundaries within one shared byte budget, and reports truncation.

  `compose-layout` measures the fixed names and port calculation in
  `crates/arx-guest/src/compose/layout.rs` with `cargo test -p arx-guest
  --lib compose::layout::tests::` across two Linux shards. The label filter
  selects `compose_project`, `network_name`, `volume_name`, and `loopback_port`.
  Synthetic fixtures check name formats, the project-volume separator,
  and the port assigned to each of the eight slots and four service indexes.

  `dashboard-cpu-display` measures `cpu_object`, `used_percent_value`, and
  the model's UTF-16 truncation helper `text` in
  `crates/arxd/src/dashboard/read.rs` across two Linux shards. The library
  judge is `dashboard::tests::cpu_display::`. It includes the existing
  synthetic host-display tests that assert the CPU JSON returned by an
  in-process request. The mutation labels select only projection code.

  `dashboard-disk-display` measures `disk_object` in
  `crates/arxd/src/dashboard/read.rs` on one Linux shard. It runs the
  `dashboard::tests::` library judge, which includes the existing host-route
  fixtures. The function sums total and free space with saturation, caps
  both sums at the dashboard's safe integer limit, and reports a null cap.

  `dashboard-asset-mime` measures only `mime` in
  `crates/arxd/src/dashboard/assets.rs` on one Windows shard. Its judge is
  `dashboard::assets::tests::`. It checks the content type returned for
  synthetic filenames without loading or serving assets.

  The `cluster-peer-wire` scope measures the AppendEntries wire codec in
  `crates/arxd/src/cluster/consensus/peer_wire.rs` across four Windows shards.
  Its library judge is `cluster::consensus::peer_wire::tests::`. The tests
  exercise request and reply encoding, decoding, framing, and bounds with
  in-memory fixtures.

  `cluster-peer-rpc-framing` measures `Kind::limit`, `Kind::reply`,
  `inspect_header`, `frame`, and `body` in
  `crates/arxd/src/cluster/consensus/peer_rpc_wire.rs` across four Windows
  shards. Its library judge is `cluster::consensus::peer_rpc_wire::tests::`.
  The scope covers ARXP/v2 version and kind checks, nonzero route IDs,
  per-kind payload caps, exact frame length, and request-to-reply mapping.

  The `compose-base64-encoder` scope measures standard padded Base64 output
  from the `encode_base64` function in `crates/arx-guest/src/compose/codec.rs`
  across two Linux shards. Its judge is `cargo test -p arx-guest --lib
  compose::codec::tests::`. RFC 4648 vectors cover empty input and all
  padding widths. A synthetic binary fixture checks the full alphabet across
  sixteen blocks against a fixed reference output.

  The `public-egress` and `windows-security` scopes' `inactive_items`
  exclude, from both the sweep and the listing, only mutants on lines inside
  items compiled for another platform than the x86_64 Windows sweep
  (`cfg(unix)`, `cfg(not(windows))` or non-x86_64 Windows). Those mutants
  would build unchanged and count as missed. cargo-mutants names the Unix and
  Windows variants of one function alike, so the exclusion is by line.

  The exclusions are **pinned, not inferred**. Each item records its line
  range, from its `#[cfg(..)]` attribute through its closing brace, the
  excluded lines inside it, and the SHA-256 of those exact LF-terminated
  bytes as a human reviewed them. The scope also records `file_sha256`, the
  SHA-256 of the whole file's exact bytes. `run`, the workflow's `matrix` and the
  ratchet unit tests call `check_inactive`. It refuses with "re-review
  exclusions" when any pinned item byte or line has moved, and when the
  whole-file digest has changed. It also refuses when a pin's shape cannot
  gate its lines:
  - the first line must be a reviewed inactive gate;
  - the braces must open on the next line and close only on the last;
  - every excluded line must lie strictly inside;
  - no quote or comment delimiter may sit between the gate and an excluded
    line. The only exception is an inert whole-line `//` comment, such as a
    `// SAFETY:` note: no doc comment, no code before it, and no brace, quote
    or further comment delimiter in its text. Such a comment can neither hide
    syntax nor move the brace count.

  Each per-item digest is authoritative for that item. No syntax is guessed, so
  comments, macros or escapes cannot widen an exclusion. The whole-file digest
  covers every other byte. Any change inside a pinned item, any edit that shifts
  its lines, and any same-line-count edit outside the items (an attribute on the
  enclosing module, a top-of-file inner attribute, or a macro or string wrapper)
  fails `check_inactive` until a human re-reviews the file and re-pins both the
  item digests and `file_sha256`.

  **Re-pinning exclusions** (in the same PR as the source edit):
  1. Run `python -B tools/ratchet/collect_mutants.py pins --scope <scope>`.
     It prints the whole-file digest and each item's recorded lines, current
     digest and whether it is still pinned.
  2. A human re-reads the file and each gated item. Confirm that each attribute
     still compiles its item out of x86_64 Windows and that the lines to
     exclude are the ones cargo-mutants lists inside it
     (`cargo mutants --list --file <file>`).
  3. Update `lines`, `excludes` and each item `sha256` in `SCOPES`, and copy
     the new whole-file digest into `file_sha256`.
  4. Changed lines change the scope's command, so the next sweep is a fresh
     reviewed baseline.

  The score is
  `caught / (caught + missed)` in percent, rounded to hundredths. Timeouts
  and unviable mutants are counted but excluded. The row's `details` name the
  scope, files, tests, platform, tool version and command, so the value is
  never read as the score of the whole safety core. Other tests that reach
  the same code, such as `arxd` library tests of VM start admission, are not
  part of the scope, so a broader test run could catch more mutants. A sweep
  is complete only when its baseline passed and every shard finished. Each
  `run` also records the scope's unsharded mutant list
  (`scope-mutants.json`). Cargo-mutants 27.1.0 assigns zero-based contiguous
  slices of size `ceil(mutant count / shard count)`, which can leave an empty
  tail even when the mutant count exceeds the shard count. For a nonempty
  scope with an empty slice, `run` confirms the slice with cargo-mutants and
  writes an explicit receipt at `mutants.out/outcomes.json`. It has no
  baseline log. `summarize` takes every shard as `--shard K/N
  OUTCOMES` (`0/1` when unsharded) and refuses a missing, repeated or
  mislabeled shard. An empty receipt is valid only for a slice the agreed
  scope list proves empty. Every populated shard must hold exactly its
  cargo-mutants slice, so the shards together cover each listed mutant once.
  A scope with zero mutants fails measurement. The summarizer also
  refuses any tested mutant outside the scope's package and files, and any
  Build or Test command other than `cargo test` on the scope's package and
  test targets or library test filter. A verdict counts only when its recorded phases produce it:
  the baseline and a missed mutant need a successful Build and a passing
  Test, a caught mutant a successful Build and a Test that exited nonzero,
  an unviable mutant only a failed Build, and a timeout a timed-out Build or
  Test. Any other phase sequence or exit is refused. The reader rejects a summary whose files, tests or command
  differ from the current scope definition, so a changed scope needs a fresh
  reviewed baseline. The scheduled `Mutants` workflow (`.github/workflows/mutants.yml`, weekly and
  `workflow_dispatch` with an optional `scope` input, not required) runs the
  same command for every scope, in the shard count `SCOPES` gives it (six for
  `vm-policy`, `vm-paths` and `windows-security`, ten for `cluster-join-receipt`,
  twelve for `public-egress` and `compose-backup-custody`, eleven for
  `compose-backup-custody-unix`). Scopes run on `windows-latest` by default,
  and `compose-backup-custody-unix` runs on `ubuntu-24.04`. The workflow uploads
  one `mutation-summary-<scope>` per scope. `collect_mutants.py matrix`
  turns `SCOPES` into the workflow's shard and summary matrices.
- **Flakes.** `collect_flakes.py` reads a nightly `flake-sweep.json`
  artifact. The sweep schedules 20 iterations each of Hosted C13, A10 and
  C16. The same workflow's Windows job builds the `arxd` library test once
  and repeats the two journey tests 20 times into `flake-sweep-windows.json`
  (`arxcovo/flake-sweep-windows/1`, about 17 runner-minutes, hard bound 30).
  A hosted A10 first event with `phase=preflight-setup` and
  `category=endpoint` is stored as `A10 first=endpoint phase=preflight-setup`,
  separate from that category in another phase. The ledger journey key is
  `journey.rs:202 interrupted cleanup-unconfirmed` when the panic row says
  `interrupted` instead of `succeeded` and names `cleanup_unconfirmed`. The
  owner-stop key is `journey.rs:855 Elapsed`. The `flake_count` value counts
  probes with at least one valid failure
  and one valid pass, excluding deterministic repeat failures. When iteration
  1 passes and every later iteration fails with the same signature after
  confirmed cleanup, the artifact reports `repeat_failure` for the probe and
  includes it in `repeat_failure_count`. The reader also applies this rule to
  historical schema /3 artifacts, which recorded cleanup dispositions.
  A quarantined C13 run with confirmed teardown counts
  as a pass. Refusals are diagnostic. An iteration without confirmed launcher
  cleanup is contaminated, and the sweep records all later iterations of
  that probe as unmeasured without launching them. The metric is unmeasured
  when no probe has a valid pass or failure.
  `metrics/baseline.json` keeps this metric `unmeasured` until a reviewed
  follow-up records a measured run.

## Baseline measurement

The snapshot identifies the measured main commit and the CI cutoff.
Use Python 3.11 or newer, an authenticated GitHub CLI, and a clean Windows
checkout at a completed main push. Follow the scratch setup in
[docs/dev-scratch.md](../../docs/dev-scratch.md).
These commands were used for the initial snapshot:

```powershell
$env:CARGO_PROFILE_DEV_DEBUG = '0'
$env:CARGO_INCREMENTAL = '0'
$cutoff = (Get-Date -AsUTC -Format 'yyyy-MM-ddTHH:mm:ssZ')
python -B tools/ratchet/ratchet.py collect --as-of $cutoff > "$taskRoot/baseline.json"
```

The collector invokes `gh api "repos/Dytschgo/arxcovo/actions/workflows/ci.yml/runs?branch=main&event=push&per_page=100&page=N"`,
`gh api repos/Dytschgo/arxcovo/actions/runs/ID/attempts/N` for earlier
attempts, and the attempt-specific `/jobs` endpoint for failures and
cancellations. The Rust commands also include the SQLite loader preflight
(`python -I -B scripts/check-bound-sqlite.py --check-loader-env`) and
`cargo clippy --workspace --all-targets --locked --message-format=json -- --cap-lints warn -W clippy::pedantic`.

Measure a mutation scope locally with cargo-mutants 27.1.0 installed under
the task's D: `CARGO_HOME`. Leave `CARGO_TARGET_DIR` unset for the sweep so
each cargo-mutants copy, created under `TMP`, builds in its own `target/`:

```powershell
python -B tools/ratchet/collect_mutants.py run --scope vm-policy --jobs 2 --output "$taskRoot/mutants-out"
python -I -B tools/ratchet/collect_mutants.py summarize --scope vm-policy --commit (git rev-parse HEAD) `
  --platform x86_64-pc-windows-msvc --mutants "$taskRoot/mutants-out/scope-mutants.json" `
  --shard 0/1 "$taskRoot/mutants-out/mutants.out/outcomes.json" > "$taskRoot/mutation-summary.json"
python -B tools/ratchet/ratchet.py mutation "$taskRoot/mutation-summary.json"
```

`ratchet.py collect --mutation-summary FILE` includes the row in a full
snapshot; without it, `mutation_score` is reported as unmeasured.

## Fitness and PR check

For each metric measured in both snapshots, divide the improvement in
its preferred direction by `max(reference value, 1)`, then multiply by
the reference weight. Fitness is the sum of these terms. An unchanged
snapshot scores zero. Use the same reference and measured metric set when
comparing scores across candidates. A metric whose two rows record
different measurement definitions is incomparable: for `mutation_score`,
any difference in scope, package, files, tests, platform, cargo-mutants
version or command, or a missing field. It adds nothing to fitness, is
never judged as an improvement or regression, and `fitness` and `check`
report it as excluded.

```powershell
python -I -B -m unittest discover -s tools/ratchet
python -B tools/ratchet/ratchet.py fitness REFERENCE.json CANDIDATE.json
python -B tools/ratchet/ratchet.py collect-static --root BASE_CHECKOUT > BASE.json
python -B tools/ratchet/ratchet.py check --root HEAD_CHECKOUT --base-root BASE_CHECKOUT --baseline BASE.json --base-sha FULL_BASE_SHA
```

Run both static commands with the base checkout's collector. The
`--base-root` option defaults to the checkout containing that collector.
A numeric guard fails for a regression strictly larger than its noise band.
The main push workflow publishes an exact-SHA static
snapshot. If a PR has no available snapshot from a successful main push for
its base SHA, the base job measures that checkout and supplies the result as
an artifact in the same workflow run. The PR job uses a separate base
checkout for the Python collectors and requires all four artifact rows to
match the event base SHA. Windows dependency caching helps the Clippy runs
while leaving workspace crates to be measured on each side.

The Windows skip guard runs after a successful main CI push, once its Windows
job logs are available. It compares the omitted runnable NTFS count with the
fixed scoreboard baseline from the measured commit. The cap is 232 tests with
a zero noise band. An increase or a missing production skip report fails the
check. Rust ignores are advisory. To check a completed PR job before merge,
run the following from the base checkout with that CI run's ID and attempt:

```powershell
python -B tools/ratchet/ratchet.py check-windows-skips --run-id RUN_ID --attempt ATTEMPT
```

Lower the cap to zero in a reviewed baseline update after the
[#533 fix](https://github.com/Dytschgo/arxcovo/issues/533) has landed and the
main scoreboard confirms zero. Preserve the production inventory, filesystem
and nextest start lines, or update the parser and fixtures with equivalent
evidence.

The known-issue guard compares the ROADMAP in the exact base and head
checkouts. Keep one bold title per top-level entry. Identity is the
case-sensitive title text, including its punctuation, with surrounding
whitespace and leading severity and fixed labels stripped. To close an
issue, keep its title and add `Fixed:` inside the bold text, for example
`**Fixed: Example issue.** Evidence of the fix.` Keep the fixed entry to
carry closure history into later comparisons. The same rule recognizes
`Fixed in #123:`, ``Fixed in #123 (`abc1234`):``, and `Fixed in Batch 20:`.
Other legacy titles beginning with `Fixed` keep their literal title as their
identity. Missing or duplicate section headings, unclosed fences in the
section, and missing, empty, or duplicate titles fail measurement.

Newly recorded issues, closures, and severity changes appear in the job
summary. Reopening an issue, removing a fixed record, or increasing an open
issue's severity fails even if other entries close. An open title rename
appears as a removal and a newly recorded entry. Keep titles stable so
severity and status changes remain attributable. Renaming a fixed entry
removes its old record and fails the guard. Reviewers use the summary to
evaluate reports introduced with product changes and to detect open-title
rewrites. The scoreboard and the fitness calculation still use the
weighted open count.

The workflow runs on `pull_request` with read-only permissions and flags
changes under `tools/ratchet` or to the ratchet workflow in the job summary.
Workflow edits still need independent review. Clippy compiles candidate
code, including build scripts, on a disposable runner. The result is
advisory and assumes an honest build and workflow.

`metrics/baseline.json` is the fixed fitness reference. Record improvements
to it in reviewed follow-up changes so the reference and its measurement
provenance stay reproducible.
