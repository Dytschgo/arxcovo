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
  anchored to the main checkout's run. Use the latest 20 completed first
  attempts at or before the cutoff, including failed attempts. Each duration
  is `updated_at − run_started_at` in seconds, the same wall-time fields the
  CI budget tool uses before queue credit. p50 and p90 use nearest rank
  (sort the sample and select rank `ceil(n × percentile)`).
- **Main red time.** Sum minutes in the seven days ending at the cutoff.
  Use the highest-numbered completed main push workflow run observed at each
  point, including reruns of that run. A non-success conclusion starts or
  continues red time, and a success ends it. A pending run leaves the
  previous result in effect. A late result for an older push cannot override a
  newer completed push. Use a completed result before the window to seed
  its initial state. Collection fails when history cannot establish that state
  or supply the full wall-time sample.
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
- **Flakes.** `collect_flakes.py` reads a nightly `flake-sweep.json`
  artifact. v1 runs Hosted C13 N=20 times. Hosted A10 and Hosted C16 are
  planned and need launcher provenance admission. The `flake_count` value
  is how many measured probes failed at least once and passed at least
  once. A quarantined C13 run exits 0 and stays a pass. A launcher refusal
  is a diagnostic and is not a flake. A probe whose every iteration is a
  refusal is unmeasured, and the metric is unmeasured when every probe is.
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

The collector invokes `gh api "repos/Dytschgo/arxcovo/actions/workflows/ci.yml/runs?branch=main&event=push&per_page=100&page=N"`
and `gh api repos/Dytschgo/arxcovo/actions/runs/ID/attempts/N` for earlier
attempts. The Rust commands also include the SQLite loader preflight
(`python -I -B scripts/check-bound-sqlite.py --check-loader-env`) and
`cargo clippy --workspace --all-targets --locked --message-format=json -- --cap-lints warn -W clippy::pedantic`.

## Fitness and PR check

For each metric measured in both snapshots, divide the improvement in
its preferred direction by `max(reference value, 1)`, then multiply by
the reference weight. Fitness is the sum of these terms. An unchanged
snapshot scores zero. Use the same reference and measured metric set when
comparing scores across candidates.

```powershell
python -I -B -m unittest discover -s tools/ratchet
python -B tools/ratchet/ratchet.py fitness REFERENCE.json CANDIDATE.json
python -B tools/ratchet/ratchet.py check --baseline REFERENCE.json
```

The separate advisory `ratchet` job checks the static metrics against the
PR base branch's scoreboard. The initial PR supplies the bootstrap baseline.
A regression strictly larger than the baseline band fails the job. Each
merged improvement moves the baseline forward through a reviewed follow-up
PR against main. Update a metric's value and measurement provenance only
when a fresh result improves in its preferred direction. Keep the prior
value and provenance when a result is flat or worse, including regressions
inside the band. This preserves the ratchet even when an advisory check
allows a small regression or a PR changes the scoreboard file.
