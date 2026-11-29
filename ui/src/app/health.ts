// The ratchet scoreboard behind the Health page (docs/RATCHET.md, Phase 1).
//
// The page reads two committed files, snapshotted into the bundle at build
// time: metrics/baseline.json (schema_version 1, written by
// tools/ratchet/ratchet.py) and metrics/experiments.jsonl (one JSON object per
// iteration). Both are untrusted text to this module: `parseBaseline` and
// `parseExperiments` accept only the documented shape and throw a readable
// error otherwise, so a schema change fails a test (health.test.ts reads the
// committed files) instead of rendering a wrong number. The scoreboard must
// hold exactly the Phase 1 catalog: an unknown metric id fails (every metric
// needs an area and a stretch target), and so does a missing one, so the page
// never shows a partial scoreboard as if it were complete.

export const SCHEMA_VERSION = 1;
/** tools/ratchet/ratchet.py refuses a scoreboard over 64 KiB; so does the page. */
export const BASELINE_MAX_BYTES = 65_536;
/** Experiments only ever grow; this bound keeps a runaway file out of the bundle's render path. */
export const EXPERIMENTS_MAX_BYTES = 2 * 1024 * 1024;

export type Direction = 'lower' | 'higher';

interface MetricBase {
  id: string;
  unit: string;
  direction: Direction;
  weight: number;
  source: string;
}

export interface MeasuredMetric extends MetricBase {
  status: 'measured';
  value: number;
  noiseBand: number;
  measuredAtCommit: string;
  details: Record<string, unknown>;
}

export interface UnmeasuredMetric extends MetricBase {
  status: 'unmeasured';
  reason: string;
}

export type Metric = MeasuredMetric | UnmeasuredMetric;

export interface Baseline {
  schemaVersion: typeof SCHEMA_VERSION;
  metrics: Metric[];
}

export interface Experiment {
  /** 1-based line in metrics/experiments.jsonl, so a row can be traced to its source. */
  line: number;
  date: string;
  lane: string;
  pr: number | null;
  idea: string;
  metric: string;
  before: number | null;
  after: number | null;
  kept: boolean;
  builder: string | null;
  reviewer: string | null;
  notes: string | null;
}

// --- Catalog: the Phase 1 table in docs/RATCHET.md --------------------------

export const AREAS = ['Stability', 'Flakes', 'CI', 'Bugs', 'Tests', 'Code', 'Product'] as const;
export type Area = (typeof AREAS)[number];

interface CatalogEntry {
  area: Area;
  label: string;
  /** The stretch target in words, or null where docs/RATCHET.md sets none. */
  target: ((metric: Metric) => string) | null;
}

const fixed = (text: string) => () => text;
/** "Halve each": half of the measured reference, else the rule in words. */
const halve = (metric: Metric) => metric.status === 'measured'
  ? `Halve it: ${formatNumber(Math.floor(metric.value / 2))} ${metric.unit} or fewer`
  : 'Halve it from the first measurement';
/** "−50 %": half of the measured reference, else the rule in words. */
const minusHalf = (metric: Metric) => metric.status === 'measured'
  ? `−50 %: ${formatNumber(metric.value / 2)} ${metric.unit} or less`
  : '−50 % from the first measurement';
/** "+15 points" over the measured coverage, else the rule in words. */
const plus15 = (metric: Metric) => metric.status === 'measured'
  ? `+15 points: ${formatNumber(metric.value + 15)} % or more`
  : '+15 points over the first measurement';

export const CATALOG: Record<string, CatalogEntry> = {
  arxd_crash_free_hours: { area: 'Stability', label: 'arxd crash-free hours on this PC', target: fixed('30 days (720 hours)') },
  failed_ops_per_100: { area: 'Stability', label: 'Failed VM and agent operations per 100', target: fixed('Under 0.5 per 100') },
  main_static_vm_uptime: { area: 'Stability', label: 'Main static VM uptime', target: fixed('99.9 %') },
  flake_count: { area: 'Flakes', label: 'Tests that fail, then pass on rerun', target: fixed('0 for 30 days') },
  ci_wall_p50_s: { area: 'CI', label: 'Main CI wall time, p50', target: fixed('Under 5 minutes (300 seconds)') },
  ci_wall_p90_s: { area: 'CI', label: 'Main CI wall time, p90', target: null },
  main_red_minutes_per_week: { area: 'CI', label: 'Minutes per week that main is red', target: fixed('Under 30 minutes a week') },
  known_issue_weight: { area: 'Bugs', label: 'Open known issues, weighted by severity', target: fixed('No open P1 or P2') },
  bug_to_fix_hours: { area: 'Bugs', label: 'Bug report to merged fix', target: fixed('Under 24 hours') },
  mutation_score: { area: 'Tests', label: 'Mutation score on the safety core', target: fixed('80 %') },
  line_coverage: { area: 'Tests', label: 'Line coverage', target: plus15 },
  branch_coverage: { area: 'Tests', label: 'Branch coverage', target: plus15 },
  clippy_pedantic_warnings: { area: 'Code', label: 'Clippy pedantic warnings', target: halve },
  unsafe_blocks: { area: 'Code', label: 'unsafe blocks', target: halve },
  rust_files_over_2000_lines: { area: 'Code', label: 'Rust files over 2,000 lines', target: halve },
  dashboard_p95_ms: { area: 'Product', label: 'Dashboard p95 latency', target: minusHalf },
  clone_to_ready_seconds: { area: 'Product', label: 'VM clone-to-ready time', target: minusHalf },
};

export function targetText(metric: Metric): string | null {
  return Object.hasOwn(CATALOG, metric.id) ? CATALOG[metric.id].target?.(metric) ?? null : null;
}

export function metricsByArea(baseline: Baseline): { area: Area; metrics: Metric[] }[] {
  return AREAS.map(area => ({ area, metrics: baseline.metrics.filter(m => CATALOG[m.id].area === area) }));
}

/** A short, factual line from a metric's `details`, for the few shapes the collectors document. */
export function detailText(metric: Metric): string | null {
  if (metric.status !== 'measured') return null;
  const d = metric.details;
  const open = d.open_by_severity;
  if (isRecord(open) && ['P1', 'P2', 'P3'].every(k => isCount(open[k]))) {
    return `Open: ${open.P1} P1 · ${open.P2} P2 · ${open.P3} P3`;
  }
  if (Array.isArray(d.sample_run_ids) && typeof d.as_of === 'string') {
    return `${d.sample_run_ids.length} main runs up to ${d.as_of.slice(0, 10)}`;
  }
  if (isCount(d.files_scanned)) return `${formatNumber(d.files_scanned)} files scanned`;
  return null;
}

// --- Fitness (tools/ratchet/ratchet.py `fitness`, same rules) ---------------

/**
 * Weighted sum of directional improvements, each normalized to the
 * reference value (at least 1). Metrics unmeasured on either side are
 * skipped, exactly as the Python scorer does. A snapshot scored against
 * itself is 0.
 */
export function fitness(reference: Baseline, observation: Baseline): number {
  const observed = new Map(observation.metrics.map(m => [m.id, m]));
  let score = 0;
  for (const base of reference.metrics) {
    const obs = observed.get(base.id);
    if (base.status !== 'measured' || obs?.status !== 'measured') continue;
    if (base.unit !== obs.unit || base.direction !== obs.direction) throw new Error(`Incompatible unit or direction for ${base.id}`);
    const delta = obs.value - base.value;
    const improvement = base.direction === 'higher' ? delta : -delta;
    score += (base.weight * improvement) / Math.max(base.value, 1);
  }
  return score;
}

// --- Parsing ------------------------------------------------------------------

const COMMIT = /^[0-9a-f]{40}$/;
const DATE = /^\d{4}-\d{2}-\d{2}$/;
const METRIC_ID = /^[a-z][a-z0-9_]{0,63}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function isCount(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0;
}
function isNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value);
}
function text(value: unknown, max = 500): value is string {
  return typeof value === 'string' && value.trim() !== '' && value.length <= max;
}

/** UTF-8 length, the unit tools/ratchet/ratchet.py and the build-time reader limit. */
export function utf8Bytes(source: string): number {
  return new TextEncoder().encode(source).byteLength;
}

function fail(where: string, message: string): never {
  throw new Error(`${where}: ${message}`);
}

function parseMetric(id: string, raw: unknown): Metric {
  const where = `metric ${id}`;
  if (!METRIC_ID.test(id)) fail(where, 'id is not a lowercase snake_case name');
  if (!Object.hasOwn(CATALOG, id)) fail(where, 'is not in the Phase 1 catalog (ui/src/app/health.ts); add its area and target');
  if (!isRecord(raw)) fail(where, 'is not an object');
  const { status, unit, direction, weight, source } = raw;
  if (!text(unit, 64)) fail(where, 'unit must be a non-empty string');
  if (direction !== 'lower' && direction !== 'higher') fail(where, 'direction must be "lower" or "higher"');
  if (!isNumber(weight) || weight < 0) fail(where, 'weight must be a finite number of at least 0');
  if (!text(source, 200)) fail(where, 'source must be a non-empty string');
  const base = { id, unit, direction: direction as Direction, weight, source };
  if (status === 'measured') {
    const { value, noise_band: band, measured_at_commit: commit, details = {} } = raw;
    if (!isNumber(value) || value < 0) fail(where, 'a measured value must be a finite number of at least 0');
    if (!isNumber(band) || band < 0) fail(where, 'a measured noise_band must be a finite number of at least 0');
    if (typeof commit !== 'string' || !COMMIT.test(commit)) fail(where, 'measured_at_commit must be a 40-character commit id');
    if (!isRecord(details)) fail(where, 'details must be an object');
    return { ...base, status, value, noiseBand: band, measuredAtCommit: commit, details };
  }
  if (status === 'unmeasured') {
    const { value, noise_band: band, measured_at_commit: commit, reason } = raw;
    if (value !== null || band !== null || commit !== null) fail(where, 'an unmeasured metric must have null value, noise_band and measured_at_commit');
    if (!text(reason, 300)) fail(where, 'an unmeasured metric needs a reason');
    return { ...base, status, reason };
  }
  return fail(where, 'status must be "measured" or "unmeasured"');
}

/**
 * Parses metrics/baseline.json text. Throws on anything but schema_version 1
 * in its documented shape, holding every Phase 1 metric and no other.
 */
export function parseBaseline(source: string): Baseline {
  if (utf8Bytes(source) > BASELINE_MAX_BYTES) fail('baseline', `exceeds ${BASELINE_MAX_BYTES} bytes`);
  let doc: unknown;
  try {
    doc = JSON.parse(source);
  } catch {
    return fail('baseline', 'is not valid JSON');
  }
  if (!isRecord(doc)) fail('baseline', 'is not a JSON object');
  if (doc.schema_version !== SCHEMA_VERSION) fail('baseline', `schema_version must be ${SCHEMA_VERSION}`);
  if (!isRecord(doc.metrics)) fail('baseline', 'metrics must be an object');
  const metrics = Object.entries(doc.metrics).map(([id, raw]) => parseMetric(id, raw));
  const catalog = Object.keys(CATALOG);
  const missing = catalog.find(id => !Object.hasOwn(doc.metrics as Record<string, unknown>, id));
  if (missing) fail(`metric ${missing}`, `is missing; the scoreboard must hold all ${catalog.length} Phase 1 metrics`);
  return { schemaVersion: SCHEMA_VERSION, metrics };
}

const optionalText = (value: unknown, where: string, field: string): string | null => {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string' || value.length > 2000) fail(where, `${field} must be a string`);
  return value;
};
const measurement = (value: unknown, where: string, field: string): number | null => {
  if (value === null) return null;
  if (!isNumber(value)) fail(where, `${field} must be a finite number or null`);
  return value;
};

/**
 * Parses metrics/experiments.jsonl text: one object per non-blank line with
 * the docs/RATCHET.md fields. Collectors may add fields; they are ignored.
 */
export function parseExperiments(source: string): Experiment[] {
  if (utf8Bytes(source) > EXPERIMENTS_MAX_BYTES) fail('experiments', `exceed ${EXPERIMENTS_MAX_BYTES} bytes`);
  const out: Experiment[] = [];
  source.split(/\r?\n/).forEach((row, index) => {
    if (row.trim() === '') return;
    const line = index + 1;
    const where = `experiments line ${line}`;
    let raw: unknown;
    try {
      raw = JSON.parse(row);
    } catch {
      return fail(where, 'is not valid JSON');
    }
    if (!isRecord(raw)) fail(where, 'is not a JSON object');
    const { date, lane, pr, idea, metric, before, after, kept } = raw;
    if (typeof date !== 'string' || !DATE.test(date) || Number.isNaN(Date.parse(date))) fail(where, 'date must be YYYY-MM-DD');
    if (!text(lane, 32)) fail(where, 'lane must be a non-empty string');
    if (pr !== null && !(isCount(pr) && pr > 0)) fail(where, 'pr must be a PR number or null');
    if (!text(idea)) fail(where, 'idea must be a non-empty string');
    if (typeof metric !== 'string' || !METRIC_ID.test(metric)) fail(where, 'metric must be a snake_case metric id');
    if (!('before' in raw) || !('after' in raw)) fail(where, 'before and after are required');
    if (typeof kept !== 'boolean') fail(where, 'kept must be true or false');
    out.push({
      line, date, lane, pr, idea, metric, kept,
      before: measurement(before, where, 'before'),
      after: measurement(after, where, 'after'),
      builder: optionalText(raw.builder, where, 'builder'),
      reviewer: optionalText(raw.reviewer, where, 'reviewer'),
      notes: optionalText(raw.notes, where, 'notes'),
    });
  });
  return out;
}

/** Newest first: by date, and later lines first within a day (the file is append-only). */
export function recentExperiments(experiments: readonly Experiment[], limit: number): Experiment[] {
  return [...experiments].sort((a, b) => b.date.localeCompare(a.date) || b.line - a.line).slice(0, limit);
}

export type ExperimentResult = 'kept' | 'reverted' | 'dropped';

/** A dropped idea never reached a PR (`pr` null); a reverted one did. */
export function experimentResult(e: Experiment): ExperimentResult {
  if (e.kept) return 'kept';
  return e.pr === null ? 'dropped' : 'reverted';
}

// --- Formatting ---------------------------------------------------------------

const numberFormat = new Intl.NumberFormat('en-US', { maximumFractionDigits: 2 });

export function formatNumber(value: number): string {
  return numberFormat.format(value);
}

/** "12 min 46 s" for a duration in seconds of two minutes or more, else null. */
export function formatSecondsAside(metric: Metric): string | null {
  if (metric.status !== 'measured' || metric.unit !== 'seconds' || metric.value < 120) return null;
  const total = Math.round(metric.value);
  return `${Math.floor(total / 60)} min ${total % 60} s`;
}

export const shortCommit = (commit: string) => commit.slice(0, 7);
