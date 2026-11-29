// The Health page's snapshot contract: the committed metrics/ files parse,
// cover the Phase 1 catalog exactly, and anything off-shape is rejected.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, test } from 'vitest';
import {
  AREAS, BASELINE_MAX_BYTES, CATALOG, detailText, experimentResult, fitness, metricsByArea, parseBaseline, parseExperiments, recentExperiments, targetText,
  type Baseline, type Experiment,
} from './health';
import { BUILT_SNAPSHOT, loadSnapshot } from './healthSnapshot';

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, '../../..');
const committedBaseline = readFileSync(join(repo, 'metrics/baseline.json'), 'utf8');
const committedExperiments = readFileSync(join(repo, 'metrics/experiments.jsonl'), 'utf8');

const measured = (over: Record<string, unknown> = {}) => ({
  status: 'measured', value: 10, unit: 'files', direction: 'lower', noise_band: 0, weight: 1,
  source: 'tracked Rust workspace source', measured_at_commit: 'a'.repeat(40), details: {}, ...over,
});
const unmeasured = (over: Record<string, unknown> = {}) => ({
  status: 'unmeasured', value: null, unit: 'percent', direction: 'higher', noise_band: null, weight: 1,
  source: 'cargo mutants', measured_at_commit: null, reason: 'Needs lane E safety-core mutation sweep', ...over,
});
const doc = (metrics: Record<string, unknown>, schema: unknown = 1) => JSON.stringify({ schema_version: schema, metrics });
const exp = (over: Record<string, unknown> = {}) => JSON.stringify({
  date: '2026-11-30', lane: 'C', pr: 431, idea: 'cache cargo registry on D:', metric: 'ci_wall_p50_s', before: 720, after: 640, kept: true, ...over,
});

describe('the committed snapshot', () => {
  test('metrics/baseline.json parses and holds exactly the Phase 1 catalog, every metric in an area', () => {
    const baseline = parseBaseline(committedBaseline);
    expect(baseline.metrics.map(m => m.id).sort()).toEqual(Object.keys(CATALOG).sort());
    const grouped = metricsByArea(baseline);
    expect(grouped.map(g => g.area)).toEqual([...AREAS]);
    for (const g of grouped) expect(g.metrics.length, g.area).toBeGreaterThan(0);
    expect(grouped.flatMap(g => g.metrics)).toHaveLength(baseline.metrics.length);
  });

  test('metrics/experiments.jsonl parses line by line', () => {
    const rows = parseExperiments(committedExperiments);
    for (const row of rows) expect(row.idea.length).toBeGreaterThan(0);
    expect(rows.some(r => r.lane === 'G4' && r.metric === 'phase1_items_open' && r.before === 1 && r.after === 0 && r.kept)).toBe(true);
  });

  test('the snapshot built into the app is the committed one, with a recorded revision', () => {
    expect(BUILT_SNAPSHOT.ok).toBe(true);
    if (!BUILT_SNAPSHOT.ok) return;
    expect(BUILT_SNAPSHOT.baseline).toEqual(parseBaseline(committedBaseline));
    expect(BUILT_SNAPSHOT.experiments).toEqual(parseExperiments(committedExperiments));
    const { commit } = BUILT_SNAPSHOT.revision;
    expect(commit === null || /^[0-9a-f]{40}$/.test(commit)).toBe(true);
  });
});

describe('parseBaseline rejects anything off-shape', () => {
  test.each([
    ['not JSON', '{', /not valid JSON/],
    ['an array', '[]', /not a JSON object/],
    ['another schema version', doc({ unsafe_blocks: measured() }, 2), /schema_version must be 1/],
    ['no metrics', doc({}), /non-empty object/],
    ['an unknown metric id', doc({ shiny_new_metric: measured() }), /not in the Phase 1 catalog/],
    ['a prototype key as id', doc({ constructor: measured() }), /not in the Phase 1 catalog/],
    ['an unknown status', doc({ unsafe_blocks: measured({ status: 'estimated' }) }), /status must be/],
    ['a measured value as text', doc({ unsafe_blocks: measured({ value: '1545' }) }), /measured value/],
    ['a measured null value', doc({ unsafe_blocks: measured({ value: null }) }), /measured value/],
    ['a negative value', doc({ unsafe_blocks: measured({ value: -1 }) }), /measured value/],
    ['a short commit', doc({ unsafe_blocks: measured({ measured_at_commit: 'abc1234' }) }), /40-character commit/],
    ['a missing noise band', doc({ unsafe_blocks: measured({ noise_band: undefined }) }), /noise_band/],
    ['a sideways direction', doc({ unsafe_blocks: measured({ direction: 'up' }) }), /direction must be/],
    ['an empty unit', doc({ unsafe_blocks: measured({ unit: '' }) }), /unit must be/],
    ['an unmeasured zero', doc({ mutation_score: unmeasured({ value: 0 }) }), /must have null value/],
    ['an unmeasured row without a reason', doc({ mutation_score: unmeasured({ reason: '' }) }), /needs a reason/],
  ])('%s', (_name, source, message) => {
    expect(() => parseBaseline(source)).toThrow(message);
  });

  test('an oversized scoreboard is refused like tools/ratchet does', () => {
    expect(() => parseBaseline(' '.repeat(BASELINE_MAX_BYTES + 1))).toThrow(/exceeds/);
  });

  test('loadSnapshot turns a malformed file into an error result, never a partial scoreboard', () => {
    const result = loadSnapshot(doc({ unsafe_blocks: measured({ value: 'lots' }) }), '', { commit: null, dirty: false });
    expect(result).toEqual({ ok: false, error: 'metric unsafe_blocks: a measured value must be a finite number of at least 0', revision: { commit: null, dirty: false } });
  });
});

describe('parseExperiments', () => {
  test('reads the documented fields, skips blank lines and ignores collector extras', () => {
    const rows = parseExperiments(`${exp({ builder: 'sol-6.2-high', notes: '3 runs', extra: 1 })}\n\n${exp({ pr: null, kept: false, before: null })}\r\n`);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toMatchObject({ line: 1, pr: 431, builder: 'sol-6.2-high', notes: '3 runs', reviewer: null });
    expect(rows[1]).toMatchObject({ line: 3, pr: null, before: null, after: 640, kept: false });
  });

  test('an empty file is no experiments', () => {
    expect(parseExperiments('')).toEqual([]);
  });

  test.each([
    ['bad JSON', '{"date":', /line 1: is not valid JSON/],
    ['a bad date', exp({ date: '30/11/2026' }), /date must be/],
    ['a missing lane', exp({ lane: '' }), /lane/],
    ['a PR as text', exp({ pr: '431' }), /pr must be/],
    ['kept as text', exp({ kept: 'yes' }), /kept must be/],
    ['a missing after', JSON.stringify({ date: '2026-11-30', lane: 'C', pr: null, idea: 'x', metric: 'ci_wall_p50_s', before: 1, kept: false }), /before and after are required/],
    ['a non-numeric before', exp({ before: 'fast' }), /before must be/],
    ['a metric with spaces', exp({ metric: 'CI wall' }), /metric must be/],
  ])('rejects %s, naming the line', (_name, line, message) => {
    expect(() => parseExperiments(`${exp()}\n${line}`)).toThrow(/line 2/);
    expect(() => parseExperiments(line)).toThrow(message);
  });

  test('recent experiments are newest first, later lines first within a day, and capped', () => {
    const rows = parseExperiments([exp({ date: '2026-11-30', idea: 'a' }), exp({ date: '2026-12-02', idea: 'b' }), exp({ date: '2026-11-30', idea: 'c' })].join('\n'));
    expect(recentExperiments(rows, 10).map(r => r.idea)).toEqual(['b', 'c', 'a']);
    expect(recentExperiments(rows, 2)).toHaveLength(2);
  });

  test('a result is kept, reverted (it had a PR) or dropped (it never reached one)', () => {
    const base = parseExperiments(exp())[0];
    expect(experimentResult(base)).toBe('kept');
    expect(experimentResult({ ...base, kept: false } satisfies Experiment)).toBe('reverted');
    expect(experimentResult({ ...base, kept: false, pr: null })).toBe('dropped');
  });
});

describe('fitness and targets', () => {
  const baseline = parseBaseline(committedBaseline);

  test('a snapshot scored against itself is 0, as tools/ratchet scores it', () => {
    expect(fitness(baseline, baseline)).toBe(0);
  });

  test('improvements are normalized and directional; unmeasured metrics are skipped', () => {
    const ref = parseBaseline(doc({ unsafe_blocks: measured({ value: 200, unit: 'blocks' }), mutation_score: unmeasured(), line_coverage: measured({ value: 40, unit: 'percent', direction: 'higher' }) }));
    const better: Baseline = {
      ...ref,
      metrics: ref.metrics.map(m => (m.status !== 'measured' ? m : { ...m, value: m.id === 'unsafe_blocks' ? 150 : 50 })),
    };
    // unsafe_blocks: (200 - 150) / 200 = 0.25; line_coverage: (50 - 40) / 40 = 0.25.
    expect(fitness(ref, better)).toBeCloseTo(0.5, 10);
    expect(fitness(better, ref)).toBeLessThan(0);
  });

  test('stretch targets follow docs/RATCHET.md, computed from the reference where the rule is relative', () => {
    const byId = new Map(baseline.metrics.map(m => [m.id, m]));
    const t = (id: string) => targetText(byId.get(id)!);
    expect(t('ci_wall_p50_s')).toBe('Under 5 minutes (300 seconds)');
    expect(t('ci_wall_p90_s')).toBeNull();
    expect(t('known_issue_weight')).toBe('No open P1 or P2');
    expect(t('rust_files_over_2000_lines')).toBe('Halve it: 16 files or fewer');
    expect(t('mutation_score')).toBe('80 %');
    expect(t('line_coverage')).toBe('+15 points over the first measurement');
    expect(t('dashboard_p95_ms')).toBe('−50 % from the first measurement');
  });

  test('details summarize only the documented shapes', () => {
    const byId = new Map(baseline.metrics.map(m => [m.id, m]));
    expect(detailText(byId.get('known_issue_weight')!)).toMatch(/^Open: \d+ P1 · \d+ P2 · \d+ P3$/);
    expect(detailText(byId.get('ci_wall_p50_s')!)).toMatch(/^\d+ main runs up to \d{4}-\d{2}-\d{2}$/);
    expect(detailText(byId.get('mutation_score')!)).toBeNull();
  });
});
