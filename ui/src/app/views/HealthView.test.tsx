import { render, screen, within } from '@testing-library/react';
import { describe, expect, test } from 'vitest';
import { CATALOG } from '../health';
import { loadSnapshot, type HealthSnapshot } from '../healthSnapshot';
import { HealthView, RECENT_LIMIT } from './HealthView';

const COMMIT = '0123456789abcdef0123456789abcdef01234567';
const MEASURED_AT = 'fedcba9876543210fedcba9876543210fedcba98';

// The whole Phase 1 catalog (the parser refuses less): three metrics this
// file looks at closely, every other one unmeasured.
const OTHERS = Object.fromEntries(Object.keys(CATALOG).map(id => [id, { status: 'unmeasured', value: null, unit: 'count', direction: 'lower', noise_band: null, weight: 1, source: 'fixture collector', measured_at_commit: null, reason: 'Fixture: not measured yet' }]));
const METRICS: Record<string, unknown> = {
  ...OTHERS,
  ci_wall_p50_s: { status: 'measured', value: 766.0, unit: 'seconds', direction: 'lower', noise_band: 60, weight: 1, source: 'GitHub Actions main push CI', measured_at_commit: MEASURED_AT, details: { as_of: '2026-11-29T08:43:15+00:00', sample_run_ids: [1, 2, 3] } },
  known_issue_weight: { status: 'measured', value: 0, unit: 'points', direction: 'lower', noise_band: 0, weight: 1, source: 'docs/ROADMAP.md', measured_at_commit: MEASURED_AT, details: { open_by_severity: { P1: 0, P2: 0, P3: 0 } } },
  mutation_score: { status: 'unmeasured', value: null, unit: 'percent', direction: 'higher', noise_band: null, weight: 1, source: 'cargo mutants', measured_at_commit: null, reason: 'Needs lane E safety-core mutation sweep' },
};
const BASELINE = JSON.stringify({ schema_version: 1, metrics: METRICS });

const line = (over: Record<string, unknown>) => JSON.stringify({ date: '2026-11-30', lane: 'C', pr: 431, idea: 'cache cargo registry on D:', metric: 'ci_wall_p50_s', before: 720, after: 640, kept: true, ...over });

function snapshot(experiments = '', revision = { commit: COMMIT as string | null, dirty: false }): HealthSnapshot {
  const result = loadSnapshot(BASELINE, experiments, revision);
  if (!result.ok) throw new Error(result.error);
  return result;
}

const metric = (name: string) => screen.getByRole('article', { name });

describe('Health view', () => {
  test('a measured metric shows its value, unit, direction, noise band, target, source and commit', () => {
    render(<HealthView snapshot={snapshot()} />);
    expect(screen.getByRole('heading', { level: 1, name: 'Health' })).toBeTruthy();
    const card = within(metric('Main CI wall time, p50'));
    expect(card.getByText('766').tagName).toBe('B');
    expect(card.getByText('seconds')).toBeTruthy();
    expect(card.getByText('(12 min 46 s)')).toBeTruthy();
    expect(card.getByText('lower is better')).toBeTruthy();
    expect(card.getByText('± 60 seconds')).toBeTruthy();
    expect(card.getByText('Under 5 minutes (300 seconds)')).toBeTruthy();
    expect(card.getByText('GitHub Actions main push CI')).toBeTruthy();
    expect(card.getByText('3 main runs up to 2026-11-29')).toBeTruthy();
    const commit = card.getByTitle(MEASURED_AT);
    expect(commit.textContent).toBe('commit fedcba9');
  });

  test('a measured zero is a real 0, not a missing value', () => {
    render(<HealthView snapshot={snapshot()} />);
    const card = within(metric('Open known issues, weighted by severity'));
    expect(card.getByText('0').tagName).toBe('B');
    expect(card.queryByText(/Not measured/)).toBeNull();
    expect(card.getByText('Open: 0 P1 · 0 P2 · 0 P3')).toBeTruthy();
  });

  test('an unmeasured metric shows its reason and no number, zero or commit', () => {
    render(<HealthView snapshot={snapshot()} />);
    const article = metric('Mutation score on the safety core');
    expect(article.dataset.status).toBe('unmeasured');
    const card = within(article);
    expect(card.getByText('Not measured yet (percent)').dataset.null).toBe('true');
    expect(card.getByText('Needs lane E safety-core mutation sweep')).toBeTruthy();
    expect(card.getByText('higher is better')).toBeTruthy();
    expect(card.getByText('set at first measurement')).toBeTruthy();
    expect(card.getByText('not measured')).toBeTruthy();
    expect(card.getByText('80 %')).toBeTruthy();
    expect(article.querySelector('.metric-value b')).toBeNull();
    expect(article.textContent).not.toMatch(/\b0\b/);
  });

  test('every area is shown, in catalog order, and each counts what is measured', () => {
    render(<HealthView snapshot={snapshot()} />);
    expect(screen.getAllByRole('heading', { level: 2 }).map(h => h.textContent)).toEqual(['Fitness', 'Measured', 'Snapshot', 'Stability', 'Flakes', 'CI', 'Bugs', 'Tests', 'Code', 'Product', 'Recent experiments']);
    const ci = screen.getByRole('region', { name: 'CI' });
    expect(within(ci).getByText('1 of 3 measured')).toBeTruthy();
    expect(within(ci).getByRole('list', { name: 'CI metrics' })).toBeTruthy();
    expect(within(screen.getByRole('region', { name: 'Tests' })).getByText('0 of 3 measured')).toBeTruthy();
    expect(within(screen.getByRole('region', { name: 'Flakes' })).getByText('0 of 1 measured')).toBeTruthy();
    expect(screen.getAllByRole('article')).toHaveLength(17);
  });

  test('the summary shows the fitness, how many metrics are measured and the snapshot commit', () => {
    render(<HealthView snapshot={snapshot()} />);
    expect(within(screen.getByRole('region', { name: 'Fitness' })).getByText('0.000')).toBeTruthy();
    const measured = screen.getByRole('region', { name: 'Measured' });
    expect(measured.querySelector('.health-n')?.textContent).toBe('2of 17');
    const snap = within(screen.getByRole('region', { name: 'Snapshot' }));
    expect(snap.getByTitle(COMMIT).textContent).toBe('commit 0123456');
    expect(snap.queryByText('with local changes')).toBeNull();
    expect(snap.getByText('version 1')).toBeTruthy();
  });

  test('a build without Git says so, and uncommitted metrics are flagged', () => {
    const { unmount } = render(<HealthView snapshot={snapshot('', { commit: null, dirty: false })} />);
    expect(within(screen.getByRole('region', { name: 'Snapshot' })).getByText('unknown (built without Git)')).toBeTruthy();
    unmount();
    render(<HealthView snapshot={snapshot('', { commit: COMMIT, dirty: true })} />);
    expect(within(screen.getByRole('region', { name: 'Snapshot' })).getByText('with local changes')).toBeTruthy();
  });

  test('no experiments shows an empty state, not an empty table', () => {
    render(<HealthView snapshot={snapshot()} />);
    const region = screen.getByRole('region', { name: 'Recent experiments' });
    expect(within(region).getByText('No experiments logged yet')).toBeTruthy();
    expect(within(region).queryByRole('table')).toBeNull();
    expect(within(region).getByText('0 logged, newest first')).toBeTruthy();
  });

  test('experiments list newest first with lane, idea, before → after with the unit, and kept, reverted or dropped', () => {
    const rows = [
      line({ date: '2026-11-30', idea: 'cache cargo registry on D:' }),
      line({ date: '2026-12-01', idea: 'nextest', kept: false, pr: 440, notes: 'p50 got worse' }),
      line({ date: '2026-12-02', idea: 'shard ui tests', kept: false, pr: null, metric: 'phase1_items_open', before: null, after: null }),
    ].join('\n');
    render(<HealthView snapshot={snapshot(rows)} />);
    const table = screen.getByRole('table');
    const body = within(table).getAllByRole('row').slice(1);
    expect(body.map(r => within(r).getByRole('rowheader').textContent)).toEqual(['shard ui tests', 'nextestp50 got worse', 'cache cargo registry on D:']);
    const [dropped, reverted, kept] = body.map(r => within(r));
    expect(kept.getByText('kept')).toBeTruthy();
    expect(kept.getByText('#431')).toBeTruthy();
    expect(kept.getByText('720')).toBeTruthy();
    expect(kept.getByText('640')).toBeTruthy();
    expect(kept.getByText('seconds')).toBeTruthy();
    expect(kept.getByText('C')).toBeTruthy();
    expect(reverted.getByText('reverted')).toBeTruthy();
    expect(dropped.getByText('dropped')).toBeTruthy();
    expect(dropped.getByText('no PR')).toBeTruthy();
    expect(dropped.getAllByText('not recorded')).toHaveLength(2);
    expect(dropped.queryByText('seconds')).toBeNull();
    expect(screen.getByText('3 logged, newest first')).toBeTruthy();
  });

  test(`only the newest ${RECENT_LIMIT} experiments are listed, and the count says so`, () => {
    const rows = Array.from({ length: RECENT_LIMIT + 5 }, (_, i) => line({ idea: `idea ${i}` })).join('\n');
    render(<HealthView snapshot={snapshot(rows)} />);
    expect(within(screen.getByRole('table')).getAllByRole('row')).toHaveLength(RECENT_LIMIT + 1);
    expect(screen.getByText(`newest ${RECENT_LIMIT} of ${RECENT_LIMIT + 5}, newest first`)).toBeTruthy();
    expect(screen.getByRole('rowheader', { name: `idea ${RECENT_LIMIT + 4}` })).toBeTruthy();
  });

  test('a malformed snapshot renders an alert with the parse error and no scoreboard', () => {
    const bad = loadSnapshot(BASELINE.replace('"value":766', '"value":"766"'), '', { commit: COMMIT, dirty: false });
    expect(bad.ok).toBe(false);
    render(<HealthView snapshot={bad} />);
    const alert = screen.getByRole('alert');
    expect(alert.textContent).toContain('The scoreboard snapshot in this build is malformed.');
    expect(alert.textContent).toContain('metric ci_wall_p50_s: a measured value must be a finite number of at least 0');
    expect(screen.queryByRole('article')).toBeNull();
    expect(screen.queryByText('766')).toBeNull();
  });

  test('a snapshot missing a Phase 1 metric renders an alert naming it, never a partial scoreboard', () => {
    const rest = { ...METRICS };
    delete rest.flake_count;
    const partial = loadSnapshot(JSON.stringify({ schema_version: 1, metrics: rest }), '', { commit: COMMIT, dirty: false });
    expect(partial.ok).toBe(false);
    render(<HealthView snapshot={partial} />);
    expect(screen.getByRole('alert').textContent).toContain('metric flake_count: is missing; the scoreboard must hold all 17 Phase 1 metrics');
    expect(screen.queryByRole('article')).toBeNull();
    expect(screen.queryByRole('region', { name: 'CI' })).toBeNull();
    expect(screen.queryByRole('region', { name: 'Measured' })).toBeNull();
  });

  test('the built-in snapshot renders every committed metric', () => {
    render(<HealthView />);
    expect(screen.getAllByRole('article').length).toBe(17);
    expect(screen.queryByRole('alert')).toBeNull();
  });
});
