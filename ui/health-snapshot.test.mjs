// The Health page's build step (ui/scripts/health-snapshot.mjs): it writes
// exactly the committed scoreboard texts, and refuses (writing nothing, and
// removing any older output) a source that breaks the schema, misses a Phase 1
// metric, exceeds its UTF-8 byte limit or is not UTF-8.
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { DEFAULT_OUT, DEFAULT_REPO, generateHealthSnapshot, revisionOf } from './scripts/health-snapshot.mjs';

const scratch = mkdtempSync(join(tmpdir(), 'arx-health-snapshot-'));
after(() => rmSync(scratch, { recursive: true, force: true }));

const committed = {
  baseline: readFileSync(join(DEFAULT_REPO, 'metrics/baseline.json'), 'utf8'),
  experiments: readFileSync(join(DEFAULT_REPO, 'metrics/experiments.jsonl'), 'utf8'),
};
const REVISION = { commit: 'a'.repeat(40), dirty: false };
let count = 0;

/** A disposable repo with metrics/ holding both files (the committed ones unless overridden). */
function fixture({ baseline = committed.baseline, experiments = committed.experiments } = {}) {
  const repo = join(scratch, `case-${++count}`);
  mkdirSync(join(repo, 'metrics'), { recursive: true });
  writeFileSync(join(repo, 'metrics', 'baseline.json'), baseline);
  writeFileSync(join(repo, 'metrics', 'experiments.jsonl'), experiments);
  return { repo, out: join(repo, 'out', 'health-snapshot.json') };
}

const generate = (f) => generateHealthSnapshot({ repo: f.repo, out: f.out, revision: REVISION });
const baselineWith = (edit) => {
  const doc = JSON.parse(committed.baseline);
  edit(doc);
  return JSON.stringify(doc);
};

/** Expects a refusal matching `message`, with no output left behind (even a previous valid one). */
function assertRefused(f, message) {
  mkdirSync(join(f.repo, 'out'), { recursive: true });
  writeFileSync(f.out, '{"stale":true}\n');
  assert.throws(() => generate(f), message);
  assert.equal(existsSync(f.out), false, 'a refused snapshot leaves no output');
}

test('the committed scoreboard generates, byte for byte, into the module the page imports', () => {
  const snapshot = generateHealthSnapshot();
  const written = JSON.parse(readFileSync(DEFAULT_OUT, 'utf8'));
  assert.deepEqual(written, snapshot);
  assert.equal(written.baseline, committed.baseline);
  assert.equal(written.experiments, committed.experiments);
  assert.ok(written.revision.commit === null || /^[0-9a-f]{40}$/.test(written.revision.commit));
  assert.equal(typeof written.revision.dirty, 'boolean');
});

test('the output holds the revision and both texts, and is not rewritten when unchanged', () => {
  const f = fixture();
  generate(f);
  assert.deepEqual(JSON.parse(readFileSync(f.out, 'utf8')), { revision: REVISION, ...committed });
  const before = statSync(f.out).mtimeMs;
  const text = readFileSync(f.out, 'utf8');
  generate(f);
  assert.equal(readFileSync(f.out, 'utf8'), text);
  assert.equal(statSync(f.out).mtimeMs, before);
});

test('a baseline missing a Phase 1 metric is refused, naming it', () => {
  const f = fixture({ baseline: baselineWith(doc => delete doc.metrics.flake_count) });
  assertRefused(f, /metrics\/baseline\.json: metric flake_count: is missing; the scoreboard must hold all 17 Phase 1 metrics/);
});

test('a metric outside the catalog, another schema version or a wrong field type is refused', () => {
  assertRefused(fixture({ baseline: baselineWith(doc => { doc.metrics.extra_metric = doc.metrics.flake_count; }) }), /metric extra_metric: is not in the Phase 1 catalog/);
  assertRefused(fixture({ baseline: baselineWith(doc => { doc.schema_version = 2; }) }), /metrics\/baseline\.json: baseline: schema_version must be 1/);
  const measured = Object.entries(JSON.parse(committed.baseline).metrics).find(([, m]) => m.status === 'measured')[0];
  assertRefused(fixture({ baseline: baselineWith(doc => { doc.metrics[measured].value = '1'; }) }), new RegExp(`metric ${measured}: a measured value must be a finite number`));
});

test('a malformed experiments row is refused with its line number', () => {
  const rows = `${committed.experiments.trimEnd()}\n{"date":"2026-11-30","lane":"C","pr":1,"idea":"x","metric":"ci_wall_p50_s","before":1,"after":1,"kept":"probation"}\n`;
  const line = rows.trimEnd().split('\n').length;
  assertRefused(fixture({ experiments: rows }), new RegExp(`metrics/experiments\\.jsonl: experiments line ${line}: kept must be true or false`));
});

test('the byte limit counts UTF-8 bytes: 65,538 bytes in 32,769 characters are refused', () => {
  assertRefused(fixture({ baseline: 'é'.repeat(32_769) }), /metrics\/baseline\.json is 65538 bytes, over the 65536-byte limit/);
});

test('text that is not UTF-8, or a missing file, is refused', () => {
  const f = fixture();
  writeFileSync(join(f.repo, 'metrics', 'baseline.json'), Buffer.from([0x7b, 0xff, 0x7d]));
  assertRefused(f, /metrics\/baseline\.json is not UTF-8 text/);
  const g = fixture();
  rmSync(join(g.repo, 'metrics', 'experiments.jsonl'));
  assertRefused(g, /metrics\/experiments\.jsonl cannot be read \(ENOENT\)/);
});

test('a repo without Git records no commit rather than a wrong one', t => {
  const f = fixture();
  const revision = revisionOf(f.repo);
  // docs/dev-scratch.md puts TMP outside any checkout; a scratch inside one cannot show this.
  if (revision.commit !== null) return t.skip('the scratch directory is inside a Git checkout');
  assert.deepEqual(revision, { commit: null, dirty: false });
});
