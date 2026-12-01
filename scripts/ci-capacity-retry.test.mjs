import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { retryCapacity } from './ci-capacity-retry.mjs';

// Trimmed job and annotation responses from attempt 1 of CI run 46688402630.
const fixture = JSON.parse(readFileSync(new URL('./fixtures/ci-capacity-cancel.json', import.meta.url), 'utf8'));
const { id, head_sha: head, head_repository: { full_name: repository } } = fixture.run;
const workflowBlob = 'a'.repeat(40);
const base = 'b'.repeat(40);
const runPath = `actions/runs/${id}`;
const prPath = 'pulls/123';

function setup() {
  const { run, capacity, gate, capacityAnnotations, gateAnnotations } = globalThis.structuredClone(fixture);
  const jobs = [];
  const annotations = new Map();
  for (const os of ['ubuntu-latest', 'windows-latest', 'macos-latest']) {
    for (const worker of ['rust', 'ui', 'verify']) {
      const name = `${worker} (${os})`;
      const job = worker === 'verify' ? { ...gate, name } : os === 'macos-latest' ? { ...capacity, name } : {
        name, status: 'completed', conclusion: 'success', labels: [os], steps: [],
      };
      job.id = jobs.length + 1;
      jobs.push(job);
      if (job.conclusion === 'failure') annotations.set(job.id, globalThis.structuredClone(gateAnnotations));
      if (job.conclusion === 'cancelled') annotations.set(job.id, globalThis.structuredClone(capacityAnnotations));
    }
  }
  const s = { run, jobs, annotations, retries: [], requests: [], blobs: new Map([[head, workflowBlob], [base, workflowBlob]]) };
  s.retry = (overrides = {}) => retryCapacity({
    repository, defaultBranch: 'main', workflowBlob, runId: String(id), expectedAttempt: '1',
    api: path => {
      s.requests.push(path);
      if (path === runPath) return globalThis.structuredClone(s.latest ?? s.run);
      if (path === `${runPath}/attempts/${s.run.run_attempt}/jobs?per_page=100`) {
        return { total_count: s.totalCount ?? s.jobs.length, jobs: s.jobs };
      }
      const ref = path.match(/^contents\/\.github\/workflows\/ci\.yml\?ref=([0-9a-f]{40})$/)?.[1];
      if (ref) return { type: 'file', sha: s.blobs.get(ref) };
      assert.fail(`Unexpected authenticated request ${path}`);
    },
    publicApi: path => {
      s.requests.push(path);
      if (path === prPath) return s.pr;
      const job = path.match(/^check-runs\/(\d+)\/annotations\?per_page=100$/)?.[1];
      assert.ok(job, `Unexpected public request ${path}`);
      return s.annotations.get(Number(job)) ?? [];
    },
    rerun: runId => s.retries.push(runId),
    ...overrides,
  });
  return s;
}

test('retries only the failed jobs for capacity cancellations and the dependent verify failures', () => {
  for (const [attempt, conclusion] of [[1, 'failure'], [2, 'failure'], [1, 'cancelled']]) {
    const s = setup();
    s.run.run_attempt = attempt;
    s.run.conclusion = conclusion;
    assert.equal(s.retry({ expectedAttempt: String(attempt) }), true);
    assert.deepEqual(s.retries, [id]);
  }
});

test('a single macOS capacity cancellation is sufficient', () => {
  const s = setup();
  s.jobs.find(job => job.name === 'rust (macos-latest)').conclusion = 'success';
  assert.equal(s.retry(), true);
  assert.deepEqual(s.retries, [id]);
});

test('a regular worker failure or cancellation with steps executed vetoes retry', () => {
  for (const change of [
    { name: 'rust (windows-latest)', conclusion: 'failure' },
    { name: 'rust (macos-latest)', conclusion: 'failure' },
    { name: 'rust (macos-latest)', steps: [{ name: 'Set up job', status: 'completed', conclusion: 'success' }] },
    { name: 'rust (macos-latest)', runner_id: 123, runner_name: 'GitHub Actions 123' },
    { name: 'rust (macos-latest)', labels: ['self-hosted', 'macos-latest'] },
    { name: 'rust (windows-latest)', conclusion: 'timed_out' },
    { name: 'rust (windows-latest)', steps: [{ name: 'Test', status: 'completed', conclusion: 'failure' }] },
  ]) {
    const s = setup();
    Object.assign(s.jobs.find(job => job.name === change.name), change);
    assert.equal(s.retry(), false, JSON.stringify(change));
    assert.deepEqual(s.retries, []);
  }
});

test('a spare queue advisory, missing jobs or a different verify failure vetoes retry', () => {
  for (const mutate of [
    s => s.annotations.set(7, [fixture.capacityAnnotations[1]]),
    s => s.annotations.set(7, []),
    s => { s.jobs[6].conclusion = s.jobs[7].conclusion = 'success'; },
    s => s.annotations.set(3, [{ ...fixture.gateAnnotations[0], message: 'Runner failed.' }]),
    s => { s.jobs[2].steps[0].conclusion = 'failure'; },
    s => { s.jobs[2].conclusion = 'cancelled'; },
    s => { s.totalCount = 10; },
    s => { s.jobs.pop(); },
    s => { s.jobs[0].name = s.jobs[1].name; },
    s => s.blobs.set(head, 'c'.repeat(40)),
  ]) {
    const s = setup();
    mutate(s);
    assert.equal(s.retry(), false);
    assert.deepEqual(s.retries, []);
  }
});

test('an annotation lookup error stops before requesting a retry', () => {
  const s = setup();
  assert.throws(() => s.retry({ publicApi() { throw new Error('API unavailable'); } }), /API unavailable/);
  assert.deepEqual(s.retries, []);
});

test('stops at attempt three and ignores non-CI, stale and malformed events', () => {
  for (const [runChange, overrides] of [
    [{ run_attempt: 3 }, { expectedAttempt: '3' }],
    [{ run_attempt: 2 }, {}],
    [{ name: 'Ratchet' }, {}],
    [{ path: '.github/workflows/other.yml' }, {}],
    [{ status: 'in_progress' }, {}],
    [{ conclusion: 'success' }, {}],
    [{}, { runId: '123; false' }],
  ]) {
    const s = setup();
    Object.assign(s.run, runChange);
    assert.equal(s.retry(overrides), false);
    assert.deepEqual(s.retries, []);
    assert.ok(s.requests.length <= 1);
  }
});

test('rechecks the live attempt immediately before requesting a retry', () => {
  const s = setup();
  const original = s.annotations.get.bind(s.annotations);
  s.annotations.get = key => {
    s.latest = { ...s.run, run_attempt: 2 };
    return original(key);
  };
  assert.equal(s.retry(), false);
  assert.deepEqual(s.retries, []);
  assert.equal(s.requests.at(-1), runPath);
});

test('retries current open PRs with the trusted CI definition and leaves superseded PRs alone', () => {
  for (const [prState, prHead, baseBlob, expected] of [
    ['open', head, workflowBlob, true],
    ['closed', head, workflowBlob, false],
    ['open', 'c'.repeat(40), workflowBlob, false],
    ['open', head, 'c'.repeat(40), false],
  ]) {
    const s = setup();
    s.run.event = 'pull_request';
    s.run.pull_requests = [{ number: 123, base: { sha: base } }];
    s.pr = { state: prState, head: { sha: prHead }, base: { ref: 'main', repo: { full_name: repository } } };
    s.blobs.set(base, baseBlob);
    assert.equal(s.retry(), expected);
    assert.deepEqual(s.retries, expected ? [id] : []);
  }
});
