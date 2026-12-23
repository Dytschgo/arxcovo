// Runs only synthetic IO. No gh executable, credentials, or network are used.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempDisposableSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SourceTextModule, SyntheticModule, createContext } from 'node:vm';
import { UBUNTU_OFFLINE, UBUNTU_OFFLINE_STEPS } from '../policy.mjs';

const scenario = process.argv[2];
const writeError = scenario.startsWith('status-');
const readySignal = scenario === 'ready-signal';
const probesBuffer = ['large-candidate', 'removed-label'].includes(scenario) || scenario.startsWith('oversized-');
const incompleteMain = ['incomplete-main', 'fast-incomplete-main', 'record-incomplete-main'].includes(scenario);
const fastMain = writeError || readySignal || ['fast-main', 'fast-incomplete-main', 'record-incomplete-main'].includes(scenario);
const mainSeconds = fastMain ? 800 : 1200;
const recovery = scenario.startsWith('recovery-');
const activeMain = ['recovery-rerun-in-progress', 'recovery-stale-rerun'].includes(scenario) ? 'in_progress'
  : ['recovery-push-queued', 'recovery-stale-queued', 'recovery-invalid-queue-time', 'record-push-queued'].includes(scenario) ? 'queued' : null;
const firstGreen = ['recovery-green-first', 'recovery-slow-first'].includes(scenario);
const latestAttempt = scenario.startsWith('recovery-latest-') ? 3 : 2;
const head = 'a'.repeat(40);
const otherHead = 'b'.repeat(40);
const repository = scenario === 'invalid-repository' ? 'https://unsafe' : 'example/arxcovo';
const prefix = 'repos/example/arxcovo/';
const calls = [];
const posts = [];
const payloadBytes = [];
const transportErrors = [];
let prReads = 0;
const pr = { number: 1, state: 'open', draft: scenario === 'status-draft', head: { sha: head, repo: { id: 7 } }, labels: recovery ? [] : [{ name: 'ci-speed' }] };
const otherPr = { ...pr, number: 2, draft: false, head: { ...pr.head, sha: otherHead } };
const run = (id, seconds, extra = {}) => ({
  run_attempt: 1, path: '.github/workflows/ci.yml', event: id === 20 || id === 19 ? 'push' : 'pull_request', head_branch: 'main',
  id, run_number: id, head_sha: head, head_repository: { id: 7 },
  status: 'completed', conclusion: 'success',
  run_started_at: '2026-01-01T00:00:00Z',
  updated_at: new Date(Date.parse('2026-01-01T00:00:00Z') + seconds * 1000).toISOString().replace('.000Z', 'Z'),
  ...extra,
});

const at = seconds => new Date(Date.UTC(2026, 0, 1) + seconds * 1000).toISOString().replace('.000Z', 'Z');
class FixedClock extends Date {
  static now() { return Date.parse(at(7200)); }
}

function recoveryRun(attempt) {
  if (attempt === 1) return run(20, scenario === 'recovery-green-first' ? 800 : 913, { conclusion: firstGreen ? 'success' : 'failure' });
  const offset = (attempt - 1) * 2000;
  const seconds = scenario === 'recovery-rerun-over-budget' ? 913 : 613;
  const conclusion = attempt === 3 && scenario === 'recovery-latest-full-red' ? 'failure' : 'success';
  return run(20, seconds, { run_attempt: attempt, conclusion, run_started_at: at(offset), updated_at: at(offset + seconds) });
}

function recoveryJobs(attempt) {
  const offset = (attempt - 1) * 2000;
  const firstRed = attempt === 1 && !firstGreen;
  const workerEnd = attempt === 1 ? (scenario === 'recovery-green-first' ? 780 : 903)
    : scenario === 'recovery-rerun-over-budget' ? 903 : 600;
  const jobs = ['rust', 'ui', 'verify'].flatMap((phase, matrix) => ['ubuntu-latest', 'windows-latest', 'macos-latest'].map((os, index) => {
    const gate = phase === 'verify';
    const job = {
      id: matrix * 3 + index + 1, run_id: 20, run_attempt: attempt, head_sha: head,
      name: `${phase} (${os})`,
      labels: [gate ? 'ubuntu-latest' : phase === 'rust' && index === 0 ? 'ubuntu-24.04' : os],
      status: 'completed', conclusion: 'success',
      created_at: at(offset + (gate ? workerEnd : 0)),
      started_at: at(offset + (gate ? workerEnd + 2 : 0)),
      completed_at: at(offset + (gate ? workerEnd + 6 : firstRed ? 400 : workerEnd)),
    };
    if (firstRed && gate) {
      job.conclusion = 'failure';
    }
    if (firstRed && phase === 'rust' && index === 1) {
      job.conclusion = 'failure';
      job.completed_at = at(749);
    }
    if (firstRed && phase === 'rust' && index === 2) {
      Object.assign(job, { conclusion: 'cancelled', completed_at: at(workerEnd) });
    }
    return job;
  }));
  if ((attempt === 2 && scenario === 'recovery-partial-rerun') ||
      (attempt === 3 && scenario === 'recovery-latest-partial')) {
    jobs[0].started_at = at(offset - 2000);
    jobs[0].completed_at = at(offset - 1500);
  }
  if ((attempt === 2 && scenario === 'recovery-red-rerun') ||
      (attempt === 3 && scenario === 'recovery-latest-full-red')) jobs[0].conclusion = 'failure';
  if (attempt === 3 && scenario === 'recovery-latest-invalid') jobs[0].started_at = at(offset - 2000);
  if (attempt === 2 && scenario === 'recovery-mismatched-rerun') jobs[0].run_attempt = 1;
  if (attempt === 2 && scenario === 'recovery-rerun-topology-changed') {
    const gates = jobs.slice(6).map((job, i) => ({ ...job, labels: [`${['ubuntu', 'windows', 'macos'][i]}-latest`] }));
    return { total_count: gates.length, jobs: gates };
  }
  if (scenario.startsWith('recovery-sharded-') && !(attempt === 2 && scenario.endsWith('topology-changed'))) {
    const first = jobs.find(job => job.name === 'rust (windows-latest)');
    first.name = 'rust (windows-latest, shard 1/2)';
    jobs.push({ ...first, id: 10, name: 'rust (windows-latest, shard 2/2)', conclusion: 'success', completed_at: at(offset + workerEnd) });
    for (const gate of jobs.filter(job => job.name.startsWith('verify ('))) {
      gate.steps = [
        { name: 'Verify Windows nextest execution coverage', status: 'completed', conclusion: firstRed ? 'skipped' : 'success' },
      ];
    }
  }
  const offlineWorker = scenario.startsWith('recovery-ubuntu-offline-');
  if (offlineWorker || scenario.startsWith('recovery-windows-fence-')) {
    for (let i = jobs.length - 1; i >= 0; i--) {
      if (jobs[i].name.endsWith('(macos-latest)')) jobs.splice(i, 1);
    }
    const checks = jobs.find(job => job.name === 'rust (windows-latest)');
    checks.name = 'rust (windows-latest, checks)';
    for (const [id, name, label] of [
      [10, 'rust (windows-latest, build)', 'windows-latest'],
      [11, 'rust (windows-latest, shard 1/2)', 'windows-latest'],
      [12, 'rust (windows-latest, shard 2/2)', 'windows-latest'],
      [13, 'authority fence (ubuntu-latest)', 'ubuntu-24.04'],
      [14, 'authority fence (windows-latest)', 'windows-latest'],
    ]) {
      if (id === 14 && attempt === 2 && scenario === 'recovery-windows-fence-missing') continue;
      const shard = id === 11 || id === 12;
      jobs.push({
        ...checks, id, name, labels: [label], conclusion: 'success',
        created_at: at(offset + (shard ? 300 : 0)),
        started_at: at(offset + (shard ? 300 : 0)),
        completed_at: at(offset + (id === 10 ? 300 : workerEnd)),
        steps: id === 14 ? [{ name: 'Test authority fence tooling and compiler controls', status: 'completed', conclusion: 'success' }] : [],
      });
    }
    const ubuntu = jobs.find(job => job.name === 'rust (ubuntu-latest)');
    const steps = UBUNTU_OFFLINE_STEPS.map(name => ({ name, status: 'completed', conclusion: 'success' }));
    if (offlineWorker) {
      if (!(attempt === 2 && scenario.endsWith('missing'))) {
        jobs.push({ ...ubuntu, id: 15, name: UBUNTU_OFFLINE, steps });
      }
    } else {
      ubuntu.steps = steps;
    }
    for (const gate of jobs.filter(job => job.name.startsWith('verify ('))) {
      gate.steps = [{ name: 'Verify Windows nextest execution coverage', status: 'completed', conclusion: firstRed ? 'skipped' : 'success' }];
    }
  }
  return { total_count: jobs.length, jobs };
}

function response(path, args) {
  if (path === 'pulls?state=open&per_page=100') return writeError ? [pr, otherPr] : [{ ...pr, draft: pr.draft || readySignal }];
  if (path === 'pulls/1') {
    prReads++;
    return { ...pr, labels: scenario === 'removed-label' && prReads > 1 ? [] : pr.labels };
  }
  if (path === 'pulls/2' && writeError) return otherPr;
  if (path === `commits/${head}/status?per_page=100`) return {
    statuses: activeMain || writeError ? [{ context: 'ci-time-budget', state: 'success', description: 'Main run 19: attempt 1: wall 600s, charged 600s; budget satisfied' }] : [],
  };
  if (path === `commits/${otherHead}/status?per_page=100` && writeError) return { statuses: [] };
  if (path === `statuses/${head}` || (writeError && path === `statuses/${otherHead}`)) {
    assert.deepEqual(Array.from(args.slice(0, 2)), ['-X', 'POST']);
    assert.equal(args[5], 'context=ci-time-budget');
    if (writeError && path === `statuses/${head}`) {
      const errors = scenario === 'status-other-422' ? 'Validation failed: Invalid state.'
        : 'Validation failed: This SHA and context has reached the maximum number of statuses.';
      const stdout = JSON.stringify({ message: 'Validation Failed', errors, status: scenario === 'status-other-http' ? '403' : '422' });
      throw Object.assign(Error(errors), { status: 1, stdout });
    }
    posts.push({ sha: path.slice('statuses/'.length), state: args[3].slice('state='.length), description: args[7].slice('description='.length) });
    return {};
  }
  if (/^actions\/workflows\/ci\.yml\/runs\?branch=main&event=push(?:&status=completed)?&per_page=100$/.test(path)) {
    const activityTime = at(scenario.startsWith('recovery-stale-') ? 3600 : 3601);
    const latest = activeMain ? run(20, 1, {
      status: activeMain, conclusion: null, run_attempt: activeMain === 'queued' ? 1 : 2,
      run_started_at: activeMain === 'in_progress' ? activityTime : at(0),
      updated_at: scenario === 'recovery-invalid-queue-time' ? null : activeMain === 'in_progress' ? at(7199) : activityTime,
    }) : scenario === 'recovery-awaiting-rerun' ? recoveryRun(1)
      : recovery ? recoveryRun(latestAttempt) : run(20, 1, { run_attempt: 2 });
    const workflow_runs = activeMain && path.includes('&status=completed') ? [run(19, 600)] : [run(19, 600), latest];
    return { workflow_runs, ...(scenario === 'oversized-main' ? { padding: 'x'.repeat(9 * 1024 * 1024) } : {}) };
  }
  const recoveryPath = recovery && path.match(/^actions\/runs\/20\/attempts\/([123])(\/jobs\?per_page=100)?$/);
  if (recoveryPath) {
    const attempt = Number(recoveryPath[1]);
    return recoveryPath[2] ? recoveryJobs(attempt) : recoveryRun(attempt);
  }
  if (path === 'actions/runs/20/attempts/1') return run(20, mainSeconds, scenario === 'attempt2-main' ? {run_attempt: 2} : incompleteMain ? {status: 'in_progress'} : {});
  if (path === 'actions/runs/19/attempts/1') return run(19, 600);
  const jobsPath = path.match(/^actions\/runs\/(19|20|11)\/attempts\/1\/jobs\?per_page=100$/);
  if (jobsPath) {
    if (scenario === 'missing-jobs') throw Error('Synthetic unavailable jobs transport');
    const id = Number(jobsPath[1]);
    const seconds = id === 20 ? mainSeconds : (scenario === 'slow-first-attempt' ? 1300 : 600);
    const r = run(id, seconds);
    const jobs = ['ubuntu', 'windows', 'macos'].map((os, i) => ({id: i+1, run_id: id, run_attempt: scenario === 'attempt2-jobs' ? 2 : 1, head_sha: head, name: `verify (${os}-latest)`, labels: [`${os}-latest`], status: 'completed', conclusion: 'success', created_at: r.run_started_at, started_at: r.run_started_at, completed_at: r.updated_at}));
    return {total_count: scenario === 'partial-jobs' ? 101 : 3, jobs, ...(scenario === 'oversized-jobs' ? {padding:'x'.repeat(9*1024*1024)} : {})};
  }
  if (path === 'actions/workflows/ci.yml/runs?event=pull_request&status=completed&per_page=100') {
    return {
      workflow_runs: [run(10, 50), run(13, 50, { head_sha: 'b'.repeat(40) }), run(12, 50, { head_repository: { id: 8 } }), run(11, 50, {run_attempt: 2})],
      padding: 'x'.repeat((scenario === 'oversized-candidate' ? 9 : 1.25) * 1024 * 1024),
    };
  }
  if (path === 'actions/runs/11/attempts/1') return run(11, scenario === 'slow-first-attempt' ? 1300 : 600, scenario === 'attempt2-candidate' ? {run_attempt:2} : {});
  throw Error(`Unexpected synthetic API path: ${path}`);
}

function fakeExec(command, args, options) {
  assert.equal(command, 'gh');
  assert.equal(args[0], 'api');
  assert.ok(args[1].startsWith(prefix));
  const path = args[1].slice(prefix.length);
  calls.push(path);
  const payload = JSON.stringify(response(path, args.slice(2)));
  const bytes = Buffer.byteLength(payload);
  payloadBytes.push(bytes);
  // Only large reads in buffer scenarios need the subprocess transport.
  if (!probesBuffer || bytes <= 1024 * 1024) return payload;
  try {
    // Use a finite input file so the child never waits for stdin EOF.
    // Keep stdout piped to exercise the real execFileSync byte bound.
    using directory = mkdtempDisposableSync(join(tmpdir(), 'arxcovo-ci-budget-'));
    const file = join(directory.path, 'response.json');
    writeFileSync(file, payload);
    return execFileSync(process.execPath, [
      '-e', "const {readFileSync, writeFileSync} = require('node:fs'); writeFileSync(1, readFileSync(process.argv[1]));", file,
    ], {
      ...options, stdio: ['ignore', 'pipe', 'pipe'], timeout: 10000,
    });
  } catch (error) {
    transportErrors.push(error.code);
    throw error;
  }
}

const history = readFileSync(new URL('../../docs/ci-duration-history.json', import.meta.url), 'utf8');
const initialHistory = scenario === 'record-duplicate' ? JSON.stringify([{runId:20, marker:'unchanged'}], null, 2) + '\n' : history;
let written = null;
const context = createContext({ Date: FixedClock, process: { env: { GITHUB_REPOSITORY: repository, GITHUB_EVENT_PATH: 'synthetic-event' }, argv: scenario.startsWith('record') ? ['--record'] : [] } });
const modules = new Map();
modules.set('node:child_process', new SyntheticModule(['execFileSync'], function () { this.setExport('execFileSync', fakeExec); }, { context }));
modules.set('node:fs', new SyntheticModule(['readFileSync', 'writeFileSync'], function () {
  this.setExport('readFileSync', path => {
    if (path === 'docs/ci-duration-history.json') return initialHistory;
    assert.equal(path, 'synthetic-event');
    return JSON.stringify({ workflow_run: { name: readySignal ? 'Policy signal' : 'CI', event: 'pull_request', head_sha: head } });
  });
  this.setExport('writeFileSync', (path, value) => { assert.ok(scenario.startsWith('record')); assert.equal(path, 'docs/ci-duration-history.json'); written = value; });
}, { context }));
for (const file of ['ci-budget.mjs', 'evaluate-budget.mjs', 'policy.mjs']) {
  modules.set(`./${file}`, new SourceTextModule(readFileSync(new URL(`../${file}`, import.meta.url), 'utf8'), { context, identifier: file }));
}
const entry = modules.get('./ci-budget.mjs');
await entry.link(specifier => {
  assert.ok(modules.has(specifier), `Unexpected module ${specifier}`);
  return modules.get(specifier);
});
let error = null;
let errors = [];
try { await entry.evaluate(); } catch (caught) {
  error = caught.message;
  errors = (caught.errors ?? [caught]).map(item => item.message);
}
process.stdout.write(JSON.stringify({ calls, posts, payloadBytes, transportErrors, error, errors, written, initialHistory }));
