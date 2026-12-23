import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { URLSearchParams } from 'node:url';
import { retryCapacity, runWatcher } from './ci-capacity-retry.mjs';
import { RUST_UBUNTU_RUNNER, UBUNTU_OFFLINE } from './policy.mjs';

// Trimmed job and annotation responses from attempt 1 of CI run 46688402630.
const fixture = JSON.parse(readFileSync(new URL('./fixtures/ci-capacity-cancel.json', import.meta.url), 'utf8'));
const { id, head_sha: head, head_repository: { full_name: repository } } = fixture.run;
const workflowBlob = 'a'.repeat(40);
const base = 'b'.repeat(40);
const advancedHead = 'c'.repeat(40);
const runPath = `actions/runs/${id}`;
const rerunPath = jobId => `actions/jobs/${jobId}/rerun`;
const prPath = 'pulls/123';
const branchPath = 'git/ref/heads/main';
const rustCapacityId = 7;

function dependencyAnnotation(rust, ui) {
  return {
    annotation_level: 'failure', path: '.github', title: 'verify-needs',
    message: `dependency results: rust=${rust} ui=${ui}`,
  };
}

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
      if (job.conclusion === 'failure') {
        annotations.set(job.id, [...gateAnnotations, dependencyAnnotation('cancelled', 'cancelled')]);
      }
      if (job.conclusion === 'cancelled') annotations.set(job.id, globalThis.structuredClone(capacityAnnotations));
    }
  }
  const s = {
    run, jobs, annotations, retries: [], requests: [], otherRuns: [], branchHead: head,
    blobs: new Map([[head, workflowBlob], [base, workflowBlob]]),
  };
  s.openPull = () => {
    s.run.event = 'pull_request';
    s.run.head_branch = 'feature/retry+fix';
    s.run.pull_requests = [{ number: 123, base: { sha: base } }];
    s.pr = { state: 'open', head: { sha: head }, base: { ref: 'main', repo: { full_name: repository } } };
  };
  const api = (_operation, path, method = 'GET') => {
    s.requests.push(`${method} ${path}`);
    if (method === 'POST') {
      const job = path.match(/^actions\/jobs\/(\d+)\/rerun$/)?.[1];
      assert.ok(job, `Unexpected retry endpoint ${path}`);
      s.retries.push(Number(job));
      s.onPost?.();
      return;
    }
    assert.equal(method, 'GET');
    if (path === runPath) return globalThis.structuredClone(s.latest ?? s.run);
    if (path === branchPath) return { ref: 'refs/heads/main', object: { type: 'commit', sha: s.branchHead } };
    if (path.startsWith('actions/workflows/ci.yml/runs?')) {
      const query = new URLSearchParams(path.split('?')[1]);
      assert.equal(query.get('branch'), s.run.head_branch);
      assert.equal(query.get('head_sha'), null);
      assert.equal(query.get('per_page'), '100');
      const event = query.get('event');
      assert.ok((s.run.event === 'pull_request' ? ['pull_request'] : ['push', 'workflow_dispatch']).includes(event));
      s.onList?.();
      const runs = [s.run, ...s.otherRuns].filter(candidate => candidate.event === event);
      return { total_count: (event === s.run.event ? s.runCount : undefined) ?? runs.length, workflow_runs: runs };
    }
    if (path === `${runPath}/attempts/${s.run.run_attempt}/jobs?per_page=100`) {
      return { total_count: s.totalCount ?? s.jobs.length, jobs: s.jobs };
    }
    const ref = path.match(/^contents\/\.github\/workflows\/ci\.yml\?ref=([0-9a-f]{40})$/)?.[1];
    if (ref) return { type: 'file', sha: s.blobs.get(ref) };
    if (path === prPath) return s.pr;
    const job = path.match(/^check-runs\/(\d+)\/annotations\?per_page=100$/)?.[1];
    assert.ok(job, `Unexpected authenticated request ${path}`);
    return s.annotations.get(Number(job)) ?? [];
  };
  s.retry = (overrides = {}) => retryCapacity({
    repository, defaultBranch: 'main', workflowBlob, runId: String(id), expectedAttempt: '1', api,
    ...overrides,
  });
  s.runWatcher = (intercept = () => undefined) => {
    const messages = [];
    const env = {
      GITHUB_REPOSITORY: repository, DEFAULT_BRANCH: 'main', CI_RUN_ID: String(id),
      CI_RUN_ATTEMPT: '1', GH_TOKEN: 'synthetic-token',
    };
    const exitCode = runWatcher({
      env, log: message => messages.push(message),
      spawn(file, args, options) {
        if (file === 'git') return { status: 0, stdout: `${workflowBlob}\n` };
        assert.equal(file, 'gh');
        assert.equal(options.env.GH_TOKEN, env.GH_TOKEN);
        const [command, include, methodFlag, method, endpoint] = args;
        assert.deepEqual([command, include, methodFlag], ['api', '--include', '--method']);
        const prefix = `repos/${repository}/`;
        assert.ok(endpoint.startsWith(prefix));
        const path = endpoint.slice(prefix.length);
        const reply = intercept(path);
        if (reply) return reply;
        const body = api(undefined, path, method);
        return method === 'POST' ? { status: 0, stdout: 'HTTP/2.0 201 Created\r\n\r\n' }
          : { status: 0, stdout: `HTTP/2.0 200 OK\r\nContent-Type: application/json\r\n\r\n${JSON.stringify(body)}` };
      },
    });
    return { exitCode, messages };
  };
  return s;
}

test('POSTs exactly once for two classified macOS jobs, choosing by name after fresh checks', () => {
  for (const [attempt, conclusion] of [[1, 'failure'], [2, 'failure'], [1, 'cancelled']]) {
    const s = setup();
    s.run.run_attempt = attempt;
    s.run.conclusion = conclusion;
    s.jobs.reverse();
    assert.equal(s.retry({ expectedAttempt: String(attempt) }), true);
    assert.deepEqual(s.retries, [rustCapacityId]);
    assert.deepEqual(s.requests.slice(-3), [`GET ${branchPath}`, `GET ${runPath}`, `POST ${rerunPath(rustCapacityId)}`]);
  }
});

test('a single macOS capacity cancellation is sufficient', () => {
  const s = setup();
  s.jobs.find(job => job.name === 'rust (macos-latest)').conclusion = 'success';
  for (const job of s.jobs.filter(job => job.conclusion === 'failure')) {
    s.annotations.set(job.id, [dependencyAnnotation('success', 'cancelled')]);
  }
  assert.equal(s.retry(), true);
  assert.deepEqual(s.retries, [8]);
});

function shardedSetup(archived, conclusion) {
  const s = setup();
  const first = s.jobs.find(job => job.name === 'rust (windows-latest)');
  first.name = 'rust (windows-latest, shard 1/2)';
  s.jobs.push({ ...first, name: 'rust (windows-latest, shard 2/2)', id: 10 });
  if (archived) {
    s.jobs.push({ ...first, name: 'rust (windows-latest, build)', id: 11 },
      { ...first, name: 'rust (windows-latest, checks)', id: 12 },
      { ...first, name: 'authority fence (ubuntu-latest)', id: 13, labels: ['ubuntu-24.04'] });
  }
  const steps = ['Check out Windows nextest verifier', 'Select Windows nextest artifacts',
    'Download Windows nextest evidence', 'Verify Windows nextest execution coverage'];
  for (const gate of s.jobs.filter(job => job.name.startsWith('verify ('))) {
    gate.steps = globalThis.structuredClone(gate.steps);
    gate.steps.at(-1).number += steps.length;
    gate.steps.splice(2, 0, ...steps.map((name, index) => ({
      name, number: index + 3, status: 'completed',
      conclusion: gate.name === 'verify (macos-latest)' && index === 3 ? conclusion : 'skipped',
    })));
  }
  if (archived) {
    for (const annotations of s.annotations.values()) {
      for (const annotation of annotations) {
        if (annotation.title === 'verify-needs') {
          annotation.message += ' windows_build=success windows_test=success authority_fence=success';
        }
      }
    }
  }
  return s;
}

test('the sharded workflow can retry capacity failures only when Windows coverage was skipped by the dependency gate', () => {
  for (const [archived, conclusion] of [[false, 'skipped'], [false, 'failure'], [true, 'skipped'], [true, 'failure']]) {
    assert.equal(shardedSetup(archived, conclusion).retry(), conclusion === 'skipped');
  }
});

test('PR, main-push and manual runs without macOS jobs never trigger a capacity retry', () => {
  for (const event of ['pull_request', 'push', 'workflow_dispatch']) {
    const s = shardedSetup(true, 'skipped');
    if (event === 'pull_request') s.openPull();
    else s.run.event = event;
    s.jobs = s.jobs.filter(job => !job.name.endsWith('(macos-latest)'));
    const reads = [`GET ${runPath}`, `GET ${runPath}/attempts/1/jobs?per_page=100`];
    assert.equal(s.jobs.length, 10);
    assert.equal(s.retry(), false);
    assert.deepEqual(s.requests.splice(0), reads);
    const checks = s.jobs.find(job => job.name === 'rust (windows-latest, checks)');
    const windowsFence = { ...checks, id: 14, name: 'authority fence (windows-latest)', labels: ['windows-latest'] };
    s.jobs.push(windowsFence);
    assert.equal(s.jobs.length, 11);
    for (const conclusion of ['failure', 'cancelled', 'skipped']) {
      windowsFence.conclusion = conclusion;
      assert.equal(s.retry(), false, `${event}: Windows fence ${conclusion}`);
      assert.deepEqual(s.requests.splice(0), reads);
    }
    windowsFence.conclusion = 'success';
    const offline = { ...checks, id: 15, name: UBUNTU_OFFLINE, labels: [RUST_UBUNTU_RUNNER] };
    s.jobs.push(offline);
    assert.equal(s.jobs.length, 12);
    for (const conclusion of ['success', 'failure', 'cancelled', 'skipped']) {
      offline.conclusion = conclusion;
      assert.equal(s.retry(), false, `${event}: Ubuntu offline ${conclusion}`);
      assert.deepEqual(s.requests.splice(0), reads);
    }
  }
});

test('the archived workflow requires the Linux authority fence job and never retries its failure', () => {
  const fence = s => s.jobs.find(job => job.name === 'authority fence (ubuntu-latest)');
  let s = shardedSetup(true, 'skipped');
  s.jobs.splice(s.jobs.indexOf(fence(s)), 1);
  assert.equal(s.retry(), false, 'the twelve-job layout without the fence is not the current workflow');
  s = shardedSetup(true, 'skipped');
  fence(s).conclusion = 'failure';
  assert.equal(s.retry(), false, 'a failed authority fence is a real failure, not hosted capacity');
  s = shardedSetup(true, 'skipped');
  for (const annotations of s.annotations.values()) {
    for (const annotation of annotations) {
      if (annotation.title === 'verify-needs') annotation.message = annotation.message.replace(' authority_fence=success', '');
    }
  }
  assert.equal(s.retry(), false, 'the gate message must report a successful authority fence');
  assert.deepEqual(s.retries, []);
});

test('retries the recorded main run whose verify jobs report an abandoned UI matrix', () => {
  // Attempt 1 GET responses for run 46854247845, trimmed to fields the watcher reads.
  const { run, workflowBlob, jobResponse, annotations } = JSON.parse(readFileSync(
    new URL('./fixtures/ci-capacity-abandoned-46854247845.json', import.meta.url), 'utf8',
  ));
  const path = `actions/runs/${run.id}`;
  const reads = new Map([
    [path, run],
    [`${path}/attempts/1/jobs?per_page=100`, jobResponse],
    ...Object.entries(annotations).map(([jobId, value]) => [`check-runs/${jobId}/annotations?per_page=100`, value]),
    [`contents/.github/workflows/ci.yml?ref=${run.head_sha}`, { type: 'file', sha: workflowBlob }],
    ['actions/workflows/ci.yml/runs?branch=main&event=push&per_page=100', { total_count: 1, workflow_runs: [run] }],
    ['actions/workflows/ci.yml/runs?branch=main&event=workflow_dispatch&per_page=100', { total_count: 0, workflow_runs: [] }],
    [branchPath, { ref: 'refs/heads/main', object: { type: 'commit', sha: run.head_sha } }],
  ]);
  const posts = [];
  assert.equal(retryCapacity({
    repository, defaultBranch: 'main', workflowBlob, runId: String(run.id), expectedAttempt: '1',
    api(_operation, request, method = 'GET') {
      if (method === 'POST') {
        posts.push(request);
        return;
      }
      assert.equal(method, 'GET');
      assert.ok(reads.has(request), `Unexpected GET ${request}`);
      return reads.get(request);
    },
  }), true);
  assert.deepEqual(posts, [rerunPath(143366538574)]);
});

test('the exact capacity annotation on an unassigned Windows worker still vetoes retry', () => {
  const s = setup();
  const worker = s.jobs.find(job => job.name === 'rust (windows-latest)');
  Object.assign(worker, { conclusion: 'cancelled', runner_id: 0, runner_name: '' });
  s.annotations.set(worker.id, fixture.capacityAnnotations);
  assert.equal(s.retry(), false);
  assert.deepEqual(s.retries, []);
});

test('verify needs the exact dependency annotation and cannot have other failures', () => {
  const [generic] = fixture.gateAnnotations;
  const matching = dependencyAnnotation('cancelled', 'cancelled');
  for (const annotations of [
    [generic],
    [generic, { ...matching, title: 'other' }],
    [generic, dependencyAnnotation('success', 'cancelled')],
    [generic, dependencyAnnotation('cancelled', 'failure')],
    [generic, { ...matching, message: 'dependency results: rust=abandoned ui=cancelled extra' }],
    [matching, { ...generic, message: 'Runner failed.' }],
    [matching, generic, { ...generic, message: 'Runner failed.' }],
  ]) {
    const s = setup();
    s.annotations.set(3, annotations);
    assert.equal(s.retry(), false, JSON.stringify(annotations));
    assert.deepEqual(s.retries, []);
  }
});

test('an abandoned dependency result requires a capacity cancellation in that matrix', () => {
  const s = setup();
  s.jobs.find(job => job.name === 'rust (macos-latest)').conclusion = 'success';
  for (const job of s.jobs.filter(job => job.conclusion === 'failure')) {
    s.annotations.set(job.id, [dependencyAnnotation('abandoned', 'abandoned')]);
  }
  assert.equal(s.retry(), false);
  assert.deepEqual(s.retries, []);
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

test('a PR with a genuine Windows failure needs only run and job metadata', () => {
  const s = setup();
  s.openPull();
  s.jobs.find(job => job.name === 'rust (windows-latest)').conclusion = 'failure';
  assert.equal(s.retry(), false);
  assert.deepEqual(s.requests, [`GET ${runPath}`, `GET ${runPath}/attempts/1/jobs?per_page=100`]);
  assert.deepEqual(s.retries, []);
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
  const annotations = 'check-runs/7/annotations?per_page=100';
  assert.deepEqual(s.runWatcher(path => path === annotations ? {
    status: 1, stdout: 'HTTP/2.0 429 Too Many Requests\n\n{"message":"API rate limit exceeded"}',
  } : undefined), {
    exitCode: 0, messages: ['::warning::Capacity retry: check annotations (HTTP 429).'],
  });
  assert.equal(s.requests.at(-1), `GET ${runPath}/attempts/1/jobs?per_page=100`);
  assert.deepEqual(s.retries, []);
});

test('an eligible PR reads PR state and annotations through gh with the job token', () => {
  const s = setup();
  s.openPull();
  assert.deepEqual(s.runWatcher(), {
    exitCode: 0, messages: ['Requested a retry for hosted macOS capacity cancellations.'],
  });
  assert.deepEqual(s.requests.filter(request => request.endsWith(prPath)), [`GET ${prPath}`, `GET ${prPath}`]);
  assert.ok(s.requests.includes('GET check-runs/7/annotations?per_page=100'));
  assert.deepEqual(s.retries, [rustCapacityId]);
});

test('HTTP errors emit only the operation and HTTP status and exit successfully', () => {
  const privateText = '\n::error::untrusted response text';
  const s = setup();
  s.openPull();
  assert.deepEqual(s.runWatcher(path => path === prPath ? {
    status: 1,
    stdout: `HTTP/2.0 403 Forbidden\r\nX-Detail: ${privateText}\r\n\r\n${privateText}`,
    stderr: privateText,
  } : undefined), {
    exitCode: 0, messages: ['::warning::Capacity retry: pull request (HTTP 403).'],
  });
  assert.deepEqual(s.retries, []);
});

test('missing gh, timeouts, and unusable responses emit a fixed error and fail the watcher', () => {
  const privateText = '\n::error::untrusted subprocess output';
  for (const [scenario, response] of [
    ['missing executable', { status: null, stdout: null, error: Object.assign(new Error(privateText), { code: 'ENOENT' }) }],
    ['timeout after partial output', {
      status: null, stdout: 'HTTP/2.0 503 Service Unavailable\n',
      error: Object.assign(new Error(privateText), { code: 'ETIMEDOUT' }),
    }],
    ['non-HTTP error', { status: 1, stdout: privateText }],
    ['nonzero exit after HTTP success', { status: 1, stdout: 'HTTP/2.0 200 OK\n\n{}' }],
    ['malformed HTTP status', { status: 0, stdout: 'HTTP/2.0 4000 Invalid\n\n{}' }],
    ['malformed JSON', { status: 0, stdout: `HTTP/2.0 200 OK\n\n${privateText}` }],
    ['JSON without a response object', { status: 0, stdout: 'HTTP/2.0 200 OK\n\nnull' }],
  ]) {
    const s = setup();
    assert.deepEqual(s.runWatcher(path => path === runPath ? { ...response, stderr: privateText } : undefined), {
      exitCode: 1, messages: ['::error::Capacity retry: GitHub CLI did not complete a valid API request.'],
    }, scenario);
    assert.deepEqual(s.retries, [], scenario);
  }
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

test('rechecks the live run after classification and refuses a completed attempt three or an active attempt', () => {
  for (const liveChange of [{ run_attempt: 3 }, { status: 'in_progress' }]) {
    const s = setup();
    s.run.run_attempt = 2;
    const original = s.annotations.get.bind(s.annotations);
    s.annotations.get = key => {
      s.latest = { ...s.run, ...liveChange };
      return original(key);
    };
    assert.equal(s.retry({ expectedAttempt: '2' }), false);
    assert.deepEqual(s.retries, []);
    assert.equal(s.requests.at(-1), `GET ${runPath}`);
    assert.equal(s.requests.filter(request => request === `GET ${runPath}`).length, 2);
  }
});

test('returns success after the first accepted POST even if the run GET would still be stale', () => {
  const s = setup();
  s.onPost = () => {
    if (s.retries.length > 1) throw new Error('403: Only jobs from the current attempt can be re-run');
    s.latest = { ...s.run };
  };
  assert.equal(s.retry(), true);
  assert.deepEqual(s.retries, [rustCapacityId]);
  assert.equal(s.requests.filter(request => request === `GET ${runPath}`).length, 2);
  assert.equal(s.requests.at(-1), `POST ${rerunPath(rustCapacityId)}`);
});

test('fresh classification retries a copied cancellation at attempt two only with its annotation', () => {
  for (const annotationCopied of [true, false]) {
    const s = setup();
    assert.equal(s.retry(), true);
    assert.deepEqual(s.retries, [rustCapacityId]);

    s.run.run_attempt = 2;
    const rust = s.jobs.find(job => job.name === 'rust (macos-latest)');
    Object.assign(rust, { id: 10, conclusion: 'success' });
    const ui = s.jobs.find(job => job.name === 'ui (macos-latest)');
    const acquisitionAnnotations = s.annotations.get(ui.id);
    ui.id = 11;
    if (annotationCopied) s.annotations.set(ui.id, acquisitionAnnotations);
    for (const job of s.jobs.filter(job => job.conclusion === 'failure')) {
      job.id += 20;
      s.annotations.set(job.id, [dependencyAnnotation('success', 'cancelled')]);
    }

    const secondAttemptRequestStart = s.requests.length;
    assert.equal(s.retry({ expectedAttempt: '2' }), annotationCopied);
    const secondAttemptRequests = s.requests.slice(secondAttemptRequestStart);
    assert.ok(secondAttemptRequests.includes(`GET ${runPath}/attempts/2/jobs?per_page=100`));
    assert.ok(secondAttemptRequests.includes(`GET check-runs/${ui.id}/annotations?per_page=100`));
    const expectedRetries = annotationCopied ? [rustCapacityId, ui.id] : [rustCapacityId];
    assert.deepEqual(s.retries, expectedRetries);

    s.run.run_attempt = 3;
    const requestCount = s.requests.length;
    assert.equal(s.retry({ expectedAttempt: '3' }), false);
    assert.equal(s.requests.length, requestCount);
    assert.deepEqual(s.retries, expectedRetries);
  }
});

test('retries current open PRs with the trusted CI definition and leaves superseded PRs alone', () => {
  for (const [prState, prHead, baseBlob, expected] of [
    ['open', head, workflowBlob, true],
    ['closed', head, workflowBlob, false],
    ['open', 'c'.repeat(40), workflowBlob, false],
    ['open', head, 'c'.repeat(40), false],
  ]) {
    const s = setup();
    s.openPull();
    s.pr = { state: prState, head: { sha: prHead }, base: { ref: 'main', repo: { full_name: repository } } };
    s.blobs.set(base, baseBlob);
    assert.equal(s.retry(), expected);
    assert.deepEqual(s.retries, expected ? [rustCapacityId] : []);
  }
});

test('declines a PR with matching abandoned reports when its CI definition differs from main', () => {
  const s = setup();
  s.openPull();
  s.jobs.find(job => job.name === 'ui (macos-latest)').conclusion = 'success';
  for (const job of s.jobs.filter(job => job.conclusion === 'failure')) {
    s.annotations.set(job.id, [dependencyAnnotation('abandoned', 'success')]);
  }
  s.blobs.set(head, advancedHead);
  assert.equal(s.retry(), false);
  assert.equal(s.requests.at(-1), `GET contents/.github/workflows/ci.yml?ref=${head}`);
  assert.deepEqual(s.retries, []);
});

test('a PR head or branch ref that advances after run listing vetoes a retry', () => {
  for (const event of ['pull_request', 'push', 'workflow_dispatch']) {
    const s = setup();
    if (event === 'pull_request') s.openPull();
    s.run.event = event;
    s.onList = () => {
      if (s.pr) s.pr.head.sha = advancedHead;
      else s.branchHead = advancedHead;
    };
    assert.equal(s.retry(), false);
    assert.deepEqual(s.retries, []);
    assert.equal(s.requests.at(-1), `GET ${s.pr ? prPath : branchPath}`);
  }
});

test('a newer run on the PR branch vetoes retry across heads and PR associations', () => {
  for (const [sha, pull_requests] of [[head, [{ number: 123 }]], [advancedHead, []], [advancedHead, [{ number: 124 }]]]) {
    const s = setup();
    s.openPull();
    s.otherRuns.push({ ...s.run, id: id + 1, run_number: s.run.run_number + 1, head_sha: sha, status: 'queued', pull_requests });
    assert.equal(s.retry(), false);
    assert.deepEqual(s.retries, []);
  }
});

test('freshness compares run_number first and created_at only to break ties', () => {
  for (const [numberOffset, idOffset, time, expected] of [
    [1, -1, '2026-12-01T16:12:42Z', false],
    [-1, 1, '2026-12-01T16:12:44Z', true],
    [0, -1, '2026-12-01T16:12:44Z', false],
    [0, 1, '2026-12-01T16:12:42Z', true],
  ]) {
    const s = setup();
    s.otherRuns.push({ ...s.run, id: id + idOffset, run_number: s.run.run_number + numberOffset, created_at: time });
    assert.equal(s.retry(), expected);
    assert.deepEqual(s.retries, expected ? [rustCapacityId] : []);
  }
});

test('newer main CI at a different head vetoes retry for both push and manual runs', () => {
  for (const event of ['push', 'workflow_dispatch']) {
    const s = setup();
    s.otherRuns.push({ ...s.run, id: id + 1, run_number: s.run.run_number + 1, head_sha: advancedHead, event });
    assert.equal(s.retry(), false);
    assert.deepEqual(s.retries, []);
  }
});

test('a full newest page suffices even when the branch has more CI history', () => {
  const s = setup();
  s.otherRuns = Array.from({ length: 99 }, (_, index) => ({
    ...s.run, id: id - index - 1, run_number: s.run.run_number - index - 1,
  }));
  s.runCount = 499;
  assert.equal(s.retry(), true);
  assert.deepEqual(s.retries, [rustCapacityId]);
});

test('an unavailable or truncated run page stops before requesting a retry', () => {
  const s = setup();
  s.runCount = 2;
  assert.equal(s.retry(), false);
  assert.deepEqual(s.retries, []);

  s.onList = () => { throw new Error('Run list unavailable'); };
  assert.throws(() => s.retry(), /Run list unavailable/);
  assert.deepEqual(s.retries, []);
});

test('a fork run with no GitHub PR association is skipped', () => {
  const s = setup();
  s.openPull();
  s.run.head_repository = { full_name: 'contributor/arxcovo' };
  s.run.pull_requests = [];
  assert.equal(s.retry(), false);
  assert.deepEqual(s.retries, []);
  assert.deepEqual(s.requests, [`GET ${runPath}`]);
});
