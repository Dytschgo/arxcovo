// Offline tests with a synthetic GitHub, worker and clock. Nothing here opens a network connection.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, generateKeyPairSync, verify } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { LIMITS, parseConfig, routeLabel } from '../tools/actions/config.mjs';
import { runCycle } from '../tools/actions/cycle.mjs';
import { checkProgram, isTrusted, openState, readPrivateFile } from '../tools/actions/files.mjs';
import { API_VERSION, createGitHub, loadAppKey } from '../tools/actions/github.mjs';
import { checkHost, main } from '../tools/actions/runner.mjs';
import { startWorker } from '../tools/actions/worker.mjs';

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const TOKEN = 'synthetic-installation-token-0001';
const JIT = Buffer.from('synthetic jit configuration').toString('base64');
const LEAK = 'synthetic-response-text';
const SHA = 'a'.repeat(40);
const WORKFLOW = 'name: synthetic\n';
const RUN = 7001;
const JOB = 8001;
const RUNNER = 9001;
const NAME = `arxcovo-${'1'.repeat(32)}`;
const scratch = mkdtempSync(join(realpathSync(tmpdir()), 'actions-runner-'));
after(() => rmSync(scratch, { recursive: true, force: true }));

function configObject() {
  return {
    version: 1,
    enabled: true,
    organization: { login: 'example-org', id: 11 },
    repository: { name: 'private-repo', id: 22 },
    runnerGroupId: 33,
    workflow: {
      id: 44, path: '.github/workflows/vm.yml', branch: 'main', jobName: 'vm build', jobKey: 'build',
      sha256: createHash('sha256').update(WORKFLOW).digest('hex'),
    },
    actorIds: [55],
    events: ['workflow_dispatch', 'push'],
    app: { id: 66, installationId: 77, privateKeyPath: '/home/example/runner/app.pem' },
    worker: { binary: '/opt/example/arxd', sha256: 'b'.repeat(64), serverConfig: '/home/example/runner/server.json' },
    stateDirectory: '/home/example/runner/state',
  };
}
const config = parseConfig(JSON.stringify(configObject()));
const ROUTE = routeLabel(config, RUN, 1);

/** Holds GitHub's state. Tests change `world` or replace single answers through `override`. */
function fakeGitHub() {
  const permissions = { actions: 'read', contents: 'read', metadata: 'read', organization_self_hosted_runners: 'write' };
  const repository = {
    id: 22, full_name: 'example-org/private-repo', private: true, visibility: 'private', fork: false,
    archived: false, disabled: false, owner: { id: 11, type: 'Organization' },
  };
  const world = {
    repository,
    installation: {
      id: 77, app_id: 66, target_type: 'Organization', account: { id: 11 }, suspended_at: null, permissions: { ...permissions },
    },
    token: {
      token: TOKEN, permissions: { ...permissions }, repository_selection: 'selected', repositories: [{ id: 22 }],
      expires_at: new Date(3_600_000).toISOString(),
    },
    branch: { name: 'main', protected: true, commit: { sha: SHA } },
    workflow: { id: 44, path: '.github/workflows/vm.yml', state: 'active' },
    file: { type: 'file', path: '.github/workflows/vm.yml', encoding: 'base64', content: Buffer.from(WORKFLOW).toString('base64') },
    group: {
      id: 33, default: false, inherited: false, allows_public_repositories: false, visibility: 'selected',
      restricted_to_workflows: true, selected_workflows: ['example-org/private-repo/.github/workflows/vm.yml@refs/heads/main'],
    },
    groupRepositories: [{ id: 22, private: true }],
    run: {
      id: RUN, run_attempt: 1, workflow_id: 44, path: '.github/workflows/vm.yml', event: 'workflow_dispatch', status: 'queued',
      conclusion: null, head_branch: 'main', head_sha: SHA, repository: { id: 22 }, head_repository: { id: 22, fork: false },
      pull_requests: [], referenced_workflows: [], actor: { id: 55, type: 'User' }, triggering_actor: { id: 55, type: 'User' },
      display_title: LEAK,
    },
    job: {
      id: JOB, run_id: RUN, run_attempt: 1, head_sha: SHA, head_branch: 'main', name: 'vm build', status: 'queued',
      conclusion: null, labels: [ROUTE], runner_id: 0, runner_name: '',
    },
    otherJobs: [],
    runner: null,
    jitBody: null,
  };
  const calls = [];
  const overrides = [];
  const json = (status, value, headers = {}) => new globalThis.Response(value === null ? null : JSON.stringify(value), { status, headers });
  const page = (field, items) => json(200, { total_count: items.length, [field]: items });

  function answer(method, path, body) {
    const repo = '/repos/example-org/private-repo';
    const org = '/orgs/example-org/actions';
    switch (`${method} ${path}`) {
      case 'GET /app/installations/77': return json(200, world.installation);
      case 'POST /app/installations/77/access_tokens': return json(201, world.token);
      case 'DELETE /installation/token': return json(204, null);
      case `GET ${repo}`: return json(200, world.repository);
      case `GET ${repo}/branches/main`: return json(200, world.branch);
      case `GET ${repo}/actions/workflows/44`: return json(200, world.workflow);
      case `GET ${repo}/contents/.github/workflows/vm.yml`: return json(200, world.file);
      case `GET ${repo}/actions/workflows/44/runs`: return page('workflow_runs', world.run ? [world.run] : []);
      case `GET ${repo}/actions/runs/${RUN}`: return json(200, world.run);
      case `GET ${repo}/actions/runs/${RUN}/attempts/1/jobs`: return page('jobs', [world.job, ...world.otherJobs]);
      case `GET ${repo}/actions/jobs/${JOB}`: return json(200, world.job);
      case `GET ${org}/runner-groups/33`: return json(200, world.group);
      case `GET ${org}/runner-groups/33/repositories`: return page('repositories', world.groupRepositories);
      case `POST ${org}/runners/generate-jitconfig`:
        world.jitBody = body;
        world.runner = {
          id: RUNNER, name: body.name, runner_group_id: body.runner_group_id, status: 'offline', busy: false, ephemeral: true,
          labels: body.labels.map(name => ({ name, type: 'custom' })),
        };
        return json(201, { runner: world.runner, encoded_jit_config: JIT });
      case `GET ${org}/runners/${RUNNER}`: return world.runner ? json(200, world.runner) : json(404, { message: LEAK });
      case `GET ${org}/runners`: return page('runners', world.runner ? [world.runner] : []);
      case `DELETE ${org}/runners/${RUNNER}`:
        if (world.runner?.busy) return json(422, { message: LEAK });
        world.runner = null;
        return json(204, null);
      default: return json(500, { message: LEAK });
    }
  }
  return {
    world, calls, json,
    override(method, suffix, reply) {
      overrides.push({ method, suffix, reply });
    },
    count: (method, suffix) => calls.filter(call => call.method === method && call.path.endsWith(suffix)).length,
    async fetch(url, options) {
      const { origin, pathname } = new URL(url);
      const call = { method: options.method, path: pathname, url, options };
      calls.push(call);
      assert.equal(origin, 'https://api.github.com');
      assert.equal(options.redirect, 'manual');
      assert.equal(options.headers['x-github-api-version'], API_VERSION);
      const match = overrides.find(entry => entry.method === options.method && pathname.endsWith(entry.suffix));
      const replaced = match?.reply(call);
      return replaced ?? answer(options.method, pathname, options.body && JSON.parse(options.body));
    },
  };
}

function fakeWorker({ ready = true, onProvide = () => {}, onClose } = {}) {
  const readiness = Promise.withResolvers();
  const exit = Promise.withResolvers();
  const worker = {
    ready: readiness.promise, exit: exit.promise, isReady: false, result: null, provided: [], closed: 0, killed: 0,
    end(clean, completed = clean) {
      worker.result ??= { clean, completed, started: true };
      exit.resolve();
    },
    provide(encoded) {
      worker.provided.push(encoded);
      onProvide(worker);
    },
    close() {
      worker.closed += 1;
      if (onClose) onClose(worker);
      else worker.end(true);
    },
    kill() {
      worker.killed += 1;
    },
  };
  if (ready) {
    worker.isReady = true;
    readiness.resolve();
  }
  return worker;
}

let cases = 0;
function harness({ worker = {}, onTick = () => {} } = {}) {
  const github = fakeGitHub();
  const directory = join(scratch, `state-${cases += 1}`);
  mkdirSync(directory, { mode: 0o700 });
  const controller = new globalThis.AbortController();
  const h = { github, world: github.world, directory, controller, workers: [], now: 0, ticks: 0 };
  h.clock = {
    now: () => h.now,
    async sleep(ms, signal) {
      await new Promise(resolve => { globalThis.setImmediate(resolve); });
      if (signal?.aborted) return;
      h.now += ms;
      h.ticks += 1;
      onTick(h);
    },
  };
  h.run = () => runCycle({
    config,
    github: createGitHub({ config, key: loadAppKey(privateKey.export({ type: 'pkcs8', format: 'pem' })), now: () => h.now, fetch: github.fetch }),
    state: openState(directory),
    launchWorker() {
      h.workers.push(fakeWorker(typeof worker === 'function' ? worker(h) : worker));
      return h.workers.at(-1);
    },
    signal: controller.signal,
    clock: h.clock,
    randomName: () => NAME,
  });
  h.files = () => readdirSync(directory).sort();
  h.journal = () => readFileSync(join(directory, `claim-22-${JOB}-1.jsonl`), 'utf8').trim().split('\n').map(line => JSON.parse(line));
  return h;
}
function pickUp(world) {
  Object.assign(world.job, { status: 'in_progress', runner_id: RUNNER, runner_name: NAME });
  world.runner.busy = true;
}
function complete(world, conclusion = 'success') {
  Object.assign(world.job, { status: 'completed', conclusion, runner_id: RUNNER, runner_name: NAME });
  world.runner = null; // GitHub removes an ephemeral runner after its job.
}
const claimFile = `claim-22-${JOB}-1.jsonl`;

test('serves one job, passes only the JIT line to the worker and leaves only the claim', async () => {
  const h = harness({
    onTick({ ticks, world, workers }) {
      if (ticks === 1) pickUp(world);
      if (ticks === 3) complete(world);
      if (ticks === 4) workers[0].end(true);
    },
  });
  const result = await h.run();
  assert.deepEqual(result, { outcome: 'completed', conclusion: 'success', settled: true, runId: RUN, jobId: JOB, runAttempt: 1, refused: {} });
  assert.deepEqual(h.workers[0].provided, [JIT]);
  assert.deepEqual(h.world.jitBody, { name: NAME, runner_group_id: 33, labels: [ROUTE] });
  assert.deepEqual(h.files(), [claimFile]);
  assert.deepEqual(h.journal().map(entry => entry.event), ['claimed', 'registering', 'registered', 'picked-up', 'finished']);
  assert.equal(h.github.count('DELETE', '/installation/token'), 1);

  const mint = h.github.calls.find(call => call.path.endsWith('/access_tokens'));
  assert.deepEqual(JSON.parse(mint.options.body).repository_ids, [22]);
  const [head, claims, signature] = mint.options.headers.authorization.slice('Bearer '.length).split('.');
  assert.ok(verify('RSA-SHA256', Buffer.from(`${head}.${claims}`), publicKey, Buffer.from(signature, 'base64url')));
  assert.deepEqual(JSON.parse(Buffer.from(claims, 'base64url')), { iat: -60, exp: 300, iss: '66' });
});

test('reports a failed job as served, also when the worker ends before GitHub shows completion', async () => {
  const h = harness({
    worker: { onProvide: worker => worker.end(true) },
    onTick: ({ ticks, world }) => ticks === 2 && complete(world, 'failure'),
  });
  const result = await h.run();
  assert.equal(result.outcome, 'completed');
  assert.equal(result.conclusion, 'failure');
});

test('stops when the worker ends but GitHub never confirms the job', async () => {
  const h = harness({ worker: { onProvide: worker => worker.end(true) } });
  const result = await h.run();
  assert.equal(result.outcome, 'completion-unconfirmed');
  assert.ok(h.now <= LIMITS.settle + LIMITS.pickupPoll);
  assert.equal(h.world.runner, null);
});

test('refuses unsafe repository, group, branch, workflow and App settings before starting a VM', async () => {
  const group = [
    [{ allows_public_repositories: true }, 'group-allows-public'], [{ visibility: 'all' }, 'group-repositories'],
    [{ restricted_to_workflows: false }, 'group-workflows'], [{ selected_workflows: undefined }, 'group-workflows'],
    [{ selected_workflows: ['example-org/private-repo/.github/workflows/vm.yml@refs/heads/other'] }, 'group-workflows'],
    [{ default: true }, 'group-identity'], [{ inherited: true }, 'group-identity'],
  ].map(([change, code]) => [world => Object.assign(world.group, change), code]);
  const changes = [
    ...group,
    [world => world.group.selected_workflows.push('example-org/other/.github/workflows/a.yml@refs/heads/main'), 'group-workflows'],
    [world => world.groupRepositories.push({ id: 23, private: true }), 'group-repositories'],
    [world => Object.assign(world.repository, { private: false, visibility: 'public' }), 'repository-not-private'],
    [world => { world.repository.visibility = 'internal'; }, 'repository-not-private'],
    [world => { world.repository.id = 23; }, 'repository-identity'],
    [world => { world.repository.owner.type = 'User'; }, 'repository-identity'],
    [world => { world.repository.fork = true; }, 'repository-state'],
    [world => { world.branch.protected = false; }, 'branch-not-protected'],
    [world => { world.workflow.state = 'disabled_manually'; }, 'workflow-identity'],
    [world => { world.file.content = Buffer.from('name: changed\n').toString('base64'); }, 'workflow-not-reviewed'],
    [world => { world.installation.account.id = 12; }, 'app-installation'],
    [world => { world.installation.permissions.contents = 'write'; }, 'app-permissions'],
    [world => { world.installation.permissions.administration = 'write'; }, 'app-permissions'],
    [world => { world.token.repositories.push({ id: 23 }); }, 'app-token'],
    [world => { world.token.repository_selection = 'all'; }, 'app-token'],
    [world => { world.token.expires_at = new Date(60_000).toISOString(); }, 'app-token'],
  ];
  for (const [change, code] of changes) {
    const h = harness();
    change(h.world);
    assert.deepEqual(await h.run(), { outcome: code, settled: true });
    assert.equal(h.workers.length, 0, code);
    assert.deepEqual(h.files(), [], code);
    if (code === 'app-token') assert.equal(h.github.count('DELETE', '/installation/token'), 1);
  }
});

test('skips untrusted runs and jobs without starting a VM', async () => {
  const changes = [
    [world => { world.run.event = 'pull_request'; }, 'run-event'],
    [world => { world.run.event = 'schedule'; }, 'run-event'],
    [world => { world.run.head_repository = { id: 99, fork: true }; }, 'run-from-fork'],
    [world => { world.run.head_repository = null; }, 'run-from-fork'],
    [world => { world.run.pull_requests = [{ id: 1 }]; }, 'run-from-pull-request'],
    [world => { world.run.pull_requests = null; }, 'run-from-pull-request'],
    [world => { world.run.head_branch = 'feature'; }, 'run-ref'],
    [world => { world.run.head_sha = 'c'.repeat(40); }, 'run-ref'],
    [world => { world.run.actor.id = 56; }, 'run-actor'],
    [world => { world.run.triggering_actor = { id: 56, type: 'User' }; }, 'run-actor'],
    [world => { world.run.actor.type = 'Bot'; }, 'run-actor'],
    [world => { world.run.workflow_id = 45; }, 'run-workflow'],
    [world => { world.run.path = '.github/workflows/vm.yml@refs/tags/main'; }, 'run-workflow'],
    [world => { world.run.referenced_workflows = [{ path: 'x' }]; }, 'run-reusable-workflow'],
    [world => { world.job.labels = ['self-hosted', ROUTE]; }, 'job-labels'],
    [world => { world.job.labels = [routeLabel(config, RUN, 2)]; }, 'job-labels'],
    [world => { world.job.run_attempt = 2; }, 'job-identity'],
    [world => { world.job.runner_id = 5; }, 'job-already-assigned'],
    [world => { world.otherJobs = [{ ...world.job, id: 8002 }]; }, 'job-ambiguous'],
    [world => { world.otherJobs = [{ ...world.job, id: 8002, name: 'other' }]; }, 'job-ambiguous'],
  ];
  for (const [change, code] of changes) {
    const h = harness();
    change(h.world);
    assert.deepEqual(await h.run(), { outcome: 'idle', settled: true, refused: { [code]: 1 } });
    assert.equal(h.workers.length, 0, code);
    assert.deepEqual(h.files(), [], code);
  }
  for (const change of [world => { world.run = null; }, world => { world.job.name = 'lint'; }, world => { world.job.status = 'waiting'; }]) {
    const h = harness();
    change(h.world);
    assert.deepEqual(await h.run(), { outcome: 'idle', settled: true, refused: {} });
  }
});

test('checks everything again after the VM boots and registers nothing when it changed', async () => {
  const changes = [
    [world => { world.job.status = 'completed'; }, 'job-changed'],
    [world => { world.run.run_attempt = 2; }, 'run-changed'],
    [world => { world.run.triggering_actor.id = 56; }, 'run-actor'],
    [world => { world.group.restricted_to_workflows = false; }, 'group-workflows'],
    [world => { world.repository.visibility = 'public'; }, 'repository-not-private'],
  ];
  for (const [change, code] of changes) {
    const h = harness({ worker: ({ world }) => { change(world); return {}; } });
    const result = await h.run();
    assert.equal(result.outcome, code);
    assert.equal(result.settled, true);
    assert.equal(h.github.count('POST', '/generate-jitconfig'), 0);
    assert.equal(h.workers[0].closed, 1);
  }
  // A newer commit on the branch is normal and does not invalidate the admitted one.
  const h = harness({
    worker: ({ world }) => { world.branch.commit.sha = 'd'.repeat(40); return { onProvide: worker => { complete(world); worker.end(true); } }; },
  });
  assert.equal((await h.run()).outcome, 'completed');
});

test('stops promptly on cancellation, a wrong runner, a stray job and an abort', async () => {
  const other = world => Object.assign(world.job, { status: 'in_progress', runner_id: 1234, runner_name: 'other' });
  const cases = [
    ['job-cancelled', h => h.ticks === 2 && Object.assign(h.world.job, { status: 'completed', conclusion: 'cancelled' })],
    ['runner-mismatch', h => h.ticks === 2 && other(h.world)],
    ['runner-took-other-job', h => {
      if (h.ticks === 1) h.world.runner.busy = true;
      if (h.ticks === 6) h.world.runner.busy = false;
    }],
    ['job-not-served', h => h.ticks === 2 && Object.assign(h.world.job, { status: 'completed', conclusion: 'skipped' })],
    ['aborted', h => {
      if (h.ticks === 1) pickUp(h.world);
      if (h.ticks === 2) { h.world.runner.busy = false; h.controller.abort(); }
    }],
  ];
  for (const [code, onTick] of cases) {
    const h = harness({ onTick });
    const result = await h.run();
    assert.equal(result.outcome, code);
    assert.equal(result.settled, true, code);
    assert.equal(h.workers[0].closed, 1, code);
    assert.equal(h.world.runner, null, code);
    assert.ok(h.now <= LIMITS.cleanup, code);
  }
});

test('enforces the ready, pickup and job limits', async () => {
  const never = harness({ worker: { ready: false } });
  assert.equal((await never.run()).outcome, 'worker-not-ready');
  assert.equal(never.github.count('POST', '/generate-jitconfig'), 0);

  const idle = harness();
  assert.equal((await idle.run()).outcome, 'pickup-timeout');
  assert.equal(idle.now, LIMITS.pickup);
  assert.equal(idle.world.runner, null);

  const long = harness({
    worker: h => ({ onClose: worker => { h.world.runner.busy = false; worker.end(true); } }),
    onTick: ({ ticks, world }) => ticks === 1 && pickUp(world),
  });
  assert.equal((await long.run()).outcome, 'job-timeout');
  assert.ok(long.now <= LIMITS.job + LIMITS.jobPoll * 2);
});

test('keeps the block when the VM or the runner cannot be confirmed gone', async () => {
  const stuck = harness({ worker: { onClose: () => {} } });
  const result = await stuck.run();
  assert.equal(result.settled, false);
  assert.equal(stuck.workers[0].killed, 1);
  assert.deepEqual(stuck.files(), ['active', claimFile]);
  await assert.rejects(stuck.run(), { code: 'unresolved-attempt' });
  assert.equal(stuck.workers.length, 1);

  const busy = harness({
    onTick: h => {
      if (h.ticks === 1) pickUp(h.world);
      if (h.ticks === 2) h.controller.abort();
    },
  });
  assert.deepEqual([(await busy.run()).settled, busy.world.runner.busy], [false, true]);

  // A failed worker says nothing about its VM, even when the job itself succeeded.
  const failed = harness({ worker: ({ world }) => ({ onProvide: worker => { complete(world); worker.end(false); } }) });
  assert.equal((await failed.run()).settled, false);
});

test('a worker that stopped during registration receives no configuration', async () => {
  const h = harness();
  h.github.override('POST', '/generate-jitconfig', () => { h.workers[0].end(true, false); });
  const result = await h.run();
  assert.deepEqual([result.outcome, result.settled], ['worker-failed', true]);
  assert.deepEqual(h.workers[0].provided, []);
  assert.equal(h.world.runner, null);
});

test('confirmed removal cannot certify a successful runner', async () => {
  const h = harness({ worker: ({ world }) => ({ onProvide: worker => { complete(world); worker.end(true, false); } }) });
  const result = await h.run();
  assert.deepEqual([result.outcome, result.settled], ['worker-failed', true]);
  assert.deepEqual(h.files(), [claimFile]);
});

test('a delete is sent once and a 404 needs a matching empty listing', async () => {
  for (const [status, absent, settled] of [[404, true, true], [404, false, false], [422, false, false]]) {
    const h = harness();
    h.github.override('DELETE', `/runners/${RUNNER}`, () => {
      if (absent) h.world.runner = null;
      return h.github.json(status, { message: LEAK });
    });
    assert.equal((await h.run()).settled, settled);
    assert.equal(h.github.count('DELETE', `/runners/${RUNNER}`), 1);
  }
});

test('never deletes a runner whose identity differs', async () => {
  for (const change of [{ name: 'someone-else' }, { runner_group_id: 34 }, { labels: [{ name: 'other' }] }]) {
    const h = harness({ onTick: ({ ticks, world }) => ticks === 1 && Object.assign(world.runner, change) });
    const result = await h.run();
    assert.equal(result.settled, false);
    assert.equal(h.github.count('DELETE', `/runners/${RUNNER}`), 0);
  }
});

test('never repeats an unclear registration', async () => {
  // Lost answer, runner exists: found by its random name and removed.
  const lost = harness();
  lost.github.override('POST', '/generate-jitconfig', call => {
    const body = JSON.parse(call.options.body);
    lost.world.runner = { id: RUNNER, name: body.name, runner_group_id: 33, busy: false, labels: [{ name: ROUTE }] };
    throw new TypeError(LEAK);
  });
  assert.deepEqual([(await lost.run()).settled, lost.world.runner], [true, null]);
  assert.equal(lost.github.count('POST', '/generate-jitconfig'), 1);
  assert.deepEqual(lost.workers[0].provided, []);

  // Lost answer, nothing listed: it may still appear, so the owner has to look.
  const unknown = harness();
  unknown.github.override('POST', '/generate-jitconfig', () => { throw new TypeError(LEAK); });
  const result = await unknown.run();
  assert.deepEqual([result.outcome, result.settled], ['github-unreachable', false]);
  assert.equal(unknown.github.count('POST', '/generate-jitconfig'), 1);
  assert.deepEqual(unknown.journal()[1], { event: 'registering', runnerName: NAME });

  // A definite refusal created nothing.
  const refused = harness();
  refused.github.override('POST', '/generate-jitconfig', () => refused.github.json(422, { message: LEAK }));
  assert.equal((await refused.run()).settled, true);
});

test('removes the runner and sends nothing when the JIT answer is malformed', async () => {
  for (const change of [
    { encoded_jit_config: `${JIT}\nextra` }, { encoded_jit_config: 'A'.repeat(65_540) }, { encoded_jit_config: undefined },
  ]) {
    const h = harness();
    h.github.override('POST', '/generate-jitconfig', () => {
      h.world.runner = { id: RUNNER, name: NAME, runner_group_id: 33, busy: false, labels: [{ name: ROUTE }] };
      return h.github.json(201, { runner: h.world.runner, encoded_jit_config: JIT, ...change });
    });
    const result = await h.run();
    assert.deepEqual([result.outcome, result.settled], ['jit-format', true]);
    assert.deepEqual(h.workers[0].provided, []);
    assert.equal(h.world.runner, null);
  }
});

test('serves a claimed job attempt never again, also after a crash', async () => {
  const h = harness({ worker: { onProvide: worker => worker.end(false) } });
  await h.run();
  rmSync(join(h.directory, 'active')); // The owner looked and settled it.
  h.world.runner = null;
  assert.deepEqual(await h.run(), { outcome: 'idle', settled: true, refused: {} });
  assert.equal(h.workers.length, 1);

  const job = { repositoryId: 22, jobId: 1, runAttempt: 1 };
  const directory = join(scratch, 'claims');
  mkdirSync(directory);
  const claim = openState(directory).claim(job);
  assert.ok(claim);
  assert.equal(openState(directory).claim(job), null);
  assert.equal(openState(directory).isClaimed(job), true);
  assert.ok(openState(directory).isClaimed({ ...job, runAttempt: 2 }) === false);
  claim.close();
});

test('stops all GitHub calls at a rate limit, a redirect or an oversized answer', async () => {
  const replies = [
    ['github-backoff', github => github.json(429, null)],
    ['github-backoff', github => github.json(403, null)],
    ['github-backoff', github => github.json(503, null, { 'retry-after': '60' })],
    ['github-status', github => github.json(302, null, { location: 'https://example.invalid/' })],
    ['github-status', github => github.json(500, { message: LEAK })],
    ['github-response', () => new globalThis.Response(LEAK, { status: 200 })],
    ['github-response-size', () => new globalThis.Response(Buffer.alloc(4 * 1024 * 1024 + 1, 0x20), { status: 200 })],
  ];
  for (const [code, reply] of replies) {
    const h = harness();
    h.github.override('GET', '/private-repo', () => reply(h.github));
    assert.equal((await h.run()).outcome, code);
    const { method, path } = h.github.calls.at(-1);
    if (code === 'github-backoff') assert.equal(path, '/repos/example-org/private-repo');
    else assert.equal(`${method} ${path}`, 'DELETE /installation/token');
    assert.equal(h.github.count('GET', '/private-repo'), 1);
  }
  const spent = harness();
  spent.github.override('GET', '/runner-groups/33', () => spent.github.json(200, spent.world.group, { 'x-ratelimit-remaining': '0' }));
  assert.equal((await spent.run()).outcome, 'github-backoff');
  assert.equal(spent.github.calls.at(-1).path, '/orgs/example-org/actions/runner-groups/33');
});

test('reads every page of a list and refuses a list that is too long', async () => {
  const h = harness({ worker: ({ world }) => ({ onProvide: worker => { complete(world); worker.end(true); } }) });
  h.world.otherJobs = [];
  const filler = Array.from({ length: 100 }, (_, index) => ({ id: 100 + index, name: `job ${index}`, labels: [] }));
  h.github.override('GET', '/attempts/1/jobs', call => {
    const page = new URL(call.url).searchParams.get('page');
    return h.github.json(200, { total_count: 101, jobs: page === '1' ? filler : [h.world.job] });
  });
  assert.equal((await h.run()).outcome, 'completed');

  const long = harness();
  long.github.override('GET', '/workflows/44/runs', () => long.github.json(200, { total_count: 301, workflow_runs: filler }));
  assert.equal((await long.run()).outcome, 'github-too-many');
});

test('survives two lost polls but not three', async () => {
  for (const [losses, outcome] of [[2, 'completed'], [3, 'github-unreachable']]) {
    let left = losses;
    const h = harness({
      onTick({ ticks, world, workers }) {
        if (ticks === 1) pickUp(world);
        if (ticks === 8) { complete(world); workers[0].end(true); }
      },
    });
    h.github.override('GET', `/jobs/${JOB}`, () => {
      if (h.ticks > 2 && left > 0) {
        left -= 1;
        throw new TypeError(LEAK);
      }
    });
    if (losses === 3) h.world.job.labels = [ROUTE];
    assert.equal((await h.run()).outcome, outcome);
  }
});

test('keeps secrets and GitHub text out of results and state', async () => {
  const secrets = [TOKEN, JIT, LEAK, 'Bearer', 'PRIVATE KEY'];
  for (const failure of [null, '/generate-jitconfig']) {
    const h = harness({ worker: ({ world }) => ({ onProvide: worker => { complete(world); worker.end(true); } }) });
    if (failure) h.github.override('POST', failure, () => h.github.json(500, { message: LEAK, token: TOKEN }));
    const written = JSON.stringify(await h.run()) + h.files().map(name => readFileSync(join(h.directory, name), 'utf8')).join('');
    for (const secret of secrets) assert.ok(!written.includes(secret), secret);
  }
});

function scriptedWorker(script, archiveSha256) {
  const seen = {};
  const worker = startWorker({
    binary: '/opt/example/arxd', serverConfig: '/home/example/runner/server.json', home: '/home/example', archiveSha256,
    spawn(binary, args, options) {
      Object.assign(seen, { binary, args, options });
      return spawn(process.execPath, ['-e', script], { ...options, cwd: scratch, detached: false, env: {} });
    },
  });
  return { worker, seen };
}

test('talks to a real child over pipes with fixed arguments and no inherited environment', async () => {
  const echo = `
    let input = ''; let done = false;
    process.stdout.write('ready\\n');
    process.stdin.on('data', chunk => {
      input += chunk;
      if (!done && input === ${JSON.stringify(`${JIT}\n`)}) { done = true; process.stdout.write('done\\n', () => process.exit(0)); }
    });
    process.stdin.on('end', () => process.exit(9));`;
  const { worker, seen } = scriptedWorker(echo);
  await worker.ready;
  worker.provide(JIT);
  await worker.exit;
  assert.deepEqual(worker.result, { clean: true, completed: true, started: true });
  assert.equal(seen.binary, '/opt/example/arxd');
  assert.deepEqual(seen.args, ['actions-vm', 'run', '--config', '/home/example/runner/server.json', '--github-egress']);
  assert.equal(seen.options.shell, false);
  assert.deepEqual(seen.options.env, { PATH: '/usr/bin:/bin', LANG: 'C.UTF-8', HOME: '/home/example' });
  assert.throws(() => worker.provide('not base64!'), { code: 'jit-format' });

  const pin = '5'.repeat(64);
  const { worker: aborted, seen: archive } = scriptedWorker(`process.stdout.write('ready\\n'); process.stdin.resume();
    process.stdin.on('end', () => process.stdout.write('removed\\n', () => process.exit(1)));`, pin);
  assert.deepEqual(archive.args.slice(-3), ['--archive-sha256', pin, '--github-egress']);
  await aborted.ready;
  aborted.close();
  await aborted.exit;
  assert.deepEqual(aborted.result, { clean: true, completed: false, started: true });
  assert.throws(() => aborted.provide(JIT), { code: 'worker-failed' });
});

test('trusts only the exact worker protocol', async () => {
  const run = (chunks, code = 0) => {
    const child = Object.assign(new EventEmitter(), { pid: 1, stdout: new EventEmitter(), stdin: Object.assign(new EventEmitter(), { end() {}, write() {} }) });
    const worker = startWorker({ binary: '/x', serverConfig: '/y', home: '/z', spawn: () => child });
    for (const chunk of chunks) {
      child.stdout.emit('data', Buffer.from(chunk));
      if (chunk === 'dy\n') {
        worker.provide(JIT);
        assert.throws(() => worker.provide(JIT), { code: 'worker-failed' });
      }
    }
    child.emit('close', code, null);
    return worker.result.clean;
  };
  assert.equal(run(['rea', 'dy\n', 'do', 'ne\n']), true);
  assert.equal(run(['ready\ndone\n']), false);
  assert.equal(run(['removed\n'], 1), true);
  assert.equal(run(['removed\n'], 0), false);
  assert.equal(run(['ready\ndone\n'], 1), false);
  for (const chunks of [[], ['ready\n'], ['ready\nfailed\n'], ['ready\r\ndone\n'], ['ready\nready\ndone\n'],
    ['ready\ndone\nmore'], ['ready\ndone\ndone\n'], ['x'.repeat(100)]]) {
    assert.equal(run(chunks), false, JSON.stringify(chunks));
  }
  const missing = Object.assign(new EventEmitter(), { pid: undefined });
  const worker = startWorker({ binary: '/x', serverConfig: '/y', home: '/z', spawn: () => missing });
  missing.emit('error', new Error(LEAK));
  assert.deepEqual(worker.result, { clean: true, completed: false, started: false });
});

test('accepts only an exact configuration', () => {
  const invalid = [
    [value => { value.extra = 1; }, 'config-shape'], [value => { delete value.events; }, 'config-shape'],
    [value => { value.version = 2; }, 'config-shape'],
    [value => { value.organization.login = 'a/b'; }, 'config-organization'],
    [value => { value.repository.id = '22'; }, 'config-repository'],
    [value => { value.repository.name = '..'; }, 'config-repository'],
    [value => { value.organization.login = 'Dytschgo'; value.repository.name = 'arxcovo'; }, 'repository-is-public'],
    [value => { value.workflow.path = '.github/workflows/../x.yml'; }, 'config-workflow'],
    [value => { value.workflow.branch = 'refs/heads/main'; }, 'config-workflow'],
    [value => { value.workflow.branch = 'a..b'; }, 'config-workflow'],
    [value => { value.workflow.jobKey = 'Build'; }, 'config-workflow'],
    [value => { value.actorIds = []; }, 'config-list'], [value => { value.actorIds = [55, 55]; }, 'config-list'],
    [value => { value.events = ['pull_request']; }, 'config-list'],
    [value => { value.worker.sha256 = 'B'.repeat(64); }, 'config-worker'],
    [value => { value.worker.archiveSha256 = null; }, 'config-archive'],
    [value => { value.worker.archiveSha256 = 'd'.repeat(63); }, 'config-archive'],
    [value => { value.worker.binary = 'arxd'; }, 'config-path'],
    [value => { value.app.privateKeyPath = '/home/example/../app.pem'; }, 'config-path'],
  ];
  for (const [change, code] of invalid) {
    const value = configObject();
    change(value);
    assert.throws(() => parseConfig(JSON.stringify(value)), { code });
  }
  assert.throws(() => parseConfig('{'), { code: 'config-json' });
  const valid = configObject();
  valid.workflow.jobName = 'check: "hello"';
  valid.worker.archiveSha256 = '3'.repeat(64);
  const text = JSON.stringify(valid);
  assert.deepEqual(parseConfig(text), valid);
  assert.throws(() => parseConfig(text.replace('"enabled":', '"enabled":false,"enabled":')), { code: 'config-duplicate' });
  assert.throws(() => parseConfig(text.replace('"name":', '"n\\u0061me":"other","name":')), { code: 'config-duplicate' });
});

test('plans offline without the key, and refuses unsafe hosts and arguments', async () => {
  const path = join(scratch, 'config.json');
  writeFileSync(path, JSON.stringify(configObject()), { mode: 0o600 });
  const lines = [];
  const print = line => lines.push(line);
  assert.equal(await main(['plan', '--config', path], { print }), 0);
  const plan = JSON.parse(lines.pop());
  assert.equal(plan.runsOn, 'arxcovo-build-${{ github.run_id }}-${{ github.run_attempt }}');
  assert.ok(!JSON.stringify(plan).includes('.pem'));
  assert.ok(!JSON.stringify(plan).includes('example-org'));
  assert.equal(plan.runnerSource, 'image');
  if (process.platform !== 'linux') {
    assert.equal(await main(['run', '--config', path, '--github-egress'], { print }), 2);
    assert.deepEqual(JSON.parse(lines.pop()), { error: 'live-mode-needs-linux' });
  }
  for (const argv of [[], ['run'], ['plan', '--config', 'relative.json'], ['serve', '--config', path], ['plan', '--config', path, '--force'],
    ['run', '--config', path], ['run', '--config', path, '--internet'], ['plan', '--config', path, '--github-egress']]) {
    assert.equal(await main(argv, { print }), 2);
    assert.deepEqual(JSON.parse(lines.pop()), { error: 'usage' });
  }
  const host = { platform: 'linux', uid: 1000, execArgv: [], env: {} };
  checkHost(host);
  assert.throws(() => checkHost({ ...host, platform: 'win32' }), { code: 'live-mode-needs-linux' });
  assert.throws(() => checkHost({ ...host, uid: 0 }), { code: 'refused-as-root' });
  assert.throws(() => checkHost({ ...host, execArgv: ['--inspect'] }), { code: 'refused-environment' });
  assert.throws(() => checkHost({ ...host, env: { NODE_OPTIONS: '' } }), { code: 'refused-environment' });
});

test('judges file ownership and mode', () => {
  const stat = (mode, { uid = 1000, nlink = 1, directory = false } = {}) => ({
    mode, uid, nlink, isFile: () => !directory, isDirectory: () => directory,
  });
  assert.ok(isTrusted(stat(0o100600), 1000, 'private-file'));
  for (const bad of [stat(0o100640), stat(0o100604), stat(0o100700), stat(0o100600, { uid: 0 }), stat(0o100600, { nlink: 2 }), stat(0o040600, { directory: true })]) {
    assert.ok(!isTrusted(bad, 1000, 'private-file'));
  }
  const folder = (mode, uid = 1000) => stat(mode, { uid, directory: true });
  assert.ok(isTrusted(folder(0o040700), 1000, 'private-directory'));
  assert.ok(!isTrusted(folder(0o040750), 1000, 'private-directory'));
  assert.ok(isTrusted(folder(0o041777, 0), 1000, 'ancestor') && isTrusted(folder(0o040755, 0), 1000, 'ancestor'));
  assert.ok(!isTrusted(folder(0o040777, 0), 1000, 'ancestor') && !isTrusted(folder(0o040755, 1001), 1000, 'ancestor'));
  assert.ok(isTrusted(stat(0o100755, { uid: 0 }), 1000, 'program') && !isTrusted(stat(0o100775), 1000, 'program'));
  for (const mode of [0o104755, 0o102755]) {
    assert.ok(!isTrusted(stat(mode, { uid: 0 }), 1000, 'program'));
  }
});

test('reads real private files only through safe paths', { skip: process.platform !== 'linux' && 'needs Linux file modes' }, async () => {
  const uid = process.getuid();
  const directory = join(scratch, 'private');
  const path = join(directory, 'key');
  mkdirSync(directory, { mode: 0o700 });
  writeFileSync(path, 'synthetic', { mode: 0o600 });
  assert.equal(readPrivateFile(path, uid, 100).toString(), 'synthetic');
  assert.throws(() => readPrivateFile(path, uid, 4), { code: 'file-size' });
  await checkProgram(path, uid, createHash('sha256').update('synthetic').digest('hex'));
  await assert.rejects(checkProgram(path, uid, 'c'.repeat(64)), { code: 'program-hash' });
  symlinkSync(path, join(directory, 'link'));
  assert.throws(() => readPrivateFile(join(directory, 'link'), uid, 100), { code: 'path-has-symlink' });
  chmodSync(path, 0o640);
  assert.throws(() => readPrivateFile(path, uid, 100), { code: 'file-not-private' });
  chmodSync(path, 0o600);
  chmodSync(directory, 0o750);
  assert.throws(() => readPrivateFile(path, uid, 100), { code: 'directory-not-private' });
  chmodSync(directory, 0o700);
  mkdirSync(join(directory, '.git'));
  assert.throws(() => readPrivateFile(path, uid, 100), { code: 'path-inside-repository' });
});
