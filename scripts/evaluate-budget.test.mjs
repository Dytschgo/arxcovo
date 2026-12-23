import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setImmediate } from 'node:timers/promises';
import { decideBudget, evaluatePullRequests, evaluateEvent, statusPublisher } from './evaluate-budget.mjs';

function fixture() {
  const posts = [];
  const pr = { number: 1, state: 'open', head: { sha: 'a'.repeat(40) }, labels: [] };
  const io = { listPullRequests: () => [pr], getPullRequest: () => pr, getMainRun: () => ({ runId: 42, seconds: 40, conclusion: 'success' }), getCandidateRun: () => null, getStatus: () => null, postStatus: (sha, state, description) => posts.push({ sha, state, description }) };
  return { io, posts, pr };
}
test('fast main passes without history or a candidate measurement', async () => {
  const { io, posts } = fixture();
  io.getCandidateRun = () => assert.fail('fast baseline needs no candidate');
  await evaluatePullRequests(io);
  assert.deepEqual(posts.map(post => post.state), ['success']);
  assert.match(posts.at(-1).description, /42: attempt 1: wall 40s/);
});
test('measurement failure invalidates old success for every discovered ready PR', async () => {
  const { io, posts, pr } = fixture();
  io.listPullRequests = () => [pr, { ...pr, number: 2, draft: true, head: { sha: 'b'.repeat(40) } }];
  io.getMainRun = () => { throw Error('API failed'); };
  await assert.rejects(evaluatePullRequests(io));
  assert.deepEqual(posts.map(({ sha, state }) => [sha, state]), [[pr.head.sha, 'failure']]);
});
test('draft consumes no statuses across main measurements and is evaluated when ready on the same head', async () => {
  const { io, posts, pr } = fixture();
  pr.draft = true;
  for (const main of [{ runId: 41, pending: true }, { runId: 41, seconds: 40, conclusion: 'success' }]) {
    io.getMainRun = () => main;
    await evaluatePullRequests(io);
  }
  assert.deepEqual(posts, []);
  io.getPullRequest = () => ({ ...pr, draft: false });
  await evaluatePullRequests(io);
  assert.deepEqual(posts.map(({ sha, state }) => [sha, state]), [[pr.head.sha, 'success']]);
});
test('PR converted to draft during evaluation receives no final status', async () => {
  const { io, posts, pr } = fixture();
  let reads = 0;
  io.getPullRequest = () => ({ ...pr, draft: ++reads > 1 });
  await evaluatePullRequests(io);
  assert.deepEqual(posts, []);
});
test('removed label cannot reuse the old ci-speed snapshot', async () => {
  const { io, posts, pr } = fixture();
  let reads = 0;
  io.getPullRequest = () => ({ ...pr, labels: ++reads === 1 ? [{ name: 'ci-speed' }] : [] });
  io.getMainRun = () => ({ runId: 42, seconds: 901, chargedSeconds: 901, longestJobSeconds: 901, credit: 'applied', conclusion: 'success' });
  io.getCandidateRun = () => ({ seconds: 800, chargedSeconds: 800, longestJobSeconds: 800, credit: 'applied', conclusion: 'success' });
  await evaluatePullRequests(io);
  assert.equal(posts.at(-1).state, 'failure');
});
test('recovered main replaces a status scoped to the same run and an earlier attempt', async () => {
  const { io, posts } = fixture();
  io.getStatus = () => ({ state: 'success', description: 'Main run 42: attempt 2: wall 700s, charged 690s; budget satisfied' });
  io.getMainRun = () => ({ runId: 42, attempt: 3, seconds: 613, chargedSeconds: 610, credit: 'applied', conclusion: 'success' });
  await evaluatePullRequests(io);
  assert.deepEqual(posts.map(post => post.state), ['pending', 'success']);
  assert.equal(posts.at(-1).description, 'Main run 42: attempt 3: wall 613s, charged 610s; budget satisfied');
});

test('falling back to the failed first attempt invalidates a success from the same run', async () => {
  const { io, posts } = fixture();
  io.getStatus = () => ({ state: 'success', description: 'Main run 42: attempt 2: wall 700s, charged 690s; budget satisfied' });
  io.getMainRun = () => ({ runId: 42, seconds: 913, conclusion: 'failure' });
  await evaluatePullRequests(io);
  assert.deepEqual(posts.map(post => post.state), ['pending', 'failure']);
  assert.match(posts[0].description, /^Main run 42: attempt 1:/);
});

test('changed main timing invalidates old success before reading a candidate', async () => {
  const { io, posts, pr } = fixture();
  pr.labels = [{ name: 'ci-speed' }];
  io.getStatus = () => ({ state: 'success', description: 'Main run 42: attempt 1: wall 700s, charged 690s; budget satisfied' });
  io.getMainRun = () => ({ runId: 42, seconds: 931, chargedSeconds: 930, longestJobSeconds: 930, credit: 'applied', conclusion: 'success' });
  io.getCandidateRun = () => {
    assert.deepEqual(posts.map(post => post.state), ['pending']);
    return null;
  };
  await evaluatePullRequests(io);
  assert.deepEqual(posts.map(post => post.state), ['pending', 'failure']);
});

test('a non-green main under 900 seconds blocks without reading a speed candidate', async () => {
  const { io, posts, pr } = fixture();
  pr.labels = [{ name: 'ci-speed' }];
  io.getMainRun = () => ({ runId: 42, seconds: 60, chargedSeconds: 50, credit: 'withheld:not-green', conclusion: 'failure' });
  io.getCandidateRun = () => assert.fail('non-green main cannot qualify for ci-speed');
  await evaluatePullRequests(io);
  assert.equal(posts.at(-1).state, 'failure');
  assert.match(posts.at(-1).description, /did not succeed/);
});
test('repeated idle evaluations never consume statuses for unchanged results', async () => {
  const { io, posts } = fixture();
  const stored = new Map();
  for (let i = 0; i < 1100; i++) {
    const publisher = statusPublisher({ readStatus: sha => stored.get(sha), createStatus: (sha, state, description) => { posts.push({ sha, state, description }); stored.set(sha, { state, description }); } });
    await evaluatePullRequests({ ...io, getStatus: publisher.get, postStatus: publisher.post });
  }
  assert.deepEqual(posts.map(post => post.state), ['success']);
});
test('a capped PR cannot strand a fresh PR pending', async () => {
  const { io, posts, pr } = fixture();
  const fresh = { ...pr, number: 2, head: { sha: 'b'.repeat(40) } };
  io.listPullRequests = () => [pr, fresh];
  io.getPullRequest = number => number === 1 ? pr : fresh;
  io.postStatus = (sha, state) => {
    if (sha === pr.head.sha) throw Error('422 status limit');
    posts.push({ sha, state });
  };
  await assert.rejects(evaluatePullRequests(io));
  assert.equal(posts.at(-1).sha, fresh.head.sha);
  assert.equal(posts.at(-1).state, 'success');
});
test('aggregate failure never overwrites the triggering good PR with a discovery failure', async () => {
  const { io, posts, pr } = fixture();
  const broken = { ...pr, number: 2, head: { sha: 'b'.repeat(40) } };
  io.listPullRequests = () => [pr, broken];
  io.getPullRequest = number => { if (number === 2) throw Error('broken PR'); return pr; };
  await assert.rejects(evaluateEvent(io, pr.head.sha));
  assert.equal(posts.filter(post => post.sha === pr.head.sha).at(-1).state, 'success');
  assert.equal(posts.some(post => post.description === 'Policy discovery failed; retry required'), false);
});
test('discovery failure awaits the triggering-head failure status', async () => {
  const { io, posts, pr } = fixture();
  io.listPullRequests = () => { throw Error('discovery unavailable'); };
  io.postStatus = async (sha, state, description) => { await setImmediate(); posts.push({ sha, state, description }); };
  await assert.rejects(evaluateEvent(io, pr.head.sha));
  assert.equal(posts.length, 1, 'failure status must finish before evaluation rejects');
  assert.equal(posts.at(-1).state, 'failure');
  assert.match(posts.at(-1).description, /discovery failed/);
});
test('changed head stays pending and cannot inherit the previous decision', async () => {
  const { io, posts, pr } = fixture();
  let reads = 0;
  io.getPullRequest = () => ++reads === 1 ? pr : { ...pr, head: { sha: 'b'.repeat(40) } };
  await evaluatePullRequests(io);
  assert.equal(posts.at(-1).sha, 'b'.repeat(40));
  assert.equal(posts.at(-1).state, 'pending');
  assert.equal(posts.some(post => post.state === 'success'), false);
});
test('per-PR API errors and discovery bounds publish failure', async () => {
  const { io, posts, pr } = fixture();
  io.getPullRequest = () => { throw Error('unavailable'); };
  await assert.rejects(evaluatePullRequests(io));
  assert.equal(posts.at(-1).state, 'failure');
  io.listPullRequests = () => Array.from({ length: 100 }, () => pr);
  await assert.rejects(evaluatePullRequests(io));
  assert.equal(posts.at(-1).state, 'failure');
});
test('speed labels require a successful reduction; absent baseline fails', () => {
  assert.equal(decideBudget({ seconds: 901 }, { seconds: 800, conclusion: 'success' }, [{ name: 'ci-speed' }]).state, 'failure');
  assert.equal(decideBudget({ seconds: 901 }, { seconds: 902, conclusion: 'success' }, [{ name: 'ci-speed' }]).state, 'failure');
  assert.equal(decideBudget(null, null, []).state, 'failure');
});

test('status descriptions retain main marker and fit 140 characters without publisher truncation', () => {
  for (const credit of ['applied', 'withheld:not-green', 'unavailable:run-invalid', 'unavailable:jobs-invalid']) {
    const latest = { runId: 43880904887, seconds: 604800, chargedSeconds: credit.startsWith('unavailable') ? null : 604800, longestJobSeconds: 604800, credit, conclusion: credit === 'applied' ? 'success' : 'failure' };
    for (const candidate of [null, { ...latest, chargedSeconds: 604799, longestJobSeconds: 604799 }]) {
      const result = decideBudget(latest, candidate, [{name: 'ci-speed'}]);
      assert.ok(result.description.startsWith('Main run 43880904887: attempt 1:'));
      assert.ok(result.description.length <= 140, result.description);
      if (credit === 'withheld:not-green') assert.match(result.description, /uncredited \(not-green\)/);
    }
  }
});
