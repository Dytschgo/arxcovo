import { test } from 'node:test';
import assert from 'node:assert/strict';
import { budget, eligible, duration, queueMeasurement, RUST_UBUNTU_RUNNER } from './policy.mjs';
import { actualRuns } from './fixtures/ci-queue-credit-runs.mjs';
import { historicalSplitFirstAttempt } from './fixtures/ci-split-first-attempt.mjs';
import { pinnedRustFirstAttempt } from './fixtures/ci-pinned-rust-first-attempt.mjs';
test('slow main blocks normal PR and unmeasured speed claims', () => {
  const latest = { seconds: 901, conclusion: 'success' };
  assert.throws(() => budget(latest, null, false));
  assert.throws(() => budget(latest, null, true));
  assert.throws(() => budget(latest, { seconds: 902, conclusion: 'success' }, true));
  assert.throws(() => budget(latest, { seconds: 800, conclusion: 'failure' }, true));
  assert.throws(() => budget(latest, { seconds: 900, conclusion: 'success' }, true));
  assert.equal(budget({ ...latest, seconds: 900 }, null, false), true);
  assert.throws(() => budget(null, null, false));
  assert.throws(() => budget({ seconds: 900 }, null, false), /did not succeed/);
});
test('outsiders and forks never qualify for auto-merge', () => {
  assert.equal(eligible('agent', 'OWNER', true, ['agent']), true);
  assert.equal(eligible('agent', 'NONE', true, ['agent']), false);
  assert.equal(eligible('agent', 'OWNER', false, ['agent']), false);
  assert.equal(eligible('outsider', 'OWNER', true, ['agent']), false);
});
test('wall clock includes the entire completed run', () => {
  assert.equal(duration({ id: 1, status: 'completed', run_started_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:16:00Z' }).seconds, 960);
  assert.throws(() => duration({ status: 'in_progress' }));
});

const iso = seconds => new Date(Date.UTC(2026, 0, 1) + seconds * 1000).toISOString().replace('.000Z', 'Z');
function sample(spans = [[0, 400, 500], [0, 400, 500], [0, 400, 500]], seconds = 1000) {
  const run = { id: 42, head_sha: 'a'.repeat(40), run_attempt: 1, path: '.github/workflows/ci.yml', event: 'push', head_branch: 'main', status: 'completed', conclusion: 'success', run_started_at: iso(0), updated_at: iso(seconds) };
  const jobs = { total_count: 3, jobs: spans.map(([c, s, e], i) => ({ id: i + 1, run_id: 42, run_attempt: 1, head_sha: run.head_sha, name: `verify (${['ubuntu', 'windows', 'macos'][i]}-latest)`, labels: [`${['ubuntu', 'windows', 'macos'][i]}-latest`], status: 'completed', conclusion: 'success', created_at: iso(c), started_at: iso(s), completed_at: iso(e) })) };
  return { run, jobs };
}
const measure = ({ run, jobs }, listed = run, kind = 'main', repositoryId) => queueMeasurement(duration(run), run, jobs, listed, kind, repositoryId);

function splitSample(workerSpans = Array(6).fill([0, 400, 500]), gateSpans = Array(3).fill([500, 600, 700]), seconds = 1000) {
  const data = sample(undefined, seconds);
  const spans = [...workerSpans, ...gateSpans];
  data.jobs.jobs = ['rust', 'ui', 'verify'].flatMap((phase, phaseIndex) => data.jobs.jobs.map((job, osIndex) => {
    const i = phaseIndex * 3 + osIndex;
    const [c, s, e] = spans[i];
    const name = job.name.replace('verify', phase);
    let labels = phase === 'verify' ? ['ubuntu-latest'] : job.labels;
    if (name === 'rust (ubuntu-latest)') labels = [RUST_UBUNTU_RUNNER];
    return { ...job, id: i + 1, name, labels,
      created_at: iso(c), started_at: iso(s), completed_at: iso(e) };
  }));
  data.jobs.total_count = 9;
  return data;
}

function assertSplitInvalid(data, detail) {
  const result = measure(data);
  assert.equal(result.seconds, duration(data.run).seconds, detail);
  assert.equal(result.credit, 'unavailable:jobs-invalid', detail);
  for (const key of ['queueCreditSeconds', 'chargedSeconds', 'longestJobSeconds']) assert.equal(result[key], null, detail);
  assert.deepEqual(result.jobs, [], detail);
  assert.throws(() => budget(result, measure(sample()), true), detail);
  assert.throws(() => budget(measure(sample([[0, 0, 1000], [0, 0, 1000], [0, 0, 1000]], 1000)), result, true), detail);
}

test('the ten-job budget includes both Windows Rust shards and requires all three gates to wait for the slower one', () => {
  const data = splitSample(Array(6).fill([0, 200, 650]), Array(3).fill([850, 860, 870]));
  const first = data.jobs.jobs.find(job => job.name === 'rust (windows-latest)');
  first.name = 'rust (windows-latest, shard 1/2)';
  const second = { ...first, id: 10, name: 'rust (windows-latest, shard 2/2)', completed_at: iso(850) };
  data.jobs.jobs.push(second);
  data.jobs.total_count = 10;
  const coverage = { name: 'Verify Windows nextest execution coverage', status: 'completed', conclusion: 'success' };
  const gates = data.jobs.jobs.filter(job => job.name.startsWith('verify ('));
  for (const gate of gates) gate.steps = [coverage];
  const result = measure(data);
  assert.deepEqual([result.credit, result.chargedSeconds, result.longestJobSeconds], ['applied', 790, 650]);
  for (const gate of gates) {
    for (const steps of [[], [{ ...coverage, conclusion: 'skipped' }], [coverage, coverage]]) {
      gate.steps = steps;
      assertSplitInvalid(data, `invalid execution coverage check for ${gate.name}`);
    }
    gate.steps = [coverage];
    gate.created_at = iso(849);
    assertSplitInvalid(data, `early ${gate.name}`);
    gate.created_at = iso(850);
  }
  second.conclusion = 'failure';
  assert.equal(measure(data).credit, 'withheld:not-green');
  second.conclusion = 'success';
  for (const name of [first.name, 'rust (windows-latest)', 'rust (windows-latest, shard 3/2)']) {
    second.name = name;
    assertSplitInvalid(data, name);
  }
  data.jobs.jobs.pop();
  data.jobs.total_count = 9;
  assertSplitInvalid(data, 'missing second shard cannot pass as historical nine-job CI');
});

test('the archive layout includes the build and both shards on the Windows execution path', () => {
  const data = splitSample(Array(6).fill([0, 200, 530]), Array(3).fill([850, 860, 870]));
  const first = data.jobs.jobs.find(job => job.name === 'rust (windows-latest)');
  const build = { ...first, id: 11, name: 'rust (windows-latest, build)', completed_at: iso(450) };
  const checks = { ...first, id: 12, name: 'rust (windows-latest, checks)' };
  Object.assign(first, { name: 'rust (windows-latest, shard 1/2)', created_at: iso(450), started_at: iso(500), completed_at: iso(800) });
  const second = { ...first, id: 10, name: 'rust (windows-latest, shard 2/2)', completed_at: iso(850) };
  data.jobs.jobs.push(second, build, checks);
  data.jobs.total_count = 12;
  for (const gate of data.jobs.jobs.filter(job => job.name.startsWith('verify ('))) {
    gate.steps = [{ name: 'Verify Windows nextest execution coverage', status: 'completed', conclusion: 'success' }];
  }
  const result = measure(data);
  assert.deepEqual([result.credit, result.longestJobSeconds], ['applied', 600]);
  build.completed_at = iso(501);
  assertSplitInvalid(data, 'shard started before the shared build completed');
  build.completed_at = iso(450);
  checks.name = 'rust (windows-latest, unexpected)';
  assertSplitInvalid(data, 'missing independent Windows checks job');
});

function fencedSample() {
  const data = splitSample(Array(6).fill([0, 200, 530]), Array(3).fill([850, 860, 870]));
  const first = data.jobs.jobs.find(job => job.name === 'rust (windows-latest)');
  const build = { ...first, id: 11, name: 'rust (windows-latest, build)', completed_at: iso(450) };
  const checks = { ...first, id: 12, name: 'rust (windows-latest, checks)' };
  const fence = { ...first, id: 13, name: 'authority fence (ubuntu-latest)', labels: [RUST_UBUNTU_RUNNER], completed_at: iso(840) };
  Object.assign(first, { name: 'rust (windows-latest, shard 1/2)', created_at: iso(450), started_at: iso(500), completed_at: iso(800) });
  const second = { ...first, id: 10, name: 'rust (windows-latest, shard 2/2)', completed_at: iso(850) };
  data.jobs.jobs.push(second, build, checks, fence);
  data.jobs.total_count = 13;
  for (const gate of data.jobs.jobs.filter(job => job.name.startsWith('verify ('))) {
    gate.steps = [{ name: 'Verify Windows nextest execution coverage', status: 'completed', conclusion: 'success' }];
  }
  return data;
}

test('the fenced ten-job Ubuntu and Windows layout earns credit on pushes to main and on PRs', () => {
  const ten = () => {
    const data = fencedSample();
    data.jobs.jobs = data.jobs.jobs.filter(job => !job.name.endsWith('(macos-latest)'));
    data.jobs.total_count = data.jobs.jobs.length;
    assert.equal(data.jobs.total_count, 10);
    return data;
  };
  const data = ten();
  const main = measure(data);
  assert.deepEqual([main.credit, main.longestJobSeconds], ['applied', 640]);
  assert.deepEqual(main.jobs.map(job => job.name).sort(), [
    'authority fence (ubuntu-latest)', 'rust (ubuntu-latest)', 'rust (windows-latest, build)', 'rust (windows-latest, checks)',
    'rust (windows-latest, shard 1/2)', 'rust (windows-latest, shard 2/2)', 'ui (ubuntu-latest)', 'ui (windows-latest)',
    'verify (ubuntu-latest)', 'verify (windows-latest)',
  ]);
  // Any Ubuntu or Windows worker that fails or is cancelled withholds credit, so a green main baseline cannot hide it.
  for (const name of main.jobs.map(job => job.name)) {
    for (const conclusion of ['failure', 'cancelled']) {
      const broken = ten();
      broken.jobs.jobs.find(job => job.name === name).conclusion = conclusion;
      assert.equal(measure(broken).credit, 'withheld:not-green', `${name} ${conclusion}`);
    }
  }
  // The ten-job layout without the fence is the historical macOS layout and still needs all three macOS jobs.
  const unfenced = ten();
  unfenced.jobs.jobs = unfenced.jobs.jobs.filter(job => job.name !== 'authority fence (ubuntu-latest)');
  unfenced.jobs.total_count = 9;
  assertSplitInvalid(unfenced, 'nine jobs without the fence or macOS');
  // A macOS job that no longer exists on main is not tolerated as a replacement for a missing worker.
  const swapped = ten();
  swapped.jobs.jobs.find(job => job.name === 'ui (windows-latest)').name = 'ui (macos-latest)';
  assertSplitInvalid(swapped, 'macOS substituted for a Windows worker');
  // The thirteen-job historical layout with macOS stays measurable on main.
  const historical = fencedSample();
  assert.equal(measure(historical).credit, 'applied');
  historical.jobs.jobs.find(job => job.name === 'ui (macos-latest)').conclusion = 'cancelled';
  assert.equal(measure(historical).credit, 'withheld:not-green', 'historical cancelled macOS replays as not green');

  Object.assign(data.run, { event: 'pull_request', head_repository: { id: 7 } });
  const candidate = () => measure(data, data.run, 'candidate', 7);
  const result = candidate();
  assert.deepEqual([result.credit, result.longestJobSeconds], ['applied', 640]);
  for (const job of data.jobs.jobs) {
    const name = job.name;
    job.name = 'ui (macos-latest)';
    assert.equal(candidate().credit, 'unavailable:jobs-invalid', `missing ${name}`);
    job.name = name;
  }
  const build = data.jobs.jobs.find(job => job.name === 'rust (windows-latest, build)');
  build.completed_at = iso(501);
  assert.equal(candidate().credit, 'unavailable:jobs-invalid', 'shard started before the shared build completed');
});

function linuxSplitSample() {
  const data = fencedSample();
  data.jobs.jobs = data.jobs.jobs.filter(job => !job.name.endsWith('(macos-latest)'));
  const checks = data.jobs.jobs.find(job => job.name === 'rust (ubuntu-latest)');
  checks.name = 'rust (ubuntu-latest, checks)';
  const build = { ...checks, id: 14, name: 'rust (ubuntu-latest, build)', completed_at: iso(500) };
  data.jobs.jobs.push(build, ...[700, 760, 720].map((end, i) => ({ ...checks, id: 15 + i, name: `rust (ubuntu-latest, shard ${i + 1}/3)`,
    created_at: iso(500), started_at: iso(510), completed_at: iso(end) })));
  data.jobs.total_count = data.jobs.jobs.length;
  assert.equal(data.jobs.total_count, 14);
  return data;
}

test('the fourteen-job layout splits Linux Rust and measures its build plus slowest shard beside the Windows path', () => {
  const data = linuxSplitSample();
  const find = (sampled, name) => sampled.jobs.jobs.find(job => job.name === name);
  // The Windows path, 250 s of build plus a 350 s shard, is shorter than the 640 s fence.
  let result = measure(data);
  assert.deepEqual([result.credit, result.longestJobSeconds], ['applied', 640]);
  assert.deepEqual(result.jobs.map(job => job.name).sort(), [
    'authority fence (ubuntu-latest)', 'rust (ubuntu-latest, build)', 'rust (ubuntu-latest, checks)',
    'rust (ubuntu-latest, shard 1/3)', 'rust (ubuntu-latest, shard 2/3)', 'rust (ubuntu-latest, shard 3/3)',
    'rust (windows-latest, build)', 'rust (windows-latest, checks)', 'rust (windows-latest, shard 1/2)', 'rust (windows-latest, shard 2/2)',
    'ui (ubuntu-latest)', 'ui (windows-latest)', 'verify (ubuntu-latest)', 'verify (windows-latest)',
  ]);
  // Without the long fence the Windows path leads; a slower Linux shard then takes over: 300 s of build plus 330 s.
  find(data, 'authority fence (ubuntu-latest)').completed_at = iso(300);
  assert.equal(measure(data).longestJobSeconds, 600);
  find(data, 'rust (ubuntu-latest, shard 3/3)').completed_at = iso(840);
  assert.equal(measure(data).longestJobSeconds, 630);
  Object.assign(data.run, { event: 'pull_request', head_repository: { id: 7 } });
  result = measure(data, data.run, 'candidate', 7);
  assert.deepEqual([result.credit, result.longestJobSeconds], ['applied', 630]);

  for (const { name } of linuxSplitSample().jobs.jobs) {
    for (const conclusion of ['failure', 'cancelled']) {
      const broken = linuxSplitSample();
      find(broken, name).conclusion = conclusion;
      assert.equal(measure(broken).credit, 'withheld:not-green', `${name} ${conclusion}`);
    }
    for (const replacement of ['rust (ubuntu-latest)', 'rust (ubuntu-latest, shard 4/3)', 'ui (macos-latest)']) {
      const swapped = linuxSplitSample();
      find(swapped, name).name = replacement;
      assertSplitInvalid(swapped, `${replacement} instead of ${name}`);
    }
  }
  for (const name of ['checks', 'build', 'shard 1/3', 'shard 2/3', 'shard 3/3'].map(part => `rust (ubuntu-latest, ${part})`)) {
    const unpinned = linuxSplitSample();
    find(unpinned, name).labels = ['ubuntu-latest'];
    assertSplitInvalid(unpinned, `${name} on the unpinned runner label`);
    const late = linuxSplitSample();
    find(late, name).completed_at = iso(851);
    assertSplitInvalid(late, `gates created before ${name} completed`);
    const missing = linuxSplitSample();
    missing.jobs.jobs = missing.jobs.jobs.filter(job => job.name !== name);
    missing.jobs.total_count = 13;
    assertSplitInvalid(missing, `missing ${name}`);
  }
  for (const build of ['rust (ubuntu-latest, build)', 'rust (windows-latest, build)']) {
    const early = linuxSplitSample();
    find(early, build).completed_at = iso(511);
    assertSplitInvalid(early, `a shard started before ${build} completed`);
  }
});

function sixteenSample() {
  const data = linuxSplitSample();
  const shard = data.jobs.jobs.find(job => job.name === 'rust (windows-latest, shard 1/2)');
  data.jobs.jobs = data.jobs.jobs.filter(job => !job.name.startsWith('rust (windows-latest, shard '));
  data.jobs.jobs.push(...[700, 720, 850, 690].map((end, i) => ({
    ...shard, id: 20 + i, name: `rust (windows-latest, shard ${i + 1}/4)`, completed_at: iso(end),
  })));
  data.jobs.total_count = data.jobs.jobs.length;
  assert.equal(data.jobs.total_count, 16);
  return data;
}

test('the sixteen-job layout combines split Linux Rust with all four Windows shards', () => {
  const shard = (data, name) => data.jobs.jobs.find(job => job.name === `rust (windows-latest, shard ${name})`);
  const main = measure(sixteenSample());
  assert.deepEqual([main.credit, main.longestJobSeconds], ['applied', 640]);
  const slowWin = sixteenSample();
  shard(slowWin, '3/4').started_at = iso(450);
  assert.equal(measure(slowWin).longestJobSeconds, 650);
  const slowLin = sixteenSample();
  slowLin.jobs.jobs.find(job => job.name === 'authority fence (ubuntu-latest)').completed_at = iso(300);
  slowLin.jobs.jobs.find(job => job.name === 'rust (ubuntu-latest, shard 3/3)').completed_at = iso(840);
  assert.equal(measure(slowLin).longestJobSeconds, 630);
  const early = sixteenSample();
  shard(early, '4/4').started_at = iso(449);
  assertSplitInvalid(early, 'Windows shard 4/4 started before Windows build completed');
  const dup = sixteenSample();
  shard(dup, '4/4').name = 'rust (windows-latest, shard 3/4)';
  assertSplitInvalid(dup, 'duplicate Windows shard in sixteen-job layout');
});

test('the fenced twelve-job layout requires all four Windows shards and stays distinct from the macOS twelve-job layout', () => {
  const twelve = () => {
    const data = fencedSample();
    const jobs = data.jobs.jobs.filter(job => !job.name.endsWith('(macos-latest)') && !job.name.includes('shard'));
    const shard = data.jobs.jobs.find(job => job.name === 'rust (windows-latest, shard 1/2)');
    // Shard 3 is the slowest: 250 s of build plus 350 s of tests.
    const shards = [700, 720, 850, 690].map((end, i) => ({ ...shard, id: 20 + i, name: `rust (windows-latest, shard ${i + 1}/4)`, completed_at: iso(end) }));
    data.jobs.jobs = [...jobs, ...shards];
    data.jobs.total_count = data.jobs.jobs.length;
    assert.equal(data.jobs.total_count, 12);
    return data;
  };
  const invalid = (change, detail) => {
    const data = twelve();
    change(data);
    assertSplitInvalid(data, detail);
  };
  const shard = (data, name) => data.jobs.jobs.find(job => job.name === `rust (windows-latest, shard ${name})`);
  const main = measure(twelve());
  assert.deepEqual([main.credit, main.longestJobSeconds], ['applied', 640]);
  const slow = twelve();
  // The authority fence sets 640 s above. A slower third shard must set the path instead.
  shard(slow, '3/4').started_at = iso(450);
  assert.equal(measure(slow).longestJobSeconds, 650);
  assert.deepEqual(main.jobs.map(job => job.name).filter(name => name.includes('shard')),
    [1, 2, 3, 4].map(i => `rust (windows-latest, shard ${i}/4)`));
  const pull = twelve();
  Object.assign(pull.run, { event: 'pull_request', head_repository: { id: 7 } });
  assert.equal(measure(pull, pull.run, 'candidate', 7).credit, 'applied');
  for (const { name } of main.jobs) {
    for (const conclusion of ['failure', 'cancelled']) {
      const broken = twelve();
      broken.jobs.jobs.find(job => job.name === name).conclusion = conclusion;
      assert.equal(measure(broken).credit, 'withheld:not-green', `${name} ${conclusion}`);
    }
    invalid(data => { data.jobs.jobs.find(job => job.name === name).name = 'ui (macos-latest)'; }, `missing ${name}`);
  }
  for (const i of [1, 2, 3, 4]) {
    invalid(data => { shard(data, `${i}/4`).started_at = iso(449); }, `shard ${i} started before the build completed`);
    invalid(data => { shard(data, `${i}/4`).name = `rust (windows-latest, shard ${i}/2)`; }, `shard ${i} from the two-shard layout`);
    invalid(data => { shard(data, `${i}/4`).completed_at = iso(851); }, `gates created before shard ${i} completed`);
    invalid(data => {
      data.jobs.jobs.splice(data.jobs.jobs.indexOf(shard(data, `${i}/4`)), 1);
      data.jobs.total_count = 11;
    }, `eleven jobs without shard ${i}`);
  }
  invalid(data => { shard(data, '4/4').name = 'rust (windows-latest, shard 3/4)'; }, 'duplicate shard');
  invalid(data => {
    data.jobs.jobs = data.jobs.jobs.filter(job => !/shard [34]/.test(job.name));
    data.jobs.total_count = 10;
  }, 'half of the four-shard layout cannot pass as the ten-job layout');
  invalid(data => { data.jobs.jobs.find(job => job.name === 'authority fence (ubuntu-latest)').name = 'rust (macos-latest)'; },
    'four shards without the fence cannot pass as the macOS layout');
});

function tenSample() {
  const data = fencedSample();
  data.jobs.jobs = data.jobs.jobs.filter(job => !job.name.endsWith('(macos-latest)'));
  data.jobs.total_count = data.jobs.jobs.length;
  return data;
}

for (const [total, base, linuxJobs, shards] of [
  [11, tenSample, ['rust (ubuntu-latest)'], 2],
  [17, sixteenSample, ['build', 'checks', 'shard 1/3', 'shard 2/3', 'shard 3/3'].map(part => `rust (ubuntu-latest, ${part})`), 4],
]) test(`the ${total}-job layout adds the Windows authority fence as a worker every gate waits for`, () => {
  const fenceName = 'authority fence (windows-latest)';
  const fenced = () => {
    const data = base();
    const checks = data.jobs.jobs.find(job => job.name === 'rust (windows-latest, checks)');
    data.jobs.jobs.push({ ...checks, id: 40, name: fenceName, completed_at: iso(845) });
    data.jobs.total_count = data.jobs.jobs.length;
    assert.equal(data.jobs.total_count, total);
    return data;
  };
  const named = (data, name) => data.jobs.jobs.find(job => job.name === name);
  const main = measure(fenced());
  // The Windows fence runs 200-845 s, so it is the longest job here.
  assert.deepEqual([main.credit, main.longestJobSeconds], ['applied', 645]);
  assert.deepEqual(main.jobs.map(job => job.name).sort(), [
    'authority fence (ubuntu-latest)', fenceName, ...linuxJobs, 'rust (windows-latest, build)', 'rust (windows-latest, checks)',
    ...Array.from({ length: shards }, (_, i) => `rust (windows-latest, shard ${i + 1}/${shards})`), 'ui (ubuntu-latest)', 'ui (windows-latest)',
    'verify (ubuntu-latest)', 'verify (windows-latest)',
  ]);
  const pull = fenced();
  Object.assign(pull.run, { event: 'pull_request', head_repository: { id: 7 } });
  assert.equal(measure(pull, pull.run, 'candidate', 7).credit, 'applied');

  for (const { name } of main.jobs) {
    for (const conclusion of ['failure', 'cancelled']) {
      const broken = fenced();
      named(broken, name).conclusion = conclusion;
      assert.equal(measure(broken).credit, 'withheld:not-green', `${name} ${conclusion}`);
    }
    // No worker or gate can be missing, replaced or duplicated.
    for (const replacement of ['ui (macos-latest)', name === fenceName ? 'ui (ubuntu-latest)' : fenceName]) {
      const swapped = fenced();
      named(swapped, name).name = replacement;
      assertSplitInvalid(swapped, `${name} replaced by ${replacement}`);
    }
  }
  const skipped = fenced();
  named(skipped, fenceName).conclusion = 'skipped';
  assertSplitInvalid(skipped, 'skipped Windows authority fence');
  const mislabelled = fenced();
  named(mislabelled, fenceName).labels = ['ubuntu-latest'];
  assertSplitInvalid(mislabelled, 'Windows authority fence on another runner');
  const early = fenced();
  named(early, fenceName).completed_at = iso(851);
  assertSplitInvalid(early, 'gates created before the Windows authority fence completed');
  // The Windows fence cannot stand in for a missing Linux fence in the smaller layout.
  const linuxMissing = fenced();
  linuxMissing.jobs.jobs = linuxMissing.jobs.jobs.filter(job => job.name !== 'authority fence (ubuntu-latest)');
  linuxMissing.jobs.total_count = total - 1;
  assertSplitInvalid(linuxMissing, 'missing Linux authority fence');
});

function gatedSample(shards = 4) {
  const data = sixteenSample();
  const jobs = data.jobs.jobs;
  jobs.push({ ...jobs.find(job => job.name === 'rust (windows-latest, checks)'), id: 40, name: 'authority fence (windows-latest)' });
  // Workers are created when the changed-path job ends.
  for (const job of jobs) if (job.created_at === iso(0)) job.created_at = iso(40);
  data.jobs.jobs = [{ ...jobs[0], id: 41, name: 'changes', labels: [RUST_UBUNTU_RUNNER], created_at: iso(0), started_at: iso(10), completed_at: iso(40) }, ...jobs];
  if (shards !== 4) {
    const shard = jobs.find(job => job.name === 'rust (windows-latest, shard 1/4)');
    data.jobs.jobs = data.jobs.jobs.filter(job => !job.name.startsWith('rust (windows-latest, shard '));
    // Shard 5 is the slowest: 250 s of build plus 350 s of tests.
    data.jobs.jobs.push(...Array.from({ length: shards }, (_, i) => ({
      ...shard, id: 50 + i, name: `rust (windows-latest, shard ${i + 1}/${shards})`, completed_at: iso(i === 4 ? 850 : 690 + i),
    })));
  }
  data.jobs.total_count = data.jobs.jobs.length;
  assert.equal(data.jobs.total_count, 14 + shards);
  return data;
}

for (const shards of [4, 8]) test(`the ${14 + shards}-job layout has ${shards} Windows shards and the changed-path job that every worker waits for`, () => {
  const find = (data, name) => data.jobs.jobs.find(job => job.name === name);
  const main = measure(gatedSample(shards));
  // Idle queue: 0-10 before changes, 40-200 before the workers, 850-860 before the gates.
  assert.deepEqual([main.credit, main.longestJobSeconds, main.queueCreditSeconds], ['applied', 640, 180]);
  assert.deepEqual(main.jobs.map(job => job.name).sort(), [
    'authority fence (ubuntu-latest)', 'authority fence (windows-latest)', 'changes',
    ...['build', 'checks', 'shard 1/3', 'shard 2/3', 'shard 3/3'].map(part => `rust (ubuntu-latest, ${part})`),
    ...['build', 'checks', ...Array.from({ length: shards }, (_, i) => `shard ${i + 1}/${shards}`)].map(part => `rust (windows-latest, ${part})`),
    'ui (ubuntu-latest)', 'ui (windows-latest)', 'verify (ubuntu-latest)', 'verify (windows-latest)',
  ].sort());
  const pull = gatedSample(shards);
  Object.assign(pull.run, { event: 'pull_request', head_repository: { id: 7 } });
  assert.equal(measure(pull, pull.run, 'candidate', 7).credit, 'applied');
  for (const { name } of main.jobs) {
    for (const conclusion of ['failure', 'cancelled']) {
      const broken = gatedSample(shards);
      find(broken, name).conclusion = conclusion;
      assert.equal(measure(broken).credit, 'withheld:not-green', `${name} ${conclusion}`);
    }
    const mutations = {
      skipped: job => { job.conclusion = 'skipped'; },
      replaced: job => { job.name = 'ui (macos-latest)'; },
      duplicated: job => { job.name = name === 'changes' ? 'ui (ubuntu-latest)' : 'changes'; },
    };
    for (const [detail, mutate] of Object.entries(mutations)) {
      const data = gatedSample(shards);
      mutate(find(data, name));
      assertSplitInvalid(data, `${detail} ${name}`);
    }
    if (name === 'changes') continue;
    const early = gatedSample(shards);
    Object.assign(find(early, name), { created_at: iso(0), started_at: iso(39) });
    assertSplitInvalid(early, `${name} started before the changed-path job ended`);
  }
  const slowest = gatedSample(shards);
  find(slowest, `rust (windows-latest, shard ${shards}/${shards})`).started_at = iso(450);
  find(slowest, `rust (windows-latest, shard ${shards}/${shards})`).completed_at = iso(850);
  assert.equal(measure(slowest).longestJobSeconds, 650);
  // A shard from another layout, or a repeated one, cannot complete this matrix.
  for (const name of [`shard ${shards}/${shards === 4 ? 8 : 4}`, `shard ${shards - 1}/${shards}`]) {
    const crossed = gatedSample(shards);
    find(crossed, `rust (windows-latest, shard ${shards}/${shards})`).name = `rust (windows-latest, ${name})`;
    assertSplitInvalid(crossed, `${name} in the ${shards}-shard layout`);
  }
  const unpinned = gatedSample(shards);
  find(unpinned, 'changes').labels = ['ubuntu-latest'];
  assertSplitInvalid(unpinned, 'changed-path job on the unpinned runner label');
  const unproven = gatedSample(shards);
  find(unproven, 'verify (ubuntu-latest)').steps[0].conclusion = 'skipped';
  assertSplitInvalid(unproven, 'skipped Windows evidence');
  // GitHub reports a skipped matrix as one job. These totals equal historical layouts and must not pass as them.
  const matrices = [
    { flag: 'rust', id: 'rust (${{ matrix.os }}, checks)', members: /^rust \(.*, checks\)$/ },
    { flag: 'rust', id: 'rust (ubuntu-latest, shard ${{ matrix.shard }}/3)', members: /^rust \(ubuntu-latest, shard/ },
    { flag: 'rust', id: `rust (windows-latest, shard \${{ matrix.shard }}/${shards})`, members: /^rust \(windows-latest, shard/ },
    { flag: 'ui', id: 'ui (${{ matrix.os }})', members: /^ui / },
  ];
  for (const [flags, total] of [[['ui'], 13 + shards], [['rust'], 12], [['rust', 'ui'], 11]]) {
    const data = gatedSample(shards);
    for (const { flag, id, members } of matrices) {
      if (!flags.includes(flag)) continue;
      const [first, ...rest] = data.jobs.jobs.filter(job => members.test(job.name));
      Object.assign(first, { name: id, conclusion: 'skipped' });
      data.jobs.jobs = data.jobs.jobs.filter(job => !rest.includes(job));
    }
    if (flags.includes('rust')) for (const job of data.jobs.jobs) if (/build\)$|^authority/.test(job.name)) job.conclusion = 'skipped';
    data.jobs.total_count = data.jobs.jobs.length;
    assert.equal(data.jobs.total_count, total);
    assertSplitInvalid(data, `pull request that skipped ${flags}`);
  }
});

test('the fenced layout adds the Linux authority fence as a worker every gate waits for', () => {
  const data = fencedSample();
  const fence = data.jobs.jobs.find(job => job.name === 'authority fence (ubuntu-latest)');
  const result = measure(data);
  assert.deepEqual([result.credit, result.longestJobSeconds], ['applied', 640]);
  assert.ok(result.jobs.some(job => job.name === fence.name));
  fence.conclusion = 'failure';
  assert.equal(measure(data).credit, 'withheld:not-green');
  fence.conclusion = 'success';
  fence.labels = ['ubuntu-latest'];
  assertSplitInvalid(data, 'authority fence on the unpinned runner label');
  fence.labels = [RUST_UBUNTU_RUNNER];
  fence.completed_at = iso(851);
  assertSplitInvalid(data, 'gates created before the authority fence completed');
  fence.completed_at = iso(840);
  fence.name = 'rust (windows-latest, unexpected)';
  assertSplitInvalid(data, 'missing authority fence job');
  fence.name = 'authority fence (ubuntu-latest)';
  data.jobs.jobs.pop();
  data.jobs.total_count = 12;
  assert.equal(measure(data).credit, 'applied', 'the twelve-job main baseline before the fence stays measurable');
});

test('early-created nine-job gates are invalid and retain the original 900-second wall rule', () => {
  for (const seconds of [900, 901, 1000]) {
    const data = splitSample(undefined, Array(3).fill([0, 400, 500]), seconds);
    const result = measure(data);
    assert.equal(result.seconds, seconds);
    assert.equal(result.credit, 'unavailable:jobs-invalid');
    for (const key of ['queueCreditSeconds', 'chargedSeconds', 'longestJobSeconds']) assert.equal(result[key], null);
    assert.deepEqual(result.jobs, []);
    if (seconds === 900) assert.equal(budget(result, null, false), true);
    else {
      assert.throws(() => budget(result, null, false));
      assert.throws(() => budget(result, measure(sample()), true));
    }
    assert.throws(() => budget(measure(sample([[0, 0, 1000], [0, 0, 1000], [0, 0, 1000]], 1000)), result, true));
  }
});

test('historical split timings retain exact-nine geometry when simulated with the pinned label', () => {
  const data = globalThis.structuredClone(historicalSplitFirstAttempt);
  data.jobs.jobs.find(job => job.name === 'rust (ubuntu-latest)').labels = [RUST_UBUNTU_RUNNER];
  const result = measure(data, data.run, 'candidate', 1453422996);
  assert.deepEqual([result.seconds, result.queueCreditSeconds, result.chargedSeconds, result.longestJobSeconds, result.credit],
    [949, 165, 784, 441, 'applied']);
  assert.equal(result.jobs.length, 9);
  assert.deepEqual(result.jobs.map(job => job.name), [...result.jobs.map(job => job.name)].sort((a, b) => a.localeCompare(b)));
  // This is only the new rule's regression geometry. The original run remains held;
  // 784 charged seconds also exceeds the authoritative main's 603 seconds.
  assert.ok(result.chargedSeconds > 603);
});

test('main run 45267529407 receives idle queue credit for its pinned Rust Ubuntu runner', () => {
  const result = measure(pinnedRustFirstAttempt);
  assert.deepEqual([result.seconds, result.queueCreditSeconds, result.chargedSeconds, result.longestJobSeconds, result.credit],
    [1605, 762, 843, 586, 'applied']);
  assert.equal(budget(result, null, false), true);
});

test('the Rust Ubuntu job rejects the unpinned ubuntu-latest label', () => {
  const data = globalThis.structuredClone(pinnedRustFirstAttempt);
  data.jobs.jobs.find(job => job.name === 'rust (ubuntu-latest)').labels = ['ubuntu-latest'];
  assertSplitInvalid(data, 'unpinned Rust Ubuntu runner');
});

test('exact-nine geometry retains overlapping waits, pre-creation gaps, no-pending idle and prefix/tail', () => {
  for (const [workers, gates, seconds, Q, longest, executionUnion] of [
    [Array(6).fill([0, 400, 500]), Array(3).fill([500, 600, 700]), 1000, 500, 100, 200],
    [[[0, 500, 600], [0, 100, 400], ...Array(4).fill([400, 400, 400])], Array(3).fill([600, 610, 620]), 650, 210, 300, 410],
    [Array(6).fill([10, 20, 30]), Array(3).fill([50, 60, 70]), 100, 20, 10, 20],
    [Array(6).fill([0, 0, 10]), [[10, 20, 30], [40, 50, 60], [70, 80, 90]], 100, 30, 10, 40],
    [Array(6).fill([0, 0, 0]), Array(3).fill([0, 0, 0]), 0, 0, 0, 0],
  ]) {
    const data = splitSample(workers, gates, seconds);
    for (const jobs of [data.jobs.jobs, [...data.jobs.jobs].reverse()]) {
      const result = measure({ run: data.run, jobs: { total_count: 9, jobs } });
      assert.equal(result.credit, 'applied');
      assert.equal(result.queueCreditSeconds, Q);
      assert.equal(result.chargedSeconds, seconds - Q);
      assert.equal(result.longestJobSeconds, longest);
      assert.equal(result.jobs.length, 9);
      assert.ok(result.chargedSeconds >= executionUnion && result.chargedSeconds <= seconds);
    }
  }
});

test('each of the three gates contributes execution to the sweep and longest-job maximum', () => {
  for (let i = 0; i < 3; i++) {
    const gates = Array(3).fill([30, 40, 50]);
    gates[i] = [30, 40, 340];
    const result = measure(splitSample(Array(6).fill([0, 10, 30]), gates, 350));
    assert.equal(result.credit, 'applied');
    assert.equal(result.queueCreditSeconds, 20);
    assert.equal(result.chargedSeconds, 330);
    assert.equal(result.longestJobSeconds, 300);
  }
  const overlapping = measure(splitSample(Array(6).fill([0, 10, 30]), [[30, 40, 100], [30, 200, 210], [30, 200, 210]], 220));
  assert.equal(overlapping.queueCreditSeconds, 120); // gate execution at 40..100 stays charged
  assert.equal(overlapping.chargedSeconds, 100);
  assert.equal(overlapping.longestJobSeconds, 60);
});

test('exact-nine charges slow worker and gate execution after idle queue, with unchanged 900/901 boundary', () => {
  for (const execution of [900, 901, 1000]) {
    const end = 600 + execution;
    const result = measure(splitSample(Array(6).fill([0, 600, end]), Array(3).fill([end, end, end]), end));
    assert.equal(result.queueCreditSeconds, 600);
    assert.equal(result.chargedSeconds, execution);
    assert.equal(result.longestJobSeconds, execution);
    if (execution === 900) assert.equal(budget(result, null, false), true);
    else assert.throws(() => budget(result, null, false));
  }
  const slowGate = measure(splitSample(Array(6).fill([0, 600, 700]), Array(3).fill([700, 800, 1801]), 1801));
  assert.equal(slowGate.queueCreditSeconds, 700);
  assert.equal(slowGate.chargedSeconds, 1101);
  assert.equal(slowGate.longestJobSeconds, 1001);
  assert.throws(() => budget(slowGate, null, false));
});

test('every gate must be created after all six workers complete, even when its start is later', () => {
  for (let worker = 0; worker < 6; worker++) for (let gate = 6; gate < 9; gate++) {
    const data = splitSample();
    data.jobs.jobs[worker].completed_at = iso(550);
    // Gates start at 600, but creation at 500 predates this one worker.
    assertSplitInvalid(data, `worker ${worker}, gate ${gate}: whole-matrix completion`);
    for (let i = 6; i < 9; i++) data.jobs.jobs[i].created_at = iso(550);
    assert.equal(measure(data).credit, 'applied', 'equality at last worker completion is valid');
    data.jobs.jobs[gate].created_at = iso(549);
    assertSplitInvalid(data, `worker ${worker}, early-created gate ${gate}`);
  }
});

test('exact-nine rejects counts, partial arrays, duplicate or unknown names, wrong labels and invalid IDs', () => {
  const mutations = [
    ...[0, 2, 3, 4, 6, 8, 10, 101, '9'].map(count => data => { data.jobs.total_count = count; }),
    data => { data.jobs.jobs.pop(); },
    data => { data.jobs.jobs.push({ ...data.jobs.jobs[0], id: 10 }); },
    data => { data.jobs.jobs = null; },
    data => { data.jobs.jobs = data.jobs.jobs.slice(0, 3); data.jobs.total_count = 3; },
    data => { data.jobs.jobs = data.jobs.jobs.slice(6); data.jobs.total_count = 3; },
  ];
  for (const mutate of mutations) {
    const data = splitSample(); mutate(data); assertSplitInvalid(data, 'count or closed layout');
  }
  for (let i = 0; i < 9; i++) {
    const changes = [
      ['id', 0], ['id', -1], ['id', 1.5], ['id', Number.MAX_SAFE_INTEGER + 1], ['id', (i + 1) % 9 + 1],
      ['name', 'other'], ['name', `prefix ${splitSample().jobs.jobs[i].name}`],
      ['name', splitSample().jobs.jobs[(i + 1) % 9].name],
      ['labels', []], ['labels', null], ['labels', ['other']], ['labels', ['ubuntu-latest', 'other']],
    ];
    for (const [key, value] of changes) {
      const data = splitSample(); data.jobs.jobs[i][key] = value;
      assertSplitInvalid(data, `job ${i}.${key}=${value}`);
    }
    const wrongOS = splitSample();
    wrongOS.jobs.jobs[i].labels = [wrongOS.jobs.jobs[i].labels[0] === 'ubuntu-latest' ? 'windows-latest' : 'ubuntu-latest'];
    assertSplitInvalid(wrongOS, `job ${i} mismatched runner label`);
    const missing = splitSample(); missing.jobs.jobs[i] = null;
    assertSplitInvalid(missing, `job ${i} missing`);
  }
});

test('exact-nine preserves attempt, run, repository and SHA trust for run and all job roles', () => {
  for (const [key, value] of [
    ['id', 43], ['id', 0], ['id', 1.5], ['run_attempt', 2], ['path', 'other'], ['status', 'queued'],
    ['event', 'pull_request'], ['head_branch', 'other'], ['head_sha', 'b'.repeat(40)], ['head_sha', 'A'.repeat(40)],
    ['run_started_at', null], ['run_started_at', '2026-02-30T00:00:00Z'],
    ['updated_at', iso(604801)], ['updated_at', iso(-1)], ['updated_at', '2026-01-01T00:20:00.000Z'],
  ]) {
    const data = splitSample(); const listed = globalThis.structuredClone(data.run); data.run[key] = value;
    const result = queueMeasurement(duration(listed), data.run, data.jobs, listed, 'main');
    assert.equal(result.credit, 'unavailable:run-invalid', `run.${key}`);
    assert.equal(result.chargedSeconds, null);
    assert.deepEqual(result.jobs, []);
  }
  for (let i = 0; i < 9; i++) for (const [key, value] of [
    ['run_id', 43], ['run_attempt', 2], ['head_sha', 'b'.repeat(40)], ['head_sha', 'A'.repeat(40)],
  ]) {
    const data = splitSample(); data.jobs.jobs[i][key] = value;
    assertSplitInvalid(data, `job ${i}.${key}`);
  }
  const candidate = splitSample(); candidate.run.event = 'pull_request'; candidate.run.head_repository = { id: 7 };
  assert.equal(measure(candidate, candidate.run, 'candidate', 7).credit, 'applied');
  for (const repositoryId of [undefined, 0, 7.5, 8]) assert.equal(measure(candidate, candidate.run, 'candidate', repositoryId).credit, 'unavailable:run-invalid');
  assert.equal(measure(candidate, { ...candidate.run, head_sha: 'b'.repeat(40) }, 'candidate', 7).credit, 'unavailable:run-invalid');
});

test('strict integer-second timestamps and within-run ordering apply to every worker and gate', () => {
  for (let i = 0; i < 9; i++) {
    for (const key of ['created_at', 'started_at', 'completed_at']) for (const value of [
      null, '', 0, '2026-02-30T00:00:00Z', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:60Z',
    ]) {
      const data = splitSample(); data.jobs.jobs[i][key] = value;
      assertSplitInvalid(data, `job ${i}.${key}=${value}`);
    }
    for (const [key, value] of [
      ['created_at', iso(-1)], ['created_at', iso(i < 6 ? 401 : 601)],
      ['started_at', iso(i < 6 ? 501 : 701)], ['started_at', iso(i < 6 ? -1 : 499)],
      ['completed_at', iso(i < 6 ? 399 : 599)], ['completed_at', iso(1001)],
    ]) {
      const data = splitSample(); data.jobs.jobs[i][key] = value;
      assertSplitInvalid(data, `job ${i}.${key}=${value}`);
    }
  }
  const maxSpan = splitSample(undefined, undefined, 604800);
  assert.equal(measure(maxSpan).credit, 'applied');
});

test('only a successful run and every successful worker and gate receive exact-nine credit', () => {
  for (const seconds of [800, 1000]) for (const conclusion of ['failure', 'cancelled']) for (let i = -1; i < 9; i++) {
    const data = splitSample(undefined, undefined, seconds);
    (i < 0 ? data.run : data.jobs.jobs[i]).conclusion = conclusion;
    const result = measure(data);
    assert.equal(result.credit, 'withheld:not-green', `job ${i}: ${conclusion}`);
    assert.equal(result.queueCreditSeconds, 500);
    assert.equal(result.chargedSeconds, seconds - 500);
    assert.throws(() => budget(result, null, false), /did not succeed/);
  }
  for (let i = 0; i < 9; i++) for (const [key, value] of [
    ['conclusion', 'skipped'], ['conclusion', null], ['conclusion', ''], ['status', 'queued'], ['status', 'in_progress'],
    ['created_at', null], ['started_at', null], ['completed_at', null],
  ]) {
    const data = splitSample(); data.jobs.jobs[i][key] = value;
    assertSplitInvalid(data, `unfinished/skipped job ${i}.${key}`);
  }
});

test('exact-nine ci-speed still requires both strict charged and longest reductions above slow main', () => {
  const baseline = measure(splitSample(Array(6).fill([0, 600, 1600]), Array(3).fill([1600, 1600, 1600]), 1600));
  const queueOnly = measure(splitSample(Array(6).fill([0, 0, 1000]), Array(3).fill([1000, 1000, 1000]), 1000));
  assert.throws(() => budget(baseline, queueOnly, true));
  const faster = measure(splitSample(Array(6).fill([0, 600, 1500]), Array(3).fill([1500, 1500, 1500]), 1500));
  assert.equal(budget(baseline, faster, true), true);
  assert.throws(() => budget(baseline, faster, false));
  for (const change of [{ chargedSeconds: 1000 }, { longestJobSeconds: 1000 }, { credit: 'withheld:not-green' }, { conclusion: 'failure' }]) {
    assert.throws(() => budget(baseline, { ...faster, ...change }, true));
    assert.throws(() => budget({ ...baseline, ...change, credit: 'withheld:not-green' }, faster, true));
  }
});

test('geometry: concurrent waits, execution overlap, serial gaps, prefix/tail and no-pending idle', () => {
  for (const [spans, seconds, Q] of [
    [[[0, 400, 500], [0, 400, 500], [0, 400, 500]], 1000, 400],
    [[[0, 500, 600], [0, 100, 400], [600, 600, 600]], 600, 200],
    [[[10, 20, 30], [30, 50, 60], [60, 80, 90]], 100, 50],
    [[[10, 20, 30], [40, 50, 60], [70, 80, 90]], 100, 30],
    [[[0, 0, 100], [100, 100, 100], [100, 100, 100]], 100, 0],
    [[[0, 0, 0], [0, 0, 0], [0, 0, 0]], 0, 0],
  ]) {
    const result = measure(sample(spans, seconds));
    assert.equal(result.queueCreditSeconds, Q);
    assert.equal(result.chargedSeconds, seconds - Q);
  }
});

test('slow execution is charged even after 600 seconds of idle queue; exact 900 boundary', () => {
  const slow = measure(sample([[0, 600, 1600], [0, 600, 1600], [0, 600, 1600]], 1600));
  assert.equal(slow.chargedSeconds, 1000);
  assert.throws(() => budget(slow, null, false));
  const boundary = measure(sample([[0, 600, 1500], [0, 600, 1500], [0, 600, 1500]], 1500));
  assert.equal(budget(boundary, null, false), true);
});

test('every metadata defect withholds credit and cannot authorize ci-speed', () => {
  const changes = [
    ['run', 'id', 43], ['run', 'id', 1.5], ['run', 'run_attempt', 2], ['run', 'path', 'other'],
    ['run', 'status', 'queued'], ['run', 'event', 'pull_request'], ['run', 'head_branch', 'other'],
    ['run', 'head_sha', 'b'.repeat(40)], ['run', 'head_sha', 'x'.repeat(40)],
    ['run', 'run_started_at', null], ['run', 'run_started_at', '2026-02-30T00:00:00Z'],
    ['run', 'updated_at', '2026-01-01T00:20:00.000Z'], ['run', 'updated_at', iso(604801)],
    ['run', 'updated_at', iso(-1)],
    ['payload', 'total_count', 2], ['payload', 'total_count', 4], ['payload', 'total_count', 101],
    ['payload', 'jobs', []], ['payload', 'jobs', null],
    ['job', 'id', 0], ['job', 'id', 1.5], ['job', 'id', 2],
    ['job', 'run_id', 43], ['job', 'run_attempt', 2], ['job', 'head_sha', 'b'.repeat(40)],
    ['job', 'name', 'verify (windows-latest)'], ['job', 'name', 'other'],
    ['job', 'labels', []], ['job', 'labels', ['macos-latest']], ['job', 'labels', ['ubuntu-latest', 'other']],
    ['job', 'status', 'queued'], ['job', 'conclusion', ''], ['job', 'conclusion', null], ['job', 'conclusion', 'skipped'],
    ...['created_at', 'started_at', 'completed_at'].flatMap(key => [[ 'job', key, null ], ['job', key, '2026-02-30T00:00:00Z'], ['job', key, '2026-01-01T00:00:00.000Z']]),
    ['job', 'created_at', iso(-1)], ['job', 'created_at', iso(401)], ['job', 'started_at', iso(501)], ['job', 'completed_at', iso(399)], ['job', 'completed_at', iso(1001)],
  ];
  for (const [target, key, value] of changes) {
    const data = sample();
    const listed = globalThis.structuredClone(data.run);
    (target === 'run' ? data.run : target === 'payload' ? data.jobs : data.jobs.jobs[0])[key] = value;
    const result = queueMeasurement({ ...duration(listed), seconds: 1000 }, data.run, data.jobs, listed, 'main');
    assert.equal(result.chargedSeconds, null, `${target}.${key}=${value}`);
    assert.equal(result.credit, `unavailable:${target === 'run' ? 'run' : 'jobs'}-invalid`);
    assert.deepEqual(result.jobs, []);
    assert.throws(() => budget(result, measure(sample()), true));
    assert.throws(() => budget({ ...measure(sample()), seconds: 1200, chargedSeconds: 1000 }, result, true));
  }
  const data = sample();
  data.run.event = 'pull_request'; data.run.head_repository = { id: 7 };
  assert.equal(measure(data, data.run, 'candidate', 8).credit, 'unavailable:run-invalid');
  assert.equal(measure(data, data.run, 'candidate', 7).credit, 'applied');
  data.run.head_repository = {};
  assert.equal(measure(data, data.run, 'candidate', undefined).credit, 'unavailable:run-invalid');
  data.run.event = 'push';
  assert.equal(measure(data, data.run, 'candidate', 7).credit, 'unavailable:run-invalid');
  const duplicatePlatform = sample();
  duplicatePlatform.jobs.jobs[0].name = duplicatePlatform.jobs.jobs[1].name;
  duplicatePlatform.jobs.jobs[0].labels = duplicatePlatform.jobs.jobs[1].labels;
  assert.equal(measure(duplicatePlatform).credit, 'unavailable:jobs-invalid');
  const tooMany = sample(); tooMany.jobs.jobs.push(globalThis.structuredClone(tooMany.jobs.jobs[0]));
  assert.equal(measure(tooMany).credit, 'unavailable:jobs-invalid');
  const missing = sample(); missing.jobs.jobs[0] = null;
  assert.equal(measure(missing).credit, 'unavailable:jobs-invalid');
});

test('failed run or any failed/cancelled complete job blocks even below the wall budget', () => {
  for (const seconds of [800, 1475]) for (const target of ['run', 'job']) {
    const data = sample(undefined, seconds);
    (target === 'run' ? data.run : data.jobs.jobs[0]).conclusion = 'failure';
    const result = measure(data);
    assert.equal(result.credit, 'withheld:not-green');
    assert.throws(() => budget(result, null, false), /did not succeed/);
  }
  const data = sample(); data.jobs.jobs[0].conclusion = 'cancelled';
  assert.equal(measure(data).credit, 'withheld:not-green');
  data.jobs.jobs[0].started_at = null;
  assert.equal(measure(data).credit, 'unavailable:jobs-invalid');
});

test('only a complete, same-identity rerun can supply a new timing measurement', () => {
  const data = splitSample();
  data.run.run_attempt = 2;
  for (const job of data.jobs.jobs) job.run_attempt = 2;
  const listed = { ...data.run, run_attempt: 3 };
  const rerun = () => queueMeasurement(duration(data.run), data.run, data.jobs, listed, 'main', undefined, { attempt: 2, expectedJobCount: 9 });

  assert.equal(rerun().credit, 'applied');
  const carried = data.jobs.jobs[0];
  carried.started_at = iso(-100);
  carried.completed_at = iso(-50);
  assert.equal(rerun().credit, 'unavailable:partial-rerun');
  carried.created_at = iso(-110);
  assert.equal(rerun().credit, 'unavailable:partial-rerun');
  data.jobs.jobs[1].head_sha = 'b'.repeat(40);
  assert.equal(rerun().credit, 'unavailable:jobs-invalid', 'malformed identity cannot be skipped as a partial rerun');
  data.jobs.jobs[1].head_sha = listed.head_sha;
  carried.completed_at = iso(1);
  assert.equal(rerun().credit, 'unavailable:jobs-invalid', 'timing crossing the attempt boundary is ambiguous');
});


test('ci-speed rejects queue-only reduction, failed baseline even with faster green candidate, and requires both strict reductions', () => {
  const baseline = measure(sample([[0, 0, 1000], [0, 100, 1000], [0, 0, 1000]], 1500));
  const candidate = { ...baseline, seconds: 1200, chargedSeconds: 1200 };
  assert.throws(() => budget(baseline, candidate, true)); // tail/queue-only change
  candidate.chargedSeconds = 900;
  assert.throws(() => budget(baseline, candidate, true)); // longest unchanged
  candidate.longestJobSeconds = 999;
  assert.equal(budget(baseline, candidate, true), true);
  assert.throws(() => budget(baseline, candidate, false));
  assert.throws(() => budget({ ...baseline, conclusion: 'failure', credit: 'withheld:not-green' }, candidate, true));
  assert.throws(() => budget(baseline, { ...candidate, credit: 'unavailable:jobs-invalid', chargedSeconds: null }, true));
  assert.throws(() => budget(baseline, { ...candidate, chargedSeconds: baseline.chargedSeconds }, true));
});

test('exact public attempt-1 fixtures reproduce ADR0025; PR162 cannot claim ci-speed', () => {
  const results = actualRuns.map(({ run, jobs }) => measure({ run, jobs }, run, run.event === 'push' ? 'main' : 'candidate', 1453422996));
  assert.deepEqual(results.map(r => [r.seconds, r.queueCreditSeconds, r.chargedSeconds, r.longestJobSeconds, r.credit]), [
    [1475, 737, 738, 372, 'withheld:not-green'], [1311, 434, 877, 585, 'applied'],
  ]);
  assert.throws(() => budget(results[0], results[1], true));
  assert.throws(() => budget(results[0], null, false));
});


test('successful run with one failed job receives no idle credit below wall budget', () => {
  const data = sample([[0, 600, 1000], [0, 600, 1000], [0, 600, 1000]], 1000);
  data.jobs.jobs[0].conclusion = 'failure';
  const result = measure(data);
  assert.equal(result.conclusion, 'success');
  assert.equal(result.chargedSeconds, 400);
  assert.equal(result.credit, 'withheld:not-green');
  assert.throws(() => budget(result, null, false));
});
