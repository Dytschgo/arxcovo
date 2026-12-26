export const RUST_UBUNTU_RUNNER = 'ubuntu-24.04';
const WINDOWS_BUILD = 'rust (windows-latest, build)';
const WINDOWS_CHECKS = 'rust (windows-latest, checks)';
const windowsShards = count => Array.from({ length: count }, (_, i) => `rust (windows-latest, shard ${i + 1}/${count})`);
const LINUX_BUILD = 'rust (ubuntu-latest, build)';
const LINUX_CHECKS = 'rust (ubuntu-latest, checks)';
const LINUX_SHARDS = [1, 2, 3].map(shard => `rust (ubuntu-latest, shard ${shard}/3)`);
const AUTHORITY_FENCE = 'authority fence (ubuntu-latest)';
const AUTHORITY_FENCE_WINDOWS = 'authority fence (windows-latest)';
const CHANGES = 'changes';
const WINDOWS_COVERAGE_STEP = 'Verify Windows nextest execution coverage';
const MAIN_STALE_SECONDS = 60 * 60;

export function budget(latest, candidate, speed) {
  if (!latest || !Number.isFinite(latest.seconds) || latest.seconds < 0) throw Error('No valid completed main CI baseline');
  if (latest.conclusion !== 'success' || latest.credit === 'withheld:not-green') {
    throw Error('Main CI did not succeed');
  }
  if ((creditable(latest) ? latest.chargedSeconds : latest.seconds) <= 900) return true;
  if (speed && creditable(latest) && creditable(candidate) && candidate.chargedSeconds < latest.chargedSeconds && candidate.longestJobSeconds < latest.longestJobSeconds) return true;
  throw Error('over 900s; ci-speed needs charged+exec reduction');
}

export function creditable(run) {
  return run?.credit === 'applied' && run.conclusion === 'success' && Number.isFinite(run.chargedSeconds) && run.chargedSeconds >= 0;
}

function timestamp(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value)) return NaN;
  const ms = Date.parse(value);
  return Number.isFinite(ms) && new Date(ms).toISOString() === value.replace('Z', '.000Z') ? ms / 1000 : NaN;
}

export function unfinishedMainRun(run, now = Date.now()) {
  const since = timestamp(run.status === 'in_progress' ? run.run_started_at : run.updated_at);
  const age = now / 1000 - since;
  const blocked = !Number.isFinite(age) || age < 0 ? 'invalid-main-run-timestamp'
    : age >= MAIN_STALE_SECONDS ? 'stale-main-run' : null;
  return { runId: run.id, attempt: run.run_attempt, pending: true, blocked };
}

// All validation precedes the sweep. Metadata defects on green runs retain the wall rule.
export function queueMeasurement(wall, run, payload, listed, kind, repositoryId, { attempt = 1, expectedJobCount } = {}) {
  const unavailable = code => ({ ...wall, metric: 'charged-v1', chargedSeconds: null, queueCreditSeconds: null, longestJobSeconds: null, credit: `unavailable:${code}`, jobs: [] });
  const S = timestamp(run?.run_started_at), U = timestamp(run?.updated_at);
  if (!run || !Number.isSafeInteger(run.id) || run.id < 1 || run.id !== listed.id || run.run_attempt !== attempt ||
      (attempt !== 1 && (kind !== 'main' || !Number.isSafeInteger(attempt) || attempt < 2 ||
        !Number.isSafeInteger(listed.run_attempt) || attempt > listed.run_attempt)) ||
      run.path !== '.github/workflows/ci.yml' || run.status !== 'completed' ||
      (kind === 'main' ? run.event !== 'push' || run.head_branch !== 'main' : run.event !== 'pull_request') ||
      !/^[a-f0-9]{40}$/.test(run.head_sha ?? '') || run.head_sha !== listed.head_sha ||
      (kind !== 'main' && (!Number.isSafeInteger(repositoryId) || repositoryId < 1 || run.head_repository?.id !== repositoryId)) ||
      !Number.isFinite(S) || !Number.isFinite(U) || U - S !== wall.seconds || U - S < 0 || U - S > 604800) return unavailable('run-invalid');
  if (!payload || ![3, 9, 10, 11, 12, 13, 14, 16, 17, 18, 22].includes(payload.total_count) || !Array.isArray(payload.jobs) || payload.jobs.length !== payload.total_count) return unavailable('jobs-invalid');
  if (expectedJobCount && payload.total_count !== expectedJobCount) return unavailable('jobs-invalid');
  const split = payload.total_count !== 3;
  // The historical ten- and twelve-job layouts had macOS and no fence. Later
  // layouts keep the fence and Windows archive jobs with no macOS entries on
  // PRs or main (macOS runs advisory in ci-macos.yml): ten jobs with two
  // Windows shards, twelve with four, fourteen with split Linux and two Windows
  // shards, or sixteen with split Linux and four Windows shards. Eleven and
  // seventeen are the ten- and sixteen-job layouts with the Windows fence as
  // its own worker instead of inside the Windows checks job. Eighteen adds
  // the changed-path job that every worker waits for, and twenty-two, the
  // current layout, is the same with eight Windows shards. A pull request that
  // skips workers matches no layout and earns no credit.
  const gated = [18, 22].includes(payload.total_count);
  const linuxSplit = [14, 16, 17, 18, 22].includes(payload.total_count);
  const windowsFenced = [11, 17, 18, 22].includes(payload.total_count);
  const twoPlatform = linuxSplit || windowsFenced || ([10, 12].includes(payload.total_count) && payload.jobs.some(job => job?.name === AUTHORITY_FENCE));
  const shardNames = windowsShards(payload.total_count === 22 ? 8 : twoPlatform && [12, 16, 17, 18].includes(payload.total_count) ? 4 : 2);
  const platforms = twoPlatform ? ['ubuntu-latest', 'windows-latest'] : ['ubuntu-latest', 'windows-latest', 'macos-latest'];
  const names = new Map((split ? ['rust', 'ui', 'verify'] : ['verify']).flatMap(phase => {
    const gate = split && phase === 'verify';
    return platforms.map(os => {
      let label = gate ? 'ubuntu-latest' : os;
      if (phase === 'rust' && os === 'ubuntu-latest') label = RUST_UBUNTU_RUNNER;
      return [`${phase} (${os})`, { label, gate }];
    });
  }));
  const sharded = payload.total_count >= 10;
  const archived = twoPlatform || payload.total_count >= 12;
  const fenced = twoPlatform || payload.total_count === 13;
  if (sharded) {
    names.delete('rust (windows-latest)');
    for (const name of archived ? [...shardNames, WINDOWS_BUILD, WINDOWS_CHECKS] : shardNames) {
      names.set(name, { label: 'windows-latest', gate: false });
    }
  }
  if (linuxSplit) {
    names.delete('rust (ubuntu-latest)');
    for (const name of [LINUX_CHECKS, LINUX_BUILD, ...LINUX_SHARDS]) names.set(name, { label: RUST_UBUNTU_RUNNER, gate: false });
  }
  // Each authority fence job is one more worker that every gate waits for.
  if (fenced) names.set(AUTHORITY_FENCE, { label: RUST_UBUNTU_RUNNER, gate: false });
  if (windowsFenced) names.set(AUTHORITY_FENCE_WINDOWS, { label: 'windows-latest', gate: false });
  if (gated) names.set(CHANGES, { label: RUST_UBUNTU_RUNNER, gate: false });
  const ids = new Set(), intervals = [];
  for (const job of payload.jobs) {
    const expected = names.get(job?.name);
    if (!job || !Number.isSafeInteger(job.id) || job.id < 1 || ids.has(job.id) || !expected || !names.delete(job.name) ||
        job.run_id !== run.id || job.run_attempt !== attempt || job.head_sha !== run.head_sha ||
        !Array.isArray(job.labels) || job.labels.length !== 1 || job.labels[0] !== expected.label ||
        job.status !== 'completed' || typeof job.conclusion !== 'string' || !job.conclusion || job.conclusion === 'skipped') return unavailable('jobs-invalid');
    if (sharded && expected.gate && job.conclusion === 'success') {
      if (!Array.isArray(job.steps)) return unavailable('jobs-invalid');
      const checks = job.steps.filter(step => step?.name === WINDOWS_COVERAGE_STEP);
      if (checks?.length !== 1 || checks[0].status !== 'completed' || checks[0].conclusion !== 'success') return unavailable('jobs-invalid');
    }
    ids.add(job.id);
    const c = timestamp(job.created_at), s = timestamp(job.started_at), e = timestamp(job.completed_at);
    if (![c, s, e].every(Number.isFinite)) return unavailable('jobs-invalid');
    // GitHub labels carried jobs with the new attempt and can give them a new
    // creation time while retaining their prior execution timestamps.
    const inherited = attempt > 1 && s < S && s <= e && e <= S && (c <= s || (S <= c && c <= U));
    if (!inherited && !(S <= c && c <= s && s <= e && e <= U)) return unavailable('jobs-invalid');
    intervals.push({ c, s, e, name: job.name, gate: expected.gate, inherited });
  }
  // The trusted split gates depend on both complete matrices. Early creation is
  // ineligible even when execution starts later; dependency waits earn no credit.
  if (split) {
    const workersCompleted = Math.max(...intervals.filter(({ gate }) => !gate).map(({ e }) => e));
    if (intervals.some(({ c, gate, inherited }) => gate && !inherited && c < workersCompleted)) return unavailable('jobs-invalid');
  }
  if (intervals.some(({ inherited }) => inherited)) return unavailable('partial-rerun');
  if (gated) {
    const changes = intervals.find(({ name }) => name === CHANGES);
    if (intervals.some(({ name, s }) => name !== CHANGES && s < changes.e)) return unavailable('jobs-invalid');
  }
  // Shards run the archive their build job made, so build plus slowest shard is one path.
  const archivePath = (buildName, expectedShards) => {
    const build = intervals.find(({ name }) => name === buildName);
    const shards = intervals.filter(({ name }) => expectedShards.includes(name));
    return shards.some(({ s }) => s < build.e) ? null : build.e - build.s + Math.max(...shards.map(({ s, e }) => e - s));
  };
  const windowsPath = archived ? archivePath(WINDOWS_BUILD, shardNames) : 0;
  const linuxPath = linuxSplit ? archivePath(LINUX_BUILD, LINUX_SHARDS) : 0;
  if (windowsPath === null || linuxPath === null) return unavailable('jobs-invalid');
  const points = [...new Set([S, U, ...intervals.flatMap(({ c, s, e }) => [c, s, e])])].sort((a, b) => a - b);
  let queueCreditSeconds = 0;
  for (let i = 0; i < points.length - 1; i++) {
    const t = points[i];
    if (intervals.some(({ c, s }) => c <= t && t < s) && !intervals.some(({ s, e }) => s <= t && t < e)) queueCreditSeconds += points[i + 1] - t;
  }
  return { ...wall, metric: 'charged-v1', chargedSeconds: wall.seconds - queueCreditSeconds, queueCreditSeconds,
    longestJobSeconds: Math.max(windowsPath, linuxPath, ...intervals.map(({ s, e }) => e - s)),
    credit: run.conclusion === 'success' && payload.jobs.every(job => job.conclusion === 'success') ? 'applied' : 'withheld:not-green',
    jobs: payload.jobs.map(job => ({ id: job.id, name: job.name, conclusion: job.conclusion, created: job.created_at, started: job.started_at, completed: job.completed_at })).sort((a, b) => a.name.localeCompare(b.name)) };
}
export function eligible(author, association, sameRepository, allowlist) {
  return sameRepository && ['OWNER', 'MEMBER', 'COLLABORATOR'].includes(association) && allowlist.includes(author);
}
export function duration(run) {
  const seconds = (Date.parse(run.updated_at) - Date.parse(run.run_started_at)) / 1000;
  if (run.status !== 'completed' || !Number.isFinite(seconds) || seconds < 0) throw Error('Invalid completed workflow run');
  return { runId: run.id, sha: run.head_sha, seconds, conclusion: run.conclusion };
}
