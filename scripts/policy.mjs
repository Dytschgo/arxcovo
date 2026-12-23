export const RUST_UBUNTU_RUNNER = 'ubuntu-24.04';
const WINDOWS_BUILD = 'rust (windows-latest, build)';
const WINDOWS_CHECKS = 'rust (windows-latest, checks)';
const WINDOWS_SHARDS = [1, 2].map(shard => `rust (windows-latest, shard ${shard}/2)`);
const AUTHORITY_FENCE = 'authority fence (ubuntu-latest)';
const WINDOWS_AUTHORITY_FENCE = 'authority fence (windows-latest)';
const WINDOWS_AUTHORITY_FENCE_STEP = 'Test authority fence tooling and compiler controls';
const WINDOWS_COVERAGE_STEP = 'Verify Windows nextest execution coverage';
const UBUNTU_RUST = 'rust (ubuntu-latest)';
export const UBUNTU_OFFLINE = 'offline harnesses (ubuntu-latest)';
export const UBUNTU_OFFLINE_STEPS = [
  'Check the shipping credential observer offline',
  'Check the Session 2 scoped root runner offline',
  'Test the G3 observer receiver and mailbox relay',
];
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
  if (!payload || ![3, 9, 10, 11, 12, 13].includes(payload.total_count) || !Array.isArray(payload.jobs) || payload.jobs.length !== payload.total_count) return unavailable('jobs-invalid');
  if (expectedJobCount && payload.total_count !== expectedJobCount) return unavailable('jobs-invalid');
  const split = payload.total_count !== 3;
  // Twelve jobs can be the old macOS archive or the current Ubuntu/Windows
  // layout. The separate Windows fence and Ubuntu offline worker identify the latter.
  const splitUbuntuOffline = payload.total_count === 12 &&
    payload.jobs.some(job => [WINDOWS_AUTHORITY_FENCE, UBUNTU_OFFLINE].includes(job?.name));
  const splitWindowsFence = payload.total_count === 11 || splitUbuntuOffline;
  const twoPlatform = splitWindowsFence || (payload.total_count === 10 && payload.jobs.some(job => job?.name === AUTHORITY_FENCE));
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
    for (const name of archived ? [...WINDOWS_SHARDS, WINDOWS_BUILD, WINDOWS_CHECKS] : WINDOWS_SHARDS) {
      names.set(name, { label: 'windows-latest', gate: false });
    }
  }
  if (fenced) names.set(AUTHORITY_FENCE, { label: RUST_UBUNTU_RUNNER, gate: false });
  if (splitWindowsFence) names.set(WINDOWS_AUTHORITY_FENCE, { label: 'windows-latest', gate: false });
  if (splitUbuntuOffline) names.set(UBUNTU_OFFLINE, { label: RUST_UBUNTU_RUNNER, gate: false });
  const windowsFenceWorker = splitWindowsFence ? WINDOWS_AUTHORITY_FENCE : WINDOWS_CHECKS;
  const ids = new Set(), intervals = [];
  for (const job of payload.jobs) {
    const expected = names.get(job?.name);
    if (!job || !Number.isSafeInteger(job.id) || job.id < 1 || ids.has(job.id) || !expected || !names.delete(job.name) ||
        job.run_id !== run.id || job.run_attempt !== attempt || job.head_sha !== run.head_sha ||
        !Array.isArray(job.labels) || job.labels.length !== 1 || job.labels[0] !== expected.label ||
        job.status !== 'completed' || typeof job.conclusion !== 'string' || !job.conclusion || job.conclusion === 'skipped') return unavailable('jobs-invalid');
    // Require positive evidence even in older layouts with the suites embedded,
    // so omitting a worker cannot turn current metadata into a valid old layout.
    const requiredSteps = sharded && expected.gate ? [WINDOWS_COVERAGE_STEP]
      : twoPlatform && job.name === windowsFenceWorker ? [WINDOWS_AUTHORITY_FENCE_STEP]
      : splitWindowsFence && job.name === (splitUbuntuOffline ? UBUNTU_OFFLINE : UBUNTU_RUST)
        ? UBUNTU_OFFLINE_STEPS : [];
    if (job.conclusion === 'success') {
      for (const requiredStep of requiredSteps) {
        const checks = Array.isArray(job.steps) && job.steps.filter(step => step?.name === requiredStep);
        if (checks?.length !== 1 || checks[0].status !== 'completed' || checks[0].conclusion !== 'success') return unavailable('jobs-invalid');
      }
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
  let windowsPath = 0;
  if (archived) {
    const build = intervals.find(({ name }) => name === WINDOWS_BUILD);
    const shards = intervals.filter(({ name }) => WINDOWS_SHARDS.includes(name));
    if (shards.some(({ s }) => s < build.e)) return unavailable('jobs-invalid');
    windowsPath = build.e - build.s + Math.max(...shards.map(({ s, e }) => e - s));
  }
  const points = [...new Set([S, U, ...intervals.flatMap(({ c, s, e }) => [c, s, e])])].sort((a, b) => a - b);
  let queueCreditSeconds = 0;
  for (let i = 0; i < points.length - 1; i++) {
    const t = points[i];
    if (intervals.some(({ c, s }) => c <= t && t < s) && !intervals.some(({ s, e }) => s <= t && t < e)) queueCreditSeconds += points[i + 1] - t;
  }
  return { ...wall, metric: 'charged-v1', chargedSeconds: wall.seconds - queueCreditSeconds, queueCreditSeconds,
    longestJobSeconds: Math.max(windowsPath, ...intervals.map(({ s, e }) => e - s)),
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
