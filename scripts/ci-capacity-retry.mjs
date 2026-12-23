import { spawnSync } from 'node:child_process';
import { pathToFileURL, URLSearchParams } from 'node:url';

const workflowPath = '.github/workflows/ci.yml';
const matrix = ['ubuntu-latest', 'windows-latest', 'macos-latest'];
const jobNames = new Set(matrix.flatMap(os => ['rust', 'ui', 'verify'].map(job => `${job} (${os})`)));
const shardedJobNames = new Set([
  ...[...jobNames].filter(name => name !== 'rust (windows-latest)'),
  'rust (windows-latest, shard 1/2)', 'rust (windows-latest, shard 2/2)',
]);
// Historical layouts with macOS only. The current Ubuntu/Windows workflow
// has separate fence and Ubuntu offline workers and never qualifies for this retry.
const archivedJobNames = new Set([
  ...shardedJobNames, 'rust (windows-latest, build)', 'rust (windows-latest, checks)', 'authority fence (ubuntu-latest)',
]);
const macWorkers = new Set(['rust (macos-latest)', 'ui (macos-latest)']);
const acquisitionError = 'The job was not acquired by Runner of type hosted even after multiple attempts';
const gateTitle = 'verify-needs';
const gateSteps = ['Set up job', 'Require every Rust and UI worker to succeed', 'Complete job'];
const windowsEvidenceSteps = [
  'Check out Windows nextest verifier', 'Select Windows nextest artifacts',
  'Download Windows nextest evidence', 'Verify Windows nextest execution coverage',
];

function failureAnnotations(annotations) {
  if (!Array.isArray(annotations) || annotations.length >= 100) return [];
  return annotations.filter(annotation => annotation.annotation_level === 'failure');
}

function hasAcquisitionFailure(annotations) {
  const failures = failureAnnotations(annotations);
  return failures.length === 1 && failures[0].message === acquisitionError &&
    failures[0].path === '.github' && failures[0].start_line === 1;
}

function hasDependencyFailure(annotations, messages) {
  const failures = failureAnnotations(annotations);
  return failures.every(failure => failure.path === '.github') &&
    failures.some(failure => failure.title === gateTitle && messages.includes(failure.message)) &&
    (failures.length === 1 || (failures.length === 2 &&
      failures.some(failure => failure.message === 'Process completed with exit code 1.')));
}

function capacityCandidate(job) {
  return macWorkers.has(job.name) && job.conclusion === 'cancelled' &&
    job.labels?.length === 1 && job.labels[0] === 'macos-latest' &&
    job.runner_id === 0 && job.runner_name === '' && job.steps?.length === 0;
}

function gateCandidate(job, sharded) {
  const steps = sharded
    ? [...gateSteps.slice(0, 2), ...windowsEvidenceSteps, gateSteps.at(-1)]
    : gateSteps;
  return job.name.startsWith('verify (') && job.conclusion === 'failure' &&
    job.labels?.length === 1 && job.labels[0] === 'ubuntu-latest' && job.steps?.length === steps.length &&
    job.steps.every((step, index) => step.name === steps[index] && step.number === index + 1 &&
      step.status === 'completed' && step.conclusion ===
        (index === 1 ? 'failure' : index === 0 || index === steps.length - 1 ? 'success' : 'skipped'));
}

function classifyCapacityJobs(result) {
  const { jobs, total_count: total } = result;
  const archived = total === archivedJobNames.size;
  const sharded = archived || total === shardedJobNames.size;
  const expected = archived ? archivedJobNames : sharded ? shardedJobNames : jobNames;
  if (total !== expected.size || !Array.isArray(jobs) || jobs.length !== total) return;

  const seenNames = new Set();
  const seenIds = new Set();
  const capacity = new Map();
  const gates = [];
  for (const job of jobs) {
    if (!expected.has(job.name) || seenNames.has(job.name) || seenIds.has(job.id) ||
        !Number.isSafeInteger(job.id) || job.id < 1 || job.status !== 'completed' ||
        !Array.isArray(job.steps)) return;
    seenNames.add(job.name);
    seenIds.add(job.id);
    if (job.conclusion === 'success' &&
        job.steps.every(step => ['success', 'skipped'].includes(step.conclusion))) continue;
    if (capacityCandidate(job)) capacity.set(job.name, job.id);
    else if (gateCandidate(job, sharded)) gates.push(job.id);
    else return;
  }

  if (!capacity.size) return;
  // GitHub can report an unacquired worker as cancelled in the Jobs API and
  // its matrix as abandoned in needs.<job>.result (CI run 46854247845).
  const dependencyResults = worker => capacity.has(`${worker} (macos-latest)`)
    ? ['cancelled', 'abandoned'] : ['success'];
  const windows = archived ? ' windows_build=success windows_test=success authority_fence=success' : '';
  const gateMessages = dependencyResults('rust').flatMap(rust =>
    dependencyResults('ui').map(ui => `dependency results: rust=${rust} ui=${ui}${windows}`));
  const ids = [...capacity.keys()].sort().map(name => capacity.get(name));
  return { ids, gates, gateMessages };
}

function positiveInteger(value) {
  if (!/^[1-9]\d*$/.test(value)) return undefined;
  const number = Number(value);
  return Number.isSafeInteger(number) ? number : undefined;
}

function isCurrentCI(run, id, attempt) {
  return attempt <= 2 && run.id === id && run.name === 'CI' && run.path === workflowPath &&
    run.run_attempt === attempt && run.status === 'completed' && ['failure', 'cancelled'].includes(run.conclusion);
}

function isNewestRun(run, api) {
  const created = Date.parse(run.created_at);
  if (!Number.isFinite(created) || !Number.isSafeInteger(run.run_number) || run.run_number < 1 ||
      typeof run.head_branch !== 'string' || !run.head_branch) return false;

  const events = run.event === 'pull_request' ? ['pull_request'] : ['push', 'workflow_dispatch'];
  return events.every(event => {
    const query = new URLSearchParams({ branch: run.head_branch, event, per_page: '100' });
    const { total_count: total, workflow_runs: runs } = api('CI run list', `actions/workflows/ci.yml/runs?${query}`);
    // GitHub returns the newest runs first. Older pages cannot make the run stale.
    if (!Number.isSafeInteger(total) || !Array.isArray(runs) || runs.length !== Math.min(total, 100) ||
        (event === run.event && !runs.some(candidate => candidate.id === run.id))) return false;

    return runs.every(candidate => {
      const candidateCreated = Date.parse(candidate.created_at);
      return Number.isSafeInteger(candidate.run_number) && candidate.run_number > 0 && Number.isFinite(candidateCreated) &&
        (candidate.run_number < run.run_number || (candidate.run_number === run.run_number && candidateCreated <= created));
    });
  });
}

export function retryCapacity({ repository, defaultBranch, workflowBlob, runId, expectedAttempt, api }) {
  const id = positiveInteger(runId);
  const attempt = positiveInteger(expectedAttempt);
  if (!id || !attempt || attempt >= 3) return false;

  const runPath = `actions/runs/${id}`;
  const run = api('CI run', runPath);
  if (!isCurrentCI(run, id, attempt)) return false;
  const isTrustedWorkflow = ref => {
    if (!/^[a-f0-9]{40}$/.test(ref)) return false;
    const file = api('CI workflow contents', `contents/${workflowPath}?ref=${ref}`);
    return file.type === 'file' && file.sha === workflowBlob;
  };
  const currentPull = pull => {
    const pr = api('pull request', `pulls/${pull.number}`);
    return pr.state === 'open' && pr.head?.sha === run.head_sha &&
      pr.base?.ref === defaultBranch && pr.base?.repo?.full_name === repository;
  };

  const pull = run.event === 'pull_request' && run.pull_requests?.length === 1 ? run.pull_requests[0] : undefined;
  if (run.event === 'pull_request') {
    if (!Number.isSafeInteger(pull?.number) || pull.number < 1) return false;
  } else if (!['push', 'workflow_dispatch'].includes(run.event) ||
      run.head_branch !== defaultBranch || run.head_repository?.full_name !== repository) {
    return false;
  }

  // A genuine worker failure can veto the retry using job metadata alone.
  const jobs = api('CI attempt jobs', `${runPath}/attempts/${attempt}/jobs?per_page=100`);
  const capacity = classifyCapacityJobs(jobs);
  if (!capacity || (pull && !currentPull(pull))) return false;

  const annotations = id => api('check annotations', `check-runs/${id}/annotations?per_page=100`);
  const { ids, gates, gateMessages } = capacity;
  if (!ids.every(id => hasAcquisitionFailure(annotations(id))) ||
      !gates.every(id => hasDependencyFailure(annotations(id), gateMessages)) ||
      !isTrustedWorkflow(run.head_sha) ||
      (pull && !isTrustedWorkflow(pull.base?.sha))) return false;

  const headRef = `refs/heads/${run.head_branch}`;
  const currentHead = () => {
    if (pull) return currentPull(pull);
    const branch = api('branch ref', `git/ref/heads/${encodeURIComponent(run.head_branch)}`);
    return branch.ref === headRef && branch.object?.type === 'commit' && branch.object.sha === run.head_sha;
  };

  if (!isNewestRun(run, api) || !currentHead()) return false;

  // GitHub has no atomic attempt precondition between this GET and the POST.
  if (!isCurrentCI(api('CI run', runPath), id, attempt)) return false;
  api('job rerun', `actions/jobs/${ids[0]}/rerun`, 'POST');

  // An accepted rerun starts a new attempt even if a GET still shows the old one.
  // Retrying both macOS workers needs both eligible attempts and fresh classification
  // on the next completion. GitHub's annotation carry-over is unverified. If the
  // copied cancellation lacks the acquisition annotation, a human must rerun it.
  return true;
}

class HttpError extends Error {}
class GitHubCliError extends Error {}

export function runWatcher({ env = process.env, spawn = spawnSync, log = console.log } = {}) {
  const { CI_RUN_ID, CI_RUN_ATTEMPT, DEFAULT_BRANCH, GITHUB_REPOSITORY, GH_TOKEN } = env;
  if (!GH_TOKEN || !DEFAULT_BRANCH || !/^[\w.-]+\/[\w.-]+$/.test(GITHUB_REPOSITORY ?? '')) {
    log('::error::Capacity retry: missing GitHub Actions context.');
    return 1;
  }

  const exec = (file, args, maxBuffer = 1024 * 1024) => spawn(file, args, {
    env, encoding: 'utf8', timeout: 15_000, maxBuffer, stdio: ['ignore', 'pipe', 'pipe'],
  });
  const api = (operation, path, method = 'GET') => {
    const maxBuffer = operation === 'CI run list' ? 4 * 1024 * 1024 : undefined;
    const { status, stdout, error } = exec('gh', [
      'api', '--include', '--method', method, `repos/${GITHUB_REPOSITORY}/${path}`,
    ], maxBuffer);
    const http = stdout?.match(/^HTTP\/\d+(?:\.\d+)? ([1-5]\d{2})(?: [^\r\n]*)?\r?\n/)?.[1];
    if (error || status === null || !http) throw new GitHubCliError();
    if (/^[45]/.test(http)) throw new HttpError(`${operation} (HTTP ${http})`);
    if (status !== 0 || !http.startsWith('2')) throw new GitHubCliError();
    if (method === 'POST') return;

    const boundary = /\r?\n\r?\n/.exec(stdout);
    if (!boundary) throw new GitHubCliError();
    let body;
    try {
      body = JSON.parse(stdout.slice(boundary.index + boundary[0].length));
    } catch {
      throw new GitHubCliError();
    }
    if (body === null || typeof body !== 'object') throw new GitHubCliError();
    return body;
  };

  try {
    const checkout = exec('git', ['rev-parse', `HEAD:${workflowPath}`]);
    const workflowBlob = checkout.stdout?.trim();
    if (checkout.error || checkout.status !== 0 || !/^[a-f0-9]{40}$/.test(workflowBlob ?? '')) {
      log('::error::Capacity retry: could not read the checked-out CI workflow.');
      return 1;
    }
    const retried = retryCapacity({
      repository: GITHUB_REPOSITORY, defaultBranch: DEFAULT_BRANCH, workflowBlob,
      runId: CI_RUN_ID, expectedAttempt: CI_RUN_ATTEMPT, api,
    });
    log(retried ? 'Requested a retry for hosted macOS capacity cancellations.' : 'CI run does not qualify for a capacity retry.');
    return 0;
  } catch (error) {
    // Never print subprocess errors, headers, response bodies or dynamic API paths.
    if (error instanceof HttpError) {
      log(`::warning::Capacity retry: ${error.message}.`);
      return 0;
    }
    log(error instanceof GitHubCliError
      ? '::error::Capacity retry: GitHub CLI did not complete a valid API request.'
      : '::error::Capacity retry: unexpected inspection error.');
    return 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = runWatcher();
}
