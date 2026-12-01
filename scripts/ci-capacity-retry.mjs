import { execFileSync } from 'node:child_process';
import { pathToFileURL, URLSearchParams } from 'node:url';

const workflowPath = '.github/workflows/ci.yml';
const matrix = ['ubuntu-latest', 'windows-latest', 'macos-latest'];
const jobNames = new Set(matrix.flatMap(os => ['rust', 'ui', 'verify'].map(job => `${job} (${os})`)));
const macWorkers = new Set(['rust (macos-latest)', 'ui (macos-latest)']);
const acquisitionError = 'The job was not acquired by Runner of type hosted even after multiple attempts';
const gateTitle = 'verify-needs';
const gateSteps = ['Set up job', 'Require every Rust and UI worker to succeed', 'Complete job'];

function failureAnnotations(annotations) {
  if (!Array.isArray(annotations) || annotations.length >= 100) return [];
  return annotations.filter(annotation => annotation.annotation_level === 'failure');
}

function hasAcquisitionFailure(annotations) {
  const failures = failureAnnotations(annotations);
  return failures.length === 1 && failures[0].message === acquisitionError &&
    failures[0].path === '.github' && failures[0].start_line === 1;
}

function hasDependencyFailure(annotations, message) {
  const failures = failureAnnotations(annotations);
  return failures.every(failure => failure.path === '.github') &&
    failures.some(failure => failure.title === gateTitle && failure.message === message) &&
    (failures.length === 1 || (failures.length === 2 &&
      failures.some(failure => failure.message === 'Process completed with exit code 1.')));
}

function capacityCandidate(job) {
  return macWorkers.has(job.name) && job.conclusion === 'cancelled' &&
    job.labels?.length === 1 && job.labels[0] === 'macos-latest' &&
    job.runner_id === 0 && job.runner_name === '' && job.steps?.length === 0;
}

function gateCandidate(job) {
  return job.name.startsWith('verify (') && job.conclusion === 'failure' &&
    job.labels?.length === 1 && job.labels[0] === 'ubuntu-latest' && job.steps?.length === gateSteps.length &&
    job.steps.every((step, index) => step.name === gateSteps[index] && step.number === index + 1 &&
      step.status === 'completed' && step.conclusion === (index === 1 ? 'failure' : 'success'));
}

function classifyCapacityJobs(result, readAnnotations) {
  const { jobs, total_count: total } = result;
  if (total !== jobNames.size || !Array.isArray(jobs) || jobs.length !== total) return [];

  const seenNames = new Set();
  const seenIds = new Set();
  const capacity = new Map();
  const gates = [];
  for (const job of jobs) {
    if (!jobNames.has(job.name) || seenNames.has(job.name) || seenIds.has(job.id) ||
        !Number.isSafeInteger(job.id) || job.id < 1 || job.status !== 'completed' ||
        !Array.isArray(job.steps)) return [];
    seenNames.add(job.name);
    seenIds.add(job.id);
    if (job.conclusion === 'success' &&
        job.steps.every(step => ['success', 'skipped'].includes(step.conclusion))) continue;
    if (capacityCandidate(job)) capacity.set(job.name, job.id);
    else if (gateCandidate(job)) gates.push(job.id);
    else return [];
  }

  // Each verify job reads the same aggregate results for the two worker matrices.
  const rust = capacity.has('rust (macos-latest)') ? 'cancelled' : 'success';
  const ui = capacity.has('ui (macos-latest)') ? 'cancelled' : 'success';
  const ids = [...capacity.values()];
  if (!ids.length || !ids.every(id => hasAcquisitionFailure(readAnnotations(id))) ||
      !gates.every(id => hasDependencyFailure(readAnnotations(id), `dependency results: rust=${rust} ui=${ui}`))) return [];
  return ids;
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
    const { total_count: total, workflow_runs: runs } = api(`actions/workflows/ci.yml/runs?${query}`);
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

export function retryCapacity({ repository, defaultBranch, workflowBlob, runId, expectedAttempt, api, publicApi }) {
  const id = positiveInteger(runId);
  const attempt = positiveInteger(expectedAttempt);
  if (!id || !attempt || attempt >= 3) return false;

  const runPath = `actions/runs/${id}`;
  const run = api(runPath);
  if (!isCurrentCI(run, id, attempt)) return false;
  const isTrustedWorkflow = ref => {
    if (!/^[a-f0-9]{40}$/.test(ref)) return false;
    const file = api(`contents/${workflowPath}?ref=${ref}`);
    return file.type === 'file' && file.sha === workflowBlob;
  };
  const currentPull = pull => {
    if (!Number.isSafeInteger(pull?.number) || pull.number < 1) return false;
    const pr = publicApi(`pulls/${pull.number}`);
    return pr.state === 'open' && pr.head?.sha === run.head_sha &&
      pr.base?.ref === defaultBranch && pr.base?.repo?.full_name === repository;
  };

  const pull = run.event === 'pull_request' && run.pull_requests?.length === 1 ? run.pull_requests[0] : undefined;
  if (run.event === 'pull_request') {
    if (!currentPull(pull)) return false;
  } else if (!['push', 'workflow_dispatch'].includes(run.event) ||
      run.head_branch !== defaultBranch || run.head_repository?.full_name !== repository) {
    return false;
  }

  const jobs = api(`${runPath}/attempts/${attempt}/jobs?per_page=100`);
  const annotations = id => publicApi(`check-runs/${id}/annotations?per_page=100`);
  const jobIds = classifyCapacityJobs(jobs, annotations);
  if (!jobIds.length || !isTrustedWorkflow(run.head_sha) ||
      (pull && !isTrustedWorkflow(pull.base?.sha))) return false;

  const headRef = `refs/heads/${run.head_branch}`;
  const currentHead = () => {
    if (pull) return currentPull(pull);
    const branch = api(`git/ref/heads/${encodeURIComponent(run.head_branch)}`);
    return branch.ref === headRef && branch.object?.type === 'commit' && branch.object.sha === run.head_sha;
  };

  let retried = false;
  for (const jobId of jobIds) {
    if (!isNewestRun(run, api) || !currentHead()) break;

    // A human rerun would have to start and finish in the seconds between this
    // GET and the POST for this request to start one extra attempt. GitHub has
    // no attempt precondition and does not specify whether it rejects old job
    // IDs. This POST targets only a classified capacity cancel and its dependents.
    // Once the live attempt advances, remaining IDs must be classified afresh.
    if (!isCurrentCI(api(runPath), id, attempt)) break;
    api(`actions/jobs/${jobId}/rerun`, 'POST');
    retried = true;
  }
  return retried;
}

function main() {
  const { CI_RUN_ID, CI_RUN_ATTEMPT, DEFAULT_BRANCH, GITHUB_REPOSITORY, GH_TOKEN } = process.env;
  if (!GH_TOKEN || !DEFAULT_BRANCH || !/^[\w.-]+\/[\w.-]+$/.test(GITHUB_REPOSITORY ?? '')) {
    throw new Error('Missing GitHub Actions context');
  }

  const exec = (file, args, maxBuffer = 1024 * 1024) => execFileSync(file, args, {
    encoding: 'utf8', timeout: 15_000, maxBuffer, stdio: ['ignore', 'pipe', 'pipe'],
  });
  const api = (path, method = 'GET') => {
    const maxBuffer = path.startsWith('actions/workflows/ci.yml/runs?') ? 4 * 1024 * 1024 : undefined;
    const body = exec('gh', ['api', '--method', method, `repos/${GITHUB_REPOSITORY}/${path}`], maxBuffer);
    return method === 'GET' ? JSON.parse(body) : undefined;
  };
  // Check annotations and PR state are public. Keep checks and pull-requests
  // permissions off the job token.
  const publicApi = path => JSON.parse(exec('curl', [
    '--disable', '--silent', '--fail', '--max-time', '10', '--max-filesize', '1048576',
    '--header', 'Accept: application/vnd.github+json', `https://api.github.com/repos/${GITHUB_REPOSITORY}/${path}`,
  ]));
  const retried = retryCapacity({
    repository: GITHUB_REPOSITORY, defaultBranch: DEFAULT_BRANCH,
    workflowBlob: exec('git', ['rev-parse', `HEAD:${workflowPath}`]).trim(),
    runId: CI_RUN_ID, expectedAttempt: CI_RUN_ATTEMPT, api, publicApi,
  });
  console.log(retried ? 'Requested a retry for hosted macOS capacity cancellations.' : 'CI run does not qualify for a capacity retry.');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    main();
  } catch {
    // API responses may contain untrusted strings and must stay out of logs.
    console.error('Could not inspect CI or request the capacity retry.');
    process.exitCode = 1;
  }
}
