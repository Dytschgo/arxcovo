// Every admission rule. Checks take GitHub's answer and throw a coded refusal; missing fields refuse.
import { createHash } from 'node:crypto';
import { ControllerError, fullName, isId, need, routeLabel, selectedWorkflow } from './config.mjs';

const SHA1 = /^[0-9a-f]{40}$/;
const BUILT_IN_LABELS = new Set(['self-hosted', 'linux', 'x64']);
const MAX_JOB_LOOKUPS = 10;

function checkRepository(config, repository) {
  need(repository.id === config.repository.id && repository.full_name === fullName(config)
    && repository.owner?.id === config.organization.id && repository.owner.type === 'Organization', 'repository-identity');
  need(repository.private === true && repository.visibility === 'private', 'repository-not-private');
  need(repository.fork === false && repository.archived === false && repository.disabled === false, 'repository-state');
}
function checkGroup(config, group, repositories) {
  need(group.id === config.runnerGroupId && group.default === false && group.inherited === false, 'group-identity');
  need(group.allows_public_repositories === false, 'group-allows-public');
  need(group.visibility === 'selected' && repositories.length === 1 && repositories[0]?.id === config.repository.id
    && repositories[0].private === true, 'group-repositories');
  need(group.restricted_to_workflows === true && Array.isArray(group.selected_workflows)
    && group.selected_workflows.length === 1 && group.selected_workflows[0] === selectedWorkflow(config), 'group-workflows');
}
function checkWorkflowFile(config, file) {
  need(file.type === 'file' && file.path === config.workflow.path && file.encoding === 'base64'
    && typeof file.content === 'string', 'workflow-file');
  const digest = createHash('sha256').update(Buffer.from(file.content, 'base64')).digest('hex');
  need(digest === config.workflow.sha256, 'workflow-not-reviewed');
}

/** Checks everything not tied to one run. Returns the commit whose workflow file was compared. */
export async function checkPolicy(github, config, commit, signal) {
  checkRepository(config, await github.repository(signal));
  checkGroup(config, await github.group(signal), await github.groupRepositories(signal));
  const workflow = await github.workflow(signal);
  need(workflow.id === config.workflow.id && workflow.path === config.workflow.path && workflow.state === 'active', 'workflow-identity');
  const branch = await github.branch(signal);
  need(branch.name === config.workflow.branch && branch.protected === true && SHA1.test(branch.commit?.sha), 'branch-not-protected');
  const reviewed = commit ?? branch.commit.sha;
  checkWorkflowFile(config, await github.workflowFile(reviewed, signal));
  return reviewed;
}

export function checkRun(config, run, commit) {
  const { workflow, repository } = config;
  need(isId(run?.id) && isId(run.run_attempt), 'run-identity');
  need(run.workflow_id === workflow.id
    && [workflow.path, `${workflow.path}@${workflow.branch}`, `${workflow.path}@refs/heads/${workflow.branch}`].includes(run.path), 'run-workflow');
  need(config.events.includes(run.event), 'run-event');
  need(run.repository?.id === repository.id && run.head_repository?.id === repository.id && run.head_repository.fork === false, 'run-from-fork');
  need(Array.isArray(run.pull_requests) && run.pull_requests.length === 0, 'run-from-pull-request');
  need(run.head_branch === workflow.branch && run.head_sha === commit, 'run-ref');
  need([run.actor, run.triggering_actor].every(actor => actor?.type === 'User' && config.actorIds.includes(actor.id)), 'run-actor');
  need(run.referenced_workflows === undefined || run.referenced_workflows === null
    || (Array.isArray(run.referenced_workflows) && run.referenced_workflows.length === 0), 'run-reusable-workflow');
  need(['queued', 'in_progress'].includes(run.status) && run.conclusion === null, 'run-not-waiting');
}

export function checkJobIdentity(config, run, job) {
  need(isId(job?.id) && job.run_id === run.id && job.run_attempt === run.run_attempt && job.head_sha === run.head_sha
    && job.head_branch === config.workflow.branch && job.name === config.workflow.jobName, 'job-identity');
}
/** Returns the run's one waiting job, or null when there is nothing to do for this run. */
export function selectJob(config, run, jobs) {
  const named = jobs.filter(job => job?.name === config.workflow.jobName);
  if (named.length === 0) return null;
  need(named.length === 1, 'job-ambiguous');
  const [job] = named;
  checkJobIdentity(config, run, job);
  if (job.status !== 'queued') return null;
  const route = routeLabel(config, run.id, run.run_attempt);
  need(Array.isArray(job.labels) && job.labels.length === 1 && job.labels[0] === route, 'job-labels');
  need(jobs.filter(other => other?.labels?.some?.(label => String(label).toLowerCase() === route)).length === 1, 'job-ambiguous');
  need(job.conclusion === null && !job.runner_id && !job.runner_name, 'job-already-assigned');
  return job;
}

export function checkRunner(config, runner, { name, route, id }) {
  need(isId(runner?.id) && (id === undefined || runner.id === id) && runner.name === name
    && (runner.runner_group_id === undefined || runner.runner_group_id === config.runnerGroupId), 'runner-identity');
  const labels = Array.isArray(runner.labels) ? runner.labels.map(label => String(label?.name).toLowerCase()) : [];
  need(labels.includes(route) && labels.every(label => label === route || BUILT_IN_LABELS.has(label)), 'runner-labels');
  need(runner.ephemeral !== false, 'runner-not-ephemeral');
}
/** GitHub reports an unassigned job with null, 0 or an empty name. */
export function assignment(job, runner) {
  if ((job.runner_id && job.runner_id !== runner.id) || (job.runner_name && job.runner_name !== runner.name)) return 'other';
  return job.runner_id && job.runner_name ? 'ours' : 'none';
}

/** Finds the oldest unclaimed job that passes every check. Refused runs are only counted by code. */
export async function discover(github, config, commit, isClaimed, signal) {
  const runs = new Map();
  for (const status of ['queued', 'in_progress']) {
    for (const run of await github.runs(status, signal)) runs.set(run?.id, run);
  }
  const refused = {};
  let lookups = 0;
  for (const run of [...runs.values()].sort((a, b) => a?.id - b?.id)) {
    try {
      checkRun(config, run, commit);
    } catch (error) {
      count(refused, error);
      continue;
    }
    if (lookups === MAX_JOB_LOOKUPS) break;
    lookups += 1;
    const jobs = await github.jobs(run.id, run.run_attempt, signal);
    try {
      const job = selectJob(config, run, jobs);
      if (job && !isClaimed(claimKey(config, run, job))) return { found: { run, job }, refused };
    } catch (error) {
      count(refused, error);
    }
  }
  return { found: null, refused };
}
function count(refused, error) {
  if (!(error instanceof ControllerError)) throw error;
  refused[error.code] = (refused[error.code] ?? 0) + 1;
}
export function claimKey(config, run, job) {
  return { repositoryId: config.repository.id, jobId: job.id, runAttempt: run.run_attempt };
}

/** The last look before a runner exists: policy first, the run and its job last. */
export async function recheck(github, config, { run, job }, signal) {
  await checkPolicy(github, config, run.head_sha, signal);
  const current = await github.run(run.id, signal);
  need(current.id === run.id && current.run_attempt === run.run_attempt, 'run-changed');
  checkRun(config, current, run.head_sha);
  const waiting = selectJob(config, current, await github.jobs(run.id, run.run_attempt, signal));
  need(waiting?.id === job.id, 'job-changed');
}
