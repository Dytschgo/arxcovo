// Owner configuration for the one-job GitHub Actions controller. See docs/actions-runners.md.
import { posix } from 'node:path';

/** Carries only a fixed code. Messages from GitHub, the worker or Node never reach it. */
export class ControllerError extends Error {
  constructor(code, { status = null, transient = false } = {}) {
    super(code);
    this.name = 'ControllerError';
    this.code = code;
    this.status = status;
    this.transient = transient;
  }
}
export function need(condition, code) {
  if (!condition) throw new ControllerError(code);
}

const minute = 60_000;
/** Fixed on purpose: the installation token lives one hour and has to outlast every phase. */
export const LIMITS = Object.freeze({
  ready: 10 * minute, pickup: 5 * minute, job: 25 * minute, settle: minute,
  workerStop: minute, workerKill: 5_000, cleanup: minute,
  pickupPoll: 5_000, jobPoll: 15_000, cleanupPoll: 10_000,
  request: 15_000, tokenLifetime: 50 * minute,
});
export const APP_PERMISSIONS = Object.freeze({
  actions: 'read', contents: 'read', metadata: 'read', organization_self_hosted_runners: 'write',
});
const EVENTS = ['push', 'workflow_dispatch'];
const REFUSED_REPOSITORIES = new Set(['dytschgo/arxcovo']);

export const isId = value => Number.isSafeInteger(value) && value > 0;
const isText = (value, pattern) => typeof value === 'string' && pattern.test(value);

function exactKeys(value, keys) {
  need(value !== null && typeof value === 'object' && !Array.isArray(value), 'config-shape');
  const actual = Object.keys(value).sort();
  need(actual.length === keys.length && [...keys].sort().every((key, i) => key === actual[i]), 'config-shape');
}
function absolutePath(value) {
  // Live mode is Linux only, so paths are POSIX even when `plan` runs elsewhere.
  need(isText(value, /^\/[\x20-\x7e]{1,1023}$/) && posix.normalize(value) === value && !value.endsWith('/'), 'config-path');
}
function uniqueList(value, max, valid) {
  need(Array.isArray(value) && value.length > 0 && value.length <= max, 'config-list');
  need(value.every(valid) && new Set(value).size === value.length, 'config-list');
}

// JSON.parse keeps the last value of a repeated key. In valid JSON the only
// colons outside strings are object separators. The exact shape checks below
// account for all keys that survived parsing, including escaped spellings.
function keyCount(text) {
  let quoted = false;
  let count = 0;
  for (let i = 0; i < text.length; i += 1) {
    if (quoted && text[i] === '\\') i += 1;
    else if (text[i] === '"') quoted = !quoted;
    else if (!quoted && text[i] === ':') count += 1;
  }
  return count;
}

export function parseConfig(text) {
  let config;
  try {
    config = JSON.parse(text);
  } catch {
    throw new ControllerError('config-json');
  }
  exactKeys(config, ['version', 'enabled', 'organization', 'repository', 'runnerGroupId', 'workflow',
    'actorIds', 'events', 'app', 'worker', 'stateDirectory']);
  need(config.version === 1 && typeof config.enabled === 'boolean', 'config-shape');
  const { organization, repository, workflow, app, worker } = config;

  exactKeys(organization, ['login', 'id']);
  need(isText(organization.login, /^[A-Za-z0-9][A-Za-z0-9-]{0,38}$/) && isId(organization.id), 'config-organization');
  exactKeys(repository, ['name', 'id']);
  need(isText(repository.name, /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}$/) && isId(repository.id), 'config-repository');
  need(!REFUSED_REPOSITORIES.has(fullName(config).toLowerCase()), 'repository-is-public');
  need(isId(config.runnerGroupId), 'config-runner-group');

  exactKeys(workflow, ['id', 'path', 'branch', 'sha256', 'jobName', 'jobKey']);
  need(isId(workflow.id) && isText(workflow.path, /^\.github\/workflows\/[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}\.ya?ml$/)
    && isText(workflow.branch, /^[A-Za-z0-9][A-Za-z0-9._-]*(\/[A-Za-z0-9][A-Za-z0-9._-]*)*$/)
    && workflow.branch.length <= 100 && !workflow.branch.includes('..') && !workflow.branch.startsWith('refs/')
    && isText(workflow.sha256, /^[0-9a-f]{64}$/)
    && isText(workflow.jobName, /^[\x21-\x7e]([\x20-\x7e]{0,98}[\x21-\x7e])?$/)
    && isText(workflow.jobKey, /^[a-z][a-z0-9]{0,19}$/), 'config-workflow');
  uniqueList(config.actorIds, 20, isId);
  uniqueList(config.events, EVENTS.length, event => EVENTS.includes(event));

  exactKeys(app, ['id', 'installationId', 'privateKeyPath']);
  need(isId(app.id) && isId(app.installationId), 'config-app');
  const archive = Object.hasOwn(worker ?? {}, 'archiveSha256');
  exactKeys(worker, ['binary', 'sha256', 'serverConfig', ...(archive ? ['archiveSha256'] : [])]);
  if (archive) need(isText(worker.archiveSha256, /^[0-9a-f]{64}$/), 'config-archive');
  need(isText(worker.sha256, /^[0-9a-f]{64}$/), 'config-worker');
  [app.privateKeyPath, worker.binary, worker.serverConfig, config.stateDirectory].forEach(absolutePath);
  const keys = [config, organization, repository, workflow, app, worker].reduce((sum, item) => sum + Object.keys(item).length, 0);
  need(keys === keyCount(text), 'config-duplicate');
  return config;
}

export function fullName(config) {
  return `${config.organization.login}/${config.repository.name}`;
}
/** The only entry allowed in the runner group's workflow restriction. */
export function selectedWorkflow(config) {
  return `${fullName(config)}/${config.workflow.path}@refs/heads/${config.workflow.branch}`;
}
/** Unique per job, run and attempt. It is the job's whole `runs-on` and the runner's only custom label. */
export function routeLabel(config, runId, runAttempt) {
  return `arxcovo-${config.workflow.jobKey}-${runId}-${runAttempt}`;
}
