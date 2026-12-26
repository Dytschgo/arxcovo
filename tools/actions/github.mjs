// The few GitHub REST calls this controller needs. Nothing here retries.
import { createPrivateKey, sign } from 'node:crypto';
import { URLSearchParams } from 'node:url';
import { APP_PERMISSIONS, ControllerError, LIMITS, isId, need } from './config.mjs';

const ORIGIN = 'https://api.github.com';
export const API_VERSION = '2026-03-10';
const MAX_BODY = 4 * 1024 * 1024;
const PER_PAGE = 100;
const MAX_PAGES = 3;

export function loadAppKey(pem) {
  let key;
  try {
    key = createPrivateKey(pem);
  } catch {
    throw new ControllerError('app-key');
  }
  need(key.asymmetricKeyType === 'rsa' && key.asymmetricKeyDetails.modulusLength >= 2048, 'app-key');
  return key;
}
export function appJwt(appId, key, nowMs) {
  const now = Math.floor(nowMs / 1000);
  const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
  const body = `${encode({ alg: 'RS256', typ: 'JWT' })}.${encode({ iat: now - 60, exp: now + 300, iss: String(appId) })}`;
  return `${body}.${sign('RSA-SHA256', Buffer.from(body), key).toString('base64url')}`;
}
function samePermissions(actual) {
  const expected = Object.entries(APP_PERMISSIONS);
  return actual !== null && typeof actual === 'object' && Object.keys(actual).length === expected.length
    && expected.every(([name, access]) => actual[name] === access);
}

export function createGitHub({ config, key, now = Date.now, fetch = globalThis.fetch }) {
  const org = `/orgs/${config.organization.login}/actions`;
  const repo = `/repos/${config.organization.login}/${config.repository.name}`;
  let token = null;
  let stopped = false;

  /** Resolves to `{ status, data }` for an expected status and throws a coded error for all else. */
  async function request(method, path, { expect = [200], body, signal, bearer = token } = {}) {
    need(!stopped, 'github-backoff');
    need(bearer !== null, 'github-not-connected');
    const timeout = globalThis.AbortSignal.timeout(LIMITS.request);
    let response;
    let bytes = null;
    try {
      response = await fetch(`${ORIGIN}${path}`, {
        method,
        redirect: 'manual',
        signal: signal ? globalThis.AbortSignal.any([signal, timeout]) : timeout,
        headers: {
          accept: 'application/vnd.github+json',
          authorization: `Bearer ${bearer}`,
          'user-agent': 'self-hosted-runner-controller',
          'x-github-api-version': API_VERSION,
          ...(body === undefined ? {} : { 'content-type': 'application/json' }),
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
      if (expect.includes(response.status) && response.status !== 204 && response.status !== 404) {
        bytes = await readBody(response);
      } else {
        await response.body?.cancel();
      }
    } catch (error) {
      if (error instanceof ControllerError) throw error;
      throw signal?.aborted ? new ControllerError('aborted') : new ControllerError('github-unreachable', { transient: true });
    }
    const { status, headers } = response;
    const limited = status === 403 || status === 429 || headers.has('retry-after');
    // One refusal or an exhausted quota ends every later call, cleanup included.
    if (limited || headers.get('x-ratelimit-remaining') === '0') stopped = true;
    if (limited) throw new ControllerError('github-backoff', { status });
    if (!expect.includes(status)) throw new ControllerError('github-status', { status, transient: status >= 500 });
    if (bytes === null) return { status, data: null };
    try {
      return { status, data: JSON.parse(bytes.toString('utf8')) };
    } catch {
      throw new ControllerError('github-response');
    }
  }
  async function readBody(response) {
    need(response.body !== null, 'github-response');
    const chunks = [];
    let length = 0;
    for await (const chunk of response.body) {
      length += chunk.length;
      need(length <= MAX_BODY, 'github-response-size');
      chunks.push(chunk);
    }
    return Buffer.concat(chunks);
  }
  async function get(path, signal) {
    const { data } = await request('GET', path, { signal });
    need(data !== null && typeof data === 'object', 'github-response');
    return data;
  }
  async function list(path, field, signal, query = {}) {
    const items = [];
    for (let page = 1; page <= MAX_PAGES; page += 1) {
      const data = await get(`${path}?${new URLSearchParams({ ...query, per_page: PER_PAGE, page })}`, signal);
      need(Array.isArray(data[field]) && data[field].length <= PER_PAGE && Number.isSafeInteger(data.total_count), 'github-response');
      need(data.total_count <= PER_PAGE * MAX_PAGES, 'github-too-many');
      items.push(...data[field]);
      if (items.length >= data.total_count) {
        need(items.length === data.total_count, 'github-response');
        return items;
      }
      need(data[field].length === PER_PAGE, 'github-response');
    }
    throw new ControllerError('github-response');
  }

  return {
    async connect(signal) {
      const bearer = appJwt(config.app.id, key, now());
      const path = `/app/installations/${config.app.installationId}`;
      const { data: installation } = await request('GET', path, { bearer, signal });
      need(installation?.id === config.app.installationId && installation.app_id === config.app.id
        && installation.target_type === 'Organization' && installation.account?.id === config.organization.id
        && installation.suspended_at === null, 'app-installation');
      need(samePermissions(installation.permissions), 'app-permissions');
      const { data } = await request('POST', `${path}/access_tokens`, {
        bearer, signal, expect: [201], body: { repository_ids: [config.repository.id], permissions: APP_PERMISSIONS },
      });
      need(typeof data?.token === 'string' && /^[\x21-\x7e]{20,4096}$/.test(data.token), 'app-token');
      token = data.token; // Kept before the checks below, so that a refused token is still revoked.
      need(samePermissions(data.permissions) && data.repository_selection === 'selected'
        && Array.isArray(data.repositories) && data.repositories.length === 1
        && data.repositories[0]?.id === config.repository.id
        && Date.parse(data.expires_at) - now() >= LIMITS.tokenLifetime, 'app-token');
    },
    async revoke() {
      if (token === null) return;
      try {
        await request('DELETE', '/installation/token', { expect: [204] });
      } finally {
        token = null;
      }
    },
    repository: signal => get(repo, signal),
    branch: signal => get(`${repo}/branches/${encodeURIComponent(config.workflow.branch)}`, signal),
    workflow: signal => get(`${repo}/actions/workflows/${config.workflow.id}`, signal),
    workflowFile: (sha, signal) => get(`${repo}/contents/${config.workflow.path}?ref=${sha}`, signal),
    group: signal => get(`${org}/runner-groups/${config.runnerGroupId}`, signal),
    groupRepositories: signal => list(`${org}/runner-groups/${config.runnerGroupId}/repositories`, 'repositories', signal),
    runs: (status, signal) => list(`${repo}/actions/workflows/${config.workflow.id}/runs`, 'workflow_runs', signal,
      { branch: config.workflow.branch, status }),
    run: (id, signal) => get(`${repo}/actions/runs/${id}`, signal),
    jobs: (id, attempt, signal) => list(`${repo}/actions/runs/${id}/attempts/${attempt}/jobs`, 'jobs', signal),
    job: (id, signal) => get(`${repo}/actions/jobs/${id}`, signal),

    /** Takes no abort signal: cutting this call short would only make its result unknown. */
    async createJitRunner(name, label) {
      const { data } = await request('POST', `${org}/runners/generate-jitconfig`, {
        expect: [201], body: { name, runner_group_id: config.runnerGroupId, labels: [label] },
      });
      return { runner: data?.runner, encoded: data?.encoded_jit_config };
    },
    /** Null when GitHub answers 404. */
    async runner(id, signal) {
      return (await request('GET', `${org}/runners/${id}`, { expect: [200, 404], signal })).data;
    },
    async findRunner(name) {
      const found = (await list(`${org}/runners`, 'runners', undefined, { name })).filter(runner => runner?.name === name);
      need(found.length <= 1, 'github-response');
      return found[0] ?? null;
    },
    /** The caller verifies a 404 independently and never retries a DELETE. */
    async deleteRunner(id) {
      need(isId(id), 'runner-identity');
      return (await request('DELETE', `${org}/runners/${id}`, { expect: [204, 404, 422] })).status;
    },
  };
}
