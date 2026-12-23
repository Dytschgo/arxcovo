import { budget, creditable } from './policy.mjs';

export class DiscoveryError extends Error {}
export class StatusLimitError extends Error {
  constructor(sha) {
    super(`ci-time-budget on ${sha} reached GitHub's status limit. A new head SHA is required to publish a fresh result`);
  }
}

function prError(number, error) {
  return error instanceof StatusLimitError ? new Error(`PR #${number} could not be evaluated: ${error.message}`, { cause: error }) : error;
}

export async function evaluateEvent(io, triggeringHead) {
  try {
    await evaluatePullRequests(io);
  } catch (error) {
    if (error instanceof DiscoveryError && /^[a-f0-9]{40}$/.test(triggeringHead ?? '')) {
      try {
        await io.postStatus(triggeringHead, 'failure', 'Policy discovery failed; retry required');
      } catch (postError) {
        throw new AggregateError([error, postError], error.message);
      }
    }
    throw error;
  }
}

const mainMarker = latest => latest ? `Main run ${latest.runId}: attempt ${latest.attempt ?? 1}:` : 'No valid completed main CI baseline';

function measurementPrefix(latest) {
  if (!latest) return '';
  const charged = latest.chargedSeconds == null ? `n/a (${latest.credit?.split(':')[1] ?? 'run-invalid'})` : `${latest.chargedSeconds}s${creditable(latest) ? '' : ' uncredited (not-green)'}`;
  return `${mainMarker(latest)} wall ${latest.seconds}s, charged ${charged}; `;
}

export function decideBudget(latest, candidate, labels) {
  if (latest?.blocked) return { state: 'failure', description: `${mainMarker(latest)} ${latest.blocked}. Inspect Actions. If stuck, cancel and re-run all jobs` };
  if (latest?.pending) return { state: 'pending', description: `${mainMarker(latest)} waiting for CI completion` };
  const prefix = measurementPrefix(latest);
  try {
    budget(latest, candidate, labels.some(label => label.name === 'ci-speed'));
    const reduction = (creditable(latest) ? latest.chargedSeconds : latest.seconds) > 900;
    return { state: 'success', description: prefix + (reduction ? `ci-speed reduction ${candidate.chargedSeconds}s/${candidate.longestJobSeconds}s` : 'budget satisfied') };
  } catch (error) {
    return { state: 'failure', description: prefix + error.message };
  }
}

export function statusPublisher({ readStatus, createStatus }) {
  const cache = new Map();
  const get = async sha => {
    if (!cache.has(sha)) cache.set(sha, await readStatus(sha));
    return cache.get(sha);
  };
  const post = async (sha, state, description) => {
    description = description.slice(0, 140);
    let previous;
    try { previous = await get(sha); } catch { /* A read failure must not prevent publishing failure. */ }
    if (previous?.state === state && previous.description === description) return;
    await createStatus(sha, state, description);
    cache.set(sha, { state, description });
  };
  return { get, post };
}

export async function evaluatePullRequests({ listPullRequests, getPullRequest, getMainRun, getCandidateRun, getStatus, postStatus }) {
  let prs;
  try { prs = await listPullRequests(); } catch (cause) { throw new DiscoveryError('Open PR discovery failed', { cause }); }
  let latest;
  try {
    if (prs.length >= 100) throw Error('Open PR limit reached; evaluation refused');
    latest = await getMainRun();
  } catch (error) {
    const ready = prs.filter(pr => !pr.draft);
    const results = await Promise.allSettled(ready.map(async pr => postStatus(pr.head.sha, 'failure', 'Main CI measurement unavailable; retry required')));
    const failures = results.flatMap((result, index) => result.status === 'rejected' ? [prError(ready[index].number, result.reason)] : []);
    if (failures.length) throw new AggregateError(failures, error.message, { cause: error });
    throw error;
  }
  const errors = [];
  for (const listed of prs) {
    let pr = listed;
    try {
      pr = await getPullRequest(listed.number);
      const head = pr.head.sha;
      if (pr.state !== 'open' || pr.draft) continue;
      if (latest?.pending) {
        const result = decideBudget(latest, null, []);
        await postStatus(head, result.state, result.description);
        continue;
      }
      const previous = await getStatus(head);
      // Invalidate an old success before reading a candidate for a changed baseline.
      if (previous?.state === 'success' && (!latest || latest.blocked || !previous.description?.startsWith(measurementPrefix(latest)))) {
        await postStatus(head, 'pending', `${mainMarker(latest)} evaluating budget`);
      }
      const candidate = creditable(latest) && latest.chargedSeconds > 900 && pr.labels.some(label => label.name === 'ci-speed') ? await getCandidateRun(pr) : null;
      const current = await getPullRequest(pr.number);
      if (current.state !== 'open' || current.draft) continue;
      pr = current;
      if (current.head.sha !== head) {
        await postStatus(current.head.sha, 'pending', 'Head changed; waiting for next CI evaluation');
        continue;
      }
      const result = decideBudget(latest, candidate, current.labels);
      await postStatus(head, result.state, result.description);
    } catch (error) {
      errors.push(prError(listed.number, error));
      if (pr.draft || error instanceof StatusLimitError) continue;
      try {
        await postStatus(pr.head.sha, 'failure', 'CI budget evaluation failed; retry required');
      } catch (postError) {
        errors.push(prError(listed.number, postError));
      }
    }
  }
  if (errors.length) throw new AggregateError(errors, 'One or more PR budgets could not be evaluated');
}
