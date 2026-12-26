// One job, one VM, one runner, then stop.
import { randomBytes } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { ControllerError, LIMITS, need, routeLabel } from './config.mjs';
import { assignment, checkJobIdentity, checkPolicy, checkRunner, claimKey, discover, recheck } from './policy.mjs';
import { checkJitConfig } from './worker.mjs';

const CONCLUSIONS = ['success', 'failure', 'neutral', 'skipped', 'timed_out', 'action_required'];
const MISSED_POLLS = 3;
export const systemClock = {
  now: Date.now,
  sleep: (ms, signal) => delay(ms, undefined, { signal }).catch(() => {}),
};
const codeOf = error => (error instanceof ControllerError ? error.code : 'internal-error');

/**
 * Returns `{ outcome, settled, ... }` built only from fixed codes and validated ids. `settled` is
 * false when a VM or a runner registration may remain; the state then blocks later cycles.
 */
export async function runCycle({
  config, github, state, launchWorker, signal, clock = systemClock,
  randomName = () => `arxcovo-${randomBytes(16).toString('hex')}`,
}) {
  state.begin();
  let claim = null;
  let settled = true;
  try {
    await github.connect(signal);
    const commit = await checkPolicy(github, config, null, signal);
    const { found, refused } = await discover(github, config, commit, state.isClaimed, signal);
    if (!found) return { outcome: 'idle', settled, refused };
    const { run, job } = found;
    claim = state.claim(claimKey(config, run, job));
    if (!claim) return { outcome: 'idle', settled, refused };
    settled = false;
    claim.note({ event: 'claimed', runId: run.id, jobId: job.id, runAttempt: run.run_attempt });
    const attempt = createAttempt({ config, github, launchWorker, signal, clock, claim, found, name: randomName() });
    const result = await attempt.serve();
    claim.note({ event: 'finished', ...result });
    settled = result.settled;
    return { ...result, runId: run.id, jobId: job.id, runAttempt: run.run_attempt, refused };
  } catch (error) {
    return { outcome: codeOf(error), settled };
  } finally {
    await github.revoke().catch(() => {}); // The token also expires by itself within the hour.
    claim?.close();
    if (settled) state.settle();
  }
}

function createAttempt({ config, github, launchWorker, signal, clock, claim, found, name }) {
  const { run, job } = found;
  const route = routeLabel(config, run.id, run.run_attempt);
  let worker = null;
  let runnerId;
  let mayBeRegistered = false;

  /** Sleeps, but wakes early for an abort or for any of the given promises. */
  async function pause(ms, ...wake) {
    const timer = new globalThis.AbortController();
    const stop = () => timer.abort();
    signal.addEventListener('abort', stop, { once: true });
    try {
      if (!signal.aborted) await Promise.race([clock.sleep(ms, timer.signal), ...wake]);
    } finally {
      signal.removeEventListener('abort', stop);
      timer.abort();
    }
  }
  /** Cleanup waits must run in full even after an abort. */
  async function waitForExit(ms) {
    const timer = new globalThis.AbortController();
    if (!worker.result) await Promise.race([clock.sleep(ms, timer.signal), worker.exit]);
    timer.abort();
  }

  async function serve() {
    let outcome = 'completed';
    let conclusion = null;
    try {
      worker = launchWorker();
      await pause(LIMITS.ready, worker.ready, worker.exit);
      need(!signal.aborted, 'aborted');
      need(!worker.result, 'worker-failed');
      need(worker.isReady, 'worker-not-ready');
      await recheck(github, config, found, signal);
      need(!signal.aborted, 'aborted');
      need(!worker.result, 'worker-failed');
      await register();
      conclusion = await watch();
    } catch (error) {
      outcome = codeOf(error);
    }
    // The VM goes first, so nothing can still use the registration while it is removed.
    const vmGone = await stopWorker();
    const runnerGone = await unregister().catch(() => false);
    const settled = vmGone && runnerGone;
    return { outcome: outcome === 'completed' && !settled ? 'cleanup-unconfirmed' : outcome, conclusion, settled };
  }

  async function register() {
    // On disk before the request, so a crash or a lost answer leaves a name to look for.
    claim.note({ event: 'registering', runnerName: name });
    mayBeRegistered = true;
    let created;
    try {
      created = await github.createJitRunner(name, route);
    } catch (error) {
      // A 4xx answer, or a request held back by an earlier limit, is definite. Anything else may have
      // created the runner, and is never repeated.
      const unsent = error.code === 'github-backoff' && error.status === null;
      if (unsent || (error.status >= 400 && error.status < 500)) mayBeRegistered = false;
      throw error;
    }
    checkRunner(config, created.runner, { name, route });
    runnerId = created.runner.id;
    claim.note({ event: 'registered', runnerId });
    checkJitConfig(created.encoded);
    need(!signal.aborted, 'aborted');
    need(!worker.result, 'worker-failed');
    worker.provide(created.encoded);
  }

  async function watch() {
    const runner = { id: runnerId, name };
    const pickupBy = clock.now() + LIMITS.pickup;
    let finishBy = null;
    let settleBy = null;
    let missed = 0;
    let astray = 0;
    for (;;) {
      need(!signal.aborted, 'aborted');
      need(!worker.result || worker.result.completed, 'worker-failed');
      if (worker.result) settleBy ??= clock.now() + LIMITS.settle;
      try {
        const current = await github.job(job.id, signal);
        checkJobIdentity(config, run, current);
        need(current.id === job.id, 'job-identity');
        const assigned = assignment(current, runner);
        need(assigned !== 'other', 'runner-mismatch');
        if (current.status === 'completed') {
          need(current.conclusion !== 'cancelled', 'job-cancelled');
          need(assigned === 'ours', 'job-not-served');
          need(CONCLUSIONS.includes(current.conclusion), 'github-response');
          await pause(LIMITS.settle, worker.exit);
          need(!signal.aborted, 'aborted');
          need(worker.result, 'worker-not-finished');
          need(worker.result.completed, 'worker-failed');
          return current.conclusion;
        }
        if (finishBy === null && current.status === 'in_progress' && assigned === 'ours') {
          finishBy = clock.now() + LIMITS.job;
          claim.note({ event: 'picked-up' });
        }
        if (finishBy === null && settleBy === null) {
          // GitHub does not bind a JIT runner to a job. A runner that is busy or gone while the job
          // still waits has taken another one. Several polls allow for GitHub's own delay.
          const seen = await github.runner(runnerId, signal);
          if (seen) checkRunner(config, seen, { name, route, id: runnerId });
          astray = !seen || seen.busy ? astray + 1 : 0;
          need(astray < MISSED_POLLS, 'runner-took-other-job');
        }
        missed = 0;
      } catch (error) {
        missed += 1;
        if (!error.transient || missed >= MISSED_POLLS) throw error;
      }
      const now = clock.now();
      need(settleBy === null || now < settleBy, 'completion-unconfirmed');
      need(finishBy !== null || now < pickupBy, 'pickup-timeout');
      need(finishBy === null || now < finishBy, 'job-timeout');
      await pause(finishBy === null ? LIMITS.pickupPoll : LIMITS.jobPoll, ...(worker.result ? [] : [worker.exit]));
    }
  }

  async function stopWorker() {
    if (!worker) return true;
    worker.close();
    await waitForExit(LIMITS.workerStop);
    if (!worker.result) {
      worker.kill();
      await waitForExit(LIMITS.workerKill);
    }
    return worker.result?.clean === true;
  }

  /** Deletes only a runner whose id, random name, group and label are this attempt's. */
  async function unregister() {
    if (!mayBeRegistered) return true;
    const deadline = clock.now() + LIMITS.cleanup;
    for (;;) {
      const runner = runnerId === undefined ? await github.findRunner(name) : await github.runner(runnerId);
      if (!runner) {
        // Normal after a finished job. A 404 can also mean lost access, so the list must agree.
        // An unknown id with no match stays unresolved: the lost request may still arrive.
        return runnerId !== undefined && await github.findRunner(name) === null;
      }
      checkRunner(config, runner, { name, route, id: runnerId });
      if (runner.busy === false) {
        const deleted = await github.deleteRunner(runner.id);
        if (deleted === 204) return true;
        if (deleted === 404) return await github.findRunner(name) === null;
        // A 422 or lost response is unresolved. Never repeat a mutation.
        return false;
      }
      if (clock.now() >= deadline) return false;
      await clock.sleep(LIMITS.cleanupPoll);
    }
  }
  return { serve };
}
