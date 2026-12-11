import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { startupFailureDiagnostics } from './tests/startup-diagnostics.ts';

test('startup diagnostics retain only allowlisted state, timings and error counts', async () => {
  const secret = 'private-token';
  const page = {
    evaluate: async () => ({ readyState: secret, url: secret, title: secret, navigation: { type: secret, domContentLoadedMs: secret, loadMs: 414.6 } }),
    consoleMessages: async () => [secret],
    pageErrors: async () => [secret, secret],
  };
  const result = await startupFailureDiagnostics(page, 123.4);
  assert.deepEqual(result, {
    elapsedMs: 123, pollCount: null,
    snapshot: { state: { readyState: 'other', url: 'other', title: 'other', navigation: { type: 'other', domContentLoadedMs: null, loadMs: 415 } }, consoleCount: 1, pageErrorCount: 2 },
  });
  assert.equal(JSON.stringify(result).includes(secret), false);
});

test('startup diagnostics do not replace the original failure when collection rejects', async () => {
  const page = { evaluate: async () => { throw new Error('private-token'); }, consoleMessages: async () => [], pageErrors: async () => [] };
  assert.deepEqual(await startupFailureDiagnostics(page, 50), { elapsedMs: 50, pollCount: null, snapshot: { state: null, consoleCount: 0, pageErrorCount: 0 } });
});

test('a stalled renderer is cut off at the deadline while completed counts survive', { timeout: 5000 }, async () => {
  const page = {
    evaluate: () => new Promise(() => {}),
    consoleMessages: async () => Array(250).fill('private-token'),
    pageErrors: async () => ['private-token', 'private-token'],
  };
  const start = Date.now();
  const result = await startupFailureDiagnostics(page, 5000);
  const duration = Date.now() - start;
  assert.ok(duration >= 900 && duration < 4000, `deadline took ${duration} ms`);
  assert.deepEqual(result, {
    elapsedMs: 5000, pollCount: null,
    snapshot: { state: null, consoleCount: 200, pageErrorCount: 2 },
  });
  assert.equal(JSON.stringify(result).includes('private-token'), false);
});
