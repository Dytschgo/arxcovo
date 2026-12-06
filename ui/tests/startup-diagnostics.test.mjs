import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { startupFailureDiagnostics } from './startup-diagnostics.ts';

test('startup diagnostics retain only allowlisted state and error counts', async () => {
  const secret = 'private-token';
  const page = {
    evaluate: async () => ({ readyState: secret, url: secret, title: secret, navigation: { type: secret, domContentLoaded: secret, load: true } }),
    consoleMessages: async () => [secret],
    pageErrors: async () => [secret, secret],
  };
  const result = await startupFailureDiagnostics(page, 123.4);
  assert.deepEqual(result, {
    elapsedMs: 123, pollCount: null,
    snapshot: { state: { readyState: 'other', url: 'other', title: 'other', navigation: { type: 'other', domContentLoaded: false, load: true } }, consoleCount: 1, pageErrorCount: 2 },
  });
  assert.equal(JSON.stringify(result).includes(secret), false);
});

test('startup diagnostics do not replace the original failure when collection rejects', async () => {
  const page = { evaluate: async () => { throw new Error('private-token'); }, consoleMessages: async () => [], pageErrors: async () => [] };
  assert.deepEqual(await startupFailureDiagnostics(page, 50), { elapsedMs: 50, pollCount: null, snapshot: null });
});
