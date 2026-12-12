import { test } from 'node:test';
import assert from 'node:assert/strict';
import protectionProfile from '../.github/main-protection.json' with { type: 'json' };
import { enableAutoMerge } from './enable-auto-merge.mjs';

const head = 'a'.repeat(40);
const input = { repository: 'example/arxcovo', number: 1, head, allowlist: ['agent'] };
const readPull = ['api', 'repos/example/arxcovo/pulls/1'];
const readProtection = ['api', 'repos/example/arxcovo/branches/main/protection'];
const enableMerge = ['pr', 'merge', '1', '--repo', input.repository, '--auto', '--squash', '--match-head-commit', head];
const requiredChecks = [
  { context: 'verify (ubuntu-latest)', app_id: 15368 },
  { context: 'verify (windows-latest)', app_id: 15368 },
  { context: 'verify (macos-latest)', app_id: 15368 },
  { context: 'agent-review', app_id: null },
];
const budgetCheck = { context: 'ci-time-budget', app_id: 15368 };

function fixture({
  author = 'agent',
  association = 'OWNER',
  source = input.repository,
  sha = head,
  state = 'open',
  draft = false,
  base = 'main',
  protectionOverrides = {},
  statusChecks = { strict: true, contexts: requiredChecks.map(check => check.context), checks: requiredChecks },
  mergeError,
} = {}) {
  const calls = [];
  const pull = {
    state,
    draft,
    user: { login: author },
    author_association: association,
    head: { sha, repo: source ? { full_name: source } : null },
    base: { ref: base },
  };
  const protection = {
    required_status_checks: statusChecks,
    enforce_admins: { enabled: true },
    required_pull_request_reviews: { required_approving_review_count: 0 },
    allow_force_pushes: { enabled: false },
    allow_deletions: { enabled: false },
    required_linear_history: { enabled: true },
    required_conversation_resolution: { enabled: true },
    ...protectionOverrides,
  };
  const run = args => {
    calls.push(args);
    const command = JSON.stringify(args);
    if (command === JSON.stringify(readPull)) return JSON.stringify(pull);
    if (command === JSON.stringify(readProtection)) return JSON.stringify(protection);
    if (command === JSON.stringify(enableMerge)) {
      if (mergeError) throw mergeError;
      return 'enabled';
    }
    assert.fail(`Unexpected command: ${command}`);
  };
  return { calls, run };
}

test('the protection template requires the four advisory-period contexts and their app bindings', () => {
  assert.deepEqual(protectionProfile.required_status_checks, {
    strict: true,
    checks: requiredChecks.map(check => ({ ...check, app_id: check.app_id ?? -1 })),
  });
});

test('the four required checks allow an eligible PR to request exact-head auto-merge', () => {
  const { calls, run } = fixture();
  assert.equal(enableAutoMerge(input, run), 'enabled');
  assert.deepEqual(calls, [readPull, readProtection, enableMerge]);
});

test('additional required checks and reviews are left to GitHub to enforce', () => {
  const checks = [...requiredChecks, budgetCheck, { context: 'additional-check', app_id: 42 }];
  const { calls, run } = fixture({
    statusChecks: { strict: true, checks },
    protectionOverrides: { required_pull_request_reviews: { required_approving_review_count: 2 } },
  });
  assert.equal(enableAutoMerge(input, run), 'enabled');
  assert.deepEqual(calls, [readPull, readProtection, enableMerge]);
});

test('a GitHub merge refusal is propagated without retrying or writing a status', () => {
  const mergeError = new Error('GitHub refused the auto-merge request');
  const { calls, run } = fixture({ mergeError });
  assert.throws(() => enableAutoMerge(input, run), error => error === mergeError);
  assert.deepEqual(calls, [readPull, readProtection, enableMerge]);
});

for (const { context, app_id } of requiredChecks) {
  test(`missing ${context} blocks auto-merge even when the budget is required`, () => {
    const checks = [...requiredChecks.filter(check => check.context !== context), budgetCheck];
    const { calls, run } = fixture({
      statusChecks: { strict: true, contexts: checks.map(check => check.context), checks },
    });
    assert.throws(() => enableAutoMerge(input, run), /Required CI\/review protection/);
    assert.deepEqual(calls, [readPull, readProtection]);
  });

  if (app_id === null) continue;
  test(`${context} requires the GitHub Actions app pin`, () => {
    for (const invalidPin of [undefined, null, -1, 42]) {
      const checks = requiredChecks.map(check =>
        check.context === context ? { ...check, app_id: invalidPin } : check
      );
      const { calls, run } = fixture({
        statusChecks: { strict: true, contexts: checks.map(check => check.context), checks },
      });
      assert.throws(() => enableAutoMerge(input, run), /Required CI\/review protection/);
      assert.deepEqual(calls, [readPull, readProtection]);
    }
  });
}

test('context names alone do not prove the platform check app pins', () => {
  const { calls, run } = fixture({
    statusChecks: { strict: true, contexts: requiredChecks.map(check => check.context) },
  });
  assert.throws(() => enableAutoMerge(input, run), /Required CI\/review protection/);
  assert.deepEqual(calls, [readPull, readProtection]);
});

test('ineligible and unready PRs are rejected before checking branch protection', () => {
  for (const [reason, options, error] of [
    ['outsider', { author: 'outsider' }, /author or source is not eligible/],
    ['untrusted association', { association: 'CONTRIBUTOR' }, /author or source is not eligible/],
    ['fork', { source: 'outsider/arxcovo' }, /author or source is not eligible/],
    ['missing source', { source: null }, /author or source is not eligible/],
    ['stale head', { sha: 'b'.repeat(40) }, /expected open, ready main-branch candidate/],
    ['draft', { draft: true }, /expected open, ready main-branch candidate/],
    ['closed', { state: 'closed' }, /expected open, ready main-branch candidate/],
    ['wrong base', { base: 'release' }, /expected open, ready main-branch candidate/],
  ]) {
    const { calls, run } = fixture(options);
    assert.throws(() => enableAutoMerge(input, run), error, reason);
    assert.deepEqual(calls, [readPull], reason);
  }
});

test('weakened branch protections block auto-merge', () => {
  for (const [reason, options, error] of [
    ['missing checks', { statusChecks: null }, /Required CI\/review protection/],
    ['strict updates disabled', { statusChecks: { strict: false, checks: requiredChecks } }, /Required CI\/review protection/],
    ['admins exempt', { protectionOverrides: { enforce_admins: { enabled: false } } }, /Required CI\/review protection/],
    ['force pushes allowed', { protectionOverrides: { allow_force_pushes: { enabled: true } } }, /PR-only protected merge policy/],
    ['deletion allowed', { protectionOverrides: { allow_deletions: { enabled: true } } }, /PR-only protected merge policy/],
    ['PR review protection removed', { protectionOverrides: { required_pull_request_reviews: null } }, /PR-only protected merge policy/],
  ]) {
    const { calls, run } = fixture(options);
    assert.throws(() => enableAutoMerge(input, run), error, reason);
    assert.deepEqual(calls, [readPull, readProtection], reason);
  }
});

test('invalid arguments are rejected without issuing a command', () => {
  for (const [override, error] of [
    [{ repository: 'https://example.invalid/' }, /Expected repository, positive PR number and exact head SHA/],
    [{ number: 0 }, /Expected repository, positive PR number and exact head SHA/],
    [{ head: 'main' }, /Expected repository, positive PR number and exact head SHA/],
    [{ allowlist: [] }, /Owner-agent allowlist is empty/],
  ]) {
    const { calls, run } = fixture();
    assert.throws(() => enableAutoMerge({ ...input, ...override }, run), error);
    assert.deepEqual(calls, []);
  }
});
