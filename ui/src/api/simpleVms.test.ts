import { describe, expect, test } from 'vitest';
import { decodeSimpleVms } from './decode';
import { DEMO_CREDENTIALS } from './fixtures';
import { CSRF_HEADER, HttpApi } from './http';
import { StandinApi } from './standin';
import { ApiError, SIMPLE_VM_STATES } from './types';

const TEMPORARY = { id: 'a1'.repeat(16), kind: 'temporary', state: 'running', vcpus: 2, memoryMiB: 4096, diskGiB: 20, internet: true, expiresInSeconds: 7500 };
const STATIC = { id: 'b2'.repeat(16), kind: 'static', state: 'stopped', vcpus: 4, memoryMiB: 8192, diskGiB: 64, internet: false, expiresInSeconds: null };
const connected = (...vms: unknown[]) => ({ status: 'connected', vms });

function rejects(body: unknown) {
  try {
    decodeSimpleVms(body);
  } catch (e) {
    expect(e).toBeInstanceOf(ApiError);
    expect((e as ApiError).code).toBe('bad_response');
    return;
  }
  throw new Error(`expected a bad_response error for ${JSON.stringify(body)}`);
}

describe('simple VM decoder', () => {
  test('accepts one VM of each kind, every state, and the empty statuses', () => {
    expect(decodeSimpleVms(connected(TEMPORARY, STATIC))).toEqual(connected(TEMPORARY, STATIC));
    for (const state of SIMPLE_VM_STATES) {
      const vm = state === 'stopped' ? STATIC : TEMPORARY;
      expect(decodeSimpleVms(connected({ ...vm, state })).vms[0].state).toBe(state);
    }
    for (const status of ['disabled', 'unavailable', 'connected']) expect(decodeSimpleVms({ status, vms: [] })).toEqual({ status, vms: [] });
  });

  test('only the agreed fields get through', () => {
    const extra = { ...TEMPORARY, name: 'unexpected', address: 'private' };
    expect(decodeSimpleVms({ ...connected(extra), socket: 'private' })).toEqual(connected(TEMPORARY));
  });

  test('refuses more than one VM of a kind, a shared id, and rows without a connection', () => {
    rejects(connected(TEMPORARY, { ...TEMPORARY, id: 'c3'.repeat(16) }));
    rejects(connected(STATIC, { ...STATIC, id: 'c3'.repeat(16) }));
    rejects(connected(TEMPORARY, { ...STATIC, id: TEMPORARY.id }));
    rejects(connected(TEMPORARY, STATIC, { ...STATIC, id: 'c3'.repeat(16) }));
    rejects({ status: 'disabled', vms: [STATIC] });
    rejects({ status: 'unavailable', vms: [STATIC] });
  });

  test('enforces the daemon resource bounds and the states each VM can reach', () => {
    rejects(connected({ ...STATIC, state: 'cleanup_failed' }));
    rejects(connected({ ...TEMPORARY, state: 'stopped' }));
    for (const vcpus of [1, 9]) rejects(connected({ ...TEMPORARY, vcpus }));
    for (const memoryMiB of [1023, 8193]) rejects(connected({ ...STATIC, memoryMiB }));
    for (const diskGiB of [0, 16_385]) rejects(connected({ ...STATIC, diskGiB }));
    const largest = { ...STATIC, vcpus: 8, memoryMiB: 8192, diskGiB: 16_384 };
    expect(decodeSimpleVms(connected(largest))).toEqual(connected(largest));
  });

  test('a temporary VM has 0 to 14400 whole seconds left and a static VM has null', () => {
    for (const expiresInSeconds of [0, 14_400]) expect(decodeSimpleVms(connected({ ...TEMPORARY, expiresInSeconds })).vms[0].expiresInSeconds).toBe(expiresInSeconds);
    for (const expiresInSeconds of [-1, 14_401, 1.5, null, undefined, '60']) rejects(connected({ ...TEMPORARY, expiresInSeconds }));
    for (const expiresInSeconds of [0, 60, undefined]) rejects(connected({ ...STATIC, expiresInSeconds }));
  });

  test.each([
    ['an upper-case id', { id: 'A1'.repeat(16) }],
    ['a short id', { id: 'a1' }],
    ['a long id', { id: 'a'.repeat(33) }],
    ['an unknown kind', { kind: 'test' }],
    ['an unknown state', { state: 'removed' }],
    ['no vCPUs', { vcpus: 0 }],
    ['fractional memory', { memoryMiB: 0.5 }],
    ['an absurd disk', { diskGiB: 1_048_577 }],
    ['a worded internet flag', { internet: 'yes' }],
  ])('refuses %s', (_what, change) => {
    rejects(connected({ ...TEMPORARY, ...change }));
  });

  test('refuses anything that is not the envelope', () => {
    for (const body of [null, [], 'connected', {}, { status: 'connected' }, { status: 'ready', vms: [] }, connected(null)]) rejects(body);
  });
});

describe('GET /api/v1/simple-vms', () => {
  function api(answer: (init: RequestInit) => Response | Promise<Response>) {
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchImpl = (async (input: RequestInfo | URL, init: RequestInit = {}) => {
      calls.push({ url: String(input), init });
      return answer(init);
    }) as typeof fetch;
    return { http: new HttpApi({ fetch: fetchImpl }), calls };
  }
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

  test('is a same-origin read with the session cookie and no CSRF token', async () => {
    const { http, calls } = api(() => json(200, connected(TEMPORARY, STATIC)));
    expect(await http.getSimpleVms()).toEqual(connected(TEMPORARY, STATIC));
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe('/api/v1/simple-vms');
    expect(calls[0].init).toMatchObject({ method: 'GET', credentials: 'same-origin', redirect: 'error', cache: 'no-store' });
    expect((calls[0].init.headers as Record<string, string>)[CSRF_HEADER]).toBeUndefined();
  });

  test('a server without the endpoint counts as disabled; other failures stay failures', async () => {
    const older = api(() => json(404, { error: { code: 'not_found', message: 'Not found.' } }));
    expect(await older.http.getSimpleVms()).toEqual({ status: 'disabled', vms: [] });
    await expect(api(() => json(401, {})).http.getSimpleVms()).rejects.toMatchObject({ code: 'unauthorized', status: 401 });
    await expect(api(() => json(503, {})).http.getSimpleVms()).rejects.toMatchObject({ code: 'unavailable', status: 503 });
    await expect(api(() => Promise.reject(new TypeError('offline'))).http.getSimpleVms()).rejects.toMatchObject({ code: 'network' });
    await expect(api(() => new Response('<!doctype html>', { status: 200 })).http.getSimpleVms()).rejects.toMatchObject({ code: 'bad_response' });
  });

  test('an answer over 4 KiB is refused', async () => {
    const padded = (length: number) => new Response(`${JSON.stringify(connected(TEMPORARY))}${' '.repeat(length)}`, { status: 200 });
    expect((await api(() => padded(1024)).http.getSimpleVms()).vms).toHaveLength(1);
    await expect(api(() => padded(4096)).http.getSimpleVms()).rejects.toMatchObject({ code: 'bad_response' });
  });

  test('an abort ends the request with its reason', async () => {
    const { http } = api(init => new Promise<Response>((_, reject) => {
      init.signal!.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
    }));
    const controller = new AbortController();
    const pending = http.getSimpleVms({ signal: controller.signal });
    controller.abort(new ApiError('unavailable', 'too slow'));
    await expect(pending).rejects.toMatchObject({ code: 'unavailable', message: 'too slow' });
  });
});

test('the stand-in needs a session and has simple VMs disabled by default', async () => {
  const api = new StandinApi();
  await expect(api.getSimpleVms()).rejects.toMatchObject({ code: 'unauthorized' });
  await api.login(DEMO_CREDENTIALS);
  expect(await api.getSimpleVms()).toEqual({ status: 'disabled', vms: [] });
});
