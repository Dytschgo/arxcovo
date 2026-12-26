import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { App } from '../App';
import { DEMO_CREDENTIALS } from '../api/fixtures';
import { StandinApi, type StandinOptions } from '../api/standin';
import { ApiError, type SimpleVm, type SimpleVms, type SimpleVmState } from '../api/types';
import { SIMPLE_VM_STATUS } from './ui';
import { SIMPLE_VMS_POLL_MS, SIMPLE_VMS_TIMEOUT_MS } from './views/SimpleVms';

const TEMPORARY: SimpleVm = { id: 'a1'.repeat(16), kind: 'temporary', state: 'running', vcpus: 2, memoryMiB: 4096, diskGiB: 20, internet: true, expiresInSeconds: 7500 };
const STATIC: SimpleVm = { id: 'b2'.repeat(16), kind: 'static', state: 'stopped', vcpus: 4, memoryMiB: 8192, diskGiB: 64, internet: false, expiresInSeconds: null };
const connected = (...vms: SimpleVm[]): SimpleVms => ({ status: 'connected', vms });

beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
});
afterEach(() => {
  vi.useRealTimers();
  Reflect.deleteProperty(document, 'visibilityState');
});

/** Opens the VMs page. `prepare` runs before the first render, to replace adapter methods. */
async function openVms(options: StandinOptions = {}, prepare?: (api: StandinApi) => void) {
  window.location.hash = '#/vms';
  const api = new StandinApi(options);
  await api.login(DEMO_CREDENTIALS);
  prepare?.(api);
  const reads = vi.spyOn(api, 'getSimpleVms');
  render(<App api={api} />);
  return { api, reads };
}

interface Call { signal: AbortSignal; resolve(value: SimpleVms): void; reject(error: unknown): void }

/** Opens the page with every simple VM request held open until the test settles it. */
async function openHeld(options: StandinOptions = {}) {
  const calls: Call[] = [];
  await openVms(options, api => {
    api.getSimpleVms = ({ signal } = {}) => new Promise<SimpleVms>((resolve, reject) => {
      calls.push({ signal: signal!, resolve, reject });
    });
  });
  await waitFor(() => expect(calls).toHaveLength(1));
  return calls;
}

const advance = (ms: number) => act(async () => {
  await vi.advanceTimersByTimeAsync(ms);
});
const settle = (fn: () => void) => act(async () => fn());
const section = () => screen.findByRole('region', { name: 'Simple VMs' });
const noSection = () => expect(screen.queryByRole('region', { name: 'Simple VMs' })).toBeNull();

function setVisibility(state: 'visible' | 'hidden') {
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => state });
  document.dispatchEvent(new Event('visibilitychange'));
}

describe('simple VMs that are not configured', () => {
  test('the page is unchanged and is asked about once, with no timer left running', async () => {
    const { reads } = await openVms();
    await screen.findByText('5 of 5 VMs');
    await advance(SIMPLE_VMS_POLL_MS * 10);
    expect(reads).toHaveBeenCalledTimes(1);
    noSection();
    expect(screen.getAllByRole('table')).toHaveLength(1);
  });

  test('an empty inventory keeps its wording', async () => {
    await openVms({ vms: [] });
    expect(await screen.findByText('No virtual machines')).toBeTruthy();
    noSection();
  });

  test('a first network error is visible and the next successful poll replaces it', async () => {
    const calls = await openHeld();
    await settle(() => calls[0].reject(new ApiError('network', 'Cannot reach arxd.')));
    expect(within(await section()).getByText('unavailable')).toBeTruthy();
    await advance(SIMPLE_VMS_POLL_MS);
    expect(calls).toHaveLength(2);
    await settle(() => calls[1].resolve(connected(TEMPORARY)));
    expect(within(await section()).getByText(TEMPORARY.id)).toBeTruthy();
  });

  test('turning them off removes the section and stops the polling', async () => {
    const calls = await openHeld();
    await settle(() => calls[0].resolve(connected(TEMPORARY)));
    await section();
    await advance(SIMPLE_VMS_POLL_MS);
    await settle(() => calls[1].resolve({ status: 'disabled', vms: [] }));
    noSection();
    await advance(SIMPLE_VMS_POLL_MS * 10);
    expect(calls).toHaveLength(2);
  });
});

describe('connected simple VMs', () => {
  test('rows show kind, state, internet, expiry, size and id, temporary first, and offer no controls', async () => {
    await openVms({ simpleVms: connected(STATIC, TEMPORARY) });
    const tile = await section();
    const cells = within(tile).getAllByRole('row').map(row => Array.from(row.children, cell => cell.textContent));
    expect(cells).toEqual([
      ['Kind', 'State', 'Internet', 'Expires', 'vCPU', 'RAM', 'Disk', 'ID'],
      ['temporary', 'running', 'on', 'in 2h 05m', '2', '4.0 GiB', '20 GiB', TEMPORARY.id],
      ['static', 'stopped', 'off', 'never', '4', '8.0 GiB', '64 GiB', STATIC.id],
    ]);
    expect(within(tile).getByText('1 of 2 running')).toBeTruthy();
    expect(tile.querySelectorAll('a, button, input, select, textarea, [aria-pressed]')).toHaveLength(0);
  });

  test.each(Object.keys(SIMPLE_VM_STATUS) as SimpleVmState[])('state %s is an icon and a word', async state => {
    await openVms({ simpleVms: connected({ ...TEMPORARY, state }) });
    const st = (await section()).querySelector('tbody .st')!;
    expect(st.getAttribute('data-status')).toBe(state);
    expect(st.textContent).toBe(state === 'cleanup_failed' ? 'cleanup failed' : state);
    expect(st.querySelector('svg')!.getAttribute('data-icon')).toBe(SIMPLE_VM_STATUS[state].icon);
  });

  test('the last hour is marked, and no time left reads as expired', async () => {
    const calls = await openHeld();
    await settle(() => calls[0].resolve(connected({ ...TEMPORARY, expiresInSeconds: 3599 })));
    const tile = await section();
    expect(within(tile).getByText('in 59m').getAttribute('data-soon')).toBe('true');
    await advance(SIMPLE_VMS_POLL_MS);
    await settle(() => calls[1].resolve(connected({ ...TEMPORARY, expiresInSeconds: 0 })));
    expect(within(tile).getByText('expired')).toBeTruthy();
  });

  test('they stay out of the inventory, whose filters survive the polls', async () => {
    const { api, reads } = await openVms({ simpleVms: connected(TEMPORARY, STATIC) });
    await section();
    const inventory = await screen.findByRole('region', { name: 'Virtual machines table' });
    expect(within(inventory).queryByText(TEMPORARY.id)).toBeNull();
    expect(screen.getByText(/filters and counts above/)).toBeTruthy();
    // From here on: the page has loaded its inventory, and the polls must not load it again.
    const listVms = vi.spyOn(api, 'listVms');
    fireEvent.change(screen.getByLabelText('Architecture'), { target: { value: 'arm64' } });
    const name = screen.getByLabelText('Filter by name');
    name.focus();
    await advance(SIMPLE_VMS_POLL_MS * 3);
    expect(reads.mock.calls.length).toBeGreaterThanOrEqual(3);
    expect(listVms).not.toHaveBeenCalled();
    expect(screen.getByText('1 of 5 VMs')).toBeTruthy();
    expect(document.activeElement).toBe(name);
    expect(within(await section()).getAllByRole('row')).toHaveLength(3);
  });

  test('an empty inventory does not claim that there are no virtual machines', async () => {
    await openVms({ vms: [], simpleVms: connected(TEMPORARY) });
    await section();
    expect(await screen.findByText('No template-based VMs.')).toBeTruthy();
    expect(screen.queryByText('No virtual machines')).toBeNull();
    expect(screen.queryByText(/filters and counts above/)).toBeNull();
  });

  test('they show when the inventory cannot load', async () => {
    await openVms({ simpleVms: connected(TEMPORARY), failures: { listVms: new ApiError('unavailable', 'arxd is busy.', 503) } });
    expect((await screen.findByRole('alert')).textContent).toContain('Could not load virtual machines.');
    expect(within(await section()).getByText(TEMPORARY.id)).toBeTruthy();
  });

  test('a connection without VMs says so', async () => {
    await openVms({ simpleVms: connected() });
    const tile = await section();
    expect(within(tile).getByText('No simple VMs right now.')).toBeTruthy();
    expect(within(tile).queryByRole('table')).toBeNull();
  });
});

describe('failure and recovery', () => {
  test.each([
    ['the server reports them unavailable', (call: Call) => call.resolve({ status: 'unavailable', vms: [] })],
    ['the connection is lost', (call: Call) => call.reject(new ApiError('network', 'Cannot reach arxd.'))],
    ['the answer is malformed', (call: Call) => call.reject(new ApiError('bad_response', 'Unexpected server response'))],
  ])('when %s the rows go at once, and the next good answer brings them back', async (_what, fail) => {
    const calls = await openHeld();
    await settle(() => calls[0].resolve(connected(TEMPORARY)));
    const tile = await section();
    await advance(SIMPLE_VMS_POLL_MS);
    await settle(() => fail(calls[1]));
    expect(within(tile).queryByText(TEMPORARY.id)).toBeNull();
    expect(within(tile).getByText('unavailable')).toBeTruthy();
    // The inventory above is not touched.
    expect(screen.getByText('5 of 5 VMs')).toBeTruthy();
    await advance(SIMPLE_VMS_POLL_MS);
    await settle(() => calls[2].resolve(connected(STATIC)));
    expect(within(tile).getByText(STATIC.id)).toBeTruthy();
    expect(within(tile).queryByText('unavailable')).toBeNull();
  });

  test('unavailable from the first answer still shows the section and keeps an empty inventory honest', async () => {
    await openVms({ vms: [], simpleVms: { status: 'unavailable', vms: [] } });
    expect(within(await section()).getByText('unavailable')).toBeTruthy();
    expect(await screen.findByText('No template-based VMs.')).toBeTruthy();
  });

  test('a stalled request times out alone, and its late answer is dropped', async () => {
    const calls = await openHeld();
    await settle(() => calls[0].resolve(connected(TEMPORARY)));
    const tile = await section();
    await advance(SIMPLE_VMS_POLL_MS);
    expect(calls).toHaveLength(2);
    await advance(SIMPLE_VMS_TIMEOUT_MS);
    expect(calls).toHaveLength(2);
    expect(calls[1].signal.aborted).toBe(true);
    expect(within(tile).getByText('unavailable')).toBeTruthy();
    await settle(() => calls[1].resolve(connected(TEMPORARY)));
    expect(within(tile).queryByText(TEMPORARY.id)).toBeNull();
    await advance(SIMPLE_VMS_POLL_MS);
    expect(calls).toHaveLength(3);
    expect(calls.filter(c => !c.signal.aborted)).toHaveLength(2); // the first, long settled, and the open one
  });

  test('a hidden page drops the rows and stops asking; a visible one asks at once', async () => {
    const calls = await openHeld();
    await settle(() => calls[0].resolve(connected(TEMPORARY)));
    const tile = await section();
    await advance(SIMPLE_VMS_POLL_MS);
    expect(calls).toHaveLength(2);
    await settle(() => setVisibility('hidden'));
    expect(calls[1].signal.aborted).toBe(true);
    expect(within(tile).queryByText(TEMPORARY.id)).toBeNull();
    await settle(() => calls[1].resolve(connected(TEMPORARY)));
    expect(within(tile).queryByText(TEMPORARY.id)).toBeNull();
    await advance(SIMPLE_VMS_POLL_MS * 10);
    expect(calls).toHaveLength(2);
    await settle(() => setVisibility('visible'));
    expect(calls).toHaveLength(3);
    expect(within(tile).getByText('Checking simple VMs…')).toBeTruthy();
    await settle(() => calls[2].resolve(connected(STATIC)));
    expect(within(tile).getByText(STATIC.id)).toBeTruthy();
  });

  test('a lost session returns to the sign-in form and stops the polling', async () => {
    const calls = await openHeld();
    await settle(() => calls[0].resolve(connected(TEMPORARY)));
    await section();
    await advance(SIMPLE_VMS_POLL_MS);
    await settle(() => calls[1].reject(new ApiError('unauthorized', 'gone', 401)));
    expect(await screen.findByText('Your session has ended. Sign in again.')).toBeTruthy();
    expect(screen.queryByText(TEMPORARY.id)).toBeNull();
    await advance(SIMPLE_VMS_POLL_MS * 10);
    expect(calls).toHaveLength(2);
  });

  test('leaving the page aborts the open request and ends the polling', async () => {
    const calls = await openHeld();
    await settle(() => {
      window.location.hash = '#/activity';
      window.dispatchEvent(new HashChangeEvent('hashchange'));
    });
    await screen.findByRole('heading', { level: 1, name: 'Activity' });
    expect(calls[0].signal.aborted).toBe(true);
    await advance(SIMPLE_VMS_POLL_MS * 10);
    expect(calls).toHaveLength(1);
  });
});
