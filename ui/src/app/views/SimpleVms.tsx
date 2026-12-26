import { useEffect, useState } from 'react';
import { ApiError, isApiError, type SimpleVm, type SimpleVmKind, type SimpleVms } from '../../api/types';
import { useApi, useSession } from '../context';
import { formatBytes, formatSecondsLeft } from '../format';
import { Icon } from '../icons';
import { KindMarker, SIMPLE_VM_STATUS, StatusWord, Tile } from '../ui';

// Simple VM mode (ADR 0105) on the VMs page: a read-only list of at most one
// temporary and one static VM. It is separate from the VM inventory, so it
// loads, fails and recovers on its own.

/** The wait between an answer and the next request, so requests never overlap. */
export const SIMPLE_VMS_POLL_MS = 4_000;
/** How long one request may take before it counts as a failure. */
export const SIMPLE_VMS_TIMEOUT_MS = 3_000;

export type SimpleVmsView =
  /** The first response is pending, or this dashboard has no status connection. */
  | { status: 'hidden' }
  /** Waiting for a fresh reading after the page was in the background. */
  | { status: 'checking' }
  | { status: 'unavailable' }
  | { status: 'connected'; vms: SimpleVm[] };

const HIDDEN: SimpleVmsView = { status: 'hidden' };

/**
 * Polls simple VM status while the calling view is mounted and the page is
 * visible.
 *
 * - One request at a time, each with a deadline. Only the current request may
 *   change what is shown; an abandoned one is aborted and its answer dropped.
 * - A failed read immediately replaces any rows with an unavailable state.
 * - `disabled` stops the polling. The next mount, or the page becoming visible
 *   again, asks once more.
 * - An `unauthorized` failure ends the session, like every other request.
 */
export function useSimpleVms(): SimpleVmsView {
  const api = useApi();
  const { expire } = useSession();
  const [view, setView] = useState<SimpleVmsView>(HIDDEN);

  useEffect(() => {
    let showing = false;
    let active: { controller: AbortController; deadline: ReturnType<typeof setTimeout> } | null = null;
    let next: ReturnType<typeof setTimeout> | null = null;

    const settle = (controller: AbortController, result: SimpleVms | ApiError) => {
      if (active?.controller !== controller) return;
      clearTimeout(active.deadline);
      active = null;
      if (result instanceof ApiError) {
        if (result.code === 'unauthorized') {
          setView(HIDDEN);
          expire();
          return;
        }
        showing = true;
        setView({ status: 'unavailable' });
      } else if (result.status === 'disabled') {
        showing = false;
        setView(HIDDEN);
        return;
      } else {
        showing = true;
        setView(result.status === 'connected' ? { status: 'connected', vms: result.vms } : { status: 'unavailable' });
      }
      next = setTimeout(run, SIMPLE_VMS_POLL_MS);
    };

    const run = () => {
      next = null;
      const controller = new AbortController();
      const deadline = setTimeout(() => {
        const error = new ApiError('unavailable', 'Simple VM status did not arrive in time.');
        controller.abort(error);
        // Settle here too, in case the request ignores its signal.
        settle(controller, error);
      }, SIMPLE_VMS_TIMEOUT_MS);
      active = { controller, deadline };
      api.getSimpleVms({ signal: controller.signal }).then(
        result => settle(controller, result),
        (error: unknown) => settle(controller, isApiError(error) ? error : new ApiError('bad_response', 'Something went wrong while loading.')),
      );
    };

    const stop = () => {
      if (next !== null) clearTimeout(next);
      next = null;
      if (!active) return;
      const { controller, deadline } = active;
      active = null;
      clearTimeout(deadline);
      controller.abort(new ApiError('network', 'The simple VM request was cancelled.'));
    };

    const onVisibility = () => {
      if (document.visibilityState === 'hidden') {
        stop();
        // Nothing refreshes the rows in the background, so do not keep them.
        if (showing) setView({ status: 'checking' });
      } else if (!active && next === null) {
        run();
      }
    };

    setView(HIDDEN);
    document.addEventListener('visibilitychange', onVisibility);
    if (document.visibilityState !== 'hidden') run();
    return () => {
      document.removeEventListener('visibilitychange', onVisibility);
      stop();
    };
  }, [api, expire]);

  return view;
}

/** The inventory's own markers: a ring for the VM that expires, a diamond for the static one. */
function SimpleKind({ kind }: { kind: SimpleVmKind }) {
  if (kind === 'static') return <KindMarker kind="static" />;
  return (
    <span className="kind-marker" title="Temporary VM, expires">
      <span className="kind" data-kind="test" aria-hidden="true" />
      <span className="kindw">temporary</span>
    </span>
  );
}

function SimpleRow({ vm }: { vm: SimpleVm }) {
  const left = vm.expiresInSeconds;
  return (
    <tr data-state={vm.state}>
      <th scope="row"><SimpleKind kind={vm.kind} /></th>
      <td><StatusWord look={SIMPLE_VM_STATUS[vm.state]} status={vm.state} /></td>
      <td>{vm.internet ? <span className="ready"><Icon name="check" />on</span> : <span className="ready" data-off="true">off</span>}</td>
      <td className="mono exp" data-soon={(left !== null && left < 3600) || undefined}>{left === null ? 'never' : formatSecondsLeft(left)}</td>
      <td className="num">{vm.vcpus}</td>
      <td className="num">{formatBytes(vm.memoryMiB * 1024 ** 2)}</td>
      <td className="num">{formatBytes(vm.diskGiB * 1024 ** 3)}</td>
      <td className="mono">{vm.id}</td>
    </tr>
  );
}

/** The simple VMs section. Renders nothing while simple VMs are not configured. */
export function SimpleVmsTile({ view, hasInventory }: { view: SimpleVmsView; hasInventory: boolean }) {
  if (view.status === 'hidden') return null;
  const vms = view.status === 'connected' ? [...view.vms].sort((a, b) => Number(a.kind === 'static') - Number(b.kind === 'static')) : [];
  return (
    <Tile id="simple-vms" icon="vm" title="Simple VMs" aside="View only" className="table-tile simple-vms">
      <p className="summary" aria-live="polite">
        {view.status === 'checking' ? 'Checking simple VMs…' : null}
        {view.status === 'unavailable' ? <><StatusWord look={{ icon: 'warn', word: 'unavailable', tone: 'bad' }} status="unavailable" /> Retrying automatically.</> : null}
        {view.status === 'connected' ? (vms.length === 0 ? 'No simple VMs right now.' : `${vms.filter(v => v.state === 'running').length} of ${vms.length} running`) : null}
      </p>
      {vms.length === 0 ? null : (
        <>
          <div className="table-scroll" tabIndex={0} role="region" aria-label="Simple VMs table">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Kind</th>
                  <th scope="col">State</th>
                  <th scope="col">Internet</th>
                  <th scope="col">Expires</th>
                  <th scope="col" className="num">vCPU</th>
                  <th scope="col" className="num">RAM</th>
                  <th scope="col" className="num">Disk</th>
                  <th scope="col">ID</th>
                </tr>
              </thead>
              <tbody>{vms.map(vm => <SimpleRow key={vm.id} vm={vm} />)}</tbody>
            </table>
          </div>
          {hasInventory && <p className="table-legend">The filters and counts above apply only to template-based VMs.</p>}
        </>
      )}
    </Tile>
  );
}
