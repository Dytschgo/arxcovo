import type { Arch, OsFamily } from '../api/types';

export function formatBytes(bytes: number): string {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  const digits = unit === 0 || value >= 10 ? 0 : 1;
  return `${value.toFixed(digits)} ${units[unit]}`;
}

const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });

/** Never throws: an unparseable timestamp renders as a dash. */
export function formatDate(iso: string | null): string {
  if (!iso) return '—';
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? '—' : dateFormat.format(date);
}

/**
 * Time left until an absolute instant, at minute precision: "in 2h 05m",
 * "in 14m", "in under a minute", or "expired". Never throws: an unparseable
 * timestamp renders as a dash.
 */
export function formatTimeLeft(iso: string, now: number): string {
  const at = Date.parse(iso);
  if (Number.isNaN(at)) return '—';
  return formatSecondsLeft((at - now) / 1000);
}

/** The same wording for a number of seconds left, as simple VMs report it. */
export function formatSecondsLeft(seconds: number): string {
  if (seconds <= 0) return 'expired';
  const minutes = Math.floor(seconds / 60);
  if (minutes < 1) return 'in under a minute';
  const h = Math.floor(minutes / 60);
  const m = minutes % 60;
  return h > 0 ? `in ${h}h ${String(m).padStart(2, '0')}m` : `in ${m}m`;
}

/**
 * How long ago an instant was, coarse and calm: "just now", "12 m ago",
 * "3 h ago", "2 d ago". Never throws: an unparseable timestamp renders as a dash.
 */
export function formatAgo(iso: string | null, now: number): string {
  if (!iso) return '—';
  const at = Date.parse(iso);
  if (Number.isNaN(at)) return '—';
  const minutes = Math.floor((now - at) / 60_000);
  if (minutes < 1) return 'just now';
  if (minutes < 60) return `${minutes} m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return `${hours} h ago`;
  return `${Math.floor(hours / 24)} d ago`;
}

export const OS_LABEL: Record<OsFamily, string> = { windows: 'Windows', linux: 'Linux' };

export function percent(used: number | null, total: number): number | null {
  if (used === null || total <= 0) return null;
  return Math.min(100, Math.max(0, Math.round((used / total) * 100)));
}

/** Why a guest cannot run on a host, or null when it can. */
export function incompatibility(guest: { arch: Arch; guestOs: OsFamily }, host: { arch: Arch; os: OsFamily; reachability: string; name: string }): string | null {
  if (guest.arch !== host.arch) return `${host.arch} host cannot run ${guest.arch} guests`;
  if (host.reachability === 'offline') return `${host.name} is offline`;
  return null;
}
