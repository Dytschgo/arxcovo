'use strict';
/* global module */
// The owner's choice of ONE dashboard, made with a launch switch:
//
//   --dashboard-origin=http://localhost:47613
//
// Without the switch the shell stays on its built-in app:// UI. A value that
// is not exactly one acceptable origin throws, and the app refuses to start;
// nothing is corrected, guessed or retried elsewhere. Messages never repeat
// the value, which could contain a mistyped credential.

const ORIGIN_SWITCH = '--dashboard-origin';

// Chromium switches that would redirect the chosen origin or weaken its
// certificate and same-origin checks. Refused together with a selection.
const WEAKENING_SWITCHES = Object.freeze([
  'allow-insecure-localhost',
  'disable-web-security',
  'host-resolver-rules',
  'host-rules',
  'ignore-certificate-errors',
  'ignore-certificate-errors-spki-list',
  'unsafely-treat-insecure-origin-as-secure',
]);

// arxd limits an authority to 255 bytes (crates/arxd/src/dashboard/transport.rs).
const MAX_AUTHORITY = 255;
const DNS_NAME = /^(?:[a-z0-9-]+\.)*[a-z0-9-]+\.?$/;
// arxd's plain listener answers to `localhost` in the foreground and to its
// literal loopback address when installed (ADRs 0061 and 0086).
const LOOPBACK_HOST = /^(?:localhost|127\.\d+\.\d+\.\d+|\[::1\])$/;

function refuse(message) {
  throw new Error(`${ORIGIN_SWITCH} refused: ${message}`);
}

/** Returns `raw` if it is exactly the origin a browser would send; throws otherwise. */
function parseDashboardOrigin(raw) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    refuse('the value is not a URL');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') refuse('only http and https origins are supported');
  // Equality with the serialized origin rules out user names, paths, queries,
  // fragments, default ports, odd port or address spellings and whitespace.
  if (url.origin !== raw) refuse('write only scheme://host[:port], in lowercase, without a default port or trailing slash');
  if (url.port === '0') refuse('port 0 is not a dashboard address');
  if (url.host.length > MAX_AUTHORITY) refuse('the host is too long');
  if (url.protocol === 'http:' && !LOOPBACK_HOST.test(url.hostname)) refuse('plain http is only for localhost, 127.x.x.x or [::1]; use https');
  if (!url.hostname.startsWith('[') && !DNS_NAME.test(url.hostname)) refuse('the host is not a DNS name or IP address');
  return raw;
}

/** Resolve a launch selection before Electron creates its network service. */
function selectDashboard(argv) {
  // A Unix entry point can live under /dashboard/ without being a switch.
  const args = argv.filter(arg => /^--?dashboard/i.test(arg) || /^\/dashboard[^/=]*(?:=|$)/i.test(arg));
  if (args.length === 0) return null;
  const family = args.filter(arg => arg.startsWith('--dashboard-loopback='));
  const origins = args.filter(arg => !arg.startsWith('--dashboard-loopback='));
  if (origins.length > 1 || family.length > 1) refuse('give the switch exactly once');
  const prefix = `${ORIGIN_SWITCH}=`;
  if (!origins[0]?.startsWith(prefix)) refuse(`write it as ${prefix}<origin>`);
  const origin = parseDashboardOrigin(origins[0].slice(prefix.length));
  const local = origin.startsWith('http:') && new URL(origin).hostname === 'localhost';
  if (family.length && !local) refuse('--dashboard-loopback requires a plain HTTP localhost dashboard');
  if (family.length && !/^--dashboard-loopback=ipv[46]$/.test(family[0])) refuse('choose ipv4 or ipv6');
  const address = family[0] === '--dashboard-loopback=ipv6' ? '[::1]' : '127.0.0.1';
  return { origin, loopback: local ? address : null };
}

function canonical(raw) {
  try {
    return new URL(raw).href;
  } catch {
    return '';
  }
}

/** The boundary for one selected origin. The origin must come from selectDashboard. */
function createOriginGuard(origin) {
  const page = `${origin}/`;
  // Same-origin WebSockets, plus the in-memory URLs the dashboard UI uses for
  // console frames. `devtools:` is Chromium's bundled inspector UI, which web
  // pages cannot open.
  const requests = [page, page.replace(/^http/, 'ws'), `blob:${page}`, 'data:', 'devtools:'];
  return Object.freeze({
    origin,
    startUrl: page,
    allowsNavigation: raw => canonical(raw).startsWith(page),
    allowsRequest: raw => {
      const url = canonical(raw);
      return requests.some(prefix => url.startsWith(prefix));
    },
  });
}

module.exports = { ORIGIN_SWITCH, WEAKENING_SWITCHES, createOriginGuard, parseDashboardOrigin, selectDashboard };
