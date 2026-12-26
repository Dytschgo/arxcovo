'use strict';
/* global module, Response */
// The built-in remote screen: one window for one VNC server that the owner
// already offers over a WebSocket (docs/built-in-viewer.md, ADR 0108).
//
//   parseViewer(raw)                     checks a device's "viewer" member
//   openViewer({ parent, label, viewer })  opens it; called on a menu click only
//
// The page is noVNC in a sandboxed window: no Node, no preload, no IPC. Each
// window has a session of its own, in memory, that serves the bundled page and
// lets exactly one other address through. The page gets that address once, as
// a response from memory, so it is in no URL, argument, file or log. Messages
// here never contain an address or a label.
const { randomUUID } = require('node:crypto');
const path = require('node:path');
const { loadAssetTable } = require('../assets.cjs');
const { WEAKENING_SWITCHES } = require('../origin.cjs');

const DIST = path.join(__dirname, 'dist');
// desktop/main.cjs registers `app` as a standard, secure scheme. The handler
// for this host exists only in a viewer's own session.
const SCHEME = 'app';
const HOST = 'arxcovo-viewer';
const PAGE = `${SCHEME}://${HOST}/index.html`;
const CONNECTION = '/connection.json';

const MAX_URL = 512;
// 40 characters (remote.cjs), each at most two UTF-16 units.
const MAX_LABEL = 80;
// Scheme, host, port and plain path segments. There is no room for a user
// name, a query, a fragment, an escape or a character that means something in
// a Content-Security-Policy.
const ADDRESS = /^wss?:\/\/(?:\[[0-9a-f:.]+\]|(?:[a-z0-9-]+\.)*[a-z0-9-]+)(?::[1-9][0-9]{0,4})?(?:\/[A-Za-z0-9._~-]+)*\/?$/;
const NUMERIC_LOOPBACK = /^(?:127\.\d+\.\d+\.\d+|\[::1\])$/;

// Chromium asks before a page may reach a private or loopback address. Which
// address that can be is decided by allowsRequest, not by this permission.
const NETWORK_PERMISSIONS = Object.freeze(['local-network', 'local-network-access', 'loopback-network']);

/** Every object that parseViewer returned; openViewer takes nothing else. */
const checked = new WeakSet();
/** Open windows by their viewer object, so a second click finds the first window. */
const windows = new Map();
/** The window that a viewer window closes with, or null. */
const owners = new WeakMap();

function refuse(message) {
  throw new Error(`"viewer" ${message}`);
}

function canonical(raw) {
  try {
    return new URL(raw).href;
  } catch {
    return '';
  }
}

/** Checks a device's "viewer" member; returns a frozen { url, viewOnly }. Throws without repeating the value. */
function parseViewer(raw) {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) refuse('must be an object');
  if (!Object.hasOwn(raw, 'url') || Object.keys(raw).some(name => name !== 'url' && name !== 'viewOnly')) {
    refuse('must have "url" and, if wanted, "viewOnly", and nothing else');
  }
  const { url } = raw;
  const viewOnly = Object.hasOwn(raw, 'viewOnly') ? raw.viewOnly : true;
  if (typeof viewOnly !== 'boolean') refuse('"viewOnly" must be true or false');
  // Equality with the serialized URL rules out default ports, dot segments and
  // other spellings of an address.
  if (typeof url !== 'string' || url.length > MAX_URL || !ADDRESS.test(url) || canonical(url) !== url) {
    refuse('"url" must be a full address such as wss://name/path, in its normal form and without a user name, query or fragment');
  }
  const { protocol, hostname } = new URL(url);
  if (protocol === 'ws:' && !NUMERIC_LOOPBACK.test(hostname)) refuse('"url" may use ws: only with 127.x.x.x or [::1]; use wss:');
  const viewer = Object.freeze({ url, viewOnly });
  checked.add(viewer);
  return viewer;
}

/** What one viewer's session and page may do. */
function viewerPolicy({ url }) {
  const { protocol, hostname } = new URL(url);
  // A policy source cannot name an IPv6 address. allowsRequest still holds the
  // page to the exact address then.
  const endpoint = hostname.startsWith('[') ? protocol : url;
  return Object.freeze({
    csp: [
      "default-src 'none'",
      "script-src 'self'",
      "style-src 'self'",
      "font-src 'self'",
      // noVNC draws compressed parts of the screen and the pointer from data: images.
      "img-src 'self' data:",
      `connect-src 'self' ${endpoint}`,
      "base-uri 'none'",
      "form-action 'none'",
      "frame-ancestors 'none'",
      "object-src 'none'",
    ].join('; '),
    allowsRequest(raw) {
      const target = canonical(raw);
      return target === url || target.startsWith(`${SCHEME}://${HOST}/`) || target.startsWith('data:');
    },
    allowsPermission: permission => NETWORK_PERMISSIONS.includes(permission),
  });
}

/** Answers the page's requests from memory. The connection is given out once. */
function createPageHandler(assets, policy, connection) {
  let pending = JSON.stringify(connection);
  const respond = (status, body, type) => new Response(body, {
    status,
    headers: {
      'Content-Security-Policy': policy.csp,
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cache-Control': 'no-store',
      'Content-Type': type,
    },
  });
  return request => {
    const url = new URL(request.url);
    if (url.protocol !== `${SCHEME}:` || url.host !== HOST) return respond(404, 'Not found', 'text/plain');
    if (request.method !== 'GET') return respond(405, 'Method not allowed', 'text/plain');
    if (url.pathname === CONNECTION) {
      const body = pending;
      pending = null;
      return body === null ? respond(410, 'Gone', 'text/plain') : respond(200, body, 'application/json');
    }
    const asset = assets.get(url.pathname);
    return asset ? respond(200, asset.body, asset.type) : respond(404, 'Not found', 'text/plain');
  };
}

/** Whether the app was started with a switch that redirects addresses or skips certificate checks. */
function isWeakened(commandLine) {
  return WEAKENING_SWITCHES.some(name => {
    if (!commandLine.hasSwitch(name)) return false;
    // main.cjs itself pins localhost for a selected dashboard.
    return name !== 'host-resolver-rules' || !/^MAP localhost (?:127\.0\.0\.1|\[::1\])$/.test(commandLine.getSwitchValue(name));
  });
}

function lockSession(ses, policy) {
  ses.setPermissionRequestHandler((_contents, permission, callback) => callback(policy.allowsPermission(permission)));
  ses.setPermissionCheckHandler((_contents, permission) => policy.allowsPermission(permission));
  ses.on('will-download', event => event.preventDefault());
  // Also asked again for the target of a redirect.
  ses.webRequest.onBeforeRequest({ urls: ['<all_urls>'] }, (details, callback) => callback({ cancel: !policy.allowsRequest(details.url) }));
}

function lockContents(contents) {
  const refuseEvent = event => event.preventDefault();
  contents.setWindowOpenHandler(() => ({ action: 'deny' }));
  // The page is loaded once by openViewer, which these events do not cover.
  for (const name of ['will-navigate', 'will-redirect', 'will-frame-navigate', 'will-attach-webview']) contents.on(name, refuseEvent);
  // Chromium names the address when a WebSocket fails. With --enable-logging
  // that message would go to the app's output.
  contents.on('console-message', refuseEvent);
  // UDP that skips the proxy would also skip the request filter.
  contents.setWebRTCIPHandlingPolicy('disable_non_proxied_udp');
}

/**
 * Opens the remote screen, or brings its window to the front if this viewer is
 * already open. Resolves when the window shows its own page; what happens to
 * the connection after that is said in the window. Rejects with a message that
 * is safe to show. `viewer` must be the object that parseViewer returned.
 * Test seam: `dist` is the folder of the built page.
 */
async function openViewer({ parent = null, label, viewer }, { dist = DIST } = {}) {
  if (!checked.has(viewer) || typeof label !== 'string' || label.length === 0 || label.length > MAX_LABEL) {
    throw new Error('The remote screen needs a label and a checked address.');
  }
  // Only here, so that parseViewer also runs without Electron.
  const { app, BrowserWindow, dialog, session } = require('electron');

  const already = windows.get(viewer);
  if (already) {
    if (already.isMinimized()) already.restore();
    if (already.isVisible()) already.focus();
    return;
  }
  if (isWeakened(app.commandLine)) throw new Error('The remote screen does not open while a start switch weakens address or certificate checks.');
  let assets;
  try {
    assets = loadAssetTable(dist);
  } catch {
    // The reason contains a path.
    throw new Error('The built-in viewer is missing or damaged. Build it again.');
  }

  const policy = viewerPolicy(viewer);
  // No "persist:", so nothing is written, and a new name each time, so nothing is shared.
  const ses = session.fromPartition(`arxcovo-viewer-${randomUUID()}`, { cache: false });
  lockSession(ses, policy);
  ses.protocol.handle(SCHEME, createPageHandler(assets, policy, { ...viewer, label }));

  const window = new BrowserWindow({
    width: 1180,
    height: 800,
    minWidth: 420,
    minHeight: 320,
    show: false,
    title: `${label} (remote screen)`,
    backgroundColor: '#000000',
    webPreferences: {
      session: ses,
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
      webviewTag: false,
      navigateOnDragDrop: false,
      spellcheck: false,
      disableDialogs: true,
    },
  });
  windows.set(viewer, window);

  // On macOS the click can come while another viewer is in front, or no window.
  const asked = owners.has(parent) ? owners.get(parent) : parent;
  const owner = asked && !asked.isDestroyed() ? asked : null;
  owners.set(window, owner);
  const closeWithOwner = () => window.destroy();
  owner?.once('closed', closeWithOwner);

  window.on('page-title-updated', event => event.preventDefault());
  lockContents(window.webContents);
  // The menu's shortcuts, such as Ctrl+W and Ctrl+R, belong to the remote screen.
  if (process.platform !== 'darwin') window.removeMenu();
  window.webContents.setIgnoreMenuShortcuts(!viewer.viewOnly);

  window.webContents.on('render-process-gone', (_event, { reason }) => {
    if (reason === 'clean-exit' || window.isDestroyed()) return;
    window.destroy();
    dialog.showMessageBox({
      type: 'error',
      message: 'The remote screen stopped',
      detail: 'Its window ended unexpectedly and the connection is closed. You can open it again from the menu.',
      buttons: ['OK'],
    }).catch(() => {});
  });
  window.once('closed', () => {
    windows.delete(viewer);
    if (owner && !owner.isDestroyed()) owner.removeListener('closed', closeWithOwner);
    // The page's socket ended with the page. This drops what is left in memory.
    ses.closeAllConnections().catch(() => {});
    ses.clearStorageData().catch(() => {});
  });

  try {
    // Plaintext never leaves this machine, whatever proxy the system uses.
    if (viewer.url.startsWith('ws:')) await ses.setProxy({ mode: 'direct' });
    await window.loadURL(PAGE);
  } catch {
    if (window.isDestroyed()) return; // closed together with its owner
    window.destroy();
    throw new Error('The remote screen could not be opened.');
  }
  if (!window.isDestroyed()) window.show();
}

module.exports = { createPageHandler, isWeakened, openViewer, parseViewer, viewerPolicy };
