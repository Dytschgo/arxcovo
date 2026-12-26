'use strict';
/* global Response */
// Arxcovo desktop shell. By default it serves the built dashboard (ui/dist)
// from a private app://arxcovo origin with a strict CSP and no host
// connection. With --dashboard-origin=<origin> it loads that one arxd
// dashboard instead (docs/dashboard-api.md, "Desktop"). Both ways the renderer
// is sandboxed, has no Node, preload, permissions, popups or downloads, and
// navigation and requests are locked to the one origin.
//
// With --remote-devices=<file> the native menu also starts the official
// RustDesk client, a separate program (remote.cjs, docs/remote-desktop.md).
// The renderer has no part in that.
const { app, BrowserWindow, dialog, Menu, MenuItem, protocol, session } = require('electron');
const path = require('node:path');
const { loadAssetTable } = require('./assets.cjs');
const { ORIGIN_SWITCH, WEAKENING_SWITCHES, createOriginGuard, selectDashboard } = require('./origin.cjs');
const { createRemoteLauncher, describeProblem, remoteMenuTemplate, selectRemoteDevices } = require('./remote.cjs');
const { openViewer } = require('./viewer/main.cjs');

const SCHEME = 'app';
const HOST = 'arxcovo';
const START_URL = `${SCHEME}://${HOST}/index.html`;
const DIST = path.resolve(__dirname, '../ui/dist');

const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' blob: data:",
  "font-src 'self'",
  "connect-src 'self'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  "object-src 'none'",
].join('; ');

const BASE_HEADERS = {
  'Content-Security-Policy': CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cache-Control': 'no-store',
};

protocol.registerSchemesAsPrivileged([
  { scheme: SCHEME, privileges: { standard: true, secure: true, supportFetchAPI: true } },
]);
app.enableSandbox();

function isAppUrl(raw) {
  try {
    const url = new URL(raw);
    return url.protocol === `${SCHEME}:` && url.host === HOST;
  } catch {
    return false;
  }
}

function respond(status, body, type) {
  return new Response(body, { status, headers: { ...BASE_HEADERS, 'Content-Type': type } });
}

function handle(assets, request) {
  if (!isAppUrl(request.url)) return respond(404, 'Not found', 'text/plain');
  const url = new URL(request.url);
  if (url.pathname.startsWith('/api/')) {
    // The offline shell returns the same 503 for every API method.
    return respond(503, JSON.stringify({ error: { code: 'unavailable', message: 'No dashboard selected. Restart with --dashboard-origin=<origin> to sign in.' } }), 'application/json');
  }
  if (request.method !== 'GET' && request.method !== 'HEAD') return respond(405, 'Method not allowed', 'text/plain');
  // Served from the startup snapshot only: no filesystem access per request.
  const asset = assets.get(url.pathname);
  if (!asset) return respond(404, 'Not found', 'text/plain');
  return respond(200, asset.body, asset.type);
}

/** The boundary for the owner's selected dashboard, or null without a selection. Throws on any doubt. */
function selectedGuard() {
  const selection = selectDashboard(process.argv.slice(1));
  if (selection === null) return null;
  const weakening = WEAKENING_SWITCHES.find(name => app.commandLine.hasSwitch(name));
  if (weakening) throw new Error(`${ORIGIN_SWITCH} cannot be combined with --${weakening}`);
  // Foreground arxd answers to localhost but listens on a single address.
  // Never fall back to a different application on the other address family.
  if (selection.loopback) app.commandLine.appendSwitch('host-resolver-rules', `MAP localhost ${selection.loopback}`);
  return createOriginGuard(selection.origin);
}

let selected = null;
let remote = null;
let refusal = null;
try {
  selected = selectedGuard();
  remote = selectRemoteDevices(process.argv.slice(1));
} catch (error) {
  refusal = error;
}
const allowsNavigation = selected ? selected.allowsNavigation : isAppUrl;

function lockDown(contents) {
  contents.setWindowOpenHandler(() => ({ action: 'deny' }));
  const guard = (event, url) => {
    if (!allowsNavigation(url)) event.preventDefault();
  };
  contents.on('will-navigate', guard);
  contents.on('will-redirect', guard);
  // Subframes only: will-navigate already covers the main frame.
  contents.on('will-frame-navigate', event => {
    if (!event.isMainFrame) guard(event, event.url);
  });
  contents.on('will-attach-webview', event => event.preventDefault());
}

app.on('web-contents-created', (_event, contents) => lockDown(contents));

// arxd asks for no client certificate (ADR 0061). Without this handler
// Electron would answer a request for one with the first in the user's store.
app.on('select-client-certificate', (event, _contents, _url, _list, callback) => {
  event.preventDefault();
  callback();
});

function lockSession(ses, urls, allowsRequest) {
  ses.setPermissionRequestHandler((_wc, _permission, callback) => callback(false));
  ses.setPermissionCheckHandler(() => false);
  ses.on('will-download', event => event.preventDefault());
  ses.webRequest.onBeforeRequest({ urls }, (details, callback) => callback({ cancel: !allowsRequest(details.url) }));
}

/** The built-in UI, with no host connection. */
function builtInSession() {
  const assets = loadAssetTable(DIST);
  const ses = session.defaultSession;
  lockSession(ses, ['http://*/*', 'https://*/*', 'ws://*/*', 'wss://*/*'], () => false);
  protocol.handle(SCHEME, request => handle(assets, request));
  return ses;
}

/** The selected dashboard's own session: in memory only, so sign-in ends with the app. */
async function dashboardSession() {
  const ses = session.fromPartition('arxcovo-dashboard', { cache: false });
  lockSession(ses, ['<all_urls>'], selected.allowsRequest);
  // Plaintext never leaves this machine, whatever proxy the system uses.
  if (selected.origin.startsWith('http:')) await ses.setProxy({ mode: 'direct' });
  return ses;
}

const ERR_ABORTED = -3;

/** Shows which dashboard is open, and offers only the same origin again when it fails to load. */
function watchDashboard(window) {
  window.on('page-title-updated', event => event.preventDefault());
  // UDP that skips the proxy would also skip the request filter.
  window.webContents.setWebRTCIPHandlingPolicy('disable_non_proxied_udp');
  window.webContents.on('did-fail-load', async (_event, code, description, _url, isMainFrame) => {
    if (!isMainFrame || code === ERR_ABORTED || window.isDestroyed()) return;
    const { response } = await dialog.showMessageBox(window, {
      type: 'error',
      message: `Cannot open the dashboard at ${selected.origin}`,
      detail: `${description}. Check that arxd is running and serves this address.`,
      buttons: ['Try again', 'Quit'],
      defaultId: 0,
      cancelId: 1,
    });
    if (response !== 0) app.quit();
    else if (!window.isDestroyed()) load(window, selected.startUrl);
  });
}

function load(window, url) {
  window.loadURL(url).catch(error => console.error(`Arxcovo cannot load its page: ${error.code}`));
}

async function showRemoteProblem(problem, window) {
  const options = { type: 'error', ...problem, buttons: ['OK'] };
  if (window && !window.isDestroyed()) await dialog.showMessageBox(window, options);
  else await dialog.showMessageBox(options);
}

/** Adds the owner's devices to Electron's default menu, which otherwise stays as it is. */
function addRemoteMenu() {
  const open = createRemoteLauncher(remote);
  // Only a click gets here. What goes wrong is said in a native dialog.
  const openFromMenu = async (device, window) => {
    const problem = describeProblem(await open(device));
    if (problem) await showRemoteProblem(problem, window);
  };
  const viewFromMenu = async ({ label, viewer }, parent) => {
    try {
      await openViewer({ parent, label, viewer });
    } catch {
      await showRemoteProblem({
        message: 'The remote screen could not be opened',
        detail: 'Check that the built-in viewer is installed and restart Arxcovo without switches that change address or certificate checks.',
      }, parent);
    }
  };
  const menu = Menu.getApplicationMenu() ?? new Menu();
  menu.append(new MenuItem(remoteMenuTemplate(remote.devices, openFromMenu, viewFromMenu)));
  Menu.setApplicationMenu(menu);
}

app.whenReady().then(async () => {
  let ses;
  try {
    if (refusal) throw refusal;
    ses = selected ? await dashboardSession() : builtInSession();
  } catch (error) {
    console.error(`Arxcovo cannot start: ${error.message}`);
    app.exit(1);
    return;
  }

  if (remote) addRemoteMenu();
  const window = new BrowserWindow({
    width: 1280,
    height: 820,
    title: selected ? `Arxcovo (${selected.origin})` : 'Arxcovo',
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
    },
  });
  if (selected) watchDashboard(window);
  load(window, selected ? selected.startUrl : START_URL);
});

app.on('window-all-closed', () => app.quit());
