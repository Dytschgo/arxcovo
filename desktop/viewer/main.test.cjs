'use strict';
// Unit tests for the viewer's address rules, its session's limits and the way
// its window is opened. Electron is a stand-in, so no window, connection or
// built page is needed. The real window is in desktop/tests/vnc-viewer.spec.ts.
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { createPageHandler, isWeakened, openViewer, parseViewer, viewerPolicy } = require('./main.cjs');

const WSS = 'wss://vnc.example.test:8443/screens/office';
const WS = 'ws://127.0.0.1:5700/';
const PAGE = 'app://arxcovo-viewer/index.html';
const CONNECTION = 'app://arxcovo-viewer/connection.json';

test('an address gives a frozen viewer that only shows the screen unless told otherwise', () => {
  assert.deepEqual(parseViewer({ url: WSS }), { url: WSS, viewOnly: true });
  assert.deepEqual(parseViewer({ url: WSS, viewOnly: true }), { url: WSS, viewOnly: true });
  assert.deepEqual(parseViewer({ url: WS, viewOnly: false }), { url: WS, viewOnly: false });
  assert.ok(Object.isFrozen(parseViewer({ url: WSS })));
  for (const url of ['wss://vnc.example.test/', 'wss://nas/websockify', 'wss://192.0.2.7:6080/a/b_c-d.e~f/', 'wss://[2001:db8::7]:6080/x', 'wss://localhost:8443/x', 'ws://127.8.9.10:6080/websockify', 'ws://[::1]:5700/']) {
    assert.equal(parseViewer({ url }).url, url);
  }
});

test('other addresses are refused without repeating them', () => {
  for (const url of [
    '', 'secret-host', 'vnc://secret-host/', 'https://secret-host/x', 'tcp://secret-host:5900/', '//secret-host/x',
    // Not in full, or not in its normal form.
    'wss://secret-host', 'wss:secret-host/x', 'WSS://secret-host/x', 'wss://Secret-Host/x', 'wss://secret-host:443/x', 'wss://secret-host:0/x', 'wss://secret-host:65536/x', 'wss://secret-host/a/../x', 'wss://secret-host/./x', 'wss://secret-host//x', 'wss://127.1/x', ' wss://secret-host/x', 'wss://secret-host/x\n',
    // Credentials, payloads and characters with a meaning in a policy.
    'wss://owner@secret-host/x', 'wss://owner:pw@secret-host/x', 'wss://secret-host/x?token=1', 'wss://secret-host/x?', 'wss://secret-host/x#a', 'wss://secret-host/x#', 'wss://secret-host/%41', 'wss://secret-host/x;y', 'wss://secret-host/x,y', "wss://secret-host/'self'", 'wss://secret-host/x y', 'wss://*.secret-host/x', 'wss://*/x', 'wss://secret-host\\x',
    `wss://secret-host/${'x'.repeat(512)}`,
    7, null, ['wss://secret-host/x'], { href: 'wss://secret-host/x' },
  ]) {
    assert.throws(() => parseViewer({ url }), error => /^Error: "viewer" "url" must be a full address/.test(String(error)) && !error.message.includes('secret'), JSON.stringify(url));
  }
});

test('plain ws: is only for a numeric loopback address', () => {
  for (const url of ['ws://localhost:5700/', 'ws://192.168.0.2:5700/', 'ws://0.0.0.0:5700/', 'ws://nas/x', 'ws://127.0.0.1.example.test/x', 'ws://[::]:5700/', 'ws://[fe80::1]/x']) {
    assert.throws(() => parseViewer({ url }), /only with 127\.x\.x\.x or \[::1\]/, url);
  }
});

test('the "viewer" member has only its two names, and "viewOnly" is a plain boolean', () => {
  for (const raw of [undefined, null, WSS, 7, true, [], [WSS]]) assert.throws(() => parseViewer(raw), /must be an object/);
  for (const raw of [{}, { viewOnly: true }, { url: WSS, password: 'x' }, { url: WSS, label: 'x' }, JSON.parse(`{"url":"${WSS}","__proto__":{}}`), Object.create({ url: WSS })]) {
    assert.throws(() => parseViewer(raw), /and nothing else/, JSON.stringify(raw));
  }
  for (const viewOnly of ['false', 0, null, undefined, []]) assert.throws(() => parseViewer({ url: WSS, viewOnly }), /must be true or false/, String(viewOnly));
});

test('the session lets through the page and exactly one address', () => {
  const policy = viewerPolicy(parseViewer({ url: WSS }));
  for (const url of [WSS, PAGE, 'app://arxcovo-viewer/assets/a.js', 'data:image/png;base64,AA==']) assert.ok(policy.allowsRequest(url), url);
  for (const url of [
    `${WSS}/`, `${WSS}?a=1`, `${WSS}#a`, 'wss://vnc.example.test:8443/screens/other', 'wss://vnc.example.test/screens/office', 'ws://vnc.example.test:8443/screens/office', 'https://vnc.example.test:8443/screens/office', 'wss://owner@vnc.example.test:8443/screens/office',
    'app://arxcovo/index.html', 'app://arxcovo-viewer.example.test/', 'http://127.0.0.1/', 'file:///C:/x', 'devtools://devtools/bundled/x.html', 'blob:app://arxcovo-viewer/1', 'not a url', '',
  ]) assert.ok(!policy.allowsRequest(url), url);
});

test('the page policy names the one address and has no unsafe source', () => {
  const { csp } = viewerPolicy(parseViewer({ url: WSS }));
  assert.ok(csp.startsWith("default-src 'none'; "));
  assert.ok(csp.includes(`; connect-src 'self' ${WSS}; `));
  assert.ok(csp.includes("; script-src 'self'; "));
  assert.ok(!/unsafe|\*|https?:|blob:/.test(csp));
  // A policy cannot name an IPv6 address; the request filter still does.
  const six = viewerPolicy(parseViewer({ url: 'ws://[::1]:5700/' }));
  assert.ok(six.csp.includes("; connect-src 'self' ws:; "));
  assert.ok(six.allowsRequest('ws://[::1]:5700/') && !six.allowsRequest('ws://[::1]:5701/'));
});

test('only reaching a private address is permitted', () => {
  const { allowsPermission } = viewerPolicy(parseViewer({ url: WSS }));
  for (const name of ['local-network', 'local-network-access', 'loopback-network']) assert.equal(allowsPermission(name), true, name);
  for (const name of ['clipboard-read', 'clipboard-sanitized-write', 'deprecated-sync-clipboard-read', 'fileSystem', 'fullscreen', 'keyboardLock', 'media', 'notifications', 'openExternal', 'pointerLock', 'unknown']) assert.equal(allowsPermission(name), false, name);
});

test('the page gets its connection once, from memory', async () => {
  const viewer = parseViewer({ url: WSS });
  const assets = { get: pathname => pathname === '/index.html' ? { body: Buffer.from('page'), type: 'text/html; charset=utf-8' } : null };
  const handle = createPageHandler(assets, viewerPolicy(viewer), { ...viewer, label: 'Office PC' });
  const ask = (url, method = 'GET') => handle({ url, method });
  assert.equal(await ask(PAGE).text(), 'page');
  assert.equal(ask(PAGE).headers.get('content-security-policy'), viewerPolicy(viewer).csp);
  assert.equal(ask(CONNECTION, 'POST').status, 405);
  assert.equal(ask('app://arxcovo/connection.json').status, 404);
  assert.equal(ask('app://arxcovo-viewer/missing.js').status, 404);
  const first = ask(CONNECTION);
  assert.equal(first.headers.get('cache-control'), 'no-store');
  assert.deepEqual(await first.json(), { url: WSS, viewOnly: true, label: 'Office PC' });
  const second = ask(CONNECTION);
  assert.equal(second.status, 410);
  assert.equal(await second.text(), 'Gone');
});

const commandLine = (switches = {}) => ({ hasSwitch: name => Object.hasOwn(switches, name), getSwitchValue: name => switches[name] ?? '' });

test('start switches that weaken certificates or addresses are noticed', () => {
  assert.equal(isWeakened(commandLine()), false);
  // The app's own rule for a selected dashboard.
  for (const value of ['MAP localhost 127.0.0.1', 'MAP localhost [::1]']) assert.equal(isWeakened(commandLine({ 'host-resolver-rules': value })), false, value);
  for (const value of ['', 'MAP * 192.0.2.1', 'MAP localhost 127.0.0.1, MAP * 192.0.2.1']) assert.equal(isWeakened(commandLine({ 'host-resolver-rules': value })), true, value);
  for (const name of ['ignore-certificate-errors', 'ignore-certificate-errors-spki-list', 'disable-web-security', 'host-rules']) assert.equal(isWeakened(commandLine({ [name]: '' })), true, name);
});

/** Stands in for Electron until the test ends; returns everything it was asked to do. */
function fakeElectron(t, { switches, load = async () => {} } = {}) {
  const seen = { sessions: [], windows: [], dialogs: [] };
  class BrowserWindow extends EventEmitter {
    constructor(options) {
      super();
      Object.assign(this, { options, visible: false, destroyed: false, calls: [] });
      this.webContents = Object.assign(new EventEmitter(), {
        setWindowOpenHandler: handler => { this.popup = handler; },
        setWebRTCIPHandlingPolicy: value => { this.webrtc = value; },
        setIgnoreMenuShortcuts: value => { this.ignoresMenu = value; },
      });
      seen.windows.push(this);
    }
    loadURL(url) { this.url = url; return load(this); }
    show() { this.visible = true; }
    focus() { this.calls.push('focus'); }
    restore() { this.calls.push('restore'); }
    removeMenu() { this.calls.push('removeMenu'); }
    isVisible() { return this.visible; }
    isMinimized() { return false; }
    isDestroyed() { return this.destroyed; }
    destroy() {
      if (this.destroyed) return;
      this.destroyed = true;
      this.emit('closed');
    }
  }
  const electron = {
    app: { commandLine: commandLine(switches) },
    BrowserWindow,
    dialog: { showMessageBox: async options => { seen.dialogs.push(options); return { response: 0 }; } },
    session: {
      fromPartition(partition, options) {
        const ses = Object.assign(new EventEmitter(), {
          partition, options, cleared: [],
          setPermissionRequestHandler: handler => { ses.request = handler; },
          setPermissionCheckHandler: handler => { ses.check = handler; },
          webRequest: { onBeforeRequest: (filter, handler) => { ses.filter = filter; ses.before = handler; } },
          protocol: { handle: (scheme, handler) => { ses.scheme = scheme; ses.handler = handler; } },
          setProxy: async config => { ses.proxy = config; },
          closeAllConnections: async () => { ses.cleared.push('connections'); },
          clearStorageData: async () => { ses.cleared.push('storage'); },
        });
        seen.sessions.push(ses);
        return ses;
      },
    },
  };
  const id = require.resolve('electron');
  const before = require.cache[id];
  require.cache[id] = { id, filename: id, loaded: true, exports: electron };
  t.after(() => {
    for (const window of seen.windows) window.destroy();
    if (before) require.cache[id] = before;
    else delete require.cache[id];
  });
  seen.owner = () => {
    const owner = new BrowserWindow({});
    seen.windows.pop();
    return owner;
  };
  return seen;
}

function builtPage(t) {
  const dist = fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()), 'arx-viewer-'));
  fs.writeFileSync(path.join(dist, 'index.html'), '<!doctype html><title>Remote screen</title>');
  t.after(() => fs.rmSync(dist, { recursive: true, force: true }));
  return dist;
}

test('the window is sandboxed, in a session of its own that keeps nothing', async t => {
  const seen = fakeElectron(t);
  const dist = builtPage(t);
  await openViewer({ parent: seen.owner(), label: 'Office PC', viewer: parseViewer({ url: WSS }) }, { dist });
  await openViewer({ parent: null, label: 'Build VM', viewer: parseViewer({ url: WS, viewOnly: false }) }, { dist });

  const [first, second] = seen.sessions;
  for (const ses of seen.sessions) {
    assert.match(ses.partition, /^arxcovo-viewer-[0-9a-f-]{36}$/); // without "persist:"
    assert.deepEqual(ses.options, { cache: false });
    assert.equal(ses.scheme, 'app');
    assert.deepEqual(ses.filter, { urls: ['<all_urls>'] });
  }
  assert.notEqual(first.partition, second.partition);
  // System proxies carry TLS only.
  assert.equal(first.proxy, undefined);
  assert.deepEqual(second.proxy, { mode: 'direct' });

  const cancelled = url => { let answer; first.before({ url }, value => { answer = value; }); return answer.cancel; };
  assert.equal(cancelled(WSS), false);
  assert.equal(cancelled(WS), true);
  assert.equal(cancelled('https://example.test/'), true);
  let granted;
  first.request(null, 'clipboard-read', value => { granted = value; });
  assert.equal(granted, false);
  assert.equal(first.check(null, 'media'), false);
  let prevented = 0;
  const event = { preventDefault: () => { prevented += 1; } };
  first.emit('will-download', event);
  assert.equal(prevented, 1);

  const [window, control] = seen.windows;
  const { session, ...preferences } = window.options.webPreferences;
  assert.equal(session, first);
  assert.deepEqual(preferences, {
    nodeIntegration: false, contextIsolation: true, sandbox: true, webSecurity: true, allowRunningInsecureContent: false,
    webviewTag: false, navigateOnDragDrop: false, spellcheck: false, disableDialogs: true,
  });
  assert.equal(window.options.show, false);
  assert.equal(window.visible, true);
  assert.equal(window.url, PAGE);
  assert.deepEqual(window.popup(), { action: 'deny' });
  assert.equal(window.webrtc, 'disable_non_proxied_udp');
  for (const name of ['will-navigate', 'will-redirect', 'will-frame-navigate', 'will-attach-webview', 'console-message']) window.webContents.emit(name, event);
  assert.equal(prevented, 6);
  // Shortcuts go to the remote side only when it is controlled.
  assert.equal(window.ignoresMenu, false);
  assert.equal(control.ignoresMenu, true);
});

test('a second click brings the same window to the front', async t => {
  const seen = fakeElectron(t);
  const dist = builtPage(t);
  const viewer = parseViewer({ url: WSS });
  await openViewer({ label: 'Office PC', viewer }, { dist });
  await openViewer({ label: 'Office PC', viewer }, { dist });
  assert.equal(seen.windows.length, 1);
  assert.ok(seen.windows[0].calls.includes('focus'));
  seen.windows[0].destroy();
  assert.deepEqual(seen.sessions[0].cleared, ['connections', 'storage']);
  await openViewer({ label: 'Office PC', viewer }, { dist });
  assert.equal(seen.windows.length, 2);
});

test('a viewer closes with the window it was opened from, also through another viewer', async t => {
  const seen = fakeElectron(t);
  const dist = builtPage(t);
  const owner = seen.owner();
  await openViewer({ parent: owner, label: 'A', viewer: parseViewer({ url: WSS }) }, { dist });
  await openViewer({ parent: seen.windows[0], label: 'B', viewer: parseViewer({ url: WS }) }, { dist });
  seen.windows[0].destroy();
  assert.equal(seen.windows[1].destroyed, false);
  assert.equal(owner.listenerCount('closed'), 1);
  owner.destroy();
  assert.equal(seen.windows[1].destroyed, true);
});

test('a crashed page closes its window and says so without details', async t => {
  const seen = fakeElectron(t);
  await openViewer({ label: 'Office PC', viewer: parseViewer({ url: WSS }) }, { dist: builtPage(t) });
  seen.windows[0].webContents.emit('render-process-gone', {}, { reason: 'oom' });
  assert.equal(seen.windows[0].destroyed, true);
  assert.equal(seen.dialogs.length, 1);
  assert.ok(!/Office|vnc\.example/.test(JSON.stringify(seen.dialogs)));
});

test('what cannot be opened is refused in fixed words and leaves no window', async t => {
  const dist = builtPage(t);
  const viewer = parseViewer({ url: WSS });
  const secrets = [dist, path.basename(dist), 'vnc.example', 'Office'];
  const refused = async (options, seam, reason) => {
    await assert.rejects(openViewer(options, seam), error => reason.test(error.message) && secrets.every(secret => !error.stack.split('\n')[0].includes(secret)));
  };

  const seen = fakeElectron(t);
  // Only parseViewer's own result counts, not an object that looks like it.
  await refused({ label: 'Office PC', viewer: { ...viewer } }, { dist }, /checked address/);
  await refused({ label: 'Office PC', viewer: undefined }, { dist }, /checked address/);
  for (const label of ['', undefined, 'x'.repeat(81)]) await refused({ label, viewer }, { dist }, /needs a label/);
  await refused({ label: 'Office PC', viewer }, { dist: path.join(dist, 'absent') }, /missing or damaged/);
  assert.equal(seen.windows.length, 0);
});

test('a weakened app or a page that does not load opens nothing', async t => {
  const dist = builtPage(t);
  const viewer = parseViewer({ url: WSS });
  await t.test('weakened', async inner => {
    const seen = fakeElectron(inner, { switches: { 'ignore-certificate-errors': '' } });
    await assert.rejects(openViewer({ label: 'Office PC', viewer }, { dist }), /start switch weakens/);
    assert.equal(seen.windows.length, 0);
  });
  await t.test('not loaded', async inner => {
    const seen = fakeElectron(inner, { load: async () => { throw new Error(`failed: ${WSS}`); } });
    await assert.rejects(openViewer({ label: 'Office PC', viewer }, { dist }), /^Error: The remote screen could not be opened\.$/);
    assert.equal(seen.windows[0].destroyed, true);
  });
  await t.test('closed while loading', async inner => {
    const seen = fakeElectron(inner, { load: async window => { window.destroy(); throw new Error('aborted'); } });
    await openViewer({ label: 'Office PC', viewer }, { dist });
    assert.equal(seen.windows[0].visible, false);
  });
});
