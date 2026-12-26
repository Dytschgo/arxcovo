'use strict';
// Unit tests for the dashboard launch selection and its URL boundary.
// Collected through assets.test.cjs, the desktop entry of the root `npm test`.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { createOriginGuard, parseDashboardOrigin, selectDashboard } = require('./origin.cjs');

test('no dashboard switch selects nothing', () => {
  assert.equal(selectDashboard([]), null);
  assert.equal(selectDashboard(['/dashboard/dev/desktop/main.cjs']), null);
  assert.equal(selectDashboard(['main.cjs', '--inspect=0', 'http://localhost:47613']), null);
});

test('exact browser origins are accepted unchanged', () => {
  for (const origin of [
    'http://localhost',
    'http://localhost:47613',
    'http://127.0.0.1:47613',
    'http://127.0.0.2:47613',
    'http://[::1]:47613',
    'https://owner.example',
    'https://owner.example:8443',
    'https://owner.example.:8443',
    'https://192.0.2.7:8443',
    'https://[2001:db8::7]:8443',
    'https://localhost:8443',
  ]) {
    assert.equal(selectDashboard(['main.cjs', `--dashboard-origin=${origin}`]).origin, origin);
  }
});

test('plain http is refused off loopback, including names that only look local', () => {
  for (const host of ['owner.example', '192.0.2.7', '10.0.0.5', '0.0.0.0', '128.0.0.1', '[::]', '[::ffff:7f00:1]', '[2001:db8::7]', 'localhost.', 'app.localhost', 'localhost.example', '127.0.0.1.example', '127.example']) {
    assert.throws(() => parseDashboardOrigin(`http://${host}:47613`), /plain http is only for/, host);
  }
});

test('anything beyond one canonical origin is refused', () => {
  for (const raw of [
    '',
    'localhost:47613',
    '//localhost:47613',
    'null',
    // Schemes
    'app://arxcovo',
    'file:///C:/dashboard',
    'ws://localhost:47613',
    'data:text/html,x',
    'javascript:alert(1)',
    'blob:http://localhost:47613/x',
    // Path, query, fragment, credentials
    'http://localhost:47613/',
    'http://localhost:47613/login',
    'http://localhost:47613?x',
    'http://localhost:47613#x',
    'http://owner@localhost:47613',
    'http://owner:pw@localhost:47613',
    'http://@localhost:47613',
    'http://localhost:47613@owner.example',
    // Ports
    'http://localhost:80',
    'https://owner.example:443',
    'http://localhost:',
    'http://localhost:0',
    'http://localhost:047613',
    'http://localhost:65536',
    'http://localhost:-1',
    'http://localhost:4761x',
    // Spellings a browser would rewrite
    'HTTP://localhost:47613',
    'http://LOCALHOST:47613',
    'http://127.1:47613',
    'http://2130706433:47613',
    'http://0x7f.0.0.1:47613',
    'http://127.0.0.1.:47613',
    'http://[0:0:0:0:0:0:0:1]:47613',
    'http://%6cocalhost:47613',
    'http:/localhost:47613',
    'http:\\\\localhost:47613',
    'https://b\u00fccher.example',
    ' http://localhost:47613',
    'http://localhost:47613 ',
    'http://local\thost:47613',
    'http://localhost:47613\n',
    // Hosts arxd never serves, and URL-pattern characters
    'https://*',
    'https://*.example',
    'https://owner_pc.example',
    'https://a..example',
    'https://.example',
    `https://${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(63)}.example`,
    // Two values in one
    'http://localhost:47613,http://localhost:47614',
    'http://localhost:47613 http://localhost:47614',
  ]) {
    assert.throws(() => selectDashboard([`--dashboard-origin=${raw}`]), /^Error: --dashboard-origin refused: /, JSON.stringify(raw));
  }
});

test('a repeated, incomplete or misspelled switch is refused instead of ignored', () => {
  const good = '--dashboard-origin=http://localhost:47613';
  assert.throws(() => selectDashboard([good, good]), /exactly once/);
  assert.throws(() => selectDashboard([good, '--dashboard-origin=http://localhost:47614']), /exactly once/);
  assert.throws(() => selectDashboard([good, '--dashboard-url=http://localhost:47614']), /exactly once/);
  for (const args of [
    ['--dashboard-origin'],
    ['--dashboard-origin', 'http://localhost:47613'],
    ['--Dashboard-Origin=http://localhost:47613'],
    ['-dashboard-origin=http://localhost:47613'],
    ['/dashboard-origin=http://localhost:47613'],
    ['--dashboard-origins=http://localhost:47613'],
    ['--dashboard=http://localhost:47613'],
  ]) {
    assert.throws(() => selectDashboard(args), /write it as --dashboard-origin=<origin>/, args.join(' '));
  }
});

test('foreground HTTP stays on one loopback address', () => {
  const origin = 'http://localhost:47613';
  const selection = `--dashboard-origin=${origin}`;
  assert.deepEqual(selectDashboard([selection]), { origin, loopback: '127.0.0.1' });
  assert.deepEqual(selectDashboard(['--dashboard-loopback=ipv4', selection]), { origin, loopback: '127.0.0.1' });
  assert.deepEqual(selectDashboard([selection, '--dashboard-loopback=ipv6']), { origin, loopback: '[::1]' });
  for (const value of ['https://localhost', 'https://owner.example', 'http://[::1]', 'http://127.0.0.1']) {
    const argument = `--dashboard-origin=${value}`;
    assert.equal(selectDashboard([argument]).loopback, null);
    assert.throws(() => selectDashboard([argument, '--dashboard-loopback=ipv6']));
  }
  assert.throws(() => selectDashboard(['--dashboard-loopback=ipv6']));
  assert.throws(() => selectDashboard([selection, '--dashboard-loopback=auto']));
  assert.throws(() => selectDashboard([selection, '--dashboard-loopback=ipv4', '--dashboard-loopback=ipv6']));
});

test('a refusal never repeats the value', () => {
  assert.throws(() => selectDashboard(['--dashboard-origin=http://owner:hunter2@localhost:47613']), error => !error.stack.includes('hunter2'));
});

test('navigation stays on the selected origin', () => {
  const guard = createOriginGuard('http://localhost:47613');
  assert.equal(guard.startUrl, 'http://localhost:47613/');
  for (const url of ['http://localhost:47613/', 'http://localhost:47613/#/vms', 'http://localhost:47613/index.html?x=1']) {
    assert.equal(guard.allowsNavigation(url), true, url);
  }
  for (const url of [
    'http://localhost:47614/',
    'http://localhost:476130/',
    'http://localhost/',
    'https://localhost:47613/',
    'http://127.0.0.1:47613/',
    'http://[::1]:47613/',
    'http://localhost:47613@owner.example/',
    'http://owner@localhost:47613/',
    'http://localhost.example:47613/',
    'ws://localhost:47613/',
    'blob:http://localhost:47613/id',
    'data:text/html,x',
    'about:blank',
    'app://arxcovo/index.html',
    'file:///C:/',
    'javascript:alert(1)',
    'rustdesk://999999999901',
    'not a url',
    '',
  ]) {
    assert.equal(guard.allowsNavigation(url), false, url);
  }
});

test('requests and WebSockets stay on the selected origin and its security level', () => {
  const plain = createOriginGuard('http://localhost:47613');
  const secure = createOriginGuard('https://owner.example');
  for (const url of ['http://localhost:47613/api/v1/session', 'ws://localhost:47613/api/v1/streams/a', 'blob:http://localhost:47613/id', 'data:image/png;base64,AA']) {
    assert.equal(plain.allowsRequest(url), true, url);
  }
  for (const url of ['wss://localhost:47613/', 'ws://localhost:47614/', 'ws://127.0.0.1:47613/', 'https://localhost:47613/', 'http://owner.example/', 'blob:http://localhost:47614/id', 'blob:null/id', 'file:///C:/', 'app://arxcovo/index.html', 'ftp://localhost:47613/', 'rustdesk://999999999901', '']) {
    assert.equal(plain.allowsRequest(url), false, url);
  }
  assert.equal(secure.allowsRequest('https://owner.example/api/v1/hosts'), true);
  assert.equal(secure.allowsRequest('https://owner.example:443/'), true);
  assert.equal(secure.allowsRequest('wss://owner.example/api/v1/streams/a'), true);
  for (const url of ['http://owner.example/', 'ws://owner.example/', 'https://owner.example:8443/', 'https://owner.example./', 'https://sub.owner.example/']) {
    assert.equal(secure.allowsRequest(url), false, url);
  }
});
