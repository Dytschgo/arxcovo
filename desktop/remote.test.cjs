'use strict';
// Unit tests for the remote desktop menu, its private file and the client
// start. Nothing here starts a program: every start goes to a fake spawn, and
// the IDs are longer than the ones RustDesk assigns.
// Collected through assets.test.cjs, the desktop entry of the root `npm test`.
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const remote = require('./remote.cjs');

const HOST = { kind: 'host', label: 'Office PC', rustdeskId: '999999999901' };
const VM = { kind: 'vm', label: 'Build VM (Linux)', rustdeskId: '999999999902' };
const text = (...devices) => JSON.stringify({ devices });
const parse = (source, system) => remote.parseRemoteDevices(Buffer.from(source), system).devices;
const CONFIG = 'D:\\Private\\devices.json';
const MANAGED_EXE = 'D:\\Private\\Arxcovo-RustDesk\\rustdesk.exe';
const launcher = (platform, managed = false, prepare = () => assert.fail('prepare was called')) => remote.createRemoteLauncher({ managed, file: CONFIG }, { platform, prepare });
const REFUSED = /^Error: --remote-devices refused: /;

function privateDir(t) {
  const dir = fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()), 'arx-remote-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function write(dir, content = text(HOST, VM), name = 'devices.json') {
  const file = path.join(dir, name);
  fs.writeFileSync(file, content, { mode: 0o600 });
  return file;
}

/** Fakes the client's path and every process start; returns the recorded starts. */
function fakeClient(t, platform, { file = remote.CLIENTS[platform], error, links = [], stats = {}, real, outcome = 'spawn' } = {}) {
  const starts = [];
  t.mock.method(childProcess, 'spawn', (...args) => {
    starts.push(args);
    if (outcome === 'throw') throw new Error('refused');
    const child = Object.assign(new EventEmitter(), { unref() { child.released = true; } });
    starts.child = child;
    process.nextTick(() => child.emit(outcome, new Error('fake')));
    return child;
  });
  t.mock.method(fs, 'lstatSync', at => {
    if (error) throw Object.assign(new Error('fake'), { code: error });
    return {
      isSymbolicLink: () => links.includes(at), isFile: () => at === file, isDirectory: () => at !== file,
      uid: 0, mode: 0o755, ...stats[at],
    };
  });
  t.mock.method(fs.realpathSync, 'native', () => real ?? file);
  return starts;
}

test('no switch selects nothing, and Chromium switches with a similar name are left alone', () => {
  assert.equal(remote.selectRemoteDevices([]), null);
  assert.equal(remote.selectRemoteDevices(['main.cjs', '--remote-debugging-port=0', '--remote-allow-origins=x', '--remote-debugging-pipe']), null);
});

test('only one absolute local path is accepted', () => {
  const select = (platform, ...args) => remote.selectRemoteFile(args, platform);
  assert.equal(select('win32', '--remote-devices=D:\\Private files\\devices.json'), 'D:\\Private files\\devices.json');
  assert.equal(select('linux', '--remote-devices=/home/owner/devices.json'), '/home/owner/devices.json');
  for (const raw of ['', 'devices.json', '.\\devices.json', 'D:devices.json', '\\devices.json', '/devices.json', '\\\\server\\share\\d.json', '//server/share/d.json', '\\\\?\\D:\\d.json', '\\\\.\\pipe\\d', 'D:\\\\d.json', 'D:\\d.json:stream', 'file:///D:/d.json', 'https://owner.example/d.json', 'D:\\d\0.json']) {
    assert.throws(() => select('win32', `--remote-devices=${raw}`), /not an absolute path/, JSON.stringify(raw));
  }
  for (const raw of ['', 'devices.json', './devices.json', '~/devices.json', '//server/d.json', 'file:///d.json', '/d\0.json']) {
    assert.throws(() => select('linux', `--remote-devices=${raw}`), /not an absolute path/, JSON.stringify(raw));
  }
  const good = '--remote-devices=/d.json';
  assert.throws(() => select('linux', good, good), /exactly once/);
  assert.throws(() => select('linux', good, '--remote-device=/e.json'), /exactly once/);
  for (const args of [['--remote-devices', '/d.json'], ['--Remote-Devices=/d.json'], ['-remote-devices=/d.json'], ['--remote-device=/d.json'], ['--remotedevices=/d.json']]) {
    assert.throws(() => select('linux', ...args), /write it as --remote-devices=/, args[0]);
  }
});

test('a private file gives frozen hosts and VMs', t => {
  const dir = privateDir(t);
  const expected = [{ kind: 'host', label: 'Office PC', id: HOST.rustdeskId }, { kind: 'vm', label: 'Build VM (Linux)', id: VM.rustdeskId }];
  const file = write(dir);
  const selection = remote.selectRemoteDevices(['main.cjs', `--remote-devices=${file}`]);
  assert.deepEqual(selection, { devices: expected, managed: false, file });
  const { devices } = selection;
  assert.ok(Object.isFrozen(devices) && devices.every(Object.isFrozen));
  // Windows PowerShell 5 writes a byte order mark.
  assert.deepEqual(remote.loadRemoteDevices(write(dir, `\ufeff${text(HOST, VM)}`)).devices, expected);
  // Colons, quotes and braces inside a string are not member names; here they only fail the label rule.
  assert.throws(() => parse(text({ ...HOST, label: 'a": "b' })), /"label" must be/);
});

test('labels are short, visible and safe in a menu', () => {
  for (const label of ['A', 'K\u00fcche 2', 'NAS-01_b.lan', "Dylan's Mac", 'x'.repeat(40), '\u673a\u5668']) {
    assert.equal(parse(text({ ...HOST, label }))[0].label, label);
  }
  for (const label of ['', ' ', ' a', 'a ', 'a  b', 'x'.repeat(41), 'a&b', 'a\tb', 'a\nb', 'a\u0000b', 'a\u00a0b', '\u202eCP', 'a\u200bb', 'Ku\u0308che', '<b>x</b>', 'C:\\x', 'a/b', 7, null, ['a']]) {
    assert.throws(() => parse(text({ ...HOST, label })), /"label" must be/, JSON.stringify(label));
  }
});

test('only a plain numeric ID is accepted, so nothing can become another argument', () => {
  for (const id of ['', '12345', '1234567890123', '0123456789', '123 456 789', '-123456789', '+123456789', '1e9', '0x1234567', '--password', '123456789 --password x', '123456789@server', '123456789/r', '192.0.2.7', '192.0.2.7:21118', 'owner-pc', 'rustdesk://123456789', '123456789\n', '\uff11\uff12\uff13\uff14\uff15\uff16\uff17', 999999999901, null, ['999999999901']]) {
    assert.throws(() => parse(text({ ...HOST, rustdeskId: id })), /"rustdeskId" must be a string/, JSON.stringify(id));
  }
});

test('unknown, missing, repeated and conflicting content is refused', () => {
  for (const [source, reason] of [
    ['', /not UTF-8 JSON/],
    ['{"devices":[', /not UTF-8 JSON/],
    [Buffer.from([0x7b, 0xff, 0x7d]), /not UTF-8 JSON/],
    ['null', /with a "devices" list/],
    [JSON.stringify([HOST]), /with a "devices" list/],
    ['{"devices":{}}', /with a "devices" list/],
    [JSON.stringify({ devices: [HOST], program: 'x' }), /with a "devices" list/],
    [JSON.stringify({ managedRustDesk: false }), /with a "devices" list/],
    [text(), /list 1 to 32/],
    [text(...Array.from({ length: 33 }, (_, n) => ({ ...HOST, label: `PC ${n}`, rustdeskId: String(999999999000 + n) }))), /list 1 to 32/],
    [text(HOST, null), /device 2 must have exactly/],
    [text([HOST]), /device 1 must have exactly/],
    [text({ kind: 'host', label: 'a' }), /must have exactly/],
    // Nothing in the file can choose a program, an argument, a password or an address.
    ...['program', 'path', 'args', 'password', 'url', '__proto__'].map(name => [`{"devices":[{"kind":"host","label":"a","rustdeskId":"999999999901","${name}":"x"}]}`, /must have exactly/]),
    [text({ ...HOST, kind: 'Host' }), /"kind" must be/],
    [text({ ...HOST, kind: 'constructor' }), /"kind" must be/],
    ['{"devices":[{"kind":"host","kind":"vm","label":"a","rustdeskId":"999999999901"}]}', /appears twice/],
    ['{"devices":[{"kind":"host","label":"a","rustdeskId":"999999999901","rustdesk\\u0049d" : "999999999902"}]}', /appears twice/],
    [`{"devices":[],"devices":${JSON.stringify([HOST])}}`, /appears twice/],
    [text(HOST, { ...VM, label: 'office pc' }), /same label/],
    [text(HOST, { ...VM, rustdeskId: HOST.rustdeskId }), /same rustdeskId/],
    [text(HOST, { ...VM, label: 'PC 999-999 999901' }), /label contains a rustdeskId/],
  ]) {
    assert.throws(() => parse(source), error => REFUSED.test(String(error)) && reason.test(error.message), String(source).slice(0, 120));
  }
});

test('only a private regular file reached without links is read', t => {
  const dir = privateDir(t);
  const file = write(dir);
  assert.throws(() => remote.loadRemoteDevices(path.join(dir, 'absent.json')), /cannot be read \(ENOENT\)/);
  assert.throws(() => remote.loadRemoteDevices(dir), /not a regular file/);
  assert.throws(() => remote.loadRemoteDevices(write(dir, ' '.repeat(remote.MAX_FILE_BYTES + 1), 'large.json')), /larger than 16384 bytes/);

  // A junction on Windows, which needs no privilege; a directory symlink elsewhere.
  const linked = path.join(dir, 'linked');
  fs.symlinkSync(dir, linked, 'junction');
  assert.throws(() => remote.loadRemoteDevices(path.join(linked, 'devices.json')), /through a link/);
  assert.throws(() => remote.loadRemoteDevices(linked), /through a link/);

  const second = path.join(dir, 'second.json');
  fs.linkSync(file, second);
  assert.throws(() => remote.loadRemoteDevices(file), /more than one name/);
  fs.unlinkSync(second);

  assert.throws(() => remote.loadRemoteDevices(file, {
    beforeOpen() {
      fs.renameSync(file, path.join(dir, 'moved.json'));
      write(dir);
    },
  }), /changed while it was opened/);
});

test('a file that others can use is refused', { skip: process.platform === 'win32' && 'Windows access lists are not visible to Node' }, t => {
  const dir = privateDir(t);
  const file = write(dir);
  fs.symlinkSync(file, path.join(dir, 'link.json'));
  assert.throws(() => remote.loadRemoteDevices(path.join(dir, 'link.json')), /through a link/);
  for (const mode of [0o640, 0o604, 0o620, 0o601]) {
    fs.chmodSync(file, mode);
    assert.throws(() => remote.loadRemoteDevices(file), /closed to others/, mode.toString(8));
  }
});

test('a refusal never repeats the path, a label or an ID', t => {
  const dir = privateDir(t);
  for (const content of [
    text(HOST, HOST),
    text(HOST, { ...VM, rustdeskId: HOST.rustdeskId }),
    text({ ...HOST, extra: 1 }),
    `${text(HOST)} trailing`,
  ]) {
    const file = write(dir, content);
    assert.throws(() => remote.loadRemoteDevices(file), error => [dir, path.basename(dir), HOST.label, HOST.rustdeskId].every(secret => !error.stack.includes(secret)));
  }
  const absent = path.join(dir, 'private-name.json');
  assert.throws(() => remote.loadRemoteDevices(absent), error => !error.stack.includes('private-name') && !error.stack.includes(path.basename(dir)));
});

for (const platform of Object.keys(remote.CLIENTS)) {
  test(`${platform}: the fixed client starts without a shell and only with --connect and the ID`, async t => {
    const before = process.env.ELECTRON_RUN_AS_NODE;
    process.env.ELECTRON_RUN_AS_NODE = '1';
    t.after(() => {
      if (before === undefined) delete process.env.ELECTRON_RUN_AS_NODE;
      else process.env.ELECTRON_RUN_AS_NODE = before;
    });
    const starts = fakeClient(t, platform);
    const [device] = parse(text(HOST));
    assert.equal(await launcher(platform)(device), 'started');
    assert.equal(starts.length, 1);
    const [file, args, options] = starts[0];
    assert.equal(file, remote.CLIENTS[platform]);
    assert.deepEqual(args, ['--connect', HOST.rustdeskId]);
    assert.equal(options.shell, false);
    assert.equal(options.stdio, 'ignore');
    assert.equal(options.detached, true);
    assert.ok(file.startsWith(options.cwd) && options.cwd.length < file.length);
    assert.ok(Object.keys(options.env).length > 0);
    assert.ok(Object.keys(options.env).every(name => !/^(?:ELECTRON_|NODE_|ARX)/i.test(name)));
    assert.equal(starts.child.released, true);
    assert.equal(remote.describeProblem('started', platform), null);
    // A late error of the child must not end the app.
    starts.child.emit('error', new Error('late'));
  });
}

test('a missing, redirected or writable client is never started', async t => {
  const [device] = parse(text(HOST));
  const exe = remote.CLIENTS;
  for (const [platform, fake, expected] of [
    ['win32', { error: 'ENOENT' }, 'missing'],
    ['linux', { error: 'ENOTDIR' }, 'missing'],
    ['win32', { error: 'EACCES' }, 'untrusted'],
    ['win32', { links: [exe.win32] }, 'untrusted'],
    ['win32', { links: ['C:\\Program Files\\RustDesk'] }, 'untrusted'],
    ['win32', { real: 'D:\\elsewhere\\RustDesk.exe' }, 'untrusted'],
    ['win32', { stats: { [exe.win32]: { isFile: () => false } } }, 'untrusted'],
    ['linux', { links: ['/usr/share'] }, 'untrusted'],
    ['linux', { stats: { [exe.linux]: { uid: 1000 } } }, 'untrusted'],
    ['linux', { stats: { '/usr/share/rustdesk': { mode: 0o775 } } }, 'untrusted'],
    ['darwin', { stats: { '/Applications/RustDesk.app': { mode: 0o777 } } }, 'untrusted'],
  ]) {
    const starts = fakeClient(t, platform, fake);
    assert.equal(await launcher(platform)(device), expected, `${platform} ${JSON.stringify(fake)}`);
    assert.equal(starts.length, 0);
    t.mock.restoreAll();
  }
  const starts = fakeClient(t, 'linux');
  assert.equal(await launcher('freebsd')(device), 'unsupported');
  assert.equal(await launcher('constructor')(device), 'unsupported');
  assert.equal(starts.length, 0);
});

test('a client that the system refuses to start is reported once, without the ID', async t => {
  const [device] = parse(text(HOST));
  for (const outcome of ['error', 'throw']) {
    const starts = fakeClient(t, 'win32', { outcome });
    assert.equal(await launcher('win32')(device), 'failed');
    assert.equal(starts.length, 1);
    t.mock.restoreAll();
  }
  for (const result of ['busy', 'unprepared', 'missing', 'untrusted', 'unsupported', 'failed']) {
    const { message, detail } = remote.describeProblem(result, 'win32');
    assert.match(message, /^RustDesk (?:is still being prepared|could not be prepared|is not installed|was not started|could not be started)$/);
    assert.ok(detail.length > 0 && !detail.includes(HOST.rustdeskId));
  }
});

test('"managedRustDesk" is off by default, a plain boolean and only for Windows x64', () => {
  const windows = { platform: 'win32', arch: 'x64' };
  const managed = (value, system = windows) => remote.parseRemoteDevices(Buffer.from(JSON.stringify({ managedRustDesk: value, devices: [HOST] })), system).managed;
  assert.equal(remote.parseRemoteDevices(Buffer.from(text(HOST)), windows).managed, false);
  assert.equal(managed(true), true);
  assert.equal(managed(false), false);
  assert.equal(managed(false, { platform: 'linux', arch: 'x64' }), false);
  for (const value of ['true', 1, 0, null, [], {}]) assert.throws(() => managed(value), /must be true or false/, JSON.stringify(value));
  for (const system of [{ platform: 'win32', arch: 'arm64' }, { platform: 'win32', arch: 'ia32' }, { platform: 'linux', arch: 'x64' }, { platform: 'darwin', arch: 'arm64' }]) {
    assert.throws(() => managed(true, system), /only on Windows x64/, JSON.stringify(system));
  }
  assert.throws(() => parse(`{"managedRustDesk":false,"managedRustDesk":true,"devices":${JSON.stringify([HOST])}}`, windows), /appears twice/);
});

test('a click prepares the managed client and starts exactly that program', async t => {
  const [device] = parse(text(HOST));
  const starts = fakeClient(t, 'win32', { file: MANAGED_EXE });
  const asked = [];
  const open = launcher('win32', true, async config => { asked.push(config); return MANAGED_EXE; });
  // Making the launcher, as the app does at startup, prepares nothing.
  assert.deepEqual(asked, []);
  assert.equal(await open(device), 'started');
  assert.deepEqual(asked, [CONFIG]);
  assert.equal(starts.length, 1);
  assert.equal(starts[0][0], MANAGED_EXE);
  assert.deepEqual(starts[0][1], ['--connect', HOST.rustdeskId]);
  assert.equal(starts[0][2].shell, false);
  // Whether an update check is due is the dependency's decision, so each click asks it.
  assert.equal(await open(device), 'started');
  assert.deepEqual(asked, [CONFIG, CONFIG]);
});

test('without a test double, the click calls rustdesk-dependency.cjs with the file path', async t => {
  // The cache entry stands in for the real module, which is never loaded here.
  const id = require.resolve('./rustdesk-dependency.cjs');
  const before = require.cache[id];
  const asked = [];
  require.cache[id] = { id, filename: id, loaded: true, exports: { prepareManagedClient: async (...args) => { asked.push(args); return MANAGED_EXE; } } };
  t.after(() => {
    if (before) require.cache[id] = before;
    else delete require.cache[id];
  });
  const starts = fakeClient(t, 'win32', { file: MANAGED_EXE });
  const [device] = parse(text(HOST));
  assert.equal(await remote.createRemoteLauncher({ managed: true, file: CONFIG }, { platform: 'win32' })(device), 'started');
  assert.deepEqual(asked, [[CONFIG]]);
  assert.equal(starts.length, 1);
});

test('clicks during the preparation are dropped, and a later click works again', async t => {
  const [host, vm] = parse(text(HOST, VM));
  const starts = fakeClient(t, 'win32', { file: MANAGED_EXE });
  const pending = [];
  const open = launcher('win32', true, () => new Promise((resolve, reject) => pending.push({ resolve, reject })));
  const first = open(host);
  assert.equal(await open(host), 'busy');
  assert.equal(await open(vm), 'busy');
  assert.equal(pending.length, 1);
  pending[0].resolve(MANAGED_EXE);
  assert.equal(await first, 'started');
  assert.deepEqual(starts.map(([, args]) => args[1]), [HOST.rustdeskId]);

  // A failure also ends the waiting, and nothing falls back to another program.
  const second = open(vm);
  pending[1].reject(new Error('fake'));
  assert.equal(await second, 'unprepared');
  assert.equal(starts.length, 1);
  const third = open(vm);
  pending[2].resolve(MANAGED_EXE);
  assert.equal(await third, 'started');
  assert.equal(starts[1][1][1], VM.rustdeskId);
});

test('a failed preparation or an unexpected program starts nothing', async t => {
  const [device] = parse(text(HOST));
  for (const other of ['different.exe', 'subfolder\\rustdesk.exe']) {
    const prepare = async () => path.win32.join(path.win32.dirname(MANAGED_EXE), other);
    assert.equal(await launcher('win32', true, prepare)(device), 'untrusted');
  }
  const starts = fakeClient(t, 'win32', { file: MANAGED_EXE });
  assert.equal(await launcher('win32', true, () => { throw new Error('at once'); })(device), 'unprepared');
  for (const program of [undefined, null, '', 7, 'rustdesk.exe', 'Arxcovo-RustDesk\\rustdesk.exe', remote.CLIENTS.win32, 'D:\\Private\\rustdesk.exe', 'D:\\Private\\Arxcovo-RustDesk', 'D:\\Private\\Arxcovo-RustDesk\\..\\rustdesk.exe', 'D:\\Private\\Arxcovo-RustDesk-2\\rustdesk.exe', 'E:\\Private\\Arxcovo-RustDesk\\rustdesk.exe', '\\\\server\\share\\rustdesk.exe', 'D:\\Private\\Arxcovo-RustDesk\\rustdesk.cmd', 'D:\\Private\\Arxcovo-RustDesk\\a.txt:rustdesk.exe', `${MANAGED_EXE} --password x`]) {
    assert.equal(await launcher('win32', true, async () => program)(device), 'untrusted', String(program));
  }
  assert.equal(starts.length, 0);
  t.mock.restoreAll();

  // The program that comes back is checked for links again, and must exist.
  for (const fake of [{ links: [MANAGED_EXE] }, { links: ['D:\\Private\\Arxcovo-RustDesk'] }, { real: 'D:\\elsewhere\\rustdesk.exe' }, { error: 'ENOENT' }]) {
    const none = fakeClient(t, 'win32', { file: MANAGED_EXE, ...fake });
    assert.equal(await launcher('win32', true, async () => MANAGED_EXE)(device), 'untrusted', JSON.stringify(fake));
    assert.equal(none.length, 0);
    t.mock.restoreAll();
  }
});

test('the menu separates hosts from VMs, hides IDs and opens nothing by itself', () => {
  const devices = parse(text(VM, HOST));
  const opened = [];
  const menu = remote.remoteMenuTemplate(devices, (...args) => opened.push(args));
  assert.equal(menu.label, 'Remote desktop');
  assert.deepEqual(menu.submenu.map(section => [section.label, section.submenu.map(item => item.label)]), [
    ['Hosts', ['Office PC']],
    ['Virtual machines', ['Build VM (Linux)']],
  ]);
  assert.deepEqual(opened, []);
  assert.ok(!JSON.stringify(menu).includes('9999999999'));
  assert.ok(menu.submenu.flatMap(section => section.submenu).every(item => item.accelerator === undefined));

  const window = {};
  menu.submenu[1].submenu[0].click({}, window);
  assert.equal(opened.length, 1);
  assert.equal(opened[0][0].id, VM.rustdeskId);
  assert.equal(opened[0][1], window);

  const [, vms] = remote.remoteMenuTemplate(parse(text(HOST)), () => {}).submenu;
  assert.deepEqual(vms.submenu, [{ label: 'None configured', enabled: false }]);
});

test('a viewer and RustDesk can share a device without starting each other', async () => {
  const url = 'wss://screen.example.invalid/guest';
  const devices = parse(text(
    { ...HOST, viewer: { url, viewOnly: false } },
    { kind: 'vm', label: 'Watch', viewer: { url } },
    { kind: 'vm', label: 'Second', viewer: { url: url + '2' } },
  ));
  assert.equal(devices[1].viewer.viewOnly, true);
  assert.equal(Object.hasOwn(devices[1], 'id'), false);
  assert.ok(Object.isFrozen(devices[0].viewer));
  const calls = [];
  const menu = remote.remoteMenuTemplate(devices,
    (d, w) => calls.push(['external', d.id, w]),
    (d, w) => calls.push(['screen', d.viewer, w]));
  assert.deepEqual(calls, []);
  const encoded = JSON.stringify(menu);
  assert.ok(!encoded.includes(url) && !encoded.includes(HOST.rustdeskId));
  const [host, vm] = menu.submenu;
  const choices = host.submenu[0].submenu;
  assert.deepEqual(choices.map(x => x.label), ['Open RustDesk', 'Control screen']);
  const win = {};
  choices[0].click(null, win);
  choices[1].click(null, win);
  vm.submenu[0].click(null, win);
  assert.deepEqual(calls, [
    ['external', HOST.rustdeskId, win],
    ['screen', devices[0].viewer, win],
    ['screen', devices[1].viewer, win],
  ]);
  assert.equal(calls[1][1], devices[0].viewer);
  let tried = false;
  const launch = remote.createRemoteLauncher({ managed: true }, { prepare: () => { tried = true; } });
  assert.equal(await launch(devices[1]), 'failed');
  assert.equal(tried, false);
});

test('nested names, unexpected fields and invalid optional methods cannot hide in a device', () => {
  const url = 'wss://private.example.invalid/path';
  const view = { kind: 'vm', label: 'Private screen', viewer: { url } };
  const good = text(view);
  for (const bad of [
    good.replace('"url":', '"url":"x","u\\u0072l":'),
    good.replace('"viewer":', '"viewer":null,"viewer":'),
    good.replace('"url":', '"viewOnly":false,"viewOnly":true,"url":'),
    good.replace('"kind":', '"kind,label":'),
    text({ ...view, rustdeskId: null }),
    text({ ...view, viewer: null }),
    text({ ...HOST, viewer: { url, password: 'forbidden' } }),
    text({ ...HOST, viewer: { url: 'ws://private.example.invalid/path' } }),
    text(HOST, { ...view, label: HOST.rustdeskId }),
  ]) {
    assert.throws(() => parse(bad), error => {
      assert.match(error.message, /--remote-devices refused/);
      assert.doesNotMatch(error.message, /private\.example|Private screen|forbidden|999999999901/);
      return true;
    });
  }
});
