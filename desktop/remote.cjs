'use strict';
/* global module, TextDecoder */
// Opt-in shortcuts from the native menu to the official RustDesk client
// (ADR 0107) and the isolated built-in VNC window (ADR 0108).
//
//   --remote-devices=<absolute path of the owner's private JSON file>
//
// The file supplies kinds, labels, viewer settings and RustDesk IDs. It may choose the
// managed portable client over the installed one. The program that is started,
// its first argument and its environment never come from the file or the
// renderer. Refusals say what is wrong but
// never repeat a path, a label or an ID.
const childProcess = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { OPEN_FLAGS, readBounded, sameObject, samePath } = require('./assets.cjs');
const { parseViewer } = require('./viewer/main.cjs');

const REMOTE_SWITCH = '--remote-devices';
const MAX_FILE_BYTES = 16 * 1024;
const MAX_DEVICES = 32;
const KINDS = Object.freeze(['host', 'vm']);
// A visible name for a native menu: no controls, bidi marks, `&` mnemonics,
// or leading, trailing or doubled spaces.
const LABEL = /^(?=.{1,40}$)[\p{L}\p{N}._()'-]+(?: [\p{L}\p{N}._()'-]+)*$/u;
const RUSTDESK_ID = /^[1-9][0-9]{5,11}$/;

// Where the official installers put the client. Linux packages also create
// /usr/bin/rustdesk, which is a link to this file.
const CLIENTS = Object.freeze({
  win32: 'C:\\Program Files\\RustDesk\\RustDesk.exe',
  darwin: '/Applications/RustDesk.app/Contents/MacOS/RustDesk',
  linux: '/usr/share/rustdesk/rustdesk',
});

// The managed portable client lives here, beside the owner's file.
const MANAGED_DIR = 'Arxcovo-RustDesk';

class Refusal extends Error {}

function refuse(message) {
  throw new Refusal(`${REMOTE_SWITCH} refused: ${message}`);
}

/** Returns the path given with the switch, or null without one. Throws on any doubt. */
function selectRemoteFile(argv, platform = process.platform) {
  // Chromium has its own --remote-debugging-* switches; leave those alone.
  const args = argv.filter(arg => /^(?:--?|\/)remote-?devices?(?:=|$)/i.test(arg));
  if (args.length === 0) return null;
  if (args.length > 1) refuse('give the switch exactly once');
  const prefix = `${REMOTE_SWITCH}=`;
  if (!args[0].startsWith(prefix)) refuse(`write it as ${prefix}<absolute path>`);
  const raw = args[0].slice(prefix.length);
  // On Windows only a drive path: no share, device path or alternate stream.
  const absolute = platform === 'win32' ? /^[a-z]:[\\/](?![\\/])[^:]*$/i : /^\/(?!\/)/;
  if (!absolute.test(raw) || raw.includes('\0')) refuse('the value is not an absolute path on this computer');
  return raw;
}

function isObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasExactly(value, names) {
  return isObject(value) && Object.keys(value).length === names.length && names.every(name => Object.hasOwn(value, name));
}

/** Each frozen device has a RustDesk ID, a checked viewer, or both. */
function parseRemoteDevices(bytes, { platform = process.platform, arch = process.arch } = {}) {
  let text;
  let parsed;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    parsed = JSON.parse(text);
  } catch {
    // JSON.parse quotes its input in the message.
    refuse('the file is not UTF-8 JSON');
  }
  const members = isObject(parsed) && Object.hasOwn(parsed, 'managedRustDesk') ? ['devices', 'managedRustDesk'] : ['devices'];
  if (!hasExactly(parsed, members) || !Array.isArray(parsed.devices)) refuse('the file must hold one object with a "devices" list and, if wanted, "managedRustDesk"');
  const managed = members.length > 1 && parsed.managedRustDesk;
  if (typeof managed !== 'boolean') refuse('"managedRustDesk" must be true or false');
  if (managed && (platform !== 'win32' || arch !== 'x64')) refuse('"managedRustDesk" is available only on Windows x64');
  if (parsed.devices.length < 1 || parsed.devices.length > MAX_DEVICES) refuse(`list 1 to ${MAX_DEVICES} devices`);

  let expectedNames = members.length;
  const devices = parsed.devices.map((entry, index) => {
    const at = `device ${index + 1}`;
    const rustdesk = isObject(entry) && Object.hasOwn(entry, 'rustdeskId');
    const screen = isObject(entry) && Object.hasOwn(entry, 'viewer');
    const fields = ['kind', 'label'];
    if (rustdesk) fields.push('rustdeskId');
    if (screen) fields.push('viewer');
    if ((!rustdesk && !screen) || !hasExactly(entry, fields)) {
      refuse(`${at} must have exactly "kind", "label" and either "rustdeskId" or "viewer" or both`);
    }
    expectedNames += fields.length;
    if (!KINDS.includes(entry.kind)) refuse(`${at}: "kind" must be "host" or "vm"`);
    if (typeof entry.label !== 'string' || entry.label !== entry.label.normalize('NFC') || !LABEL.test(entry.label)) {
      refuse(`${at}: "label" must be 1 to 40 letters, digits, single spaces or . _ - ( ) '`);
    }
    const device = { kind: entry.kind, label: entry.label };
    if (rustdesk) {
      if (typeof entry.rustdeskId !== 'string' || !RUSTDESK_ID.test(entry.rustdeskId)) refuse(`${at}: "rustdeskId" must be a string of 6 to 12 digits without spaces`);
      device.id = entry.rustdeskId;
    }
    if (screen) {
      try {
        device.viewer = parseViewer(entry.viewer);
      } catch (error) {
        refuse(`${at}: ${error.message}`);
      }
      expectedNames += Object.keys(entry.viewer).length;
    }
    return Object.freeze(device);
  });

  // JSON.parse keeps the last of two equal names in one object. In valid JSON
  // only a name is followed by a colon, so count them in the text.
  const names = [...text.matchAll(/"(?:[^"\\]|\\.)*"(\s*:)?/g)].filter(match => match[1]);
  if (names.length !== expectedNames) refuse('a name appears twice in one object');
  if (new Set(devices.map(device => device.label.normalize('NFKC').toLowerCase())).size !== devices.length) refuse('two devices have the same label');
  const ids = devices.filter(device => device.id).map(device => device.id);
  if (new Set(ids).size !== ids.length) refuse('two devices have the same rustdeskId');
  // The menu shows labels, so a label must not give away an ID.
  for (const device of devices) {
    const digits = device.label.normalize('NFKC').replace(/[^0-9]/g, '');
    if (ids.some(id => digits.includes(id))) refuse('a label contains a rustdeskId');
  }
  return Object.freeze({ devices: Object.freeze(devices), managed });
}

/**
 * Reads the owner's file once, at startup. It must be a private regular file
 * reached without links. Windows access lists are not visible to Node, so
 * there privacy is the owner's task (docs/remote-desktop.md). Test seam:
 * `hooks.beforeOpen()` runs after the file's lstat and before its open.
 */
function loadRemoteDevices(raw, hooks = {}) {
  const file = path.resolve(raw);
  let bytes;
  try {
    const stat = fs.lstatSync(file, { bigint: true });
    if (stat.isSymbolicLink() || !samePath(fs.realpathSync.native(file), file)) refuse('the path goes through a link or is not written in full');
    if (!stat.isFile()) refuse('the path is not a regular file');
    if (hooks.beforeOpen) hooks.beforeOpen();
    const fd = fs.openSync(file, OPEN_FLAGS);
    try {
      const opened = fs.fstatSync(fd, { bigint: true });
      if (!opened.isFile() || !sameObject(opened, stat)) refuse('the file changed while it was opened');
      if (opened.nlink !== 1n) refuse('the file has more than one name (hard link)');
      if (process.platform !== 'win32' && (opened.uid !== BigInt(process.getuid()) || (opened.mode & 0o077n) !== 0n)) {
        refuse('the file must belong to you and be closed to others (chmod 600)');
      }
      bytes = readBounded(fd, MAX_FILE_BYTES);
    } finally {
      fs.closeSync(fd);
    }
  } catch (error) {
    // Filesystem errors contain the path; keep only their code.
    if (error instanceof Refusal) throw error;
    refuse(`the file cannot be read (${error.code ?? 'unknown error'})`);
  }
  if (!bytes) refuse(`the file is larger than ${MAX_FILE_BYTES} bytes`);
  return Object.freeze({ ...parseRemoteDevices(bytes), file });
}

/** The owner's { devices, managed, file }, or null without the switch. Throws on any doubt. */
function selectRemoteDevices(argv) {
  const file = selectRemoteFile(argv);
  return file === null ? null : loadRemoteDevices(file);
}

/** 'ready', 'missing' or 'untrusted' for the client program at this path. */
function checkClient(file, platform) {
  const paths = platform === 'win32' ? path.win32 : path.posix;
  try {
    for (let at = file; ; at = paths.dirname(at)) {
      const stat = fs.lstatSync(at);
      if (stat.isSymbolicLink() || !(at === file ? stat.isFile() : stat.isDirectory())) return 'untrusted';
      // Linux packages install as root. On macOS the owner or an admin drags
      // the app into place, so only write access for everyone is refused.
      if (platform === 'linux' && (stat.uid !== 0 || (stat.mode & 0o022) !== 0)) return 'untrusted';
      if (platform === 'darwin' && (stat.mode & 0o002) !== 0) return 'untrusted';
      if (paths.dirname(at) === at) break;
    }
    const real = fs.realpathSync.native(file);
    const same = platform === 'win32' ? real.toLowerCase() === file.toLowerCase() : real === file;
    return same ? 'ready' : 'untrusted';
  } catch (error) {
    return error.code === 'ENOENT' || error.code === 'ENOTDIR' ? 'missing' : 'untrusted';
  }
}

/** The owner's environment without the settings that steer this app or its tools. */
function clientEnvironment(env) {
  return Object.fromEntries(Object.entries(env).filter(([name]) => !/^(?:ELECTRON_|NODE_|ARX)/i.test(name)));
}

/** Only the exact name installed by the dependency helper. */
function managedProgram(config, program) {
  if (typeof program !== 'string') return null;
  const expected = path.win32.join(path.win32.dirname(config), MANAGED_DIR, 'RustDesk.exe');
  return path.win32.isAbsolute(program) && program.toLowerCase() === expected.toLowerCase() ? program : null;
}

/** Downloads, checks or updates the managed client. Loaded only by a click with "managedRustDesk". */
function prepareManagedClient(config) {
  return require('./rustdesk-dependency.cjs').prepareManagedClient(config);
}

function start(file, id, paths) {
  return new Promise(done => {
    try {
      const child = childProcess.spawn(file, ['--connect', id], {
        cwd: paths.dirname(file),
        env: clientEnvironment(process.env),
        shell: false,
        // The session belongs to RustDesk and outlives this app. Its output,
        // which can name the device, is not read.
        detached: true,
        stdio: 'ignore',
      });
      child.on('error', () => done('failed'));
      child.once('spawn', () => {
        child.unref();
        done('started');
      });
    } catch {
      done('failed');
    }
  });
}

/**
 * Returns the function that starts the client for one of the owner's devices.
 * It resolves with 'started', 'busy', 'unprepared', 'missing', 'untrusted',
 * 'unsupported' or 'failed', and never rejects. 'started' says that the
 * program runs, not that it is connected. While one click is still being
 * handled, another is 'busy': it is dropped, not kept for later.
 */
function createRemoteLauncher({ managed, file: config }, { platform = process.platform, prepare = prepareManagedClient } = {}) {
  const paths = platform === 'win32' ? path.win32 : path.posix;
  let busy = false;

  async function launch(id) {
    let program = Object.hasOwn(CLIENTS, platform) ? CLIENTS[platform] : null;
    if (!program) return 'unsupported';
    if (managed) {
      try {
        program = managedProgram(config, await prepare(config));
      } catch {
        // The reason can contain paths and addresses, so it is not passed on.
        return 'unprepared';
      }
      if (!program) return 'untrusted';
    }
    const state = checkClient(program, platform);
    if (state === 'ready') return start(program, id, paths);
    // "Install it" would be the wrong advice for a client that Arxcovo manages.
    return managed ? 'untrusted' : state;
  }

  return async device => {
    if (typeof device.id !== 'string' || !RUSTDESK_ID.test(device.id)) return 'failed';
    if (busy) return 'busy';
    busy = true;
    try {
      return await launch(device.id);
    } finally {
      busy = false;
    }
  };
}

/** What to tell the owner about a launcher's result, in fixed words; null when it started. */
function describeProblem(result, platform = process.platform) {
  const place = CLIENTS[platform];
  switch (result) {
    case 'started':
      return null;
    case 'busy':
      return { message: 'RustDesk is still being prepared', detail: 'Arxcovo is handling your earlier click. The first use and the daily update check can take a while. This click was not kept.' };
    case 'unprepared':
      return { message: 'RustDesk could not be prepared', detail: 'The download, the update check or the signature check did not succeed, and nothing was started. Check the internet connection and the permissions of the folder with your device file, then try again (docs/remote-desktop.md).' };
    case 'missing':
      return { message: 'RustDesk is not installed', detail: `Install the official RustDesk client for all users at ${place}. On Windows x64 you can instead set "managedRustDesk" to true in your device file.` };
    case 'untrusted':
      return { message: 'RustDesk was not started', detail: 'The RustDesk program is not in its expected place, is reached through a link, or can be changed by other users. Set it up again (docs/remote-desktop.md).' };
    case 'unsupported':
      return { message: 'RustDesk was not started', detail: 'Arxcovo can open RustDesk only on Windows, macOS and Linux.' };
    default:
      return { message: 'RustDesk could not be started', detail: 'The system refused to start the installed program. Open RustDesk yourself to see why, or reinstall it.' };
  }
}

/** Only a menu click can start a client. A choice never falls back to the other client. */
function remoteMenuTemplate(devices, open, screen) {
  const item = device => {
    const rustdesk = (_item, window) => open(device, window);
    const viewer = (_item, window) => screen(device, window);
    if (!device.viewer) return { label: device.label, click: rustdesk };
    const action = device.viewer.viewOnly ? 'View screen' : 'Control screen';
    if (!device.id) return { label: device.label, sublabel: action, click: viewer };
    return { label: device.label, submenu: [
      { label: 'Open RustDesk', click: rustdesk },
      { label: action, click: viewer },
    ] };
  };
  const section = (label, kind) => {
    const items = devices.filter(device => device.kind === kind).map(item);
    return { label, submenu: items.length > 0 ? items : [{ label: 'None configured', enabled: false }] };
  };
  return { label: 'Remote desktop', submenu: [section('Hosts', 'host'), section('Virtual machines', 'vm')] };
}

module.exports = { CLIENTS, MAX_DEVICES, MAX_FILE_BYTES, createRemoteLauncher, describeProblem, loadRemoteDevices, parseRemoteDevices, remoteMenuTemplate, selectRemoteDevices, selectRemoteFile };
