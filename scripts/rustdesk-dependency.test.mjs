import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { test } from 'node:test';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dependency from '../desktop/rustdesk-dependency.cjs';

const SystemRoot = 'C:\\Windows';
const file = 'D:\\Private files & settings\\devices.json';

test('managed RustDesk uses a single literal config argument and no inherited shell settings', () => {
  const { command, args, client, options } = dependency.setupCommand(file, {
    SystemRoot, PATH: '.', PSModulePath: '.', NODE_OPTIONS: 'wrong', ARX_PRIVATE: 'wrong',
  });
  assert.equal(command, 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe');
  assert.deepEqual(args.slice(0, 4), ['-NoLogo', '-NoProfile', '-NonInteractive', '-File']);
  assert.match(args[4], /\\tools\\setup-rustdesk\.ps1$/);
  assert.deepEqual(args.slice(5), ['-DevicesFile', file]);
  assert.equal(client, 'D:\\Private files & settings\\Arxcovo-RustDesk\\RustDesk.exe');
  assert.equal(options.windowsHide, true);
  assert.equal(options.shell, false);
  assert.ok(options.timeout > 0 && options.timeout < 120000);
  assert.equal(options.env.PSModulePath, path.win32.join(options.cwd, 'Modules'));
  assert.equal(options.env.PATH, 'C:\\Windows\\System32');
  assert.equal(options.env.NODE_OPTIONS, undefined);
  assert.equal(options.env.ARX_PRIVATE, undefined);
});

test('the updater declines shares, relative paths, alternate streams and arguments in a filename', () => {
  for (const input of ['devices.json', 'via/file', '\\\\share\\x', 'E:\\p\\..\\a', 'D:\\p:file', 'D:\\p"\n-x', 'D:\\p\0q']) {
    assert.throws(() => dependency.setupCommand(input, { SystemRoot }), {
      message: 'RustDesk setup could not verify the Windows client.',
    });
  }
  assert.throws(() => dependency.setupCommand(file, { SystemRoot: '.' }));
});

test('portable install, update, bad assets, cached verification, downgrade and offline fallback', {
  skip: process.platform !== 'win32' && process.platform !== 'linux',
}, () => {
  const script = fileURLToPath(new URL('./test-rustdesk.ps1', import.meta.url));
  const executable = process.platform === 'win32'
    ? path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe') : 'pwsh';
  const out = execFileSync(executable, ['-NoLogo', '-NoProfile', '-NonInteractive', '-File', script], {
    cwd: path.dirname(script), encoding: 'utf8', timeout: 60_000, windowsHide: true,
    // Exclude modules contributed by a different PowerShell version, as the desktop does.
    env: process.platform === 'win32' ? dependency.setupCommand(file, process.env).options.env : process.env,
  });
  assert.match(out, /portable dependency cases passed/);
});
