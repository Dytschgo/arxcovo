import { _electron as electron, expect, test, type ElectronApplication } from '@playwright/test';
import { mkdirSync, realpathSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { platform } from 'node:process';
import { startDashboard } from './dashboard-fixture';
import { electronEnv, launchRefused } from './launch-env';

// The native Remote desktop menu in real Electron. The client's path checks,
// its start and the error dialog are replaced in the main process before the
// first click, so no RustDesk is needed, started or contacted.

const MAIN = resolve('desktop/main.cjs');
const { CLIENTS } = createRequire(MAIN)('./remote.cjs') as { CLIENTS: Record<string, string> };
const HOST = { kind: 'host', label: 'Office PC', rustdeskId: '999999999901' };
const VM = { kind: 'vm', label: 'Build VM', rustdeskId: '999999999902' };

function deviceFile(content: unknown): string {
  const file = test.info().outputPath('owner-devices.json');
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, JSON.stringify(content), { mode: 0o600 });
  return realpathSync.native(file);
}

type Fake = { installed: boolean; starts: { file: string; args: string[]; shell: unknown }[]; dialogs: { message: string; detail: string }[] };

/** Must run before any click: from here on this app cannot start a process through spawn. */
async function fakeClient(app: ElectronApplication, file: string) {
  await app.evaluate(({ dialog }, client) => {
    const childProcess = globalThis.process.getBuiltinModule('node:child_process');
    const fs = globalThis.process.getBuiltinModule('node:fs');
    const { EventEmitter } = globalThis.process.getBuiltinModule('node:events');
    const fake: Fake = { installed: true, starts: [], dialogs: [] };
    const spawn = (program: string, args: string[], options: { shell?: unknown }) => {
      fake.starts.push({ file: program, args, shell: options.shell });
      const child = Object.assign(new EventEmitter(), { unref() {} });
      setImmediate(() => child.emit('spawn'));
      return child;
    };
    Object.assign(childProcess, { spawn });
    const { lstatSync } = fs;
    const native = fs.realpathSync.native;
    Object.assign(fs, {
      lstatSync: (at: string, options?: object) => {
        // The client's own path and its parent directories.
        if (!client.startsWith(at)) return lstatSync(at, options);
        if (!fake.installed) throw Object.assign(new Error('fake'), { code: 'ENOENT' });
        return { isSymbolicLink: () => false, isFile: () => at === client, isDirectory: () => at !== client, uid: 0, mode: 0o755 };
      },
    });
    Object.assign(fs.realpathSync, { native: (at: string) => at === client ? client : native(at) });
    dialog.showMessageBox = ((...args: unknown[]) => {
      const { message, detail } = args.at(-1) as Fake['dialogs'][number];
      fake.dialogs.push({ message, detail });
      return Promise.resolve({ response: 0, checkboxChecked: false });
    }) as typeof dialog.showMessageBox;
    if (childProcess.spawn as unknown !== spawn) throw new Error('spawn is not replaced');
    Object.assign(globalThis, { arxFake: fake });
  }, file);
  type Holder = { arxFake: Fake };
  return {
    seen: () => app.evaluate(() => (globalThis as unknown as Holder).arxFake),
    uninstall: () => app.evaluate(() => { (globalThis as unknown as Holder).arxFake.installed = false; }),
    /** Runs a menu item's own handler, as a click on it does. */
    click: (section: string, label: string) => app.evaluate(({ BrowserWindow, Menu }, [sectionLabel, itemLabel]) => {
      if (!(globalThis as unknown as Holder).arxFake) throw new Error('the client is not replaced');
      const find = (menu: Electron.Menu | null | undefined, wanted: string) => menu?.items.find(item => item.label === wanted);
      const item = find(find(find(Menu.getApplicationMenu(), 'Remote desktop')?.submenu, sectionLabel)?.submenu, itemLabel);
      if (!item) throw new Error('no such menu item');
      item.click(undefined, BrowserWindow.getAllWindows()[0], undefined);
    }, [section, label] as const),
  };
}

test('the native menu opens a chosen host or VM, and the page learns nothing of it', async () => {
  const client = CLIENTS[platform];
  expect(client).toBeTruthy();
  const file = deviceFile({ devices: [HOST, VM] });
  const dashboard = await startDashboard('localhost');
  try {
    const app = await electron.launch({
      args: [`--user-data-dir=${test.info().outputPath('profile')}`, MAIN, `--dashboard-origin=${dashboard.origin}`, `--remote-devices=${file}`],
      env: electronEnv(),
    });
    let output = '';
    for (const stream of [app.process().stdout, app.process().stderr]) stream?.on('data', chunk => { output += chunk; });
    try {
      const fake = await fakeClient(app, client);
      const page = await app.firstWindow();
      await expect(page.getByLabel('Password')).toBeVisible();

      const menu = await app.evaluate(({ Menu }) => Menu.getApplicationMenu()?.items.map(item => ({
        label: item.label,
        sections: item.label === 'Remote desktop'
          ? item.submenu?.items.map(section => ({ label: section.label, items: section.submenu?.items.map(({ label, enabled }) => ({ label, enabled })) }))
          : undefined,
      })) ?? []);
      // Electron's default menu stays, and the devices come after it.
      expect(menu.length).toBeGreaterThan(1);
      expect(menu.filter(item => item.label === 'Remote desktop')).toHaveLength(1);
      expect(menu.at(-1)).toEqual({ label: 'Remote desktop', sections: [
        { label: 'Hosts', items: [{ label: HOST.label, enabled: true }] },
        { label: 'Virtual machines', items: [{ label: VM.label, enabled: true }] },
      ] });
      // Nothing connects by itself.
      expect((await fake.seen()).starts).toEqual([]);

      await fake.click('Hosts', HOST.label);
      await expect.poll(async () => (await fake.seen()).starts).toEqual([{ file: client, args: ['--connect', HOST.rustdeskId], shell: false }]);
      await fake.click('Virtual machines', VM.label);
      await expect.poll(async () => (await fake.seen()).starts.length).toBe(2);
      expect((await fake.seen()).starts[1].args).toEqual(['--connect', VM.rustdeskId]);
      expect((await fake.seen()).dialogs).toEqual([]);

      await fake.uninstall();
      await fake.click('Hosts', HOST.label);
      await expect.poll(async () => (await fake.seen()).dialogs.map(shown => shown.message)).toEqual(['RustDesk is not installed']);
      expect((await fake.seen()).dialogs[0].detail).not.toContain(HOST.rustdeskId);
      expect((await fake.seen()).starts).toHaveLength(2);

      // The page has no bridge, and neither it, the dashboard nor the output has any of the data.
      const preferences = await app.evaluate(({ BrowserWindow }) => {
        const contents = BrowserWindow.getAllWindows()[0].webContents as Electron.WebContents & { getLastWebPreferences(): Electron.WebPreferences };
        const { preload, sandbox, contextIsolation, nodeIntegration } = contents.getLastWebPreferences();
        return { preload: preload || null, sandbox, contextIsolation, nodeIntegration };
      });
      expect(preferences).toEqual({ preload: null, sandbox: true, contextIsolation: true, nodeIntegration: false });
      expect(await page.evaluate(() => typeof (globalThis as { require?: unknown }).require)).toBe('undefined');
      const places = [await page.content(), await page.title(), page.url(), dashboard.requests.join('\n'), output];
      for (const secret of [HOST.label, HOST.rustdeskId, VM.label, VM.rustdeskId, 'owner-devices']) {
        for (const place of places) expect(place).not.toContain(secret);
      }
      expect(dashboard.strangers).toEqual([]);
    } finally {
      await app.close();
    }
  } finally {
    await dashboard.close();
  }
});

test('an unacceptable device file stops the app without repeating its content', async () => {
  const file = deviceFile({ devices: [{ ...HOST, program: 'other' }] });
  const { code, stderr } = await launchRefused([`--user-data-dir=${join(test.info().outputDir, 'profile')}`, MAIN, `--remote-devices=${file}`]);
  expect(code, stderr).toBe(1);
  expect(stderr).toContain('Arxcovo cannot start: --remote-devices refused: device 1 must have exactly');
  for (const secret of [HOST.label, HOST.rustdeskId, 'owner-devices']) expect(stderr).not.toContain(secret);
});
