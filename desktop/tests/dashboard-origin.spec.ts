import { _electron as electron, expect, test, type ElectronApplication } from '@playwright/test';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { env, platform } from 'node:process';
import { startDashboard, startStranger, startUntrusted } from './dashboard-fixture';

// The desktop shell pointed at one dashboard with --dashboard-origin, in real
// Electron against loopback fixtures. sandbox.spec.ts covers the shell without
// a selection.

const MAIN = resolve('desktop/main.cjs');
const launchEnv = Object.fromEntries(Object.entries(env).filter((entry): entry is [string, string] => entry[0] !== 'ELECTRON_RUN_AS_NODE' && entry[1] !== undefined));

// No owner profile or persistent data leaks into these tests.
const privateProfile = () => `--user-data-dir=${test.info().outputPath('profile')}`;
const launch = (origin: string, ...args: string[]) => electron.launch({
  args: [privateProfile(), MAIN, `--dashboard-origin=${origin}`, ...args], env: launchEnv,
});

/** Starts the app expecting it to refuse; resolves with its exit code and stderr. */
function launchRefused(args: string[]): Promise<{ code: number | null; stderr: string }> {
  const executable = createRequire(resolve('package.json'))('electron') as string;
  // Playwright's launcher adds the same Linux flag; CI has no SUID sandbox helper.
  const flags = platform === 'linux' ? ['--no-sandbox'] : [];
  return new Promise((done, fail) => {
    const child = spawn(executable, [...flags, privateProfile(), MAIN, ...args], { env: launchEnv, stdio: ['ignore', 'ignore', 'pipe'], timeout: 20_000 });
    let stderr = '';
    child.stderr.on('data', chunk => { stderr += chunk; });
    child.once('error', fail);
    child.once('close', code => done({ code, stderr }));
  });
}

/** Replaces the native error dialog; `answer` presses "Try again" on the oldest one. */
async function captureDialogs(app: ElectronApplication) {
  await app.evaluate(({ dialog }) => {
    const seen: { message: string; detail?: string; buttons?: string[] }[] = [];
    const waiting: ((result: { response: number; checkboxChecked: boolean }) => void)[] = [];
    Object.assign(globalThis, { arxDialogs: { seen, waiting } });
    dialog.showMessageBox = ((_window: unknown, options: (typeof seen)[number]) => {
      seen.push({ message: options.message, detail: options.detail, buttons: options.buttons });
      return new Promise(done => waiting.push(done));
    }) as typeof dialog.showMessageBox;
  });
  type Captured = { arxDialogs: { seen: { message: string; detail: string; buttons: string[] }[]; waiting: ((result: { response: number }) => void)[] } };
  return {
    seen: () => app.evaluate(() => (globalThis as unknown as Captured).arxDialogs.seen),
    answer: () => app.evaluate(() => (globalThis as unknown as Captured).arxDialogs.waiting.shift()?.({ response: 0 })),
  };
}

// The two names arxd's plain listener answers to: foreground and installed.
for (const hostname of ['localhost', '127.0.0.1'] as const) {
  test(`the owner signs in, sees hosts and signs out on http://${hostname}`, async () => {
    const dashboard = await startDashboard(hostname);
    const app = await launch(dashboard.origin);
    try {
      const page = await app.firstWindow();
      await expect(page.getByLabel('Password')).toBeVisible();
      expect(new URL(page.url()).origin).toBe(dashboard.origin);
      await expect(page.getByRole('note', { name: 'Demo data' })).toHaveCount(0);

      await page.getByLabel('Password').fill('not-the-password');
      await page.getByRole('button', { name: 'Sign in' }).click();
      await expect(page.getByRole('alert')).toHaveText('Invalid username or password.');
      expect(dashboard.sessions.size).toBe(0);

      await page.getByLabel('Password').fill(dashboard.password);
      await page.getByRole('button', { name: 'Sign in' }).click();
      await expect(page.getByRole('navigation', { name: 'Main' })).toBeVisible();
      await expect(page.getByText('1 of 1 hosts online')).toBeVisible();
      expect(dashboard.sessions.size).toBe(1);

      // The cookie sits only in this window's in-memory session. Its value is never read here.
      const custody = await app.evaluate(async ({ BrowserWindow, session }) => {
        const [window] = BrowserWindow.getAllWindows();
        const own = window.webContents.session;
        const cookies = await own.cookies.get({});
        const preferences = (window.webContents as typeof window.webContents & {
          getLastWebPreferences(): Electron.WebPreferences;
        }).getLastWebPreferences();
        return {
          title: window.getTitle(),
          cookies: cookies.map(({ name, secure, httpOnly, sameSite, session: transient }) => ({ name, secure, httpOnly, sameSite, transient })),
          persistent: own.isPersistent(),
          storagePath: own.storagePath,
          elsewhere: (await session.defaultSession.cookies.get({})).length,
          sandbox: preferences?.sandbox, contextIsolation: preferences?.contextIsolation, nodeIntegration: preferences?.nodeIntegration, preload: preferences?.preload || null,
        };
      });
      expect(custody).toEqual({
        title: `Arxcovo (${dashboard.origin})`,
        cookies: [{ name: '__Host-arx_session', secure: true, httpOnly: true, sameSite: 'strict', transient: true }],
        persistent: false, storagePath: null, elsewhere: 0,
        sandbox: true, contextIsolation: true, nodeIntegration: false, preload: null,
      });
      expect(await page.evaluate(() => typeof (globalThis as { require?: unknown }).require)).toBe('undefined');

      // The session survives a reload, and its WebSocket reaches the same origin.
      await page.reload();
      await expect(page.getByText('1 of 1 hosts online')).toBeVisible();
      expect(await page.evaluate(() => new Promise(done => {
        const socket = new WebSocket(`ws://${window.location.host}/api/v1/streams/probe`);
        socket.onopen = () => done('open');
        socket.onerror = () => done('blocked');
      }))).toBe('open');

      await page.getByRole('button', { name: 'Sign out' }).click();
      await expect(page.getByRole('status')).toHaveText('You are signed out.');
      expect(dashboard.sessions.size).toBe(0);
      expect(await app.evaluate(async ({ BrowserWindow }) => (await BrowserWindow.getAllWindows()[0].webContents.session.cookies.get({})).length)).toBe(0);
      expect(dashboard.strangers).toEqual([]);
    } finally {
      await app.close();
      await dashboard.close();
    }
  });
}

test('the selected page cannot reach, open or become any other origin', async () => {
  const dashboard = await startDashboard('localhost');
  const stranger = await startStranger();
  // Positive control: the stranger does answer, so silence below is the shell's doing.
  await fetch(`http://127.0.0.1:${stranger.port}/control`);
  expect(stranger.hits.splice(0)).toEqual(['GET /control']);
  dashboard.leaveTo = `http://127.0.0.1:${stranger.port}/redirected`;

  const app = await launch(dashboard.origin);
  try {
    const page = await app.firstWindow();
    await expect(page.getByLabel('Password')).toBeVisible();
    // This page has no CSP, so only the shell's own boundary is under test.
    const bare = `${dashboard.origin}/bare.html`;
    const response = await page.goto(bare);
    expect(response?.headers()['content-security-policy']).toBeUndefined();

    // Another port, another port by the same name, and the same port by another name.
    const others = [`127.0.0.1:${stranger.port}`, `localhost:${stranger.port}`, `127.0.0.1:${dashboard.port}`];
    const attempts = await page.evaluate(async authorities => {
      const image = (src: string) => new Promise<string>(done => {
        const element = new Image();
        element.onload = () => done('loaded');
        element.onerror = () => done('blocked');
        element.src = src;
      });
      const load = (url: string) => fetch(url, { mode: 'no-cors' }).then(() => 'loaded', () => 'blocked');
      const socket = (url: string) => new Promise<string>(done => {
        const ws = new WebSocket(url);
        ws.onopen = () => done('loaded');
        ws.onerror = () => done('blocked');
      });
      const results: Record<string, string> = {};
      for (const authority of authorities) {
        const frame = document.createElement('iframe');
        frame.src = `http://${authority}/frame`;
        document.body.append(frame);
        navigator.sendBeacon(`http://${authority}/beacon`, 'x');
        results[`fetch ${authority}`] = await load(`http://${authority}/fetch`);
        results[`image ${authority}`] = await image(`http://${authority}/image.png`);
        results[`socket ${authority}`] = await socket(`ws://${authority}/socket`);
      }
      results['redirected fetch'] = await load('/leave');
      // Controls: the same calls work on this origin, and console frames use blob images.
      const png = await new Promise<Blob | null>(done => document.createElement('canvas').toBlob(done));
      results['own fetch'] = await load('/index.html');
      results['own blob image'] = await image(URL.createObjectURL(png as Blob));
      return results;
    }, others);
    expect(attempts).toEqual({
      ...Object.fromEntries(others.flatMap(other => ['fetch', 'image', 'socket'].map(kind => [`${kind} ${other}`, 'blocked']))),
      'redirected fetch': 'blocked',
      'own fetch': 'loaded',
      'own blob image': 'loaded',
    });

    // Main-frame navigation by script, form and server redirect is refused in the main process.
    const away = `http://127.0.0.1:${stranger.port}/away`;
    for (const [event, script] of [
      ['will-navigate', `window.location.href = '${away}'`],
      ['will-navigate', `{ const form = document.createElement('form'); form.method = 'post'; form.action = '${away}'; document.body.append(form); form.submit(); }`],
      ['will-redirect', "window.location.href = '/leave'"],
    ] as const) {
      const prevented = await app.evaluate(({ BrowserWindow }, [name, source]) => {
        const contents = BrowserWindow.getAllWindows()[0].webContents;
        return new Promise<boolean>((done, fail) => {
          contents.once(name as 'will-navigate', details => done(details.defaultPrevented));
          void contents.executeJavaScript(source).catch(fail);
        });
      }, [event, script] as const);
      expect(prevented, script).toBe(true);
      expect(page.url()).toBe(bare);
    }

    // No popups, permissions or downloads, even for the selected origin itself.
    expect(await page.evaluate(() => window.open('/index.html'))).toBeNull();
    expect(await app.evaluate(({ BrowserWindow }) => BrowserWindow.getAllWindows().length)).toBe(1);
    expect(await page.evaluate(() => new Promise(done => navigator.geolocation.getCurrentPosition(() => done('granted'), error => done(error.code))))).toBe(1);
    expect(await app.evaluate(({ BrowserWindow }) => {
      const contents = BrowserWindow.getAllWindows()[0].webContents;
      return new Promise<boolean>((done, fail) => {
        contents.session.once('will-download', event => done(event.defaultPrevented));
        void contents.executeJavaScript("window.location.href = '/file.bin'").catch(fail);
      });
    })).toBe(true);

    expect(page.url()).toBe(bare);
    expect(stranger.hits).toEqual([]);
    expect(dashboard.strangers).toEqual([]);
  } finally {
    await app.close();
    await stranger.close();
    await dashboard.close();
  }
});

test('an unreachable dashboard offers only the same origin again', async () => {
  let dashboard = await startDashboard('localhost');
  const { origin, port } = dashboard;
  const app = await launch(origin);
  try {
    const page = await app.firstWindow();
    await expect(page.getByLabel('Password')).toBeVisible();
    const dialogs = await captureDialogs(app);
    // A different application on the other loopback family must never take
    // over the session when arxd becomes unavailable.
    const other = await startStranger(port, '::1');
    try {
      await fetch(`http://[::1]:${port}/control`);
      expect(other.hits.splice(0)).toEqual(['GET /control']);
      await dashboard.close();
      await app.evaluate(({ BrowserWindow }) => BrowserWindow.getAllWindows()[0].webContents.reload());
      await expect.poll(async () => other.hits.length || (await dialogs.seen()).length, { timeout: 20_000 }).toBeGreaterThan(0);
      expect(other.hits).toEqual([]);
    } finally {
      await other.close();
    }
    const [shown] = await dialogs.seen();
    expect(shown.message).toBe(`Cannot open the dashboard at ${origin}`);
    expect(shown.detail).toContain('ERR_CONNECTION_');
    expect(shown.buttons).toEqual(['Try again', 'Quit']);

    dashboard = await startDashboard('localhost', port);
    await dialogs.answer();
    await expect(page.getByLabel('Password')).toBeVisible();
    expect(new URL(page.url()).origin).toBe(origin);
    expect(await dialogs.seen()).toHaveLength(1);
  } finally {
    await app.close();
    await dashboard.close();
  }
});

test('an IPv6 foreground dashboard uses only its selected loopback socket', async () => {
  const dashboard = await startDashboard('localhost', 0, '::1');
  const other = await startStranger(dashboard.port);
  const app = await launch(dashboard.origin, '--dashboard-loopback=ipv6');
  try {
    const page = await app.firstWindow();
    await page.getByLabel('Password').fill(dashboard.password);
    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(page.getByRole('navigation', { name: 'Main' })).toBeVisible();
    expect(other.hits).toEqual([]);
    expect(dashboard.sessions.size).toBe(1);
  } finally {
    await app.close();
    await other.close();
    await dashboard.close();
  }
});

test('an HTTPS dashboard with an untrusted certificate is never loaded', async () => {
  const untrusted = await startUntrusted();
  const app = await launch(untrusted.origin);
  try {
    const dialogs = await captureDialogs(app);
    untrusted.release();
    await expect.poll(dialogs.seen, { timeout: 20_000 }).toHaveLength(1);
    expect((await dialogs.seen())[0].detail).toContain('ERR_CERT_AUTHORITY_INVALID');
    expect(untrusted.hits).toEqual([]);
  } finally {
    await app.close();
    await untrusted.close();
  }
});

test('an unacceptable selection stops the app before any request', async () => {
  test.setTimeout(60_000); // three separate app starts
  const stranger = await startStranger();
  const valid = `--dashboard-origin=http://localhost:${stranger.port}`;
  try {
    for (const [args, reason] of [
      [[`--dashboard-origin=http://owner:hunter2@localhost:${stranger.port}`], 'write only scheme://host[:port]'],
      [[valid, valid], 'exactly once'],
      [[valid, '--ignore-certificate-errors'], 'cannot be combined with --ignore-certificate-errors'],
    ] as const) {
      const { code, stderr } = await launchRefused([...args]);
      expect(code, stderr).toBe(1);
      expect(stderr).toContain('Arxcovo cannot start: --dashboard-origin');
      expect(stderr).toContain(reason);
      expect(stderr).not.toContain('hunter2');
    }
    expect(stranger.hits).toEqual([]);
  } finally {
    await stranger.close();
  }
});
