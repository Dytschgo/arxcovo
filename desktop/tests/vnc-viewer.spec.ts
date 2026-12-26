import { _electron as electron, expect, test, type ElectronApplication, type Page } from '@playwright/test';
import { cpSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { electronEnv } from './launch-env';

// The built viewer with the real noVNC in real Electron. The only stand-in is
// the page's WebSocket: a script in a copy of the built page replaces it with
// a small VNC server in memory. Nothing listens and nothing is contacted, so
// this does not show that a real bridge, TLS or a proxy works.
// Needs ui/dist and desktop/viewer/dist.

const MAIN = resolve('desktop/main.cjs');
const BUILT = resolve('desktop/viewer/dist');
const ADDRESS = 'wss://vnc.example.invalid:8443/screens/fixture';
const LABEL = 'Office PC';
const PASSWORD = 'fx-pass1';
const WIDTH = 320;
const HEIGHT = 200;
const COLOUR = [32, 160, 224, 255];

type Scenario = { security?: 1 | 2; refuse?: boolean; unreachable?: boolean };
type Fixture = {
  sockets: { url: string; readyState: number; end(code: number): void }[];
  keys: [keysym: number, down: number][];
  pointers: [buttons: number, x: number, y: number][];
  responses: number[][];
  unknown: number[];
  clipboard: number;
};
type WithFixture = { fixture: Fixture };

// RFB 3.8 (RFC 6143), only as far as noVNC needs it here.
const SERVER = String.raw`
(() => {
  const text = value => Array.from(value, char => char.charCodeAt(0));
  const u16 = value => [value >> 8 & 255, value & 255];
  const u32 = value => [...u16(value >>> 16), ...u16(value & 65535)];
  const at16 = (list, index) => list[index] * 256 + list[index + 1];
  const at32 = (list, index) => at16(list, index) * 65536 + at16(list, index + 2);
  const fixture = window.fixture = { sockets: [], keys: [], pointers: [], responses: [], unknown: [], clipboard: 0 };

  class FakeSocket {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;
    binaryType = 'blob';
    protocol = '';
    readyState = 0;
    onopen = null;
    onmessage = null;
    onerror = null;
    onclose = null;
    #input = [];
    #step = 'version';
    #painted = false;

    constructor(url) {
      this.url = url;
      fixture.sockets.push(this);
      setTimeout(() => {
        if (this.readyState !== 0) return;
        if (SCENARIO.unreachable) {
          this.onerror({});
          this.end(1006);
          return;
        }
        this.readyState = 1;
        this.onopen({});
        this.#reply(text('RFB 003.008\n'));
      });
    }

    send(data) {
      this.#input.push(...data);
      while (this.readyState === 1 && this.#next());
    }

    close() {
      if (this.readyState < 2) this.end(1000);
    }

    end(code) {
      this.readyState = 3;
      setTimeout(() => this.onclose({ code, reason: '' }));
    }

    #reply(bytes) {
      setTimeout(() => {
        if (this.readyState === 1) this.onmessage({ data: new Uint8Array(bytes).buffer });
      });
    }

    #take(length) {
      return this.#input.length < length ? null : this.#input.splice(0, length);
    }

    #result() {
      if (SCENARIO.refuse) {
        const reason = text('server-reason-marker');
        this.#reply([...u32(1), ...u32(reason.length), ...reason]);
        this.#step = 'refused';
      } else {
        this.#reply(u32(0));
        this.#step = 'client-init';
      }
      return true;
    }

    /** Handles one message; false when more bytes are needed. */
    #next() {
      if (this.#step === 'version') {
        if (!this.#take(12)) return false;
        this.#reply([1, SCENARIO.security]);
        this.#step = 'security';
        return true;
      }
      if (this.#step === 'security') {
        if (!this.#take(1)) return false;
        if (SCENARIO.security === 1) return this.#result();
        this.#reply(Array.from({ length: 16 }, (_, index) => index));
        this.#step = 'response';
        return true;
      }
      if (this.#step === 'response') {
        const response = this.#take(16);
        if (!response) return false;
        fixture.responses.push(response);
        return this.#result();
      }
      if (this.#step === 'client-init') {
        if (!this.#take(1)) return false;
        const name = text('server-name-marker');
        const format = [32, 24, 0, 1, ...u16(255), ...u16(255), ...u16(255), 0, 8, 16, 0, 0, 0];
        this.#reply([...u16(WIDTH), ...u16(HEIGHT), ...format, ...u32(name.length), ...name]);
        this.#step = 'messages';
        return true;
      }
      return this.#step === 'messages' && this.#message();
    }

    #message() {
      const [type] = this.#input;
      if (type === undefined) return false;
      if (type === 0) return this.#take(20) !== null;
      if (type === 2) return this.#input.length >= 4 && this.#take(4 + 4 * at16(this.#input, 2)) !== null;
      if (type === 3) {
        if (!this.#take(10)) return false;
        if (!this.#painted) this.#paint();
        return true;
      }
      if (type === 4) {
        const key = this.#take(8);
        if (key) fixture.keys.push([at32(key, 4), key[1]]);
        return key !== null;
      }
      if (type === 5) {
        const pointer = this.#take(6);
        if (pointer) fixture.pointers.push([pointer[1], at16(pointer, 2), at16(pointer, 4)]);
        return pointer !== null;
      }
      if (type === 6) fixture.clipboard += 1;
      else fixture.unknown.push(type);
      this.#input.length = 0;
      return false;
    }

    /** The whole screen once, as one raw rectangle, after some clipboard text that must go nowhere. */
    #paint() {
      this.#painted = true;
      const clipboard = text('server-clipboard-marker');
      this.#reply([3, 0, 0, 0, ...u32(clipboard.length), ...clipboard]);
      const pixels = Array.from({ length: WIDTH * HEIGHT }, () => COLOUR).flat();
      this.#reply([0, 0, ...u16(1), ...u16(0), ...u16(0), ...u16(WIDTH), ...u16(HEIGHT), ...u32(0), ...pixels]);
    }
  }
  window.WebSocket = FakeSocket;
})();
`;

/** A copy of the built page that loads the stand-in server before its own script. */
function pageWith(scenario: Scenario): string {
  const dist = test.info().outputPath('viewer');
  cpSync(BUILT, dist, { recursive: true });
  const values = { SCENARIO: { security: 1, ...scenario }, WIDTH, HEIGHT, COLOUR };
  const constants = Object.entries(values).map(([name, value]) => `const ${name} = ${JSON.stringify(value)};`).join('\n');
  writeFileSync(join(dist, 'fixture.js'), `${constants}\n${SERVER}`);
  const index = join(dist, 'index.html');
  const html = readFileSync(index, 'utf8');
  expect(html).toContain('<head>');
  writeFileSync(index, html.replace('<head>', '<head><script src="./fixture.js"></script>'));
  return realpathSync.native(dist);
}

type Running = { app: ElectronApplication; main: Page; output: () => string };

async function withApp(run: (running: Running) => Promise<void>) {
  const app = await electron.launch({
    args: [`--user-data-dir=${test.info().outputPath('profile')}`, MAIN],
    // Chromium then writes page messages to the output, unless they are stopped.
    env: { ...electronEnv(), ELECTRON_ENABLE_LOGGING: '1' },
  });
  let output = '';
  for (const stream of [app.process().stdout, app.process().stderr]) stream?.on('data', chunk => { output += chunk; });
  try {
    const main = await app.firstWindow();
    await run({ app, main, output: () => output });
  } finally {
    await app.close().catch(() => {});
  }
}

/** Opens a viewer the way the menu does: from the main process, for the first window. */
async function openViewer(app: ElectronApplication, dist: string, viewOnly?: boolean): Promise<Page> {
  const opened = app.waitForEvent('window');
  await app.evaluate(async ({ BrowserWindow }, options) => {
    const { createRequire } = globalThis.process.getBuiltinModule('node:module');
    const viewer = createRequire(options.main)('./viewer/main.cjs');
    const raw = options.viewOnly === undefined ? { url: options.url } : { url: options.url, viewOnly: options.viewOnly };
    await viewer.openViewer({ parent: BrowserWindow.getAllWindows()[0], label: options.label, viewer: viewer.parseViewer(raw) }, { dist: options.dist });
  }, { main: MAIN, dist, url: ADDRESS, label: LABEL, viewOnly });
  return opened;
}

const status = (page: Page) => page.getByRole('status');
const seen = (page: Page) => page.evaluate(() => {
  const { sockets, keys, pointers, responses, unknown, clipboard } = (window as unknown as WithFixture).fixture;
  return { sockets: sockets.map(({ url, readyState }) => ({ url, readyState })), keys, pointers, responses, unknown, clipboard };
});
const middlePixel = (page: Page) => page.locator('#screen canvas').evaluate((canvas: HTMLCanvasElement) =>
  canvas.width > 0 ? [...canvas.getContext('2d')!.getImageData(canvas.width / 2, canvas.height / 2, 1, 1).data] : []);

test('a watched screen is drawn, sends no input and stays closed after Disconnect', async () => {
  await withApp(async ({ app }) => {
    const page = await openViewer(app, pageWith({}));
    await expect(status(page)).toHaveText('Connected');
    await expect(page.getByRole('heading', { name: LABEL })).toBeVisible();
    await expect(page.getByText('View only', { exact: true })).toBeVisible();
    await expect(page.getByText('Keyboard and mouse on')).toBeHidden();
    await expect(page.getByRole('button', { name: 'Send Ctrl+Alt+Del' })).toBeHidden();
    const canvas = page.getByRole('img', { name: 'Remote screen, view only' });
    await expect(canvas).toBeVisible();
    await expect.poll(() => middlePixel(page)).toEqual(COLOUR);

    // Scaled to the window, or one to one.
    const fit = page.getByRole('button', { name: 'Fit to window' });
    await expect(fit).toHaveAttribute('aria-pressed', 'true');
    await expect.poll(async () => (await canvas.boundingBox())!.width).toBeGreaterThan(WIDTH);
    await fit.click();
    await expect(fit).toHaveAttribute('aria-pressed', 'false');
    await expect.poll(async () => Math.round((await canvas.boundingBox())!.width)).toBe(WIDTH);

    await canvas.click();
    await page.keyboard.press('a');
    await page.mouse.wheel(0, 200);
    const watched = await seen(page);
    expect(watched).toMatchObject({ keys: [], pointers: [], unknown: [], clipboard: 0, responses: [] });
    expect(watched.sockets).toEqual([{ url: ADDRESS, readyState: 1 }]);

    await page.getByRole('button', { name: 'Disconnect' }).click();
    await expect(page.getByRole('heading', { name: 'Disconnected' })).toBeFocused();
    await expect(status(page)).toHaveText('Not connected');
    await page.waitForTimeout(1_000);
    expect((await seen(page)).sockets).toEqual([{ url: ADDRESS, readyState: 3 }]);

    // Only the owner's click connects again.
    await page.getByRole('button', { name: 'Connect again' }).click();
    await expect(status(page)).toHaveText('Connected');
    expect((await seen(page)).sockets).toHaveLength(2);
  });
});

test('the viewer has no privileges, shares nothing and keeps its address to itself', async () => {
  await withApp(async ({ app, main, output }) => {
    const page = await openViewer(app, pageWith({}));
    await expect(status(page)).toHaveText('Connected');

    const facts = await app.evaluate(({ BrowserWindow, session }, label) => {
      const window = BrowserWindow.getAllWindows().find(candidate => candidate.getTitle().startsWith(label))!;
      const contents = window.webContents as Electron.WebContents & { getLastWebPreferences(): Electron.WebPreferences };
      const { preload, sandbox, contextIsolation, nodeIntegration, webviewTag, webSecurity } = contents.getLastWebPreferences();
      return {
        title: window.getTitle(),
        visible: window.isVisible(),
        preferences: { preload: preload || null, sandbox, contextIsolation, nodeIntegration, webviewTag, webSecurity },
        persistent: contents.session.isPersistent(),
        storage: contents.session.getStoragePath(),
        shared: contents.session === session.defaultSession,
      };
    }, LABEL);
    expect(facts).toEqual({
      title: `${LABEL} (remote screen)`,
      visible: true,
      preferences: { preload: null, sandbox: true, contextIsolation: true, nodeIntegration: false, webviewTag: false, webSecurity: true },
      persistent: false,
      storage: null,
      shared: false,
    });

    const probe = await page.evaluate(async () => {
      const page = await fetch('index.html');
      const again = await fetch('connection.json');
      return {
        csp: page.headers.get('content-security-policy'),
        again: again.status,
        elsewhere: await fetch('https://example.invalid/').then(() => 'loaded', () => 'blocked'),
        clipboard: await navigator.clipboard.readText().then(() => 'read', () => 'blocked'),
        popup: window.open('https://example.invalid/'),
        node: typeof (globalThis as { require?: unknown }).require,
      };
    });
    expect(probe).toEqual({ csp: expect.stringContaining(`connect-src 'self' ${ADDRESS};`), again: 410, elsewhere: 'blocked', clipboard: 'blocked', popup: null, node: 'undefined' });
    expect(probe.csp).not.toContain('unsafe');

    // It cannot leave its page, and the app's own page cannot get to it.
    const prevented = await app.evaluate(({ BrowserWindow }, label) => {
      const { webContents } = BrowserWindow.getAllWindows().find(candidate => candidate.getTitle().startsWith(label))!;
      return new Promise<boolean>((done, fail) => {
        // The viewer cancels the first frame event. Electron then omits
        // will-navigate, including for the main frame.
        webContents.once('will-frame-navigate', event => done(event.isMainFrame && event.defaultPrevented));
        void webContents.executeJavaScript("window.location.href = 'https://example.invalid/'").catch(fail);
      });
    }, LABEL);
    expect(prevented).toBe(true);
    expect(page.url()).toBe('app://arxcovo-viewer/index.html');
    expect(await main.evaluate(() => fetch('app://arxcovo-viewer/connection.json').then(() => 'loaded', () => 'blocked'))).toBe('blocked');

    // A page message, such as Chromium's about a failed WebSocket, is not written out.
    await page.evaluate(() => console.error('viewer-console-marker'));
    await page.waitForTimeout(500);
    const places = [page.url(), await page.title(), await page.content(), await main.content(), output()];
    for (const place of places) {
      for (const secret of ['vnc.example.invalid', 'viewer-console-marker', 'server-name-marker', 'server-clipboard-marker']) expect(place).not.toContain(secret);
    }
    expect(output()).not.toContain(LABEL);
  });
});

test('control signs in with a password, sends input and can always give the keyboard back', async () => {
  await withApp(async ({ app, output }) => {
    const page = await openViewer(app, pageWith({ security: 2 }), false);
    await expect(status(page)).toHaveText('Sign-in needed');
    const password = page.getByLabel('VNC password');
    await expect(password).toBeFocused();
    await expect(password).toHaveAttribute('type', 'password');
    await expect(page.getByLabel('User name')).toBeHidden();
    expect((await seen(page)).responses).toEqual([]);
    await password.fill(PASSWORD);
    await password.press('Enter');

    await expect(status(page)).toHaveText('Connected');
    await expect(page.locator('#password')).toHaveValue('');
    const { responses } = await seen(page);
    expect(responses).toHaveLength(1);
    expect(responses[0]).not.toEqual(Array.from({ length: 16 }, (_, index) => index));
    expect(await page.content()).not.toContain(PASSWORD);
    expect(output()).not.toContain(PASSWORD);

    // Connected means in control here, and the window says where keys go.
    const canvas = page.getByRole('application', { name: /^Remote screen\./ });
    await expect(page.getByText('Keyboard and mouse on')).toBeVisible();
    await expect(page.getByText('View only', { exact: true })).toBeHidden();
    await expect(canvas).toBeFocused();
    await expect(page.getByText('Keyboard: remote. Ctrl+Alt+G releases it')).toBeVisible();
    await page.keyboard.press('a');
    await page.keyboard.press('Tab');
    await expect.poll(async () => (await seen(page)).keys).toEqual([[0x61, 1], [0x61, 0], [0xff09, 1], [0xff09, 0]]);
    await expect(canvas).toBeFocused();
    await expect.poll(() => middlePixel(page)).toEqual(COLOUR);
    await canvas.click();
    await expect.poll(async () => (await seen(page)).pointers.map(([buttons]) => buttons)).toEqual(expect.arrayContaining([1, 0]));

    // The way out: the remote side sees both keys go up again, but no G.
    const typed = (await seen(page)).keys.length;
    await page.keyboard.down('Control');
    await page.keyboard.down('Alt');
    await page.keyboard.press('g');
    await page.keyboard.up('Alt');
    await page.keyboard.up('Control');
    await expect(page.getByRole('button', { name: 'Fit to window' })).toBeFocused();
    await expect(page.getByText('Keyboard: this window')).toBeVisible();
    const { keys } = await seen(page);
    const chord = keys.slice(typed);
    // noVNC sends another keysym for Alt on macOS, so only the pairs count.
    const pressed = chord.filter(([, down]) => down === 1).map(([keysym]) => keysym);
    const released = chord.filter(([, down]) => down === 0).map(([keysym]) => keysym);
    expect(pressed).toHaveLength(2);
    expect(pressed).toContain(0xffe3);
    expect(released.sort()).toEqual([...pressed].sort());
    await page.keyboard.press('b');
    expect((await seen(page)).keys).toEqual(keys);

    // The button sends all three keys and gives the keyboard back to the remote side.
    await page.getByRole('button', { name: 'Send Ctrl+Alt+Del' }).click();
    await expect(canvas).toBeFocused();
    await expect.poll(async () => (await seen(page)).keys.slice(keys.length)).toEqual([[0xffe3, 1], [0xffe9, 1], [0xffff, 1], [0xffff, 0], [0xffe9, 0], [0xffe3, 0]]);
    expect(await seen(page)).toMatchObject({ unknown: [], clipboard: 0 });
  });
});

test('a refused sign-in is explained without the server\'s own text', async () => {
  await withApp(async ({ app }) => {
    const page = await openViewer(app, pageWith({ security: 2, refuse: true }));
    await page.getByLabel('VNC password').fill(PASSWORD);
    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(page.getByRole('heading', { name: 'Sign-in refused' })).toBeVisible();
    expect(await page.content()).not.toContain('server-reason-marker');
    // The next attempt asks again: the password was not kept.
    await page.getByRole('button', { name: 'Connect again' }).click();
    await expect(page.getByLabel('VNC password')).toHaveValue('');
    await page.getByRole('button', { name: 'Cancel' }).click();
    await expect(page.getByRole('heading', { name: 'Disconnected' })).toBeVisible();
  });
});

test('a server that does not answer is reported, and nothing is retried', async () => {
  await withApp(async ({ app }) => {
    const page = await openViewer(app, pageWith({ unreachable: true }));
    await expect(page.getByRole('heading', { name: 'Could not connect' })).toBeVisible();
    await expect(page.getByText('This computer must also trust its certificate.')).toBeVisible();
    await page.waitForTimeout(1_000);
    expect((await seen(page)).sockets).toHaveLength(1);
  });
});

test('a lost connection is reported, and the viewer closes with the app\'s window', async () => {
  await withApp(async ({ app }) => {
    const page = await openViewer(app, pageWith({}));
    await expect(status(page)).toHaveText('Connected');
    await page.evaluate(() => (window as unknown as WithFixture).fixture.sockets[0].end(1006));
    await expect(page.getByRole('heading', { name: 'The connection ended' })).toBeVisible();
    await page.waitForTimeout(1_000);
    expect((await seen(page)).sockets).toHaveLength(1);

    const closed = app.waitForEvent('close');
    // The app quits during this call, so its answer may never come.
    void app.evaluate(({ BrowserWindow }) => {
      setImmediate(() => BrowserWindow.getAllWindows().find(window => !window.getTitle().endsWith('(remote screen)'))?.close());
    }).catch(() => {});
    await closed;
  });
});
