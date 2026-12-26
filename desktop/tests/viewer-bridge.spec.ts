import { _electron as electron, expect, test } from '@playwright/test';
import { createHash } from 'node:crypto';
import { realpathSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { resolve } from 'node:path';
import type { Duplex } from 'node:stream';
import { electronEnv } from './launch-env';

// Exercise the shipped page and Chromium's actual WebSocket and permission checks.
// This loopback-only fixture answers one RFB 3.8 greeting and paints four pixels.
test('a native menu click reaches only the selected bridge and draws its screen', async () => {
  const sockets = new Set<Duplex>();
  const requests: string[] = [];
  const server = createServer((_req, res) => res.writeHead(404).end());
  server.on('connection', socket => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    socket.on('error', () => socket.destroy());
  });
  server.on('upgrade', (req, socket) => {
    requests.push(req.url ?? '');
    const key = req.headers['sec-websocket-key'];
    if (!key || req.url !== '/fixture' || requests.length !== 1) {
      socket.destroy();
      return;
    }
    const accept = createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
    socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + '\r\n\r\n');
    const frame = (bytes: number[]) => socket.write(Buffer.from([0x82, bytes.length, ...bytes]));
    const version = Buffer.from('RFB 003.008\n');
    frame([...version]);
    let greeting = Buffer.alloc(0);
    const readVersion = (part: Buffer) => {
      greeting = Buffer.concat([greeting, part]);
      if (greeting.length < 6 + version.length) return;
      socket.off('data', readVersion);
      if (greeting[0] !== 0x82 || greeting[1] !== 0x80 + version.length ||
        !version.every((b, i) => (greeting[i + 6] ^ greeting[2 + i % 4]) === b)) {
        socket.destroy();
        return;
      }
      // Deterministic server messages, in order. No authentication or real device.
      frame([1, 1]);
      frame([0, 0, 0, 0]);
      frame([0, 2, 0, 2, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0, 0, 0, 0, 1, 65]);
      frame([0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 2, 0, 0, 0, 0, ...Array(4).fill([32, 160, 224, 255]).flat()]);
    };
    socket.on('data', readVersion);
  });
  await new Promise<void>((done, fail) => {
    server.once('error', fail);
    server.listen(0, '127.0.0.1', done);
  });
  try {
    const endpoint = 'ws://127.0.0.1:' + (server.address() as AddressInfo).port + '/fixture';
    const path = test.info().outputPath('devices.json');
    writeFileSync(path, JSON.stringify({
      devices: [{ kind: 'vm', label: 'Build VM', rustdeskId: '999999999902', viewer: { url: endpoint } }],
    }), { mode: 0o600 });
    const app = await electron.launch({
      args: ['--user-data-dir=' + test.info().outputPath('profile'), resolve('desktop/main.cjs'), '--remote-devices=' + realpathSync.native(path)],
      env: electronEnv(),
    });
    try {
      const dashboard = await app.firstWindow();
      await expect(dashboard.getByLabel('Password')).toBeVisible();
      expect(requests).toEqual([]);
      const next = app.waitForEvent('window');
      await app.evaluate(({ BrowserWindow, Menu }) => {
        let items = Menu.getApplicationMenu()?.items;
        for (const label of ['Remote desktop', 'Virtual machines', 'Build VM']) {
          items = items?.find(item => item.label === label)?.submenu?.items;
        }
        const view = items?.find(item => item.label === 'View screen');
        if (!view) throw new Error('Viewer missing from device menu');
        view.click(undefined, BrowserWindow.getAllWindows()[0], undefined);
      });
      const screen = await next;
      await expect(screen.getByText('Connected', { exact: true })).toBeVisible();
      await expect(screen.getByText('View only', { exact: true })).toBeVisible();
      const canvas = screen.getByRole('img', { name: 'Remote screen, view only' });
      await expect.poll(() => canvas.evaluate((element: HTMLCanvasElement) =>
        Array.from(element.getContext('2d')!.getImageData(1, 1, 1, 1).data))).toEqual([32, 160, 224, 255]);
      expect(requests).toEqual(['/fixture']);
      expect(await dashboard.content()).not.toContain(endpoint);
      await screen.close();
    } finally {
      await app.close().catch(() => {});
    }
  } finally {
    for (const socket of sockets) socket.destroy();
    await new Promise<void>(done => server.close(() => done()));
  }
});
