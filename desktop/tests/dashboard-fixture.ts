import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import https from 'node:https';
import net, { type AddressInfo, type Socket } from 'node:net';
import type { Duplex } from 'node:stream';
import { resolve } from 'node:path';
import { loadAssetTable } from '../assets.cjs';

// Loopback stand-ins for the desktop shell tests. The dashboard fixture serves
// the production ui/dist and the parts of docs/dashboard-api.md the shell
// journey needs: exact Host and Origin checks, the __Host- session cookie, the
// CSRF token and revocation. It is not arxd; ui/tests/live covers the daemon.

const COOKIE = '__Host-arx_session';
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'";
const HOST = {
  id: 'f'.repeat(64), name: 'fixture-host', os: 'linux', osVersion: 'Fixture OS 1', arch: 'x86_64',
  cpu: { model: 'Fixture CPU', cores: 8, usedPercent: null },
  memory: { totalBytes: 17179869184, usedBytes: null },
  disk: { totalBytes: 4398046511104, freeBytes: 2858730232217, capBytes: null },
  tools: [], reachability: 'online', reachabilityReason: null,
  lastSeenAt: '2026-12-26T12:00:00Z', mode: 'always_on', agentRights: 'standard',
};

/** `close` drops keep-alive and upgraded sockets on the selected loopback address. */
async function listen(server: net.Server, port = 0, address: '127.0.0.1' | '::1' = '127.0.0.1'): Promise<{ port: number; close: () => Promise<void> }> {
  const sockets = new Set<Socket>();
  server.on('connection', (socket: Socket) => {
    sockets.add(socket);
    socket.on('error', () => socket.destroy());
    socket.on('close', () => sockets.delete(socket));
  });
  await new Promise<void>((done, fail) => {
    server.once('error', fail);
    server.listen(port, address, done);
  });
  return {
    port: (server.address() as AddressInfo).port,
    close: () => new Promise<void>(done => {
      server.close(() => done());
      for (const socket of sockets) socket.destroy();
    }),
  };
}

function acceptWebSocket(request: IncomingMessage, socket: Duplex): void {
  const accept = createHash('sha1').update(`${request.headers['sec-websocket-key']}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
  socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
}

export interface Dashboard {
  origin: string;
  port: number;
  /** Random per run; never an owner secret. */
  password: string;
  /** Live server-side sessions. */
  sessions: Map<string, string>;
  /** `METHOD path` of every request that named this authority. */
  requests: string[];
  /** Host headers of requests that named any other authority. */
  strangers: string[];
  /** Omit to simulate a server from before the read-only status endpoint. */
  simpleVms?: () => unknown;
  /** Where `/leave` redirects. */
  leaveTo: string;
  close: () => Promise<void>;
}

/** `hostname` is the name arxd would answer to: `localhost` in the foreground, the literal address when installed. */
export async function startDashboard(hostname: 'localhost' | '127.0.0.1', port = 0, address: '127.0.0.1' | '::1' = '127.0.0.1'): Promise<Dashboard> {
  const assets = loadAssetTable(resolve('ui/dist'));
  const dashboard: Dashboard = { origin: '', port: 0, password: randomBytes(16).toString('hex'), sessions: new Map(), requests: [], strangers: [], leaveTo: '', close: async () => undefined };
  const { sessions } = dashboard;

  function answer(response: ServerResponse, status: number, body: string | Buffer, type: string, headers: Record<string, string> = {}): void {
    response.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', ...headers });
    response.end(body);
  }
  const json = (response: ServerResponse, status: number, value: unknown, headers = {}) => answer(response, status, JSON.stringify(value), 'application/json', headers);
  const refuse = (response: ServerResponse, status: number, code: string, message: string) => json(response, status, { error: { code, message } });
  const sessionBody = (csrfToken: string) => ({ user: { name: 'owner' }, csrfToken, expiresAt: '2099-01-01T00:00:00Z' });
  const cookieOf = (request: IncomingMessage) => new RegExp(`(?:^|; )${COOKIE}=([0-9a-f]+)`).exec(request.headers.cookie ?? '')?.[1] ?? '';

  async function api(request: IncomingMessage, response: ServerResponse, path: string): Promise<void> {
    const id = cookieOf(request);
    const csrf = sessions.get(id);
    if (request.method !== 'GET' && request.headers.origin !== dashboard.origin) return refuse(response, 403, 'forbidden', 'Origin refused.');
    if (path === '/api/v1/session' && request.method === 'POST') {
      let body = '';
      for await (const chunk of request) body += chunk;
      const { username, password } = JSON.parse(body) as { username?: string; password?: string };
      if (username !== 'owner' || password !== dashboard.password) return refuse(response, 401, 'unauthorized', 'Invalid username or password.');
      const fresh = randomBytes(32).toString('hex');
      const token = randomBytes(32).toString('hex');
      sessions.set(fresh, token);
      return json(response, 200, sessionBody(token), { 'Set-Cookie': `${COOKIE}=${fresh}; Path=/; Secure; HttpOnly; SameSite=Strict` });
    }
    if (!csrf) return refuse(response, 401, 'unauthorized', 'Sign in.');
    if (path === '/api/v1/session' && request.method === 'DELETE') {
      if (request.headers['x-arx-csrf'] !== csrf) return refuse(response, 403, 'forbidden', 'Token refused.');
      sessions.delete(id);
      response.writeHead(204, { 'Set-Cookie': `${COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0` });
      response.end();
      return;
    }
    if (request.method === 'GET' && path === '/api/v1/session') return json(response, 200, sessionBody(csrf));
    if (request.method === 'GET' && path === '/api/v1/hosts') return json(response, 200, { hosts: [HOST] });
    if (request.method === 'GET' && path === '/api/v1/simple-vms' && dashboard.simpleVms) return json(response, 200, dashboard.simpleVms());
    if (request.method === 'GET' && path === '/api/v1/vms') return json(response, 200, { vms: [] });
    return refuse(response, 404, 'not_found', 'Not found.');
  }

  function known(request: IncomingMessage): boolean {
    if (`http://${request.headers.host}` !== dashboard.origin) {
      dashboard.strangers.push(request.headers.host ?? '');
      return false;
    }
    dashboard.requests.push(`${request.method} ${request.url}`);
    return true;
  }

  const server = http.createServer((request, response) => {
    if (!known(request)) return refuse(response, 403, 'forbidden', 'Host refused.');
    const path = (request.url ?? '/').split('?')[0];
    if (path.startsWith('/api/')) return void api(request, response, path).catch(() => refuse(response, 400, 'invalid_request', 'Bad request.'));
    // No CSP here, so only the shell itself can stop what this page tries.
    if (path === '/bare.html') return answer(response, 200, '<!doctype html><title>bare</title><p>bare</p>', 'text/html; charset=utf-8');
    if (path === '/leave') return answer(response, 302, '', 'text/plain', { Location: dashboard.leaveTo });
    if (path === '/file.bin') return answer(response, 200, 'file', 'application/octet-stream', { 'Content-Disposition': 'attachment; filename="file.bin"' });
    const asset = assets.get(path);
    if (!asset) return refuse(response, 404, 'not_found', 'Not found.');
    return answer(response, 200, asset.body, asset.type, asset.type.startsWith('text/html') ? { 'Content-Security-Policy': CSP } : {});
  });
  server.on('upgrade', (request, socket) => {
    if (known(request) && request.headers.origin === dashboard.origin && sessions.has(cookieOf(request))) acceptWebSocket(request, socket);
    else socket.destroy();
  });

  const listening = await listen(server, port, address);
  dashboard.port = listening.port;
  dashboard.origin = `http://${hostname}:${listening.port}`;
  dashboard.close = listening.close;
  return dashboard;
}

/** A server the shell was not pointed at. It welcomes everyone, so an empty `hits` means the shell held back. */
export async function startStranger(port = 0, address: '127.0.0.1' | '::1' = '127.0.0.1'): Promise<{ port: number; hits: string[]; close: () => Promise<void> }> {
  const hits: string[] = [];
  const server = http.createServer((request, response) => {
    hits.push(`${request.method} ${request.url}`);
    response.writeHead(200, { 'Access-Control-Allow-Origin': '*', 'Content-Type': 'text/html' });
    response.end('<title>stranger</title>');
  });
  server.on('upgrade', (request, socket) => {
    hits.push(`UPGRADE ${request.url}`);
    acceptWebSocket(request, socket);
  });
  return { hits, ...(await listen(server, port, address)) };
}

function der(tag: number, ...parts: Buffer[]): Buffer {
  const body = Buffer.concat(parts);
  const length = body.length < 0x80 ? [body.length] : body.length < 0x100 ? [0x81, body.length] : [0x82, body.length >> 8, body.length & 0xff];
  return Buffer.concat([Buffer.from([tag, ...length]), body]);
}

/** A throwaway P-256 certificate for `localhost`, valid today and signed by nobody the system trusts. */
export function selfSigned(): { cert: string; key: string } {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const day = 24 * 60 * 60 * 1000;
  const time = (offset: number) => der(0x17, Buffer.from(`${new Date(Date.now() + offset).toISOString().slice(2, 19).replace(/[-:T]/g, '')}Z`));
  const algorithm = der(0x30, der(0x06, Buffer.from('2a8648ce3d040302', 'hex'))); // ecdsa-with-SHA256
  const name = der(0x30, der(0x31, der(0x30, der(0x06, Buffer.from('550403', 'hex')), der(0x0c, Buffer.from('localhost')))));
  const altName = der(0x30, der(0x06, Buffer.from('551d11', 'hex')), der(0x04, der(0x30, der(0x82, Buffer.from('localhost')))));
  const body = der(
    0x30,
    der(0xa0, der(0x02, Buffer.from([2]))), // v3
    der(0x02, Buffer.concat([Buffer.from([1]), randomBytes(8)])),
    algorithm,
    name,
    der(0x30, time(-day), time(day)),
    name,
    publicKey.export({ type: 'spki', format: 'der' }),
    der(0xa3, der(0x30, altName)),
  );
  const certificate = der(0x30, body, algorithm, der(0x03, Buffer.from([0]), sign('sha256', body, privateKey)));
  const lines = certificate.toString('base64').match(/.{1,64}/g) ?? [];
  return {
    cert: `-----BEGIN CERTIFICATE-----\n${lines.join('\n')}\n-----END CERTIFICATE-----\n`,
    key: privateKey.export({ type: 'pkcs8', format: 'pem' }) as string,
  };
}

/**
 * An HTTPS dashboard address whose certificate is not trusted. Connections
 * wait until `release()`, so a test can prepare for the failure first.
 */
export async function startUntrusted(): Promise<{ origin: string; hits: string[]; release: () => void; close: () => Promise<void> }> {
  const hits: string[] = [];
  const secure = https.createServer(selfSigned(), (request, response) => {
    hits.push(`${request.method} ${request.url}`);
    response.end('<title>untrusted</title>');
  });
  let held: Socket[] | null = [];
  const front = net.createServer(socket => {
    if (held) held.push(socket);
    else secure.emit('connection', socket);
  });
  const { port, close } = await listen(front);
  return {
    origin: `https://localhost:${port}`,
    hits,
    release: () => {
      const waiting = held ?? [];
      held = null;
      for (const socket of waiting) secure.emit('connection', socket);
    },
    close,
  };
}
