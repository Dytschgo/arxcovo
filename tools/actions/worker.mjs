// The fixed pipe protocol with `arxd actions-vm run`.
import { spawn as nodeSpawn } from 'node:child_process';
import { need } from './config.mjs';

const MAX_JIT = 65_536;
const MAX_OUTPUT = 64;

export function checkJitConfig(encoded) {
  need(typeof encoded === 'string' && encoded.length > 0 && encoded.length <= MAX_JIT && encoded.length % 4 === 0
    && /^[A-Za-z0-9+/]+={0,2}$/.test(encoded), 'jit-format');
}

/**
 * Starts the worker and keeps its stdin open; closing stdin is the abort signal. `result` is null
 * until the process has ended. `done` means success with cleanup. `removed` confirms only cleanup.
 */
export function startWorker({ binary, serverConfig, archiveSha256, home, spawn = nodeSpawn }) {
  const args = ['actions-vm', 'run', '--config', serverConfig];
  if (archiveSha256 !== undefined) {
    need(typeof archiveSha256 === 'string' && /^[0-9a-f]{64}$/.test(archiveSha256), 'config-archive');
    args.push('--archive-sha256', archiveSha256);
  }
  args.push('--github-egress');
  const child = spawn(binary, args, {
    shell: false,
    windowsHide: true,
    cwd: '/',
    // Its own session: a terminal Ctrl-C reaches only the controller, which then closes stdin.
    detached: true,
    env: { PATH: '/usr/bin:/bin', LANG: 'C.UTF-8', HOME: home },
    stdio: ['pipe', 'pipe', 'ignore'],
  });
  let pending = '';
  let violated = false;
  let provided = false;
  const lines = [];
  const ready = Promise.withResolvers();
  const exit = Promise.withResolvers();
  const worker = { ready: ready.promise, exit: exit.promise, isReady: false, result: null, provide, close, kill };

  function close() {
    child.stdin?.end();
  }
  function kill() {
    child.kill('SIGKILL');
    // A process that survives this must not keep the controller running past its limits.
    child.unref();
    child.stdin?.destroy();
    child.stdout?.destroy();
  }
  function provide(encoded) {
    checkJitConfig(encoded);
    need(!violated && !provided && !worker.result && lines.length === 1 && worker.isReady
      && !child.stdin.destroyed && !child.stdin.writableEnded, 'worker-failed');
    provided = true;
    child.stdin.write(`${encoded}\n`);
  }
  function finish(result) {
    worker.result ??= result;
    exit.resolve();
  }
  function accept(line) {
    const allowed = { '': ['ready', 'removed', 'failed'], ready: ['done', 'removed', 'failed'] }[lines.join()] ?? [];
    if (!allowed.includes(line)) return false;
    lines.push(line);
    if (line === 'ready') {
      worker.isReady = true;
      ready.resolve();
    }
    return true;
  }
  child.stdin?.on('error', () => {}); // The worker may end first; its exit says what happened.
  child.stdout?.on('data', chunk => {
    if (violated) return;
    pending += chunk.toString('latin1');
    for (let end = pending.indexOf('\n'); end >= 0 && !violated; end = pending.indexOf('\n')) {
      violated = !accept(pending.slice(0, end));
      pending = pending.slice(end + 1);
    }
    if (violated || pending.length > MAX_OUTPUT) {
      violated = true;
      pending = '';
      close();
    }
  });
  child.on('error', () => {
    // Without a process id nothing was started, so there is nothing to clean up.
    if (child.pid === undefined) finish({ clean: true, completed: false, started: false });
  });
  child.on('close', (code, signal) => {
    const exact = !violated && pending === '' && signal === null;
    const completed = exact && provided && lines.at(-1) === 'done' && code === 0;
    const removed = exact && lines.at(-1) === 'removed' && code === 1;
    finish({ clean: completed || removed, completed, started: true });
  });
  return worker;
}
