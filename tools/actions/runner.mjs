// Only the run form takes (and requires) --github-egress.
import { closeSync, openSync } from 'node:fs';
import { userInfo } from 'node:os';
import { isAbsolute } from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  APP_PERMISSIONS, ControllerError, LIMITS, need, parseConfig, routeLabel,
} from './config.mjs';
import { runCycle } from './cycle.mjs';
import { checkPrivateDirectory, checkProgram, openState, readBounded, readPrivateFile } from './files.mjs';
import { createGitHub, loadAppKey } from './github.mjs';
import { startWorker } from './worker.mjs';

const MAX_FILE = 65_536;
// Each of these can load code, change trust, redirect traffic or export TLS secrets.
const REFUSED_ENVIRONMENT = ['NODE_OPTIONS', 'NODE_EXTRA_CA_CERTS', 'NODE_TLS_REJECT_UNAUTHORIZED', 'NODE_USE_ENV_PROXY',
  'NODE_USE_SYSTEM_CA', 'NODE_DEBUG', 'NODE_DEBUG_NATIVE', 'NODE_V8_COVERAGE', 'SSLKEYLOGFILE', 'SSL_CERT_FILE', 'SSL_CERT_DIR'];

export function checkHost({ platform, uid, execArgv, env }) {
  need(platform === 'linux', 'live-mode-needs-linux');
  need(Number.isInteger(uid) && uid > 0, 'refused-as-root');
  need(execArgv.length === 0 && REFUSED_ENVIRONMENT.every(name => env[name] === undefined), 'refused-environment');
}

/** What `run` would enforce. Reads only the config: no key, no network, no state. */
export function describePlan(config) {
  return {
    command: 'plan',
    enabled: config.enabled,
    repositoryId: config.repository.id,
    runnerGroupId: config.runnerGroupId,
    workflowId: config.workflow.id,
    events: config.events,
    runnerSource: config.worker.archiveSha256 ? 'archive' : 'image',
    runsOn: routeLabel(config, '${{ github.run_id }}', '${{ github.run_attempt }}'),
    appPermissions: APP_PERMISSIONS,
    limitMinutes: { ready: LIMITS.ready / 60_000, pickup: LIMITS.pickup / 60_000, job: LIMITS.job / 60_000 },
    steps: ['check policy', 'claim one queued job', 'start one VM', 'check again', 'register one JIT runner',
      'watch the job', 'remove the VM', 'remove the runner'],
  };
}

function readConfig(path) {
  if (process.platform === 'linux') return parseConfig(readPrivateFile(path, process.getuid(), MAX_FILE).toString('utf8'));
  let fd;
  try {
    fd = openSync(path, 'r');
  } catch {
    throw new ControllerError('file-unreadable');
  }
  try {
    return parseConfig(readBounded(fd, MAX_FILE).toString('utf8'));
  } finally {
    closeSync(fd);
  }
}

async function runOnce(path, signal) {
  const uid = process.getuid?.();
  checkHost({ platform: process.platform, uid, execArgv: process.execArgv, env: process.env });
  process.umask(0o077);
  const config = readConfig(path);
  need(config.enabled, 'not-enabled');
  checkPrivateDirectory(config.stateDirectory, uid);
  readPrivateFile(config.worker.serverConfig, uid, MAX_FILE);
  await checkProgram(config.worker.binary, uid, config.worker.sha256);
  const key = loadAppKey(readPrivateFile(config.app.privateKeyPath, uid, MAX_FILE));
  const { binary, serverConfig, archiveSha256 } = config.worker;
  return runCycle({
    config,
    github: createGitHub({ config, key }),
    state: openState(config.stateDirectory),
    launchWorker: () => startWorker({ binary, serverConfig, archiveSha256, home: userInfo().homedir }),
    signal,
  });
}

/** Prints one JSON line of fixed codes and validated ids. Returns the exit status. */
export async function main(argv, { print = console.log, signal = new globalThis.AbortController().signal } = {}) {
  try {
    const [command, flag, path, ...rest] = argv;
    const plan = command === 'plan' && rest.length === 0;
    const live = command === 'run' && rest.length === 1 && rest[0] === '--github-egress';
    need((plan || live) && flag === '--config' && typeof path === 'string' && isAbsolute(path), 'usage');
    if (command === 'plan') {
      print(JSON.stringify(describePlan(readConfig(path))));
      return 0;
    }
    const result = await runOnce(path, signal);
    print(JSON.stringify({ command: 'run', ...result }));
    return ['idle', 'completed'].includes(result.outcome) ? 0 : 1;
  } catch (error) {
    print(JSON.stringify({ error: error instanceof ControllerError ? error.code : 'internal-error' }));
    return 2;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const controller = new globalThis.AbortController();
  for (const name of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(name, () => controller.abort());
  process.exitCode = await main(process.argv.slice(2), { signal: controller.signal });
}
