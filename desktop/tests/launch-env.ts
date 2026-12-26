import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { env, platform } from 'node:process';

// Playwright needs string values. Keep the launcher's fixture credentials
// out of the desktop process and ensure Electron runs in its normal mode.
export function electronEnv(): Record<string, string> {
  const launch: Record<string, string> = {};
  for (const [name, value] of Object.entries(env)) {
    if (value !== undefined && name !== 'ELECTRON_RUN_AS_NODE' && !name.startsWith('ARX_LIVE_')) {
      launch[name] = value;
    }
  }
  return launch;
}

/** Starts the app expecting it to refuse; resolves with its exit code and stderr. */
export function launchRefused(args: string[]): Promise<{ code: number | null; stderr: string }> {
  const executable = createRequire(resolve('package.json'))('electron') as string;
  // Playwright's launcher adds the same Linux flag; CI has no SUID sandbox helper.
  const flags = platform === 'linux' ? ['--no-sandbox'] : [];
  return new Promise((done, fail) => {
    const child = spawn(executable, [...flags, ...args], { env: electronEnv(), stdio: ['ignore', 'ignore', 'pipe'], timeout: 20_000 });
    let stderr = '';
    child.stderr.on('data', chunk => { stderr += chunk; });
    child.once('error', fail);
    child.once('close', code => done({ code, stderr }));
  });
}
