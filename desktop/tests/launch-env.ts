import { env } from 'node:process';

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
