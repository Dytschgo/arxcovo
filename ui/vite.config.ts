import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { defineConfig, type Plugin } from 'vite';

const REPO = fileURLToPath(new URL('..', import.meta.url));
const SNAPSHOT_FILES = ['metrics/baseline.json', 'metrics/experiments.jsonl'];

/**
 * The commit the Health page's metrics/ snapshot is read from, for the page
 * to show. A build without Git (or outside a checkout) records null, and
 * uncommitted changes to the snapshot files are flagged, so the page never
 * claims a commit its numbers did not come from.
 */
export function healthRevision(): { commit: string | null; dirty: boolean } {
  const git = (...args: string[]) => execFileSync('git', args, { cwd: REPO, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 10_000 }).trim();
  try {
    const commit = git('rev-parse', 'HEAD');
    if (!/^[0-9a-f]{40}$/.test(commit)) return { commit: null, dirty: false };
    return { commit, dirty: git('status', '--porcelain', '--', ...SNAPSHOT_FILES) !== '' };
  } catch {
    return { commit: null, dirty: false };
  }
}

// The stand-in adapter and its fixtures exist only for the dev server and
// Vitest. `vite build` sets __ARX_STANDIN__ to false in every mode and for
// every NODE_ENV, so the branch that imports them is compiled out; the guard
// below fails the build if fixture code reaches the bundle anyway.
const FORBIDDEN_MODULES = [/\/src\/api\/standin\.ts$/, /\/src\/api\/fixtures\.ts$/];
const FORBIDDEN_TEXT = ['arx-standin-fixture-v1', 'arxcovo-demo'];

export function standinGuard(): Plugin {
  return {
    name: 'arx-standin-guard',
    apply: 'build',
    generateBundle(_options, bundle) {
      for (const [file, output] of Object.entries(bundle)) {
        if (output.type !== 'chunk') continue;
        const modules = Object.keys(output.modules).map(id => id.replace(/\\/g, '/'));
        const module = modules.find(id => FORBIDDEN_MODULES.some(re => re.test(id)));
        if (module) this.error(`stand-in module ${module} reached the production bundle (${file})`);
        const text = FORBIDDEN_TEXT.find(t => output.code.includes(t));
        if (text) this.error(`stand-in data "${text}" reached the production bundle (${file})`);
      }
    },
  };
}

export default defineConfig(({ command }) => ({
  base: './',
  define: { __ARX_STANDIN__: JSON.stringify(command === 'serve'), __ARX_HEALTH_REVISION__: JSON.stringify(healthRevision()) },
  plugins: [standinGuard()],
}));
