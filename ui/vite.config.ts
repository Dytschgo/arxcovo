import { execFileSync } from 'node:child_process';
import { realpathSync } from 'node:fs';
import { dirname, isAbsolute, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, type Plugin } from 'vite';
import { readHealthSnapshot } from './healthSnapshotSource.ts';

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

const SNAPSHOT_MODULE = 'virtual:arx-health-snapshot';
const RESOLVED_SNAPSHOT_MODULE = `\0${SNAPSHOT_MODULE}`;

/**
 * Serves `virtual:arx-health-snapshot` (baselineText, experimentsText) from
 * ui/healthSnapshotSource.ts, which refuses redirected paths, links and
 * oversized files before reading. A refused source fails the build or the
 * test run. Any other import of a file under metrics/ (a `?raw` import, say)
 * is an error, so the validated path is the only way in.
 */
export function healthSnapshot(repo: string = REPO): Plugin {
  const metrics = resolve(repo, 'metrics');
  // Both spellings of the checkout: as given, and with links above it resolved (as Vite reports importers).
  const roots = [metrics];
  try {
    roots.push(resolve(realpathSync.native(repo), 'metrics'));
  } catch {
    // An unresolvable checkout fails in readHealthSnapshot with a clear message.
  }
  const insideMetrics = (id: string) => {
    const path = id.split('?')[0];
    if (path.startsWith('\0') || !isAbsolute(path)) return false;
    return roots.some(dir => {
      const rel = relative(dir, path);
      return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
    });
  };
  return {
    name: 'arx-health-snapshot',
    enforce: 'pre',
    resolveId(source, importer) {
      if (source === SNAPSHOT_MODULE) return RESOLVED_SNAPSHOT_MODULE;
      // Checked on the specifier as written, before Vite follows any link.
      const path = source.split('?')[0];
      const target = isAbsolute(path) ? path : importer && path.startsWith('.') ? resolve(dirname(importer.split('?')[0]), path) : null;
      if (target && insideMetrics(target)) return this.error(`${source} is under metrics/; read the scoreboard only through ${SNAPSHOT_MODULE}`);
      return null;
    },
    load(id) {
      if (id === RESOLVED_SNAPSHOT_MODULE) {
        let snapshot: { baseline: string; experiments: string };
        try {
          snapshot = readHealthSnapshot(repo);
        } catch (error) {
          return this.error(`Health snapshot refused: ${error instanceof Error ? error.message : String(error)}`);
        }
        return `export const baselineText = ${JSON.stringify(snapshot.baseline)};\nexport const experimentsText = ${JSON.stringify(snapshot.experiments)};\n`;
      }
      if (insideMetrics(id)) return this.error(`${id} is under metrics/; read the scoreboard only through ${SNAPSHOT_MODULE}`);
      return null;
    },
  };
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
  plugins: [healthSnapshot(), standinGuard()],
}));
