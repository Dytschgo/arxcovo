// Build step for the Health page: reads the two repo-tracked scoreboard files,
// validates them with the page's own parser (ui/src/app/health.ts: schema
// version 1, exactly the 17 Phase 1 metrics, field types, UTF-8 byte limits)
// and writes ui/src/generated/health-snapshot.json, the only scoreboard data
// the page imports. Nothing under metrics/ is ever imported by the UI
// (ui/metrics-imports.test.mjs); a file that fails validation fails the build.
//
// The output is gitignored and regenerated before every dev, build, lint and
// test run (package.json scripts, ui/vitest.global-setup.mjs): it is a pure
// function of reviewed files, and metrics/experiments.jsonl gains a row from
// most ratchet PRs, so a committed copy would conflict on nearly every merge.
//
// Usage: node ui/scripts/health-snapshot.mjs
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TextDecoder } from 'node:util';
import { BASELINE_MAX_BYTES, EXPERIMENTS_MAX_BYTES, parseBaseline, parseExperiments } from '../src/app/health.ts';

const UI = fileURLToPath(new URL('..', import.meta.url));
export const DEFAULT_REPO = resolve(UI, '..');
export const DEFAULT_OUT = join(UI, 'src', 'generated', 'health-snapshot.json');

export const SOURCES = {
  baseline: { path: 'metrics/baseline.json', maxBytes: BASELINE_MAX_BYTES, parse: parseBaseline },
  experiments: { path: 'metrics/experiments.jsonl', maxBytes: EXPERIMENTS_MAX_BYTES, parse: parseExperiments },
};

export class HealthSnapshotError extends Error {
  name = 'HealthSnapshotError';
}

/** One source file as UTF-8 text, refusing anything over its byte limit before reading it. */
function readSource(repo, { path, maxBytes }) {
  const file = join(repo, path);
  let size;
  try {
    const stat = statSync(file);
    if (!stat.isFile()) throw new HealthSnapshotError(`${path} is not a file`);
    size = stat.size;
  } catch (error) {
    if (error instanceof HealthSnapshotError) throw error;
    throw new HealthSnapshotError(`${path} cannot be read (${error.code ?? 'error'})`);
  }
  if (size > maxBytes) throw new HealthSnapshotError(`${path} is ${size} bytes, over the ${maxBytes}-byte limit`);
  const bytes = readFileSync(file);
  if (bytes.length > maxBytes) throw new HealthSnapshotError(`${path} is ${bytes.length} bytes, over the ${maxBytes}-byte limit`);
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new HealthSnapshotError(`${path} is not UTF-8 text`);
  }
}

/** The commit the files were read from, and whether they differ from it; null without Git. */
export function revisionOf(repo) {
  const git = (...args) => execFileSync('git', args, { cwd: repo, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 10_000 }).trim();
  try {
    const commit = git('rev-parse', 'HEAD');
    if (!/^[0-9a-f]{40}$/.test(commit)) return { commit: null, dirty: false };
    const tracked = Object.values(SOURCES).map(s => s.path);
    return { commit, dirty: git('status', '--porcelain', '--', ...tracked) !== '' };
  } catch {
    return { commit: null, dirty: false };
  }
}

/**
 * Validates both sources under `repo` and writes the snapshot to `out`
 * (only when its content changed, so the dev server does not reload for
 * nothing). On any refusal the old output is removed, so a stale snapshot
 * can never be built in, and a HealthSnapshotError names the file and field.
 */
export function generateHealthSnapshot({ repo = DEFAULT_REPO, out = DEFAULT_OUT, revision = revisionOf(repo) } = {}) {
  let snapshot;
  try {
    const texts = {};
    for (const [key, source] of Object.entries(SOURCES)) {
      const text = readSource(repo, source);
      try {
        source.parse(text);
      } catch (error) {
        throw new HealthSnapshotError(`${source.path}: ${error.message}`);
      }
      texts[key] = text;
    }
    snapshot = { revision, baseline: texts.baseline, experiments: texts.experiments };
  } catch (error) {
    rmSync(out, { force: true });
    throw error;
  }
  const json = `${JSON.stringify(snapshot, null, 2)}\n`;
  let current = null;
  try {
    current = readFileSync(out, 'utf8');
  } catch {
    // No previous output.
  }
  if (current !== json) {
    mkdirSync(dirname(out), { recursive: true });
    writeFileSync(out, json);
  }
  return snapshot;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const { revision } = generateHealthSnapshot();
    console.log(`Health snapshot written to ui/src/generated/health-snapshot.json (${revision.commit ? revision.commit.slice(0, 7) : 'no Git'}${revision.dirty ? ', with local changes' : ''})`);
  } catch (error) {
    console.error(`Health snapshot refused: ${error.message}`);
    process.exit(1);
  }
}
