// Reads the two committed scoreboard files the Health page embeds at build
// time, and refuses anything but ordinary files inside the checkout's own
// metrics/ directory (AGENTS.md: reject unsafe paths and reparse points,
// bound reads). ui/vite.config.ts serves the result as the virtual module
// `virtual:arx-health-snapshot`; nothing else may import metrics/.
//
// Refused: a missing file; a directory or device instead of a file; a
// symbolic link or Windows junction (Node reports both through lstat) at
// metrics/ or the file; any path whose resolved real path is not
// <checkout>/metrics/<name> (other name-surrogate reparse points resolve
// elsewhere); a file with more than one hard link (it may be shared with a
// file outside the checkout); a file that changed between the check and the
// read; more bytes than the limit; and text that is not UTF-8.
import { closeSync, fstatSync, lstatSync, openSync, readSync, realpathSync, type BigIntStats } from 'node:fs';
import { join, resolve } from 'node:path';
import { BASELINE_MAX_BYTES, EXPERIMENTS_MAX_BYTES } from './src/app/health.ts';

export const SNAPSHOT_FILES = [
  { name: 'baseline.json', maxBytes: BASELINE_MAX_BYTES },
  { name: 'experiments.jsonl', maxBytes: EXPERIMENTS_MAX_BYTES },
] as const;

export class SnapshotSourceError extends Error {
  name = 'SnapshotSourceError';
}

const samePath = (a: string, b: string) => process.platform === 'win32' ? resolve(a).toLowerCase() === resolve(b).toLowerCase() : resolve(a) === resolve(b);

function lstatOrRefuse(path: string, label: string): BigIntStats {
  try {
    return lstatSync(path, { bigint: true });
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    throw new SnapshotSourceError(`${label} cannot be read (${code ?? 'error'})`);
  }
}

/** Reads metrics/<name> under `repo`, at most `maxBytes` bytes, or throws a SnapshotSourceError. */
export function readSnapshotFile(repo: string, name: string, maxBytes: number): string {
  const label = `metrics/${name}`;
  let root: string;
  try {
    root = realpathSync.native(repo);
  } catch {
    throw new SnapshotSourceError(`the checkout root ${repo} cannot be resolved`);
  }
  const dir = join(root, 'metrics');
  const file = join(dir, name);

  const dirStat = lstatOrRefuse(dir, 'metrics/');
  if (dirStat.isSymbolicLink()) throw new SnapshotSourceError('metrics/ is a symbolic link or junction; it must be an ordinary directory in the checkout');
  if (!dirStat.isDirectory()) throw new SnapshotSourceError('metrics/ is not a directory');
  const fileStat = lstatOrRefuse(file, label);
  if (fileStat.isSymbolicLink()) throw new SnapshotSourceError(`${label} is a symbolic link or junction; it must be an ordinary file`);
  if (!fileStat.isFile()) throw new SnapshotSourceError(`${label} is not an ordinary file`);
  if (fileStat.nlink !== 1n) throw new SnapshotSourceError(`${label} has ${fileStat.nlink} hard links; it must be a single ordinary file`);

  let real: string;
  try {
    real = realpathSync.native(file);
  } catch {
    throw new SnapshotSourceError(`${label} cannot be resolved`);
  }
  if (!samePath(real, file)) throw new SnapshotSourceError(`${label} resolves outside the checkout's metrics/ directory`);

  const fd = openSync(file, 'r');
  try {
    const opened = fstatSync(fd, { bigint: true });
    if (!opened.isFile() || opened.ino !== fileStat.ino || opened.dev !== fileStat.dev) throw new SnapshotSourceError(`${label} changed while it was being checked`);
    if (opened.size > BigInt(maxBytes)) throw new SnapshotSourceError(`${label} is ${opened.size} bytes, over the ${maxBytes}-byte limit`);
    // Read one byte past the limit, so a file that grew after fstat is still refused.
    const buffer = Buffer.alloc(maxBytes + 1);
    let length = 0;
    while (length < buffer.length) {
      const n = readSync(fd, buffer, length, buffer.length - length, null);
      if (n === 0) break;
      length += n;
    }
    if (length > maxBytes) throw new SnapshotSourceError(`${label} is over the ${maxBytes}-byte limit`);
    try {
      return new TextDecoder('utf-8', { fatal: true }).decode(buffer.subarray(0, length));
    } catch {
      throw new SnapshotSourceError(`${label} is not UTF-8 text`);
    }
  } finally {
    closeSync(fd);
  }
}

/** Both snapshot files under `repo`, validated and bounded. */
export function readHealthSnapshot(repo: string): { baseline: string; experiments: string } {
  const [baseline, experiments] = SNAPSHOT_FILES.map(f => readSnapshotFile(repo, f.name, f.maxBytes));
  return { baseline, experiments };
}
