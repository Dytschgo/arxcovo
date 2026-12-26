// Private owner files and the durable one-attempt record.
import { createHash } from 'node:crypto';
import {
  closeSync, constants, createReadStream, existsSync, fstatSync, fsyncSync, lstatSync, openSync,
  readSync, realpathSync, unlinkSync, writeSync,
} from 'node:fs';
import { dirname, join } from 'node:path';
import { ControllerError, need } from './config.mjs';

/** Pure ownership rule, so it can be tested without a Linux host. */
export function isTrusted(stat, uid, kind) {
  const mode = stat.mode & 0o7777;
  if (kind === 'private-file') return stat.isFile() && stat.nlink === 1 && stat.uid === uid && (mode & 0o177) === 0;
  if (kind === 'private-directory') return stat.isDirectory() && stat.uid === uid && (mode & 0o077) === 0;
  const owned = stat.uid === uid || stat.uid === 0;
  if (kind === 'program') return stat.isFile() && owned && (mode & 0o6022) === 0;
  // An ancestor may be shared only when it is root's sticky directory, such as /tmp.
  return stat.isDirectory() && owned && ((mode & 0o022) === 0 || (stat.uid === 0 && (mode & 0o1000) !== 0));
}

function checkAncestors(path, uid) {
  need(realpathSync(path) === path, 'path-has-symlink');
  for (let directory = dirname(path); ; directory = dirname(directory)) {
    need(isTrusted(lstatSync(directory), uid, 'ancestor'), 'path-not-owner-controlled');
    need(!existsSync(join(directory, '.git')), 'path-inside-repository');
    if (directory === dirname(directory)) return;
  }
}
/** File system errors name paths, so only a code leaves this module. */
function guarded(code, action) {
  try {
    return action();
  } catch (error) {
    throw error instanceof ControllerError ? error : new ControllerError(code);
  }
}

export function checkPrivateDirectory(path, uid) {
  guarded('directory-unreadable', () => {
    checkAncestors(path, uid);
    need(!existsSync(join(path, '.git')), 'path-inside-repository');
    need(isTrusted(lstatSync(path), uid, 'private-directory'), 'directory-not-private');
  });
}

export function readPrivateFile(path, uid, maxBytes) {
  return guarded('file-unreadable', () => {
    checkPrivateDirectory(dirname(path), uid);
    need(realpathSync(path) === path, 'path-has-symlink');
    const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      need(isTrusted(fstatSync(fd), uid, 'private-file'), 'file-not-private');
      return readBounded(fd, maxBytes);
    } finally {
      closeSync(fd);
    }
  });
}

export function readBounded(fd, maxBytes) {
  const buffer = Buffer.alloc(maxBytes + 1);
  let length = 0;
  for (let count = -1; count !== 0 && length <= maxBytes; length += count) {
    count = readSync(fd, buffer, length, buffer.length - length, null);
  }
  need(length > 0 && length <= maxBytes, 'file-size');
  return buffer.subarray(0, length);
}

export async function checkProgram(path, uid, sha256) {
  guarded('program-unreadable', () => {
    checkAncestors(path, uid);
    need(isTrusted(lstatSync(path), uid, 'program'), 'program-not-trusted');
  });
  const hash = createHash('sha256');
  try {
    for await (const chunk of createReadStream(path)) hash.update(chunk);
  } catch {
    throw new ControllerError('program-unreadable');
  }
  need(hash.digest('hex') === sha256, 'program-hash');
}

function syncDirectory(directory) {
  if (process.platform === 'win32') return; // Windows cannot fsync a directory; live mode is Linux only.
  const fd = openSync(directory, constants.O_RDONLY);
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

/**
 * `active` stops every later cycle until the attempt that created it is settled. A crash, or a
 * cleanup that could not be confirmed, leaves it for the owner. Claim files are never removed, so
 * no job attempt is served twice.
 */
export function openState(directory) {
  const active = join(directory, 'active');
  const claimPath = job => join(directory, `claim-${job.repositoryId}-${job.jobId}-${job.runAttempt}.jsonl`);

  function createExclusive(path) {
    try {
      const fd = openSync(path, 'ax', 0o600);
      fsyncSync(fd);
      syncDirectory(directory);
      return fd;
    } catch (error) {
      if (error.code === 'EEXIST') return null;
      throw new ControllerError('state-unwritable');
    }
  }
  return {
    begin() {
      const fd = createExclusive(active);
      need(fd !== null, 'unresolved-attempt');
      closeSync(fd);
    },
    isClaimed: job => existsSync(claimPath(job)),
    claim(job) {
      const fd = createExclusive(claimPath(job));
      if (fd === null) return null;
      return {
        note(entry) {
          guarded('state-unwritable', () => {
            writeSync(fd, `${JSON.stringify(entry)}\n`);
            fsyncSync(fd);
          });
        },
        close: () => closeSync(fd),
      };
    },
    settle() {
      guarded('state-unwritable', () => {
        unlinkSync(active);
        syncDirectory(directory);
      });
    },
  };
}
