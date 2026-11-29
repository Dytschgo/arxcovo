// Proves the Health page's build-time snapshot is read only from ordinary
// files inside the checkout's own metrics/ directory: links, junctions,
// redirected paths, hard links, oversized and non-UTF-8 files are refused,
// both by the reader and through a real Vite build.
import assert from 'node:assert/strict';
import { linkSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { build } from 'vite';
import { readHealthSnapshot, readSnapshotFile } from './healthSnapshotSource.ts';
import { healthSnapshot } from './vite.config.ts';

const repo = fileURLToPath(new URL('..', import.meta.url));
const scratch = mkdtempSync(join(tmpdir(), 'arx-health-snapshot-'));
after(() => rmSync(scratch, { recursive: true, force: true }));

const BASELINE = '{"schema_version":1,"metrics":{}}\n';
const EXPERIMENTS = '{"marker":"inside-checkout"}\n';
const OUTSIDE = 'arx-outside-checkout-marker';
let count = 0;

/** A disposable checkout with metrics/ holding both files, plus a sibling directory outside it. */
function checkout({ baseline = BASELINE, experiments = EXPERIMENTS } = {}) {
  const root = join(scratch, `case-${++count}`);
  const checkoutRoot = join(root, 'checkout');
  const outside = join(root, 'outside');
  mkdirSync(join(checkoutRoot, 'metrics'), { recursive: true });
  mkdirSync(outside);
  writeFileSync(join(checkoutRoot, 'metrics', 'baseline.json'), baseline);
  writeFileSync(join(checkoutRoot, 'metrics', 'experiments.jsonl'), experiments);
  writeFileSync(join(outside, 'baseline.json'), `{"schema_version":1,"note":"${OUTSIDE}"}`);
  writeFileSync(join(outside, 'experiments.jsonl'), `{"note":"${OUTSIDE}"}\n`);
  return { root: checkoutRoot, metrics: join(checkoutRoot, 'metrics'), outside };
}

/** Creates a link, or returns a skip reason when this platform or account cannot. */
function tryLink(make) {
  try {
    make();
    return null;
  } catch (error) {
    if (['EPERM', 'EACCES', 'ENOSYS', 'ENOTSUP'].includes(error.code)) return `cannot create this link here (${error.code})`;
    throw error;
  }
}

/** Replaces metrics/ with a directory link to the sibling: a junction on Windows, a symlink elsewhere. */
function redirectMetrics(c) {
  rmSync(c.metrics, { recursive: true });
  return tryLink(() => symlinkSync(c.outside, c.metrics, process.platform === 'win32' ? 'junction' : 'dir'));
}

test('the committed snapshot in this checkout reads as ordinary files', () => {
  const snapshot = readHealthSnapshot(repo);
  assert.equal(snapshot.baseline, readFileSync(join(repo, 'metrics/baseline.json'), 'utf8'));
  assert.equal(snapshot.experiments, readFileSync(join(repo, 'metrics/experiments.jsonl'), 'utf8'));
});

test('ordinary files inside metrics/ are read exactly', () => {
  const c = checkout();
  assert.deepEqual(readHealthSnapshot(c.root), { baseline: BASELINE, experiments: EXPERIMENTS });
});

test('metrics/ redirected by a junction or directory symlink is refused', t => {
  const c = checkout();
  const skip = redirectMetrics(c);
  if (skip) return t.skip(skip);
  assert.throws(() => readHealthSnapshot(c.root), /metrics\/ is a symbolic link or junction/);
});

test('a symlinked snapshot file is refused', t => {
  const c = checkout();
  const file = join(c.metrics, 'baseline.json');
  rmSync(file);
  const skip = tryLink(() => symlinkSync(join(c.outside, 'baseline.json'), file, 'file'));
  if (skip) return t.skip(`${skip}; Windows file symlinks need Developer Mode or elevation`);
  assert.throws(() => readHealthSnapshot(c.root), /metrics\/baseline\.json is a symbolic link or junction/);
});

test('a hard link to a file outside the checkout is refused', t => {
  const c = checkout();
  const file = join(c.metrics, 'experiments.jsonl');
  rmSync(file);
  const skip = tryLink(() => linkSync(join(c.outside, 'experiments.jsonl'), file));
  if (skip) return t.skip(skip);
  assert.throws(() => readHealthSnapshot(c.root), /metrics\/experiments\.jsonl has 2 hard links/);
});

test('a missing file or a directory in place of a file is refused', () => {
  const c = checkout();
  rmSync(join(c.metrics, 'experiments.jsonl'));
  assert.throws(() => readHealthSnapshot(c.root), /metrics\/experiments\.jsonl cannot be read \(ENOENT\)/);
  mkdirSync(join(c.metrics, 'experiments.jsonl'));
  assert.throws(() => readHealthSnapshot(c.root), /metrics\/experiments\.jsonl is not an ordinary file/);
});

test('the size limit counts bytes: 65,536 bytes pass, 65,538 bytes in 32,769 characters do not', () => {
  const exact = checkout({ baseline: 'é'.repeat(32_768) });
  assert.equal(readSnapshotFile(exact.root, 'baseline.json', 65_536).length, 32_768);
  const over = checkout({ baseline: 'é'.repeat(32_769) });
  assert.throws(() => readHealthSnapshot(over.root), /metrics\/baseline\.json is 65538 bytes, over the 65536-byte limit/);
});

test('text that is not UTF-8 is refused', () => {
  const c = checkout();
  writeFileSync(join(c.metrics, 'baseline.json'), Buffer.from([0x7b, 0xff, 0x7d]));
  assert.throws(() => readHealthSnapshot(c.root), /metrics\/baseline\.json is not UTF-8 text/);
});

/** Builds a one-file app importing `source` with the snapshot plugin pointed at `checkoutRoot`. */
async function buildWith(checkoutRoot, source) {
  const project = join(checkoutRoot, '..', `app-${++count}`);
  const outDir = join(project, 'dist');
  mkdirSync(join(project, 'src'), { recursive: true });
  writeFileSync(join(project, 'src', 'main.js'), source);
  await build({
    root: project, configFile: false, logLevel: 'silent', plugins: [healthSnapshot(checkoutRoot)],
    build: { outDir, emptyOutDir: true, rollupOptions: { input: join(project, 'src', 'main.js') } },
  });
  return readdirSync(join(outDir, 'assets')).filter(f => f.endsWith('.js')).map(f => readFileSync(join(outDir, 'assets', f), 'utf8')).join('\n');
}

const VIRTUAL_IMPORT = "import { baselineText, experimentsText } from 'virtual:arx-health-snapshot';\nconsole.log(baselineText, experimentsText);\n";

test('a build embeds the validated snapshot through the virtual module', async () => {
  const c = checkout();
  const js = await buildWith(c.root, VIRTUAL_IMPORT);
  assert.match(js, /inside-checkout/);
});

test('a build fails, embedding nothing, when metrics/ is a junction or directory symlink', async t => {
  const c = checkout();
  const skip = redirectMetrics(c);
  if (skip) return t.skip(skip);
  await assert.rejects(buildWith(c.root, VIRTUAL_IMPORT), /Health snapshot refused: metrics\/ is a symbolic link or junction/);
});

test('a direct ?raw import of a file under metrics/ fails the build, even through a junction', async t => {
  const c = checkout();
  const importer = (target) => `import text from ${JSON.stringify(target)};\nconsole.log(text);\n`;
  // The app's src/ sits at <case>/app-N/src, beside <case>/checkout.
  const raw = `${relative(join(c.root, '..', 'app-x', 'src'), join(c.metrics, 'baseline.json')).replace(/\\/g, '/')}?raw`;
  assert.match(raw, /^\.\.\/\.\.\/checkout\/metrics\/baseline\.json\?raw$/);
  await assert.rejects(buildWith(c.root, importer(raw)), /is under metrics\//);
  const skip = redirectMetrics(c);
  if (skip) return t.skip(skip);
  await assert.rejects(buildWith(c.root, importer(raw)), /is under metrics\//);
});
