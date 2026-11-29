// The Health page reads the scoreboard only from the generated module
// ui/src/generated/health-snapshot.json (ui/scripts/health-snapshot.mjs
// validates metrics/ into it). This check fails if any UI source, config, test
// or stylesheet imports or references a path under metrics/ in a way a
// bundler would follow: static and dynamic imports, require, new URL(),
// import.meta.glob, CSS url()/@import and HTML src/href. The build step reads
// metrics/ with fs and is not an import.
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { extname, join, relative } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const UI = fileURLToPath(new URL('.', import.meta.url));
const SELF = fileURLToPath(import.meta.url);
const SKIP_DIRS = new Set(['node_modules', 'dist', 'generated', 'test-results', 'playwright-report']);
const EXTENSIONS = new Set(['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs', '.css', '.html']);

const STRING = /(['"`])((?:(?!\1)[^\\]|\\.)*)\1/g;
const SPECIFIERS = [
  /\b(?:import|export)\b[^;]*?\bfrom\s*(['"`])([^'"`]*)\1/g,
  /\bimport\s*(['"`])([^'"`]*)\1/g,
  /\bimport\s*\(\s*(['"`])([^'"`]*)\1/g,
  /\brequire\s*\(\s*(['"`])([^'"`]*)\1/g,
  /\bnew\s+URL\s*\(\s*(['"`])([^'"`]*)\1/g,
  /@import\s+(?:url\(\s*)?(['"]?)([^'")\s;]+)\1/g,
  /\burl\(\s*(['"]?)([^'")]+)\1\s*\)/g,
  /\b(?:src|href)\s*=\s*(['"])([^'"]*)\1/g,
];
const GLOB = /\bimport\.meta\.glob(?:Eager)?\s*\(([^)]*)\)/g;
const UNDER_METRICS = /(?:^|[\\/])metrics(?:[\\/?#]|$)/;

/** Every module specifier or asset path in `source` that points under metrics/. */
function metricsReferences(source) {
  // A set: one reference can match two patterns (`@import '...'` is also `import '...'`).
  const found = new Set();
  for (const pattern of SPECIFIERS) {
    for (const match of source.matchAll(pattern)) if (UNDER_METRICS.test(match[2])) found.add(match[2]);
  }
  for (const match of source.matchAll(GLOB)) {
    for (const literal of match[1].matchAll(STRING)) if (UNDER_METRICS.test(literal[2])) found.add(literal[2]);
  }
  return [...found];
}

function* sourceFiles(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) yield* sourceFiles(path);
    } else if (entry.isFile() && EXTENSIONS.has(extname(entry.name)) && path !== SELF) {
      yield path;
    }
  }
}

test('the check catches every way a bundler could pull in metrics/', () => {
  const caught = [
    "import text from '../../metrics/baseline.json?raw';",
    'import data from "/metrics/baseline.json";',
    "export { default } from '../metrics/experiments.jsonl?raw';",
    "import '../metrics/baseline.json';",
    "const m = await import('../../metrics/baseline.json');",
    "const m = require('..\\\\metrics\\\\baseline.json');",
    "const url = new URL('../../metrics/baseline.json', import.meta.url);",
    "const all = import.meta.glob(['./x/*.ts', '/metrics/*.json'], { query: '?raw' });",
    "@import '../metrics/x.css';",
    ".a { background: url(../../metrics/baseline.json); }",
    '<link rel="preload" href="/metrics/baseline.json">',
  ];
  for (const source of caught) assert.equal(metricsReferences(source).length, 1, source);
  const allowed = [
    "import generated from '../generated/health-snapshot.json';",
    "import { metricsByArea } from './health';",
    "import { x } from './metrics-panel';",
    "const label = 'Built into this dashboard from metrics/';",
    "readFileSync(join(repo, 'metrics/baseline.json'));",
  ];
  for (const source of allowed) assert.deepEqual(metricsReferences(source), [], source);
});

test('no UI file imports or references anything under metrics/', () => {
  const offenders = [];
  let scanned = 0;
  for (const file of sourceFiles(UI)) {
    scanned += 1;
    for (const reference of metricsReferences(readFileSync(file, 'utf8'))) offenders.push(`${relative(UI, file)}: ${reference}`);
  }
  assert.ok(scanned > 20, `scanned only ${scanned} files`);
  assert.deepEqual(offenders, [], 'read the scoreboard only through src/generated/health-snapshot.json');
});
