import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import yaml from 'js-yaml';

const path = new URL('../.github/workflows/d2-evidence.yml', import.meta.url);
const raw = readFileSync(path, 'utf8');
const digest = value => createHash('sha256').update(value).digest('hex');
const base = '6cfe0e469c9a507863ad7f86f1b2606300aec79c';
const terms = [
  "github.event_name == 'pull_request'",
  "github.event.action == 'opened'",
  'github.event.pull_request.draft == true',
  "github.repository == 'Dytschgo/arxcovo'",
  'github.event.repository.private == false',
  'github.event.pull_request.base.repo.full_name == github.repository',
  'github.event.pull_request.head.repo.full_name == github.repository',
  "github.event.pull_request.base.ref == 'main'",
  "github.event.pull_request.base.sha == '" + base + "'",
  "github.event.pull_request.head.ref == 'evidence/d2-cold-1212-01'",
  'github.actor == github.repository_owner',
  'github.triggering_actor == github.repository_owner',
  "github.run_attempt == '1'",
  "github.event.pull_request.title == format('D2 cold evidence {0}', github.event.pull_request.head.sha)",
];

function check(text) {
  const w = yaml.load(text, { schema: yaml.CORE_SCHEMA });
  assert.deepEqual(w, JSON.parse(text));
  const job = w.jobs.cold;
  const [start, checkout, run, summary] = job.steps;
  assert.deepEqual(w, {
    name: 'D2 cold SQLite evidence (diagnostic only)',
    on: { pull_request: { types: ['opened'], branches: ['main'], paths: [
      '.github/workflows/d2-evidence.yml', 'scripts/d2-evidence.test.mjs', 'tools/ci/d2-evidence/**',
    ] } },
    permissions: { contents: 'read' },
    jobs: { cold: {
      if: '${{ ' + terms.join(' && ') + ' }}',
      'runs-on': 'ubuntu-latest',
      'timeout-minutes': 15,
      steps: [
        { id: 'admission', name: 'Check the stock image and start the cold clock', shell: 'bash', run: start.run },
        { id: 'checkout', name: 'Check out the independently reviewed ref',
          uses: 'actions/checkout@11d5960a326750d5838078e36cf38b85af677262',
          'timeout-minutes': 2,
          with: { ref: 'refs/heads/evidence/d2-approved-1212-01', 'fetch-depth': 2, 'persist-credentials': false } },
        { id: 'measure', name: 'Bind the event head, run guards and measure the real build', shell: 'bash',
          env: { EVENT_HEAD: '${{ github.event.pull_request.head.sha }}' }, run: run.run },
        { name: 'Report the cold job outcome', if: '${{ always() }}', shell: 'bash',
          env: { ADMISSION: '${{ steps.admission.outcome }}', CHECKOUT: '${{ steps.checkout.outcome }}',
            MEASURE: '${{ steps.measure.outcome }}' }, run: summary.run },
      ],
    } },
  });
  assert.notEqual(checkout.with.ref, 'refs/heads/evidence/d2-cold-1212-01');
  assert.ok(!run.run.includes('TemporaryDirectory('));
  assert.ok(run.run.includes('output = None if phase == "staging-and-build" else subprocess.DEVNULL'));
  assert.equal(digest(summary.run), '29f7a709bf458a6037013fcb5dd6419d0b0825a788bbaafaa1cde7b9e77cfd39');
  assert.equal(digest(start.run), '3421b401cf57f8744ec49f404c4b084378b9eba0798486e0dae4ed40ed413a14');
  assert.ok(run.run.includes('discovery = tmp / "discovery"\n    discovery.mkdir(mode=0o700)\n    scratch = str(discovery)'));
  assert.ok(run.run.includes('"test_cold_*.py", env=dict(clean, TMP=scratch, TEMP=scratch, TMPDIR=scratch))'));
  assert.ok(run.run.includes('cwd=product, env=clean)'));
  assert.equal(digest(run.run), '010914d44d405973e9e1f2b5b2eaf008b4a97bde3cae49f60c43e5a066673fdb');
}

test('the one-use diagnostic is a read-only public draft job with an independent ref', () => check(raw));

test('duplicate keys and missing guards cannot be silently accepted', () => {
  assert.throws(() => check(raw.replace('"permissions":', '"permissions": {}, "permissions":')));
  for (const term of terms) {
    const candidate = JSON.parse(raw);
    candidate.jobs.cold.if = candidate.jobs.cold.if.replace(term, 'true');
    assert.throws(() => check(JSON.stringify(candidate)), term);
  }
});

test('the runner, cold budget, checkout, reviewed source and actual commands are fixed', () => {
  for (const [before, after] of [
    ['ubuntu-latest', 'self-hosted'], ['780_000_000_000', '900_000_000_000'],
    ['"timeout-minutes": 15', '"timeout-minutes": 60'], ['contents": "read', 'contents": "write'],
    ['"persist-credentials": false', '"persist-credentials": true'],
    ['evidence/d2-approved-1212-01', 'evidence/d2-cold-1212-01'],
    ['rev-parse', 'other'], ['diff-tree', 'other'], ['proc.returncode == 0', 'True'],
    ['not name.startswith', 'name.startswith'], ['LD_PRELOAD', 'UNREVIEWED'],
    ['100644', '120000'], ['cold_stage.py', 'omitted.py'], ['--signal=KILL', '--signal=CONT'],
    ['20261129.15.1', '20261207.23.1'], ['cwd=product', 'cwd=work'],
    ['--detach', '--force'], ['product_head =', 'unbound_head ='], ['cwd=product, env=clean', 'cwd=product, env=None'],
    ['discovery.mkdir(mode=0o700)', 'discovery.mkdir(mode=0o755)'], ['scratch = str(discovery)', 'scratch = str(work)'],
    ['always()', 'success()'], ['report(phase, rc)', 'pass'], ['admission-refused', 'admitted'],
    ['stderr=subprocess.DEVNULL).returncode', 'stderr=None).returncode'],
    ['else subprocess.DEVNULL', 'else None'], ['measurement-finished', 'unverified'],
    ['elapsed < 780_000', 'elapsed <= 780_000'], ['tempfile.mkdtemp', 'tempfile.TemporaryDirectory'],
    ['TMP=scratch, ', ''], ['TEMP=scratch, ', ''], [', TMPDIR=scratch', ''],
  ]) {
    const changed = raw.replace(before, after);
    assert.notEqual(changed, raw);
    assert.throws(() => check(changed), before);
  }
});
