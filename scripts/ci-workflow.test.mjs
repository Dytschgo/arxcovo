import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempDisposableSync, mkdtempSync, readFileSync, rmSync, rmdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { RUST_UBUNTU_RUNNER } from './policy.mjs';
import yaml from 'js-yaml';

const workflow = readFileSync(new URL('../.github/workflows/ci.yml', import.meta.url), 'utf8').replaceAll('\r\n', '\n');
const playwrightConfig = readFileSync(new URL('../playwright.config.ts', import.meta.url), 'utf8');
const jobs = Object.fromEntries([...workflow.split('\njobs:\n')[1].matchAll(/^ {2}(\w+):\n([\s\S]*?)(?=^ {2}\w+:\n|$(?![\s\S]))/gm)].map(([, id, body]) => [id, body]));
const ci = yaml.load(workflow, { schema: yaml.CORE_SCHEMA });
const matrixHeader = '    strategy:\n      fail-fast: false\n      matrix:\n        os: ';
const matrix = `${matrixHeader}[ubuntu-latest, windows-latest]\n`;
const rustMatrix = `${matrixHeader}[ubuntu-latest]
        include:
          - os: windows-latest
`;
const rustName = '${{ matrix.os }}, checks';
const rustTimeout = "    timeout-minutes: ${{ matrix.os == 'windows-latest' && 25 || 15 }}";
// The verify gate reads every expression from its environment, never from script text.
const gateEnv = {
  EVENT_NAME: '${{ github.event_name }}',
  RUN_RUST: '${{ needs.changes.outputs.rust }}',
  RUN_UI: '${{ needs.changes.outputs.ui }}',
  RESULT_CHANGES: '${{ needs.changes.result }}',
  RESULT_RUST: '${{ needs.rust.result }}',
  RESULT_UI: '${{ needs.ui.result }}',
  RESULT_LINUX_BUILD: '${{ needs.linux_build.result }}',
  RESULT_LINUX_TEST: '${{ needs.linux_test.result }}',
  RESULT_WINDOWS_BUILD: '${{ needs.windows_build.result }}',
  RESULT_WINDOWS_TEST: '${{ needs.windows_test.result }}',
  RESULT_AUTHORITY_FENCE: '${{ needs.authority_fence.result }}',
  RESULT_AUTHORITY_FENCE_WINDOWS: '${{ needs.authority_fence_windows.result }}',
};
const gate = `# Only a pull request may skip workers, and only on an explicit 'false'.
$pullRequest = $env:EVENT_NAME -ceq 'pull_request'
$rustWant = if ($pullRequest -and $env:RUN_RUST -ceq 'false') { 'skipped' } else { 'success' }
$uiWant = if ($pullRequest -and $env:RUN_UI -ceq 'false') { 'skipped' } else { 'success' }
$want = [ordered]@{
  rust = $rustWant
  ui = $uiWant
  linux_build = $rustWant
  linux_test = $rustWant
  windows_build = $rustWant
  windows_test = $rustWant
  authority_fence = $rustWant
  authority_fence_windows = $rustWant
  changes = 'success'
}
$failed = $false
$details = foreach ($name in $want.Keys) {
  $result = [Environment]::GetEnvironmentVariable("RESULT_$($name.ToUpperInvariant())")
  if ($result -cne $want[$name]) { $failed = $true }
  "$name=$result"
}
if ($failed) {
  Write-Output "::error title=verify-needs::dependency results: $details run_rust=$env:RUN_RUST run_ui=$env:RUN_UI event=$env:EVENT_NAME"
  exit 1
}
`;
const evidenceIf = "${{ github.event_name != 'pull_request' || needs.changes.outputs.rust != 'false' }}";
const workerNeeds = (needs, flag) => `    needs: [${needs}]\n    if: \${{ needs.changes.outputs.${flag} == 'true' }}\n`;
const checkout = 'uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262';
const steps = id => jobs[id].split('    steps:\n')[1].trimEnd().split(/^ {6}- /m).slice(1).map(step => step.trimEnd());
const trackedRustfmt = {
  name: 'Check tracked Rust formatting',
  if: "runner.os == 'Linux'",
  shell: 'pwsh',
  run: `python -I -B -m unittest discover -s tools/ci -p test_tracked_rustfmt.py
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
python -I -B tools/ci/check-tracked-rustfmt.py
exit $LASTEXITCODE
`,
};

function assertTrackedRustfmt(workflowText) {
  const rust = yaml.load(workflowText, { schema: yaml.CORE_SCHEMA }).jobs.rust;
  const checks = rust.steps.filter(step => step.name === trackedRustfmt.name);
  assert.deepEqual(checks, [trackedRustfmt]);
  assert.deepEqual(rust.steps[rust.steps.indexOf(checks[0]) - 1], {
    if: "runner.os == 'Linux'",
    run: 'cargo fmt --all --check',
  });
}

const hostedC14Step = `name: Hosted C14 target-authorized delegated build
        if: runner.os == 'Linux'
        timeout-minutes: 2
        continue-on-error: true
        shell: bash
        run: |
          set +e
          python3 -I -B tools/ci/m3-containers/delegated-build-probe.py
          status=$?
          set -e
          if [ "$status" -eq 0 ]; then
            outcome=success
            level=notice
          else
            outcome=failure
            level=warning
          fi
          echo "Hosted C14 target-authorized delegated build quarantined single case: outcome=\${outcome} exit=\${status}" >> "$GITHUB_STEP_SUMMARY"
          echo "::\${level} title=Quarantined hosted C14 probe::outcome=\${outcome} exit=\${status}; non-blocking (docs/ROADMAP.md)"
          exit "$status"`;

function assertHostedC14Quarantine(workflowText) {
  const keys = workflowText.match(/^[ \t]*continue-on-error\s*:\s*\S+/gm) ?? [];
  assert.deepEqual(keys, ['        continue-on-error: true']);
  // Whole-workflow token guard: exactly one spelling anywhere (quoted, flow-style or any case),
  // it sits inside the single exact C14 step, and no quoted mapping key (which could hide an
  // escaped spelling) exists anywhere in the workflow.
  assert.equal((workflowText.match(/continue-on-error/gi) ?? []).length, 1);
  assert.equal(workflowText.split(hostedC14Step).length, 2);
  assert.equal(workflowText.split(hostedC14Step).join('').includes('continue-on-error'), false);
  assert.doesNotMatch(workflowText, /^[ \t]*(?:-[ \t]+)?["'][^\n]*["'][ \t]*:/m);
  const parsed = Object.fromEntries([...workflowText.split('\njobs:\n')[1].matchAll(/^ {2}(\w+):\n([\s\S]*?)(?=^ {2}\w+:\n|$(?![\s\S]))/gm)].map(([, id, body]) => [id, body]));
  const bodies = Object.keys(parsed).flatMap(id => parsed[id].split('    steps:\n')[1].trimEnd().split(/^ {6}- /m).slice(1).map(step => step.trimEnd()));
  const quarantined = bodies.filter(step => step.startsWith('name: Hosted C14 target-authorized delegated build\n'));
  assert.equal(quarantined.length, 1);
  assert.equal(quarantined[0], hostedC14Step);
  for (const step of bodies) {
    if (step !== quarantined[0]) assert.equal(step.includes('continue-on-error'), false);
  }
  assertParsedHostedC14Quarantine(workflowText);
}

// Structural guard on the parsed YAML, so escapes, flow mappings, explicit keys, tags,
// escaped line breaks and aliases cannot add a second non-blocking step or job.
const hostedC14Parsed = {
  name: 'Hosted C14 target-authorized delegated build',
  if: "runner.os == 'Linux'",
  'timeout-minutes': 2,
  'continue-on-error': true,
  shell: 'bash',
  run: `${hostedC14Step.split('run: |\n')[1].split('\n').map(line => line.slice(10)).join('\n')}\n`,
};

function assertParsedHostedC14Quarantine(workflowText) {
  let doc;
  try {
    doc = yaml.load(workflowText, { schema: yaml.CORE_SCHEMA });
  } catch (error) {
    assert.fail(`workflow must parse as plain YAML: ${error.message}`);
  }
  const hits = [];
  const walk = (node, path) => {
    if (Array.isArray(node)) node.forEach((item, i) => walk(item, `${path}[${i}]`));
    else if (node && typeof node === 'object') {
      for (const [key, value] of Object.entries(node)) {
        if (/^continue[\s_-]*on[\s_-]*error$/i.test(key.trim())) hits.push({ path, node });
        walk(value, `${path}.${key}`);
      }
    }
  };
  walk(doc, '$');
  assert.equal(hits.length, 1);
  assert.match(hits[0].path, /^\$\.jobs\.linux_build\.steps\[\d+\]$/);
  assert.deepEqual(hits[0].node, hostedC14Parsed);
  const named = Object.values(doc.jobs).flatMap(job => job.steps ?? []).filter(step => step?.name === hostedC14Parsed.name);
  assert.equal(named.length, 1);
}

const macosWorkflow = readFileSync(new URL('../.github/workflows/ci-macos.yml', import.meta.url), 'utf8').replaceAll('\r\n', '\n');
const macos = yaml.load(macosWorkflow, { schema: yaml.CORE_SCHEMA });
const macosEligibleIf = new Set([
  "runner.os != 'Windows'",
  "runner.os != 'Linux'",
  "runner.os == 'macOS'",
  "runner.os == 'macOS' && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository))",
]);

const parallel = JSON.parse(readFileSync(new URL('../tools/ci/parallel-steps.json', import.meta.url), 'utf8'));
const notOnMacos = new Set(['session2-runner', 'fence-test']);

// Steps of one job as text blocks, with the first-line or indented `if:` separated out.
function stepBlocks(text, id) {
  const body = text.split('\njobs:\n')[1].split(new RegExp(`^ {2}${id}:\\n`, 'm'))[1].split(/^ {2}\w+:\n/m)[0];
  return body.split('    steps:\n')[1].trimEnd().split(/^ {6}- /m).slice(1).map(raw => {
    const lines = raw.trimEnd().split('\n');
    const at = lines.findIndex((line, i) => (i === 0 ? /^if: / : /^ {8}if: /).test(line));
    const condition = at < 0 ? null : lines[at].replace(/^ *if: /, '');
    if (at >= 0) lines.splice(at, 1);
    if (at === 0) lines[0] = lines[0].replace(/^ {8}/, '');
    return { condition, text: lines.join('\n') };
  });
}

test('ci.yml defines exactly the changes job and twenty-one Ubuntu and Windows jobs, with no macOS leg', () => {
  assert.deepEqual(ci.on, { push: { branches: ['main'] }, pull_request: null, workflow_dispatch: null });
  assert.deepEqual(ci.jobs.rust.strategy, { 'fail-fast': false, matrix: { os: ['ubuntu-latest'], include: [{ os: 'windows-latest' }] } });
  for (const id of ['ui', 'verify']) {
    assert.deepEqual(ci.jobs[id].strategy, { 'fail-fast': false, matrix: { os: ['ubuntu-latest', 'windows-latest'] } }, id);
  }
  assert.doesNotMatch(Object.values(ci.jobs).map(job => JSON.stringify([job['runs-on'], job.strategy, job.if])).join('\n'), /macos|fromJSON/i);
  assert.equal(ci.jobs.authority_fence.name, 'authority fence (ubuntu-latest)');
  assert.equal(ci.jobs.authority_fence_windows.name, 'authority fence (windows-latest)');
  assert.equal(ci.jobs.linux_build.name, 'rust (ubuntu-latest, build)');
  assert.deepEqual(ci.jobs.linux_test.strategy.matrix.shard, [1, 2, 3]);
  assert.equal(ci.jobs.linux_test.name, 'rust (ubuntu-latest, shard ${{ matrix.shard }}/3)');
  assert.equal(ci.jobs.windows_build.name, 'rust (windows-latest, build)');
  assert.deepEqual(ci.jobs.windows_test.strategy.matrix.shard, [1, 2, 3, 4, 5, 6, 7, 8]);
  assert.equal(ci.jobs.windows_test.name, 'rust (windows-latest, shard ${{ matrix.shard }}/8)');
  // Required check contexts (.github/main-protection.json) keep their names.
  assert.equal(ci.jobs.verify.name, 'verify (${{ matrix.os }})');
  assert.equal(ci.jobs.ui.name, 'ui (${{ matrix.os }})');
  assert.equal(ci.jobs.rust.name, 'rust (${{ matrix.os }}, checks)');
  // Nothing in ci.yml may be non-blocking except the single hosted C14 step.
  assertHostedC14Quarantine(workflow);
});

test('the changes job tests its classifier first and is the only thing that can skip a worker', () => {
  assert.deepEqual(ci.jobs.changes, {
    name: 'changes',
    'runs-on': RUST_UBUNTU_RUNNER,
    'timeout-minutes': 5,
    outputs: Object.fromEntries(['rust', 'ui', 'docs_only'].map(name => [name, `\${{ steps.classify.outputs.${name} }}`])),
    steps: [
      { uses: checkout.slice('uses: '.length), with: { 'fetch-depth': 2, 'persist-credentials': false } },
      { name: 'Test the changed-path classifier', run: "python3 -I -B -m unittest discover -s tools/ci -p 'test_ci_changes.py'" },
      { name: 'Classify changed paths', id: 'classify', run: 'python3 -I -B tools/ci/ci_changes.py' },
    ],
  });
  const gated = (flag, ...needs) => [['changes', ...needs], `\${{ needs.changes.outputs.${flag} == 'true' }}`];
  assert.deepEqual(Object.fromEntries(Object.entries(ci.jobs).map(([id, job]) => [id, [job.needs, job.if]])), {
    changes: [undefined, undefined],
    rust: gated('rust'),
    authority_fence: gated('rust'),
    authority_fence_windows: gated('rust'),
    linux_build: gated('rust'),
    linux_test: gated('rust', 'linux_build'),
    windows_build: gated('rust'),
    windows_test: gated('rust', 'windows_build'),
    ui: gated('ui'),
    verify: [['changes', 'rust', 'authority_fence', 'authority_fence_windows', 'linux_build', 'linux_test', 'windows_build', 'windows_test', 'ui'], '${{ always() }}'],
  });
  // Every other job is a dependency of verify, and its gate step is unconditional.
  assert.deepEqual([...ci.jobs.verify.needs].sort(), Object.keys(ci.jobs).filter(id => id !== 'verify').sort());
  assert.deepEqual(ci.jobs.verify.steps.map(step => step.if), [undefined, ...Array(4).fill(evidenceIf)]);
});

test('macOS runs advisory in its own workflow that only pushes to main trigger and no gate reads', () => {
  assert.equal(macos.name, 'CI macOS advisory');
  assert.deepEqual(macos.on, { push: { branches: ['main'] } });
  assert.deepEqual(macos.permissions, { contents: 'read' });
  assert.deepEqual(Object.keys(macos.jobs), ['rust_macos', 'ui_macos']);
  const { rust_macos: rust, ui_macos: ui } = macos.jobs;
  assert.deepEqual([rust.name, rust['runs-on'], ui.name, ui['runs-on']], ['rust (macos-latest)', 'macos-latest', 'ui (macos-latest)', 'macos-latest']);
  // Timeouts equal the ones the same legs had in ci.yml and are never larger.
  assert.deepEqual([rust['timeout-minutes'], ui['timeout-minutes']], [20, 12]);
  assert.deepEqual(rust.env, { CARGO_PROFILE_DEV_DEBUG: '0' });
  for (const job of [rust, ui]) {
    for (const key of ['needs', 'if', 'strategy', 'continue-on-error', 'permissions', 'environment', 'services', 'container', 'secrets']) {
      assert.equal(job[key], undefined, key);
    }
  }
  // Its failures and cancellations stay honest: no switch hides them and no other workflow waits on it.
  assert.doesNotMatch(macosWorkflow, /continue-on-error|secrets\.|pull_request|workflow_dispatch|schedule|workflow_run|self-hosted|sudo/);
  assert.deepEqual([...macosWorkflow.matchAll(/timeout-minutes: (\d+)/g)].map(match => Number(match[1])), [20, 12]);
  const policy = readFileSync(new URL('../.github/workflows/policy.yml', import.meta.url), 'utf8');
  assert.match(policy, /^ {4}workflows: \[CI, Policy signal\]$/m);
  assert.doesNotMatch(readFileSync(new URL('../.github/workflows/ci-capacity-retry.yml', import.meta.url), 'utf8'), /macOS advisory/);
  assert.ok(!Object.keys(ci.jobs).some(id => /macos/i.test(id)));
});

test('every ci-macos.yml action is pinned to the exact commit ci.yml already uses', () => {
  const uses = text => [...text.matchAll(/^\s*(?:- )?uses: (\S+)/gm)].map(match => match[1]);
  const pinned = new Set(uses(workflow));
  const macosUses = uses(macosWorkflow);
  assert.ok(macosUses.length >= 5);
  for (const action of macosUses) {
    assert.match(action, /^[\w.-]+\/[\w.-]+@[0-9a-f]{40}$/);
    assert.ok(pinned.has(action), `${action} must match a pin in ci.yml`);
  }
});

test('the macOS jobs are exactly the steps of the ci.yml rust and ui jobs that run on macOS', () => {
  for (const [id, source] of [['rust_macos', 'rust'], ['ui_macos', 'ui']]) {
    const expected = stepBlocks(workflow, source)
      .filter(({ condition }) => condition === null || macosEligibleIf.has(condition))
      .map(({ text }) => text
        .replace("${{ runner.os == 'Linux' && 'rustfmt, clippy' || 'clippy' }}", 'clippy')
        // The advisory macOS workspace check still uses plain JSON diagnostics.
        .replace(
          'cargo check --workspace --all-targets --locked --message-format=json-render-diagnostics > $messages',
          'cargo check --workspace --all-targets --locked --message-format=json > $messages',
        ));
    let actual = stepBlocks(macosWorkflow, id);
    assert.ok(actual.every(({ condition }) => condition === null), `${id} steps carry no runner conditions`);
    if (id === 'rust_macos') {
      // Suites that ci.yml runs through the parallel runner stay ordinary steps on macOS, with the same command.
      const suites = parallel.groups['rust-linux'].filter(key => parallel.groups['rust-windows'].includes(key) && !notOnMacos.has(key))
        .map(key => parallel.tasks[key]);
      const names = new Set(suites.map(({ name }) => name));
      const serial = macos.jobs.rust_macos.steps.filter(step => names.has(step.name));
      assert.deepEqual(new Map(serial.map(step => [step.name, step.run.replaceAll("'", '')])),
        new Map(suites.map(({ name, run }) => [name, run.join(' ')])));
      assert.equal(serial.length, suites.length);
      actual = actual.filter(({ text }) => !names.has(text.match(/^name: (.*)$/m)?.[1]));
    }
    assert.deepEqual(actual.map(({ text }) => text), expected, id);
    assert.ok(expected.length > 5, id);
  }
  // Linux-only and Windows-only steps must not leak into the macOS workflow.
  assert.doesNotMatch(macosWorkflow, /runner\.os == '(?:Linux|Windows)'|sudo|xvfb-run|rustup target add|windows-latest|ubuntu/);
});

test('CI runs the independent workers in parallel and requires all Linux and Windows build and test jobs', () => {
  assert.deepEqual(workflow.split('\n').filter(line => /^\S/.test(line)), ['name: CI', 'on:', 'concurrency:', 'permissions:', 'jobs:']);
  assert.deepEqual(Object.keys(jobs), ['changes', 'rust', 'authority_fence', 'authority_fence_windows', 'linux_build', 'linux_test', 'windows_build', 'windows_test', 'ui', 'verify']);
  for (const id of ['rust', 'ui']) {
    const env = id === 'rust' ? "    env:\n      CARGO_PROFILE_DEV_DEBUG: '0'\n" : '';
    const runner = id === 'rust'
      ? `\${{ matrix.os == 'ubuntu-latest' && '${RUST_UBUNTU_RUNNER}' || matrix.os }}`
      : '${{ matrix.os }}';
    const timeout = id === 'rust' ? rustTimeout : '    timeout-minutes: 12';
    const workerMatrix = id === 'rust' ? rustMatrix : matrix;
    const name = id === 'rust' ? rustName : '${{ matrix.os }}';
    assert.equal(jobs[id].split('    steps:\n')[0], `    name: ${id} (${name})\n${workerNeeds('changes', id)}${workerMatrix}    runs-on: ${runner}\n${timeout}\n${env}`);
    assert.doesNotMatch(jobs[id], /^ {4}(?:environment|services|concurrency):/m);
  }
  assert.equal(jobs.verify, `    name: verify (\${{ matrix.os }})\n    needs: [changes, rust, authority_fence, authority_fence_windows, linux_build, linux_test, windows_build, windows_test, ui]\n    if: \${{ always() }}\n    permissions:\n      actions: read\n      contents: read\n${matrix}    runs-on: ubuntu-latest\n    timeout-minutes: 12\n    steps:\n      - name: Require every Rust and UI worker to succeed\n        shell: pwsh\n        env:\n${Object.entries(gateEnv).map(([key, value]) => `          ${key}: ${value}\n`).join('')}        run: |\n${gate.replace(/^./gm, '          $&')}` + `      - name: Check out Windows nextest verifier
        if: ${evidenceIf}
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
        with:
          persist-credentials: false
      - name: Select Windows nextest artifacts
        if: ${evidenceIf}
        id: windows_artifacts
        env:
          GH_TOKEN: \${{ github.token }}
        run: |
          ids=()
          for shard in 1 2 3 4 5 6 7 8; do
            name="windows-nextest-$shard"
            artifact=$(gh api -X GET "repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/artifacts" \\
              -f "name=$name" -F per_page=2 --jq '
                select(.total_count == 1 and (.artifacts | length) == 1 and .artifacts[0].expired == false)
                | .artifacts[0] | "\\(.name):\\(.id)"')
            id="\${artifact#"$name:"}"
            if [[ "$artifact" != "$name:$id" || ! "$id" =~ ^[1-9][0-9]*$ ]]; then
              echo "Expected one current workflow artifact named $name" >&2
              exit 1
            fi
            ids+=("$id")
          done
          [[ $(printf '%s\\n' "\${ids[@]}" | sort -u | wc -l) -eq 8 ]] || exit 1
          printf 'ids=%s\\n' "$(IFS=,; printf '%s' "\${ids[*]}")" >> "$GITHUB_OUTPUT"
      - name: Download Windows nextest evidence
        if: ${evidenceIf}
        id: windows_evidence
        shell: bash
        env:
          GH_TOKEN: \${{ github.token }}
          WINDOWS_ARTIFACT_IDS: \${{ steps.windows_artifacts.outputs.ids }}
        run: |
          [[ "$WINDOWS_ARTIFACT_IDS" =~ ^[1-9][0-9]*(,[1-9][0-9]*){7}$ ]]
          IFS=, read -r -a ids <<< "$WINDOWS_ARTIFACT_IDS"
          directory=$(mktemp -d "$RUNNER_TEMP/windows-nextest-XXXXXX")
          # The ZIP verifier rejects files over 20 MiB. Read one extra byte to detect overflow.
          for shard in 1 2 3 4 5 6 7 8; do
            gh api "repos/$GITHUB_REPOSITORY/actions/artifacts/\${ids[shard - 1]}/zip" | head -c 20971521 > "$directory/windows-nextest-$shard.zip"
          done
          printf 'directory=%s\\n' "$directory" >> "$GITHUB_OUTPUT"
      - name: Verify Windows nextest execution coverage
        if: ${evidenceIf}
        env:
          WINDOWS_EVIDENCE_DIR: \${{ steps.windows_evidence.outputs.directory }}
        run: |
          python3 -I -B -m unittest discover -s tools/ci -p 'test_windows_nextest_evidence.py'
          python3 -I -B tools/ci/check-windows-nextest-evidence.py "$WINDOWS_EVIDENCE_DIR" "$GITHUB_RUN_ID" "$GITHUB_SHA" "$GITHUB_RUN_ATTEMPT"
`);
  assert.match(workflow, /^permissions:\n {2}contents: read\njobs:/m);
  assertHostedC14Quarantine(workflow);
});

test('the CI retry watcher executes only default-branch code with job-scoped permissions', () => {
  const retryWorkflow = readFileSync(new URL('../.github/workflows/ci-capacity-retry.yml', import.meta.url), 'utf8');
  assert.deepEqual(yaml.load(retryWorkflow, { schema: yaml.CORE_SCHEMA }), {
    name: 'CI runner capacity retry',
    on: { workflow_run: { workflows: ['CI'], types: ['completed'] } },
    permissions: {},
    jobs: {
      retry: {
        if: "(github.event.workflow_run.conclusion == 'failure' || github.event.workflow_run.conclusion == 'cancelled') && github.event.workflow_run.run_attempt < 3",
        'runs-on': 'ubuntu-latest',
        'timeout-minutes': 3,
        concurrency: { group: 'ci-capacity-retry-${{ github.event.workflow_run.id }}', 'cancel-in-progress': false },
        permissions: { actions: 'write', checks: 'read', contents: 'read' },
        steps: [
          { uses: checkout.slice('uses: '.length), with: { ref: '${{ github.sha }}', 'persist-credentials': false } },
          {
            name: 'Retry jobs cancelled by hosted macOS capacity',
            env: {
              GH_TOKEN: '${{ github.token }}',
              DEFAULT_BRANCH: '${{ github.event.repository.default_branch }}',
              CI_RUN_ID: '${{ github.event.workflow_run.id }}',
              CI_RUN_ATTEMPT: '${{ github.event.workflow_run.run_attempt }}',
            },
            run: 'node scripts/ci-capacity-retry.mjs',
          },
        ],
      },
    },
  });
});

test('the verify jobs download all eight shard IDs directly when one of 101 artifacts would fall on page two', () => {
  const steps = yaml.load(workflow, { schema: yaml.CORE_SCHEMA }).jobs.verify.steps;
  const select = steps.find(step => step.id === 'windows_artifacts').run;
  const download = steps.find(step => step.id === 'windows_evidence').run;
  let bash = 'bash';
  if (process.platform === 'win32') {
    const git = spawnSync('git', ['--exec-path'], { encoding: 'utf8' });
    assert.equal(git.status, 0, git.stderr);
    bash = resolve(git.stdout.trim(), '..', '..', '..', 'bin', 'bash.exe');
  }
  using scratch = mkdtempDisposableSync(join(tmpdir(), 'arxcovo-artifact-fixture-'));
  const fixture = String.raw`
    export GITHUB_REPOSITORY=fixture/arxcovo GITHUB_RUN_ID=54601
    export RUNNER_TEMP="$PWD" GITHUB_OUTPUT=selected.out
    for ((id=1; id<=101; id++)); do names[$id]="unrelated-$id"; done
    names[1]=windows-nextest-1
    names[15]=windows-nextest-2
    names[30]=windows-nextest-3
    names[44]=windows-nextest-4
    names[58]=windows-nextest-5
    names[72]=windows-nextest-6
    names[87]=windows-nextest-7
    names[101]=windows-nextest-8
    gh() {
      [[ "$1" == api ]]
      if [[ "$2" == -X ]]; then
        [[ "$3" == GET && "$4" == repos/fixture/arxcovo/actions/runs/54601/artifacts ]]
        [[ "$5" == -f && "$6" == name=* && "$7" == -F && "$8" == per_page=2 && "$9" == --jq ]]
        for ((id=1; id<=101; id++)); do
          local name="\${names[$id]}"
          if [[ "$6" == "name=$name" ]]; then
            printf '%s:%s\n' "$name" "$id"
            return
          fi
        done
        return 1
      fi
      [[ "$#" == 2 ]]
      case "$2" in
        repos/fixture/arxcovo/actions/artifacts/1/zip) printf 'archive 1' ;;
        repos/fixture/arxcovo/actions/artifacts/15/zip) printf 'archive 2' ;;
        repos/fixture/arxcovo/actions/artifacts/30/zip) printf 'archive 3' ;;
        repos/fixture/arxcovo/actions/artifacts/44/zip) printf 'archive 4' ;;
        repos/fixture/arxcovo/actions/artifacts/58/zip) printf 'archive 5' ;;
        repos/fixture/arxcovo/actions/artifacts/72/zip) printf 'archive 6' ;;
        repos/fixture/arxcovo/actions/artifacts/87/zip) printf 'archive 7' ;;
        repos/fixture/arxcovo/actions/artifacts/101/zip) printf 'archive 8' ;;
        *) return 1 ;;
      esac
    }
  `.replaceAll('\\${', '${');
  const check = String.raw`
    read -r selection < selected.out
    [[ "$selection" == ids=1,15,30,44,58,72,87,101 ]]
    export WINDOWS_ARTIFACT_IDS=1,15,30,44,58,72,87,101 GITHUB_OUTPUT=downloaded.out
  `;
  const result = spawnSync(bash, ['-seuo', 'pipefail'], {
    cwd: scratch.path,
    encoding: 'utf8',
    input: [fixture, select, check, download, String.raw`
      read -r output < downloaded.out
      directory=$(cut -d= -f2- <<< "$output")
      for shard in 1 2 3 4 5 6 7 8; do
        [[ $(cat "$directory/windows-nextest-$shard.zip") == "archive $shard" ]]
      done
    `].join('\n'),
    timeout: 30_000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
});

test('hosted C14 quarantine cannot widen past that single step', () => {
  assertHostedC14Quarantine(workflow);
  const probe = 'python3 -I -B tools/ci/m3-containers/delegated-build-probe.py';
  const mutants = [
    workflow.replace('        continue-on-error: true\n', ''),
    workflow.replace(
      '      - name: Hosted C16 live three-container acceptance\n',
      '      - name: Hosted C16 live three-container acceptance\n        continue-on-error: true\n',
    ),
    workflow.replace('      - run: npm run smoke\n', '      - run: npm run smoke\n        continue-on-error: true\n'),
    workflow.replace('continue-on-error: true', 'continue-on-error: false'),
    workflow.replace(probe, 'true'),
    workflow.replace('exit "$status"', 'exit 0'),
    workflow.replace(/ {10}echo "Hosted C14 target-authorized delegated build quarantined single case:.*\n/, ''),
    workflow.replace('timeout-minutes: 2\n        continue-on-error: true', 'timeout-minutes: 9\n        continue-on-error: true'),
    workflow.replace(probe, `# ${probe}`),
    workflow.replace(
      '      - name: Hosted C16 live three-container acceptance\n',
      '      -\n        "continue-on-error": true\n        name: Extra\n        run: "true"\n      - name: Hosted C16 live three-container acceptance\n',
    ),
    workflow.replace(
      '      - name: Hosted C16 live three-container acceptance\n',
      '      - name: Hosted C16 live three-container acceptance\n        "continue\\x2don-error": true\n',
    ),
    workflow.replace(
      '      - name: Hosted C16 live three-container acceptance\n',
      '      - name: Hosted C16 live three-container acceptance\n        Continue-On-Error: true\n',
    ),
  ];
  // YAML spellings that hide the key from text matching; the parsed guard alone must reject each.
  const structural = [
    '      -\n        {name: Extra, "continue\\x2don-error": true, run: "true"}\n',
    '      - ? "continue\\x2don-error"\n        : true\n        name: Extra\n        run: "true"\n',
    '      - !!str continue-on-error: true\n        name: Extra\n        run: "true"\n',
    '      - ? "continue-\\\n          on-error"\n        : true\n        name: Extra\n        run: "true"\n',
    '      - &extra {name: Extra, "continue\\u002don-error": true, run: "true"}\n      - *extra\n',
  ].map(extra => workflow.replace(
    '      - name: Hosted C16 live three-container acceptance\n',
    `${extra}      - name: Hosted C16 live three-container acceptance\n`,
  ));
  for (const mutant of [...mutants, ...structural]) {
    assert.notEqual(mutant, workflow);
    assert.throws(() => assertHostedC14Quarantine(mutant), assert.AssertionError);
  }
  assertParsedHostedC14Quarantine(workflow);
  for (const mutant of structural) {
    assert.doesNotThrow(() => yaml.load(mutant, { schema: yaml.CORE_SCHEMA }));
    assert.throws(() => assertParsedHostedC14Quarantine(mutant), assert.AssertionError);
  }
});

test('required gates accept only passing selected workers and workers a pull request explicitly skipped', () => {
  const step = yaml.load(workflow, { schema: yaml.CORE_SCHEMA }).jobs.verify.steps[0];
  assert.equal(step.run, gate);
  assert.deepEqual(step.env, gateEnv);
  assert.doesNotMatch(step.run, /\$\{\{/);
  const rustWorkers = ['rust', 'linux_build', 'linux_test', 'windows_build', 'windows_test', 'authority_fence', 'authority_fence_windows'];
  const order = ['rust', 'ui', ...rustWorkers.slice(1), 'changes'];
  assert.deepEqual([...order].sort(), [...ci.jobs.verify.needs].sort());
  // What a run looks like when every selected worker passes and the rest are skipped.
  const healthy = (run_rust, run_ui, event = 'pull_request') => ({
    ...Object.fromEntries(rustWorkers.map(name => [name, run_rust === 'true' ? 'success' : 'skipped'])),
    ui: run_ui === 'true' ? 'success' : 'skipped', changes: 'success', run_rust, run_ui, event,
  });
  const layouts = [healthy('true', 'true'), healthy('true', 'false'), healthy('false', 'true'), healthy('false', 'false')];
  const cases = [
    ...layouts.map(state => ({ state, passes: true })),
    ...['push', 'workflow_dispatch'].map(event => ({ state: healthy('true', 'true', event), passes: true })),
    // Every other result of every dependency fails, including a worker that ran when it should have been skipped.
    ...[...layouts, healthy('true', 'true', 'push')].flatMap(state => order.flatMap(name =>
      ['success', 'failure', 'cancelled', 'abandoned', 'skipped', ''].filter(status => status !== state[name])
        .map(status => ({ state: { ...state, [name]: status }, passes: false })))),
    // Only pull requests may skip, and a missing or malformed flag never excuses a worker.
    ...['push', 'workflow_dispatch', 'Pull_Request', ''].flatMap(event => layouts.slice(1).map(state => ({ state: { ...state, event }, passes: false }))),
    ...['', 'False', 'FALSE', ' false', '0', 'true'].flatMap(flag => ['run_rust', 'run_ui'].map(name =>
      ({ state: { ...layouts[3], [name]: flag }, passes: false }))),
    // A failed classifier publishes no flags and GitHub skips every worker.
    { state: { ...healthy('', ''), changes: 'failure' }, passes: false },
  ];
  const environments = cases.map(({ state }) => Object.fromEntries([
    ['EVENT_NAME', state.event], ['RUN_RUST', state.run_rust], ['RUN_UI', state.run_ui],
    ...order.map(name => [`RESULT_${name.toUpperCase()}`, state[name]]),
  ]));
  for (const environment of environments) assert.deepEqual(Object.keys(environment).sort(), Object.keys(gateEnv).sort());

  const directory = mkdtempSync(join(tmpdir(), 'arxcovo-workflow-gate-'));
  const gatePath = join(directory, 'gate.ps1');
  try {
    // A script file lets each gate use exit without ending the batch process.
    const batch = `
      $ErrorActionPreference = 'Stop'
      $environments = [Console]::In.ReadToEnd() | ConvertFrom-Json -AsHashtable
      $results = foreach ($environment in $environments) {
        foreach ($name in $environment.Keys) { [Environment]::SetEnvironmentVariable($name, $environment[$name]) }
        $LASTEXITCODE = 0
        $output = @(& $env:ARXCOVO_TEST_GATE)
        @{ status = $LASTEXITCODE; output = $output }
      }
      ConvertTo-Json -InputObject @($results) -Compress
    `;
    writeFileSync(gatePath, step.run);
    const timeout = 60_000;
    const result = spawnSync('pwsh', ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', batch], {
      encoding: 'utf8',
      env: { ...process.env, ARXCOVO_TEST_GATE: gatePath },
      input: JSON.stringify(environments),
      timeout,
    });
    assert.ok(!result.error, `PowerShell gate batch failed (timeout ${timeout} ms): ${result.error}`);
    assert.equal(result.signal, null, result.stderr);
    assert.equal(result.status, 0, result.stderr);
    const results = JSON.parse(result.stdout);
    assert.equal(results.length, cases.length);
    for (const [index, { state, passes }] of cases.entries()) {
      const detail = [...order, 'run_rust', 'run_ui', 'event'].map(name => `${name}=${state[name]}`).join(' ');
      assert.deepEqual(results[index], {
        status: passes ? 0 : 1,
        output: passes ? [] : [`::error title=verify-needs::dependency results: ${detail}`],
      }, detail);
    }
  } finally {
    rmSync(gatePath, { force: true });
    rmdirSync(directory);
  }
});

const authorityFenceDiscover = "python -I -B -m unittest discover -s tools/ci/authority-fence -p 'test_*.py'";
const authorityFenceCache = os => ({
  name: `Cache ${os} Rust dependencies`,
  if: `runner.os == '${os}' && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository))`,
  uses: 'Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0',
  with: {
    'shared-key': `${os.toLowerCase()}-deps-v1-\${{ hashFiles('Cargo.lock', 'vendor/libsqlite3-sys-0.35.0/**') }}-rust`,
    'env-vars': 'ImageOS ImageVersion',
    'cache-bin': 'false',
    'cache-workspace-crates': 'false',
    'save-if': 'false',
  },
});
const authorityFenceLinuxStep = {
  name: 'Test authority fence tooling and Linux compiler controls',
  shell: 'pwsh',
  run: `$env:TMP = Join-Path $env:RUNNER_TEMP 'arx-authority-fence'
$env:TEMP = $env:TMP
$env:TMPDIR = $env:TMP
New-Item -ItemType Directory -Force -Path $env:TMP | Out-Null
if (-not $env:CARGO_HOME) { $env:CARGO_HOME = Join-Path $HOME '.cargo' }
if (-not $env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR = Join-Path $env:GITHUB_WORKSPACE 'target' }
python -I -B scripts/check-bound-sqlite.py --check-loader-env
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
${authorityFenceDiscover} -v
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
`,
};

const authorityFenceWindowsStep = {
  name: 'Test authority fence tooling and compiler controls',
  shell: 'pwsh',
  run: authorityFenceLinuxStep.run.replace('$env:TMPDIR = $env:TMP\n', ''),
};

function assertAuthorityFenceOnLinuxAndWindows(workflowText) {
  const doc = yaml.load(workflowText, { schema: yaml.CORE_SCHEMA });
  const runs = Object.entries(doc.jobs).flatMap(([id, job]) => (job.steps ?? [])
    .filter(step => typeof step.run === 'string' && step.run.includes('tools/ci/authority-fence -p'))
    .map(step => ({ id, step })));
  assert.deepEqual(runs.map(({ id }) => id), ['authority_fence', 'authority_fence_windows']);
  const setup = [
    { uses: checkout.slice('uses: '.length) },
    { uses: 'dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8', with: { toolchain: '1.95.0' } },
  ];
  // Windows: a worker that only the changed-path flag can skip and that only reads the dependency cache of the
  // Windows build job. Its debug setting is part of that cache's key.
  const windows = doc.jobs.authority_fence_windows;
  assert.deepEqual(Object.keys(windows), ['name', 'needs', 'if', 'runs-on', 'timeout-minutes', 'env', 'steps']);
  assert.deepEqual([windows.needs, windows.if], [['changes'], "${{ needs.changes.outputs.rust == 'true' }}"]);
  assert.equal(windows.name, 'authority fence (windows-latest)');
  assert.equal(windows['runs-on'], 'windows-latest');
  assert.equal(windows['timeout-minutes'], 20);
  assert.deepEqual(windows.env, doc.jobs.windows_build.env);
  assert.deepEqual(windows.steps, [...setup, authorityFenceCache('Windows'), authorityFenceWindowsStep]);
  // Linux: the same against the Linux build job's cache, on the pinned Ubuntu
  // runner, so the x86_64 Linux probes execute.
  const linux = doc.jobs.authority_fence;
  assert.deepEqual(Object.keys(linux), ['name', 'needs', 'if', 'runs-on', 'timeout-minutes', 'env', 'steps']);
  assert.deepEqual([linux.needs, linux.if], [['changes'], "${{ needs.changes.outputs.rust == 'true' }}"]);
  assert.equal(linux.name, 'authority fence (ubuntu-latest)');
  assert.equal(linux['runs-on'], RUST_UBUNTU_RUNNER);
  assert.equal(linux['timeout-minutes'], 20);
  assert.deepEqual(linux.env, doc.jobs.linux_build.env);
  assert.deepEqual(linux.steps, [
    ...setup,
    authorityFenceCache('Linux'),
    authorityFenceLinuxStep,
  ]);
  // Every required verify gate waits for both fences and checks both results.
  assert.ok(doc.jobs.verify.needs.includes('authority_fence'));
  assert.ok(doc.jobs.verify.needs.includes('authority_fence_windows'));
  const gateStep = doc.jobs.verify.steps[0];
  for (const id of ['authority_fence', 'authority_fence_windows']) {
    assert.equal(gateStep.env[`RESULT_${id.toUpperCase()}`], `\${{ needs.${id}.result }}`);
    assert.match(gateStep.run, new RegExp(`^  ${id} = \\$rustWant$`, 'm'));
  }
}

test('authority fence unit tests and compiler probes run on Linux as well as Windows', () => {
  assertAuthorityFenceOnLinuxAndWindows(workflow);
  const block = id => workflow.match(new RegExp(`^ {2}${id}:\\n(?: {4}.*\\n|\\n)+`, 'm'))[0];
  const linux = block('authority_fence');
  const windows = block('authority_fence_windows');
  const mutate = (scope, from, to) => {
    assert.equal(workflow.split(scope).length, 2, 'mutation scope must be unique');
    assert.equal(scope.split(from).length, 2, `mutation anchor must be unique: ${from}`);
    assert.throws(() => assertAuthorityFenceOnLinuxAndWindows(workflow.replace(scope, () => scope.replace(from, () => to))),
      assert.AssertionError, to);
  };
  const exitCheck = '          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }\n';
  const linuxStep = `      - name: ${authorityFenceLinuxStep.name}\n`;
  const windowsStep = `      - name: ${authorityFenceWindowsStep.name}\n`;
  for (const [scope, runner, other, step] of [
    [linux, 'ubuntu-24.04', 'windows-latest', linuxStep],
    [windows, 'windows-latest', 'ubuntu-24.04', windowsStep],
  ]) {
    mutate(scope, scope, '');
    mutate(scope, `    runs-on: ${runner}\n`, `    runs-on: ${other}\n`);
    mutate(scope, `    runs-on: ${runner}\n`, '    runs-on: macos-latest\n');
    mutate(scope, "    if: ${{ needs.changes.outputs.rust == 'true' }}\n", '    if: ${{ false }}\n');
    mutate(scope, "    if: ${{ needs.changes.outputs.rust == 'true' }}\n", '');
    mutate(scope, step, `${step}        if: runner.os == 'macOS'\n`);
    mutate(scope, step, `${step}        continue-on-error: true\n`);
    mutate(scope, `${authorityFenceDiscover} -v\n`, `${authorityFenceDiscover.replace("'test_*.py'", "'test_check.py'")} -v\n`);
    mutate(scope, `${authorityFenceDiscover} -v\n${exitCheck}`, `${authorityFenceDiscover} -v\n          exit 0\n`);
    mutate(scope, 'python -I -B scripts/check-bound-sqlite.py --check-loader-env\n', 'python -I -B scripts/check-bound-sqlite.py\n');
    mutate(scope, ' && github.event.pull_request.head.repo.full_name == github.repository', '');
    mutate(scope, "          save-if: 'false'\n", "          save-if: 'true'\n");
    mutate(scope, "    env:\n      CARGO_PROFILE_DEV_DEBUG: '0'\n", '');
  }
  const verify = block('verify');
  mutate(verify, '[changes, rust, authority_fence, authority_fence_windows,', '[changes, rust, authority_fence_windows,');
  mutate(verify, '[changes, rust, authority_fence, authority_fence_windows,', '[changes, rust, authority_fence,');
  for (const id of ['authority_fence', 'authority_fence_windows']) {
    mutate(verify, `            ${id} = $rustWant\n`, '');
    mutate(verify, `            ${id} = $rustWant\n`, `            ${id} = 'skipped'\n`);
    mutate(verify, `\${{ needs.${id}.result }}`, 'success');
  }
});

test('the Linux Rust job runs the tracked Rust formatting check once and propagates its exit code', () => {
  assertTrackedRustfmt(workflow);
  const predicate = `        if: ${trackedRustfmt.if}\n`;
  const block = `      - name: ${trackedRustfmt.name}\n${predicate}        shell: pwsh\n        run: |\n${trackedRustfmt.run.replace(/^./gm, '          $&')}`;
  assert.ok(workflow.includes(block));
  for (const replacement of [
    '',
    block.replace(predicate, ''),
    block.replace(predicate, '        if: ${{ false }}\n'),
    block.replace('        shell: pwsh', '        continue-on-error: true\n        shell: pwsh'),
    block.replace('          exit $LASTEXITCODE', '          exit 0'),
  ]) {
    assert.throws(() => assertTrackedRustfmt(workflow.replace(block, replacement)), { code: 'ERR_ASSERTION' });
  }
});

const entryVerifierSteps = [
  {
    name: 'Check the Proof 3 entry verifier offline',
    env: { TMP: '${{ runner.temp }}', TEMP: '${{ runner.temp }}' },
    run: "python -I -B -m unittest discover -s tools/ci/entry_verify -p 'test_verify_entry.py'",
  },
  {
    name: 'Check the Proof 3 entry verifier on compiled x86_64 ELF fixtures',
    if: "runner.os == 'Linux'",
    env: { TMP: '${{ runner.temp }}', TEMP: '${{ runner.temp }}', ARX_ENTRY_VERIFY_REQUIRE_ELF: '1' },
    run: "python3 -I -B -m unittest discover -s tools/ci/entry_verify -p 'test_verify_entry_elf.py'",
  },
  {
    name: 'Build, audit and smoke-test the static B1 attestor entry',
    if: "runner.os == 'Linux'",
    shell: 'bash',
    env: { TMP: '${{ runner.temp }}', TEMP: '${{ runner.temp }}' },
    run: `set -euo pipefail
rustup target add x86_64-unknown-linux-musl
cargo build --locked --release --package arxcovo-b1 --target x86_64-unknown-linux-musl
b1="\${CARGO_TARGET_DIR:-target}/x86_64-unknown-linux-musl/release/arxcovo-b1"
python3 -I -B tools/ci/entry_verify/verify_entry.py "$b1" --allow-gate-write-symbol ARX_ENTRY_ROLE_GATE --gated-symbol arx_b1_role3_entry --role-gate arx_b1_role3_entry=arx_role_gate_b1_main:3
digest="$(sha256sum < "$b1")"
bytes="$(stat -c %s -- "$b1")"
printf 'PASS release arxcovo-b1 ELF64 x86-64 static PIE SHA-256 %s bytes=%s\\n' "\${digest%% *}" "$bytes"
python3 -I -B - "$b1" <<'PY'
import subprocess, sys
image, abi = sys.argv[1], "--unit-abi=d2-2"
# Role 3 is exactly argv ["arxcovo-b1", abi] with an empty envp; anything else exits 3.
# Standalone, with no launch slot or socket, the exact vector reaches B1's body, which refuses with 7.
cases = ((["arxcovo-b1", abi], {}, 7), (["arxcovo-b1"], {}, 3),
         (["arxcovo-b1", "--unit-abi=d2-0"], {}, 3), (["arxcovo-b1", abi, "x"], {}, 3),
         ([image, abi], {}, 3), (["arxcovo-b1", abi], {"A": "1"}, 3))
for argv, env, want in cases:
    got = subprocess.run(argv, executable=image, env=env, stdin=subprocess.DEVNULL).returncode
    if got != want:
        sys.exit(f"FAIL arxcovo-b1 argv={argv[1:]} env={sorted(env)} exited {got}, want {want}")
print(f"PASS arxcovo-b1 Role 3 smoke: {len(cases)} vectors")
PY
`,
  },
];

function assertEntryVerifierSteps(workflowText) {
  const rust = yaml.load(workflowText, { schema: yaml.CORE_SCHEMA }).jobs.rust;
  const names = entryVerifierSteps.map(step => step.name);
  const found = rust.steps.filter(step => names.includes(step.name));
  assert.deepEqual(found, entryVerifierSteps);
  const first = rust.steps.indexOf(found[0]);
  assert.equal(rust.steps[first + 1], found[1]);
  assert.equal(rust.steps[first + 2], found[2]);
  assert.equal(rust.steps[first - 1].name, 'Run the independent offline suites in parallel on Windows');
}

test('the Linux Rust job builds the static B1 attestor, audits its entry with the Role 3 gate and smoke-tests it', () => {
  assertEntryVerifierSteps(workflow);
  const head = "      - name: Build, audit and smoke-test the static B1 attestor entry\n        if: runner.os == 'Linux'\n";
  const build = '          cargo build --locked --release --package arxcovo-b1 --target x86_64-unknown-linux-musl\n';
  const gate = ' --role-gate arx_b1_role3_entry=arx_role_gate_b1_main:3\n';
  const digest = '          digest="$(sha256sum < "$b1")"\n';
  const size = '          bytes="$(stat -c %s -- "$b1")"\n';
  const accepted = '          cases = ((["arxcovo-b1", abi], {}, 7),';
  const strict = '          set -euo pipefail\n';
  for (const needle of [head, build, gate, digest, size, accepted, strict]) assert.ok(workflow.includes(needle), needle);
  for (const mutated of [
    workflow.replace(head, head.replace("runner.os == 'Linux'", "runner.os == 'macOS'")),
    workflow.replace(build, build.replace('--locked ', '')),
    workflow.replace(build, build.replace(' --release', '')),
    workflow.replace(gate, ' --role-gate arx_b1_role3_entry=arx_role_gate_b1_main:4\n'),
    workflow.replace(gate, '\n'),
    workflow.replace(digest, ''),
    workflow.replace(size, ''),
    workflow.replace('"${digest%% *}" "$bytes"', '"unknown" "$bytes"'),
    workflow.replace(accepted, '          cases = ((["arxcovo-b1", abi], {}, 3),'),
    workflow.replace(accepted, '          cases = ((["arxcovo-b1", abi], {}, 0),'),
    workflow.replace(strict, ''),
    workflow.replace(head, head.replace('        if:', '        continue-on-error: true\n        if:')),
  ]) {
    assert.notEqual(mutated, workflow);
    assert.throws(() => assertEntryVerifierSteps(mutated), { code: 'ERR_ASSERTION' });
  }
});

test('the Rust job runs the Proof 3 entry verifier offline on every OS and on compiled ELF fixtures on Linux', () => {
  assertEntryVerifierSteps(workflow);
  const offline = "        run: python -I -B -m unittest discover -s tools/ci/entry_verify -p 'test_verify_entry.py'\n";
  const offlineTemp = "      - name: Check the Proof 3 entry verifier offline\n        env:\n          TMP: ${{ runner.temp }}\n          TEMP: ${{ runner.temp }}\n";
  const elfIf = "      - name: Check the Proof 3 entry verifier on compiled x86_64 ELF fixtures\n        if: runner.os == 'Linux'\n";
  const require = "          ARX_ENTRY_VERIFY_REQUIRE_ELF: '1'\n";
  const elfRun = "-p 'test_verify_entry_elf.py'";
  for (const needle of [offline, offlineTemp, elfIf, require, elfRun]) assert.ok(workflow.includes(needle), needle);
  for (const mutated of [
    workflow.replace(offline, `        if: runner.os == 'Linux'\n${offline}`),
    workflow.replace(offline, offline.replace("'test_verify_entry.py'", "'test_*.py'")),
    workflow.replace(offlineTemp, offlineTemp.replace("          TEMP: ${{ runner.temp }}\n", '')),
    workflow.replace(elfIf, elfIf.replace("runner.os == 'Linux'", "runner.os == 'macOS'")),
    workflow.replace(require, ''),
    workflow.replace(elfRun, "-p 'test_verify_entry.py'"),
    workflow.replace(elfIf, elfIf.replace("        if:", '        continue-on-error: true\n        if:')),
  ]) {
    assert.notEqual(mutated, workflow);
    assert.throws(() => assertEntryVerifierSteps(mutated), { code: 'ERR_ASSERTION' });
  }
});

const entryProofStep = {
  name: 'Check the Proof 3 entry lifecycle harness offline',
  env: { TMP: '${{ runner.temp }}', TEMP: '${{ runner.temp }}' },
  run: "python -I -B -m unittest discover -s tools/ci/entry_proof -p 'test_*.py' -v",
};

function assertEntryProofStep(workflowText) {
  const rust = yaml.load(workflowText, { schema: yaml.CORE_SCHEMA }).jobs.rust;
  const found = rust.steps.filter(step => step.name === entryProofStep.name);
  assert.deepEqual(found, [entryProofStep]);
  const index = rust.steps.indexOf(found[0]);
  assert.equal(rust.steps[index - 1].name, 'Build, audit and smoke-test the static B1 attestor entry');
  assert.equal(rust.steps.filter(step => String(step.run ?? '').includes('tools/ci/entry_proof')).length, 1);
}

test('the Rust job runs the Proof 3 entry lifecycle harness offline on every OS, after the B1 attestor', () => {
  assertEntryProofStep(workflow);
  const head = '      - name: Check the Proof 3 entry lifecycle harness offline\n';
  const run = "        run: python -I -B -m unittest discover -s tools/ci/entry_proof -p 'test_*.py' -v\n";
  const temp = '          TEMP: ${{ runner.temp }}\n';
  const block = `${head}        env:\n          TMP: \${{ runner.temp }}\n${temp}${run}`;
  assert.ok(workflow.includes(block));
  for (const mutated of [
    workflow.replace(block, ''),
    workflow.replace(block, block.replace(head, `${head}        if: runner.os == 'Linux'\n`)),
    workflow.replace(block, block.replace(head, `${head}        continue-on-error: true\n`)),
    workflow.replace(block, block.replace(temp, '')),
    workflow.replace(block, block.replace("-p 'test_*.py'", "-p 'test_workflow.py'")),
    workflow.replace(block, block.replace(' -I -B', '')),
    workflow.replace(block, block.replace('tools/ci/entry_proof', 'tools/ci/paired_nss')),
  ]) {
    assert.notEqual(mutated, workflow);
    assert.throws(() => assertEntryProofStep(mutated), { code: 'ERR_ASSERTION' });
  }
});

const b1RefusalSteps = [
  {
    name: 'Check the privileged B1 refusal harness offline',
    env: { TMP: '${{ runner.temp }}', TEMP: '${{ runner.temp }}' },
    run: "python -I -B -m unittest discover -s tools/ci/b1_refusals -p 'test_*.py' -v",
  },
  {
    name: 'Run the privileged B1 transition harness on the disposable runner',
    if: "runner.os == 'Linux' && matrix.os == 'ubuntu-latest' && runner.environment == 'github-hosted'",
    shell: 'bash',
    env: { TMP: '${{ runner.temp }}', TEMP: '${{ runner.temp }}' },
    run: `set -euo pipefail
# Nothing privileged runs unless this is the hosted Ubuntu leg of this repository's ci.yml run.
[ "\${RUNNER_ENVIRONMENT:-}" = github-hosted ] || { echo "REFUSED: not a GitHub-hosted runner" >&2; exit 1; }
[ "\${ImageOS:-}" = ubuntu24 ] || { echo "REFUSED: not the hosted Ubuntu 24.04 image" >&2; exit 1; }
[ "\${GITHUB_REPOSITORY:-}" = Dytschgo/arxcovo ] || { echo "REFUSED: foreign repository" >&2; exit 1; }
case "\${GITHUB_WORKFLOW_REF:-}" in
  Dytschgo/arxcovo/.github/workflows/ci.yml@*) ;;
  *) echo "REFUSED: foreign workflow ref" >&2; exit 1 ;;
esac
case "\${GITHUB_RUN_ID:-}" in
  ''|*[!0-9]*) echo "REFUSED: no numeric run ID" >&2; exit 1 ;;
esac
b1="\${CARGO_TARGET_DIR:-target}/x86_64-unknown-linux-musl/release/arxcovo-b1"
probe="$RUNNER_TEMP/arxcovo-b1-probe"
rustc --edition 2024 -C opt-level=1 --target x86_64-unknown-linux-musl -C target-feature=+crt-static -C relocation-model=pie -o "$probe" tools/ci/b1_refusals/probe.rs
sudo -n --preserve-env=CI,GITHUB_ACTIONS,RUNNER_ENVIRONMENT,RUNNER_OS,RUNNER_ARCH,GITHUB_REPOSITORY,GITHUB_JOB,GITHUB_WORKFLOW_REF,GITHUB_RUN_ID,ImageOS /usr/bin/python3 -I -B tools/ci/b1_refusals/harness.py "$b1" "$probe"
`,
  },
];

const b1RunnerGuards = [
  '[ "${RUNNER_ENVIRONMENT:-}" = github-hosted ]',
  '[ "${ImageOS:-}" = ubuntu24 ]',
  '[ "${GITHUB_REPOSITORY:-}" = Dytschgo/arxcovo ]',
  'Dytschgo/arxcovo/.github/workflows/ci.yml@*) ;;',
  "''|*[!0-9]*) echo \"REFUSED: no numeric run ID\" >&2; exit 1 ;;",
];

function assertB1RefusalSteps(workflowText) {
  const rust = yaml.load(workflowText, { schema: yaml.CORE_SCHEMA }).jobs.rust;
  const found = rust.steps.filter(step => b1RefusalSteps.some(pinned => pinned.name === step.name));
  assert.deepEqual(found, b1RefusalSteps);
  const first = rust.steps.indexOf(found[0]);
  assert.equal(rust.steps[first - 1].name, 'Check the Proof 3 entry lifecycle harness offline');
  assert.equal(rust.steps[first + 1], found[1]);
  assert.equal(rust.steps.filter(step => String(step.run ?? '').includes('tools/ci/b1_refusals')).length, 2);
  // The job keeps no Git credential on disk, and every runner guard precedes the one `sudo -n`.
  assert.deepEqual(rust.steps[0], { uses: checkout.slice('uses: '.length), with: { 'persist-credentials': false } });
  const run = found[1].run;
  assert.equal(run.split('sudo ').length, 2);
  for (const guard of b1RunnerGuards) assert.ok(run.indexOf(guard) >= 0 && run.indexOf(guard) < run.indexOf('sudo -n '), guard);
}

test('the Rust job runs the privileged B1 transition harness only on the hosted Ubuntu leg, guarded before sudo', () => {
  assertB1RefusalSteps(workflow);
  const guard = 'sudo -n --preserve-env=CI,GITHUB_ACTIONS,RUNNER_ENVIRONMENT,RUNNER_OS,RUNNER_ARCH,GITHUB_REPOSITORY,GITHUB_JOB,GITHUB_WORKFLOW_REF,GITHUB_RUN_ID,ImageOS ';
  const head = "      - name: Run the privileged B1 transition harness on the disposable runner\n        if: runner.os == 'Linux' && matrix.os == 'ubuntu-latest' && runner.environment == 'github-hosted'\n";
  const credentials = "      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262\n        with:\n          persist-credentials: false\n      - uses: dtolnay";
  const images = 'harness.py "$b1" "$probe"';
  for (const needle of [guard, head, credentials, images, ...b1RunnerGuards]) assert.ok(workflow.includes(needle), needle);
  for (const mutated of [
    workflow.replace(head, head.replace("runner.os == 'Linux'", "runner.os == 'macOS'")),
    workflow.replace(head, head.replace(" && matrix.os == 'ubuntu-latest'", '')),
    workflow.replace(head, head.replace(" && runner.environment == 'github-hosted'", '')),
    workflow.replace(head, head.replace('        if:', '        continue-on-error: true\n        if:')),
    workflow.replace(credentials, credentials.replace('        with:\n          persist-credentials: false\n', '')),
    workflow.replace(credentials, credentials.replace('false', 'true')),
    workflow.replace(guard, guard.replace('RUNNER_ENVIRONMENT,', '')),
    workflow.replace(guard, guard.replace(',ImageOS', '')),
    workflow.replace(guard, guard.replace('sudo -n ', 'sudo ')),
    workflow.replace(guard, 'sudo -E '),
    workflow.replace(images, 'harness.py "$b1"'),
    ...b1RunnerGuards.map(needle => workflow.replace(needle, 'true')),
    workflow.replace("-s tools/ci/b1_refusals -p 'test_*.py' -v", "-s tools/ci/b1_refusals -p 'test_none.py' -v"),
  ]) {
    assert.notEqual(mutated, workflow);
    assert.throws(() => assertB1RefusalSteps(mutated), { code: 'ERR_ASSERTION' });
  }
});

const entryProofWorkflow = readFileSync(new URL('../.github/workflows/linux-entry-proof-live.yml', import.meta.url), 'utf8').replaceAll('\r\n', '\n');

function assertEntryProofWorkflow(text) {
  const parsed = yaml.load(text, { schema: yaml.CORE_SCHEMA });
  assert.deepEqual(Object.keys(parsed.on), ['workflow_dispatch', 'pull_request']);
  assert.deepEqual(parsed.on.workflow_dispatch.inputs.expected_sha.required, true);
  assert.deepEqual(parsed.on.workflow_dispatch.inputs.expected_sha.type, 'string');
  assert.deepEqual(parsed.on.pull_request, {
    branches: ['main'],
    paths: ['.github/workflows/linux-entry-proof-live.yml', 'tools/ci/entry_proof/**'],
  });
  assert.deepEqual(parsed.permissions, { contents: 'read', actions: 'read' });
  assert.deepEqual(Object.keys(parsed.jobs), ['contract', 'sizing', 'live']);
  const { contract, sizing, live } = parsed.jobs;
  for (const job of [contract, sizing, live]) {
    assert.equal(job['runs-on'], 'ubuntu-latest');
    assert.equal(job.permissions, undefined);
    assert.equal(job['continue-on-error'], undefined);
    const uses = job.steps.filter(step => step.uses).map(step => step.uses);
    assert.deepEqual(uses, ['actions/checkout@11d5960a326750d5838078e36cf38b85af677262']);
    const checkoutStep = job.steps.find(step => step.uses);
    assert.deepEqual({ ...checkoutStep.with }, { ref: '${{ github.sha }}', 'fetch-depth': 1, 'persist-credentials': false });
    for (const guard of ["github.repository == 'Dytschgo/arxcovo'", "github.event.repository.visibility == 'public'",
      'github.event.repository.private == false', 'github.event.repository.fork == false']) {
      assert.ok(job.if.includes(guard), guard);
    }
    if (job === sizing) {
      assert.equal(sizing.if, contract.if);
      assert.equal(sizing['timeout-minutes'], 11);
      assert.deepEqual(sizing.strategy, { 'fail-fast': false, matrix: { cold: [1, 2] } });
      assert.equal(sizing.steps.length, 3);
      assert.ok(sizing.steps[0].run.includes('time.monotonic_ns()'));
      assert.equal(sizing.steps[1], checkoutStep);
      assert.deepEqual(sizing.steps[2], {
        name: 'Measure cold build through sealed readback without booting',
        run: '/usr/bin/python3 -I -B -S tools/ci/entry_proof/size.py',
      });
      assert.ok(!JSON.stringify(sizing).includes('github.token'));
      continue;
    }
    assert.equal(job.steps.filter(step => JSON.stringify(step).includes('github.token')).length, 1);
    assert.deepEqual(job.steps.at(-1).env?.GH_TOKEN, '${{ github.token }}');
  }
  assert.ok(contract.if.startsWith("github.event_name == 'pull_request'"));
  assert.ok(contract.if.includes('github.event.pull_request.head.repo.full_name == github.repository'));
  assert.deepEqual(contract.steps.filter(step => step.run).map(step => step.run), [
    "/usr/bin/python3 -I -B -m unittest discover -s tools/ci/entry_proof -p 'test_*.py' -v",
    '/usr/bin/python3 -I -B -S tools/ci/entry_proof/dispatch.py',
  ]);
  for (const guard of ["github.event_name == 'workflow_dispatch'", "github.actor == 'Dytschgo'",
    "github.triggering_actor == 'Dytschgo'", "github.ref == 'refs/heads/main'", 'github.run_attempt == 1',
    'github.sha == inputs.expected_sha', 'github.workflow_sha == inputs.expected_sha']) {
    assert.ok(live.if.includes(guard), guard);
  }
  assert.equal(live['timeout-minutes'], 15);
  assert.deepEqual(live.concurrency, { group: 'entry-proof-live-${{ github.sha }}', 'cancel-in-progress': false });
  assert.equal(live.env.ARX_EXPECTED_SHA, '${{ inputs.expected_sha }}');
  assert.equal(live.steps.length, 3);
  assert.ok(live.steps[0].run.includes('time.monotonic_ns()') && live.steps[0].run.includes('ARX_HOSTED_START_NS'));
  assert.ok(live.steps[1].uses);
  assert.equal(live.steps[2].run, '/usr/bin/python3 -I -B -S tools/ci/entry_proof/live.py');
  for (const forbidden of ['sudo', 'self-hosted', 'secrets.', 'pull_request_target', '||', 'kvm']) {
    assert.ok(!text.includes(forbidden), forbidden);
  }
}

test('the entry lifecycle live workflow admits one owner dispatch of main and only non-launching checks on PRs', () => {
  assertEntryProofWorkflow(entryProofWorkflow);
  for (const [from, to] of [
    ['cold: [1, 2]', 'cold: [1]'],
    ['entry_proof/size.py', 'entry_proof/live.py'],
    ['github.run_attempt == 1 &&', 'github.run_attempt >= 1 &&'],
    ["github.actor == 'Dytschgo' && ", ''],
    ['    timeout-minutes: 15\n', '    timeout-minutes: 30\n'],
    ['  actions: read\n', '  actions: write\n'],
    ['actions/checkout@11d5960a326750d5838078e36cf38b85af677262\n        timeout-minutes: 2', 'actions/checkout@v4\n        timeout-minutes: 2'],
    ['          persist-credentials: false\n      - name: Verify', '          persist-credentials: true\n      - name: Verify'],
    ['        run: /usr/bin/python3 -I -B -S tools/ci/entry_proof/dispatch.py\n', '        run: /usr/bin/python3 -I -B -S tools/ci/entry_proof/live.py\n'],
    ['      - tools/ci/entry_proof/**\n', ''],
    ['github.workflow_sha == inputs.expected_sha', 'true'],
    ['      cancel-in-progress: false\n', '      cancel-in-progress: true\n'],
  ]) {
    const mutated = entryProofWorkflow.replace(from, to);
    assert.notEqual(mutated, entryProofWorkflow, from);
    assert.throws(() => assertEntryProofWorkflow(mutated), { code: 'ERR_ASSERTION' }, from);
  }
});

// The suites behind run-parallel-steps.py, pinned here like the steps they used to be.
test('the parallel groups keep every offline suite with its exact command, flags, environment and temp directory', () => {
  const py = (args, extra) => ({ run: ['python', '-I', ...args.split(' ')], ...extra });
  const suite = (folder, pattern, extra) => py(`-B -m unittest discover -s ${folder} -p ${pattern}`, extra);
  const verbose = (folder, extra) => py(`-B -m unittest discover -s ${folder} -v`, extra);
  const runner = { temp: 'runner' };
  const common = {
    'Check the Session 2 scoped root runner offline': suite('tools/session2_runner', 'test_*.py'),
    'Check the shipping credential observer offline': suite('tools/shipping_trace', 'test_*.py'),
    'Check the QEMU DNS fence harness offline': suite('tools/fence-test', 'test_*.py'),
    'Pure Unix experiment guards (no provisioning)': py('-m unittest discover -s tools/unix-exec-validation -p test_*.py'),
    'Pin Windows cluster quarantine scope': py('-m unittest discover -s tools/ci -p test_windows_cluster_quarantine*.py'),
    'Check the Linux trace guest image builder with offline fixtures': suite('scripts', 'test_build_linux_trace_guest_image.py', runner),
    'Pin hosted guest PowerShell quarantine scope': suite('tools/ci', 'test_guest_ps_quarantine.py'),
    'Check static acceptance observers with fake transports': suite('tools/acceptance', 'test_static_witness.py'),
    'Check the open-minimal fixture responder without a guest': verbose('tools/acceptance/g3_fixture'),
    'Check Sentinel installed-path preflight with offline fixtures': suite('scripts', 'test_sentinel_installed_paths.py'),
    'Check the Linux release build script with offline fixtures': suite('scripts', 'test_build_linux_release.py', runner),
    'Check the Linux writer manifest renderer with offline fixtures': suite('scripts', 'test_render_linux_writer_manifest.py', runner),
    'Check static SQLite staging and reporter offline': suite('tools/ci', 'test_linux_static_sqlite.py', runner),
  };
  const expected = {
    'rust-linux': {
      ...common,
      'Test the G3 observer receiver and mailbox relay': verbose('tools/acceptance/g3_observer', { env: { ARX_OBSERVER_SOCKET_TEST: '1' } }),
    },
    'rust-windows': {
      ...common,
      'Test paused-trial ACL rollback on a scratch bundle': { pwsh: './tools/acceptance/test-paused-trial-acl.ps1' },
    },
    'ui-windows': {
      'Test click-only G3 launchers without elevation': { pwsh: './scripts/g3-stage/test-g3-launch.ps1 -ScratchRoot $env:TEMP', ...runner },
      'Test the G3 observer receiver and mailbox relay': verbose('tools/acceptance/g3_observer'),
      'Test the M2 acceptance relay with synthetic clients': verbose('tools/acceptance/m2'),
      'Test isolated G3 staging guards without provisioning': { pwsh: './scripts/g3-stage/test-g3-stage.ps1 -ScratchRoot $env:TEMP', ...runner },
      'Test G2 evidence collection with fixtures': { pwsh: './tools/acceptance/g2/test-evidence.ps1 -ScratchRoot $env:TEMP', ...runner },
      'Test the G2 owner batch with fixtures': { pwsh: './tools/acceptance/g2/test-owner-batch.ps1' },
      'Test the G2 MCP probe': py('-B -m unittest discover -s tools/acceptance/g2 -p test_mcp_probe.py -v'),
    },
  };
  assert.deepEqual(Object.fromEntries(Object.entries(parallel.groups).map(([group, keys]) => [
    group, Object.fromEntries(keys.map(key => { const { name, ...task } = parallel.tasks[key]; return [name, task]; })),
  ])), expected);
  // Each group runs once, in its own job; no step hides a failure.
  for (const [group, job] of [['rust-linux', 'rust'], ['rust-windows', 'rust'], ['ui-windows', 'ui']]) {
    const command = `python -I -B tools/ci/run-parallel-steps.py ${group}`;
    assert.equal(workflow.split(command).length, 2, group);
    assert.equal(ci.jobs[job].steps.filter(step => step.run === command).length, 1, group);
  }
});

test('Rust retains every native, Python and package validation with exact commands, predicates, actions and phase order', () => {
  assert.deepEqual(steps('rust'), [
    `${checkout}
        with:
          persist-credentials: false`,
    `uses: dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8
        with:
          toolchain: 1.95.0
          components: \${{ runner.os == 'Linux' && 'rustfmt, clippy' || 'clippy' }}`,
    `name: Cache Windows Rust dependencies
        if: runner.os == 'Windows' && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository))
        uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2.9.3
        with:
          shared-key: windows-deps-v1-\${{ hashFiles('Cargo.lock', 'vendor/libsqlite3-sys-0.35.0/**') }}-rust
          env-vars: ImageOS ImageVersion
          cache-bin: 'false'
          cache-workspace-crates: 'false'
          save-if: 'false'`,
    `name: Cache Linux Rust dependencies
        if: runner.os == 'Linux' && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository))
        uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2.9.3
        with:
          shared-key: linux-deps-v1-\${{ hashFiles('Cargo.lock', 'vendor/libsqlite3-sys-0.35.0/**') }}-rust
          env-vars: ImageOS ImageVersion
          cache-bin: 'false'
          cache-workspace-crates: 'false'
          save-if: 'false'`,
    `name: Cache macOS Rust dependencies
        if: runner.os == 'macOS' && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository))
        uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2.9.3
        with:
          key: macos-deps-v1
          env-vars: ImageOS ImageVersion
          cache-bin: 'false'
          cache-workspace-crates: 'false'
          save-if: \${{ github.ref == 'refs/heads/main' }}`,
    `uses: taiki-e/install-action@cfdb7ed4ccc7c7dce37759eae89dc5674b469b39
        if: runner.os == 'macOS'
        with:
          tool: cargo-nextest@0.9.151`,
    `name: Compile fixed A4 helper without execution
        if: runner.os == 'Linux'
        run: |
          python3 -I -B -m unittest discover -s tools/unix-exec-validation/a4-helper -p 'test_build.py'
          python3 -I -B tools/unix-exec-validation/a4-helper/build.py linux-candidate`,
    `name: Bounded read-only Unix manager observations
        if: runner.os == 'Linux'
        run: |
          python3 -m unittest discover -s tools/ci -p 'test_observe_manager.py'
          python3 tools/ci/observe_manager.py`,
    `name: Bounded fixed macOS absence observation
        if: runner.os == 'macOS'
        run: |
          python3 -B -m unittest discover -s tools/ci -p 'test_observe_launchd_absence.py'
          python3 -B tools/ci/observe_launchd_absence.py`,
    `name: Bounded read-only Ubuntu DNS observations
        if: runner.os == 'Linux'
        run: |
          python3 -m unittest discover -s tools/ci -p 'test_observe_dns.py'
          python3 tools/ci/observe_dns.py`,
    `name: Test the parallel step runner
        if: runner.os != 'macOS'
        run: python -I -B -m unittest discover -s tools/ci -p 'test_run_parallel_steps.py' -v`,
    `name: Run the independent offline suites in parallel on Linux
        if: runner.os == 'Linux'
        run: python -I -B tools/ci/run-parallel-steps.py rust-linux`,
    `name: Run the independent offline suites in parallel on Windows
        if: runner.os == 'Windows'
        run: python -I -B tools/ci/run-parallel-steps.py rust-windows`,
    `name: Check the Proof 3 entry verifier offline
        env:
          TMP: \${{ runner.temp }}
          TEMP: \${{ runner.temp }}
        run: python -I -B -m unittest discover -s tools/ci/entry_verify -p 'test_verify_entry.py'`,
    `name: Check the Proof 3 entry verifier on compiled x86_64 ELF fixtures
        if: runner.os == 'Linux'
        env:
          TMP: \${{ runner.temp }}
          TEMP: \${{ runner.temp }}
          ARX_ENTRY_VERIFY_REQUIRE_ELF: '1'
        run: python3 -I -B -m unittest discover -s tools/ci/entry_verify -p 'test_verify_entry_elf.py'`,
    `name: Build, audit and smoke-test the static B1 attestor entry
        if: runner.os == 'Linux'
        shell: bash
        env:
          TMP: \${{ runner.temp }}
          TEMP: \${{ runner.temp }}
        run: |
          set -euo pipefail
          rustup target add x86_64-unknown-linux-musl
          cargo build --locked --release --package arxcovo-b1 --target x86_64-unknown-linux-musl
          b1="\${CARGO_TARGET_DIR:-target}/x86_64-unknown-linux-musl/release/arxcovo-b1"
          python3 -I -B tools/ci/entry_verify/verify_entry.py "$b1" --allow-gate-write-symbol ARX_ENTRY_ROLE_GATE --gated-symbol arx_b1_role3_entry --role-gate arx_b1_role3_entry=arx_role_gate_b1_main:3
          digest="$(sha256sum < "$b1")"
          bytes="$(stat -c %s -- "$b1")"
          printf 'PASS release arxcovo-b1 ELF64 x86-64 static PIE SHA-256 %s bytes=%s\\n' "\${digest%% *}" "$bytes"
          python3 -I -B - "$b1" <<'PY'
          import subprocess, sys
          image, abi = sys.argv[1], "--unit-abi=d2-2"
          # Role 3 is exactly argv ["arxcovo-b1", abi] with an empty envp; anything else exits 3.
          # Standalone, with no launch slot or socket, the exact vector reaches B1's body, which refuses with 7.
          cases = ((["arxcovo-b1", abi], {}, 7), (["arxcovo-b1"], {}, 3),
                   (["arxcovo-b1", "--unit-abi=d2-0"], {}, 3), (["arxcovo-b1", abi, "x"], {}, 3),
                   ([image, abi], {}, 3), (["arxcovo-b1", abi], {"A": "1"}, 3))
          for argv, env, want in cases:
              got = subprocess.run(argv, executable=image, env=env, stdin=subprocess.DEVNULL).returncode
              if got != want:
                  sys.exit(f"FAIL arxcovo-b1 argv={argv[1:]} env={sorted(env)} exited {got}, want {want}")
          print(f"PASS arxcovo-b1 Role 3 smoke: {len(cases)} vectors")
          PY`,
    `name: Check the Proof 3 entry lifecycle harness offline
        env:
          TMP: \${{ runner.temp }}
          TEMP: \${{ runner.temp }}
        run: python -I -B -m unittest discover -s tools/ci/entry_proof -p 'test_*.py' -v`,
    `name: Check the privileged B1 refusal harness offline
        env:
          TMP: \${{ runner.temp }}
          TEMP: \${{ runner.temp }}
        run: python -I -B -m unittest discover -s tools/ci/b1_refusals -p 'test_*.py' -v`,
    `name: Run the privileged B1 transition harness on the disposable runner
        if: runner.os == 'Linux' && matrix.os == 'ubuntu-latest' && runner.environment == 'github-hosted'
        shell: bash
        env:
          TMP: \${{ runner.temp }}
          TEMP: \${{ runner.temp }}
        run: |
          set -euo pipefail
          # Nothing privileged runs unless this is the hosted Ubuntu leg of this repository's ci.yml run.
          [ "\${RUNNER_ENVIRONMENT:-}" = github-hosted ] || { echo "REFUSED: not a GitHub-hosted runner" >&2; exit 1; }
          [ "\${ImageOS:-}" = ubuntu24 ] || { echo "REFUSED: not the hosted Ubuntu 24.04 image" >&2; exit 1; }
          [ "\${GITHUB_REPOSITORY:-}" = Dytschgo/arxcovo ] || { echo "REFUSED: foreign repository" >&2; exit 1; }
          case "\${GITHUB_WORKFLOW_REF:-}" in
            Dytschgo/arxcovo/.github/workflows/ci.yml@*) ;;
            *) echo "REFUSED: foreign workflow ref" >&2; exit 1 ;;
          esac
          case "\${GITHUB_RUN_ID:-}" in
            ''|*[!0-9]*) echo "REFUSED: no numeric run ID" >&2; exit 1 ;;
          esac
          b1="\${CARGO_TARGET_DIR:-target}/x86_64-unknown-linux-musl/release/arxcovo-b1"
          probe="$RUNNER_TEMP/arxcovo-b1-probe"
          rustc --edition 2024 -C opt-level=1 --target x86_64-unknown-linux-musl -C target-feature=+crt-static -C relocation-model=pie -o "$probe" tools/ci/b1_refusals/probe.rs
          sudo -n --preserve-env=CI,GITHUB_ACTIONS,RUNNER_ENVIRONMENT,RUNNER_OS,RUNNER_ARCH,GITHUB_REPOSITORY,GITHUB_JOB,GITHUB_WORKFLOW_REF,GITHUB_RUN_ID,ImageOS /usr/bin/python3 -I -B tools/ci/b1_refusals/harness.py "$b1" "$probe"`,
    `if: runner.os == 'Linux'
        run: cargo fmt --all --check`,
    `name: Check tracked Rust formatting
        if: runner.os == 'Linux'
        shell: pwsh
        run: |
          python -I -B -m unittest discover -s tools/ci -p test_tracked_rustfmt.py
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          python -I -B tools/ci/check-tracked-rustfmt.py
          exit $LASTEXITCODE`,
    `name: Verify pinned SQLite binding build
        if: runner.os == 'macOS'
        shell: pwsh
        run: |
          $ErrorActionPreference = 'Stop'
          $proofRoot = Join-Path $env:RUNNER_TEMP 'arx-bound-sqlite'
          $env:TMP = Join-Path $proofRoot 'tmp'
          $env:TEMP = $env:TMP
          if (-not $env:CARGO_HOME) { $env:CARGO_HOME = Join-Path $HOME '.cargo' }
          if (-not $env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR = Join-Path $env:GITHUB_WORKSPACE 'target' }
          New-Item -ItemType Directory -Force -Path $proofRoot,$env:TMP | Out-Null
          foreach ($name in @('TMP','TEMP','CARGO_HOME','CARGO_TARGET_DIR')) {
            $value = [Environment]::GetEnvironmentVariable($name)
            if ($value.Contains("\`n") -or $value.Contains("\`r")) { throw 'Invalid build path' }
            Add-Content -LiteralPath $env:GITHUB_ENV -Value "$name=$value"
            Write-Output "$name=$value"
          }
          $metadata = Join-Path $proofRoot 'metadata.json'
          $messages = Join-Path $proofRoot 'build-messages.jsonl'
          python -I -B -m unittest discover -s scripts -p 'test_bound_sqlite_loader.py'
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          python -I -B scripts/check-bound-sqlite.py --check-loader-env
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          cargo metadata --locked --format-version 1 > $metadata
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          python -I -B scripts/check-bound-sqlite.py --check-loader-env
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          cargo check --workspace --all-targets --locked --message-format=json-render-diagnostics > $messages
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          python -I -B scripts/check-bound-sqlite.py --metadata $metadata --build-messages $messages --self-test
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          Get-FileHash -Algorithm SHA256 -LiteralPath $metadata,$messages | Format-List
          rustc --version --verbose
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          python -I -B scripts/check-bound-sqlite.py --check-loader-env
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          cargo --version --verbose
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }`,
    `name: Preflight loader environment and lint Rust
        if: runner.os == 'macOS'
        shell: pwsh
        run: |
          python -I -B scripts/check-bound-sqlite.py --check-loader-env
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          cargo clippy --workspace --all-targets --locked -- -D warnings
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }`,
    `name: Preflight loader environment and lint Linux Rust
        if: runner.os == 'Linux'
        shell: pwsh
        run: |
          if (-not $env:CARGO_HOME) { $env:CARGO_HOME = Join-Path $HOME '.cargo' }
          python -I -B scripts/check-bound-sqlite.py --check-loader-env
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          cargo clippy --workspace --all-targets --locked -- -D warnings
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }`,
    `name: Preflight loader environment and lint Windows Rust
        if: runner.os == 'Windows'
        shell: pwsh
        run: |
          if (-not $env:CARGO_HOME) { $env:CARGO_HOME = Join-Path $HOME '.cargo' }
          python -I -B scripts/check-bound-sqlite.py --check-loader-env
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          cargo clippy --workspace --all-targets --locked -- -D warnings
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }`,
    `name: Read-only macOS stock-directory observations
        if: runner.os == 'macOS'
        shell: pwsh
        run: |
          python -I -B scripts/check-bound-sqlite.py --check-loader-env
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          cargo test -p arxd --locked --lib service::native::stock_directory_observations::fixed_system_directory_observations -- --exact --nocapture
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }`,
    `name: Preflight loader environment and run workspace tests
        if: runner.os == 'macOS'
        shell: pwsh
        run: |
          python -I -B scripts/check-bound-sqlite.py --check-loader-env
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          $python = @(Get-Command -Name python3 -CommandType Application -ErrorAction Stop)[0].Source
          & $python -I -B -c "import sys; raise SystemExit(0 if sys.version_info[0] == 3 else 1)"
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          $env:ARX_TEST_NETWORK_PROBE_PYTHON = $python
          Write-Output "ARX_TEST_NETWORK_PROBE_PYTHON=$python"
          cargo nextest run --workspace --locked
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }`,
    `name: Read-only service artifact checks
        run: python -I scripts/test-service-artifacts.py`
  ]);
  assert.equal(jobs['linux_build'].split('    steps:\n')[0], `    name: rust (ubuntu-latest, build)
${workerNeeds('changes', 'rust')}    runs-on: ${RUST_UBUNTU_RUNNER}
    timeout-minutes: 15
    env:
      CARGO_PROFILE_DEV_DEBUG: '0'
`);
  assert.deepEqual(steps('linux_build'), [
    `${checkout}
        with:
          persist-credentials: false`,
    `uses: dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8
        with:
          toolchain: 1.95.0`,
    `name: Cache Linux Rust dependencies
        if: runner.os == 'Linux' && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository))
        uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2.9.3
        with:
          shared-key: linux-deps-v1-\${{ hashFiles('Cargo.lock', 'vendor/libsqlite3-sys-0.35.0/**') }}-rust
          env-vars: ImageOS ImageVersion
          cache-bin: 'false'
          cache-workspace-crates: 'false'
          save-if: \${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}`,
    `uses: taiki-e/install-action@cfdb7ed4ccc7c7dce37759eae89dc5674b469b39
        with:
          tool: cargo-nextest@0.9.151`,
    `name: Verify pinned SQLite binding build
        shell: pwsh
        run: |
          $ErrorActionPreference = 'Stop'
          $proofRoot = Join-Path $env:RUNNER_TEMP 'arx-bound-sqlite'
          $env:TMP = Join-Path $proofRoot 'tmp'
          $env:TEMP = $env:TMP
          if (-not $env:CARGO_HOME) { $env:CARGO_HOME = Join-Path $HOME '.cargo' }
          if (-not $env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR = Join-Path $env:GITHUB_WORKSPACE 'target' }
          New-Item -ItemType Directory -Force -Path $proofRoot,$env:TMP | Out-Null
          foreach ($name in @('TMP','TEMP','CARGO_HOME','CARGO_TARGET_DIR')) {
            $value = [Environment]::GetEnvironmentVariable($name)
            if ($value.Contains("\`n") -or $value.Contains("\`r")) { throw 'Invalid build path' }
            Add-Content -LiteralPath $env:GITHUB_ENV -Value "$name=$value"
            Write-Output "$name=$value"
          }
          $metadata = Join-Path $proofRoot 'metadata.json'
          $messages = Join-Path $proofRoot 'build-messages.jsonl'
          python -I -B -m unittest discover -s scripts -p 'test_bound_sqlite_loader.py'
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          python -I -B scripts/check-bound-sqlite.py --check-loader-env
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          cargo metadata --locked --format-version 1 > $metadata
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          python -I -B scripts/check-bound-sqlite.py --check-loader-env
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          # The archive and proof messages come from the same Cargo invocation.
          $archive = Join-Path $proofRoot 'workspace.tar.zst'
          cargo nextest archive --workspace --locked --archive-file $archive --zstd-level 1 --cargo-message-format json-render-diagnostics > $messages
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          python -I -B scripts/check-bound-sqlite.py --metadata $metadata --build-messages $messages --self-test
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          Get-FileHash -Algorithm SHA256 -LiteralPath $metadata,$messages | Format-List
          rustc --version --verbose
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          python -I -B scripts/check-bound-sqlite.py --check-loader-env
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          cargo --version --verbose
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }`,
    `name: Upload the SQLite-verified Linux nextest build
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
        with:
          name: linux-nextest-build
          path: \${{ runner.temp }}/arx-bound-sqlite/workspace.tar.zst
          if-no-files-found: error
          compression-level: 0
          overwrite: true`,
    `name: Link the hosted arxd and record its receipt
        shell: pwsh
        run: |
          $ErrorActionPreference = 'Stop'
          python -I -B scripts/check-bound-sqlite.py --check-loader-env
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          $proofRoot = Join-Path $env:RUNNER_TEMP 'arx-bound-sqlite'
          $messages = Join-Path $proofRoot 'build-messages.jsonl'
          $linkMessages = Join-Path $proofRoot 'arxd-build-messages.jsonl'
          $targetDir = $env:CARGO_TARGET_DIR.TrimEnd('/')
          $arxd = Join-Path $targetDir 'debug/arxd'
          $manifest = Join-Path $env:GITHUB_WORKSPACE 'crates/arxd/Cargo.toml'
          cargo build --locked -p arxd --bin arxd --message-format=json-render-diagnostics > $linkMessages
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          $linked = @(Get-Content -LiteralPath $linkMessages | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.reason -eq 'compiler-artifact' -and $_.target.name -eq 'arxd' -and ($_.target.kind -contains 'bin') -and $_.manifest_path -eq $manifest -and $_.executable })
          if ($linked.Count -ne 1 -or $linked[0].executable -ne $arxd) { throw 'Invalid arxd compiler-artifact' }
          $item = Get-Item -LiteralPath $arxd
          if (($item.LinkType -and $item.LinkType -ne 'HardLink') -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.PSIsContainer) { throw 'Invalid arxd artifact' }
          $receipt = [ordered]@{
            schema = 'arxcovo/r2-artifact/1'
            head = $env:GITHUB_SHA
            run = $env:GITHUB_RUN_ID
            attempt = $env:GITHUB_RUN_ATTEMPT
            target_dir = $targetDir
            executable = $arxd
            sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $arxd).Hash.ToLowerInvariant()
            bytes = [int64]$item.Length
            build_messages_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $messages).Hash.ToLowerInvariant()
            link_messages_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $linkMessages).Hash.ToLowerInvariant()
          }
          $receipt | ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $proofRoot 'arxd-receipt.json') -Encoding ascii -NoNewline`,
    `name: Hosted distinct-UID custody qualification
        if: runner.os == 'Linux'
        shell: bash
        run: python3 -I -B tools/ci/custody/run.py`,
    `name: Hosted C13 cluster process activation
        if: runner.os == 'Linux'
        timeout-minutes: 3
        shell: bash
        run: python3 -I -B tools/ci/m3-c13/run.py`,
    `name: Hosted A10 Linux executor qualification
        if: runner.os == 'Linux'
        timeout-minutes: 2
        shell: bash
        env:
          ARX_EXEC_QUALIFICATION_MODE: build
        run: python3 -I -B tools/ci/m3-containers/executor-probe.py`,
    `name: Hosted C14 target-authorized delegated build
        if: runner.os == 'Linux'
        timeout-minutes: 2
        continue-on-error: true
        shell: bash
        run: |
          set +e
          python3 -I -B tools/ci/m3-containers/delegated-build-probe.py
          status=$?
          set -e
          if [ "$status" -eq 0 ]; then
            outcome=success
            level=notice
          else
            outcome=failure
            level=warning
          fi
          echo "Hosted C14 target-authorized delegated build quarantined single case: outcome=\${outcome} exit=\${status}" >> "$GITHUB_STEP_SUMMARY"
          echo "::\${level} title=Quarantined hosted C14 probe::outcome=\${outcome} exit=\${status}; non-blocking (docs/ROADMAP.md)"
          exit "$status"`,
    `name: Bind ignored C16 AnchorQuery helper to the Linux build
        if: runner.os == 'Linux'
        shell: pwsh
        run: |
          $ErrorActionPreference = 'Stop'
          $proofRoot = Join-Path $env:RUNNER_TEMP 'arx-bound-sqlite'
          $anchorMessages = Join-Path $proofRoot 'c16-anchor-build.jsonl'
          $targetDir = $env:CARGO_TARGET_DIR.TrimEnd('/')
          $manifest = Join-Path $env:GITHUB_WORKSPACE 'crates/arxd/Cargo.toml'
          cargo test --locked -p arxd --lib --no-run --message-format=json-render-diagnostics > $anchorMessages
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          $linked = @(Get-Content -LiteralPath $anchorMessages | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.reason -eq 'compiler-artifact' -and $_.target.name -eq 'arxd' -and ($_.target.kind -contains 'lib') -and $_.profile.test -eq $true -and $_.manifest_path -eq $manifest -and $_.executable })
          if ($linked.Count -ne 1) { throw 'Invalid C16 anchor compiler-artifact' }
          $anchor = $linked[0].executable
          if ((Split-Path -Parent $anchor) -ne "$targetDir/debug/deps" -or (Split-Path -Leaf $anchor) -cnotmatch '^arxd-[a-f0-9]{16}$') { throw 'Invalid C16 anchor artifact path' }
          $item = Get-Item -LiteralPath $anchor
          if (($item.LinkType -and $item.LinkType -ne 'HardLink') -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.PSIsContainer) { throw 'Invalid anchor artifact' }
          $receipt = [ordered]@{
            schema = 'arxcovo/c16-anchor/1'
            head = $env:GITHUB_SHA
            run = $env:GITHUB_RUN_ID
            attempt = $env:GITHUB_RUN_ATTEMPT
            target_dir = $targetDir
            executable = $anchor
            sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $anchor).Hash.ToLowerInvariant()
            bytes = [int64]$item.Length
            messages_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $anchorMessages).Hash.ToLowerInvariant()
            selector = 'cluster::consensus::bound_start::runtime::c16_probe::c16_distinct_reconnect_anchor_only'
          }
          $receipt | ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $proofRoot 'c16-anchor-receipt.json') -Encoding ascii -NoNewline`,
    `name: Pure m3-containers harness guards (no provisioning)
        if: runner.os == 'Linux'
        run: python -I -m unittest discover -s tools/ci/m3-containers -p 'test_*.py'`,
    `name: Hosted C16 live three-container acceptance
        if: runner.os == 'Linux'
        timeout-minutes: 5
        shell: bash
        run: python3 -I -B tools/ci/m3-containers/run.py --mode live`,
  ]);
  assert.equal(jobs['linux_test'].split('    steps:\n')[0], `    name: rust (ubuntu-latest, shard \${{ matrix.shard }}/3)
${workerNeeds('changes, linux_build', 'rust')}    runs-on: ${RUST_UBUNTU_RUNNER}
    timeout-minutes: 12
    strategy:
      fail-fast: false
      matrix:
        shard: [1, 2, 3]
`);
  assert.deepEqual(steps('linux_test'), [
    `${checkout}
        with:
          persist-credentials: false`,
    `uses: dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8
        with:
          toolchain: 1.95.0`,
    `uses: taiki-e/install-action@cfdb7ed4ccc7c7dce37759eae89dc5674b469b39
        with:
          tool: cargo-nextest@0.9.151`,
    `name: Download the SQLite-verified Linux nextest build
        uses: actions/download-artifact@634f93cb2916e3fdff6788551b99b062d0335ce0
        with:
          name: linux-nextest-build
          path: \${{ runner.temp }}/arx-bound-sqlite`,
    `name: Preflight loader environment and run workspace tests
        shell: pwsh
        run: |
          $ErrorActionPreference = 'Stop'
          $proofRoot = Join-Path $env:RUNNER_TEMP 'arx-bound-sqlite'
          $env:TMP = Join-Path $proofRoot 'tmp'
          $env:TEMP = $env:TMP
          if (-not $env:CARGO_HOME) { $env:CARGO_HOME = Join-Path $HOME '.cargo' }
          $env:CARGO_TARGET_DIR = Join-Path $env:GITHUB_WORKSPACE 'target'
          New-Item -ItemType Directory -Force -Path $env:TMP | Out-Null
          python -I -B scripts/check-bound-sqlite.py --check-loader-env
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          $python = @(Get-Command -Name python3 -CommandType Application -ErrorAction Stop)[0].Source
          & $python -I -B -c "import sys; raise SystemExit(0 if sys.version_info[0] == 3 else 1)"
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          $env:ARX_TEST_NETWORK_PROBE_PYTHON = $python
          Write-Output "ARX_TEST_NETWORK_PROBE_PYTHON=$python"
          # Tests embed Cargo's absolute binary paths, so unpack over the same workspace path as the build.
          $archive = Join-Path $proofRoot 'workspace.tar.zst'
          cargo nextest run --archive-file $archive --extract-to $env:GITHUB_WORKSPACE --workspace-remap $env:GITHUB_WORKSPACE --partition "hash:\${{ matrix.shard }}/3" --no-tests fail
          exit $LASTEXITCODE`,
  ]);
  assert.equal(jobs['windows_build'].split('    steps:\n')[0], `    name: rust (windows-latest, build)
${workerNeeds('changes', 'rust')}    runs-on: windows-latest
    timeout-minutes: 25
    env:
      CARGO_PROFILE_DEV_DEBUG: '0'
`);
  assert.deepEqual(steps('windows_build'), [
    checkout,
    `uses: dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8
        with:
          toolchain: 1.95.0`,
    `name: Cache Windows Rust dependencies
        if: runner.os == 'Windows' && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository))
        uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2.9.3
        with:
          shared-key: windows-deps-v1-\${{ hashFiles('Cargo.lock', 'vendor/libsqlite3-sys-0.35.0/**') }}-rust
          env-vars: ImageOS ImageVersion
          cache-bin: 'false'
          cache-workspace-crates: 'false'
          save-if: \${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}`,
    `uses: taiki-e/install-action@cfdb7ed4ccc7c7dce37759eae89dc5674b469b39
        with:
          tool: cargo-nextest@0.9.151`,
    `name: Verify pinned SQLite binding build
        shell: pwsh
        run: |
          $ErrorActionPreference = 'Stop'
          $proofRoot = Join-Path $env:RUNNER_TEMP 'arx-bound-sqlite'
          $env:TMP = Join-Path $proofRoot 'tmp'
          $env:TEMP = $env:TMP
          if (-not $env:CARGO_HOME) { $env:CARGO_HOME = Join-Path $HOME '.cargo' }
          if (-not $env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR = Join-Path $env:GITHUB_WORKSPACE 'target' }
          New-Item -ItemType Directory -Force -Path $proofRoot,$env:TMP | Out-Null
          foreach ($name in @('TMP','TEMP','CARGO_HOME','CARGO_TARGET_DIR')) {
            $value = [Environment]::GetEnvironmentVariable($name)
            if ($value.Contains("\`n") -or $value.Contains("\`r")) { throw 'Invalid build path' }
            Add-Content -LiteralPath $env:GITHUB_ENV -Value "$name=$value"
            Write-Output "$name=$value"
          }
          $metadata = Join-Path $proofRoot 'metadata.json'
          $messages = Join-Path $proofRoot 'build-messages.jsonl'
          python -I -B -m unittest discover -s scripts -p 'test_bound_sqlite_loader.py'
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          python -I -B scripts/check-bound-sqlite.py --check-loader-env
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          cargo metadata --locked --format-version 1 > $metadata
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          python -I -B scripts/check-bound-sqlite.py --check-loader-env
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          # The archive and proof messages come from the same Cargo invocation.
          $archive = Join-Path $proofRoot 'workspace.tar.zst'
          cargo nextest archive --workspace --locked --archive-file $archive --zstd-level 1 --cargo-message-format json-render-diagnostics > $messages
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          python -I -B scripts/check-bound-sqlite.py --metadata $metadata --build-messages $messages --self-test
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          Get-FileHash -Algorithm SHA256 -LiteralPath $metadata,$messages | Format-List
          rustc --version --verbose
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          python -I -B scripts/check-bound-sqlite.py --check-loader-env
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          cargo --version --verbose
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          $seal = [ordered]@{
            run_id = $env:GITHUB_RUN_ID
            sha = $env:GITHUB_SHA
            attempt = $env:GITHUB_RUN_ATTEMPT
            archive_sha256 = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
            metadata_sha256 = (Get-FileHash -LiteralPath $metadata -Algorithm SHA256).Hash.ToLowerInvariant()
            build_messages_sha256 = (Get-FileHash -LiteralPath $messages -Algorithm SHA256).Hash.ToLowerInvariant()
          }
          $receipt = Join-Path $proofRoot 'build-proof.json'
          $seal | ConvertTo-Json -Compress | Set-Content -LiteralPath $receipt -Encoding ascii -NoNewline`,
    `name: Windows authority compile-fail fence
        shell: pwsh
        run: |
          python -I -B scripts/check-bound-sqlite.py --check-loader-env
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          python -I -B tools/ci/authority-fence/check.py
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }`,
    `name: Upload the SQLite-verified Windows nextest build
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
        with:
          name: windows-nextest-build
          path: |
            \${{ runner.temp }}/arx-bound-sqlite/workspace.tar.zst
            \${{ runner.temp }}/arx-bound-sqlite/build-proof.json
            \${{ runner.temp }}/arx-bound-sqlite/metadata.json
            \${{ runner.temp }}/arx-bound-sqlite/build-messages.jsonl
          if-no-files-found: error
          compression-level: 0
          overwrite: true`
  ]);
  assert.equal(jobs['windows_test'].split('    steps:\n')[0], `    name: rust (windows-latest, shard \${{ matrix.shard }}/8)
${workerNeeds('changes, windows_build', 'rust')}    runs-on: windows-latest
    timeout-minutes: 25
    strategy:
      fail-fast: false
      matrix:
        shard: [1, 2, 3, 4, 5, 6, 7, 8]
`);
  assert.deepEqual(steps('windows_test'), [
    `name: Anchor Windows diagnostic sample budget
        if: matrix.shard == 8
        shell: pwsh
        run: Add-Content -Path $env:GITHUB_ENV -Value "ARX_DIAG_T0=$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"`,
    checkout,
    `uses: dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8
        with:
          toolchain: 1.95.0`,
    `uses: taiki-e/install-action@cfdb7ed4ccc7c7dce37759eae89dc5674b469b39
        with:
          tool: cargo-nextest@0.9.151`,
    `name: Download the SQLite-verified Windows nextest build
        uses: actions/download-artifact@634f93cb2916e3fdff6788551b99b062d0335ce0
        with:
          name: windows-nextest-build
          path: \${{ runner.temp }}/arx-bound-sqlite`,
    `name: Verify and unpack the Windows nextest build
        shell: pwsh
        run: ./tools/ci/prepare-windows-nextest.ps1`,
    `name: Preflight loader environment and run workspace tests
        shell: pwsh
        run: |
          python -I -B scripts/check-bound-sqlite.py --check-loader-env
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          $python = @(Get-Command -Name python -CommandType Application -ErrorAction Stop)[0].Source
          & $python -I -B -c "import sys; raise SystemExit(0 if sys.version_info[0] == 3 else 1)"
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          $env:ARX_TEST_NETWORK_PROBE_PYTHON = $python
          Write-Output "ARX_TEST_NETWORK_PROBE_PYTHON=$python"
          ./tools/ci/test-prepare-windows-nextest.ps1
          ./tools/ci/test-ntfs-test-temp.ps1
          ./tools/ci/test-windows-ntfs-vhdx.ps1
          ./tools/ci/run-windows-nextest.ps1 -Shard \${{ matrix.shard }}
          exit $LASTEXITCODE`,
    `name: Detach Windows NTFS test VHDX
        if: always() && runner.os == 'Windows'
        shell: pwsh
        run: ./tools/ci/windows-ntfs-test-temp.ps1 -Cleanup`,
    `name: Pure Windows probe guards (no provisioning)
        if: matrix.shard == 8
        shell: pwsh
        run: ./tools/windows-identity-probe/Test-CiValidation.ps1`,
    `name: Windows three-node diagnostic sample
        if: matrix.shard == 8
        shell: pwsh
        run: python -I -B -m unittest discover -s tools/ci -p 'test_windows_diag_sample.py' && python -I -B tools/ci/windows_diag_sample.py`,
    `name: Upload Windows nextest evidence
        if: runner.os == 'Windows'
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
        with:
          name: windows-nextest-\${{ matrix.shard }}
          path: \${{ runner.temp }}/arx-bound-sqlite/windows-nextest-evidence/
          if-no-files-found: error
          overwrite: true`
  ]);
});

test('Each Windows shard proves all sixteen slices and runs its two slices from the verified build', () => {
  const config = readFileSync(new URL('../.config/nextest.toml', import.meta.url), 'utf8').replaceAll('\r\n', '\n');
  assert.equal(config.split('[profile.windows-ci.junit]\n')[1], `path = "junit.xml"
store-success-output = false
store-failure-output = false
report-skipped = "none"
`);
  const runner = readFileSync(new URL('../tools/ci/run-windows-nextest.ps1', import.meta.url), 'utf8').replaceAll('\r\n', '\n');
  assert.match(runner, /\$GetNtfsTestTemp = \{ & \(Join-Path \$PSScriptRoot 'windows-ntfs-test-temp\.ps1'\) \}/);
  assert.match(runner, /\[Parameter\(Mandatory\)\] \[ValidateRange\(1, 8\)\] \[int\]\$Shard/);
  assert.match(runner, /^\$shardCount = 8$/m);
  assert.ok(runner.trimEnd().endsWith(`$proofRoot = Join-Path $env:RUNNER_TEMP 'arx-bound-sqlite'
$workspace = (Get-Location).Path
$target = Join-Path $workspace 'target'
$binaries = Join-Path $target 'nextest/binaries-metadata.json'
$metadata = Join-Path $target 'nextest/cargo-metadata.json'
$reuseArgs = @('--binaries-metadata', $binaries, '--cargo-metadata', $metadata,
    '--workspace-remap', $workspace, '--target-dir-remap', $target, '-P', 'windows-ci')
if ($env:WINDOWS_BUILD_DIGEST -cnotmatch '^[a-f0-9]{64}$') { throw 'Missing Windows nextest build proof digest' }

# List every shard's scratch and NTFS slices from the shared SQLite-verified
# build. Run with the exact selectors that were checked, so the guard also
# covers the active shard.
$ignored = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$all = Get-MatchingTests -IgnoredTests $ignored
$union = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$selectors = @{}
$counts = @{}
$manifestRows = [Collections.Generic.List[string]]::new()
foreach ($index in 1..$shardCount) {
    $partition = @('--partition', "hash:$index/$shardCount")
    $selectors[$index] = @{
        scratch = @('-E', "not ($ntfsFilter)") + $partition
        ntfs = @('-E', $ntfsFilter) + $partition
    }
    $counts[$index] = @{}
    foreach ($volume in 'scratch', 'ntfs') {
        $tests = Get-MatchingTests -FilterArgs $selectors[$index][$volume]
        if ($tests.Count -eq 0 -or $union.Overlaps($tests)) {
            throw "Windows nextest shard $index/$shardCount $volume selection is empty or overlaps an earlier slice"
        }
        $union.UnionWith($tests)
        $counts[$index][$volume] = $tests.Count
        foreach ($identity in $tests) {
            $manifestRows.Add("$identity\`t$index\`t$volume")
        }
    }
}
if (-not $all.SetEquals($union)) {
    throw "Windows nextest shards do not cover the runnable suite exactly once (unfiltered: $($all.Count), union: $($union.Count))"
}
$coverage = foreach ($index in 1..$shardCount) { "$index/$shardCount ($($counts[$index].scratch) scratch, $($counts[$index].ntfs) NTFS)" }
Write-Host "Windows nextest shard coverage: $($coverage -join ' + ') = $($all.Count) runnable tests, no overlaps"
$scratchCount = $counts[$Shard].scratch
$ntfsCount = $counts[$Shard].ntfs
Write-Host "Windows nextest coverage: $scratchCount scratch + $ntfsCount NTFS = $($scratchCount + $ntfsCount) runnable tests, no overlaps"

# Every worker lists the full build. A digest of sorted identities allows their
# advisory reports to agree on the inventory as well as its size.
$ignoredRows = [Collections.Generic.List[string]]::new($ignored)
$ignoredRows.Sort([StringComparer]::Ordinal)
$ignoredBytes = [Text.Encoding]::UTF8.GetBytes($ignoredRows -join "\`n")
$ignoredDigest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($ignoredBytes)).ToLowerInvariant()
Write-Host "Windows nextest Rust ignores: $($ignored.Count) (sha256 $ignoredDigest)"

$evidence = Join-Path $proofRoot 'windows-nextest-evidence'
New-Item -ItemType Directory -Path $evidence -Force | Out-Null
$manifestRows.Sort([StringComparer]::Ordinal)
$manifest = Join-Path $evidence 'inventory.tsv'
($manifestRows -join "\`n") + "\`n" | Set-Content -LiteralPath $manifest -Encoding utf8 -NoNewline

# Nextest uses the workspace-relative store even when CARGO_TARGET_DIR is set.
$report = Join-Path (Get-Location).Path 'target/nextest/windows-ci/junit.xml'
if (Test-Path -LiteralPath $report) { throw 'Unexpected existing Windows nextest report' }
$ntfsTemp = & $GetNtfsTestTemp
$scratchArgs = $selectors[$Shard].scratch
$ntfsArgs = $selectors[$Shard].ntfs
cargo nextest run @reuseArgs @scratchArgs --no-tests fail
$scratchExit = $LASTEXITCODE
if ($scratchExit -eq 0) {
    Move-Item -LiteralPath $report -Destination (Join-Path $evidence 'scratch.xml') -Force
} elseif (Test-Path -LiteralPath $report) {
    Remove-Item -LiteralPath $report
}

$savedTmp = $env:TMP
$savedTemp = $env:TEMP
try {
    $env:TMP = $ntfsTemp
    $env:TEMP = $ntfsTemp
    cargo nextest run @reuseArgs @ntfsArgs --no-tests fail
    $ntfsExit = $LASTEXITCODE
} finally {
    $env:TMP = $savedTmp
    $env:TEMP = $savedTemp
}
if ($scratchExit -ne 0) { exit $scratchExit }
if ($ntfsExit -eq 0) {
    Move-Item -LiteralPath $report -Destination (Join-Path $evidence 'ntfs.xml') -Force
    # Bind the inventory and both actual execution receipts to this job.
    $hashes = [ordered]@{}
    foreach ($file in 'inventory.tsv', 'scratch.xml', 'ntfs.xml') {
        $hashes[$file] = (Get-FileHash -LiteralPath (Join-Path $evidence $file) -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    [ordered]@{
        run_id = $env:GITHUB_RUN_ID
        sha = $env:GITHUB_SHA
        attempt = $env:GITHUB_RUN_ATTEMPT
        shard = [string]$Shard
        build_digest = $env:WINDOWS_BUILD_DIGEST
        sha256 = $hashes
    } | ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $evidence 'evidence.json') -Encoding utf8 -NoNewline
}
exit $ntfsExit`), 'Windows nextest runner differs from the verified partition and ignore-report contract');
});

test('the nightly Windows sweep uses NTFS only for its two PathPin journeys', () => {
  const sweep = yaml.load(readFileSync(new URL('../.github/workflows/flake-sweep.yml', import.meta.url), 'utf8'));
  const windowsSteps = sweep.jobs['sweep-windows'].steps;
  assert.equal(windowsSteps[3].name, 'Build the arxd library test once');
  assert.deepEqual(windowsSteps[4], {
    name: 'Repeat the two NTFS-dependent Windows journey tests',
    shell: 'pwsh',
    run: String.raw`python -I -B scripts/check-bound-sqlite.py --check-loader-env
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
# Both sweep selectors call FixtureQualification::open, which pins the NTFS root.
$env:TMP = ./tools/ci/windows-ntfs-test-temp.ps1
$env:TEMP = $env:TMP
python -B tools/ratchet/collect_flakes.py sweep-windows --binary "$env:ARX_JOURNEY_TEST" --output flake-sweep-windows.json
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
`,
  });
  assert.equal(windowsSteps.length, 7);
  assert.deepEqual(windowsSteps[5], {
    name: 'Detach Windows NTFS test VHDX',
    if: 'always()',
    shell: 'pwsh',
    run: './tools/ci/windows-ntfs-test-temp.ps1 -Cleanup',
  });
  assert.equal(windowsSteps[6].if, 'always()');
  assert.equal(windowsSteps[6].with.name, 'flake-sweep-windows');
});

test('UI requires Windows acceptance fixtures and every Node, browser and Electron validation with exact commands, predicates, actions and phase order', () => {
  assert.deepEqual(steps('ui'), [
    checkout,
    `name: Locate OpenSSL for the Windows G3 observer tests
        if: runner.os == 'Windows'
        shell: pwsh
        run: |
          $candidates = [System.Collections.Generic.List[string]]::new()
          if ($env:ProgramFiles) { $candidates.Add((Join-Path $env:ProgramFiles 'OpenSSL/bin/openssl.exe')) }
          Get-Command openssl -CommandType Application -ErrorAction SilentlyContinue |
            Select-Object -ExpandProperty Source | ForEach-Object { $candidates.Add($_) }
          $gitExecPath = $null
          if (Get-Command git -CommandType Application -ErrorAction SilentlyContinue) {
            $gitExecPath = git --exec-path 2>$null
            if ($LASTEXITCODE -ne 0) { $gitExecPath = $null }
          }
          if ($gitExecPath) {
            $gitRoot = Split-Path (Split-Path (Split-Path $gitExecPath))
            $candidates.Add((Join-Path $gitRoot 'mingw64/bin/openssl.exe'))
            $candidates.Add((Join-Path $gitRoot 'usr/bin/openssl.exe'))
          }
          $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
          $checked = @()
          $selected = $null
          foreach ($candidate in $candidates) {
            if (-not $candidate -or -not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
            $full = (Get-Item -LiteralPath $candidate).FullName
            if (-not $seen.Add($full)) { continue }
            $version = '<no output>'
            $exitCode = $null
            try {
              $output = & $full version 2>$null
              $exitCode = $LASTEXITCODE
              $first = @($output | Where-Object { $_ -ne $null })[0]
              if ($first) { $version = ([string]$first).TrimEnd() }
            } catch {
              $version = "<failed: $($_.Exception.Message)>"
            }
            if ($exitCode -eq 0) {
              $checked += "$full => $version"
              if ($version -cmatch '^OpenSSL 3\\.') { $selected = $full; break }
            } else {
              $checked += "$full => exit $exitCode, $version"
            }
          }
          if (-not $selected) {
            Write-Host 'No OpenSSL 3 binary found for the G3 observer tests. Checked:'
            $checked | ForEach-Object { Write-Host "  $_" }
            if ($candidates.Count -eq 0) {
              Write-Host '  (no OpenSSL candidate paths were found)'
            } elseif (-not $checked) {
              Write-Host "  (none of these exist: $($candidates -join '; '))"
            }
            exit 1
          }
          Write-Host "Selected OpenSSL for G3 observer tests: $selected ($version)"
          Add-Content -LiteralPath $env:GITHUB_ENV -Value "ARX_OBSERVER_OPENSSL=$selected"
          exit 0`,
    `name: Run the Windows acceptance suites in parallel
        if: runner.os == 'Windows'
        run: python -I -B tools/ci/run-parallel-steps.py ui-windows`,
    `uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020
        with:
          node-version: 24.18.0
          cache: npm`,
    'run: npm ci',
    'run: npm run lint',
    'run: npm test',
    'run: npm run build',
    `name: Use signed Ubuntu mirror on disposable runner
        if: runner.os == 'Linux'
        run: |
          python3 -B -m unittest discover -s tools/ci -p 'test_ubuntu_mirror.py'
          sudo --preserve-env=GITHUB_ACTIONS,RUNNER_OS,CI,GITHUB_REPOSITORY /usr/bin/python3 -I -B tools/ci/ubuntu_mirror.py`,
    `name: Install Chromium shell with platform dependencies
        if: runner.os != 'Windows'
        run: npx playwright install --with-deps --only-shell chromium`,
    `name: Install Chromium shell on Windows
        if: runner.os == 'Windows'
        run: npx playwright install --only-shell chromium`,
    'run: npm run smoke',
    `name: Electron smoke on Linux
        if: runner.os == 'Linux'
        run: xvfb-run --auto-servernum npm run test:desktop`,
    `name: Electron smoke on Windows and macOS
        if: runner.os != 'Linux'
        run: npm run test:desktop`,
  ]);
  assert.doesNotMatch(playwrightConfig, /\bchannel\s*:/, 'a browser channel needs a reviewed install change');
  assert.doesNotMatch(playwrightConfig, /\bheadless\s*:\s*false\b/, 'headed smoke needs a reviewed install change');
});

test('CI replaces superseded PR runs and gives only Windows Rust a 25-minute job limit', () => {
  const concurrency = workflow.match(/^concurrency:\n((?:[ \t]+[^\n]*\n)+)/m)?.[1];
  assert.equal(concurrency, "  group: ${{ github.event_name == 'pull_request' && format('ci-pr-{0}', github.event.pull_request.number) || format('ci-run-{0}', github.run_id) }}\n  cancel-in-progress: ${{ github.event_name == 'pull_request' }}\n");
  assert.equal((workflow.match(/^\s*concurrency:/gm) ?? []).length, 1);
  for (const name of ['changes', 'rust', 'authority_fence', 'authority_fence_windows', 'linux_build', 'linux_test', 'windows_build', 'windows_test', 'ui', 'verify']) {
    const timeout = name === 'changes' ? '    timeout-minutes: 5' : name === 'rust' ? rustTimeout : name.startsWith('authority_fence') ? '    timeout-minutes: 20'
      : name === 'linux_build' ? '    timeout-minutes: 15' : name.startsWith('windows_') ? '    timeout-minutes: 25' : '    timeout-minutes: 12';
    assert.deepEqual(jobs[name].match(/^ {4}timeout-minutes:.*$/gm), [timeout], name);
  }
  assert.deepEqual(workflow.match(/^.*\btimeout-minutes['"]?\s*:.*$/gm), [
    '    timeout-minutes: 5',
    rustTimeout,
    '    timeout-minutes: 20',
    '    timeout-minutes: 20',
    '    timeout-minutes: 15',
    '        timeout-minutes: 3',
    '        timeout-minutes: 2',
    '        timeout-minutes: 2',
    '        timeout-minutes: 5',
    '    timeout-minutes: 12',
    '    timeout-minutes: 25',
    '    timeout-minutes: 25',
    '    timeout-minutes: 12',
    '    timeout-minutes: 12',
  ]);
});

test('CI disables dev debuginfo for Rust without overriding runtime profile defaults', () => {
  assert.ok(jobs.rust.includes(`${rustTimeout}\n    env:\n      CARGO_PROFILE_DEV_DEBUG: '0'\n    steps:\n`));
  const configured = yaml.load(workflow, { schema: yaml.CORE_SCHEMA }).jobs;
  for (const [name, job] of Object.entries(configured)) {
    assert.deepEqual(job.env, ['rust', 'authority_fence', 'authority_fence_windows', 'linux_build', 'windows_build'].includes(name) ? { CARGO_PROFILE_DEV_DEBUG: '0' } : undefined);
  }
  assert.deepEqual([...new Set(workflow.match(/\bCARGO_\w+/g))].sort(),
    ['CARGO_HOME', 'CARGO_PROFILE_DEV_DEBUG', 'CARGO_TARGET_DIR']);
  assertNoCargoProfileOverride(cargoPolicyFiles, path => readFileSync(new URL(path, import.meta.url), 'utf8'));
});

const cargoPolicyFiles = [
  { path: '../Cargo.toml', required: true },
  { path: '../.cargo/config', required: false },
  { path: '../.cargo/config.toml', required: false },
];

function assertNoCargoProfileOverride(files, readFile) {
  for (const { path, required } of files) {
    let text;
    try {
      text = readFile(path);
    } catch (error) {
      if (!required && error?.code === 'ENOENT') continue;
      const code = error?.code ? ` (${error.code})` : '';
      throw new Error(`${path} must be readable to check Cargo profiles${code}`, { cause: error });
    }
    // ADR 0101 Proof 3 pins the codegen of the pre-relocation entry crate only;
    // the daemon and every runtime dependency keep the stock profiles.
    const rest = path === '../Cargo.toml' ? withoutPinnedEntryProfile(text) : text;
    assert.doesNotMatch(rest, /^\s*\[\s*profile\b/m, `${path} must not override Cargo profiles`);
  }
}

const entryProfileHeader = '[profile.release.package.arx-entry]';
const entryProfileKeys = ['opt-level = 1', 'codegen-units = 1'];
const entryProfile = `${entryProfileHeader}\n${entryProfileKeys.join('\n')}\n`;

// Removes the one pinned arx-entry table after checking all of it: every line
// from its header to the next table header or EOF. Only blank lines and `#`
// comment lines may sit between the two pinned keys and the next table.
function withoutPinnedEntryProfile(text) {
  const lines = text.replaceAll('\r\n', '\n').split('\n');
  const headers = lines.flatMap((line, index) => (line.trim() === entryProfileHeader ? [index] : []));
  if (headers.length === 0) return lines.join('\n');
  assert.equal(headers.length, 1, `${entryProfileHeader} must appear once`);
  const [start] = headers;
  let end = start + 1;
  while (end < lines.length && !lines[end].trimStart().startsWith('[')) end += 1;
  const body = lines.slice(start + 1, end).filter(line => line.trim() !== '' && !line.trimStart().startsWith('#'));
  assert.deepEqual(body, entryProfileKeys, `${entryProfileHeader} must hold exactly ${entryProfileKeys.join(', ')}`);
  return [...lines.slice(0, start), ...lines.slice(end)].join('\n');
}

test('Cargo profile policy admits only the exact pinned arx-entry release profile', () => {
  const files = [{ path: '../Cargo.toml', required: true }];
  const manifest = `[workspace]\nresolver = "3"\n\n${entryProfile}\n[patch.crates-io]\n`;
  for (const accepted of [
    manifest,
    manifest.replaceAll('\n', '\r\n'),
    manifest.replace('codegen-units = 1\n', 'codegen-units = 1\n\n# pinned by ADR 0101\n\n'),
    `[workspace]\nresolver = "3"\n\n${entryProfile}`,
  ]) {
    assertNoCargoProfileOverride(files, () => accepted);
  }
  assert.ok(readFileSync(new URL('../Cargo.toml', import.meta.url), 'utf8').replaceAll('\r\n', '\n').includes(entryProfile));
  for (const mutated of [
    manifest.replace('opt-level = 1', 'opt-level = 2'),
    manifest.replace('codegen-units = 1\n', 'codegen-units = 1\ndebug = true\n'),
    // A key after a blank line still belongs to the arx-entry table.
    manifest.replace('codegen-units = 1\n', 'codegen-units = 1\n\n\ndebug = true\n'),
    manifest.replace('codegen-units = 1\n', 'codegen-units = 1\n# pinned\n\nstrip = false\n'),
    manifest.replace('[patch.crates-io]\n', '') + 'debug = true\n',
    manifest.replace('codegen-units = 1\n', 'codegen-units = 1\nopt-level = 1\n'),
    manifest.replace('opt-level = 1\ncodegen-units = 1\n', 'codegen-units = 1\n'),
    manifest.replace('opt-level = 1', 'opt-level = 1 # x'),
    manifest.replace('package.arx-entry', 'package.arxd'),
    manifest + entryProfile,
    manifest + '[profile.release]\nlto = true\n',
    manifest + '[profile.release.package.arxd]\nopt-level = 1\n',
  ]) {
    assert.throws(() => assertNoCargoProfileOverride(files, () => mutated), { code: 'ERR_ASSERTION' }, mutated);
  }
  assert.throws(() => assertNoCargoProfileOverride([{ path: '../.cargo/config.toml', required: true }], () => entryProfile),
    { code: 'ERR_ASSERTION' });
});

test('Cargo profile policy skips only a missing optional config and fails closed on every other read', () => {
  const clean = Object.fromEntries(cargoPolicyFiles.map(file => [file.path, '[package]\nname = "arxcovo"\n']));
  const read = results => path => {
    const result = results[path];
    if (result instanceof Error) throw result;
    return result;
  };
  const ioError = code => Object.assign(new Error(code), { code });

  assertNoCargoProfileOverride(cargoPolicyFiles, read(clean));
  assertNoCargoProfileOverride(cargoPolicyFiles, read({
    ...clean,
    '../.cargo/config': ioError('ENOENT'),
    '../.cargo/config.toml': ioError('ENOENT'),
  }));

  for (const code of ['EACCES', 'EPERM', 'EIO']) {
    for (const file of cargoPolicyFiles) {
      assert.throws(
        () => assertNoCargoProfileOverride(cargoPolicyFiles, read({ ...clean, [file.path]: ioError(code) })),
        error => error?.message?.includes(`${file.path} must be readable to check Cargo profiles (${code})`),
        `${file.path} ${code}`,
      );
    }
  }
  assert.throws(
    () => assertNoCargoProfileOverride(cargoPolicyFiles, read({ ...clean, '../Cargo.toml': ioError('ENOENT') })),
    error => error?.message?.includes('../Cargo.toml must be readable to check Cargo profiles (ENOENT)'),
  );

  for (const file of cargoPolicyFiles) {
    assert.throws(
      () => assertNoCargoProfileOverride(cargoPolicyFiles, read({ ...clean, [file.path]: '[profile.dev]\ndebug = 0\n' })),
      error => error?.message?.includes(`${file.path} must not override Cargo profiles`),
      file.path,
    );
  }
});
