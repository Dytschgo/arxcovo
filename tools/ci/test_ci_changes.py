import contextlib
import io
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import ci_changes

ROOT = Path(__file__).resolve().parents[2]
FULL = {"rust": True, "ui": True, "docs_only": False}
DOCS = {"rust": False, "ui": False, "docs_only": True}
RUST = {"rust": True, "ui": False, "docs_only": False}
UI = {"rust": False, "ui": True, "docs_only": False}


def decide(*paths, cited=()):
    return ci_changes.decide(list(paths), frozenset(cited))[0]


class Rules(unittest.TestCase):
    def assertEach(self, paths, want):
        for path in paths:
            with self.subTest(path=path):
                self.assertEqual(decide(path), want)

    def test_docs_only_changes_skip_every_worker(self):
        self.assertEach(["docs/PROGRESS.md", "docs/adr/0001-x.md", "docs/design/a.png", "docs/ROADMAP.md",
                         "AGENTS.md", "CLAUDE.md", "README.md", "SECURITY.md", "CONTRIBUTING.md", "LICENSE"], DOCS)
        self.assertEqual(decide("docs/PROGRESS.md", "README.md", "docs/reviews/x.md"), DOCS)

    def test_docs_that_can_reach_a_test_run_everything(self):
        self.assertEach(["docs/ci-duration-history.json", "docs/evidence/a.jsonl", "docs/evidence/a.patch",
                         "docs/design/night-orbit/arx-data.js", "docs/x.py", "docs/x.ps1", "docs/x.sh", "docs/x.rs",
                         "docs/x.toml", "docs/x.mjs", "docs/x.css", "docs/no-suffix"], FULL)
        self.assertEqual(decide("docs/G2-Acceptance.md", cited={"g2-acceptance.md"}), FULL)
        self.assertEqual(decide("docs/ROADMAP.md", cited={"roadmap.md"}), DOCS)

    def test_rust_only_changes_skip_ui(self):
        self.assertEach(["crates/arxd/src/main.rs", "crates/arxd/README.md", "vendor/libsqlite3-sys-0.35.0/build.rs",
                         "packaging/linux/arxd.service", "Cargo.lock", "rust-toolchain.toml",
                         "tools/ci/custody/run.py", "tools/ci/check-windows-nextest-evidence.py",
                         "tools/fence-test/fence.py", "tools/ratchet/ratchet.py", "tools/session2_runner/root_test.py",
                         "tools/unix-exec-validation/driver.py", "tools/windows-identity-probe/Test-CiValidation.ps1",
                         "tools/windows-native-replay/Admission.cs", "tools/shipping_trace/trace.py"], RUST)
        self.assertEqual(decide("crates/arxd/src/main.rs", "docs/PROGRESS.md"), RUST)

    def test_ui_only_changes_skip_rust(self):
        self.assertEach(["ui/src/App.tsx", "ui/src/styles.css", "ui/index.html", "desktop/main.cjs", "package.json",
                         "package-lock.json", ".node-version", ".npmrc", "playwright.config.ts",
                         "eslint.config.mjs"], UI)
        self.assertEqual(decide("ui/src/App.tsx", "docs/PROGRESS.md"), UI)

    def test_files_the_ui_job_reads_outside_ui_run_everything(self):
        self.assertEach(["scripts/policy.mjs", "scripts/g3-stage/g3-common.ps1", "scripts/check-bound-sqlite.py",
                         "tools/acceptance/g3_observer/observer_sign.py", "tools/acceptance/m2/acceptance-stdio.py",
                         "tools/acceptance/g2/test-owner-batch.ps1", "tools/acceptance/static_network_witness.py",
                         "tools/qemu/e1a-bundle-preflight.ps1", "tools/ci/ubuntu_mirror.py",
                         "tools/ci/test_ubuntu_mirror.py", "tools/ci/run-windows-nextest.ps1",
                         "tools/ci/parallel-steps.json", "tools/ci/run-parallel-steps.py",
                         "tools/ci/test_run_parallel_steps.py",
                         "Cargo.toml", ".cargo/config.toml", ".config/nextest.toml"], FULL)

    def test_workflows_and_the_classifier_run_everything(self):
        self.assertEach([".github/workflows/ci.yml", ".github/workflows/policy.yml", ".github/main-protection.json",
                         "tools/ci/ci_changes.py", "tools/ci/test_ci_changes.py"], FULL)

    def test_unknown_and_misplaced_files_run_everything(self):
        self.assertEach(["new.txt", "NOTES.md", ".gitattributes", ".gitignore", "metrics/baseline.json",
                         "tools/new-tool/run.py", "cratesx/a.rs", "docsx/a.md", "Docs/a.md", "ui.md",
                         "crates/arxd/web/a.ts", "crates/a.mjs", "tools/ci/a.JS", "packaging/a.html",
                         "ui/build.rs", "ui/tool.py", "desktop/run.ps1", "ui/Cargo.toml"], FULL)
        self.assertEqual(decide("docs/PROGRESS.md", "new.txt"), FULL)

    def test_mixed_rust_and_ui_runs_everything(self):
        self.assertEqual(decide("crates/arxd/src/main.rs", "ui/src/App.tsx"), FULL)

    def test_empty_and_oversized_lists_are_refused(self):
        for paths in ([], ["docs/a.md"] * (ci_changes.MAX_PATHS + 1)):
            with self.assertRaises(ci_changes.Unresolved):
                ci_changes.decide(paths, frozenset())


class RepositoryRules(unittest.TestCase):
    """Compare the rules with what this checkout's tests open."""

    def test_documents_opened_by_tests_are_cited(self):
        opened = ["docs/static-vm-acceptance.md", "docs/g2-acceptance.md", "docs/g3-staging-run-sheet.md",
                  "docs/dev-host-setup.md", "docs/adr/0037-acceptance-custody.md",
                  "docs/briefs/m3-custody-hosted-pins.md",
                  "docs/evidence/linux-a7-d9c-opus-source-preparation.md"]
        cited = ci_changes.cited_docs(ROOT, [*opened, "docs/PROGRESS.md"])
        for path in opened:
            self.assertTrue((ROOT / path).is_file(), path)
            self.assertEqual(ci_changes.classify(path, cited), ci_changes.BOTH, path)
        self.assertNotIn("progress.md", cited)

    def test_paths_opened_by_node_tests_select_ui(self):
        found = set()
        for source in [*(ROOT / "scripts").glob("*.mjs"), *(ROOT / "scripts/fixtures").glob("*.mjs")]:
            text = source.read_text(encoding="utf-8")
            for reference in re.findall(r"""['"]((?:\.\./)+[\w./-]+\.\w+)['"]""", text):
                target = (source.parent / reference).resolve()
                if target.is_file() and target.is_relative_to(ROOT):
                    found.add(target.relative_to(ROOT).as_posix())
        self.assertLessEqual({".github/workflows/ci.yml", ".config/nextest.toml", "Cargo.toml",
                              "tools/ci/run-windows-nextest.ps1", "docs/ci-duration-history.json"}, found)
        for path in sorted(found):
            self.assertIn("ui", ci_changes.classify(path, frozenset()), path)

    def test_paths_run_by_the_ui_job_select_ui(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        ui = re.search(r"^  ui:\n(.*?)^  \w+:\n", workflow, re.DOTALL | re.MULTILINE).group(1)
        manifest = json.loads((ROOT / "tools/ci/parallel-steps.json").read_text(encoding="utf-8"))
        text = ui + "".join(json.dumps(manifest["tasks"][task]) for group in re.findall(
            r"run-parallel-steps\.py (\S+)", ui) for task in manifest["groups"][group])
        # Unittest suites name a folder and a file pattern separately.
        found = {f"{folder}/{name}" for folder, name in re.findall(r"""-s"?,? "?([\w./-]+)"?,? "?-p"?,? ["']([\w.-]+)["']""", text)}
        found |= {path for path in re.findall(r"(?:tools|scripts)/[\w./-]+", text) if (ROOT / path).is_file()}
        found |= {f"{path}/any.py" for path in re.findall(r"tools/acceptance/\w+", text)}
        self.assertLessEqual({"tools/ci/run-parallel-steps.py", "tools/ci/ubuntu_mirror.py",
                              "tools/ci/test_ubuntu_mirror.py", "tools/acceptance/g2/test_mcp_probe.py",
                              "tools/acceptance/m2/any.py", "scripts/g3-stage/test-g3-stage.ps1"}, found)
        for path in sorted(found):
            self.assertIn("ui", ci_changes.classify(path, frozenset()), path)

    def test_paths_opened_by_ui_acceptance_scripts_select_ui(self):
        found = set()
        for folder in ("scripts/g3-stage", "tools/acceptance"):
            for source in (ROOT / folder).rglob("*.ps1"):
                text = source.read_text(encoding="utf-8-sig").replace("\\", "/")
                for reference in re.findall(r"""((?:\.\./){2,}[\w./-]+\.\w+)""", text):
                    target = (source.parent / reference).resolve()
                    if target.is_file() and target.is_relative_to(ROOT):
                        found.add(target.relative_to(ROOT).as_posix())
        self.assertIn("tools/qemu/e1a-bundle-preflight.ps1", found)
        cited = ci_changes.cited_docs(ROOT, sorted(found))
        for path in sorted(found):
            self.assertIn("ui", ci_changes.classify(path, cited), path)

    def test_paths_embedded_in_rust_select_rust(self):
        found = set()
        for source in (ROOT / "crates").rglob("*.rs"):
            text = source.read_text(encoding="utf-8")
            if "include_" not in text:
                continue
            for reference in re.findall(r"""include_(?:str|bytes)!\(\s*"((?:\.\./)+[^"]+)\"""", text):
                target = (source.parent / reference).resolve()
                if target.is_file() and target.is_relative_to(ROOT):
                    found.add(target.relative_to(ROOT).as_posix())
        self.assertIn("docs/static-vm-acceptance.md", found)
        cited = ci_changes.cited_docs(ROOT, sorted(found))
        for path in sorted(found):
            self.assertIn("rust", ci_changes.classify(path, cited), path)


class EndToEnd(unittest.TestCase):
    """Run the script's entry point against a scratch repository's merge commit."""

    @classmethod
    def setUpClass(cls):
        # Build the base history once. Each test works on its own copy.
        scratch = tempfile.TemporaryDirectory()
        cls.addClassCleanup(scratch.cleanup)
        cls.template = Path(scratch.name) / "template"
        cls.template.mkdir()
        base = cls()
        base.root = cls.template
        base.git("init", "-q", "-b", "main")
        base.write("docs/a.md", "a\n" * 20)
        base.write("docs/read.md", "read\n")
        base.write("crates/x.rs", 'const R: &str = include_str!("../docs/read.md");\n')
        base.commit("base")
        base.git("checkout", "-q", "-b", "topic")

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name) / "repo"
        shutil.copytree(self.template, self.root)

    def git(self, *args):
        identity = ("-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                    "-c", "core.autocrlf=false", "-c", "core.hooksPath=")
        return subprocess.run(["git", *identity, *args], cwd=self.root, check=True, capture_output=True,
                              text=True).stdout.strip()

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message)
        return self.git("rev-parse", "HEAD")

    def merge(self):
        """Advance main, then merge the topic branch as GitHub does for a pull request."""
        head = self.commit("topic")
        self.git("checkout", "-q", "main")
        self.write("crates/base-only.rs", "\n")
        self.commit("later base work")
        self.git("merge", "-q", "--no-ff", "-m", "merge", head)
        return head, self.git("rev-parse", "HEAD")

    def run_main(self, head, sha, event="pull_request", payload=None):
        event_path, output = self.root / ".git/event.json", self.root / ".git/output"
        output.unlink(missing_ok=True)
        event_path.write_text(payload if payload is not None
                              else json.dumps({"pull_request": {"head": {"sha": head}}}), encoding="utf-8")
        environ = {"GITHUB_EVENT_NAME": event, "GITHUB_EVENT_PATH": str(event_path), "GITHUB_SHA": sha,
                   "GITHUB_OUTPUT": str(output)}
        with contextlib.redirect_stdout(io.StringIO()) as log:
            self.assertEqual(ci_changes.main(self.root, environ), 0)
        rows = [line.split("=") for line in output.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([name for name, _ in rows], ["rust", "ui", "docs_only"])
        self.log = log.getvalue()
        return {name: {"true": True, "false": False}[value] for name, value in rows}

    def test_docs_only_merge_ignores_newer_base_commits(self):
        self.write("docs/a.md", "changed\n")
        self.assertEqual(self.run_main(*self.merge()), DOCS)
        self.assertIn("docs/a.md", self.log)
        self.assertNotIn("base-only", self.log)

    def test_a_doc_opened_by_code_runs_everything(self):
        self.write("docs/read.md", "changed\n")
        self.assertEqual(self.run_main(*self.merge()), FULL)

    def test_moving_code_into_docs_counts_the_old_path(self):
        self.write("crates/x.rs", "moved\n" * 20)
        self.commit("grow")
        self.git("mv", "crates/x.rs", "docs/x.md")
        self.assertEqual(self.run_main(*self.merge()), RUST)

    def test_deleting_code_counts(self):
        self.git("rm", "-q", "crates/x.rs")
        self.assertEqual(self.run_main(*self.merge()), RUST)

    def test_control_characters_in_a_path_stay_escaped_in_the_log(self):
        with mock.patch.object(ci_changes, "pull_request_paths", return_value=["docs/a\n::error::x.py"]):
            self.assertEqual(self.run_main(*self.merge()), FULL)
        self.assertNotIn("\n::error", self.log)

    def test_other_events_run_everything(self):
        self.write("docs/a.md", "changed\n")
        head, sha = self.merge()
        for event in ("push", "workflow_dispatch", "schedule", "pull_request_target", ""):
            with self.subTest(event=event):
                self.assertEqual(self.run_main(head, sha, event), FULL)

    def test_unusable_events_and_checkouts_run_everything(self):
        self.write("docs/a.md", "changed\n")
        head, sha = self.merge()
        for name, args in {
            "stale head": (sha, sha), "wrong merge": (head, head), "short": (head[:7], sha), "missing": (None, sha),
        }.items():
            with self.subTest(name):
                self.assertEqual(self.run_main(*args), FULL)
        for payload in ("", "{}", "[]", '{"pull_request": null}'):
            with self.subTest(payload=payload):
                self.assertEqual(self.run_main(head, sha, payload=payload), FULL)
        self.git("checkout", "-q", "topic")  # one parent, not a merge
        self.assertEqual(self.run_main(head, head), FULL)

    def test_empty_diff_and_failed_git_run_everything(self):
        head, sha = self.merge()
        self.assertEqual(self.run_main(head, sha), FULL)
        self.assertIn("empty", self.log)
        for error in (OSError("x"), subprocess.TimeoutExpired("git", 1), ci_changes.Unresolved("x")):
            with self.subTest(error=error), mock.patch.object(ci_changes, "git", side_effect=error):
                self.assertEqual(self.run_main(head, sha), FULL)

    def test_failed_citation_search_runs_everything(self):
        self.write("docs/a.md", "changed\n")
        head, sha = self.merge()
        with mock.patch.object(ci_changes, "cited_docs", side_effect=ci_changes.Unresolved("x")):
            self.assertEqual(self.run_main(head, sha), FULL)

    def test_a_depth_two_clone_is_enough(self):
        self.write("docs/a.md", "changed\n")
        head, sha = self.merge()
        with tempfile.TemporaryDirectory() as clone:
            subprocess.run(["git", "clone", "-q", "--depth", "2", "--branch", "main", self.root.as_uri(), clone],
                           check=True, capture_output=True)
            self.assertEqual(ci_changes.pull_request_paths(clone, head, sha), ["docs/a.md"])


if __name__ == "__main__":
    unittest.main()
