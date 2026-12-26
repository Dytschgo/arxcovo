"""Decide which ci.yml jobs a pull request can affect (the `changes` job).

Everything runs unless every changed path is proven safe to skip. Pushes to main,
manual runs, unreadable diffs, unknown paths and any internal error all select the
full suite. Rules and maintenance notes: tools/ci/README.md.
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

MAX_PATHS = 3000
MAX_DIFF_BYTES = 1024 * 1024
GIT_TIMEOUT = 60
SHA = re.compile(r"[0-9a-f]{40}")

BOTH = frozenset({"rust", "ui"})
RUST = frozenset({"rust"})
UI = frozenset({"ui"})
NEITHER = frozenset()

# Root documents that no build, test or packaging step opens.
ROOT_DOCS = frozenset({"AGENTS.md", "CLAUDE.md", "CONTRIBUTING.md", "LICENSE", "README.md", "SECURITY.md"})
# `eslint .` lints docs too, so scripts there are not documents. Data files
# (JSON, JSONL, patches) are test fixtures more often than prose.
DOC_SUFFIXES = frozenset({".md", ".png", ".jpg", ".txt", ".html"})
# Code cites these in comments and ignore reasons, but no ci.yml job opens them.
CITED_ONLY = frozenset({"docs/ROADMAP.md"})

OWN_FILES = ("tools/ci/ci_changes.py", "tools/ci/test_ci_changes.py")

# Read by the Rust, authority fence and Windows jobs and by nothing in `ui`.
RUST_ONLY_PREFIXES = (
    "crates/",
    "packaging/",
    "vendor/",
    "tools/ci/",
    "tools/fence-test/",
    "tools/ratchet/",
    "tools/session2_runner/",
    "tools/shipping_trace/",
    "tools/unix-exec-validation/",
    "tools/windows-identity-probe/",
    "tools/windows-native-replay/",
)
RUST_ONLY_FILES = frozenset({"Cargo.lock", "rust-toolchain.toml"})
# Exceptions inside the prefixes above. The ui job runs the mirror script and the
# parallel suite runner, and scripts/ci-workflow.test.mjs (npm test) reads the
# nextest runner and the suite list. The classifier decides what runs, so editing
# it runs everything.
NOT_RUST_ONLY = frozenset({
    *OWN_FILES,
    "tools/ci/parallel-steps.json",
    "tools/ci/run-parallel-steps.py",
    "tools/ci/run-windows-nextest.ps1",
    "tools/ci/test_run_parallel_steps.py",
    "tools/ci/test_ubuntu_mirror.py",
    "tools/ci/ubuntu_mirror.py",
})
WEB_SUFFIXES = frozenset({
    ".cjs", ".css", ".cts", ".htm", ".html", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx",
})

# Read by the `ui` job and by nothing in the Rust, fence and Windows jobs.
UI_ONLY_PREFIXES = ("desktop/", "ui/")
UI_ONLY_FILES = frozenset({
    ".node-version", ".npmrc", "eslint.config.mjs", "package-lock.json", "package.json", "playwright.config.ts",
})
NATIVE_SUFFIXES = frozenset({".ps1", ".py", ".rs", ".sh", ".toml"})


class Unresolved(Exception):
    """The changed paths cannot be trusted, so the full suite must run."""


def doc_name(path):
    return PurePosixPath(path).name.lower()


def classify(path, cited):
    """Return the worker groups one path can affect. `cited` holds the names of docs that code mentions."""
    suffix = PurePosixPath(path).suffix.lower()
    if path in ROOT_DOCS:
        return NEITHER
    if path.startswith("docs/"):
        if suffix in DOC_SUFFIXES and (path in CITED_ONLY or doc_name(path) not in cited):
            return NEITHER
        return BOTH
    if path in RUST_ONLY_FILES or (
            path.startswith(RUST_ONLY_PREFIXES) and path not in NOT_RUST_ONLY and suffix not in WEB_SUFFIXES):
        return RUST
    if path in UI_ONLY_FILES or (path.startswith(UI_ONLY_PREFIXES) and suffix not in NATIVE_SUFFIXES):
        return UI
    return BOTH


def decide(paths, cited):
    """Map changed paths to job outputs plus the group of every path."""
    if not paths:
        raise Unresolved("the diff is empty")
    if len(paths) > MAX_PATHS:
        raise Unresolved(f"the diff has more than {MAX_PATHS} paths")
    groups = {path: classify(path, cited) for path in paths}
    affected = frozenset().union(*groups.values())
    return {"rust": "rust" in affected, "ui": "ui" in affected, "docs_only": not affected}, groups


def git(root, *args, ok=(0,), stdin=b""):
    result = subprocess.run(["git", *args], cwd=root, input=stdin, capture_output=True,
                            timeout=GIT_TIMEOUT, check=False)
    if result.returncode not in ok:
        raise Unresolved(f"git {args[0]} failed")
    return result.stdout


def pull_request_paths(root, head_sha, merge_sha):
    """List what merging the PR changes: the tested merge commit against its base parent."""
    if not all(isinstance(sha, str) and SHA.fullmatch(sha) for sha in (head_sha, merge_sha)):
        raise Unresolved("the event has no usable commit IDs")
    commits = git(root, "rev-list", "--parents", "-n", "1", "HEAD").decode("ascii").split()
    if len(commits) != 3 or commits[0] != merge_sha or commits[2] != head_sha:
        raise Unresolved("the checkout is not this pull request's merge commit")
    # --no-renames lists both the old and the new path of a move.
    raw = git(root, "diff-tree", "-r", "-z", "--name-only", "--no-renames", commits[1], commits[0])
    if len(raw) > MAX_DIFF_BYTES:
        raise Unresolved("the diff is too large")
    return [path for path in raw.decode("utf-8").split("\0") if path]


def cited_docs(root, paths):
    """Return the lowercase names of changed docs that any tracked file outside docs mentions.

    This catches a test that opens a doc, including one added after this script.
    Markdown is ignored because nothing executes it. The classifier's own files name
    docs as examples, and the changes job runs their tests on every pull request.
    """
    names = sorted({doc_name(path) for path in paths if path.startswith("docs/")})
    if not names:
        return frozenset()
    if any("\n" in name for name in names):
        raise Unresolved("a document name contains a line break")
    # One search for all names keeps the run time flat for large diffs.
    found = git(root, "grep", "-h", "-o", "-I", "-F", "-i", "-f", "-", "HEAD",
                "--", ":(top)", ":(top,exclude)docs", ":(top,exclude,glob)**/*.md",
                *(f":(top,exclude){path}" for path in OWN_FILES),
                ok=(0, 1), stdin="\n".join(names).encode() + b"\n")
    return frozenset(found.decode("utf-8").lower().split("\n")) - {""}


def resolve(root, environ):
    if environ.get("GITHUB_EVENT_NAME") != "pull_request":
        raise Unresolved("only pull requests may skip jobs")
    event = json.loads(Path(environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    paths = pull_request_paths(root, event["pull_request"]["head"]["sha"], environ.get("GITHUB_SHA"))
    return decide(paths, cited_docs(root, paths))


def main(root, environ):
    try:
        outputs, groups = resolve(root, environ)
        reason = f"{len(groups)} changed paths, all recognized or run in full"
    except Exception as error:  # Any surprise must select the full suite.
        outputs, groups = {"rust": True, "ui": True, "docs_only": False}, {}
        reason = f"full suite: {error if isinstance(error, Unresolved) else type(error).__name__}"
    lines = [f"{name}={str(value).lower()}" for name, value in outputs.items()]
    with open(environ["GITHUB_OUTPUT"], "a", encoding="utf-8", newline="\n") as output:
        output.write("\n".join(lines) + "\n")
    print(reason)
    for line in lines:
        print(f"  {line}")
    # repr keeps control characters in a path from reaching the runner as a command.
    for path, group in groups.items():
        print(f"  {'+'.join(sorted(group)) or 'none':8} {ascii(path)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(__file__).resolve().parents[2], os.environ))
