"""Check each first-party, Git-tracked Rust file directly with rustfmt."""

from functools import cache
import json
import os
from pathlib import Path
import stat
import subprocess
import sys


EDITION = "2024"
# All files are passed explicitly. Do not follow modules into untracked or vendored files.
RUSTFMT = ["rustfmt", "--edition", EDITION, "--check", "--config", "skip_children=true", "--"]


def assert_edition(root):
    result = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--locked", "--format-version", "1"],
        cwd=root, check=True, stdout=subprocess.PIPE,
    )
    for package in json.loads(result.stdout)["packages"]:
        if package["edition"] != EDITION:
            raise ValueError(f"{package['name']} uses edition {package['edition']}; expected {EDITION}")
        for target in package["targets"]:
            if target["edition"] != EDITION:
                raise ValueError(
                    f"{package['name']} target {target['name']} uses edition {target['edition']}; expected {EDITION}"
                )


def tracked_sources(root):
    result = subprocess.run(
        ["git", "ls-files", "-z", "--deduplicate", "--", "*.rs", ":(exclude,top)vendor/**"],
        cwd=root, check=True, stdout=subprocess.PIPE,
    )
    files = list(filter(None, os.fsdecode(result.stdout).split("\0")))
    if not files:
        raise ValueError("no first-party Rust files are tracked by Git")

    @cache
    def check_path(path):
        metadata = (root / path).lstat()
        if stat.S_ISLNK(metadata.st_mode) or (
            getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise ValueError(f"Rust source path crosses a symlink or reparse point: {path}")
        return metadata.st_mode

    for name in files:
        path = Path(name)
        for parent in reversed(path.parents):
            check_path(parent)
        if not stat.S_ISREG(check_path(path)):
            raise ValueError(f"tracked Rust source must be a regular file: {name}")
    return files


def windows_batches(files, limit=30_000):
    """Leave room for the Windows process command line after argument quoting."""
    def quoted_length(args):
        return len(subprocess.list2cmdline(args).encode("utf-16-le")) // 2

    base_length = quoted_length(RUSTFMT)
    length = base_length
    batch = []
    for file in files:
        added = 1 + quoted_length([file])
        if batch and length + added > limit:
            yield batch
            batch = []
            length = base_length
        batch.append(file)
        length += added
    if batch:
        yield batch


def main():
    root = Path.cwd()
    try:
        assert_edition(root)
        files = tracked_sources(root)
        batches = list(windows_batches(files)) if os.name == "nt" else [files]
        print(f"Checking {len(files)} Git-tracked Rust files with rustfmt ({len(batches)} invocation(s))", flush=True)
        for batch in batches:
            status = subprocess.run([*RUSTFMT, *batch], cwd=root).returncode
            if status:
                return status
        return 0
    except subprocess.CalledProcessError as error:
        print(f"Tracked Rust formatting check: {error.cmd[0]} exited with status {error.returncode}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as error:
        print(f"Tracked Rust formatting check: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
