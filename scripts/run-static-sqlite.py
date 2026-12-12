#!/usr/bin/env python3
"""Build and exercise the ADR 0101 SQLite candidate on prepared x86-64 Linux."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[1]
CHECKER = [sys.executable, "-I", "-B", ROOT / "scripts/check-bound-sqlite.py"]
TARGET = "x86_64-unknown-linux-musl"
BUILD = ["--package", "arxd", "--release", "--target", TARGET, "--message-format=json"]
SYMBOLS = {"sqlite3_arxcovo_bound_abi_v1", "sqlite3_arxcovo_qualify_main_v1"}
RUSQLITE_FEATURES = ["backup", "bundled", "modern_sqlite"]
MIGRATION = "store::account_choice_tests::v3_rebuild_preserves_every_populated_column_and_canonical_index"
SUITES = (
    ("cluster::bound_open::", 29, set(), set()),
    ("cluster::log_store::", 18, {"tests::crash_child"},
     {"tests::four_process_kills_recover_exact_pre_post_and_replay"}),
    ("cluster::state_store::", 18, {"tests::crash_child"},
     {"tests::four_process_kills_recover_exact_reference_and_next_index"}),
)
TEST_ROW = re.compile(r"test ([a-zA-Z0-9_:]+) \.\.\. (ok|ignored(?:, .*)?)")
TEST_RESULT = re.compile(
    r"test result: ok\. (\d+) passed; 0 failed; (\d+) ignored; 0 measured; \d+ filtered out;.*")


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(2, "FAIL: invalid arguments. See --help.\n")


class RunError(Exception):
    """An error with a fixed message safe to report outside the scratch directory."""


def require(condition, message):
    if not condition:
        raise RunError(message)


def run(stage, command, cwd, env):
    print(f"Running {stage}", flush=True)
    try:
        result = subprocess.run(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False)
    except OSError:
        raise RunError(f"{stage} could not start") from None
    require(result.returncode == 0, f"{stage} exited with status {result.returncode}")
    return result.stdout


def cargo(stage, args, env, compiler):
    # Only the fixed target-specific C compiler is added after preflight.
    run("SQLite override preflight", [*CHECKER, "--check-loader-env", "--static-run"], ROOT, env)
    return run(stage, ["cargo", *args], ROOT, {**env, f"CC_{TARGET.replace('-', '_')}": compiler})


def checked_file(raw_path, directory):
    path = Path(raw_path)
    require(path.is_absolute() and path.is_relative_to(directory)
            and path.resolve(strict=True) == path and path.is_file(),
            "Cargo artifact is not an ordinary file in the private target")
    return path


def only(items, message):
    require(len(items) == 1, message)
    return items[0]


def artifacts(metadata, messages, release_dir, *, test):
    package = only([p for p in metadata["packages"] if p["name"] == "arxd"],
                   "expected exactly one arxd package")
    sqlite = only([p for p in metadata["packages"] if p["name"] == "libsqlite3-sys"],
                  "expected exactly one SQLite package")
    kind = "lib" if test else "bin"
    artifact = only([
        m for m in messages if m["reason"] == "compiler-artifact"
        and m["package_id"] == package["id"] and m["target"]["name"] == "arxd"
        and m["target"]["kind"] == [kind] and m["profile"]["test"] is test
        and m["executable"]
    ], "expected exactly one matching arxd executable artifact")
    executable = checked_file(artifact["executable"], release_dir)
    require(os.access(executable, os.X_OK), "arxd artifact is not executable")

    compiled = only([
        m for m in messages if m["reason"] == "compiler-artifact"
        and m["package_id"] == sqlite["id"] and m["target"]["kind"] == ["lib"]
    ], "expected exactly one compiled SQLite library")
    node = only([n for n in metadata["resolve"]["nodes"] if n["id"] == sqlite["id"]],
                "SQLite feature resolution is missing")
    require(sorted(compiled["features"]) == sorted(node["features"]),
            "compiled SQLite features differ from verified metadata")
    wrapper = only([p for p in metadata["packages"] if p["name"] == "rusqlite"],
                   "expected exactly one rusqlite package")
    library = only([m for m in messages if m["reason"] == "compiler-artifact"
                    and m["package_id"] == wrapper["id"] and m["target"]["kind"] == ["lib"]],
                   "expected one compiled rusqlite library")
    require(sorted(library["features"]) == RUSQLITE_FEATURES, "unexpected rusqlite features")
    build = only([
        m for m in messages if m["reason"] == "build-script-executed"
        and m["package_id"] == sqlite["id"]
    ], "expected exactly one SQLite build-script message")
    archive = checked_file(Path(build["out_dir"]) / "libsqlite3.a", release_dir)
    return executable, archive, sorted(compiled["features"])


def check_elf(report):
    # GNU readelf supplies these fields in the C locale.
    for field in (r"Class:\s+ELF64", r"Machine:\s+Advanced Micro Devices X86-64",
                  r"Type:\s+DYN\b.*", r"\s+LOAD\s+.*", r"\s+.*\(FLAGS_1\).*\bPIE\b.*"):
        require(re.search(rf"^\s*{field}$", report, re.MULTILINE),
                "expected a Linux x86-64 static PIE ELF")
    require(not re.search(r"^\s*INTERP\s|\((?:NEEDED|FILTER|AUXILIARY)\)", report, re.MULTILINE),
            "ELF requests an interpreter or a shared library")


def sha256(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


class Candidate(NamedTuple):
    executable: Path
    image_hash: str
    archive: Path
    archive_hash: str


def build_candidate(label, args, metadata_path, work, env, compiler, *, test):
    data = cargo(label, args, env, compiler)
    messages = []
    messages_path = work / ("lib-test.jsonl" if test else "daemon.jsonl")
    with messages_path.open("w", encoding="utf-8") as file:
        for line in data.splitlines():
            if not line.strip():
                continue
            message = json.loads(line)
            if message["reason"] in {"compiler-artifact", "build-script-executed"}:
                messages.append(message)
                file.write(line.decode("utf-8") + "\n")
    run(f"{label} SQLite inventory and metadata self-test",
        [*CHECKER, "--metadata", metadata_path, "--build-messages", messages_path, "--self-test"],
        ROOT, env)
    executable, archive, features = artifacts(
        json.loads(metadata_path.read_bytes()), messages,
        Path(env["CARGO_TARGET_DIR"]) / TARGET / "release", test=test)
    check_elf(run(f"{label} ELF inspection", ["readelf", "-W", "-h", "-l", "-d", executable],
                  work, env).decode("ascii"))
    symbols = run(f"{label} SQLite symbol inspection", ["nm", "--defined-only", "-P", executable],
                  work, env).splitlines()
    defined = set()
    for line in symbols:
        fields = line.split(maxsplit=2)
        if len(fields) >= 2 and fields[1] in {b"T", b"t"}:
            defined.add(fields[0].decode("ascii", errors="replace"))
    require(SYMBOLS <= defined, f"{label} is missing linked bound SQLite definitions")
    image_hash, archive_hash = sha256(executable), sha256(archive)
    print(f"PASS {label} ELF64 x86-64 static PIE SHA-256 {image_hash}")
    print(f"PASS {label} static=sqlite3 libsqlite3.a SHA-256 {archive_hash}")
    print(f"PASS {label} SQLite features {', '.join(features)}")
    print(f"PASS {label} rusqlite features {', '.join(RUSQLITE_FEATURES)}")
    print(f"PASS {label} defined SQLite symbols {', '.join(sorted(SYMBOLS))}", flush=True)
    return Candidate(executable, image_hash, archive, archive_hash)


def check_pair(daemon, harness):
    require(not harness.executable.samefile(daemon.executable) and harness.image_hash != daemon.image_hash,
            "daemon and library harness must be distinct artifacts")
    require(daemon.archive_hash == harness.archive_hash, "SQLite archives differ across builds")
    for image, image_hash, archive, archive_hash in (daemon, harness):
        require(sha256(image) == image_hash and sha256(archive) == archive_hash,
                "build artifacts changed during verification")


def test_counts(output, selector, expected, ignored_suffixes, required_suffixes, *, exact=False):
    passed, ignored = set(), set()
    summaries = []
    for line in output.splitlines():
        if line.startswith("test result:"):
            summaries.append(TEST_RESULT.fullmatch(line))
        elif line.startswith("test "):
            row = TEST_ROW.fullmatch(line)
            require(row is not None, "unexpected libtest result row")
            name, status = row.groups()
            matches = name == selector if exact else name.startswith(selector)
            require(matches and name not in passed and name not in ignored,
                    "unexpected or duplicate libtest case")
            (passed if status == "ok" else ignored).add(name)
    require(ignored == {selector + suffix for suffix in ignored_suffixes},
            "unexpected ignored libtest cases")
    require({selector + suffix for suffix in required_suffixes} <= passed,
            "required libtest case did not pass")
    require(len(passed) + len(ignored) == expected, "unexpected libtest case count")
    summary = only(summaries, "expected exactly one libtest summary")
    require(summary is not None and tuple(map(int, summary.groups())) == (len(passed), len(ignored)),
            "libtest summary does not match individual results")
    return len(passed), len(ignored)


def run_tests(executable, work, env):
    passed_total = ignored_total = 0
    for selector, expected, ignored, required in (*SUITES, (MIGRATION, 1, set(), {""})):
        exact = selector == MIGRATION
        flags = ["--exact"] if exact else []
        data = run(selector, [executable, selector, *flags, "--format", "pretty",
                             "--color", "never", "--test-threads", "1"], work, env)
        passed, skipped = test_counts(data.decode("utf-8", errors="replace"), selector,
                                      expected, ignored, required, exact=exact)
        print(f"PASS {selector} {passed} passed, {skipped} ignored", flush=True)
        if not exact:
            passed_total += passed
            ignored_total += skipped
    print(f"PASS cluster SQLite suites {passed_total} passed, {ignored_total} ignored", flush=True)


def check_host(scratch):
    require(platform.system() == "Linux" and platform.machine() == "x86_64",
            "prepared Linux x86-64 host required")
    require(os.getuid() != 0 and os.getuid() == os.geteuid(), "ordinary nonroot login required")
    require(scratch.is_absolute() and scratch.resolve(strict=True) == scratch and scratch.is_dir(),
            "scratch must be an existing absolute directory without symlinks")
    mode = scratch.stat()
    require(mode.st_uid == os.getuid() and not mode.st_mode & 0o022,
            "scratch must be owned by the caller without group or other write access")


def main():
    parser = Parser(description=__doc__)
    parser.add_argument("--scratch", required=True, type=Path, help="existing, owned task scratch directory")
    parser.add_argument("--musl-cc", choices=("musl-gcc", "x86_64-linux-musl-gcc"), default="musl-gcc")
    args = parser.parse_args()
    check_host(args.scratch)
    with tempfile.TemporaryDirectory(prefix="arx-static-", dir=args.scratch) as temporary:
        work = Path(temporary)
        tmp = work / "tmp"
        tmp.mkdir(mode=0o700)
        env = {**os.environ, "CARGO_TARGET_DIR": str(work / "target"), "LC_ALL": "C",
               "CARGO_TERM_COLOR": "never", "RUSTUP_AUTO_INSTALL": "0",
               "TMPDIR": str(tmp), "TMP": str(tmp), "TEMP": str(tmp)}
        env.setdefault("CARGO_HOME", str(Path.home() / ".cargo"))
        pinned = tomllib.loads((ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))["toolchain"]["channel"]
        compiler = shutil.which(args.musl_cc)
        require(compiler is not None and Path(compiler).is_absolute(), "installed musl C compiler required")
        cargo_version = cargo("Cargo version", ["--version"], env, compiler).split()
        rustc_version = run("Rust version", ["rustc", "--version"], ROOT, env).split()
        require(cargo_version[:2] == [b"cargo", pinned.encode("ascii")]
                and rustc_version[:2] == [b"rustc", pinned.encode("ascii")],
                "installed Cargo and Rust must match rust-toolchain.toml")
        print(f"PASS pinned Rust and Cargo {pinned} for {TARGET}. C compiler {args.musl_cc}", flush=True)

        print(f"PASS Cargo.lock SHA-256 {sha256(ROOT / 'Cargo.lock')}", flush=True)
        metadata = work / "metadata.json"
        metadata.write_bytes(cargo("locked musl metadata",
                                   ["metadata", "--locked", "--offline", "--format-version", "1",
                                    "--filter-platform", TARGET], env, compiler))
        daemon = build_candidate("release arxd",
                                 ["build", "--locked", "--offline", "--bin", "arxd", *BUILD],
                                 metadata, work, env, compiler, test=False)
        harness = build_candidate("arxd library tests",
                                  ["test", "--locked", "--offline", "--no-run", "--lib", *BUILD],
                                  metadata, work, env, compiler, test=True)
        check_pair(daemon, harness)
        run_tests(harness.executable, work, env)
        check_pair(daemon, harness)
    print("PASS ADR 0101 static SQLite build and runtime checks. Privileged entry remains unverified.")


if __name__ == "__main__":
    try:
        main()
    except RunError as error:
        sys.exit(f"FAIL: {error}")
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        # Inputs and tool diagnostics can contain private paths.
        sys.exit("FAIL: could not read or validate local inputs")
    except KeyboardInterrupt:
        sys.exit("FAIL: interrupted")
