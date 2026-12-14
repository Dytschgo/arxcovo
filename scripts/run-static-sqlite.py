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
import struct
import subprocess
import sys
import tempfile
import tomllib
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[1]
CHECKER = [sys.executable, "-I", "-B", ROOT / "scripts/check-bound-sqlite.py"]
ENTRY_VERIFIER = [sys.executable, "-I", "-B", ROOT / "tools/ci/entry_verify/verify_entry.py"]
# The release daemon's pre-relocation entry (ADR 0101, Proof 3): every role
# token reaches its gated body only through its sized role-gate caller.
ENTRY_GATE = "ARX_ENTRY_ROLE_GATE"
ENTRY_ROLE_GATES = (
    ("arx_gated_service_run", "arx_role_gate_service_run", 1),
    ("arx_gated_stop_cleanup", "arx_role_gate_stop_cleanup", 2),
    ("arx_gated_b1_actor", "arx_role_gate_b1_actor", 4),
)
TARGET = "x86_64-unknown-linux-musl"
BUILD = ["--package", "arxd", "--release", "--target", TARGET, "--message-format=json"]
# The full libtest crate dominates the cold build. Keep the actual daemon and
# every dependency at stock release optimization, including the C amalgamation.
HARNESS = ["test", "--locked", "--offline", "--no-run", "--lib", *BUILD,
           "--config", "profile.release.package.arxd.opt-level=0"]
SYMBOLS = {"sqlite3_arxcovo_bound_abi_v1", "sqlite3_arxcovo_qualify_main_v1"}
RUSQLITE_FEATURES = ["backup", "bundled", "modern_sqlite"]
MIGRATION = "store::account_choice_tests::v3_rebuild_preserves_every_populated_column_and_canonical_index"
EXTENSION_REFUSAL = "store::static_sqlite_tests::c_extension_loader_refuses_without_opening_either_filename"
SERVICE_RUN = "service::owner_cli::tests::installed_argv_is_platform_exact_before_runtime"
STOP_CLEANUP = ("service::application::tests::local_intake::ordinary_restart::"
                "post_stop_checks_live_bound_and_inventory_before_cleanup_including_admin")
EXACT_CASES = (MIGRATION, EXTENSION_REFUSAL, SERVICE_RUN, STOP_CLEANUP)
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
    require(artifact["profile"].get("opt_level") == ("0" if test else "3")
            and compiled["profile"].get("opt_level") == "3"
            and library["profile"].get("opt_level") == "3",
            "unexpected optimization level for arxd or SQLite")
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



# x86-64 sqlite3_vfs from the pinned amalgamation. The pointer fields used
# below are checked via the relocations applied at static PIE startup.
VFS_BYTES = 168
VFS_NAMES = ("unix", "unix-none", "unix-dotfile", "unix-excl")
VFS_LOADER_SLOTS = dict(zip(("Open", "Error", "Sym", "Close"), (72, 80, 88, 96)))
MUSL_LIBC_SHA256 = "e699c64b0c6b427d89ad5bf767bf78beb30c19930c5dedff635951636e8f9f70"
SYMBOL_ROW = re.compile(r"(.+) ([A-Za-z?]) ([0-9a-f]+)(?: ([0-9a-f]+))?")
RELOCATION_ROW = re.compile(r"\s*([0-9a-f]+)\s+[0-9a-f]+\s+(R_X86_64_\S+)\s*(.*?)\s*")


class LinkedImage:
    def __init__(self, file, elf, symbols):
        self.file = file
        self.segments = []
        self.symbols = {}
        self.relocations = {}
        for line in elf.splitlines():
            fields = line.split()
            if fields and fields[0] == "LOAD":
                offset, address, _, length = (int(field, 16) for field in fields[1:5])
                self.segments.append((address, offset, length))
            elif relocation := RELOCATION_ROW.fullmatch(line):
                slot, kind, operand = relocation.groups()
                address = int(slot, 16)
                require(address not in self.relocations, "duplicate ELF relocation")
                self.relocations[address] = int(operand, 16) if kind == "R_X86_64_RELATIVE" else None
        for line in symbols.splitlines():
            if row := SYMBOL_ROW.fullmatch(line.rstrip(" ")):
                name, kind, address, size = row.groups()
                self.symbols.setdefault(name, []).append((kind, int(address, 16), int(size or "0", 16)))

    def symbol(self, name, accepted):
        kind, address, size = only(self.symbols.get(name, ()), "missing or ambiguous linked symbol")
        require(kind in accepted, f"unexpected linked symbol type for {name}")
        return address, size

    def read(self, address, size):
        offset = only([start + address - base for base, start, length in self.segments
                       if base <= address and address + size <= base + length],
                      "linked evidence is outside a file-backed ELF segment")
        self.file.seek(offset)
        data = self.file.read(size)
        require(len(data) == size, "truncated linked evidence")
        return data

    def pointer(self, address):
        pointer = self.relocations.get(address)
        require(pointer is not None, "linked VFS pointer has no relative relocation")
        return pointer

    def code(self, name, size, accepted="TtWw"):
        address, extent = self.symbol(name, accepted)
        require(extent == size, f"unexpected linked code size for {name}")
        return address, self.read(address, size)


def rel32(code, address, offset):
    return address + offset + 4 + struct.unpack_from("<i", code, offset)[0]


def match_musl_code(image, name, size, digest, edges):
    address, code = image.code(name, size)
    unrelocated = bytearray(code)
    for offset, target in edges.items():
        require(rel32(code, address, offset) == target,
                f"unexpected linked musl operand in {name}")
        unrelocated[offset:offset + 4] = b"\0" * 4
    require(hashlib.sha256(unrelocated).hexdigest() == digest,
            f"linked musl code differs from pinned {name}")


def check_musl_loader(image):
    # Match the selected definition to dlopen.lo from the pinned Rust libc.a.
    # Its only relocated operands address the fixed diagnostic and __dl_seterr.
    addr, code = image.code("dlopen", 25, "W")
    require(image.symbol("stub_dlopen", "t") == (addr, len(code)),
            "dlopen does not select the static musl stub")
    require(code[:9] == bytes.fromhex("48 83 ec 08 31 c0 48 8d 3d")
            and code[13] == 0xe8 and code[18:] == bytes.fromhex("31 c0 48 83 c4 08 c3"),
            "linked dlopen is not the filename-discarding null-return stub")
    message = b"Dynamic loading not supported\0"
    require(image.read(rel32(code, addr, 9), len(message)) == message,
            "static dlopen does not select the fixed diagnostic")
    require(rel32(code, addr, 14) == image.symbol("__dl_seterr", "Tt")[0],
            "static dlopen does not call the linked musl error handler")

    # dlerror.lo text hashes with the original zeroed relocation fields. Check
    # each relocated operand too, including the two references to the free queue.
    vseterr = image.symbol("__dl_vseterr", "Tt")[0]
    match_musl_code(image, "__dl_seterr", 148,
                    "837ef2a21b5f6e401e5af6e69770d94041ed3b697475e2f01380fbd5f4968c3b",
                    {136: vseterr})
    queue = image.symbol("freebuf_queue", "BbDd")[0]
    free = image.symbol("__libc_free", "TtWw")[0]
    format_message = image.symbol("vsnprintf", "TtWw")[0]
    allocate = image.symbol("__libc_malloc", "TtWw")[0]
    match_musl_code(image, "__dl_vseterr", 219,
                    "e7bbf196bd670ed1de64254db056bef70b022fb21345f81649aec3046007c9e8",
                    {23: queue, 40: queue, 59: free, 112: free, 129: format_message,
                     156: allocate, 181: format_message})
    oom = b"Dynamic linker failed to allocate memory for error message\0"
    error_addr, error_code = image.code("dlerror", 49)
    oom_address = rel32(error_code, error_addr, 33)
    require(image.read(oom_address, len(oom)) == oom, "unexpected musl OOM diagnostic")
    match_musl_code(image, "dlerror", 49,
                    "6fd7c8a056016286fee5e1f0d300f5513e0f0635d02013d4fe1506de8f635033",
                    {33: oom_address})


def check_vfs_slots(image):
    unix_table = only([name for name in image.symbols if re.fullmatch(r"aVfs(?:\.\d+)?", name)],
                      "missing or ambiguous bundled Unix VFS table")
    base, size = image.symbol(unix_table, "Dd")
    memdb, memdb_size = image.symbol("memdb_vfs", "Dd")
    require(size == len(VFS_NAMES) * VFS_BYTES and memdb_size == VFS_BYTES,
            "unexpected linked SQLite VFS table sizes")
    for index, name in enumerate((*VFS_NAMES, "memdb")):
        is_memdb = name == "memdb"
        vfs = memdb if is_memdb else base + index * VFS_BYTES
        expected_name = name.encode("ascii") + b"\0"
        require(image.read(image.pointer(vfs + 24), len(expected_name)) == expected_name,
                "unexpected linked SQLite VFS name")
        if is_memdb:
            require(vfs + 32 not in image.relocations and image.read(vfs + 32, 8) == bytes(8),
                    "memdb lower VFS is prepopulated")
        for method, offset in VFS_LOADER_SLOTS.items():
            symbol = ("memdbDl" if is_memdb else "unixDl") + method
            require(image.pointer(vfs + offset) == image.symbol(symbol, "Tt")[0],
                    f"unexpected SQLite VFS slot for {symbol}")


def instructions(output):
    return re.findall(r"^\s*[0-9a-f]+:\s+(\S[^\r\n]*)$", output, re.MULTILINE)


def loader_body(image, name, *, unrolled_size=None):
    # GNU disassemblers can render the same branch differently. Inspect the
    # complete bounded function, allowing one CET landing instruction at entry.
    address, size = image.symbol(name, "Tt")
    if size == unrolled_size:
        # The unrolled form compares against its own entry address. Do not
        # strip an entry instruction and change the basis of that comparison.
        return address + size, image.read(address, size)
    require(0 < size <= 32, f"unexpected linked size for {name}")
    raw = image.read(address, size)
    return address + size, raw.removeprefix(b"\xf3\x0f\x1e\xfa")  # endbr64


def check_filename_path(image):
    end, body = loader_body(image, "unixDlOpen")
    # mov %rsi,%rdi ; mov $RTLD_NOW|RTLD_GLOBAL,%esi ; jmp rel32
    require(len(body) == 13 and body[:9] == bytes.fromhex("48 89 f7 be 02 01 00 00 e9"),
            "unexpected linked Unix VFS filename path")
    require(end + struct.unpack_from("<i", body, 9)[0] == image.symbol("dlopen", "TtWw")[0],
            "unexpected linked Unix VFS loader destination")


def unrolled_memdb_body(method, slot):
    # GCC 16 on x86-64 folds recursive forwarding into nine identical slot
    # loads. Open/Close use rdx. Error/Sym must preserve that third argument.
    if method in ("Open", "Close"):
        load, compare, jump = b"\x48\x8b\x57", b"\x48\x39\xc2", b"\xff\xe2"
    else:
        load, compare, jump = b"\x48\x8b\x4f", b"\x48\x39\xc1", b"\xff\xe1"
    step = bytes.fromhex("48 8b 7f 20") + load + slot + compare
    code = bytearray.fromhex("48 8d 05 f9 ff ff ff")  # lea self(%rip),%rax
    loop = len(code)
    tail = loop + 9 * (len(step) + 2)
    for _ in range(8):
        code.extend(step)
        code.extend((0x75, tail - (len(code) + 2)))  # jne indirect tail jump
    code.extend(step)
    code.extend(struct.pack("<Bb", 0x74, loop - tail))  # je first load
    return bytes(code) + jump


def check_memdb_forwarding(image):
    for method, offset in VFS_LOADER_SLOTS.items():
        # Load pAppData at +32, forward it as argument one and tail-call
        # precisely the corresponding VFS method, possibly skipping self calls.
        slot = bytes([offset])
        unrolled = unrolled_memdb_body(method, slot)
        _, body = loader_body(image, "memdbDl" + method, unrolled_size=len(unrolled))
        require(body in (
            unrolled,
            bytes.fromhex("48 8b 7f 20 ff 67") + slot,
            bytes.fromhex("48 8b 47 20 48 89 c7 ff 60") + slot,
            bytes.fromhex("48 8b 7f 20 48 8b 47") + slot + b"\xff\xe0",
        ), f"unexpected linked memdb forwarding for {method}")


def check_unix_loader_calls(image, disassemble):
    # Bind filename and diagnostic paths to the definitions inspected above.
    # Symbol lookup and close slots are checked too, but both require a handle.
    check_filename_path(image)
    for suffix, target in (("Error", "dlerror"), ("Sym", "dlsym"), ("Close", "dlclose")):
        destination = image.symbol(target, "TtWw")[0]
        body = [" ".join(op.split()) for op in instructions(disassemble("unixDl" + suffix))]
        direct_branch = re.compile(r"(?:callq?|jmpq?) ([0-9a-f]+) <[^>]+>")
        branches = [int(match[1], 16) for op in body
                    if (match := direct_branch.fullmatch(op))]
        require(destination in branches, f"unexpected linked Unix VFS call to {target}")


def check_extension_link(label, candidate, work, env, *, daemon):
    elf = run(f"{label} VFS relocations", ["readelf", "-W", "-l", "-r", candidate.executable],
              work, env).decode("ascii")
    symbols = run(f"{label} loader symbols", ["nm", "-C", "--defined-only", "-P", candidate.executable],
                  work, env).decode("utf-8", errors="replace")
    with candidate.executable.open("rb") as file:
        image = LinkedImage(file, elf, symbols)
        check_vfs_slots(image)
        check_musl_loader(image)
        # Both service verbs enter this linked dispatcher. The pinned unit and
        # exact libtest cases below supply separate route evidence.
        if daemon:
            entry = only([name for name in image.symbols if re.fullmatch(
                r"arxd::service::owner_cli::service_entry(?:::h[0-9a-f]{16})?", name)],
                "missing or ambiguous linked service dispatcher")
            image.symbol(entry, "Tt")

        def disassemble(symbol):
            return run(f"{label} {symbol} link", ["objdump", "-d", "--no-show-raw-insn",
                        f"--disassemble={symbol}", candidate.executable], work, env).decode("ascii")

        check_unix_loader_calls(image, disassemble)
        check_memdb_forwarding(image)
    print(f"PASS {label} linked SQLite VFS slots and pinned no-lookup musl provider", flush=True)


def entry_audit_command(executable):
    command = [*ENTRY_VERIFIER, executable, "--allow-gate-write-symbol", ENTRY_GATE]
    for target, caller, token in ENTRY_ROLE_GATES:
        command += ["--gated-symbol", target, "--role-gate", f"{target}={caller}:{token}"]
    return command


def check_entry(label, candidate, work, env):
    # GNU objdump on PATH supplies the listing; the verifier's report stays private.
    run(f"{label} pre-relocation entry audit", entry_audit_command(candidate.executable), work, env)
    print(f"PASS {label} pre-relocation entry audit: _arx_entry, "
          f"{len(ENTRY_ROLE_GATES)} sized role gates", flush=True)


def check_unit_routes(unit):
    unit_arg = "--unit-abi=d2-2"
    binary = "/usr/local/libexec/arxcovo/arxd"
    lines = unit.splitlines()
    for key, verb in (("ExecStart", "run"), ("ExecStopPost", "stop-cleanup")):
        require([line for line in lines if line.startswith(key + "=")]
                == [f"{key}={binary} service {verb} {unit_arg}"],
                f"unexpected packaged SQLite proof route for {key}")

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
    exact_suites = tuple((case, 1, set(), {""}) for case in EXACT_CASES)
    for selector, expected, ignored, required in (*SUITES, *exact_suites):
        exact = selector in EXACT_CASES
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
        target_libdir = run("Rust target library path", ["rustc", "--target", TARGET, "--print", "target-libdir"],
                            ROOT, env).decode().strip()
        libc_archive = Path(target_libdir) / "self-contained/libc.a"
        require(libc_archive.is_absolute() and libc_archive.resolve(strict=True) == libc_archive
                and libc_archive.is_file() and sha256(libc_archive) == MUSL_LIBC_SHA256,
                "Rust target musl libc.a differs from the pinned archive")
        print(f"PASS pinned Rust target musl libc.a SHA-256 {MUSL_LIBC_SHA256}", flush=True)
        unit = ROOT / "packaging/linux/arxd.service"
        require(unit.resolve(strict=True) == unit and unit.is_file() and unit.stat().st_size <= 16384,
                "packaged service unit is not a bounded ordinary file")
        check_unit_routes(unit.read_text(encoding="ascii"))

        print(f"PASS Cargo.lock SHA-256 {sha256(ROOT / 'Cargo.lock')}", flush=True)
        metadata = work / "metadata.json"
        metadata.write_bytes(cargo("locked musl metadata",
                                   ["metadata", "--locked", "--offline", "--format-version", "1",
                                    "--filter-platform", TARGET], env, compiler))
        daemon = build_candidate("release arxd",
                                 ["build", "--locked", "--offline", "--bin", "arxd", *BUILD],
                                 metadata, work, env, compiler, test=False)
        harness = build_candidate("arxd library tests", HARNESS,
                                  metadata, work, env, compiler, test=True)
        check_pair(daemon, harness)
        check_entry("release arxd", daemon, work, env)
        check_extension_link("release arxd", daemon, work, env, daemon=True)
        check_extension_link("arxd library tests", harness, work, env, daemon=False)
        run_tests(harness.executable, work, env)
        check_pair(daemon, harness)
        print("PASS service run evidence: packaged dispatch, Activity migration, linked static SQLite provider")
        print("PASS service stop-cleanup evidence: packaged cleanup success and refusal fixture, shared static image")
    print("PASS ADR 0101 static SQLite build and runtime checks. Privileged entry remains unverified.")


if __name__ == "__main__":
    try:
        main()
    except RunError as error:
        # The hosted job suppresses stderr. RunError contains only our own
        # stage labels and checks, never raw tool output or caller paths.
        print(f"FAIL: {error}", flush=True)
        sys.exit(1)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        # Inputs and tool diagnostics can contain private paths.
        sys.exit("FAIL: could not read or validate local inputs")
    except KeyboardInterrupt:
        sys.exit("FAIL: interrupted")
