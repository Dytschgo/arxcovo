"""One cold Linux diagnostic. Never execute the daemon or disclose tool output."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time

TARGET = "x86_64-unknown-linux-musl"
PY = (sys.executable, "-I", "-B")
CHECK = PY + ("scripts/check-bound-sqlite.py",)
LOADER = PY + ("-m", "unittest", "discover", "-s", "scripts", "-p", "test_bound_sqlite_loader.py")
FEATURES = {"default", "min_sqlite_version_3_14_0", "bundled", "bundled_bindings",
            "cc", "pkg-config", "vcpkg"}
SOURCE_ID = b"2025-06-28 14:00:48 2af157d77fb1304a74176eaee7fbc7c7e932d946bf25325e9c26c91db19e3079"
JSON_LIMIT = 20_000_000
PREFIXES = ("cluster::bound_open::", "cluster::log_store::", "cluster::state_store::")
TESTS = """
cluster::bound_open::tests::inspection_pair_gate_positive_and_failure_lifetimes
cluster::bound_open::tests::inspection_callback_unwind_retains_complete_pair_and_first_failure
cluster::bound_open::tests::inspection_rejects_new_sidecars_without_repair
cluster::bound_open::tests::inspection_exact_optional_masks_and_callback_layout_refusal
cluster::bound_open::tests::inspection_sidecar_policy_original_zero_and_exact_layout
cluster::bound_open::tests::retained_fresh_same_connections_and_spent_complete
cluster::bound_open::tests::retained_errors_and_unwinds_keep_locks_and_original_first_failure
cluster::bound_open::tests::retained_unexpected_begun_and_pure_intent_refuse_without_access
cluster::bound_open::tests::retained_readonly_inspection_preserves_bytes_and_query_failure
cluster::bound_open::tests::retained_actual_sqlite_open_failure_keeps_guard_and_lock
cluster::bound_open::tests::retained_actual_configure_and_schema_failures_keep_owned_connections
cluster::bound_open::tests::retained_actual_install_refusal_keeps_both_stores_and_original_baseline
cluster::bound_open::tests::retained_constructor_mismatch_refuses_before_any_application_sql
cluster::bound_open::tests::operational_failures_and_unwind_retain_actual_slots_without_retry
cluster::bound_open::tests::retained_existing_pairs_recovery_and_same_connection_readback
cluster::bound_open::tests::retained_nonfresh_version_zero_refused_preserving_bytes_and_layout
cluster::bound_open::tests::retained_genesis_requires_entire_enrollment_image
cluster::bound_open::tests::retained_recovery_incompatible_purged_metadata_refused
cluster::bound_open::tests::fresh_creation_rejects_existing_leaf_and_unsafe_names
cluster::bound_open::tests::fresh_creation_rejects_reparse_leaf_and_parent
cluster::bound_open::tests::abi_format_refusals_are_not_identity_acceptance
cluster::bound_open::tests::stable_actual_connection_identity
cluster::bound_open::tests::original_guard_vs_other_actual_sqlite_file_refuses
cluster::bound_open::tests::real_hardlink_refuses
cluster::bound_open::tests::real_directory_type_refuses
cluster::bound_open::tests::read_only_actual_connection_identity
cluster::bound_open::tests::memory_vfs_and_unknown_opcode_refuse
cluster::bound_open::tests::actual_unix_swap_and_privacy_refuse
cluster::bound_open::tests::actual_unix_abi_header_and_unsupported_alias_refuse
cluster::log_store::observational_corruption_preserves_health_and_contents
cluster::log_store::tests::canonical_codecs_and_full_payload_semantic_rejections
cluster::log_store::tests::append_preconditions_and_maximal_capacity_are_atomic
cluster::log_store::tests::bounded_ranges_and_corruption_poison
cluster::log_store::tests::truncate_purge_independent_suite_cases_and_id_conflicts
cluster::log_store::tests::votes_use_leader_then_committed_order_without_log_vote_constraint
cluster::log_store::tests::reopen_rejects_row_meta_inconsistency_versions_clusters_locks_sidecars
cluster::log_store::tests::sqlite_faults_poison_and_leave_prestate_until_reopen
cluster::log_store::tests::two_store_ordering_replay_and_snapshot_install_ahead_of_tail
cluster::log_store::tests::credentials_absent_from_rows_meta_files_and_debug_positive_control
cluster::log_store::tests::crash_child
cluster::log_store::tests::four_process_kills_recover_exact_pre_post_and_replay
cluster::log_store::tests::invalid_purge_and_purged_truncate_preserve_memory_and_disk
cluster::log_store::tests::reopen_rejects_first_row_below_purged_and_meta_position_regression
cluster::log_store::tests::reads_recheck_purged_position_and_exact_tail_id_then_poison
cluster::log_store::tests::registry_rows_match_independent_raw_format_and_bounds
cluster::log_store::tests::store_close_completion
cluster::log_store::tests::anchor_legacy_rows_and_malformed_membership_refuse_replay
cluster::state_store::tests::membership_size_boundary_reaches_constructor_and_decoder
cluster::state_store::tests::canonical_roundtrip_and_semantic_decoder_rejections
cluster::state_store::tests::open_and_order_fail_closed
cluster::state_store::tests::sql_fault_poison_preserves_memory_and_disk
cluster::state_store::tests::recovery_preserves_time_dedup_pruning_and_node_counter
cluster::state_store::tests::install_and_replica_determinism
cluster::state_store::tests::credentials_absent_from_files_snapshots_and_debug_with_positive_control
cluster::state_store::tests::crash_child
cluster::state_store::tests::four_process_kills_recover_exact_reference_and_next_index
cluster::state_store::tests::maximal_state_is_bounded_and_unsafe_sidecars_are_refused
cluster::state_store::tests::v1_checksum_valid_refused_without_database_mutation
cluster::state_store::tests::maximum_v3_image_and_registry_semantics_with_recomputed_checksums
cluster::state_store::tests::store_close_completion
cluster::state_store::tests::authoritative_anchor_change_is_inert_before_consume
cluster::state_store::tests::replay_origin_survives_drift_snapshot_and_reopen
cluster::state_store::tests::anchor_boundary_variants_and_durable_inertness
cluster::state_store::tests::origin_time_corruption_refuses_peek_install_and_reopen
cluster::state_store::tests::malformed_membership_refuses_all_state_boundaries_and_v2
""".split()
FIXTURES = {f"cluster::{m}_store::tests::crash_child" for m in ("log", "state")}
CASES = sorted(set(TESTS) - FIXTURES)


class Refused(Exception):
    """Only literal, private-data-free codes go here."""


class BuildExit(Refused):
    def __init__(self, returncode, summary):
        super().__init__("exit")
        self.summary = {"returncode": returncode, **summary}


def need(condition, code="identity"):
    if not condition:
        raise Refused(code)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def one(items):
    item, = items
    return item


def unique(pairs):
    obj = dict(pairs)
    need(len(obj) == len(pairs), "duplicate-key")
    return obj


def decode(data):
    return json.loads(data.decode("utf8"), object_pairs_hook=unique)


def plain(path):
    need(path.is_absolute() and ".." not in path.parts, "path")
    for part in [*reversed(path.parents), path]:
        st = part.lstat()
        need(not stat.S_ISLNK(st.st_mode) and not getattr(st, "st_file_attributes", 0) & 1024,
             "path")
    return st


def read_file(path, limit, executable=False):
    st = plain(path)
    need(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= limit, "file")
    if executable:
        need(st.st_mode & 0o100 and not st.st_mode & 0o6022, "mode")
    with path.open("rb") as f:
        need(os.path.samestat(st, os.fstat(f.fileno())), "file")
        data = f.read(limit + 1)
    need(len(data) == st.st_size, "size")
    return data


def environment(work, env):
    # Staging owns tool pinning, the CC argument vector and PATH. Never drop overrides.
    keys = {"PATH", "HOME", "TMPDIR", "CARGO_HOME", "CARGO_TARGET_DIR", "CARGO_BUILD_JOBS",
            "LANG", "LC_ALL", "D2_DEADLINE_NS", "CC_x86_64_unknown_linux_musl",
            "AR_x86_64_unknown_linux_musl"}
    need(keys <= env.keys() <= keys | {"TMP", "TEMP"} and all(env.values()), "environment")
    need(re.fullmatch(r"[1-9][0-9]*", env["CARGO_BUILD_JOBS"]), "jobs")
    need(all(Path(p).is_absolute() for p in env["PATH"].split(os.pathsep)), "path")
    st = plain(work)
    need(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() != 0 and
         stat.S_IMODE(st.st_mode) == 0o700, "work")
    for key in ("HOME", "TMPDIR", "CARGO_HOME", "CARGO_TARGET_DIR"):
        p = Path(env[key])
        need(work in p.parents and ".." not in p.parts, "path")
        if key in ("CARGO_HOME", "CARGO_TARGET_DIR") and not p.exists():
            plain(p.parent)
            p.mkdir(mode=0o700)
        need(stat.S_ISDIR(plain(p).st_mode), "path")
    for key in ("TMP", "TEMP"):
        need(env.get(key, env["TMPDIR"]) == env["TMPDIR"], "temp")
        env[key] = env["TMPDIR"]
    need(not any(Path(env["CARGO_TARGET_DIR"]).iterdir()), "cold-target")
    need(not any(Path(env["CARGO_HOME"]).iterdir()), "cold-home")
    return env


def no_config(env):
    cwd = Path.cwd()
    for base in [Path(env["CARGO_HOME"]), *(p / ".cargo" for p in (cwd, *cwd.parents))]:
        need(not base.is_symlink(), "config")
        for name in ("config", "config.toml"):
            try:
                (base / name).lstat()
            except FileNotFoundError:
                continue
            raise Refused("config")


def graph(data, target):
    obj = decode(data)
    need(obj["version"] == 1 and obj["workspace_root"] == str(Path.cwd()) and
         obj["target_directory"] == str(target), "metadata")
    ids = {}
    for name, version in (("libsqlite3-sys", "0.35.0"), ("arxd", "0.1.0"),
                          ("rusqlite", "0.37.0"), ("cc", "1.11.1"), ("ring", "0.17.14")):
        pkg = one(p for p in obj["packages"] if p["name"] == name)
        need(pkg["version"] == version and pkg["id"], "package")
        ids[name] = pkg["id"]
        if name in ("arxd", "libsqlite3-sys"):
            base = "crates/arxd" if name == "arxd" else "vendor/libsqlite3-sys-0.35.0"
            need(pkg["manifest_path"] == str(Path.cwd()/base/"Cargo.toml")
                 and pkg["source"] is None, "manifest")
        if name == "libsqlite3-sys":
            need(pkg["links"] == "sqlite3")
            node = one(n for n in obj["resolve"]["nodes"] if n["id"] == pkg["id"])
            need(sorted(node["features"]) == sorted(FEATURES), "features")
    need(len(set(ids.values())) == len(ids) and ids["arxd"] in obj["workspace_members"])
    return ids


def artifacts(data, ids, target, testing):
    rows = [decode(line) for line in data.splitlines() if line.strip()]
    need(rows and rows[-1] == {"reason": "build-finished", "success": True}
         and all(r["reason"] in {"compiler-artifact", "compiler-message", "build-script-executed"}
                 for r in rows[:-1]), "messages")
    released = target / TARGET / "release"
    sqlite = ids["libsqlite3-sys"]
    build = one(r for r in rows if r.get("package_id") == sqlite
                and r["reason"] == "build-script-executed")
    out = Path(build["out_dir"])
    need(out.parent.parent == released/"build" and out.name == "out"
         and re.fullmatch(r"libsqlite3-sys-[0-9a-f]{16}", out.parent.name)
         and build["linked_paths"] == ["native=" + str(out)]
         and build["linked_libs"] == ["static=sqlite3"]
         and build["cfgs"] == [] and build["env"] == [], "sqlite-link")
    for name in ("sqlite3.lib", "sqlite3.dll", "libsqlite3.so", "libsqlite3.dylib"):
        need(not os.path.lexists(out/name), "sqlite-alias")
    libs = [r for r in rows if r["reason"] == "compiler-artifact" and
            r["package_id"] == sqlite and r["target"]["kind"] == ["lib"]]
    lib = one(libs)
    need(sorted(lib["features"]) == sorted(FEATURES) and
         lib["target"]["name"] == "libsqlite3_sys", "features")
    artifact = one(r for r in rows if r["reason"] == "compiler-artifact"
                   and r["executable"] is not None)
    kind, src = ("lib", "lib.rs") if testing else ("bin", "main.rs")
    crate = Path.cwd()/"crates/arxd"
    need(artifact["package_id"] == ids["arxd"] and artifact["fresh"] is False
         and artifact["target"]["name"] == "arxd" and artifact["target"]["kind"] == [kind]
         and artifact["manifest_path"] == str(crate/"Cargo.toml")
         and artifact["target"]["src_path"] == str(crate/"src"/src)
         and artifact["profile"]["test"] is testing and artifact["profile"]["opt_level"] == "3"
         and artifact["executable"] in artifact["filenames"], "artifact")
    exe = Path(artifact["executable"])
    if testing:
        need(exe.parent == released/"deps" and re.fullmatch(r"arxd-[0-9a-f]{16}", exe.name),
             "test-path")
    else:
        need(exe == released/"arxd", "daemon-path")
    return exe, out/"libsqlite3.a", len(rows)


def elf_header(data, kind):
    need(len(data) >= 64 and data[:7] == b"\x7fELF\x02\x01\x01" and
         struct.unpack_from("<HHI", data, 16) == (kind, 62, 1) and
         struct.unpack_from("<H", data, 52)[0] == 64, "elf-header")


def archive(data):
    """Check the real single translation unit, not a predicted compiler event."""
    need(data.startswith(b"!<arch>\n"), "archive")
    pos, names, objects = 8, b"", []
    while pos < len(data):
        h = data[pos:pos+60]
        need(len(h) == 60 and h[58:] == b"\x60\n" and h[48:58].strip().isdigit(), "ar-header")
        size = int(h[48:58])
        pos += 60
        member = data[pos:pos+size]
        need(len(member) == size, "ar-size")
        pos += size + size % 2
        name = h[:16].rstrip()
        if name == b"/":
            continue
        if name == b"//":
            names = member
            continue
        if name.startswith(b"/"):
            need(name[1:].isdigit(), "ar-name")
            name = names[int(name[1:]):].split(b"\n", 1)[0]
        need(re.fullmatch(rb"(?:[0-9a-f]+-)?sqlite3\.o/?", name), "ar-object")
        objects.append(member)
        need(len(objects) == 1, "ar-count")
    need(pos == len(data) and len(objects) == 1, "ar-length")
    obj = objects[0]
    elf_header(obj, 1)  # ET_REL
    need(all(s + b"\0" in obj for s in
             (SOURCE_ID, b"sqlite3_arxcovo_qualify_main_v1", b"sqlite3_arxcovo_bound_abi_v1")),
         "sqlite-markers")
    return sha(obj)


def static_pie(data):
    elf_header(data, 3)  # ET_DYN
    entry, table = struct.unpack_from("<QQ", data, 24)
    width, count = struct.unpack_from("<HH", data, 54)
    need(entry and width == 56 and 0 < count <= 128 and
         64 <= table <= len(data) - width * count, "program-table")
    loads, dynamic = [], []
    for i in range(count):
        typ, flags, off, addr, _, size, mem, _ = struct.unpack_from("<II6Q", data, table + width*i)
        need(off + size <= len(data) and typ != 3, "interpreter-or-size")
        if typ == 1:
            need(size <= mem, "load-size")
            loads.append((flags, off, addr, size))
        if typ == 2:
            dynamic.append((off, addr, size))
    need(any(f & 1 and v <= entry < v+n for f, _, v, n in loads), "entry")
    off, addr, size = one(dynamic)
    need(size % 16 == 0 and 0 < size <= 65536 and
         any(0 <= off-p == addr-v and off+size <= p+n for _, p, v, n in loads), "dynamic")
    # NEEDED, RPATH, RUNPATH, CONFIG, DEPAUDIT, AUDIT, AUXILIARY, FILTER.
    denied = {1, 15, 29, 0x6ffffefa, 0x6ffffefb, 0x6ffffefc, 0x7ffffffd, 0x7fffffff}
    flags1, ended = [], False
    for tag, value in struct.iter_unpack("<QQ", data[off:off+size]):
        need(tag not in denied and not (ended and tag), "dynamic-tag")
        if tag == 0:
            ended = True
        if tag == 0x6ffffffb:
            flags1.append(value)
    need(ended and len(flags1) == 1 and flags1[0] & 0x08000000, "pie")
    need(any(data.find(SOURCE_ID + b"\0", p, p+n) != -1 for _, p, _, n in loads),
         "sqlite-source")


def check_inventory(output):
    lines = [s for s in output.decode("ascii").splitlines() if s]
    need(len(set(TESTS)) == len(TESTS) == 65 and len(CASES) == 63 and
         lines[-1:] == ["65 tests, 0 benchmarks"] and
         sorted(lines[:-1]) == sorted(n + ": test" for n in TESTS), "inventory")


def check_results(output):
    lines = [s for s in output.decode("ascii").splitlines() if s]
    need(lines[:1] == ["running 63 tests"] and
         sorted(lines[1:-1]) == ["test " + n + " ... ok" for n in CASES] and
         re.fullmatch(r"test result: ok\. 63 passed; 0 failed; 0 ignored; 0 measured; "
                      r"\d+ filtered out; finished in \d+(?:\.\d+)?s", lines[-1]), "results")


def remaining(deadline):
    # Leave a small reporting margin inside the outer process-group cutoff.
    ns = deadline - time.monotonic_ns() - 500_000_000
    need(ns > 0, "deadline")
    return ns / 1e9


STDERR_LINE_LIMIT = 4096
RUST_CODE_LIMIT = 8
# The diagnostic's checked graph already pins these packages.
BUILD_CRATES = frozenset({b"arxd", b"libsqlite3-sys", b"rusqlite", b"cc", b"ring"})
CARGO_BUILD_ERROR = re.compile(rb"^error: (?:could not compile |failed to run custom build command for )"
                               rb"\x60([a-zA-Z0-9_-]+)(?:\x60| v[0-9])")
RUST_ERROR = re.compile(rb"^error\[(E[0-9]{4})\]:")
STDERR_CLASSES = (
    ("build-script", re.compile(rb"^error: failed to run custom build command for ")),
    ("linker-failed", re.compile(rb"^error: linking with .* failed: exit status:")),
    ("linker-unavailable", re.compile(rb"^error: (?:linker .* not found|could not exec the linker)")),
    ("linker-missing-library", re.compile(
        rb"cannot find -l|unable to find library -l|^error: could not find native static library")),
    ("linker-undefined-symbol", re.compile(rb"undefined reference to |undefined symbol: ")),
    ("linker-missing-startup-object", re.compile(
        rb"cannot find (?:[^ :\r\n]+/)?(?:[rS]?crt1|crti|crtn|crtbeginS|crtendS)\.o(?:[: \r\n]|$)")),
    ("linker-relocation", re.compile(rb"relocation (?:R_[A-Z0-9_]+ )?"
                                     rb"(?:out of range|cannot be used|truncated)")),
    ("c-header-missing", re.compile(rb"fatal error: [^:\r\n]+\.h: No such file or directory")),
    ("c-compiler-error", re.compile(rb":[0-9]+:[0-9]+: (?:fatal )?error: |^cc1: (?:fatal )?error: ")),
    ("c-compiler-command", re.compile(rb"^error occurred in cc-rs: ")),
    ("tracer-error", re.compile(rb"^strace: ")),
)


def classify_stderr(stream):
    # Retain only fixed labels, pinned crate names and a bounded set of Rust codes.
    # Discard an oversized line in full, including any continuation chunks.
    classes, crates, rust_codes = set(), set(), set()
    oversized = False
    while line := stream.readline(STDERR_LINE_LIMIT + 1):
        complete = line.endswith(b"\n")
        if oversized or len(line) > STDERR_LINE_LIMIT:
            oversized = not complete
            continue
        line = line.lstrip(b" \t")
        classes.update(label for label, pattern in STDERR_CLASSES if pattern.search(line))
        if match := RUST_ERROR.match(line):
            classes.add("rust-error")
            if len(rust_codes) < RUST_CODE_LIMIT:
                rust_codes.add(match[1].decode("ascii"))
        if match := CARGO_BUILD_ERROR.match(line):
            if match[1] in BUILD_CRATES:
                crates.add(match[1].decode("ascii"))
    return {"classes": sorted(classes), "crates": sorted(crates), "rust_codes": sorted(rust_codes)}


def invoke(argv, env, deadline, limit, merge=False, *, pass_fds=(), classify=False):
    """Bound stdout and optionally classify a separate stderr stream."""
    remaining(deadline)
    need(not (merge and classify), "stderr-mode")
    stderr = subprocess.PIPE if classify else subprocess.STDOUT if merge else subprocess.DEVNULL
    proc = subprocess.Popen(argv, env=env, pass_fds=pass_fds, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=stderr)
    output, summary = [], []

    def drain():
        try:
            with proc.stdout:
                output.append(proc.stdout.read(limit + 1))
        except OSError:
            pass

    def drain_stderr():
        try:
            with proc.stderr:
                summary.append(classify_stderr(proc.stderr))
        except OSError:
            pass

    reader = threading.Thread(target=drain, daemon=True)
    try:
        if classify:
            error_reader = threading.Thread(target=drain_stderr, daemon=True)
            error_reader.start()
        reader.start()
        reader.join(remaining(deadline))
        need(not reader.is_alive(), "deadline")
        need(output and len(output[0]) <= limit, "output-bound")
        returncode = proc.wait(timeout=remaining(deadline))
        if classify:
            error_reader.join(remaining(deadline))
            need(not error_reader.is_alive(), "deadline")
            need(summary, "stderr-read")
            if returncode:
                raise BuildExit(returncode, summary[0])
        need(returncode == 0, "exit")
        remaining(deadline)
        return output[0]
    except subprocess.TimeoutExpired:
        raise Refused("deadline") from None
    finally:
        # Deliberately stay in the workflow's process group, including grandchildren.
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=0.25)


TRACE = Path("/usr/bin/strace")
TRACE_SHA = "66e7dbc556b949ba29efc6b02948580857b9a9c99adacf949cdc10c57d930fc5"
LD = Path("/usr/bin/x86_64-linux-gnu-ld.bfd")
LD_SHA = "a3c0f23d411b268e79022a1601a070a9e4734f51f9fdc87e481d767705faff37"
GCC = Path("/usr/bin/x86_64-linux-gnu-gcc-15")
COLLECT = Path("/usr/libexec/gcc/x86_64-linux-gnu/15/collect2")
TRACE_LIMIT = 96 * 1024**2


def pin(path, expected):
    need(sha(read_file(path, 32 * 1024**2, executable=True)) == expected, "link-tool")


def unhex(field):
    # -xx encodes every byte, so delimiters can never occur inside an argument.
    raw = bytes.fromhex(field.replace(b"\\x", b"").decode("ascii"))
    need(len(field) == 4 * len(raw) and field[::4] == b"\\" * len(raw)
         and field[1::4] == b"x" * len(raw) and b"\0" not in raw, "trace-string")
    return os.fsdecode(raw)


def resolved_tool(name):
    path = Path(name)
    need(path.is_absolute(), "link-path")
    return path.resolve(strict=True)


def observed_link(trace, target, deadline):
    # -o with -f prefixes every record with a PID. Status filtering keeps
    # concurrent execs on complete lines. Require the stock driver, collect2
    # and the actual ld to finish successfully for one and the same output.
    release = target / TARGET / "release"
    chain, pending, cc_miss = [], set(), None
    need(trace and len(trace) <= TRACE_LIMIT and trace.endswith(b"\n"), "trace-bound")
    for line in io.BytesIO(trace):
        remaining(deadline)
        need(len(line) <= 10 * 1024**2, "trace-line")
        record = re.fullmatch(rb" *([0-9]+) +(.+)\n", line)
        need(record, "trace-record")
        pid, body = record.groups()
        if body.startswith(b"+++ "):
            if pid in pending:
                need(body == b"+++ exited with 0 +++", "link-exit")
                pending.remove(pid)
            continue
        event = re.fullmatch(
            rb'execve\("([^"]*)", \["(.*)"\], 0x[0-9a-f]+ /\* [0-9]+ vars? \*/\) +'
            rb'= (0|-1 [A-Z0-9_]+ \([^()]*\))', body)
        need(event and pid not in pending, "trace-exec")
        program, vector, status = event.groups()
        args = [unhex(a) for a in vector.split(b'", "')]
        outputs = []
        for index, arg in enumerate(args[1:], 1):
            need(not arg.startswith("@"), "trace-response")
            if arg in ("-o", "--output"):
                need(index + 1 < len(args), "trace-output")
                outputs.append(args[index + 1])
            elif arg.startswith("--output="):
                outputs.append(arg[9:])
            elif arg.startswith("-o") and len(arg) > 2:
                outputs.append(arg[2:])
        # Host builds live outside the target triple. Object, archive and
        # proc-macro outputs are not either of the final executable names.
        if not any(Path(name) == release/"arxd" or
                   (Path(name).parent == release/"deps" and
                    re.fullmatch(r"arxd-[0-9a-f]{16}", Path(name).name))
                   for name in outputs):
            continue
        need(len(outputs) == 1, "link-output")
        name = unhex(program)
        # execvp may search multiple Rust sysroot directories before /usr/bin.
        # Permit only the same process searching for cc with unchanged argv.
        if cc_miss is not None and not chain:
            need(cc_miss == (pid, args) and Path(name).name == "cc", "link-attempt")
        if status.startswith(b"-1 ENOENT ") and Path(name).name == "cc" and not chain:
            need(args[0] == "cc", "link-attempt")
            cc_miss = (pid, args)
            continue
        need(status == b"0" and len(chain) < 3, "link-attempt")
        need(resolved_tool(name) == (GCC, COLLECT, LD)[len(chain)], "link-selection")
        pending.add(pid)
        chain.append(Path(outputs[0]))
    need(len(chain) == 3 and not pending and len(set(chain)) == 1, "link-chain")
    pin(LD, LD_SHA)
    return chain[0]


def traced_build(argv, env, deadline, limit):
    pin(TRACE, TRACE_SHA)
    pin(LD, LD_SHA)
    # Keep trace data in a separate bounded anonymous pipe. Never enable
    # verbose environment printing or mix Cargo stderr with observations.
    read_fd, write_fd = os.pipe()
    captured = []

    def drain():
        try:
            with os.fdopen(read_fd, "rb") as stream:
                captured.append(stream.read(TRACE_LIMIT + 1))
        except OSError:
            pass

    with os.fdopen(write_fd, "wb"):
        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
        command = (str(TRACE), "-f", "-q", "--seccomp-bpf", "--kill-on-exit",
                   "--trace=execve,execveat", "--signal=none", "--status=successful,failed",
                   "-xx", "-s", "131072", "-o", f"/proc/self/fd/{write_fd}", "--", *argv)
        data = invoke(command, env, deadline, limit, pass_fds=(write_fd,), classify=True)
    reader.join(remaining(deadline))
    need(not reader.is_alive() and captured, "trace-read")
    return data, observed_link(captured[0], Path(env["CARGO_TARGET_DIR"]), deadline)


def write_private(folder, name, data):
    path = folder / name
    with path.open("xb") as f:
        f.write(data)
    return path


class Diagnostic:
    def __init__(self, *, announce=False):
        self.announce = announce
        self.start = self.since = time.monotonic_ns()
        self.phase = "inputs"
        self.times = {}
        self.facts = {"phase_ms": self.times, "loader_pairs": 0, "self_tests": 0}

    def mark(self, name):
        now = time.monotonic_ns()
        self.times[self.phase] = (now - self.since)//1_000_000
        self.since = now
        self.phase = name
        if self.announce and name != "done":
            print("build phase", name, "driver_ms", (now - self.start)//1_000_000, flush=True)

    def command(self, phase, argv, limit=65536, merge=False):
        self.mark(phase)
        if phase in ("daemon", "tests"):
            try:
                data, self.link_output = traced_build(argv, self.env, self.deadline, limit)
            except BuildExit as exc:
                self.facts["build_failure"] = exc.summary
                raise
            return data
        return invoke(argv, self.env, self.deadline, limit, merge)

    def cargo(self, label, *args):
        self.mark(label + "-config")
        no_config(self.env)
        tests = self.command(label + "-loader-tests", LOADER, merge=True)
        need(re.search(rb"(?m)^Ran 8 tests in [0-9.]+s\s+OK\s*\Z", tests), "loader-count")
        out = self.command(label + "-loader-check", CHECK + ("--check-loader-env",))
        need(out.startswith(b"PASS: caller/config loader preflight;"), "loader")
        self.facts["loader_pairs"] += 1
        data = self.command(label, ("cargo", *args), 65536 if label == "fetch" else JSON_LIMIT)
        if label != "fetch":
            self.facts[label + "_json_sha256"] = sha(data)
        return data

    def build(self, folder, meta, ids, target, testing):
        label = "tests" if testing else "daemon"
        cmd = ("test", "--no-run") if testing else ("build",)
        selection = ("--lib",) if testing else ("--bin", "arxd")
        messages = self.cargo(label, *cmd, "--locked", "--offline", "--release", "--target",
                              TARGET, "-p", "arxd", *selection, "--message-format=json-render-diagnostics")
        self.mark(label + "-messages")
        path = write_private(folder, label + ".jsonl", messages)
        exe, lib, count = artifacts(messages, ids, target, testing)
        # Cargo promotes the hashed daemon to release/arxd by hard link.
        # A same-named file or even a byte-identical copy is insufficient.
        linked = plain(self.link_output)
        need((not testing or self.link_output == exe) and
             os.path.samestat(linked, plain(exe)), "link-artifact")
        self.facts[label + "_linker"] = {"path": str(LD), "sha256": LD_SHA,
                                        "strace_sha256": TRACE_SHA}
        self.facts[label + "_messages"] = count
        result = self.command(label + "-verify", CHECK + ("--metadata", str(meta),
                              "--build-messages", str(path), "--self-test"))
        need(result.startswith(b"PASS: 28 members, four patched hashes, Cargo path/lock/features/config; "
                               b"33 pure inventory negative controls\n"), "self-test")
        self.facts["self_tests"] += 1
        self.mark(label + "-archive")
        raw = read_file(lib, 12_000_000)
        self.facts[label + "_archive_sha256"] = sha(raw)
        self.facts[label + "_object_sha256"] = archive(raw)
        self.mark(label + "-elf")
        image = read_file(exe, 512 * 1024**2, executable=True)
        need(os.path.samestat(linked, plain(exe)) and
             os.path.samestat(linked, plain(self.link_output)), "link-artifact")
        self.facts[label + "_elf_sha256"] = sha(image)
        static_pie(image)
        return exe

    def run(self, work, env):
        self.env = environment(work, env)
        target = Path(self.env["CARGO_TARGET_DIR"])
        with tempfile.TemporaryDirectory(dir=work, prefix="cold-") as folder:
            folder = Path(folder)
            self.cargo("fetch", "fetch", "--locked")
            data = self.cargo("metadata", "metadata", "--locked", "--offline", "--format-version", "1")
            self.mark("graph")
            ids = graph(data, target)
            meta = write_private(folder, "metadata.json", data)
            daemon = self.build(folder, meta, ids, target, False)
            tests = self.build(folder, meta, ids, target, True)
            self.mark("distinct-images")
            need(not daemon.samefile(tests) and
                 self.facts["daemon_elf_sha256"] != self.facts["tests_elf_sha256"], "images")
            check_inventory(self.command("inventory", (str(tests), "--list", "--format", "pretty",
                                                        *PREFIXES)))
            self.facts["listed"] = len(TESTS)
            check_results(self.command("regressions", (str(tests), "--exact", "--test-threads=1",
                                                       "--color=never", "--format", "pretty", *CASES)))
            self.facts.update(passed=len(CASES), kill_parents=2)
            self.mark("cleanup")
        remaining(self.deadline)

    def main(self, args, env):
        try:
            raw = env.get("D2_DEADLINE_NS", "")
            need(re.fullmatch(r"[1-9][0-9]{0,18}", raw), "deadline")
            self.deadline = int(raw)
            need(0 < self.deadline - self.start <= 780_000_000_000, "deadline")
            remaining(self.deadline)
            need(len(args) == 1 and sys.platform == "linux", "invocation")
            self.run(Path(args[0]), env)
        except Exception as exc:
            self.facts.update(first_failure=self.phase,
                              reason=str(exc) if isinstance(exc, Refused) else "invalid-or-io")
        self.mark("done")
        self.facts["driver_ms"] = (self.since - self.start)//1_000_000
        print(json.dumps(self.facts, sort_keys=True, separators=(",", ":")), flush=True)
        return int("first_failure" in self.facts)


if __name__ == "__main__":
    sys.exit(Diagnostic(announce=True).main(sys.argv[1:], dict(os.environ)))
