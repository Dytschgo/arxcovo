"""Build and audit the matched `d2-2` release set. Never run guest code here.

The three release images are built exactly as `scripts/build-linux-release.py`
builds them, from its own constants and environment functions (loaded by
path, never copied), under the pinned toolchain, staged musl headers and clean
environment of the frozen proof 2 role build (`paired_nss/role_build.py`,
sharing `tools/ci/linux-static-sqlite.py`), in one private target directory:

- locked fetch for both triples, then `cargo metadata` once per triple;
- stage 1 without `ARXCOVO_RELEASE`, `ARXCOVO_B1_SHA256` or
  `ARXCOVO_LOOKUP_SHA256`: static musl `arxcovo-b1`, then system-glibc
  `arx-lookup`, whose GNU graph and build stream must both exclude SQLite;
- both stage 1 images are held and hashed; stage 2 alone receives both held
  digests and `ARXCOVO_RELEASE=1` and builds static musl `arxd`, audited
  against the musl metadata;
- every SQLite preflight runs WITHOUT the musl `CC_*` override; it is added
  to the Cargo command only, as the release script does.

The audits then run on private copies of exactly the held bytes: GNU objdump
`verify_entry` on both static PIEs (`arxd` with its three role gates, B1 with
Role 3), the static-PIE ELF shape for the musl images and the guest-loader
shape for the GNU ones. Every audited copy and held image is hashed again,
and `release.sha256` is emitted last in manifest order `arxcovo-b1`,
`arx-lookup`, `arxd` (installed root `0644`). The independent Python v3
launch closure over the held B1 and `arxd` digests is printed here; the
harness compares it with the product's own Rust `launch_closure` (the
`closure-probe`, linked against the stage 1 `arxcovo-b1` library) over the
digests read back from the sealed root.

The guest driver, the unprivileged NSS observer and the host closure probe
are compiled from `driver/` by the same pinned `rustc`, std only.
"""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import time
from typing import NamedTuple

if __package__:
    from . import pinned
else:
    import pinned

ROOT = Path(__file__).resolve().parents[3]
VERIFIER = ROOT / "tools/ci/entry_verify/verify_entry.py"
DRIVER_DIR = Path(__file__).resolve().parent / "driver"
DRIVER_SOURCE = DRIVER_DIR / "entry_driver.rs"
OBSERVER_SOURCE = DRIVER_DIR / "nss_observer.rs"
PROBE_SOURCE = DRIVER_DIR / "closure_probe.rs"
GATE = "ARX_ENTRY_ROLE_GATE"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


static_sqlite = _load("run_static_sqlite", ROOT / "scripts/run-static-sqlite.py")
release = _load("build_linux_release", ROOT / "scripts/build-linux-release.py")

MUSL = release.MUSL
GNU = release.GNU
TARGET = pinned.role_build.stock.TARGET
ORDER = release.ORDER
# The release script's own role gates, which must equal the static SQLite
# verifier's (one source of truth for the CI entry audit).
ARXD_GATES = release.ENTRY_ROLE_GATES["arxd"]
B1_GATES = release.ENTRY_ROLE_GATES["arxcovo-b1"]
if (MUSL != TARGET or GNU != pinned.role_build.GNU or tuple(ARXD_GATES) != tuple(static_sqlite.ENTRY_ROLE_GATES)
        or release.STAGE1 != (("arxcovo-b1", MUSL, "arxcovo-b1"), ("arx-lookup", GNU, "arx-lookup"))
        or release.STAGE2 != ("arxd", MUSL, "arxd") or ORDER != ("arxcovo-b1", "arx-lookup", "arxd")):
    raise ImportError("release build constants drifted")
MAX_IMAGE = 128 * 1024**2
MAX_TOOL = 16 * 1024**2
_FLAGS = ("-C", "opt-level=2", "-C", "panic=abort", "-C", "codegen-units=1", "-C", "strip=symbols")
DRIVER_FLAGS = ("--edition", "2021", "--crate-name", "entry_driver", "--crate-type", "bin",
                "--target", MUSL, *_FLAGS)
OBSERVER_FLAGS = ("--edition", "2021", "--crate-name", "nss_observer", "--crate-type", "bin",
                  "--target", GNU, *_FLAGS)
PROBE_FLAGS = ("--edition", "2021", "--crate-name", "closure_probe", "--crate-type", "bin",
               "--target", MUSL, *_FLAGS)

GUEST = {
    "arxcovo-b1": "usr/local/libexec/arxcovo/arxcovo-b1",
    "arx-lookup": "usr/local/libexec/arxcovo/arx-lookup",
    "arxd": "usr/local/libexec/arxcovo/arxd",
    "entry-driver": "usr/libexec/arxcovo-proof/entry-driver",
    "nss-observer": "usr/libexec/arxcovo-proof/nss-observer",
}
MANIFEST = "usr/local/libexec/arxcovo/" + release.MANIFEST

# The canonical M1 launch closure, encoded independently of both products
# from `crates/arxd/src/service/launch/closure.rs` (module doc):
#   role(r,h,v) = u8(r) || h[32] || u8(count v) || (u16be(len x) || x)* || 0x00
#   SHA256("arxcovo/launch-closure/v3\0" || role(3, b1, ["arxcovo-b1", flag])
#          || role(4, arxd, ["arxd", "b1-actor", flag]))
CLOSURE_DOMAIN = b"arxcovo/launch-closure/v3\0"
UNIT_ABI_FLAG = b"--unit-abi=d2-2"
ATTESTOR_ARGV = (b"arxcovo-b1", UNIT_ABI_FLAG)
ACTOR_ARGV = (b"arxd", b"b1-actor", UNIT_ABI_FLAG)


def _require(ok):
    if not ok:
        raise ValueError("entry proof build refused")


def _role(token, image, argv):
    _require(type(image) is bytes and len(image) == 32 and 0 < len(argv) < 256)
    out = bytes([token]) + image + bytes([len(argv)])
    for arg in argv:
        _require(0 < len(arg) < 1 << 16 and b"\0" not in arg)
        out += len(arg).to_bytes(2, "big") + arg
    return out + b"\0"


def launch_closure(b1, arxd):
    """Lowercase hex v3 closure over two raw 32-byte image digests."""
    preimage = CLOSURE_DOMAIN + _role(3, b1, ATTESTOR_ARGV) + _role(4, arxd, ACTOR_ARGV)
    return hashlib.sha256(preimage).hexdigest()


def gate_arguments(gates):
    _require(gates and len({token for _, _, token in gates}) == len(gates))
    argv = ["--allow-gate-write-symbol", GATE]
    for target, caller, token in gates:
        argv += ["--gated-symbol", target, "--role-gate", f"{target}={caller}:{token}"]
    return argv


def verify_command(python, image, objdump, gates):
    """The exact `verify_entry` invocation for one sealed image."""
    return [python, "-I", "-B", str(VERIFIER), str(image), "--entry-symbol", "_arx_entry",
            "--handoff-symbol", "_start", "--entry-section", ".text.arx_entry",
            *gate_arguments(gates), "--objdump", str(objdump)]


def fetch_command(cargo):
    return [cargo, "fetch", "--locked", "--target", MUSL, "--target", GNU]


def metadata_command(cargo, triple):
    _require(triple in (MUSL, GNU))
    # Retain workspace package IDs for the artifact and message checks.
    return [cargo, "metadata", "--locked", "--offline", "--format-version", "1",
            "--filter-platform", triple, *(["--no-default-features"] if triple == GNU else [])]


def lookup_tree_command(cargo):
    return [cargo, "tree", "--locked", "--offline", "--package", "arx-lookup", "--target", GNU,
            "--edges", "normal,build", "--no-default-features", "--prefix", "none", "--format", "{p}",
            "--color", "never"]


def build_command(cargo, package, triple, binary):
    """The release script's exact Cargo build, offline, with JSON messages."""
    argv = release.cargo_build(package, triple, binary, True)
    _require(argv[0] == "cargo")
    return [cargo, *argv[1:], "--message-format=json"]


def driver_command(rustc, output):
    return [rustc, *DRIVER_FLAGS, "-o", str(output), str(DRIVER_SOURCE)]


def observer_command(rustc, output):
    return [rustc, *OBSERVER_FLAGS, "-o", str(output), str(OBSERVER_SOURCE)]


def probe_command(rustc, output, library, deps):
    return [rustc, *PROBE_FLAGS, "--extern", f"arxcovo_b1={library}", "-L", f"dependency={deps}",
            "-o", str(output), str(PROBE_SOURCE)]


def stage_environments(env, musl_cc):
    """(stage 1, Cargo overlay) from the release script's own functions.

    The stage environment has no release variable and no musl CC; the overlay
    adds only the musl CC, for the Cargo command alone.
    """
    base = release.base_env(env, Path(env["CARGO_TARGET_DIR"]))
    first = release.stage1_env(base)
    _require(not set(release.RELEASE_VARS) & first.keys() and release.MUSL_CC not in first)
    return base, first, {release.MUSL_CC: str(musl_cc)}


def stage2_environment(base, digests):
    second = release.stage2_env(base, digests["arxcovo-b1"], digests["arx-lookup"])
    _require(second[release.RELEASE] == "1" and release.MUSL_CC not in second
             and second[release.B1_DIGEST] == digests["arxcovo-b1"]
             and second[release.LOOKUP_DIGEST] == digests["arx-lookup"])
    return second


def _workspace_package(metadata, name):
    package, = [p for p in metadata["packages"] if p["name"] == name]
    manifest = ROOT / "crates" / name / "Cargo.toml"
    _require(package["source"] is None and package["id"] in metadata["workspace_members"]
             and Path(package["manifest_path"]) == manifest)
    return package


def _finished(messages):
    _require(messages and messages[-1] == {"reason": "build-finished", "success": True})


def lookup_provenance(metadata, messages, tree):
    """Admit only lookup's GNU normal/build closure and messages from it."""
    _finished(messages)
    lookup = _workspace_package(metadata, "arx-lookup")
    _require("default" not in lookup["features"])
    packages = {p["id"]: p for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    _require(len(packages) == len(metadata["packages"])
             and len(nodes) == len(metadata["resolve"]["nodes"]))
    pending, reachable = [lookup["id"]], set()
    while pending:
        key = pending.pop()
        if key in reachable:
            continue
        _require(key in nodes and key in packages)
        reachable.add(key)
        for dep in nodes[key]["deps"]:
            kinds = {edge["kind"] for edge in dep["dep_kinds"]}
            _require(kinds and kinds <= {None, "build", "dev"})
            if kinds != {"dev"}:
                pending.append(dep["pkg"])
    # The publisher enables arxd/full in workspace metadata. Restrict the
    # admissible IDs to unambiguous rows from the GNU lookup-only tree.
    identities = {}
    for key in reachable:
        package = packages[key]
        identities.setdefault((package["name"], package["version"]), []).append(key)
    closure = set()
    for index, line in enumerate(tree.splitlines()):
        row = re.fullmatch(r"([\w-]+) v(\S+)(?: \([^()\r\n]+\))*", line)
        _require(row and row[1] not in {"libsqlite3-sys", "rusqlite"})
        key, = identities.get(row.groups(), ())
        _require((key == lookup["id"]) == (index == 0))
        closure.add(key)
    # Every actual Cargo event must independently belong to this clean set.
    artifacts = set()
    for message in messages[:-1]:
        _require(message["reason"] in {"compiler-artifact", "compiler-message", "build-script-executed"}
                 and message.get("package_id") in closure)
        if message["reason"] == "compiler-artifact":
            artifacts.add(message["package_id"])
    _require({lookup["id"], _workspace_package(metadata, "arxd")["id"]} <= artifacts)


def artifact(metadata, messages, release_dir, package_name, binary):
    """Select one release executable from Cargo's own JSON messages."""
    _finished(messages)
    package = _workspace_package(metadata, package_name)
    found, = [m for m in messages if m["reason"] == "compiler-artifact"
              and m["package_id"] == package["id"] and m["target"]["name"] == binary
              and m["target"]["kind"] == ["bin"]]
    executable = Path(found["executable"])
    _require(found["profile"]["test"] is False and found["profile"].get("opt_level") == "3"
             and found["filenames"] == [found["executable"]]
             and executable == release_dir / binary)
    return executable


def library(metadata, messages, deps_dir):
    """The stage 1 `arxcovo-b1` library rlib the closure probe links."""
    _finished(messages)
    package = _workspace_package(metadata, "arxcovo-b1")
    found, = [m for m in messages if m["reason"] == "compiler-artifact"
              and m["package_id"] == package["id"] and m["target"]["kind"] == ["lib"]]
    _require(found["target"]["name"] == "arxcovo_b1" and found["profile"]["test"] is False
             and found["executable"] is None)
    rlibs = [Path(f) for f in found["filenames"] if f.endswith(".rlib")]
    _require(len(rlibs) == 1)
    rlib, = rlibs
    _require(rlib.parent == deps_dir and re.fullmatch(r"libarxcovo_b1-[0-9a-f]{16}\.rlib", rlib.name)
             and rlib.resolve(strict=True) == rlib and rlib.is_file())
    return rlib


def _deps_name(name):
    """The exact `deps/` file name pattern of one binary target.

    Cargo 1.95 names it `<crate>-<hash>`, the crate name with `-` as `_` and
    the metadata hash as exactly 16 lowercase hex digits
    (`compilation_files.rs`), with no extension.
    """
    return re.compile(rf"{re.escape(name.replace('-', '_'))}-[0-9a-f]{{16}}")


def link_check(info, deps, deps_entries, name, uid):
    """Admit one top-level release executable by its `lstat` and its links.

    `info` is the executable's `lstat`. A single link passes. Cargo 1.95
    normally hard-links `<triple>/release/<name>` from
    `<triple>/release/deps/<crate>-<hash>` on the same filesystem, so exactly
    two links also pass when the only other link is one private regular file
    in the same target's `deps/` directory with exactly that name (`deps` is
    its `lstat`, `deps_entries` the `(name, lstat)` pairs of that directory).
    With two links accounted for there is no alias anywhere else. Any third
    link, a symlink, a writable or foreign file, or a second link outside
    `deps/` or under any other name refuses.
    """
    _require(stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_mode & stat.S_IXUSR
             and not info.st_mode & 0o6022 and info.st_nlink in (1, 2))
    if info.st_nlink == 1:
        return
    _require(deps is not None and stat.S_ISDIR(deps.st_mode) and deps.st_uid == uid
             and not deps.st_mode & 0o022 and deps.st_dev == info.st_dev)
    aliases = [(entry, other) for entry, other in deps_entries
               if (other.st_dev, other.st_ino) == (info.st_dev, info.st_ino)]
    _require(len(aliases) == 1)
    (entry, other), = aliases
    _require(type(entry) is str and _deps_name(name).fullmatch(entry) is not None
             and stat.S_ISREG(other.st_mode) and other.st_nlink == 2
             and (other.st_mode, other.st_uid, other.st_size) == (info.st_mode, info.st_uid, info.st_size))


def _links(path):
    """The executable's `lstat`, plus its `deps/` directory when it has two links."""
    info = path.lstat()
    deps, entries = None, ()
    if info.st_nlink == 2:
        directory = path.parent / "deps"
        deps = directory.lstat()
        _require(stat.S_ISDIR(deps.st_mode))
        with os.scandir(directory) as listing:
            entries = [(entry.name, entry.stat(follow_symlinks=False)) for entry in listing]
    return info, deps, entries


def _admit(path, uid):
    info, deps, entries = _links(path)
    link_check(info, deps, entries, path.name, uid)
    return info


_IDENTITY = ("st_dev", "st_ino", "st_nlink", "st_mode", "st_uid", "st_size", "st_mtime_ns", "st_ctime_ns")


def _same(a, b):
    """The same inode with the same links, mode, owner, size and change times."""
    return all(getattr(a, key, None) == getattr(b, key, None) for key in _IDENTITY)


def _read_bytes(stream, size):
    return stream.read(size)


def read_release(path, limit, uid=None):
    """Read exactly the bytes of one release executable, refusing aliases.

    The path and its links are admitted before the open and again after the
    read, and the open file is `fstat`ed before and after the read: a link
    added or removed, or the file changed or replaced, while the bytes were
    read refuses and returns nothing.
    """
    uid = os.getuid() if uid is None else uid
    before = _admit(path, uid)
    _require(0 < before.st_size <= limit)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        _require(_same(before, opened))
        data = _read_bytes(stream, before.st_size + 1)
        read = os.fstat(stream.fileno())
    after = _admit(path, uid)
    _require(_same(before, read) and _same(before, after)
             and len(data) == before.st_size == read.st_size == after.st_size
             and data.startswith(b"\x7fELF\x02\x01"))
    return data


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _image(work, env, deadline, name, data, target):
    """Inspect a private copy of exactly `data`; return the copy's path."""
    copy = work / f"{name}.image"
    with pinned.account_images._private(copy) as stream:
        stream.write(data)
    report = pinned.role_build.stock.run(["/usr/bin/readelf", "-W", "-h", "-l", "-d", copy],
                                         env, work, deadline, capture=True)
    # Static PIE for musl: no PT_INTERP, no DT_NEEDED. GNU: the pinned guest
    # loader and only pinned direct dependencies (the sealed tree's
    # transitive and late NSS closure is checked after staging, `elfdeps`).
    pinned.role_build._elf(report, target)
    print(f"built {name} target={target} bytes={len(data)} sha256={_sha(data)}", flush=True)
    return copy


def _file_sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def manifest_bytes(digests):
    """The canonical `release.sha256`, in the release script's own format."""
    _require(type(digests) is dict and tuple(digests) == ORDER)
    data = release.manifest_text(digests).encode("ascii")
    _require(0 < len(data) <= release.MANIFEST_MAX)
    return data


class Build(NamedTuple):
    # Guest path -> bytes, inserted in build order with the manifest LAST.
    files: dict
    digests: dict
    closure: str
    # The host closure probe's bytes; the harness runs it after read-back.
    probe: bytes


def build(job, deadline_ns, *, sizing=False):
    """Build, audit and return the guest files plus the host closure probe."""
    stock = pinned.role_build.stock
    role_build = pinned.role_build
    phase = "admission"

    start = int(os.environ["ARX_HOSTED_START_NS"])

    def announce(label):
        nonlocal phase
        phase = label
        stock.remaining(deadline_ns)
        elapsed = (time.monotonic_ns() - start) // 1_000_000
        print(f"entry build phase={phase} elapsed_ms={elapsed}", flush=True)

    try:
        pinned.qemu_runtime._host(job)
        pinned.qemu_runtime._private(job)
        _require(not job.is_relative_to(ROOT))
        work = stock.private(job / "entry-build")
        env = stock.clean_environment(work)
        announce("source")
        role_build._source(env, deadline_ns)
        announce("headers")
        include = stock.gcc_include(work, env, deadline_ns)
        compiler_dir = stock.stage_headers(work, env, deadline_ns, include)
        announce("rust")
        cargo = role_build._rust(work, env, compiler_dir, deadline_ns)
        rustc = cargo.parent / "rustc"
        target_dir = Path(env["CARGO_TARGET_DIR"])
        base, first, cc = stage_environments(env, work / "bin/musl-gcc")

        announce("locked-fetch")
        role_build._preflight(first, deadline_ns)
        stock.run(fetch_command(cargo), first, ROOT, deadline_ns)
        announce("metadata")
        meta_paths, metadata = {}, {}
        for triple in (MUSL, GNU):
            meta_paths[triple] = work / f"metadata-{triple}.json"
            metadata[triple] = json.loads(role_build._cargo_json(
                metadata_command(cargo, triple), meta_paths[triple], first, deadline_ns))

        def cargo_build(label, package, triple, binary, stage_env):
            role_build._preflight(stage_env, deadline_ns)  # Never with the musl CC.
            messages_path = work / f"{label}.jsonl"
            output = role_build._cargo_json(build_command(cargo, package, triple, binary),
                                            messages_path, {**stage_env, **cc}, deadline_ns)
            messages = [json.loads(row) for row in output.splitlines()]
            path = artifact(metadata[triple], messages, target_dir / triple / "release", package, binary)
            return path, messages, messages_path

        def provenance(triple, messages_path, stage_env):
            stock.run([*role_build.CHECK, "--metadata", meta_paths[triple], "--build-messages",
                       messages_path], stage_env, ROOT, deadline_ns)

        announce("stage1-b1")
        b1_path, b1_messages, _ = cargo_build("stage1-b1", "arxcovo-b1", MUSL, "arxcovo-b1", first)
        rlib = library(metadata[MUSL], b1_messages, target_dir / MUSL / "release/deps")
        announce("stage1-lookup")
        lookup_path, lookup_messages, _ = cargo_build("stage1-lookup", "arx-lookup", GNU, "arx-lookup", first)
        announce("lookup-provenance")
        tree = role_build._cargo_json(lookup_tree_command(cargo), work / "lookup-tree.txt",
                                      first, deadline_ns).decode("utf-8")
        lookup_provenance(metadata[GNU], lookup_messages, tree)
        announce("probe")
        # Linked now, against exactly the stage 1 library graph, before stage
        # 2 could rebuild any shared dependency in the same target directory.
        probe = work / "closure-probe"
        stock.run(probe_command(rustc, probe, rlib, target_dir / MUSL / "release/deps"),
                  first, work, deadline_ns)
        announce("hold")
        held = {"arxcovo-b1": read_release(b1_path, MAX_IMAGE),
                "arx-lookup": read_release(lookup_path, MAX_IMAGE)}
        digests = {name: _sha(data) for name, data in held.items()}
        for name in ("arxcovo-b1", "arx-lookup"):
            print(f"PASS stage 1 {name} SHA-256 {digests[name]}", flush=True)
        announce("stage2-arxd")
        second = stage2_environment(base, digests)
        arxd_path, _, arxd_messages = cargo_build("stage2-arxd", "arxd", MUSL, "arxd", second)
        announce("arxd-provenance")
        provenance(MUSL, arxd_messages, second)
        held["arxd"] = read_release(arxd_path, MAX_IMAGE)
        digests["arxd"] = _sha(held["arxd"])
        print(f"PASS stage 2 arxd SHA-256 {digests['arxd']}", flush=True)

        announce("driver")
        driver = work / "entry-driver"
        stock.run(driver_command(rustc, driver), first, work, deadline_ns)
        if sizing:
            announce("filter-control")
            control = work / "filter-control"
            stock.run([rustc, "--edition", "2021", "--target", GNU, "--test",
                       DRIVER_SOURCE, "-o", control], first, work, deadline_ns)
            cases = ("sys::tests::partial_attach_drains_stops_before_retry",
                     "sys::tests::unexpected_stop_does_not_strand_later_threads",
                     "witness::tests::early_clone_stop_uses_thread_group",
                     "witness::tests::bus_frames_cannot_claim_the_exchange",
                     "witness::tests::reply_requires_observed_send",
                     "witness::tests::teardown_requires_terminal_confirmation",
                     "witness::teardown::only_candidate_siblings_after_leader_exit_group_three",
                     "witness::teardown::incomplete_exchange_never_defers_esrch",
                     "witness::teardown::teardown_cannot_erase_an_unexpected_receive_or_close",
                     "witness::teardown::unexpected_or_missing_terminal_status_fails",
                     "filter_test::unprivileged_reader_cannot_claim_a_dump")
            result = stock.run([control, "--test-threads=1", "--exact", *cases],
                               first, work, deadline_ns, capture=True)
            _require(f"test result: ok. {len(cases)} passed; 0 failed; 0 ignored;" in result)
            print("PASS unprivileged filter read refused on filtered child", flush=True)
        announce("observer")
        observer = work / "nss-observer"
        stock.run(observer_command(rustc, observer), first, work, deadline_ns)

        announce("audit")
        objdump = pinned.stage._stock(work, deadline_ns, "/usr/bin/objdump")
        copies = {}
        for name, triple in (("arxcovo-b1", MUSL), ("arx-lookup", GNU), ("arxd", MUSL)):
            copies[name] = _image(work, first, deadline_ns, name, held[name], triple)
        for name, gates in (("arxd", ARXD_GATES), ("arxcovo-b1", B1_GATES)):
            stock.run(verify_command(stock.PYTHON, copies[name], objdump, gates), first, work, deadline_ns)
            print(f"PASS {name} pre-relocation entry audit, {len(gates)} role gate(s)", flush=True)
        tools = {"entry-driver": role_build._read(driver, MAX_TOOL),
                 "nss-observer": role_build._read(observer, MAX_TOOL)}
        _image(work, first, deadline_ns, "entry-driver", tools["entry-driver"], MUSL)
        _image(work, first, deadline_ns, "nss-observer", tools["nss-observer"], GNU)
        probe_bytes = role_build._read(probe, MAX_TOOL)
        _image(work, first, deadline_ns, "closure-probe", probe_bytes, MUSL)
        # The audited copies and the held bytes are still the hashed ones.
        for name in ORDER:
            _require(_file_sha(copies[name]) == _sha(held[name]) == digests[name])
        # Three distinct release images, and the proof tools apart from them.
        _require(len({digests[name] for name in ORDER}) == 3)
        tool_digests = {_sha(data) for data in tools.values()}
        _require(len(tool_digests) == 2 and tool_digests.isdisjoint(digests.values())
                 and _sha(probe_bytes) not in tool_digests | set(digests.values()))
        closure = launch_closure(bytes.fromhex(digests["arxcovo-b1"]), bytes.fromhex(digests["arxd"]))
        print(f"launch closure v3 (independent, held images) {closure}", flush=True)

        announce("manifest")
        role_build._source(env, deadline_ns)
        files = {GUEST[name]: held[name] for name in ORDER}
        files.update({GUEST[name]: data for name, data in tools.items()})
        manifest = manifest_bytes({name: digests[name] for name in ORDER})
        files[MANIFEST] = manifest  # Last.
        print(f"PASS release.sha256 bytes={len(manifest)} sha256={_sha(manifest)}", flush=True)
        return Build(files, dict(digests), closure, probe_bytes)
    except TimeoutError:
        raise TimeoutError(f"entry build deadline phase={phase}") from None
    except Exception:
        raise ValueError(f"entry build refused phase={phase}") from None


PHASES = ("admission", "source", "headers", "rust", "locked-fetch", "metadata", "stage1-b1",
          "stage1-lookup", "lookup-provenance", "probe", "hold", "stage2-arxd", "arxd-provenance",
          "driver", "filter-control", "observer", "audit", "manifest")


if __name__ == "__main__":
    raise SystemExit("binaries.py has no standalone entry; run live.py or size.py")
