"""One-shot Ubuntu staging for the cold diagnostic. Only the admitted workflow may run this."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
import tomllib
import urllib.request

BASE = "6cfe0e469c9a507863ad7f86f1b2606300aec79c"
HOST = "x86_64-unknown-linux-gnu"
TARGET = "x86_64-unknown-linux-musl"
TOOLCHAIN = "1.95.0-" + HOST
TRIPLE = "x86_64-linux-gnu"
BIN = "/usr/bin/" + TRIPLE + "-"
GCC = BIN + "gcc-15"
AR = BIN + "ar"
G = Path("/usr/lib/gcc") / TRIPLE / "15/include"
LIBEXEC = "/usr/libexec/gcc/" + TRIPLE + "/15/"
KEYRING = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
RUSTUP = "/home/runner/.cargo/bin/rustup"
SYSTEM = "/usr/bin:/bin"
STOCK = {
    GCC: "864711037b900acdb7a449cf48d912cefa935b527fb60c767ccb956779e66136",
    LIBEXEC + "cc1": "6fd98844a0914c3372829b512fefc6d35171d53cd2169cb29e0221922e317344",
    LIBEXEC + "collect2": "587940f4c645c0db8228c235a6121f1605d55ab6dfe3b016cc309a1b182b56a0",
    BIN + "as": "47d12c68eeb3eaec0d3f64a1621ac78aac45cca34fe25acf05687535111277e3",
    BIN + "ld.bfd": "a3c0f23d411b268e79022a1601a070a9e4734f51f9fdc87e481d767705faff37",
    AR: "2bef09b9d8cf055bc8c171c9b7c71f7c9dbd96edd96d5c91af9a55c69b6cc2fa",
    KEYRING: "80a36b0a6de2f69f49d2df75ef473ccde121e9e190b9ea01d20a4f63778d5c31",
}
RELEASE = "45f95ce276cdba3e41870516a130e03c58b8b7a79e9546b0efe9e526d255740c"
DEBS = (
    ("musl-dev", "1.2.5-3build1", 626486,
     "6a254be70caa3515b04e5b1abd048bc158ad6cd58a5c61a907d3deb744104dc1"),
    ("linux-libc-dev", "7.0.0-14.14", 1548426,
     "14bf36d574df2cacf2e50fa8c1f28b4b6b574b63e9561924cc942e4c9186e57e"),
)
DIST = "https://static.rust-lang.org/dist/"
CHANNEL = "channel-rust-1.95.0.toml"
MANIFEST = "821ff14e4c4a1cbe1e8915f35aff0a3fbbdf8d293ad48ab8f31e3b0440c581f9"
DATE = "2026-04-16"
COMMIT = "59807616e1fa2540724bfbac14d7976d7e4a3860"
XZ = {
    ("rustc", HOST): "8426a3d170a5879f5682f5fbdd024a1779b3951e7baba685af2d6dc32a6dfc15",
    ("cargo", HOST): "e74edd2cf7d0f1f1383b4f00eb90c843750bc489e2ccf7214e6476678a907425",
    ("rust-std", HOST): "047ea7098803d3500fa1072e9cee5392697e21525559e4458128a2bf874aa382",
    ("rust-std", TARGET): "aee540abf132920f791ef781489851a078d69dff493fb628d49c1d573f92bb3a",
}


def require(condition):
    if not condition:
        raise ValueError("refused")


def private(path):
    path.mkdir(mode=0o700)
    return path


def work_directory(raw):
    require(re.fullmatch(r"/[A-Za-z0-9_./-]+", raw))
    work = Path(raw)
    require(str(work.resolve(strict=True)) == raw and work != Path("/"))
    info = work.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid())
    require(stat.S_IMODE(info.st_mode) == 0o700 and not any(work.iterdir()))
    return work


def regular(path):
    require(path.resolve(strict=True) == path and stat.S_ISREG(path.lstat().st_mode))
    return path


def verify(path, expected=None, size=None):
    actual = regular(path).stat().st_size
    require(0 < actual <= 256 * 1024**2 and (size is None or actual == size))
    with path.open("rb") as src:
        value = hashlib.file_digest(src, "sha256").hexdigest()
    require(expected is None or value == expected)
    return value


def initial_env(work, deadline):
    return {
        "PATH": SYSTEM, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
        "HOME": str(private(work / "home")), "TMPDIR": str(private(work / "tmp")),
        "CARGO_HOME": str(private(work / "cargo")),
        "CARGO_TARGET_DIR": str(private(work / "target")),
        "CARGO_BUILD_JOBS": "4", "D2_DEADLINE_NS": str(deadline),
    }


def run(argv, env, cwd, deadline, *, capture=False, build=False):
    # Only the independently reviewed sibling owns its sanitized stdout.
    output = None if build else (subprocess.PIPE if capture else subprocess.DEVNULL)
    result = subprocess.run(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                            stdout=output, stderr=subprocess.DEVNULL, check=True,
                            timeout=remaining(deadline))
    remaining(deadline)
    if capture:
        require(len(result.stdout) <= 16384)
        return result.stdout.decode("ascii").strip()


def remaining(deadline):
    ns = deadline - time.monotonic_ns()
    if ns <= 0:
        raise TimeoutError
    require(ns <= 780_000_000_000)
    return ns / 1_000_000_000


def stock(work, env, deadline, hashes):
    # The caller admits the exact runner revision and binds both source trees.
    require(sys.platform == "linux" and platform.machine() == "x86_64")
    require(os.getuid() == os.geteuid() != 0 and os.getgid() == os.getegid() != 0)
    os_info = platform.freedesktop_os_release()
    require(os_info["ID"] == "ubuntu" and os_info["VERSION_CODENAME"] == "resolute"
            and os_info["PRETTY_NAME"] == "Ubuntu 26.04.1 LTS")
    for path, pin in STOCK.items():
        hashes[Path(path).name] = verify(Path(path), pin)
    for path in (RUSTUP, "/usr/bin/apt-get", "/usr/bin/dpkg-deb", "/usr/bin/python3"):
        hashes[Path(path).name] = verify(Path(path).resolve(strict=True))
    require(run(["/usr/bin/git", "rev-parse", "--verify", "HEAD"], env, Path.cwd(),
                deadline, capture=True) == BASE)
    hashes["lock"] = verify(Path.cwd() / "Cargo.lock",
                            "f63d54512b431bf84a3f6a7014177c51b1db43f40b14e3fef7fb2e7cc324df0e",
                            72681)
    require(Path("/usr/bin/cc").resolve(strict=True) == Path(GCC))
    for name, endpoint in (("cc1", LIBEXEC + "cc1"), ("collect2", LIBEXEC + "collect2"),
                           ("as", BIN + "as"), ("ld", BIN + "ld.bfd")):
        selected = run([GCC, "-print-prog-name=" + name], env, work, deadline, capture=True)
        if selected == name:
            selected = shutil.which(name, path=SYSTEM)
        require(selected and Path(selected).is_absolute()
                and Path(selected).resolve(strict=True) == Path(endpoint))
    regular(G / "stddef.h")


def headers(work, env, deadline, hashes):
    # No host lists, source parts, hooks, caches, auth.conf or installed package state.
    apt = private(work / "apt")
    for sub in ("lists", "lists/partial", "archives", "archives/partial", "log", "empty"):
        private(apt / sub)
    (apt / "status").touch(exist_ok=False)
    (apt / "release.list").write_text(
        f"deb [arch=amd64 signed-by={KEYRING}] "
        "https://snapshot.ubuntu.com/ubuntu/20261129T000000Z/ resolute main universe\n",
        encoding="ascii")
    config = apt / "apt.conf"
    config.write_text(f"""Dir::Etc "{apt}";
Dir::Etc::parts "empty";
Dir::Etc::main "absent";
Dir::Etc::sourcelist "release.list";
Dir::Etc::sourceparts "empty";
Dir::Etc::trusted "absent.gpg";
Dir::Etc::trustedparts "empty";
Dir::State "{apt}";
Dir::State::status "{apt}/status";
Dir::Cache "{apt}";
Dir::Cache::pkgcache "";
Dir::Cache::srcpkgcache "";
Dir::Log "{apt}/log";
APT::Architecture "amd64";
APT::Architectures {{ "amd64"; }};
Acquire::Languages "none";
Acquire::Retries "0";
Acquire::AllowInsecureRepositories "false";
APT::Get::AllowUnauthenticated "false";
""", encoding="ascii")
    local = dict(env, APT_CONFIG=str(config))
    run(["/usr/bin/apt-get", "--error-on=any", "update"], local, apt, deadline)
    release, = (apt / "lists").glob("*_dists_resolute_InRelease")
    hashes["InRelease"] = verify(release, RELEASE, 135549)
    packages = private(apt / "packages")
    run(["/usr/bin/apt-get", "download",
         *(f"{name}:amd64={version}" for name, version, _, _ in DEBS)],
        local, packages, deadline)
    files = [packages / f"{name}_{version}_amd64.deb" for name, version, _, _ in DEBS]
    require(set(packages.iterdir()) == set(files))
    for path, (name, _, size, pin) in zip(files, DEBS, strict=True):
        hashes[name] = verify(path, pin, size)
    for path, (name, *_) in zip(files, DEBS, strict=True):
        dest = private(work / name)
        run(["/usr/bin/dpkg-deb", "--extract", str(path), str(dest)], env, work, deadline)

    musl = work / "musl-dev/usr/include/x86_64-linux-musl"
    uapi = work / "linux-libc-dev/usr/include"
    arch = uapi / TRIPLE
    for path in (musl / "stdio.h", musl / "bits/alltypes.h", arch / "asm/unistd.h",
                 uapi / "linux/version.h", uapi / "asm-generic/errno.h"):
        regular(path)
    env["CC_x86_64_unknown_linux_musl"] = (
        f"{GCC} -mmusl -nostdinc -isystem {musl} -isystem {G} -isystem {arch} -isystem {uapi}")
    env["AR_x86_64_unknown_linux_musl"] = AR


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("redirect")


def expired(*_):
    raise TimeoutError


def download(relative, path, expected, deadline, *, size=None):
    # Pinned inputs only. Bound the whole transfer as well as each socket operation.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    url = DIST + relative
    prior = signal.signal(signal.SIGALRM, expired)
    try:
        signal.setitimer(signal.ITIMER_REAL, remaining(deadline))
        with opener.open(url, timeout=min(30, remaining(deadline))) as response:
            require(response.status == 200 and response.geturl() == url)
            limit = size if size is not None else 160 * 1024**2
            with path.open("xb") as dst:
                while data := response.read(1024**2):
                    require(dst.tell() + len(data) <= limit)
                    dst.write(data)
                    remaining(deadline)
        return verify(path, expected, size)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, prior)


def components(doc):
    require(doc["manifest-version"] == "2" and doc["date"] == DATE)
    require(doc["pkg"]["rustc"]["git_commit_hash"] == COMMIT)
    require(doc["pkg"]["cargo"]["version"] == "0.96.0 (f2d3ce0bd 2026-03-21)")
    paths = {}
    for (name, triple), pin in XZ.items():
        row = doc["pkg"][name]["target"][triple]
        relative = f"{DATE}/{name}-1.95.0-{triple}.tar.xz"
        require(row["available"] is True and row["xz_url"] == DIST + relative
                and row["xz_hash"] == pin)
        paths[relative] = pin
    return paths


def rust(work, env, deadline, hashes):
    # A file distribution keeps rustup's second manifest lookup on the checked bytes.
    mirror = private(work / "mirror")
    dist = private(mirror / "dist")
    private(dist / DATE)
    manifest = dist / CHANNEL
    hashes[CHANNEL] = download(CHANNEL, manifest, MANIFEST, deadline, size=848342)
    with manifest.open("rb") as src:
        paths = components(tomllib.load(src))
    for relative, pin in paths.items():
        out = dist / relative
        hashes[out.name] = download(relative, out, pin, deadline)
    (dist / (CHANNEL + ".sha256")).write_text(f"{MANIFEST}  {CHANNEL}\n", encoding="ascii")
    home = private(work / "rustup")
    local = dict(env, RUSTUP_HOME=str(home), RUSTUP_DIST_SERVER=mirror.as_uri())
    run([RUSTUP, "toolchain", "install", TOOLCHAIN, "--profile", "minimal",
         "--target", TARGET, "--no-self-update"], local, work, deadline)
    root = home / "toolchains" / TOOLCHAIN
    tools = root / "bin"
    lib = root / "lib/rustlib"
    for name, path in (("cargo", tools / "cargo"), ("rustc", tools / "rustc"),
                       ("rust-lld", lib / HOST / "bin/rust-lld"),
                       ("ld.lld", lib / HOST / "bin/gcc-ld/ld.lld")):
        require(os.access(regular(path), os.X_OK))
        hashes[name] = verify(path)
    env["PATH"] = str(tools) + ":" + SYSTEM
    rustc = str(tools / "rustc")
    identity = run([rustc, "-vV"], env, work, deadline, capture=True).splitlines()
    for field in ("host: " + HOST, "release: 1.95.0", "commit-hash: " + COMMIT):
        require(identity.count(field) == 1)
    require(run([rustc, "--print", "sysroot"], env, work, deadline, capture=True) == str(root))
    for triple in (HOST, TARGET):
        found = run([rustc, "--target", triple, "--print", "target-libdir"],
                    env, work, deadline, capture=True)
        require(found == str(lib / triple / "lib"))
        std, = Path(found).glob("libstd-*.rlib")
        hashes["std-" + triple] = verify(std)
    runtime = lib / TARGET / "lib/self-contained"
    for name in ("rcrt1.o", "crti.o", "crtbeginS.o", "crtendS.o", "crtn.o",
                 "libc.a", "libunwind.a"):
        hashes[name] = verify(runtime / name)


def main(args, *, announce=False):
    start = time.monotonic_ns()
    hashes = {}
    phase = "admission"
    ok = False

    def checkpoint():
        if announce:
            print("stage phase", phase, "stage_ms",
                  (time.monotonic_ns() - start) // 1_000_000, flush=True)

    checkpoint()
    try:
        require(len(args) == 1 and sys.platform == "linux" and os.geteuid() != 0)
        raw = os.environ["D2_DEADLINE_NS"]
        require(re.fullmatch(r"[1-9][0-9]{0,19}", raw))
        deadline = int(raw)
        remaining(deadline)
        work = work_directory(args[0])
        sibling = regular(Path(__file__).absolute().with_name("cold_build.py"))
        os.umask(0o077)
        env = initial_env(work, deadline)
        for phase, stage in (("stock", stock), ("headers", headers), ("rust", rust)):
            checkpoint()
            remaining(deadline)
            stage(work, env, deadline, hashes)
        phase = "build"
        checkpoint()
        run(["/usr/bin/python3", "-I", "-B", str(sibling), str(work)],
            env, Path.cwd(), deadline, build=True)
        ok = True
    except (TimeoutError, subprocess.TimeoutExpired):
        phase = "deadline"
    except Exception:
        # Never expose tool output, paths, inherited variables or exception details.
        pass
    elapsed = (time.monotonic_ns() - start) // 1_000_000
    print(json.dumps({"stage_ms_with_build": elapsed, "failure": None if ok else phase,
                      "verified_count": len(hashes), "sha256": hashes}, sort_keys=True), flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], announce=True))
