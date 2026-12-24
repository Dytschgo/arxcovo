"""Real mounts, sudo and systemd for the Session 2 tools. Only for a disposable CI
runner: it adds a login and changes system directories, and cleans up nothing.

    sudo --preserve-env=GITHUB_ACTIONS python3 -I -B root_test.py detach|grant

Started by .github/workflows/session2-root-test.yml. It says nothing about the
target system, which has another kernel, distribution and sudo."""

import hashlib
import json
import os
import platform
import pwd
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build_runner
import plan_schema as schema
import render_grant as render
import session2_runner as runner
import shared_blocks as shared
from test_plan_schema import encode, issue, make_plan, review_bytes

os.environ.update(LC_ALL="C", PATH="/usr/bin:/usr/sbin")


def run(*argv, code=0, **kwargs):
    """Run and return the output; `code` is the exit code it must have, None for any."""
    proc = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                          timeout=180, **kwargs)
    check(code is None or proc.returncode == code, f"{argv} gave {proc.returncode}", proc.stdout)
    return proc.stdout


def check(ok, what, detail=""):
    if not ok:
        sys.exit(f"FAIL {what}\n{detail}")


def until(done, what, seconds=60, pause=0.2):
    end = time.monotonic() + seconds
    while not done():
        check(time.monotonic() < end, f"no {what} within {seconds} s")
        time.sleep(pause)


# ---- detach_test_volume with real mounts ----

VIEW, VOLUME = Path("/srv/quota-view"), Path("/srv/test")
NAMES = ("claims", "probe", "guest-observe", "lost+found")


class Volume:
    def __init__(self, work):
        self.block = work / "block.sh"
        self.block.write_bytes(shared.framed("detach_test_volume").encode())
        self.image = work / "image"
        with open(self.image, "wb") as image:
            image.truncate(256 << 20)
        self.loop = run("losetup", "--find", "--show", str(self.image)).strip()
        device = os.stat(self.loop).st_rdev
        self.device = f"{os.major(device)}:{os.minor(device)}"
        run("mkfs.ext4", "-q", "-O", "quota,verity", "-E", "quotatype=grpquota,nodiscard,"
            "lazy_itable_init=0,lazy_journal_init=0", self.loop)
        self.uuid = run("blkid", "-p", "-s", "UUID", "-o", "value", self.loop).strip()
        for path in (VOLUME, VIEW):
            path.mkdir(0o700)
        self.mount()
        for name, gid, mode in (("claims", 2001, 0o2770), ("probe", 2002, 0o2770),
                                ("guest-observe", 0, 0o555)):
            (VOLUME / name).mkdir()
            os.chown(VOLUME / name, 0, gid)
            os.chmod(VOLUME / name, mode)
        self.entries = []
        for name in NAMES:
            st = os.stat(VOLUME / name)
            self.entries.append(f"{name}={st.st_ino}:{st.st_uid}:{st.st_gid}:{stat.S_IMODE(st.st_mode):o}")

    def mount(self):
        """As G1 mounts it and as G2 hands it to the owner login."""
        run("mount", "-o", "rw,nodev,nosuid,noexec,nodiscard,grpquota", self.loop, str(VOLUME))
        run("mount", "--bind", str(VOLUME), str(VIEW))
        run("mount", "-o", "remount,bind,ro,nodev,nosuid,noexec", str(VIEW))
        os.chown(VOLUME, 1234, 1234)
        self.ids = [run("findmnt", "-M", str(path), "-no", "ID").strip() for path in (VIEW, VOLUME)]

    def block_says(self, name, mode, want, ids=None):
        """Run the block; its last line must hold `want`, and only `refuse` may fail."""
        proc = subprocess.run(
            ["bash", "-c", 'set -euo pipefail; . "$0"; detach_test_volume "$@"', str(self.block),
             mode, self.loop, self.device, self.uuid, *(ids or self.ids), *self.entries],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120)
        last = proc.stdout.splitlines()[-1] if proc.stdout else ""
        check(want in last and (proc.returncode != 0) == last.startswith("refuse "), name, proc.stdout)
        if last.startswith(("pass ", "done ")):
            check(self.device not in Path("/proc/self/mountinfo").read_text(), name + ": still mounted")
        print(f"pass detach {name}: {last}")

    def privately(self, action):
        """Mount the volume where only this test looks, and change it."""
        where = tempfile.mkdtemp()
        run("mount", self.loop, where)
        action(Path(where))
        run("umount", where)

    def losetup(self, attach):
        run("losetup", *([self.loop, str(self.image)] if attach else ["-d", self.loop]))
        run("udevadm", "settle")
        until(lambda: attach == os.path.exists(f"/sys/dev/block/{self.device}/loop/backing_file"),
              "change of the loop device")


def test_detach(work):
    # the runner's kernel may keep the quota format in a separate package
    if subprocess.run(["modprobe", "quota_v2"], stderr=subprocess.DEVNULL).returncode:
        run("apt-get", "install", "-y", f"linux-modules-extra-{platform.release()}")
        run("modprobe", "quota_v2")
    volume = Volume(work)
    clean = "pass detach_test_volume volume=detached audit=clean"
    volume.block_says("attached", "strict", clean)
    volume.block_says("detached and clean", "strict", clean)

    volume.mount()
    copy = subprocess.Popen(["unshare", "-m", "--propagation", "private", "sleep", "300"])
    until(lambda: os.readlink(f"/proc/{copy.pid}/ns/mnt") != os.readlink("/proc/self/ns/mnt"),
          "namespace")
    volume.block_says("hidden copy in another namespace", "strict", "still_in_use:")
    copy.kill(), copy.wait()
    volume.block_says("after the hidden copy", "strict", clean)

    # What the target always has: a service in its own namespace, started while the volume
    # is mounted. Its copies are slaves of the host's mounts and go with them.
    volume.mount()
    unit = "arx-root-test-sandboxed.service"
    run("systemd-run", f"--unit={unit}", "-p", "ProtectSystem=strict", "sleep", "300")
    pid = run("systemctl", "show", "-P", "MainPID", unit).strip()
    until(lambda: volume.device in Path(f"/proc/{pid}/mountinfo").read_text()
          and os.readlink(f"/proc/{pid}/ns/mnt") != os.readlink("/proc/self/ns/mnt"), "sandbox")
    volume.block_says("sandboxed service started after the mount", "strict", clean)
    run("systemctl", "is-active", unit)
    run("systemctl", "stop", unit)

    volume.mount()
    held = os.open(VOLUME / "claims", os.O_RDONLY)
    run("umount", "-l", str(VIEW)), run("umount", "-l", str(VOLUME))
    volume.block_says("open file and no mount", "strict", "still_in_use:")
    os.close(held)
    volume.block_says("after the open file", "strict", clean)

    volume.mount()
    held = os.open(VOLUME, os.O_RDONLY)
    volume.block_says("busy", "report", "busy:/srv/")
    os.close(held)
    volume.block_says("after busy", "report", clean)

    volume.mount()
    run("mount", "-t", "tmpfs", "none", str(VOLUME / "claims"))
    volume.block_says("mount inside the volume", "report", "unexpected mount")
    run("umount", str(VOLUME / "claims"))
    (VOLUME / "planted").write_text("x")
    volume.block_says("findings, closing card", "strict", "refuse detach_test_volume:audit:1 findings")
    for again in ("", ", again"):
        volume.block_says("findings, recovery card" + again, "report",
                          "done detach_test_volume volume=detached audit=findings:1")

    # A reboot while the owner login owns the volume: nothing is mounted or attached.
    volume.privately(lambda top: os.chown(top, 1234, 1234))
    volume.losetup(attach=False)
    volume.block_says("not attached, recovery card", "report",
                      "done detach_test_volume volume=not_attached audit=none")
    volume.block_says("not attached, strict", "strict", "refuse detach_test_volume:not_attached:")
    volume.losetup(attach=True)
    none = ("0", "0")
    volume.block_says("re-attached with findings", "strict", "audit:1 findings", none)

    def look(top):
        st = os.stat(top)
        check((st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (0, 0, 0o700), "top directory")
        (top / "planted").unlink()
        os.chown(top, 1234, 1234)
    volume.privately(look)
    volume.block_says("re-attached and clean", "strict", clean, none)
    run("mount", volume.loop, str(VOLUME))
    st = os.stat(VOLUME)
    check((st.st_uid, stat.S_IMODE(st.st_mode)) == (0, 0o700), "top directory after the re-attach")
    print("pass detach the first host mount after a reboot shows a root-only directory")


# ---- a real grant: install card, sudo, wrapper, runner, timer service ----

LOGIN = "arx-root-test"
PATHS = {key: Path(value) for key, value in schema.PRODUCTION_PATHS.items()}
SUDOERS, STATE, RUNNER = PATHS["sudoers_path"], PATHS["state_dir"], PATHS["runner_path"]
STAGE = SUDOERS.with_name(render.STAGE_NAME)
STARTED, ENDED = Path("/run/arx-root-test.started"), Path("/run/arx-root-test.ended")
INPUT = b"harmless input\n"
SLOW = "touch /run/arx-root-test.started; sleep 8; touch /run/arx-root-test.ended\n"


def as_owner(*argv):
    return ["runuser", "-u", LOGIN, "--", "/usr/bin/sudo", "-n", *argv]


class Grant:
    """Builds and renders a harmless G1 grant for this machine."""

    def __init__(self, work, name, first="", **extra_plan):
        self.home = Path(pwd.getpwnam(LOGIN).pw_dir)
        self.bundle, self.issued, self.out = self.home / name, self.home / "issued", work / name
        self.boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        extra = {"S6-05": "sha256sum /var/lib/arxcovo-session2-inputs/example-input.json\n" + first}
        ids = [card.id for card in schema.SHAPES["G1"].cards]
        self.cards = {card: review_bytes(card) + extra.get(card, "").encode() for card in ids}
        account, now = pwd.getpwnam(LOGIN), int(time.time())
        plan = make_plan(
            boot_id=self.boot_id, issued_utc_epoch=now, expires_utc_epoch=now + 3600,
            issued_boottime_s=int(time.clock_gettime(time.CLOCK_BOOTTIME)), owner_login=LOGIN,
            owner_uid=account.pw_uid, owner_gid=account.pw_gid,
            sudo_host=socket.gethostname().split(".")[0].lower(),
            machine_id_sha256=hashlib.sha256(Path("/etc/machine-id").read_bytes()).hexdigest(),
            bundle_dir=str(self.bundle), issued_dir=str(self.issued),
            inputs=[{"name": "example-input.json", "sha256": hashlib.sha256(INPUT).hexdigest(),
                     "bytes": len(INPUT), "large": False}],
            cards=[{"id": card, "review_sha256": hashlib.sha256(text).hexdigest(),
                    "max_runtime_seconds": 60} for card, text in self.cards.items()], **extra_plan)
        self.out.mkdir()
        (self.out / "plan.json").write_bytes(encode(plan))
        pins = build_runner.build(self.out / "plan.json", self.bundle)
        for name, data in render.render_all(encode(plan), pins, self.cards).items():
            (self.out / name).write_bytes(data)
        for folder in ("review", "inputs"):
            (self.bundle / folder).mkdir()
        for card, text in self.cards.items():
            (self.bundle / "review" / f"{card}.sh").write_bytes(text)
        (self.bundle / "inputs/example-input.json").write_bytes(INPUT)
        self.issued.mkdir(0o700, exist_ok=True)  # /home there ignores the umask
        for left in self.issued.iterdir():  # of an earlier grant
            left.unlink()
        run("chown", "-R", f"{LOGIN}:", str(self.home))
        self.install_card = str(self.out / "S6-session2-grant-install.sh")

    def install(self):
        out = run("bash", self.install_card)
        check("session2_grant=installed shape=G1" in out, "install", out)

    def check(self, code=0):
        """`--check` as the login, before any approval."""
        return run("runuser", "-u", LOGIN, "--", "bash", "-s", "--", "--check", code=code,
                   input=Path(self.install_card).read_text())

    def issue(self, card):
        path = self.issued / f"{card}-issued.sh"
        path.write_bytes(issue(self.cards[card], os.urandom(32).hex(), int(time.time()), self.boot_id))
        path.chmod(0o600)
        run("chown", f"{LOGIN}:", str(path))

    def gone(self, name):
        """No grant, no runner, no units and no inputs are left; the evidence is."""
        until(lambda: run("systemctl", "is-active", runner.TIMER_SERVICE, code=None).strip()
              not in ("active", "activating"), "end of the timer's service")
        for path in (SUDOERS, STAGE, RUNNER.parent, PATHS["inputs_dir"], PATHS["large_dir"],
                     *(Path("/run/systemd/system") / unit for unit in (runner.TIMER_UNIT, runner.TIMER_SERVICE)),
                     Path("/etc/systemd/system") / runner.BOOT_UNIT):
            check(not os.path.lexists(path), f"{name}: {path} is left")
        check(str(RUNNER) not in run("sudo", "-l", "-U", LOGIN), f"{name}: a rule is left")
        run("visudo", "-c", "-q")
        check((STATE / "expired").is_file(), f"{name}: no marker")
        check(state()["in_flight"] is None, f"{name}: a card is still in flight")


def state():
    return json.loads((STATE / "state.json").read_text())


def audit():
    return (STATE / "audit.jsonl").read_text()


def verb(word, code=0):
    proc = subprocess.run(as_owner("--", str(RUNNER), word), stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, timeout=180)
    check(proc.returncode == code, f"{word} gave {proc.returncode}",
          proc.stdout + audit())
    return proc.stdout


def full_pipe():
    reader, writer = os.pipe()
    os.set_blocking(writer, False)
    try:
        while True:
            os.write(writer, b"x" * 4096)
    except BlockingIOError:
        os.set_blocking(writer, True)
    return reader, writer


def test_find_card(work):
    """A process of the login that looks like the card in all it can choose: arguments,
    session leader, lower PID, and it really is bash."""
    account, card = pwd.getpwnam(LOGIN), work / "card.sh"
    card.write_text("sleep 300\n:\n")
    lure = Path(tempfile.mkdtemp())
    lure.chmod(0o755)
    (lure / "env").write_text(f"echo > {lure}/up; while :; do sleep 1; done\n")
    (lure / "env").chmod(0o644)
    os.chown(lure, account.pw_uid, 0)
    argv, ops = [runner.BASH, str(card)], runner.PosixOps()
    decoy = subprocess.Popen(argv, start_new_session=True, env={"BASH_ENV": str(lure / "env")},
                             user=account.pw_uid, group=account.pw_gid, extra_groups=[],
                             stderr=subprocess.DEVNULL)
    until((lure / "up").exists, "decoy")  # bash runs this file before it opens the card
    check(Path(f"/proc/{decoy.pid}/cmdline").read_bytes().split(b"\0")[:2]
          == [arg.encode() for arg in argv] and ops.proc_stat(decoy.pid)[1] == decoy.pid
          and os.path.samefile(f"/proc/{decoy.pid}/exe", runner.BASH), "the decoy is no good")
    check(ops.find_card(str(card)) is None, "the decoy passes for the card")
    real = subprocess.Popen(argv, start_new_session=True)
    until(lambda: ops.find_card(str(card)), "the real card")
    check(ops.find_card(str(card))[0] == real.pid, "the decoy hides the card")
    real.kill()
    until(lambda: ops.proc_stat(real.pid)[0] == "Z", "end of the card")
    check(ops.find_card(str(card)) is None, "a zombie passes for the card")
    check(decoy.poll() is None, "the decoy ended early")
    decoy.kill(), decoy.wait(), real.wait()
    print(f"pass grant: a bash of {LOGIN} with the arguments of a card is not the card")


def refuses(grant, name, why):
    out = run("bash", grant.install_card, code=70)
    check(f"refuse {why}" in out, name, out)
    return out


def test_known_rules(work):
    """Passwordless rules like those a desktop package gives a group: regular expressions with
    commas, a denied command, a wildcard, a very long list; and scripts behind links."""
    run("groupadd", "--force", "wheel")
    run("usermod", "-aG", "wheel", LOGIN)
    share, bin_dir = Path("/usr/local/lib/arx-root-test"), Path("/usr/local/bin")
    for path in (share.parent.parent, share.parent, bin_dir):
        os.chown(path, 0, 0), path.chmod(0o755)
    share.mkdir(), share.chmod(0o755)
    for name in ("display", "dns", "net.sh"):
        (share / name).write_text(f"#!/usr/bin/bash\n# {name}\n")
        (share / name).chmod(0o755)
    display, dns = bin_dir / "arx-display", bin_dir / "arx-dns"
    display.symlink_to("../lib/arx-root-test/display")
    (share / "dns-link").symlink_to("dns")
    dns.symlink_to(share / "dns-link")
    clock = Path("/usr/bin/timedatectl")
    options = [f"{display} --option-{n}" for n in range(60)]
    allow = "%wheel ALL=(root) NOPASSWD: "
    rules = [
        "Cmnd_Alias ARX_LONG = " + ", \\\n    ".join(options),
        f"{allow}{display} ^/dev/usb/hiddev[0-9]+$, {display} ^/dev/usb/hiddev[0-9]+ [+-]?[0-9]{{1,5}}$, "
        f"{display} --detect /dev/usb/hiddev*",
        f"%wheel ALL=(root) !{display} *..*",
        f"%wheel ALL=(ALL) NOPASSWD: {dns} ^(DHCP|Custom [0-9., ]+|[a-z]{{2,3}}(\\.UTF-8)?)$",
        f"{allow}{clock} set-timezone *, {display} a\\,b\\:c\\=d",
        f"{allow}ARX_LONG",
    ]
    lines = [
        f"    (root) NOPASSWD: {display} ^/dev/usb/hiddev[0-9]+$, {display} ^/dev/usb/hiddev[0-9]+ "
        f"[+-]?[0-9]{{1,5}}$, {display} --detect /dev/usb/hiddev*",
        f"    (root) !{display} *..*",
        f"    (ALL) NOPASSWD: {dns} ^(DHCP|Custom [0-9., ]+|[a-z]{{2,3}}(\\.UTF-8)?)$",
        f"    (root) NOPASSWD: {clock} set-timezone *, {display} a\\,b\\:c\\=d",
        "    (root) NOPASSWD: " + ", ".join(options),
    ]
    policy = Path("/etc/sudoers.d/30-arx-root-test")

    def write(some):
        policy.write_text("\n".join(some) + "\n")
        policy.chmod(0o440)
        run("visudo", "-c", "-q")

    write(rules)
    for argv in (["sudo", "-l", "-U", LOGIN], as_owner("-l")):
        out = run(*argv).split("\n")
        check([line for line in out if line in lines] == lines, "how sudo prints the rules", "\n".join(out))
    files = [{"name": str(name), "path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
             for name, path in ((display, share / "display"), (dns, share / "dns"),
                                (share / "net.sh", share / "net.sh"), (clock, clock))]
    refuses(Grant(work, "unknown"), "rules the plan does not name", "baseline_passwordless_route")
    grant = Grant(work, "known", known_sudo_rules={"lines": lines, "files": files})
    out = grant.check()
    for line in ("sudo_rules", *(f"known_file:{entry['name']}" for entry in files)):
        check(f"pass {line}\n" in out, line, out)

    def both_refuse(name, why, shown=None):
        out = grant.check(code=1)
        check(f"refuse {shown or why}\n" in out, f"--check: {name}", out)
        refuses(grant, name, why)
        check(not RUNNER.parent.exists() and not SUDOERS.exists(), f"{name}: something is left")

    # What the login may not read stays open in its --check. Root checks it or refuses, also a
    # root that may not read everything, as on some network file systems.
    weak = ("setpriv", "--bounding-set=-dac_override,-dac_read_search",
            "--inh-caps=-dac_override,-dac_read_search", "bash", grant.install_card)
    mine = f"known_file:{display}"
    for path, mode, items in ((share / "display", 0o755, (mine,)), (share, 0o755, (mine, f"known_file:{dns}")),
                              (SUDOERS.parent, 0o750, (f"absent:{SUDOERS}", f"absent:{STAGE}"))):
        path.chmod(0)
        out = grant.check()
        weak_out = run(*weak, code=70)
        path.chmod(mode)
        for item in items:
            check(f"unknown {item} (root only)\n" in out, f"--check, {path} closed", out)
            check(f"refuse {item}\n" in weak_out, f"root, {path} closed", weak_out)
        check("(root only)" not in weak_out and not RUNNER.parent.exists() and not SUDOERS.exists(),
              f"root left something open, {path} closed", weak_out)

    for name, some in (("the denied command is gone", rules[:2] + rules[3:]),
                       ("the denied command comes first", [rules[0], rules[2], rules[1], *rules[3:]]),
                       ("a rule more", [*rules, allow + "/usr/bin/id"]), ("a rule less", rules[:-1]),
                       ("a rule changed", [*rules[:-2], rules[-2].replace("a\\,b", "a\\,c"), rules[-1]])):
        write(some)
        both_refuse(name, "baseline_passwordless_route", "sudo_rules")
    write(rules)
    owner = pwd.getpwnam(LOGIN).pw_uid
    script, text = share / "display", (share / "display").read_text()
    (share / "copy").write_text(text), (share / "copy").chmod(0o755)

    other = share.parent / "arx-root-test-other"
    (other / "sub").mkdir(parents=True), other.chmod(0o755), (other / "sub").chmod(0o755)
    (other / "display").write_text(text), (other / "display").chmod(0o755)
    (share / "dir").symlink_to(other / "sub")

    def relink(target):
        display.unlink(), display.symlink_to(target)

    for name, entry, change, undo in (
            ("an updated script", display, lambda: script.write_text(text + "\n"), lambda: script.write_text(text)),
            ("a script others may write", display, lambda: script.chmod(0o775), lambda: script.chmod(0o755)),
            ("a sourced file of the login", share / "net.sh", lambda: os.chown(share / "net.sh", owner, 0),
             lambda: os.chown(share / "net.sh", 0, 0)),
            ("a directory of the login", display, lambda: os.chown(share, owner, 0), lambda: os.chown(share, 0, 0)),
            ("a directory others may write", display, lambda: bin_dir.chmod(0o777), lambda: bin_dir.chmod(0o755)),
            ("the same text at another path", display, lambda: relink(share / "copy"),
             lambda: relink("../lib/arx-root-test/display")),
            ("a way back out of a linked directory", display, lambda: relink(f"{share}/dir/../display"),
             lambda: relink("../lib/arx-root-test/display")),
            ("a link to nothing", display, lambda: relink(share / "none"),
             lambda: relink("../lib/arx-root-test/display")),
            ("a link to itself", display, lambda: relink(display), lambda: relink("../lib/arx-root-test/display"))):
        change()
        both_refuse(name, f"known_file:{entry}")
        undo()
    grant.install()
    grant.issue("S6-05")
    verb("next")
    verb("revoke")
    grant.gone("the grant beside known rules")
    policy.unlink()
    print("pass grant: known passwordless rules, as sudo prints them, are accepted word for word; any "
          "other rule, order, script, owner or link refuses, in --check and in the install")


def abandon(work, name):
    """A grant whose `next` was killed while its card runs, and whose record is damaged, so
    nobody can tell whether a card runs. systemd now waits to start the timer's service again."""
    grant = Grant(work, name, first=SLOW)
    grant.install()
    grant.issue("S6-05")
    STARTED.unlink(missing_ok=True), ENDED.unlink(missing_ok=True)
    card = subprocess.Popen(as_owner("--", str(RUNNER), "next"), stdout=subprocess.DEVNULL)
    until(STARTED.exists, "card")
    run("systemd-run", "--wait", "--quiet", "/usr/bin/true")  # pulls in local-fs.target
    check(SUDOERS.exists() and RUNNER.exists(), "the boot cleanup ran without a reboot")
    run("pkill", "-KILL", "-u", "root", "-f", "/proc/self/fd/[0-9]+ next$")
    check(card.wait(60) != 0, "next was killed")
    record = (STATE / "state.json").read_bytes()
    (STATE / "state.json").write_bytes(b"{")
    verb("revoke", code=runner.EXIT_REVOKE_INCOMPLETE)
    units = [Path("/run/systemd/system") / runner.TIMER_SERVICE,
             Path("/etc/systemd/system") / runner.BOOT_UNIT]
    check(not SUDOERS.exists() and all(p.exists() for p in (RUNNER, *units)), "only the grant goes")
    check('"unsettled":"no_readable_record"' in audit() and not ENDED.exists(), "record", audit())
    refuses(Grant(work, name + "-next"), "an install while a card may run", f"absent:{RUNNER.parent}")
    until(waiting, "a second try by systemd")
    return grant, record


def waiting():
    return run("systemctl", "show", "-P", "SubState", runner.TIMER_SERVICE).strip() == "auto-restart"


def timer_start():
    """When the timer became active, 0 if it is not."""
    if run("systemctl", "is-active", runner.TIMER_UNIT, code=None).strip() != "active":
        return "0"
    return run("systemctl", "show", "-P", "ActiveEnterTimestampMonotonic", runner.TIMER_UNIT).strip()


def test_grant(work):
    # What the target system has and this runner lacks: merged /usr/sbin and plain modes.
    for tool in ("visudo", "runuser"):
        if not os.path.exists(f"/usr/bin/{tool}"):
            os.symlink(f"/usr/sbin/{tool}", f"/usr/bin/{tool}")
    Path("/usr/local/libexec").mkdir(exist_ok=True)
    for path in ("/", "/home", "/usr", "/usr/local", "/usr/local/libexec", "/var", "/var/lib",
                 "/var/log"):
        os.chown(path, 0, 0)
        os.chmod(path, 0o755)
    for path in Path("/etc/sudoers.d").iterdir():  # `visudo -c` wants 0440
        path.chmod(0o440)
    run("visudo", "-c")
    run("useradd", "--create-home", "--shell", "/usr/bin/bash", LOGIN)
    # An administrator, as on the target: Path A itself is sudo with a password.
    general = Path("/etc/sudoers.d/10-arx-root-test")
    general.write_text(f"{LOGIN} ALL=(ALL:ALL) ALL\n")
    general.chmod(0o440)
    test_find_card(work)

    grant = Grant(work, "whole")
    check("unknown sudo_rules (root only)" in grant.check(), "a login without passwordless rules")
    grant.install()
    for number, card in enumerate(grant.cards, 1):
        grant.issue(card)
        out = verb("next")
        check(f"\nrun {card}\n" in out and f"session2-output-end card={card} " in out, card, out)
        check(SUDOERS.exists() == (number < len(grant.cards)), f"drop-in after {card}")
    check(state()["revoked_event"] == "complete", "the last event", audit())
    grant.gone("whole grant")
    print("pass grant: installed, four cards run through sudo, grant removed after the last")

    grant = Grant(work, "refused")
    grant.install()
    verb("next", code=runner.EXIT_REFUSED)  # no card was issued
    grant.gone("refused card")
    print("pass grant: a missing issued card removes the grant")

    # What else the login may do. The first is the one passwordless rule the target may have.
    status = f"(root:root) CWD=/ NOPASSWD: NOSETENV: sha256:{'d4' * 32} {render.ARXD_STATUS_COMMAND}"
    more = Path("/etc/sudoers.d/20-arx-root-test")
    grant = Grant(work, "rules")
    for rule in (f"{LOGIN} ALL=(root) NOPASSWD: /usr/bin/id",
                 f"{LOGIN} ALL={status.replace('sha256', '/usr/bin/id, sha256')}",
                 "Defaults!/usr/bin/id !authenticate", "Defaults>root !authenticate"):
        more.write_text(f"{rule}\n")
        more.chmod(0o440)
        refuses(grant, rule, "baseline_passwordless_route")
        check(not RUNNER.parent.exists() and not SUDOERS.exists(), "a refused install left something")
    more.unlink()
    late = general.rename("/etc/sudoers.d/zz-arx-root-test")  # after the drop-in, and the last rule wins
    out = refuses(grant, "a later rule", "overridden:next")
    check("pass passwordless_routes=only_session2_added" in out, "routes", out)
    until(lambda: not RUNNER.parent.exists(), "cleanup by the timer's service")
    grant.gone("overridden grant")
    late.rename(general)
    more.write_text(f"{LOGIN} ALL={status}\n")  # stays for the scenarios below
    more.chmod(0o440)
    print("pass grant: another passwordless rule, a default that lifts the password for a command or "
          "a target user, and a later password rule refuse the install")

    test_known_rules(work)

    grant = Grant(work, "pipes")
    grant.install()
    grant.issue("S6-05")
    reader, writer = full_pipe()
    verb_args = dict(stdout=writer, stderr=writer)
    proc = subprocess.Popen(as_owner("--", str(RUNNER), "next"), **verb_args)
    check(proc.wait(60) == 0 and state()["next_index"] == 1, "next with a full pipe", audit())
    begun = time.monotonic()
    proc = subprocess.Popen(as_owner("--", str(RUNNER), "revoke"), **verb_args)
    until(lambda: not SUDOERS.exists(), "removal with a full pipe", 5, 0.01)
    removed = time.monotonic() - begun
    check(proc.wait(60) == 0, "revoke with a full pipe", audit())
    os.close(reader), os.close(writer)
    grant.gone("full pipe")
    print(f"pass grant: unread full pipe, card done; revoke removed the grant in {removed:.1f} s "
          f"and ended in {time.monotonic() - begun:.1f} s")

    grant = Grant(work, "race", first=SLOW)
    grant.issue("S6-05")
    log = open(work / "install.log", "w+")
    install = subprocess.Popen(["bash", grant.install_card], stdout=log, stderr=log)
    until(lambda: SUDOERS.exists() and not STAGE.exists(), "publication", 60, 0.001)
    install.send_signal(signal.SIGSTOP)
    card = subprocess.Popen(as_owner("--", str(RUNNER), "next"), stdout=subprocess.DEVNULL)
    until(STARTED.exists, "card")
    install.send_signal(signal.SIGTERM)
    install.send_signal(signal.SIGCONT)
    check(install.wait(60) != 0, "the install was interrupted")
    check(not SUDOERS.exists() and not ENDED.exists(), "the grant went while the card ran")
    check((STATE / "expired").is_file() and state()["in_flight"]["card_id"] == "S6-05",
          "marker and record while the card runs", audit())
    log.seek(0)
    text = log.read()
    check("session2_grant=install_interrupted_after_publish" in text, "install output", text)
    check(card.wait(60) == runner.EXIT_EXPIRED, "next, whose grant went meanwhile", audit())
    until(lambda: not RUNNER.parent.exists(), "cleanup by the timer's service")
    check(ENDED.exists() and '"S6-05"' in audit(), "the card ran to its end", audit())
    check(any((STATE / "output").iterdir()), "card log")
    grant.gone("race")
    print("pass grant: install killed after publication with a card running: grant gone at once, "
          "card finished, evidence kept")

    grant, record = abandon(work, "abandoned")
    (STATE / "state.json").write_bytes(record)
    until(lambda: not RUNNER.parent.exists(), "cleanup by the second try", 120)
    check(ENDED.exists() and '"event":"aborted_mid_card"' in audit(), "the card was settled", audit())
    grant.gone("abandoned card")
    print("pass grant: next killed and its record unreadable: grant gone, the rest kept until the "
          "timer's service could settle the card")

    grant = Grant(work, "fallback")
    grant.install()
    out = run("bash", str(grant.out / "S6-session2-grant-revoke.sh"))
    check(out.rstrip().endswith("session2_grant=revoked"), "fallback card", out)
    grant.gone("fallback card")
    print("pass grant: the fallback revoke card")

    # systemd forgets a waiting try when the fallback card has removed the unit and reloads. The
    # try lives on only if that reload fails, and the timer only if its stop fails too, so this
    # fallback card has neither.
    grant, record = abandon(work, "waiting")
    second_try = time.monotonic() + 60  # RestartSec
    until(ENDED.exists, "end of the card")
    (STATE / "state.json").write_text(json.dumps(dict(json.loads(record), in_flight=None),
                                                 separators=(",", ":")))
    text = (grant.out / "S6-session2-grant-revoke.sh").read_text()
    for line in ("  step systemctl daemon-reload\n",
                 f"  systemctl stop -- {runner.TIMER_UNIT} >/dev/null 2>&1 || true\n"):
        check(text.count(line) == 1, "a line of the fallback card", line)
        text = text.replace(line, "")
    out = run("bash", "-s", input=text)
    check(out.rstrip().endswith("session2_grant=revoked"), "fallback card without a reload", out)
    check(not RUNNER.parent.exists() and not SUDOERS.exists(), "it left something", out)
    check(waiting(), "systemd no longer waits: this proves nothing about the next grant")
    old_timer = timer_start()
    check(old_timer != "0", "the old timer is gone: this proves nothing about the next grant")
    (STATE / "state.json").write_bytes(b"{")  # and the record left behind is damaged
    grant = Grant(work, "after")
    grant.install()
    kept = [path.read_bytes() for path in Path(f"{STATE}-archive").glob("*/state/state.json")]
    check(b"{" in kept, "the damaged record is in the archive")
    check(timer_start() not in ("0", old_timer), "the old timer still runs for the new grant")
    time.sleep(max(0, second_try + 20 - time.monotonic()))
    check(SUDOERS.exists() and not (STATE / "expired").exists(),
          "the old service's next try ended the new grant", audit())
    grant.issue("S6-05")
    verb("next")
    verb("revoke")
    grant.gone("the grant after a damaged record")
    print("pass grant: a damaged record is archived, and neither the old timer nor the old "
          "service's pending try touches the new grant")


if __name__ == "__main__":
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.geteuid() != 0:
        sys.exit("refuse: only as root on a disposable CI runner")
    tests = {"detach": test_detach, "grant": test_grant}
    if len(sys.argv) != 2 or sys.argv[1] not in tests:
        sys.exit(f"usage: root_test.py {'|'.join(tests)}")
    os.umask(0o077)
    tests[sys.argv[1]](Path(tempfile.mkdtemp()))
