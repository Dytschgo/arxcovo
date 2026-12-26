"""Offline tests of the t3os image baker. No VM, network or t3os is needed: every host
tool that would do real work is a small fake in a temporary directory."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("bake-t3os-image.sh")
GIB = 1024 ** 3


def find_bash():
    if os.name != "nt":
        return shutil.which("bash")
    # On Windows, "bash" in PATH can be WSL's, which has other paths. Take Git's.
    git = shutil.which("git")
    for parent in Path(git).resolve().parents if git else ():
        bash = parent / "usr" / "bin" / "bash.exe"
        if bash.is_file():
            return str(bash)
    return None


BASH = find_bash()


def posix(path):
    """The name that bash has for a path."""
    path = str(path)
    if os.name == "nt":
        path = "/" + path[0].lower() + path[2:].replace("\\", "/")
    return path


FAKES = {
    "uname": 'case $1 in -s) echo "${FAKE_OS:-Linux}" ;; -m) echo x86_64 ;; esac',
    "id": 'echo "${FAKE_UID:-1000}"',
    "df": 'printf "head\\nfake 1 1 %s 1%% /\\n" "${FAKE_FREE_KIB:-99999999}"',
    "sleep": 'exec "$(type -ap sleep | sed -n 2p)" 0.05',
    "xorriso": "exit 0",
    "curl": "exit 1",
    "python3": "exit 1",
    "sha256sum": f'exec "{posix(sys.executable)}" -I -c '
                 '"import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest(), \' -\')"',
    "ssh-keygen": """
while (($#)); do [[ $1 != -f ]] || file=$2; shift; done
echo private >"$file"; echo "ssh-ed25519 THROWAWAY arxcovo-bake" >"$file.pub"
""",
    "qemu-system-x86_64": """
if [[ $* == *"-machine none,accel=kvm"* ]]; then read -r line; [[ $line == quit && -z ${FAKE_NO_KVM:-} ]]; exit; fi
printf '%s\\n' "$@" >"$FAKE_LOG/qemu.args"
[[ -z ${FAKE_VM_DIES:-} ]] || { echo "no such device" >&2; exit 1; }
until [[ -e $FAKE_LOG/poweroff ]]; do sleep 1; done
""",
    "qemu-img": """
printf '%s\\n' "$*" >>"$FAKE_LOG/qemu-img.args"
case $1 in
  create) echo raw >"$5"; echo "${6%G}" >"$FAKE_LOG/gib" ;;
  convert)
    size=$(printf %016x $(($(cat "$FAKE_LOG/gib") * 1073741824)))
    hex=514649fb00000003${FAKE_BACKING:-0000000000000000}0000000000000010$size
    while ((${#hex} < 208)); do hex+=00; done
    printf "$(sed 's/../\\\\x&/g' <<<"$hex")" >"${!#}" ;;
esac
""",
    "ssh": """
printf '%s\\n' "$*" >>"$FAKE_LOG/ssh.args"
[[ $1 == -F ]] && cp "$2" "$FAKE_LOG/ssh_config"
case "$*" in
  *"show -p ConditionResult"*)
    # Not up, then in first boot, then restarted.
    echo x >>"$FAKE_LOG/polls"
    case $(wc -l <"$FAKE_LOG/polls" | tr -d ' ') in 1) exit 255 ;; 2) echo yes ;; *) printf 'no\\ndone\\n' ;; esac ;;
  *"/etc/issue"*) echo "installing packages" ;;
  *"sudo -n bash -s"*)
    cat >"$FAKE_LOG/seal.sh"
    [[ -z ${FAKE_SEAL_FAILS:-} ]] || { echo "seal: packages are not fully installed"; exit 1; }
    echo "seal: done"; : >"$FAKE_LOG/poweroff"; exit 255 ;;
esac
""",
}

BUILD = """#!/usr/bin/env bash
set -euo pipefail
mkdir "$T3OS_HOME"
echo "ssh-ed25519 HOSTKEY t3os box" >"$T3OS_HOME/ssh_host_ed25519_key.pub"
cp "$SSH_KEYS_FILE" "$(dirname "$0")/keys-seen"
env >"$(dirname "$0")/env-seen"
echo iso >"$OUT_ISO"
"""


@unittest.skipUnless(BASH, "bash is not installed")
class Bake(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        for name in ("bin", "log", "work", "out", "t3os/stick"):
            (self.root / name).mkdir(parents=True)
        for name, body in FAKES.items():
            self.write(f"bin/{name}", f"#!/usr/bin/env bash\n{body}\n").chmod(0o755)
        self.write("t3os/VERSION", "version=9.9.9\nstage=alpha\n")
        self.write("t3os/stick/build.sh", BUILD)
        self.write("code.fd", "code")
        self.write("vars.fd", "vars")
        self.output = self.root / "out" / "t3os.qcow2"

    def write(self, name, text):
        path = self.root / name
        path.write_text(text, encoding="utf-8", newline="\n")
        return path

    def log(self, name):
        return (self.root / "log" / name).read_text(encoding="utf-8")

    def run_script(self, *args, **env):
        # A login's own settings and secrets, which must not reach the image.
        env = {**os.environ, "FAKE_LOG": posix(self.root / "log"), "WIFI_PASS": "host-secret",
               "TS_AUTHKEY": "host-secret", "GITHUB_USER": "host-secret", **env}
        env.pop("TMPDIR", None)
        # Inside bash, because on Windows it rewrites PATH when it starts.
        return subprocess.run(
            [BASH, "-c", 'PATH="$1:/usr/bin:/bin:$PATH"; shift; exec bash "$@"', "bash",
             posix(self.root / "bin"), posix(SCRIPT), *args],
            env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", timeout=120)

    def bake(self, *extra, options=None, **env):
        options = {"--t3os-dir": posix(self.root / "t3os"), "--output": posix(self.output),
                   "--work-dir": posix(self.root / "work"), "--firmware-code": posix(self.root / "code.fd"),
                   "--firmware-vars": posix(self.root / "vars.fd"), **(options or {})}
        args = [item for key, value in options.items() if value is not None for item in (key, value)]
        return self.run_script(*args, *extra, **env)

    def assert_refused(self, result, message, code=2):
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertIn(message, result.stderr)
        # Refused before any work.
        self.assertEqual(list((self.root / "work").iterdir()), [])
        self.assertFalse((self.root / "log" / "qemu.args").exists())


class Arguments(Bake):
    def test_syntax(self):
        subprocess.run([BASH, "-n", posix(SCRIPT)], check=True)

    def test_required_options(self):
        for option in ("--t3os-dir", "--output", "--work-dir"):
            self.assert_refused(self.bake(options={option: None}), f"{option} is required")

    def test_unknown_option_and_missing_value(self):
        self.assert_refused(self.bake("--disk"), "unknown option --disk")
        self.assert_refused(self.bake("--disk-gib"), "--disk-gib needs a value")

    def test_number_bounds(self):
        # t3os's installer refuses a disk of less than 30 GB, which is 27.94 GiB.
        for option, bad in {"--disk-gib": ("27", "101", "040", "40G", "-1", "4x$(id)"),
                            "--vcpus": ("1", "17"), "--memory-mib": ("4095", "32769"),
                            "--ssh-port": ("22", "65536")}.items():
            for value in bad:
                with self.subTest(option=option, value=value):
                    self.assert_refused(self.bake(options={option: value}), f"{option} must be ")

    def test_unsafe_paths(self):
        for option in ("--t3os-dir", "--output", "--work-dir"):
            bad_paths = ["relative/x", posix(self.root) + "/out/../x", posix(self.root) + "/a,readonly=off",
                         posix(self.root) + "/a b"]
            if os.name != "nt":  # Git's bash splits an argument from Windows there
                bad_paths.append(posix(self.root) + "/a\nb")
            for bad in bad_paths:
                with self.subTest(option=option, value=bad):
                    self.assert_refused(self.bake(options={option: bad}), f"{option} must be an absolute path")
        self.assert_refused(self.bake(options={"--output": posix(self.root) + "/none/x.qcow2"}), "there is no directory")
        self.assert_refused(self.bake(options={"--output": posix(self.root / "out") + "/"}), "must name a file")
        self.assert_refused(self.bake(options={"--t3os-dir": posix(self.root / "out")}), "is not t3os")

    def test_existing_output(self):
        self.output.write_text("precious")
        self.assert_refused(self.bake(), "Use --force")
        self.assertEqual(self.output.read_text(), "precious")
        self.output.unlink()
        self.output.mkdir()
        self.assert_refused(self.bake("--force"), "not a regular file")

    @unittest.skipIf(os.name == "nt", "links need a privilege on Windows")
    def test_linked_output(self):
        self.output.symlink_to(self.root / "code.fd")
        self.assert_refused(self.bake("--force"), "not a regular file")
        self.assertEqual((self.root / "code.fd").read_text(), "code")

    def test_host(self):
        self.assert_refused(self.bake(FAKE_UID="0"), "do not run this as root", 1)
        self.assert_refused(self.bake(FAKE_OS="Darwin"), "needs Linux", 1)
        self.assert_refused(self.bake(FAKE_NO_KVM="1"), "cannot use KVM", 1)
        self.assert_refused(self.bake(FAKE_FREE_KIB="36700159"), "less than 35 GiB free", 1)
        self.assert_refused(self.bake(options={"--firmware-vars": posix(self.root / "none")}), "no OVMF firmware", 1)


class SealScript(Bake):
    def seal(self, **env):
        result = self.run_script("--print-seal-script", **env)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_is_valid_and_independent_of_the_host(self):
        script = self.seal()
        subprocess.run([BASH, "-n"], input=script.encode(), check=True)
        self.assertEqual(script, self.seal(T3OS_USER="host-secret", HOME="/home/host-secret", FAKE_UID="0"))
        self.assertNotIn("host-secret", script)

    def test_units(self):
        script = self.seal()
        disabled = re.search(r"for unit in (net-watchdog.*?); do", script, re.S)[1].replace("\\\n", " ").split()
        self.assertEqual(disabled, [
            "net-watchdog.timer", "net-watchdog.service", "hw-watchdog-load.service", "t3os-wifi.service",
            "t3os-tailscale.service", "tailscaled.service", "avahi-daemon.service", "avahi-daemon.socket",
            "chrony-wait.service", "ssh.service", "ssh.socket"])
        # This loop is the only thing that disables, and nothing masks or purges.
        self.assertEqual(re.findall(r"systemctl (?:disable|mask).*", script), ['systemctl disable "$unit"'])
        self.assertNotRegex(script, r"apt-get.*(remove|purge)")
        self.assertNotRegex(script, r"docker|t3os-spaced|t3os-display")

    def test_order(self):
        script = self.seal()
        steps = [
            "/var/lib/t3os/done",
            "t3os: ready: ",
            "EFI/BOOT/BOOTX64.EFI",
            "systemctl disable",
            "/.t3/userdata/secrets",
            "/etc/ssh/ssh_host_*",
            "mount --bind / /run/arx-root",
            "/.ssh/authorized_keys",
            ".bash_history",
            "umount /run/arx-root",
            "cloud-init clean --logs --seed",
            "rm -f /etc/cloud/cloud-init.disabled",
            "datasource_list: [NoCloud, None]",
            ": >/etc/machine-id",
            "apt-get clean",
            "fstrim -av || true",
            'echo "seal: done"',
            "systemctl poweroff",
        ]
        at = [script.find(step) for step in steps]
        self.assertNotIn(-1, at)
        self.assertEqual(at, sorted(at))


class EndToEnd(Bake):
    def test_bake(self):
        self.output.write_text("old")
        result = self.bake("--force", options={"--disk-gib": "50"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

        # What it prints is what it wrote, and fits arxd's configuration.
        image = self.output.read_bytes()
        digest = hashlib.sha256(image).hexdigest()
        self.assertEqual(int.from_bytes(image[24:32], "big"), 50 * GIB)
        self.assertIn(f"sha256:       {digest}\n", result.stdout)
        self.assertIn(f"virtual size: {50 * GIB} bytes", result.stdout)
        self.assertIn(f"file size:    {len(image)} bytes", result.stdout)
        snippet = re.search(r'^  "images".*?^  }$', result.stdout, re.S | re.M)[0]
        self.assertEqual(json.loads("{" + snippet + "}"),
                         {"images": {"t3os": {"path": posix(self.output), "sha256": digest}}})
        self.assertIn('"image": "t3os", "disk_gib": 50', result.stdout)
        self.assertIn("installing packages", result.stdout)

        # Nothing is left, neither beside the image nor in the work directory.
        self.assertEqual(list((self.root / "work").iterdir()), [])
        self.assertEqual([path.name for path in self.output.parent.iterdir()], ["t3os.qcow2"])

        # The seal that ran is the one that --print-seal-script shows.
        self.assertEqual(self.log("seal.sh"), self.run_script("--print-seal-script").stdout)

    def test_build_environment(self):
        self.assertEqual(self.bake().returncode, 0)
        seen = (self.root / "t3os/stick/env-seen").read_text(encoding="utf-8")
        self.assertNotIn("host-secret", seen)
        settings = dict(line.split("=", 1) for line in seen.splitlines() if "=" in line)
        # Bash and MSYS add some of their own.
        own = {"PWD", "SHLVL", "_", "SYSTEMROOT", "WINDIR", "TERM", "MSYSTEM", "TMP", "TEMP", "OLDPWD",
               "__CF_USER_TEXT_ENCODING"}
        self.assertEqual({key for key in settings if key not in own}, {
            "PATH", "HOME", "T3OS_HOME", "SSH_KEYS_FILE", "T3OS_USER", "T3OS_HOSTNAME", "T3OS_TIMEZONE",
            "T3CODE_CHANNEL", "T3OS_INSTALL_PING", "DO_NOT_TRACK", "OUT_ISO", "EXTRA_CMDLINE"})
        self.assertEqual((settings["T3OS_INSTALL_PING"], settings["T3OS_TIMEZONE"]), ("0", "UTC"))
        for key in ("HOME", "T3OS_HOME", "SSH_KEYS_FILE", "OUT_ISO"):
            self.assertIn("/work/bake-t3os.", settings[key])
        self.assertEqual((self.root / "t3os/stick/keys-seen").read_text(), "ssh-ed25519 THROWAWAY arxcovo-bake\n")

    def test_vm(self):
        self.assertEqual(self.bake(options={"--vcpus": "3", "--memory-mib": "8192", "--ssh-port": "40000"}).returncode, 0)
        args = self.log("qemu.args").splitlines()
        self.assertEqual((args[args.index("-smp") + 1], args[args.index("-m") + 1]), ("3", "8192M"))
        # Only this host can reach the VM, and only over the one port.
        self.assertEqual([arg for arg in args if "hostfwd" in arg], ["user,id=lan,hostfwd=tcp:127.0.0.1:40000-:22"])
        # The disk is the same device as under arxd.
        self.assertIn("virtio-blk-pci,drive=disk,bootindex=1", args)
        config = self.log("ssh_config")
        for line in ("Port 40000", "StrictHostKeyChecking yes", "IdentitiesOnly yes", "IdentityAgent none"):
            self.assertIn(f"  {line}\n", config)
        self.assertRegex(self.log("qemu-img.args"), r"(?m)^convert -f qcow2 -O qcow2 -c -o compat=1\.1 \S+/disk\.qcow2 ")

    def assert_failed(self, result, message):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(message, result.stderr)
        self.assertEqual(self.output.read_text(), "old")
        self.assertEqual([path.name for path in self.output.parent.iterdir()], ["t3os.qcow2"])
        # Only the logs stay: no key, installer or disk.
        [run] = (self.root / "work").iterdir()
        self.assertEqual([path.name for path in run.iterdir()], ["logs"])

    def test_failures_keep_the_old_image(self):
        for env, message in (({"FAKE_VM_DIES": "1"}, "the VM stopped: no such device"),
                             ({"FAKE_SEAL_FAILS": "1"}, "sealing failed: seal: packages are not fully installed"),
                             ({"FAKE_BACKING": "0000000000000068"}, "did not write a plain qcow2 image")):
            with self.subTest(message=message):
                self.output.write_text("old")
                for name in ("work", "log"):
                    shutil.rmtree(self.root / name)
                    (self.root / name).mkdir()
                self.assert_failed(self.bake("--force", **env), message)


if __name__ == "__main__":
    unittest.main()
