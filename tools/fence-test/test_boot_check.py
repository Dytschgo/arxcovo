"""Offline tests of the guest boot check. QEMU is a small Python program that speaks QMP; no download, no guest, no network."""
import contextlib, io, os, re, shutil, subprocess, sys, tempfile, time, unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import boot_check as B
import fence
import fencelib as F
import filter_readback as R
import pktmon_probe as P
import test_fence as T
import test_filter_readback as TR
import test_pktmon_probe as TP

ENV = {**{k: v for k, v in T.Guards.ENV.items() if k not in B.THEIRS}, 'ARXCOVO_BOOT_CHECK': 'reviewed-boot-v1', 'BOOT_CHECK_SHA': 'a' * 40,
       'GITHUB_RUN_ATTEMPT': '1', 'GITHUB_WORKFLOW_REF': 'Dytschgo/arxcovo/.github/workflows/guest-boot-check.yml@refs/heads/main'}
WORKFLOW = TP.WORKFLOWS / 'guest-boot-check.yml'
# Speaks QMP as QEMU does with -S and -no-shutdown. argv: what to do, the serial file.
QEMU = r'''
import json, sys, time
mode, serial = sys.argv[1:]
short = .15 if mode in ('normal', 'has a network') else .02  # .15: several polls apart, so each marker gets its own time
def send(m): sys.stdout.write(json.dumps(m) + '\n'); sys.stdout.flush()
def off(why): send({'event': 'SHUTDOWN', 'data': {'guest': True, 'reason': why}})
sys.stderr.write('private-host-name says hello\n'); sys.stderr.flush()
if mode == 'exits at once': sys.exit(3)
if mode == 'mute': time.sleep(60)
send({'QMP': {'version': {}}})
for line in sys.stdin:
    cmd, back = json.loads(line)['execute'], {}
    if cmd == 'query-version': back = {'qemu': {'major': 11, 'minor': 1, 'micro': 3 if mode != 'another version' else 2}}
    if cmd == 'query-status': back = {'status': 'prelaunch' if mode != 'runs already' else 'running'}
    if cmd == 'quit' and mode == 'will not quit': time.sleep(60)
    send({'return': back})
    if cmd == 'quit': sys.exit(1 if mode == 'exit code 1' else 0)
    if cmd != 'cont': continue
    if mode == 'exits in the guest': sys.exit(3)
    if mode == 'no output': off('guest-reset'); continue
    with open(serial, 'ab', 0) as f:
        for m in ('applets', 'drivers', 'network', 'end'):
            if m == 'network' and mode != 'has a network' or m == 'end' and mode == 'no end marker': continue
            if m == 'end' and mode == 'hangs': time.sleep(60)
            time.sleep(short)
            f.write(b'private-host-name\r\nARX-DONE\r\n' if m == 'end' else b'ARX-STAGE-%s\r\n' % m.encode())
    time.sleep(short)
    off('guest-shutdown')
'''


def never(name):
    def call(*a, **k):
        raise AssertionError('reached ' + name)
    return call


class Stand:
    """Runs boot_check.main with the stand-in QEMU as a real child process, and everything it must not reach forbidden."""
    FORBIDDEN = ('Resolver', 'Capture', 'ask', 'heard', 'lookup', 'patient', 'resolver_answers', 'dns_servers', 'ifaces', 'set_dns', 'restore', 'pktmon',
                 'pktmon_ok', 'preflight', 'run', 'boot', 'drive', 'guest', 'nic', 'cleanup', 'experiment', 'main', 'resolver_adapter', 'tcp_exchange',
                 'write_verdict', 'publish', 'modules')

    def __init__(self, mode, stop=lambda: '0\n', slow=False, **patches):
        self.slow, self.mode, self.stop, self.patches, self.launched, self.shell = slow, mode, stop, patches, [], []

    def install(self, folder, setup):
        for name in ('one', 'two'):
            fence.download('sha', name, 'url')
        time.sleep(.1 if self.slow else 0)
        (folder / 'q').mkdir()
        (folder / 'q' / 'file').write_bytes(b'x')
        return {'exe': str(folder / 'q/qemu.exe'), 'fw': 'fw', 'slirp': 's', 'kernel': 'k', 'busybox': b'bb', 'modules': {k: b'ko' for k in F.MODULES}}

    def popen(self, argv, **kw):
        serial = next(a for a in argv if a.startswith('file:'))[5:]
        self.launched.append(SimpleNamespace(argv=argv, initrd=Path(argv[argv.index('-initrd') + 1]).read_bytes(),
                                             p=self.real([sys.executable, '-I', '-S', '-c', QEMU, self.mode, serial], **kw)))
        return self.launched[-1].p

    def ps(self, cmd):
        self.shell.append(cmd)
        return self.stop()

    def go(self, tmp, argv=('boot',), env=ENV):
        self.real, out = subprocess.Popen, io.StringIO()
        fake = {'install': self.install, 'download': lambda *a: time.sleep(.2 if self.slow else 0), 'ps': self.ps, 'slirp_ok': lambda pid, ctx: True, 'zstd': lambda: __file__,
                'END': [0.0], 'RETRY_WAIT': .01, 'socket': None, 'urllib': None, 'elevated': never('elevated'), **{n: never(n) for n in self.FORBIDDEN}}
        boot = {'OWNER_DATA': str(Path(tmp) / 'none'), 'processor': lambda: 'A CPU'}
        for k, v in self.patches.items():
            (fake if hasattr(fence, k) and not hasattr(B, k) else boot)[k] = v
        with mock.patch.multiple(fence, **fake), mock.patch.multiple(B, **boot), mock.patch.object(B.shutil, 'which', lambda t: t), \
                mock.patch.object(B.threading, 'excepthook', None), mock.patch.object(subprocess, 'Popen', self.popen), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = B.main(list(argv), {'RUNNER_TEMP': str(tmp), **env, 'GITHUB_STEP_SUMMARY': str(Path(tmp) / 's.md')})
        for x in self.launched:
            for pipe in (x.p.stdin, x.p.stdout) if x.p.poll() is not None else ():
                with contextlib.suppress(OSError):
                    pipe.close()
        self.log = out.getvalue()
        return code


class StandIn(unittest.TestCase):
    def go(self, mode, ended=True, left=('arx-boot-check.done', 's.md'), **kw):
        """One check in a new folder: (exit code, log). In every case QEMU has ended, the folder is what it should be, and
        neither foreign text nor a word that could be read as the experiment's result is printed."""
        s = Stand(mode, **kw)
        with tempfile.TemporaryDirectory() as tmp:
            began = time.monotonic()
            code = s.go(tmp)
            self.assertLess(time.monotonic() - began, 30)
            self.assertEqual([x.p.poll() is not None for x in s.launched], [ended] * len(s.launched), s.log)
            self.assertEqual(sorted(os.listdir(tmp)), sorted(left), s.log)
            self.assertEqual(os.listdir(Path(tmp) / left[0]), [] if left[0].endswith('.done') else ['w'])
            summary = (Path(tmp) / 's.md').read_text()
            self.assertEqual(summary, '```text\n%s\n```\n' % '\n'.join(s.log.splitlines()[:summary.count('\n') - 2]))
            self.assertNotIn(tmp, s.log)
        self.assertNotRegex(s.log, r'(?i)\bpass|\bfail|inconclusive|verdict|leak|private|nonce')
        self.assertTrue(s.log.isascii())
        self.assertLessEqual(len(s.launched), 1)
        return code, s.log, s

    def test_a_normal_boot(self):
        code, log, s = self.go('normal', slow=True)
        self.assertEqual((code, len(s.launched)), (0, 1), log)
        for want in ('It says nothing about the DNS rule.', r'processor: A CPU; [1-9]\d* logical processors', r'download and hash of 2 files +0\.[4-6] s', r'unpack +0\.[1-3] s',
                     r'QEMU start, paused and checked +\d+\.\d s', r'first serial output +\d+\.\d s', r'marker applets +\d+\.\d s', r'marker drivers +\d+\.\d s',
                     'marker network +not there, as it must be without a network card', r'marker end +\d+\.\d s', r'power-off +\d+\.\d s', r'QEMU launch to end +\d+\.\d s',
                     r'QEMU exit code 0 \(0x00000000\); 1 lines on stderr; \d+ bytes of serial output', r'the real run has 2640 s for 21 boots\.',
                     r'that leaves 105\.\d s for each boot; this one took \d+\.\d s; to spare in all: 2\d{3} s',
                     r'no QEMU of this check is running +yes, checked', r'its files are deleted +yes, checked'):
            self.assertRegex(log, want)
        self.assertEqual(len(re.findall(' yes\n', log)), 5)
        self.assertTrue(log.endswith('RESULT the guest boots here and there is time for all boots; cleanup confirmed\n'), log)
        t = [float(x) for x in re.findall(r'(?:marker \w+|power-off) +(\d+\.\d) s', log)]
        self.assertEqual((t, len(t)), (sorted(t), 4))  # applets, drivers, end, power-off: in this order
        self.assertGreater(t[2], t[0])

    def test_a_boot_that_is_not_as_it_should_be(self):
        cases = {'no output': (r'first serial output +not reached', r'the guest powered itself off +NO', r' 0 bytes of serial'), 'no end marker': (r'marker end +not reached',),
                 'exits at once': (r'QEMU start, paused and checked +not reached', r'exit code 3 \(0x00000003\)', 'stopped waiting for QEMU: QEMU exited'),
                 'exits in the guest': (r'QEMU start, paused and checked +\d', r'power-off +not reached', r'exit code 3 ', 'QEMU exited'),
                 'another version': (r'QEMU is 11\.1\.3 +NO',), 'runs already': (r'it waits before the guest starts +NO',), 'exit code 1': ('exit code 1 ',),
                 'has a network': (r'marker network +\d',)}
        for mode, wants in cases.items():
            with self.subTest(mode):
                code, log, s = self.go(mode)
                self.assertEqual((code, len(s.launched)), (1, 1), log)
                for want in (*wants, 'no time estimate: this boot was not a complete one', 'RESULT NOT as needed, see above; cleanup confirmed\n'):
                    self.assertRegex(log, want)
                self.assertNotIn('to spare', log)
        code, log, _ = self.go('normal', slirp_ok=lambda pid, ctx: False)
        self.assertEqual((code, len(re.findall(r'libslirp file is (?:still )?loaded +NO', log))), (1, 2), log)

    def test_each_system_s_way_to_say_that_qemu_is_gone(self):
        """A closed input is another error on Windows than on Linux, and only Windows has exit codes this large."""
        for error in (OSError(22, TP.HOSTNAME), BrokenPipeError(32, TP.HOSTNAME)):
            class Gone(fence.Qmp):
                def cmd(self, name, **args):
                    if name == 'cont':
                        self.p.kill()
                        raise error
                    return super().cmd(name, **args)
            code, log, _ = self.go('normal', Qmp=Gone)
            self.assertEqual((code, TP.HOSTNAME in log), (1, False), log)
            self.assertIn('stopped waiting for QEMU: QEMU exited\n', log)
        for number in (0xC0000135, 0xC0000135 - (1 << 32)):  # a DLL is missing
            class Code(fence.Qmp):
                def close(self):
                    super().close()
                    return number
            code, log, _ = self.go('exits at once', Qmp=Code)
            self.assertEqual(code, 1)
            self.assertIn('exit code %d (0xC0000135);' % number, log)

    def test_a_hang_ends_at_the_limit_and_qemu_is_killed(self):
        for mode, limits, wants in (('hangs', dict(BOOT=1, RUN=3), (r'marker drivers +\d', r'marker end +not reached', r'power-off +not reached')),
                                    ('hangs', dict(RUN=2), (r'marker drivers +\d', r'power-off +not reached')),  # the whole check's limit
                                    ('mute', dict(RUN=2), (r'QEMU start, paused and checked +not reached',)), ('will not quit', dict(RUN=2), (r'power-off +\d',))):
            with self.subTest(mode, **limits):
                code, log, _ = self.go(mode, **limits)
                self.assertEqual(code, 1, log)
                for want in (*wants, 'QEMU had to be killed', 'no time estimate', 'cleanup confirmed\n'):
                    self.assertRegex(log, want)

    def test_a_real_run_without_the_time_for_all_boots_is_not_as_needed(self):
        code, log, _ = self.go('normal', RUN=30, OTHER_STEPS=200)
        self.assertEqual(code, 1, log)
        self.assertRegex(log, r'to spare in all: -\d+ s\n')
        self.assertEqual([round(x, 1) for x in B.margin(150, 40)], [98.2, 1223])  # 2640 - 150 - 30 - 40 - 21 x 17 = 2063

    def test_a_cancelled_check_still_cleans_up(self):
        def cancel(*a):
            raise KeyboardInterrupt
        for name in ('slirp_ok', 'launch_checks', 'install'):
            with self.subTest(name):
                began = time.monotonic()
                code, log, s = self.go('normal', **{name: cancel})
                self.assertEqual((code, len(s.launched)), (1, int(name != 'install')), log)
                self.assertIn('error KeyboardInterrupt\nthe check confirmed its cleanup\n', log)
                self.assertLess(time.monotonic() - began, 10)  # not the 20 s a QEMU gets to end by itself

    def test_a_refused_step_before_the_boot(self):
        def refuse(*a):
            raise F.Refused('SHA-256 mismatch for x')
        code, log, s = self.go('normal', install=refuse)
        self.assertEqual((code, s.launched), (1, []))
        self.assertIn('the check stopped early: SHA-256 mismatch for x\n', log)

    def test_the_folder_stays_until_qemu_is_proven_gone(self):
        def broken():
            raise F.Refused('PowerShell step failed')
        for stop in (lambda: '1\n', lambda: '', broken):
            code, log, s = self.go('normal', left=('arx-boot-check', 's.md'), stop=stop)
            self.assertEqual((code, len(s.shell)), (1, 2), log)
            self.assertIn('cleanup NOT CONFIRMED', log)
        code, log, _ = self.go('normal', left=('arx-boot-check', 's.md'), delete=lambda folder: False)
        self.assertRegex(log, r'is running +yes, checked\n.*deleted +NOT CONFIRMED\nRESULT .* cleanup NOT CONFIRMED\n')
        self.assertEqual(code, 1)

    def test_the_last_step_cleans_up_what_a_killed_check_left(self):
        for made, stop, code, said, left in ((('arx-boot-check/w/q', 'arx-boot-check/w/boot'), '0', 0, 'its files are deleted +yes, checked', ['arx-boot-check.done', 's.md']),
                                             (('arx-boot-check',), '0', 0, 'its files are deleted +yes, checked', ['arx-boot-check.done', 's.md']),
                                             (('arx-boot-check/w',), '1', 1, 'is running +NOT CONFIRMED', ['arx-boot-check', 's.md']),
                                             (('arx-boot-check.done',), None, 0, 'nothing left behind: the check confirmed its cleanup', ['arx-boot-check.done', 's.md']),
                                             ((), None, 2, 'nothing left behind: nothing was started', ['s.md'])):
            with self.subTest(made=made), tempfile.TemporaryDirectory() as tmp:
                for folder in made:
                    (Path(tmp) / folder).mkdir(parents=True)
                s = Stand('normal', stop=lambda: stop)
                self.assertEqual((s.go(tmp, ['leftovers']), s.launched, sorted(os.listdir(tmp))), (code, [], left), s.log)
                self.assertRegex(s.log, said)
                self.assertEqual(bool(s.shell), stop is not None)


class SameAsARealBoot(unittest.TestCase):
    def test_only_the_network_card_differs(self):
        """fence.boot builds its argv and initrd for the restricted plain boot without a guest capture; compare byte by byte."""
        s, real = Stand('normal'), []
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(s.go(tmp), 0, s.log)

        def launch(argv, err):
            real.append((argv, Path(argv[argv.index('-initrd') + 1]).read_bytes()))
            raise F.Refused('enough')
        res = SimpleNamespace(errors=0, probe=lambda lsym: (True, ['a', 'b']), join=lambda t: True)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.multiple(fence, Qmp=launch, dns_servers=lambda: [T.H], pause=lambda t: None, END=[float('inf')]):
            made = {'exe': str(Path(tmp) / 'q/qemu.exe'), 'fw': 'fw', 'kernel': 'k', 'busybox': b'bb', 'modules': {k: b'ko' for k in F.MODULES}}
            for b in F.plan_boots():
                if b['setting'] == 'S1' and b['kind'] == 'TX' and b['plan'] == 'plain':
                    fence.boot(b, {**made, 'work': Path(tmp), 'args': T.ARGS, 'ip': lambda x: T.H}, fence.new_record(b), res, F.Ledger())
        (theirs, image), ours = real[0], s.launched[0]
        self.assertEqual(theirs[-4:], ['-netdev', T.ARGS['network'], '-device', T.ARGS['nic']])
        self.assertEqual(ours.argv[-2:], ['-nic', 'none'])
        files = re.compile(r'^(file:)?.*[\\/](qemu\.exe|initrd|serial\.log)$')
        self.assertEqual([files.sub(r'\1\2', a) for a in ours.argv[:-2]], [files.sub(r'\1\2', a) for a in theirs[:-4]])
        same = ours.initrd.index(b'q/list\0') - 110  # up to the header of the list of queries, which is empty here
        self.assertGreater(same, len(F.INIT))
        self.assertEqual(ours.initrd[:same], image[:same])
        self.assertEqual(ours.initrd, F.guest_image(b'bb', made['modules'], []))

    def test_the_limits_are_the_experiment_s(self):
        text = (T.HERE / 'fence.py').read_text()
        self.assertIn("c['shutdown'] = q.wait('SHUTDOWN', %d)" % B.BOOT, text)
        self.assertEqual((T.HERE / 'boot_check.py').read_text().count("q.wait('SHUTDOWN', BOOT)"), 1)
        self.assertEqual([B.MARKERS[m] for m in F.STAGES], ['applets', 'drivers', 'network', 'end'])

    def test_the_download_timer_only_wraps(self):
        got = []

        def download(*a):
            got.append(a)
            raise F.Refused('gone')
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(fence, 'download', download):
            self.assertRaisesRegex(F.Refused, 'gone', B.install, Path(tmp))  # the real fence.install
            self.assertIs(fence.download, download)
        self.assertEqual(got, [F.parse_pins((T.HERE / 'pins.txt').read_text())[0]])

    def test_another_shape_of_the_machine_arguments_is_refused(self):
        real = F.qemu_argv
        with mock.patch.object(F, 'qemu_argv', lambda *a: real(*a) + ['-object', 'x']):
            self.assertRaises(F.Refused, B.boot_argv, {'exe': 'q', 'fw': 'f', 'kernel': 'k'}, Path('d'))

    def test_the_code_names_nothing_that_could_query_capture_or_change_dns(self):
        text = (T.HERE / 'boot_check.py').read_text()
        self.assertEqual(set(re.findall(r'\bfence\.(\w+)', text)) - {'py'}, {
            'END', 'OWNER_DATA', 'Qmp', 'RETRIES', 'RETRY_WAIT', 'RUN', 'SETTLE', 'delete', 'download', 'install', 'launch_checks', 'left', 'ps', 'slirp_ok', 'there', 'zstd',
            'boot', 'drive'})  # the last two only in comments
        self.assertNotRegex(text, r'fence\.(?:boot|drive)\(')
        self.assertEqual(set(re.findall(r'\bF\.(\w+)', text)), {'Refused', 'STAGES', 'guard', 'guest_image', 'netdev', 'plan_boots', 'qemu_argv'})
        self.assertEqual(re.findall(r'^\s*(?:import|from) (.*)', text, re.M), ['contextlib, json, os, re, shutil, stat, sys, threading, time', 'collections import ChainMap',
                                                                              'pathlib import Path', 'fence  # noqa: E402', 'fencelib as F  # noqa: E402', 'winreg'])
        self.assertEqual(len(re.findall(r'fence\.ps\(', text)), 1)
        self.assertNotRegex(B.END_QEMU, r'(?i)dns|net|route|firewall')
        self.assertNotRegex(text, r'subprocess|socket|urllib|getattr|eval\(|exec\(|__import__|\bask\b|pktmon\(')
        self.assertEqual(sorted(re.findall(r'\bprint\((.*)\)', text)), sorted([
            'line, flush=True', "'every guard and precondition passed; ' + NOTHING", "str(e) if isinstance(e, F.Refused) else 'error ' + type(e).__name__",
            'LEFT if left else CONFIRMED if confirmed else NOTHING']))

    def test_the_processor_name_is_cut_to_plain_characters(self):
        self.assertRegex(B.processor(), r'\A[A-Za-z0-9 ()@.+-]{1,80}\Z')
        if os.name == 'nt':
            self.assertNotEqual(B.processor(), 'unknown')
        with mock.patch.dict(sys.modules, winreg=None):  # as on Linux
            self.assertEqual(B.processor(), 'unknown')
        for value, want in (('AMD EPYC 7763 64-Core Processor   ', 'AMD EPYC 7763 64-Core Processor'), ('Intel(R) \u00ae\n::x::1.2|y', 'Intel(R) x 1.2 y'), (OSError(), 'unknown')):
            reg = SimpleNamespace(HKEY_LOCAL_MACHINE=0, OpenKey=lambda *a: contextlib.nullcontext(), QueryValueEx=mock.Mock(side_effect=[value if isinstance(value, OSError) else (value, 1)]))
            with mock.patch.dict(sys.modules, winreg=reg):
                self.assertEqual(B.processor(), want)


@unittest.skipUnless(os.name == 'nt', 'Windows processes')
class RealProcesses(unittest.TestCase):
    def test_only_this_check_s_own_processes_are_ended(self):
        """The real PowerShell command, on a harmless Windows program that waits for input: in the folder and next to it. The
        folder has a name of its own here, so that two runs of this test on one machine do not end each other's."""
        with tempfile.TemporaryDirectory() as tmp:
            running, name = [], 'arx-test-' + Path(tmp).name
            command = B.END_QEMU.replace('arx-boot-check', name)
            self.assertEqual(command.count(name + '\\w\\q\\*'), 2)
            try:
                for folder in (name + '/w/q/bin', name + '/w/other'):
                    (Path(tmp) / folder).mkdir(parents=True)
                    exe = shutil.copy(Path(os.environ['SystemRoot']) / 'System32/sort.exe', Path(tmp) / folder / 'waits.exe')
                    running.append(subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
                with mock.patch.object(fence, 'END', [time.monotonic() + 60]):
                    self.assertEqual([fence.ps(command).strip() for _ in range(2)], ['0', '0'])  # also with none there
                self.assertIsNotNone(running[0].wait(10))
                self.assertIsNone(running[1].poll())
            finally:
                for p in running:
                    p.kill()
                    p.communicate()


class Guards(TP.Children):
    CHECK = [str(T.HERE / 'boot_check.py'), 'guard']
    PASSED = 'every guard and precondition passed; nothing was started\n'
    MACHINE = {'owner data folder', 'powershell.exe', 'zstd'}  # what a machine that is no hosted runner may lack

    def test_the_real_entry_accepts_this_machine(self):
        (_, r), = self.children([('real', self.CHECK, self.env(ENV))])
        if TP.HOSTED:
            self.assertEqual((r.returncode, r.stdout, r.stderr), (0, self.PASSED, ''))
            return
        refused = re.fullmatch(r'refusing: precondition \((.*)\)\nnothing was started\n', r.stdout)
        self.assertTrue(r.stdout == self.PASSED or refused and set(refused[1].split(',')) <= self.MACHINE, (r.stdout, r.stderr))

    def test_each_wrong_variable_alone_is_named(self):
        named = {'GITHUB_SHA': 'BOOT_CHECK_SHA', 'GITHUB_WORKFLOW_SHA': 'BOOT_CHECK_SHA'}
        results = self.each_wrong(ENV, self.CHECK) + self.children([(k + ' set', self.CHECK, self.env(ENV, **{k: 'a' * 40})) for k in B.THEIRS])
        self.assertEqual(len(results), 2 * 16 + 4)
        for name, r in results:
            key = name.split()[0]
            with self.subTest(name):
                self.assertEqual((r.returncode, r.stderr), (2, ''))
                self.assertRegex(r.stdout, r'\Arefusing: [^\n]* \(%s\)\nnothing was started\n\Z' % named.get(key, key))

    def test_each_missing_precondition_alone_is_named(self):
        for folder in ('begun/arx-boot-check', 'done/arx-boot-check.done'):
            (Path(self.tmp) / folder).mkdir(parents=True)
        run = 'sys.exit(B.main(["guard"], B.os.environ))'
        cases = [('RUNNER_TEMP', self.CHECK, dict(RUNNER_TEMP=None)), ('RUNNER_TEMP', self.CHECK, dict(RUNNER_TEMP=os.path.join(self.tmp, 'none'))),
                 ('RUNNER_TEMP', self.CHECK, dict(RUNNER_TEMP=__file__)),
                 ('check folder', self.CHECK, dict(RUNNER_TEMP=os.path.join(self.tmp, 'begun'))), ('check folder', self.CHECK, dict(RUNNER_TEMP=os.path.join(self.tmp, 'done'))),
                 ('owner data folder', self.stub('boot_check as B', 'B.OWNER_DATA = %r; ' % self.tmp + run), {}), ('zstd', self.stub('boot_check as B', 'B.fence.zstd = lambda: "none"; ' + run), {}),
                 ('powershell.exe', self.stub('boot_check as B', 'B.shutil.which = lambda t: None; B.fence.zstd = lambda: %r; ' % __file__ + run), {})]
        for name, r in self.children([(n, args, self.env(ENV, **change)) for n, args, change in cases]):
            with self.subTest(name):
                refused = re.match(r'refusing: precondition \((.*)\)\n', r.stdout)
                self.assertTrue(refused, (r.stdout, r.stderr))
                got = set(refused[1].split(','))
                self.assertEqual(got if TP.HOSTED else got - (self.MACHINE - {name}), {name})
                self.assertEqual(r.returncode, 1 if name == 'check folder' else 2)

    def test_a_refused_or_unknown_step_starts_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            for argv in ((), ('other',), ('boot', 'boot')):
                s = Stand('normal')
                self.assertEqual((s.go(tmp, argv), s.log, s.launched, s.shell), (2, 'refusing: unknown mode\nnothing was started\n', [], []))
            self.assertEqual(os.listdir(tmp), [])
            for folder, said in (('arx-boot-check', 'a check has begun; this step did not clean up after it'), ('arx-boot-check.done', 'the check confirmed its cleanup')):
                (Path(tmp) / folder).mkdir()
                for argv in (['boot'], ['guard']):
                    s = Stand('normal')
                    self.assertEqual((s.go(tmp, argv), s.log, s.launched, s.shell), (1, 'refusing: precondition (check folder)\n%s\n' % said, [], []))
                s = Stand('normal')
                self.assertEqual((s.go(tmp, ['leftovers'], {**ENV, 'GITHUB_REF': 'x'}), s.shell), (1, []))
                self.assertEqual(os.listdir(tmp), [folder])
                (Path(tmp) / folder).rmdir()

    def test_a_temp_folder_that_is_none_means_nothing_began_on_every_system(self):
        """A path below a file does not exist for Windows and is an error for Linux; one that may not be read is no answer."""
        real, below, nothing = os.stat, os.path.join(__file__, ''), '\nnothing was started\n'
        with tempfile.TemporaryDirectory() as tmp:
            for answer in (FileNotFoundError(2, 'x'), NotADirectoryError(20, 'x')):
                def stat(p, *a, **k):
                    if str(p).startswith(below):
                        raise answer
                    return real(p, *a, **k)
                for temp in (__file__, below + 'x', os.path.join(tmp, 'none'), ''):
                    for mode in ('guard', 'boot', 'leftovers'):
                        with self.subTest(answer=type(answer).__name__, temp=temp, mode=mode), mock.patch.object(os, 'stat', stat):
                            s = Stand('normal')
                            self.assertEqual((s.go(tmp, [mode], {**ENV, 'RUNNER_TEMP': temp}), s.log), (2, 'refusing: precondition (RUNNER_TEMP)' + nothing))

            def denied(p, *a, **k):
                if str(p).startswith(tmp) and not str(p).endswith('none'):
                    raise PermissionError(13, 'x')
                return real(p, *a, **k)
            for mode in ('guard', 'boot', 'leftovers'):  # something may have begun
                s = Stand('normal')
                with mock.patch.object(os, 'stat', denied):
                    self.assertEqual((s.go(tmp, [mode]), s.log), (1, 'refusing: precondition (RUNNER_TEMP)\n%s\n' % B.LEFT))
            self.assertEqual((s.launched, s.shell, os.listdir(tmp)), ([], [], []))

    def test_the_last_step_is_not_kept_from_trying(self):
        folder = Path(self.tmp) / 'cleanup'
        (folder / 'arx-boot-check').mkdir(parents=True)
        check = 'B.OWNER_DATA = %r; B.preconditions(B.os.environ, "leftovers"); print("may try")' % os.path.join(self.tmp, 'none')
        (_, r), = self.children([('no tools', self.stub('boot_check as B', check), self.env(ENV, PATH=self.tmp, RUNNER_TEMP=str(folder)))])
        self.assertEqual((r.stdout, r.stderr), ('may try\n', ''))

    def test_no_job_satisfies_another_job_s_guard(self):
        """Real entries as child processes: this job's environment at the other three programs, theirs here, and both at once."""
        others = {'fence.py': T.Guards.MAIN, 'pktmon_probe.py': TP.Guards.ENV, 'filter_readback.py': TR.ENV}
        args = {'fence.py': [], 'pktmon_probe.py': ['guard'], 'filter_readback.py': []}
        cases = [(name + ' in this job', [str(T.HERE / name), *args[name]], self.env(ENV)) for name in others]
        cases += [('here in the job of ' + name, self.CHECK, self.env(env)) for name, env in others.items()]
        cases += [('here with both, as ' + name, self.CHECK, self.env({**ENV, **env})) for name, env in others.items()]
        cases += [('here with both, this workflow, ' + name, self.CHECK, self.env({**env, **ENV})) for name, env in others.items() if name != 'filter_readback.py']
        cases += [(name + ' with both', [str(T.HERE / name), *args[name]], self.env({**env, **ENV})) for name, env in others.items()]
        cases += [('filter_readback.py with both, its own workflow', [str(T.HERE / 'filter_readback.py')], self.env({**ENV, **TR.ENV}))]
        self.assertEqual(len(cases), 15)
        for name, r in self.children(cases):
            with self.subTest(name):
                self.assertRegex(r.stdout + r.stderr, r'\Arefusing: (?!exactly|unknown)')
                self.assertEqual(r.returncode, 1 if name.startswith('fence.py') else 2)
                if name.endswith('its own workflow'):
                    self.assertIn('ARXCOVO_BOOT_CHECK,BOOT_CHECK_SHA', r.stdout)
        for g in (F.guard, P.guard, R.guard):
            self.assertRaises(F.Refused, g, ENV)

    def test_the_workflow(self):
        w = WORKFLOW.read_text()
        template = (TP.WORKFLOWS / 'pktmon-probe.yml').read_text()
        cut = lambda text: text[text.index('    if: >-'):text.index('    timeout-minutes')]
        self.assertEqual(cut(w), cut(template).replace('PKTMON_PROBE_REVIEWED_SHA', 'GUEST_BOOT_REVIEWED_SHA'))
        self.assertEqual(re.findall(r'runs-on: (.*)', w), re.findall(r'runs-on: (.*)', (TP.WORKFLOWS / 'qemu-dns-fence.yml').read_text()))
        self.assertIn('on:\n  workflow_dispatch:\npermissions:\n  contents: read\njobs:', w)
        self.assertEqual((w.count('permissions:'), w.count('runs-on:'), w.count('${{')), (1, 1, 1))
        self.assertIn('persist-credentials: false', w)
        self.assertEqual(re.findall(r'^    timeout-minutes: (\d+)', w, re.M), ['10'])
        self.assertEqual(re.findall(r'^        timeout-minutes: (\d+)', w, re.M), ['1', '7', '1'])  # together less than the job's
        self.assertLess(B.RUN + B.RESERVE, 7 * 60)
        self.assertLess(B.RESERVE, 60)
        self.assertEqual(re.findall(r'^ +run: (.*)', w, re.M), ["python -I -B -m unittest discover -s tools/fence-test -p 'test_boot_check.py'",
                                                                 'python -I -B tools/fence-test/boot_check.py boot', 'python -I -B tools/fence-test/boot_check.py leftovers'])
        self.assertRegex(w, r'left behind\n        if: always\(\)\n')
        self.assertEqual(set(re.findall(r'uses: (\S+)', w)), {'actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683'})
        self.assertNotRegex(w, r'secrets\.|github\.token|GITHUB_TOKEN|GH_TOKEN|\bgh |curl|pull_request|push:|schedule:|workflow_call|workflow_run|self-hosted|inputs:|artifact|'
                               r'continue-on-error|ARXCOVO_DNS_FENCE|ARXCOVO_PKTMON|(?<!BOOT_)REVIEWED_SHA: |fence\.py')
        for path in TP.WORKFLOWS.glob('*.yml'):  # nothing else starts, follows or names it
            if path != WORKFLOW:
                text = path.read_text(encoding='utf-8')
                if path.name == 'fence-guards.yml':
                    text = text.replace("      - '.github/workflows/guest-boot-check.yml'\n", '', 1)
                self.assertNotRegex(text, r'guest-boot|boot_check|Guest boot check|BOOT_CHECK|GUEST_BOOT', path.name)


if __name__ == '__main__':
    unittest.main()
