"""Offline tests of the pktmon trial: a stateful fake stands in for the tool, so no pktmon, admin or network."""
import contextlib, io, os, random, re, struct, subprocess, tempfile, unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import fence
import fencelib as F
import pktmon_probe as P
import test_fence as T

WORKFLOWS = T.ROOT / '.github/workflows'
MAC, HOSTNAME, FOREIGN = '00-0D-3A-11-22-33', 'fv-az1234-567', 'private-name.contoso.internal'
PRIVATE = [T.H, T.R0, MAC, MAC.replace('-', ':'), 'fe80::20d:3aff:fe11:2233', HOSTNAME, FOREIGN, 'contoso', 'Hyper-V', 'Mellanox', 'Network Adapter #2',
           'Ethernet', 'Intel', 'runneradmin', 'arx-pktmon-probe', '20348']
# Message shapes from the string table of Windows 11's pktmon.exe.mui; the names and addresses are made up.
LIST = ('Network Adapters:\n   Id MAC Address       Name\n   -- -----------       ----\n'
        '    7 %s Microsoft Hyper-V Network Adapter #2\n   12 %s Mellanox ConnectX-5 Virtual Adapter\n' % (MAC, MAC))
START = ('\nLogger Parameters:\n    Logger name:        PktMon\n    Logging mode:       Multi-File\n    Log file:           C:\\Users\\runneradmin\\nic.etl\n'
         'Monitored Components:\n    Microsoft Hyper-V Network Adapter #2\n')
ALLOWED = P.WORDS | {'<%s>' % x for x in ('mac', 'ipv4', 'ipv6', 'n', 'hex', 'word', 'tab', 'file.etl', 'file.pcapng')} | {'0', '53', '#', '=', '--', ''}


def dns_frames(name='example', zone='com', sport=5001):
    q = F.query(name, zone=zone)
    return [T.frame(T.H, T.R0, 17, 5000, 53, q)] * 2 + T.tcp_flow(T.H, T.R0, struct.pack('>H', len(q)) + q, sport)


class Tool:
    """pktmon with state. change: {step: result fields}; fail: {call number: exception or exit code}, once each."""
    def __init__(self, change=None, fail=None, etls=1, frames=None, stuck=False):
        self.change, self.fail, self.etls, self.stuck = change or {}, dict(fail or {}), etls, stuck
        self.frames = dns_frames() + dns_frames('private-name', 'contoso.internal', 5009) if frames is None else frames
        self.filters, self.running, self.calls, self.captured_unfiltered = [], False, [], False

    def __call__(self, *args):
        n, step = len(self.calls), ' '.join(args[:2] if args[0] == 'filter' else args[:1])
        self.calls.append(step)
        fail = self.fail.pop(n, None)
        if isinstance(fail, BaseException) and step != 'start':
            raise fail
        if fail == 1 or self.stuck and step == 'stop' or self.running and step == 'start':  # a second start is refused
            return SimpleNamespace(returncode=1, stdout='', stderr='Error: %s at %s\n' % (HOSTNAME, T.H))
        code, out = 0, ''
        if step == 'list':
            out = LIST
        elif step == 'filter remove':
            self.filters, out = [], 'Removed all filters.\n'
        elif step == 'filter add':
            self.filters, out = self.filters + [args[2]], 'Filter added.\n'
        elif step == 'filter list':
            out = 'Packet Filters:\n     # Name    Port\n     - ----    ----\n     1 arxdns    53\n' if self.filters else 'Packet Filters:\n    None\n'
        elif step == 'start':
            self.running, self.captured_unfiltered, out = True, self.captured_unfiltered or self.filters != ['arxdns'], START
            for i in range(self.etls):
                (Path(args[args.index('--file-name') + 1]).parent / ('nic%d.etl' % i)).write_bytes(b'\0etl' + b''.join(self.frames) + b'\0' * i)
        elif step == 'stop':
            code, out = 0 if self.running else 1, 'Flushing logs...\nMerging metadata...\nLog file: C:\\Users\\runneradmin\\nic.etl (No events lost)\n'
            self.running = False
        elif step == 'etl2pcap':
            Path(args[args.index('--out') + 1]).write_bytes(T.pcapng(self.frames))
            out = T.CONV % (len(self.frames), 0, len(self.frames))
        if isinstance(fail, BaseException):
            raise fail  # the start took effect, then the call failed
        return SimpleNamespace(**{'returncode': code, 'stdout': out, 'stderr': '', **self.change.get(step, {})})


def private(text):
    return [x for x in PRIVATE if x.lower() in text.lower()]


class Masking(unittest.TestCase):
    def assertMasked(self, lines):
        for line in lines:
            if line in P.LINES or line == '(more lines not shown)':
                continue
            for token in re.split(r'''[\s:=]+|<tab>''', line):
                self.assertIn(re.sub(r'''^[("'\[*]+|[)\]"'.,;!*]+$''', '', token).lower(), ALLOWED, line)

    def test_realistic_output_keeps_the_messages_and_loses_the_rest(self):
        text = LIST + START + '%s resolved %s to 10.1.2.3:53 and fe80::20d:3aff:fe11:2233%%7\nMAC %s\n1 %s\n' % (HOSTNAME, FOREIGN, MAC.replace('-', ':'), FOREIGN)
        self.assertGreater(len(private(text)), 9)
        got = P.mask(text)
        self.assertEqual(private('\n'.join(got)), [])
        self.assertMasked(got)
        self.assertEqual(got[:4], ['Network Adapters:', 'Id MAC Address Name', '-- --  --', '<n> <mac> <word>'])
        self.assertIn('Logger name:  PktMon', got)
        self.assertIn('Log file:  <file.etl>', got)

    def test_known_messages_survive(self):
        for line in ('Stopped data collection.', 'Flushing logs...', 'Merging metadata...', 'Processing...', 'Removed all filters.', 'Filter added.',
                     'Active measurement started.', 'No packet filters specified.', 'All counters are zero.', 'Packet Monitor is not running.',
                     'WPP events skipped:  0', 'Error: Failed to add filter.'):
            self.assertEqual(P.mask(line), [line])
        self.assertEqual(P.mask('Log file: C:\\a\\PktMon.etl (Events lost: 7)'), ['Log file: <file.etl> (Events lost: <n>)'])
        self.assertEqual(P.mask('Packets total:\t836\r\nlost=7 0x80070005'), ['Packets total:<tab><n>', 'lost=<n> <hex>'])

    def test_adapter_naming_words_are_never_known(self):
        self.assertEqual(P.WORDS & set('network adapter adapters ethernet virtual hyper-v microsoft intel mellanox azure vmxnet3 host runneradmin'.split()), set())
        self.assertEqual(P.mask('  Microsoft Hyper-V Network Adapter'), ['<word>'])  # and how many words there are stays hidden

    def test_anything_at_all_prints_only_allowlisted_tokens(self):
        rnd = random.Random(1)
        parts = PRIVATE + sorted(P.WORDS)[::9] + ['::1', '1.2.3.4', 'a=b=c', '\u212ab', '\u0663', 'é', ':::', '((x', '99999999999', 'x.etl', '.etl', 'a:b', '%s', '::set-output', '\x1b[31m']
        for _ in range(4000):
            sep = rnd.choice([' ', '  ', '\t', '\n', ':', '.', '-', '=', '('])
            text = sep.join(rnd.choice(parts) if rnd.random() < .7 else ''.join(chr(rnd.randrange(1, 0x250)) for _ in range(4)) for _ in range(rnd.randrange(1, 9)))
            got = P.mask(text)
            self.assertMasked(got)
            self.assertTrue(all(line.isascii() and line.isprintable() for line in got), got)
        self.assertEqual(len(P.mask('x\n' * 500)), P.MAX_LINES + 1)

    def test_pcapng_shape_never_shows_content(self):
        got = P.pcapng_shape(T.SHB + T.IDB + T.epb(T.SECRET) * 3 + T.epb(T.SECRET, cap=4) + T.block(0x31313131, T.SECRET) + b'1234')
        self.assertEqual(got, 'section, interface ethernet, packet x3, packet cut short, unknown block, cut block')
        self.assertEqual([P.pcapng_shape(b) for b in (b'', T.SECRET, T.SHB[:20])], ['empty file', 'unknown block with a bad length', 'section with another version or byte order with a bad length'])


class Run(unittest.TestCase):
    def go(self, tool, during=None, **patches):
        """(exit code, log, whether anything raw or running is left). `during` replaces fence.lookup."""
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.work, out, printed = Path(self.tmp.name) / 'arx-pktmon-probe', [], io.StringIO()
        shell = {'(Get-NetIPAddress': T.H, 'Find-NetRoute': '%s %s Up' % (MAC, T.H)}
        nop = lambda self, *a: None
        sock = SimpleNamespace(socket=T.fake(connect=nop, getsockname=lambda self: (T.H, 5000)), AF_INET=2, SOCK_DGRAM=2)
        self.asked = []
        lookup = during or (lambda server, name, proto: self.asked.append((server, name, proto)) is None)
        with mock.patch.multiple(fence, **{**dict(pktmon=tool, dns_servers=lambda: [T.R0], ps=lambda cmd: next(v for k, v in shell.items() if k in cmd),
                                                  socket=sock, lookup=lookup, pause=lambda s: None, RETRY_WAIT=0, END=[float('inf')]), **patches}), \
                contextlib.redirect_stdout(printed):
            try:
                code = P.trial(self.work, out)
            finally:
                self.log = printed.getvalue()
        self.assertEqual(self.log.splitlines(), out)
        self.assertEqual(private(self.log), [])
        self.assertFalse(tool.captured_unfiltered)
        return code, self.log

    def assertClean(self, tool, log):
        self.assertEqual((tool.running, tool.filters, self.work.exists()), (False, [], False))
        self.assertNotIn('NOT CONFIRMED', log)

    def test_the_known_output_is_accepted_through_the_harness_own_steps(self):
        tool = Tool()
        code, log = self.go(tool)
        self.assertEqual(code, 0, log)
        self.assertClean(tool, log)
        self.assertEqual(tool.calls, ['list', 'filter remove', 'filter add', 'filter list', 'start', 'stop', 'filter remove', 'etl2pcap', 'filter list'])
        self.assertEqual(self.asked, [(T.R0, 'example.com', 'udp'), (T.R0, 'example.com', 'tcp')])
        self.assertNotIn('      |', log)  # no tool text at all without a refusal
        for line in ('pktmon filter remove       exit 0; stderr empty; stdout 1 lines; not judged by the harness', 'tcp streams                ACCEPTED; 1 other accepted, 1 own accepted',
                     'own lookups in the capture ACCEPTED; raw bytes found, udp query found, tcp query found', 'RESULT the harness reads every pktmon step'):
            self.assertIn(line, log)

    def test_one_surprise_is_shown_masked_and_does_not_hide_the_next(self):
        warn = {'stderr': 'Warning: the driver on %s was loaded\n' % HOSTNAME}
        cases = {'filter add': (warn, 'stderr: Warning: the driver on <word> was loaded'), 'start': (warn, 'stderr: Warning: the driver on <word> was loaded'),
                 'filter list': ({'stdout': 'Packet Filters:\n  #1: arxdns %s\n' % T.R0}, 'stdout: <word> <ipv4>'),
                 'stop': ({'stdout': 'Stopped data collection.\nLog file: C:\\x\\nic.etl (No events lost)\n'}, 'Stopped data collection.'),
                 'etl2pcap': ({'stdout': T.CONV % (9, 0, 9) + 'WPP events skipped:  3\n'}, 'WPP events skipped:  <n>')}
        for step, (change, shown) in cases.items():
            with self.subTest(step):
                tool = Tool(change={step: change})
                code, log = self.go(tool)
                self.assertEqual(code, 1)
                self.assertRegex(log, r'REFUSED')
                self.assertIn('      | ' + shown, log)
                self.assertIn('etl2pcap', tool.calls)
                self.assertIn('udp query found, tcp query found', log)
                if step != 'filter list':  # there the fake also hides the filter's removal
                    self.assertClean(tool, log)

    def test_nothing_is_captured_without_the_filter(self):
        for step, change in (('filter add', {'returncode': 5}), ('filter list', {'stdout': 'Packet Filters:\n    None\n'}), ('filter list', {'returncode': 1})):
            with self.subTest(step, **change):
                tool = Tool(change={step: change})
                code, log = self.go(tool)
                self.assertEqual((code, 'start' in tool.calls), (1, False))
                self.assertIn('the trial cannot go on past this step', log)
        # shown once but gone on the second look: the stand-in for a refused list does not hide that
        tool, looks = Tool(), iter(('1: arxdns', 'None', 'None', 'None'))
        real = tool.__call__
        code, log = self.go(tool, pktmon=lambda *a: SimpleNamespace(**{**vars(real(*a)), **({'stdout': next(looks)} if a[:2] == ('filter', 'list') else {})}))
        self.assertEqual((code, 'start' in tool.calls), (1, False))

    def test_several_or_no_log_files(self):
        tool = Tool(etls=2)
        code, log = self.go(tool)
        self.assertEqual(code, 1)
        self.assertIn('capture folder             REFUSED (stop: not one log file); 2 .etl files, 0 others', log)
        self.assertIn('etl2pcap text              ACCEPTED', log)
        self.assertClean(tool, log)
        code, log = self.go(Tool(etls=0))
        self.assertEqual(code, 1)
        self.assertIn('raw files deleted          NOT CONFIRMED', log)  # the capture ran, so its file is somewhere else

    def test_an_unknown_adapter_or_capture_is_reported_not_guessed(self):
        code, log = self.go(Tool(change={'list': {'stdout': LIST.replace(MAC, 'none')}}))
        self.assertEqual(code, 1)
        self.assertIn('resolver adapter           REFUSED (preflight: pktmon does not list the route adapter)', log)
        self.assertIn('      | Network Adapters:', log)
        stray = T.frame(T.H, T.R0, 6, 5002, 53, b'\0\5abcde', 0x18, 7)  # another program's stream, joined midway
        code, log = self.go(Tool(frames=dns_frames() + [stray]))
        self.assertIn('1 other tcp: stream without one SYN, 1 own accepted', log)

    def test_cleanup_after_a_failure_at_every_call(self):
        total = len(Tool().calls) + 9
        for n in range(total):
            for fail in (1, subprocess.TimeoutExpired('pktmon %s' % T.H, 1), OSError(FOREIGN), F.Refused('time budget exhausted')):
                with self.subTest(call=n, fail=type(fail).__name__):
                    tool = Tool(fail={n: fail})
                    code, log = self.go(tool)
                    self.assertEqual(tool.fail, {})
                    self.assertClean(tool, log)
                    self.assertTrue(code == 1 or n == 8 or (n, fail) == (1, 1))  # 8: the cleanup's own check, retried; 1: a result the harness ignores

    def test_cleanup_after_a_failure_between_the_calls(self):
        def boom(*a, **k):
            raise ValueError(FOREIGN + T.H)
        for name, patch in (('adapter', dict(resolver_adapter=boom)), ('lookup', dict(during=boom)), ('pause', dict(pause=boom)), ('listing', dict(listing=boom))):
            with self.subTest(name):
                tool = Tool()
                code, log = self.go(tool, **patch)
                self.assertEqual((code, tool.running, tool.filters, self.work.exists()), (1, False, [], False))
        for name in ('stop_category', 'converted', 'packets', 'tcp_streams', 'nic_evidence'):
            with self.subTest(name), mock.patch.object(F, name, boom):
                tool = Tool()
                self.assertEqual(self.go(tool)[0], 1)
                self.assertClean(tool, self.log)

        def cancel(*a):
            raise KeyboardInterrupt
        tool = Tool()
        self.assertRaises(KeyboardInterrupt, self.go, tool, during=cancel)
        self.assertClean(tool, self.log)
        self.assertIn('raw files deleted          yes, checked', self.log)

    def test_unconfirmed_cleanup_is_said_and_the_next_step_retries(self):
        tool = Tool(stuck=True)
        code, log = self.go(tool)
        self.assertEqual((code, self.work.exists()), (1, True))
        self.assertIn('capture stopped            NOT CONFIRMED', log)
        self.assertIn('cleanup NOT CONFIRMED', log)
        for stuck in (True, False):
            tool.stuck = stuck
            with mock.patch.multiple(fence, pktmon=tool, RETRY_WAIT=0, END=[0.0]), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(P.leftovers(self.work, []), int(stuck))
        self.assertClean(tool, '')
        with mock.patch.multiple(fence, pktmon=None), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(P.leftovers(self.work, []), 0)

    def test_a_locked_raw_file_is_not_called_deleted(self):
        with mock.patch.object(P.shutil, 'rmtree', lambda *a, **k: None):
            code, log = self.go(Tool())
        self.assertEqual(code, 1)
        self.assertIn('raw files deleted          NOT CONFIRMED', log)


class Guards(unittest.TestCase):
    ENV = {**{k: v for k, v in T.Guards.ENV.items() if k not in ('ARXCOVO_DNS_FENCE', 'REVIEWED_SHA')}, 'ARXCOVO_PKTMON_PROBE': 'reviewed-probe-v1',
           'PKTMON_PROBE_SHA': 'a' * 40, 'GITHUB_RUN_ATTEMPT': '1', 'GITHUB_WORKFLOW_REF': 'Dytschgo/arxcovo/.github/workflows/pktmon-probe.yml@refs/heads/main'}

    def test_only_the_reviewed_first_attempt_runs(self):
        P.guard(self.ENV)
        for key in self.ENV:
            for value in (None, 'other'):
                env = {k: v for k, v in self.ENV.items() if k != key or value}
                env.update({key: value} if value else {})
                with self.subTest(key=key, value=value):
                    self.assertRaises(F.Refused, P.guard, env)

    def test_neither_job_satisfies_the_other_guard(self):
        self.assertRaises(F.Refused, F.guard, self.ENV)
        self.assertRaises(F.Refused, P.guard, T.Guards.ENV)
        self.assertRaises(F.Refused, P.guard, {**self.ENV, **T.Guards.ENV})

    def test_main_refuses_first_and_prints_no_exception_text(self):
        def run(env, argv=('trial',), **patches):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), mock.patch.object(P.threading, 'excepthook', None), \
                    mock.patch.object(P.Path, 'exists', lambda self: False), mock.patch.multiple(P, **patches):
                return P.main(list(argv), env), out.getvalue()

        def never(*a):
            self.fail('ran')
        self.assertEqual(run({}, trial=never, leftovers=never)[0], 1)
        self.assertEqual(run(self.ENV, trial=never), (1, 'refusing: this is not a disposable runner\n'))  # no RUNNER_TEMP

        def boom(work, out):
            raise OSError(FOREIGN)
        with tempfile.TemporaryDirectory() as tmp:
            env = {**self.ENV, 'RUNNER_TEMP': tmp, 'GITHUB_STEP_SUMMARY': os.path.join(tmp, 's.md')}
            self.assertEqual(run(env, ('other',), trial=never, leftovers=never)[0], 1)
            self.assertEqual(run(env, trial=boom), (1, 'error OSError\n'))
            self.assertEqual(run(env, trial=lambda work, out: out.append('a line') or 0), (0, ''))
            self.assertEqual(Path(env['GITHUB_STEP_SUMMARY']).read_text(), '```text\na line\n```\n')

    def test_workflow_guards_and_separation_from_the_experiment(self):
        w, real = (WORKFLOWS / 'pktmon-probe.yml').read_text(), (WORKFLOWS / 'qemu-dns-fence.yml').read_text()
        for text in (w, real):  # each is started by hand only, so a run of one cannot start the other
            self.assertIn('on:\n  workflow_dispatch:\npermissions:\n  contents: read\njobs:', text)
            self.assertEqual(text.count('permissions:'), 1)
        for needle in ("github.event_name == 'workflow_dispatch'", "github.repository == 'Dytschgo/arxcovo'", "github.actor == 'Dytschgo'",
                       "github.triggering_actor == 'Dytschgo'", "github.ref == 'refs/heads/main'", 'github.run_attempt == 1', "vars.PKTMON_PROBE_REVIEWED_SHA != ''",
                       'github.sha == vars.PKTMON_PROBE_REVIEWED_SHA', 'github.workflow_sha == vars.PKTMON_PROBE_REVIEWED_SHA', 'persist-credentials: false'):
            self.assertIn(needle, w)
        self.assertEqual(re.findall(r'runs-on: (.*)', w), re.findall(r'runs-on: (.*)', real))
        self.assertEqual(re.findall(r'^    timeout-minutes: (\d+)', w, re.M), ['15'])
        self.assertLess(P.RUN + P.RESERVE, 8 * 60)
        self.assertEqual(set(re.findall(r'uses: (\S+)', w)), {'actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683'})
        self.assertNotRegex(w, r'secrets\.|github\.token|GITHUB_TOKEN|GH_TOKEN|\bgh |curl|pull_request|push:|schedule:|workflow_call|workflow_run|self-hosted|inputs:|artifact')
        self.assertNotRegex(w, r'QEMU_DNS_FENCE|ARXCOVO_DNS_FENCE|(?<!PROBE_)REVIEWED_SHA: |fence\.py|qemu')
        self.assertNotIn('PKTMON_PROBE', real)
        for path in WORKFLOWS.glob('*.yml'):  # and nothing else starts or follows either of them
            if path.name not in ('pktmon-probe.yml', 'qemu-dns-fence.yml'):
                self.assertNotRegex(path.read_text(encoding='utf-8'), r'pktmon-probe|qemu-dns-fence|Disposable (?:pktmon|QEMU)|PKTMON_PROBE|QEMU_DNS_FENCE', path.name)

    def test_the_probe_reaches_no_qemu_dns_or_verdict_code(self):
        text = (T.HERE / 'pktmon_probe.py').read_text()
        self.assertNotRegex(text, r'set_dns|restore\(|Resolver|Qmp|install\(|preflight\(|evaluate|write_verdict|publish|experiment\(|subprocess\.|urllib|powershell')
        self.assertEqual(re.findall(r'print\((.*)\)', text), ['line, flush=True', "'      | ' + m, flush=True", "str(e) if isinstance(e, F.Refused) else 'error ' + type(e).__name__"])


if __name__ == '__main__':
    unittest.main()
