"""Offline tests of the pktmon trial: a stateful fake stands in for the tool, so no pktmon, admin or network."""
import contextlib, io, os, random, re, struct, subprocess, sys, tempfile, unittest
from concurrent.futures import ThreadPoolExecutor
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
WARNING = {'stderr': 'Warning: the driver on %s was loaded\n' % HOSTNAME}
ALLOWED = P.WORDS | {'<%s>' % x for x in ('mac', 'ipv4', 'ipv6', 'n', 'hex', 'word', 'tab', 'file.etl', 'file.pcapng')} | {'0', '53', '#', '=', '--', ''}


def dns_frames(name='example', zone='com', sport=5001):
    q = F.query(name, zone=zone)
    return [T.frame(T.H, T.R0, 17, 5000, 53, q)] * 2 + T.tcp_flow(T.H, T.R0, struct.pack('>H', len(q)) + q, sport)


class Tool:
    """pktmon with true state: `rows` are the active filters, `running` the capture, `astray` a raw file outside the folder.
    change: {step: result fields}, always. fail: {call number: kind}, once: 'exit 1', 'timeout' and 'cancel' happen before the
    step takes effect, the same with ' late' after it; 'stderr' is exit 0 with a warning. stuck: stop never works.
    stale: a filter that remove leaves behind; sticky: remove says yes and removes nothing. portless: add takes the name only. layout: how a filter row is printed."""
    def __init__(self, change=None, fail=None, etls=1, frames=None, stuck=False, stale=(), sticky=False, portless=False, layout='     %d %s \n'):
        self.change, self.fail, self.etls, self.stuck, self.stale = change or {}, dict(fail or {}), etls, stuck, list(stale)
        self.frames = dns_frames() + dns_frames('private-name', 'contoso.internal', 5009) if frames is None else frames
        self.port, self.layout, self.rows, self.running, self.astray = '' if portless else '   53', layout, list(stale), False, False
        self.calls, self.captured_unfiltered, self.sticky = [], False, sticky

    def __call__(self, *args):
        n, step = len(self.calls), ' '.join(args[:2] if args[0] == 'filter' else args[:1])
        self.calls.append(step)
        kind, late, _ = self.fail.pop(n, '').partition(' late')
        error = {'timeout': subprocess.TimeoutExpired('pktmon %s' % T.H, 1), 'cancel': KeyboardInterrupt(), 'refused': F.Refused('time budget exhausted')}.get(kind)
        bad = SimpleNamespace(returncode=1, stdout='', stderr='Error: %s at %s\n' % (HOSTNAME, T.H))
        if kind and kind != 'stderr' and not late:
            if error:
                raise error
            return bad
        if self.stuck and step == 'stop' or self.running and step == 'start' or not self.running and step == 'stop':
            return bad
        out = ''
        if step == 'list':
            out = LIST
        elif step == 'filter remove':
            self.rows, out = self.rows if self.sticky else list(self.stale), 'Removed all filters.\n'
        elif step == 'filter add':
            self.rows, out = self.rows + [args[2] + self.port], 'Filter added.\n'
        elif step == 'filter list':
            rows = ''.join(self.layout % (i + 1, row) for i, row in enumerate(self.rows))
            out = 'Packet Filters:\n' + ('     # Name   Port \n     - ----   ---- \n' + rows if rows else '    None\n')
        elif step == 'start':
            self.captured_unfiltered |= self.rows != ['arxdns   53']
            self.running, self.astray, out = True, not self.etls, START
            for i in range(self.etls):
                (Path(args[args.index('--file-name') + 1]).parent / ('nic%d.etl' % i)).write_bytes(b'\0etl' + b''.join(self.frames) + b'\0' * i)
        elif step == 'stop':
            self.running, out = False, 'Flushing logs...\nMerging metadata...\nLog file: C:\\Users\\runneradmin\\nic.etl (No events lost)\n'
        elif step == 'etl2pcap':
            Path(args[args.index('--out') + 1]).write_bytes(T.pcapng(self.frames))
            out = T.CONV % (len(self.frames), 0, len(self.frames))
        if error:
            raise error
        if kind == 'exit 1':
            return bad
        return SimpleNamespace(**{'returncode': 0, 'stdout': out, 'stderr': WARNING['stderr'] if kind == 'stderr' else '', **self.change.get(step, {})})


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
        self.assertEqual([P.mask(x)[0] for x in ('(fe80::)', 'add::,', '(be:53::)', 'IP=10.1.2.3 active', 'MAC: 00-0D-3A-11-22-33 state=active')],
                         ['<ipv6>'] * 3 + ['<ipv4> <word>', '<word> <mac> <word>'])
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
        self.assertEqual((private(self.log), self.log.isascii()), ([], True))  # the runner's console may not take more
        self.assertFalse(tool.captured_unfiltered)
        return code, self.log

    def assertHonest(self, tool, log):
        """The cleanup lines and the marker folder against the fake's true state: whatever is confirmed is true, and the next
        step stays armed unless all of it is."""
        said = {name: re.search(name + r' +(.*)', log)[1] for name in ('capture stopped', 'filter removed', 'raw files deleted')}
        true = {'capture stopped': not tool.running, 'filter removed': not any('arxdns' in r for r in tool.rows),
                'raw files deleted': not (self.work / 'nic').exists() and not tool.astray and not tool.running}
        for name, ok in true.items():
            self.assertTrue(ok or said[name] == 'NOT CONFIRMED', (name, log))
        self.assertEqual((self.work.exists(), P.done(self.work).exists()), ('NOT CONFIRMED' in said.values(), 'NOT CONFIRMED' not in said.values()), log)

    def assertClean(self, tool, log):
        self.assertEqual((tool.running, tool.rows, self.work.exists(), P.done(self.work).exists()), (False, [], False, True))
        self.assertNotIn('NOT CONFIRMED', log)

    def leftovers(self, tool):
        out = []
        with mock.patch.multiple(fence, pktmon=tool, RETRY_WAIT=0, END=[0.0]), contextlib.redirect_stdout(io.StringIO()):
            return P.leftovers(self.work, out), '\n'.join(out)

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
        cases = {'filter add': (WARNING, 'stderr: Warning: the driver on <word> was loaded'), 'start': (WARNING, 'stderr: Warning: the driver on <word> was loaded'),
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
                self.assertClean(tool, log)
        tool = Tool(layout='  #%d: %s\n')  # a list the harness cannot read, but that still proves the filter
        code, log = self.go(tool)
        self.assertEqual(code, 1)
        self.assertIn('REFUSED (pktmon filters are not exactly arxdns)', log)
        self.assertIn('      | stdout: <word>: arxdns  53', log)
        self.assertIn('udp query found, tcp query found', log)
        self.assertClean(tool, log)

    def test_a_failed_second_start_does_not_count_as_a_stop(self):
        tool = Tool(change={'start': WARNING}, stuck=True)  # the first start runs, is refused for its stderr, and cannot be stopped
        code, log = self.go(tool)
        self.assertEqual((code, tool.running, tool.calls.count('start'), self.work.exists()), (1, True, 1, True))
        self.assertIn('the capture is not proven stopped', log)
        self.assertIn('capture stopped            NOT CONFIRMED', log)
        self.assertHonest(tool, log)
        code, log = self.leftovers(tool)
        self.assertEqual((code, self.work.exists()), (1, True))
        tool.stuck = False
        self.leftovers(tool)
        self.assertFalse(tool.running)
        r = P.Recorder(lambda *a: SimpleNamespace(returncode=1, stdout='', stderr=''))  # and on its own: any start, whatever it returns
        for _ in range(2):
            r('start', '--file-name', 'x/nic.etl')
            self.assertTrue(r.running)

    def test_nothing_is_captured_without_exactly_this_runs_filter(self):
        for name, tool in {'add fails': Tool(change={'filter add': {'returncode': 5}}), 'list fails': Tool(change={'filter list': {'returncode': 1}}),
                           'list is empty': Tool(change={'filter list': {'stdout': 'Packet Filters:\n    None\n'}}), 'no port': Tool(portless=True),
                           'a second filter': Tool(stale=['catchall    *']), 'a second one without numbers': Tool(stale=['catchall    *'], layout='%.0s %s\n')}.items():
            with self.subTest(name):
                code, log = self.go(tool)
                self.assertEqual((code, 'start' in tool.calls), (1, False))
                self.assertIn('the trial cannot go on past this step', log)
                self.assertHonest(tool, log)
        # proven once but not on the second look: the clean result shown to the harness does not hide that
        tool = Tool(layout='  #%d: %s\n')
        real, seen = tool.__call__, []

        def later(*a):
            seen.append(a[:2])
            tool.port = '' if seen.count(('filter', 'add')) > 1 else '   53'
            return real(*a)
        code, log = self.go(tool, pktmon=later)
        self.assertEqual((code, tool.calls.count('filter list') > 1, 'start' in tool.calls), (1, True, False))

    def test_a_filter_still_listed_after_its_removal_is_not_called_removed(self):
        tool = Tool(sticky=True)
        for code, log in (self.go(tool), self.leftovers(tool)):
            self.assertEqual((code, tool.running, self.work.exists()), (1, False, True))
            self.assertIn('filter removed             NOT CONFIRMED', log)
        tool.sticky = False
        self.assertIn('filter removed             yes, checked', self.leftovers(tool)[1])
        self.assertEqual(tool.rows, [])

    def test_what_proves_the_filter(self):
        head = 'Packet Filters:\n    # Name   Protocol  Port\n    - ----   --------  ----\n'
        for rows in ('1 arxdns 53', '#1: arxdns  53', '1. arxdns - 53', 'arxdns 53'):
            self.assertTrue(P.only_ours(head + rows + '\n'), rows)
        for rows in ('', 'None', '1 arxdns', 'arxdns 530', 'arxdns 1.2.3.53', '2 arxdns 53', '1 arxdns 53 80', '1 arxdns-53', '1 arxdns 53\n2 catchall *', 'arxdns 53\ncatchall *',
                     'arxdns 53\narxdns 53', '1 arxdns 53\n(1 more)', '1 other 53', '53 arxdns'):
            self.assertFalse(P.only_ours(head + rows + '\n'), rows)
        self.assertFalse(P.only_ours(None))

    def test_a_started_capture_without_its_file_is_never_called_deleted(self):
        for name, tool in {'refused start': Tool(change={'start': WARNING}, etls=0), 'start timed out': Tool(fail={4: 'timeout late'}, etls=0),
                           'start exits 1 but runs': Tool(fail={4: 'exit 1 late'}, etls=0), 'normal run': Tool(etls=0)}.items():
            with self.subTest(name):
                code, log = self.go(tool)
                self.assertEqual((code, self.work.exists()), (1, True))
                self.assertIn('raw files deleted          NOT CONFIRMED', log)
                self.assertHonest(tool, log)
                code, log = self.leftovers(tool)  # and the next step does not call it clean either
                self.assertEqual((code, self.work.exists()), (1, True))
                self.assertIn('raw files deleted          NOT CONFIRMED', log)

    def test_several_or_no_log_files(self):
        tool = Tool(etls=2)
        code, log = self.go(tool)
        self.assertEqual(code, 1)
        self.assertIn('capture folder             REFUSED (stop: not one log file); 2 .etl files, 0 others', log)
        self.assertIn('etl2pcap text              ACCEPTED', log)
        self.assertClean(tool, log)

    def test_an_unknown_adapter_or_capture_is_reported_not_guessed(self):
        code, log = self.go(Tool(change={'list': {'stdout': LIST.replace(MAC, 'none')}}))
        self.assertEqual(code, 1)
        self.assertIn('resolver adapter           REFUSED (preflight: pktmon does not list the route adapter)', log)
        self.assertIn('      | Network Adapters:', log)
        stray = T.frame(T.H, T.R0, 6, 5002, 53, b'\0\5abcde', 0x18, 7)  # another program's stream, joined midway
        code, log = self.go(Tool(frames=dns_frames() + [stray]))
        self.assertIn('1 other tcp: stream without one SYN, 1 own accepted', log)

    def test_every_failure_at_every_call_leaves_an_honest_report(self):
        kinds = ('exit 1', 'exit 1 late', 'stderr', 'timeout', 'timeout late', 'refused', 'cancel', 'cancel late')
        paths = {'plain': {}, 'refused start': {'change': {'start': WARNING}}, 'refused list': {'layout': '  #%d: %s\n'}}
        reached = 0
        for path, extra in paths.items():
            for stuck in (False, True):
                for etls in (1, 0):
                    for n in range(40):
                        if n and tool.fail:  # the last run ended before call n - 1: nothing left to fail
                            break
                        for kind in kinds:
                            tool = Tool(fail={n: kind}, stuck=stuck, etls=etls, **extra)
                            with self.subTest(path=path, stuck=stuck, etls=etls, call=n, kind=kind):
                                code = 1
                                with contextlib.suppress(KeyboardInterrupt):
                                    code, _ = self.go(tool)
                                if not tool.fail and 'capture stopped' in self.log:
                                    reached += 1
                                    self.assertHonest(tool, self.log)
                                    self.assertNotIn('(None)', self.log)  # every call without a result names its error
                                    self.assertEqual(private(self.log), [])
                                    self.assertFalse(tool.captured_unfiltered)
                                    if self.work.exists():
                                        self.assertEqual(code, 1)
                                        tool.stuck, astray = False, tool.astray
                                        code, log = self.leftovers(tool)
                                        self.assertHonest(tool, log)
                                        self.assertFalse(tool.running or tool.rows or (self.work / 'nic').exists())
                                        self.assertTrue(code == 1 or not astray)
                                self.tmp.cleanup()
        self.assertGreater(reached, 900)

    def test_a_stop_that_worked_only_after_an_error_is_confirmed(self):
        tool = Tool(fail={5: 'timeout'})  # the harness's own stop times out; the cleanup's succeeds
        code, log = self.go(tool)
        self.assertEqual(code, 1)
        self.assertClean(tool, log)
        tool = Tool(fail={7: 'timeout'})  # conversion only
        self.assertEqual(self.go(tool)[0], 1)
        self.assertClean(tool, self.log)

    def test_cleanup_after_a_failure_between_the_calls(self):
        def boom(*a, **k):
            raise ValueError(FOREIGN + T.H)
        for name, patch in (('adapter', dict(resolver_adapter=boom)), ('lookup', dict(during=boom)), ('pause', dict(pause=boom)), ('listing', dict(listing=boom))):
            with self.subTest(name):
                tool = Tool()
                code, log = self.go(tool, **patch)
                self.assertEqual((code, tool.running, tool.rows, self.work.exists()), (1, False, [], False))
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
        self.assertEqual(self.leftovers(tool)[0], 1)
        self.assertFalse((self.work / 'nic').exists())  # the raw files went; the capture is still unproven
        self.work.joinpath('nic').mkdir()
        (self.work / 'nic' / 'late.etl').write_bytes(b'')
        tool.stuck = False
        code, log = self.leftovers(tool)
        self.assertEqual(code, 0)
        self.assertClean(tool, log)
        self.assertEqual(self.leftovers(None), (0, 'nothing left behind: the trial confirmed its cleanup'))
        P.done(self.work).rmdir()
        self.assertEqual(self.leftovers(None), (2, 'nothing was started: there is no trial folder'))
        with mock.patch.object(P.os, 'stat', side_effect=PermissionError):  # no answer is not a no
            self.assertTrue(P.there(self.work))

    def test_a_marker_that_cannot_be_turned_stays_armed(self):
        with mock.patch.object(P.os, 'rename', side_effect=PermissionError):
            code, log = self.go(Tool())
        self.assertEqual((code, self.work.exists()), (1, True))
        self.assertIn('raw files deleted          NOT CONFIRMED', log)

    def test_undecodable_output_is_reported_and_cleaned_up_after(self):
        for step in ('list', 'filter add', 'filter list', 'start', 'stop', 'etl2pcap'):
            for field in ('stdout', 'stderr'):  # Python 3.12 on Windows returns None for text it cannot decode
                with self.subTest(step=step, field=field):
                    tool = Tool(change={step: {field: None}})
                    code, log = self.go(tool)
                    self.assertIn('undecodable', log)
                    self.assertEqual(code, 1)
                    self.assertHonest(tool, log)

    def test_a_folder_that_is_already_there_stays_armed(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.multiple(fence, pktmon=None):
            self.assertRaises(FileExistsError, P.trial, Path(tmp), [])
            self.assertTrue(Path(tmp).exists())

    def test_a_locked_raw_file_is_not_called_deleted(self):
        with mock.patch.object(P.shutil, 'rmtree', lambda *a, **k: None):
            code, log = self.go(Tool())
        self.assertEqual(code, 1)
        self.assertIn('raw files deleted          NOT CONFIRMED', log)
        self.assertTrue(self.work.exists())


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
                    mock.patch.multiple(P, **{'preconditions': lambda env, mode: None, **patches}):
                return P.main(list(argv), env), out.getvalue()

        def never(*a):
            self.fail('ran')
        self.assertEqual(run({}, trial=never, leftovers=never)[0], 2)

        def boom(work, out):
            raise OSError(FOREIGN)
        with tempfile.TemporaryDirectory() as tmp:
            env = {**self.ENV, 'RUNNER_TEMP': tmp, 'GITHUB_STEP_SUMMARY': os.path.join(tmp, 's.md')}
            for argv in ((), ('other',), ('trial', 'trial')):
                self.assertEqual(run(env, argv, trial=never, leftovers=never), (2, 'refusing: unknown mode\nnothing was started\n'))
            self.assertEqual(run(env, ('guard',), trial=never, leftovers=never), (0, RealEntry.PASSED))
            self.assertEqual(run(env, trial=boom), (2, 'error OSError\nnothing was started\n'))
            work = P.work_folder(env)
            for folder, said in ((work, 'a trial has begun; this step did not clean up after it'), (P.done(work), 'the trial confirmed its cleanup')):
                folder.mkdir()  # a refused cleanup step says what it sees and touches nothing
                self.assertEqual(run({**env, 'GITHUB_REF': 'x'}, ('leftovers',), leftovers=never),
                                 (1, 'refusing: not the reviewed GitHub-hosted dispatch (GITHUB_REF)\n%s\n' % said))
                folder.rmdir()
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
        self.assertEqual(re.findall(r'^        timeout-minutes: (\d+)', w, re.M), ['2', '8', '4'])  # together less than the job's
        self.assertLess(P.RUN + P.RESERVE, 8 * 60)
        self.assertLess(P.RESERVE, 4 * 60)
        self.assertEqual(set(re.findall(r'uses: (\S+)', w)), {'actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683'})
        self.assertNotRegex(w, r'secrets\.|github\.token|GITHUB_TOKEN|GH_TOKEN|\bgh |curl|pull_request|push:|schedule:|workflow_call|workflow_run|self-hosted|inputs:|artifact')
        self.assertNotRegex(w, r'QEMU_DNS_FENCE|ARXCOVO_DNS_FENCE|(?<!PROBE_)REVIEWED_SHA: |fence\.py|qemu')
        self.assertNotIn('PKTMON_PROBE', real)
        for path in WORKFLOWS.glob('*.yml'):  # and nothing else starts or follows either of them
            if path.name not in ('pktmon-probe.yml', 'qemu-dns-fence.yml'):
                text = path.read_text(encoding='utf-8')
                if path.name == 'fence-guards.yml':  # a pull request that changes them runs their guard tests
                    for watched in ('pktmon-probe', 'qemu-dns-fence'):
                        text = text.replace("      - '.github/workflows/%s.yml'\n" % watched, '', 1)
                self.assertNotRegex(text, r'pktmon-probe|qemu-dns-fence|Disposable (?:pktmon|QEMU)|PKTMON_PROBE|QEMU_DNS_FENCE', path.name)

    def test_the_probe_reaches_no_qemu_dns_or_verdict_code(self):
        text = (T.HERE / 'pktmon_probe.py').read_text()
        self.assertNotRegex(text, r'set_dns|restore\(|Resolver|Qmp|install\(|preflight\(|evaluate|write_verdict|publish|experiment\(|subprocess\.|urllib|fence\.ps\(')
        self.assertEqual(re.findall(r'print\((.*)\)', text), ['line, flush=True', "'      | ' + m, flush=True", "'every guard and precondition passed; ' + NOTHING",
                                                              "str(e) if isinstance(e, F.Refused) else 'error ' + type(e).__name__",
                                                              'LEFT if left else CONFIRMED if confirmed else NOTHING'])


HOSTED = os.name == 'nt' and os.environ.get('GITHUB_ACTIONS') == 'true' and os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted'
# The runner supplies these itself; on a hosted Windows runner the tests below never set them, except to make one wrong.
RUNNERS_OWN = ('GITHUB_ACTIONS', 'RUNNER_ENVIRONMENT', 'RUNNER_OS', 'USERNAME', 'ImageOS', 'GITHUB_REPOSITORY')


class Children(unittest.TestCase):
    """Programs of this folder as child processes with the machine's own environment. Only what an ordinary CI run lacks is
    set: event, actor, ref, SHA, attempt, workflow file and marker. Elsewhere than on a hosted runner the runner's own
    values are set too."""
    STUBBED = "import sys; sys.path.insert(0, %r); import %s; %s"
    PASSED = 'every guard and precondition passed; nothing was started\n'
    MACHINE = {'owner data folder', 'pktmon', 'powershell.exe', 'zstd', 'elevation'}  # what a machine that is no hosted runner may lack

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.tmp = tmp.name

    def env(self, given, **change):
        """This process's environment with `given`, then `change` (None removes a name). As Windows does, names are matched
        without case, so none is there twice."""
        given = {**{k: v for k, v in given.items() if not (HOSTED and k in RUNNERS_OWN)}, **({} if HOSTED else {'RUNNER_TEMP': self.tmp}), **change}
        drop = {k.upper() for k in (*given, 'ARXCOVO_DNS_FENCE', 'REVIEWED_SHA', 'ARXCOVO_PKTMON_PROBE', 'PKTMON_PROBE_SHA', 'ARXCOVO_BOOT_CHECK', 'BOOT_CHECK_SHA', 'GITHUB_STEP_SUMMARY')}
        return {**{k: v for k, v in os.environ.items() if k.upper() not in drop}, **{k: v for k, v in given.items() if v is not None}}

    def children(self, cases):
        """[(name, child result)] of (name, arguments, environment) cases, a few at a time."""
        def one(case):
            return case[0], subprocess.run([sys.executable, '-I', '-B', *case[1]], env=case[2], cwd=T.ROOT, capture_output=True, text=True, timeout=60)
        with ThreadPoolExecutor(4) as pool:
            return list(pool.map(one, cases))

    def stub(self, module, code):
        return ['-c', self.STUBBED % (str(T.HERE), module, code)]

    def each_wrong(self, given, args):
        return self.children([('%s %s' % (k, v), args, self.env(given, **{k: v})) for k in given for v in (None, 'other')])


class RealEntry(Children):
    """The guards of the trial and the experiment. The probe runs in its `guard` mode, which stops after the checks. fence.py
    gets no output argument, so once its checks pass it refuses for that, before its first mkdir."""
    PROBE = [str(T.HERE / 'pktmon_probe.py'), 'guard']

    def test_the_probe_accepts_this_machine_through_its_real_entry(self):
        (_, r), = self.children([('real', self.PROBE, self.env(Guards.ENV))])
        if HOSTED:
            self.assertEqual((r.returncode, r.stdout, r.stderr), (0, self.PASSED, ''))
            return
        refused = re.fullmatch(r'refusing: precondition \((.*)\)\nnothing was started\n', r.stdout)  # past guard() in any case
        self.assertTrue(r.stdout == self.PASSED or refused and set(refused[1].split(',')) <= self.MACHINE, (r.stdout, r.stderr))

    def test_each_wrong_variable_alone_is_named_by_the_probe(self):
        named = {'GITHUB_SHA': 'PKTMON_PROBE_SHA', 'GITHUB_WORKFLOW_SHA': 'PKTMON_PROBE_SHA'}  # checked against each other
        results = self.each_wrong(Guards.ENV, self.PROBE)
        results += self.children([(k + ' set', self.PROBE, self.env(Guards.ENV, **{k: 'a' * 40})) for k in ('ARXCOVO_DNS_FENCE', 'REVIEWED_SHA')])
        self.assertEqual(len(results), 2 * 16 + 2)
        for name, r in results:
            key = name.split()[0]
            with self.subTest(name):
                self.assertEqual((r.returncode, r.stderr), (2, ''))
                self.assertRegex(r.stdout, r'\Arefusing: [^\n]* \(%s\)\nnothing was started\n\Z' % named.get(key, key))

    def test_each_missing_precondition_alone_is_named_by_the_probe(self):
        system = os.path.join(os.environ.get('SystemRoot', '/none'), 'System32')
        marked = Path(self.tmp) / 'marked'
        (marked / 'arx-pktmon-probe').mkdir(parents=True)
        (Path(self.tmp) / 'done' / 'arx-pktmon-probe.done').mkdir(parents=True)
        run = 'sys.exit(P.main(["guard"], P.os.environ))'
        cases = [('RUNNER_TEMP', self.PROBE, dict(RUNNER_TEMP=None)), ('RUNNER_TEMP', self.PROBE, dict(RUNNER_TEMP=os.path.join(self.tmp, 'none'))),
                 ('trial folder', self.PROBE, dict(RUNNER_TEMP=str(marked))), ('trial folder', self.PROBE, dict(RUNNER_TEMP=str(Path(self.tmp) / 'done'))),
                 ('owner data folder', self.stub('pktmon_probe as P', 'P.OWNER_DATA = %r; ' % self.tmp + run), {}),  # these two a hosted runner
                 ('elevation', self.stub('pktmon_probe as P', 'P.elevated = lambda: False; ' + run), {})]  # cannot really be in
        if os.name == 'nt':
            cases += [('powershell.exe', self.PROBE, dict(PATH=system)), ('pktmon', self.PROBE, dict(PATH=os.path.join(system, 'WindowsPowerShell', 'v1.0')))]
        for name, r in self.children([(n, args, self.env(Guards.ENV, **change)) for n, args, change in cases]):
            with self.subTest(name):
                refused = re.match(r'refusing: precondition \((.*)\)\n', r.stdout)
                self.assertTrue(refused, (r.stdout, r.stderr))
                got = set(refused[1].split(','))
                self.assertEqual(got if HOSTED else got - (self.MACHINE - {name}), {name})
                self.assertEqual(r.returncode, 1 if name == 'trial folder' else 2)  # there, something had begun

    def test_the_cleanup_step_is_not_kept_from_trying(self):
        folder = Path(self.tmp) / 'cleanup'
        (folder / 'arx-pktmon-probe').mkdir(parents=True)
        check = 'P.elevated = lambda: False; P.OWNER_DATA = %r; P.preconditions(P.os.environ, "leftovers"); print("may try")' % os.path.join(self.tmp, 'none')
        (_, r), = self.children([('no tools, not elevated', self.stub('pktmon_probe as P', check), self.env(Guards.ENV, PATH=self.tmp, RUNNER_TEMP=str(folder)))])
        self.assertEqual((r.stdout, r.stderr), ('may try\n', ''))

    def test_the_experiment_s_own_entry_reads_the_real_environment(self):
        fence_py, passed = [str(T.HERE / 'fence.py')], 'refusing: exactly one output folder is needed\n'
        (_, r), = self.children([('real', fence_py, self.env(T.Guards.MAIN))])
        self.assertEqual((r.returncode, r.stdout), (1, ''))
        refused = re.fullmatch(r'refusing: precondition \((.*)\)\n', r.stderr)  # past the guard in any case
        self.assertTrue(r.stderr == passed or not HOSTED and refused and set(refused[1].split(',')) <= self.MACHINE, r.stderr)
        results = self.each_wrong(T.Guards.MAIN, fence_py)
        self.assertEqual(len(results), 2 * 16)
        for name, r in results:
            key = name.split()[0]
            with self.subTest(name):
                self.assertEqual((r.returncode, r.stdout), (1, ''))
                if key in ('GITHUB_RUN_ATTEMPT', 'GITHUB_WORKFLOW_REF'):
                    got = set(re.fullmatch(r'refusing: precondition \((.*)\)\n', r.stderr)[1].split(','))
                    self.assertEqual(got if HOSTED else got - self.MACHINE, {key})
                else:
                    self.assertEqual(r.stderr, 'refusing: not the reviewed GitHub-hosted dispatch (%s)\n' % ('REVIEWED_SHA' if 'SHA' in key else key))

    def test_each_missing_precondition_alone_is_named_by_the_experiment(self):
        system = os.path.join(os.environ.get('SystemRoot', '/none'), 'System32')
        temp = Path(self.tmp) / 'begun'
        (temp / 'arx-dns-fence').mkdir(parents=True)
        fence_py, run = [str(T.HERE / 'fence.py')], 'sys.exit(fence.main([], fence.os.environ))'
        cases = [('RUNNER_TEMP', fence_py, dict(RUNNER_TEMP=None)), ('RUNNER_TEMP', fence_py, dict(RUNNER_TEMP=os.path.join(self.tmp, 'none'))), ('work folder', fence_py, dict(RUNNER_TEMP=str(temp))),
                 ('owner data folder', self.stub('fence', 'fence.OWNER_DATA = %r; ' % self.tmp + run), {}), ('elevation', self.stub('fence', 'fence.elevated = lambda: False; ' + run), {}),
                 ('zstd', self.stub('fence', 'fence.zstd = lambda: "none"; ' + run), {})]
        if os.name == 'nt':
            cases += [('powershell.exe', fence_py, dict(PATH=system)), ('pktmon', fence_py, dict(PATH=os.path.join(system, 'WindowsPowerShell', 'v1.0')))]
        for name, r in self.children([(n, args, self.env(T.Guards.MAIN, **change)) for n, args, change in cases]):
            with self.subTest(name):
                refused = re.fullmatch(r'refusing: precondition \((.*)\)\n', r.stderr)
                self.assertTrue(refused, r.stderr)
                got = set(refused[1].split(','))
                self.assertEqual((got if HOSTED else got - (self.MACHINE - {name}), r.returncode, r.stdout), ({name}, 1, ''))

    def test_a_copied_environment_loses_the_case_on_windows(self):
        """Why main() gets os.environ itself: the mistake that ended run 51601429993 before it began."""
        (_, r), = self.children([('copy', self.stub('pktmon_probe as P', 'sys.exit(P.main(["guard"], dict(P.os.environ)))'), self.env(Guards.ENV))])
        self.assertEqual('(ImageOS)' in r.stdout, os.name == 'nt', r.stdout)


if __name__ == '__main__':
    unittest.main()
