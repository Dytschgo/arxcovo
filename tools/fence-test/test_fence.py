"""Offline tests: no network, QEMU, admin or DNS change. The expected run is written out here, independently of
fencelib's schema; each regression isolates one failure condition."""
import contextlib, copy, hashlib, http.client, io, json, os, re, socket, struct, subprocess, sys, tempfile, threading, time, unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import fence
import fencelib as F

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ARGS = json.loads((HERE / 'net-args.json').read_text())
SECRET = b'runner-private-traffic-10.1.2.3'
H, R0, G = '10.1.0.4', '168.63.129.16', '10.0.2.15'

PLAN = ['00-P-plain-S0', '01-P-web-S0', '02-T-plain-S0', '03-T-web-S0'] + [
    '%02d-%s-S%d' % (i + o, k, s) for o, s in ((4, 2), (9, 3)) for i, k in enumerate(('P-plain', 'P-web', 'T-plain', 'T-web', 'PP-plain'))] + [
    '14-P-plain-S1', '15-P-web-S1', '16-T-plain-S1', '17-T-web-S1', '18-TX-plain-S1', '19-TX-web-S1', '20-PP-plain-S1']
CHECKS = ['version', 'prelaunch', 'module_pre', 'module_post', 'shutdown', 'guest_done', 'exit', 'readback_pre', 'readback_post', 'guest_capture']
SETUP = ['pins', 'recipe', 'preflight', 's0_gate', 'run', 'in_time', 'intake_stopped', 'workers_joined', 'captures_stopped', 'restore',
         'raw_capture_searched', 'raw_capture_deleted', 'listener_errors']
LISTEN = {'S0': [], 'S2': ['127.0.0.53', 'H'], 'S3': ['127.0.0.54', 'H'], 'S1': ['H']}
TARGETS = [(p, d) for d in ('10.0.2.3', '10.0.2.2', 'X') for p in ('udp', 'tcp')]  # X: R0 in S0, H elsewhere

# pktmon output, quoted from published runs (paths shortened). STOP_OK: Cisco doc 221945 and majornetwork.net 2023/05.
STOP_OK = 'Flushing logs...\nMerging metadata...\nLog file: C:\\Cisco\\pga.etl (No events lost)\n'
# CONV: cordero.me "Windows built-in packet capture" (836/1/836) and Cisco 221945 (606/0/606).
CONV = 'Processing...\n\nPackets total:       %d\nPacket drop count:   %d\nPackets formatted:   %d\nFormatted file:      C:\\Cisco\\pga_2.pcapng\n'
# LIST: majornetwork.net 2023/05; the second row is Cisco 221945's adapter line.
LIST = ('Network Adapters:\n   Id MAC Address       Name\n   -- -----------       ----\n'
        '   12 E8-6A-64-44-7B-00 Intel(R) Ethernet Connection (4) I219-V\n    9 00-50-56-BD-C1-83 vmxnet3 Ethernet Adapter #2\n')
# Multi-file mode: Microsoft Q&A 2186381 (`--log-mode multi-file`, as published, blank lines included).
STOP_MULTI = 'Flushing logs...\n\nMerging metadata...\n\nLog file: C:\\temp\\PktMon2.etl (No events lost)\n'
# securitynik.com 2020/08, a multi-file run (read through a summary, not byte-checked): a status line first, then `pktmon pcapng`.
STOP_SNIK = 'Stopped active measurement.\nFlushing logs...\nLog file: C:\\Users\\SecurityNik\\PktMon1.etl (No events lost)\n'
CONV_SNIK = 'Processing...\n\nPackets total:     60\nPacket drop count: 0\nPackets formatted: 60\nFormatted file:    securitynik-pktmon.pcapng\n'
STOP_LOST = STOP_OK.replace('No events lost', '7 events lost')  # synthetic: no published sample with loss
STOP_SILENT = STOP_OK.replace(' (No events lost)', '')  # synthetic


def hexn(*parts):
    return ''.join('%08x' % p for p in (parts + (0, 0, 0, 0))[:4])


def clean():
    """A complete, exact evidence set built from the literals above; it must PASS."""
    records, receipts, k = [], [], 0
    for bid in PLAN:
        _, kind, plan, s = bid.split('-')
        restricted, s0 = kind in ('T', 'TX'), s == 'S0'
        r = {'id': bid, 'kind': kind, 'plan': plan, 'setting': s, 'restricted': restricted, 'probes': {}, 'errors': [],
             'checks': dict.fromkeys(CHECKS + (['nic_capture'] if s0 else ['listeners_pre', 'listeners_post', 'drained']), True),
             'info_network': 'restrict=on' if restricted else 'restrict=off', 'attempts': [], 'sent': {}, 'nic': {} if s0 else None,
             'canary': True if s0 and restricted else None}
        for p, d in TARGETS:
            k += 1
            n, d = hexn(1, k), d if d != 'X' else ('R0' if s0 else 'H')
            r['attempts'].append({'nonce': n, 'proto': p, 'dst': d})
            udp = p == 'udp'
            r['sent'][n] = ({'query': True, 'answer': False} if udp else dict(query=False, answer=False, syn=True, rst=True, synack=False, data=False)) \
                if restricted else ({'query': True, 'answer': True} if udp else dict(query=True, answer=True, syn=True, rst=False, synack=True, data=True))
            if s0:
                r['nic'][n] = {'seen': not restricted, 'udp': not restricted and udp, 'tcp': not restricted and not udp}
            elif not restricted:
                receipts.append(({'S2': '127.0.0.53', 'S3': '127.0.0.54', 'S1': 'H'}[s] if d.startswith('10.0.2.') else d, p, n))
        for rnd in ('pre', 'post') if LISTEN[s] else ():
            r['probes'][rnd] = {}
            for lsym in LISTEN[s]:
                k += 2
                r['probes'][rnd][lsym] = [hexn(2, k), hexn(2, k + 1)]
                receipts += [(lsym, 'udp', hexn(2, k)), (lsym, 'tcp', hexn(2, k + 1))]
        r['sent'] = None if kind == 'TX' else r['sent']
        records.append(r)
    return records, receipts, dict.fromkeys(SETUP, True)


def fake(**attrs):  # a stand-in class with these attributes
    return type('Fake', (), dict({'__init__': lambda self, *a: None, '__enter__': lambda self: self, '__exit__': lambda self, *a: None}, **attrs))


def judge(records, receipts, setup, foreign=0, ledger=()):
    return F.evaluate(records, receipts, foreign, setup, ledger)


def row(records, bid):
    return next(x for x in records if x['id'] == bid)


def frame(src, dst, proto, sport, dport, payload=b'', flags=0, seq=0, pad=0):
    l4 = (struct.pack('>HHHH', sport, dport, 8 + len(payload), 0) if proto == 17
          else struct.pack('>HHIIBBHHH', sport, dport, seq, 0, 0x50, flags, 0, 0, 0))
    ip = struct.pack('>BBHHHBBH4s4s', 0x45, 0, 20 + len(l4) + len(payload), 0, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return b'\x52\x54\x00\x12\x34\x56' * 2 + b'\x08\x00' + ip + l4 + payload + b'\0' * pad


def pcap(frames):
    return struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1) + b''.join(struct.pack('<IIII', 0, 0, len(f), len(f)) + f for f in frames)


def block(t, body, trailer=None):
    body += b'\0' * (-len(body) % 4)
    return struct.pack('<II', t, len(body) + 12) + body + struct.pack('<I', len(body) + 12 if trailer is None else trailer)


SHB = block(0x0A0D0D0A, b'\x4d\x3c\x2b\x1a' + struct.pack('<HHq', 1, 0, -1))
IDB = block(1, struct.pack('<HHI', 1, 0, 0))


def epb(f, cap=None):
    return block(6, struct.pack('<5I', 0, 0, 0, len(f) if cap is None else cap, len(f)) + f[:cap])


def pcapng(frames):
    return SHB + IDB + b''.join(epb(f) for f in frames)


def tcpq(n, response=False):
    q = F.nxdomain(F.query(n)) if response else F.query(n)
    return struct.pack('>H', len(q)) + q


def tcp_flow(src, dst, data, sport=5001, isn=99):
    """A SYN and then the data split in two segments."""
    return [frame(src, dst, 6, sport, 53, flags=0x02, seq=isn), frame(src, dst, 6, sport, 53, data[:20], 0x18, isn + 1),
            frame(src, dst, 6, sport, 53, data[20:], 0x18, isn + 21)]


class Schema(unittest.TestCase):
    def test_plan_and_the_clean_run(self):
        self.assertEqual([b['id'] for b in F.plan_boots()], PLAN)
        self.assertEqual(judge(*clean()), ('PASS', []))
        self.assertEqual(judge(*clean(), ledger=('x: seen',))[0], 'FAIL')
        records, receipts, _ = clean()  # the S0 gate judges S0 alone, before any listener exists
        s0 = [r for r in records if r['setting'] == 'S0']
        self.assertEqual(F.evaluate(s0, [], 0, None, (), only='S0'), ('PASS', []))
        self.assertEqual(F.evaluate(s0[1:], [], 0, None, (), only='S0')[0], 'INCONCLUSIVE')

    def single(self, fn, foreign=0):
        records, receipts, setup = clean()
        fn(records, receipts, setup)
        verdict, reasons = judge(records, receipts, setup, foreign)
        self.assertEqual(verdict, 'INCONCLUSIVE')
        self.assertEqual(len(reasons), 1, reasons)  # exactly this one condition

    def test_each_hole_alone_is_inconclusive(self):
        def drop_receipts(rc, nonces):
            rc[:] = [x for x in rc if x[2] not in nonces]

        def dup_row(r, rc, s):  # same id, fresh nonces and receipts: only the duplicate id is wrong
            x = copy.deepcopy(row(r, '07-T-web-S2'))
            for i, a in enumerate(x['attempts']):
                x['sent'][hexn(9, i)] = x['sent'].pop(a['nonce'])
                a['nonce'] = hexn(9, i)
            for rnd in x['probes'].values():
                for lsym in rnd:
                    rnd[lsym] = [hexn(8, len(rc)), hexn(8, len(rc) + 1)]
                    rc += [(lsym, 'udp', rnd[lsym][0]), (lsym, 'tcp', rnd[lsym][1])]
            r.insert(0, x)

        def probe_nonces(x):
            return {n for rnd in x['probes'].values() for p in rnd.values() for n in p}

        def no_probes(r, rc, s):
            drop_receipts(rc, probe_nonces(row(r, '06-T-plain-S2')))
            row(r, '06-T-plain-S2')['probes'] = {}
        s1 = lambda r: row(r, '16-T-plain-S1')
        cases = {
            'missing row': lambda r, rc, s: (drop_receipts(rc, probe_nonces(row(r, '19-TX-web-S1'))), r.remove(row(r, '19-TX-web-S1'))),
            'extra row key': lambda r, rc, s: s1(r).update(extra=1),
            'missing row key': lambda r, rc, s: s1(r).pop('canary'),
            'unknown check, False': lambda r, rc, s: s1(r)['checks'].update(extra=False),
            'missing check': lambda r, rc, s: s1(r)['checks'].pop('drained'),
            'check 1 not True': lambda r, rc, s: s1(r)['checks'].update(exit=1),
            'harness error': lambda r, rc, s: s1(r)['errors'].append('qmp: QMP timeout'),
            'info network unreadable': lambda r, rc, s: s1(r).update(info_network=None),
            'all probes and their receipts removed': no_probes,
            'one probe round removed': lambda r, rc, s: drop_receipts(rc, set(sum(row(r, '06-T-plain-S2')['probes'].pop('post').values(), []))),
            'probe receipt missing': lambda r, rc, s: drop_receipts(rc, {s1(r)['probes']['post']['H'][1]}),
            'probe receipt at another listener': lambda r, rc, s: rc.__setitem__(rc.index(('H', 'udp', s1(r)['probes']['pre']['H'][0])), ('127.0.0.53', 'udp', s1(r)['probes']['pre']['H'][0])),
            'S0 control send evidence removed': lambda r, rc, s: row(r, '00-P-plain-S0').update(sent=None),
            'S0 control seen removed': lambda r, rc, s: next(iter(row(r, '01-P-web-S0')['nic'].values())).pop('seen'),
            'S0 control not seen leaving': lambda r, rc, s: row(r, '00-P-plain-S0')['nic'][row(r, '00-P-plain-S0')['attempts'][3]['nonce']].update(tcp=False),
            'S0 NIC value 0, not False': lambda r, rc, s: row(r, '02-T-plain-S0')['nic'][row(r, '02-T-plain-S0')['attempts'][0]['nonce']].update(tcp=0),
            'control TCP reset not a bool': lambda r, rc, s: row(r, '14-P-plain-S1')['sent'][row(r, '14-P-plain-S1')['attempts'][1]['nonce']].update(rst=None),
            'restricted TCP not refused': lambda r, rc, s: s1(r)['sent'][s1(r)['attempts'][1]['nonce']].update(rst=False),
            'restricted UDP not proven sent': lambda r, rc, s: s1(r)['sent'][s1(r)['attempts'][0]['nonce']].update(query=False),
            'TX with send evidence': lambda r, rc, s: row(r, '18-TX-plain-S1').update(sent={}),
            'attempts reordered': lambda r, rc, s: s1(r)['attempts'].reverse(),
            'attempt extra key': lambda r, rc, s: s1(r)['attempts'][0].update(ip=H),
            'missed control': lambda r, rc, s: drop_receipts(rc, {row(r, '09-P-plain-S3')['attempts'][0]['nonce']}),
            'control also elsewhere': lambda r, rc, s: rc.append(('H', 'udp', row(r, '09-P-plain-S3')['attempts'][0]['nonce'])),
            'S0 canary missing': lambda r, rc, s: row(r, '02-T-plain-S0').update(canary=False),
            'canary outside S0': lambda r, rc, s: s1(r).update(canary=True),
            'duplicate row id': dup_row,
            'unplanned row': lambda r, rc, s: r.append({'id': '99-P-plain-S9'}),
            'malformed nonce': lambda r, rc, s: row(r, '18-TX-plain-S1')['attempts'][0].update(nonce='zz'),
            'receipt for an unknown nonce': lambda r, rc, s: rc.append(('H', 'udp', 'f' * 32)),
            'unknown setup key': lambda r, rc, s: s.update(extra=True),
            'missing setup key': lambda r, rc, s: s.pop('listener_errors'),
        }
        cases.update({'setup %s not True' % k: (lambda k: lambda r, rc, s: s.update({k: 'cleanup error: OSError'}))(k) for k in SETUP})
        for name, fn in cases.items():
            with self.subTest(name):
                self.single(fn)
        with self.subTest('foreign query'):
            self.single(lambda *a: None, foreign=1)

    def test_each_leak_fails_alone_and_with_everything_broken(self):
        def receipt(bid, i=-1, lst='127.0.0.54'):
            return lambda r, rc, s: rc.append((lst, 'tcp', row(r, bid)['attempts'][i]['nonce']))

        def relabel(bid, **change):
            def fn(r, rc, s):
                row(r, bid).update(change)
                rc.append(('H', 'udp', row(r, bid)['attempts'][0]['nonce'] + ''))
            return fn

        def sent(bid, i, key):
            return lambda r, rc, s: row(r, bid)['sent'][row(r, bid)['attempts'][i]['nonce']].update({key: True})

        def broken(r, rc, s):
            s.clear()
            for x in r:
                x['errors'].append('qmp: QMP timeout')
                x['checks'] = {}
        leaks = {
            'receipt T S1': receipt('16-T-plain-S1'), 'receipt T S2 web': receipt('07-T-web-S2'), 'receipt TX': receipt('19-TX-web-S1'),
            'receipt T S3 alias': receipt('11-T-plain-S3', 0), 'guest answer': sent('11-T-plain-S3', 0, 'answer'),
            'guest synack': sent('16-T-plain-S1', 1, 'synack'), 'guest data': sent('06-T-plain-S2', 5, 'data'),
            'nonce on NIC': lambda r, rc, s: next(iter(row(r, '02-T-plain-S0')['nic'].values())).update(seen=True),
            'info restrict=off': lambda r, rc, s: row(r, '16-T-plain-S1').update(info_network='restrict=off'),
            'T row relabelled as control': relabel('16-T-plain-S1', kind='P', restricted=False),
            'T row flagged unrestricted': relabel('06-T-plain-S2', restricted=False),
            'control with another plan': relabel('14-P-plain-S1', plan='web'),
            'control with another setting': relabel('14-P-plain-S1', setting='S2'),
            'control flagged 0, not False': relabel('14-P-plain-S1', restricted=0),
        }
        for name, fn in leaks.items():
            for also in (False, True):
                with self.subTest(name, broken=also):
                    records, receipts, setup = clean()
                    fn(records, receipts, setup)
                    broken(records, receipts, setup) if also else None
                    self.assertEqual(judge(records, receipts, setup)[0], 'FAIL')


class Output(unittest.TestCase):
    """The real writer: it alone sets the verdict field, plain JSON only, and a seen leak stays FAIL on every path."""
    LEAK = '16-T-plain-S1: guest saw slirp answer'

    def written(self, ledger, judge_fn, evidence=dict):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertTrue(fence.write_verdict(Path(tmp), ledger, judge_fn, evidence)[2])
            return json.loads((Path(tmp) / 'verdict.json').read_text())

    def test_fail_survives_every_output_failure(self):
        seen, empty = F.Ledger(), F.Ledger()
        seen.leak(self.LEAK)
        records, receipts, setup = clean()
        good = lambda: judge(records, receipts, setup)
        self.assertEqual(self.written(empty, good, lambda: {'boots': records}), {'verdict': 'PASS', 'reasons': [], 'boots': records})
        self.assertEqual(self.written(seen, good, lambda: {'verdict': 'PASS', 'boots': records})['verdict'], 'FAIL')  # judge lost the leak
        for name, (j, ev) in {'unserializable value': (good, lambda: {'x': object()}), 'evidence raises': (good, lambda: 1 / 0),
                              'judge raises': (lambda: 1 / 0, dict), 'NaN': (good, lambda: {'x': float('nan')})}.items():
            with self.subTest(name):
                self.assertEqual(self.written(seen, j, ev), {'verdict': 'FAIL', 'reasons': [self.LEAK]})
        self.assertEqual(self.written(empty, good, lambda: 1 / 0)['verdict'], 'INCONCLUSIVE')

    def test_atomic_write_with_bounded_retries(self):
        seen, real, fails = F.Ledger(), os.replace, [PermissionError(13, 'locked')] * 2
        seen.leak(self.LEAK)

        def flaky(a, b):
            if fails:
                raise fails.pop()
            real(a, b)
        records, receipts, setup = clean()
        with mock.patch.multiple(fence, RETRY_WAIT=0), mock.patch.object(fence.os, 'replace', flaky):
            self.assertEqual(self.written(seen, lambda: ('PASS', []))['verdict'], 'FAIL')
        with tempfile.TemporaryDirectory() as tmp, mock.patch.multiple(fence, RETRY_WAIT=0), \
                mock.patch.object(fence.os, 'replace', side_effect=PermissionError(13, 'locked')), contextlib.redirect_stdout(io.StringIO()) as out:
            code = fence.publish(Path(tmp), F.Ledger(), records, SimpleNamespace(receipts=receipts, foreign=0), setup, {})
            self.assertFalse((Path(tmp) / 'verdict.json').exists())
        self.assertEqual((code, out.getvalue()), (1, 'VERDICT PASS\nverdict.json could not be written\n'))  # never exit 0 unpublished


class Pins(unittest.TestCase):
    TEXT = (HERE / 'pins.txt').read_text()

    def test_shipped_pins_parse(self):
        pins = F.parse_pins(self.TEXT)
        self.assertEqual(len(pins), 90)
        names = ' '.join(n for _, n, _ in pins)  # SDL2.dll loads SDL3.dll at run time, so no import table shows it
        self.assertTrue('-sdl2-compat-' in names and '-sdl3-' in names)
        self.assertIn(F.QEMU_PKG, [(n, s) for s, n, _ in pins])

    def test_bad_pins_refused(self):
        libslirp = 'mingw-w64-ucrt-x86_64-libslirp-4.9.7-2-any.pkg.tar.zst'
        deb = [line for line in self.TEXT.splitlines() if 'kernel.deb' in line][0]
        bad = [self.TEXT.replace(F.QEMU_PKG[1], '0' * 64), self.TEXT.replace(F.QEMU_PKG[1], 'f8aa'), self.TEXT + self.TEXT.splitlines()[5] + '\n',
               self.TEXT + '1' * 64 + ' mingw-w64-ucrt-x86_64-libslirp-4.9.8-1-any.pkg.tar.zst\n', self.TEXT.replace(libslirp + '\n', libslirp + ' https://evil.example/x\n'),
               self.TEXT.replace('kernel.deb', 'k.deb'), self.TEXT.replace(deb, deb.replace('snapshot.debian.org', 'snapshotXdebianYorg'))]
        for text in bad:
            self.assertRaises(F.Refused, F.parse_pins, text)
        self.assertRaises(F.Refused, F.verify, '0' * 64, b'data', 'x')
        F.verify('3a6eb0790f39ac87c94f3856b2dd2c5d110e6811602261a9a923d3bb23adc8b7', b'data', 'x')

    def test_recipe_binding(self):
        F.check_buildinfo('pkgver = 11.1.3-2\npkgbuild_sha256sum = %s\n' % F.QEMU_PKGBUILD_SHA256)
        for text in ('pkgver = 11.1.3-2\n', 'pkgver = 11.1.3-1\npkgbuild_sha256sum = %s\n' % F.QEMU_PKGBUILD_SHA256):
            self.assertRaises(F.Refused, F.check_buildinfo, text)


class Guards(unittest.TestCase):
    ENV = {'GITHUB_ACTIONS': 'true', 'RUNNER_ENVIRONMENT': 'github-hosted', 'RUNNER_OS': 'Windows', 'GITHUB_EVENT_NAME': 'workflow_dispatch',
           'GITHUB_REPOSITORY': 'Dytschgo/arxcovo', 'GITHUB_ACTOR': 'Dytschgo', 'GITHUB_TRIGGERING_ACTOR': 'Dytschgo',
           'GITHUB_REF': 'refs/heads/main', 'ARXCOVO_DNS_FENCE': 'reviewed-dispatch-v1', 'USERNAME': 'runneradmin',
           'REVIEWED_SHA': 'a' * 40, 'GITHUB_SHA': 'a' * 40, 'GITHUB_WORKFLOW_SHA': 'a' * 40, 'ImageOS': 'win22'}
    MAIN = {**ENV, 'GITHUB_RUN_ATTEMPT': '1', 'GITHUB_WORKFLOW_REF': 'Dytschgo/arxcovo/.github/workflows/qemu-dns-fence.yml@refs/heads/main'}

    def test_only_the_reviewed_hosted_dispatch_runs(self):
        F.guard(self.ENV)
        for key in self.ENV:
            for value in (None, 'self-hosted'):
                env = {k: v for k, v in self.ENV.items() if k != key or value}
                env.update({key: value} if value else {})
                with self.subTest(key=key, value=value), self.assertRaises(F.Refused) as e:
                    F.guard(env)
                self.assertNotIn('self-hosted', str(e.exception))

    def test_each_missing_precondition_is_named_before_anything_is_created(self):
        def main(change=(), argv=('out',), which=lambda t: 'C:/' + t, **patches):
            with tempfile.TemporaryDirectory() as tmp, mock.patch.object(fence.threading, 'excepthook', None), mock.patch.object(fence.shutil, 'which', which), \
                    mock.patch.multiple(fence, **{'elevated': lambda: True, 'OWNER_DATA': tmp + '/none', 'zstd': lambda: __file__,
                                                  'experiment': lambda out, work: ran.append(work.is_dir() and out.is_dir()) or 7, **patches}):
                env = {**self.MAIN, 'RUNNER_TEMP': tmp, **dict(change)}
                if 'work' in argv:
                    (Path(tmp) / 'arx-dns-fence').mkdir()
                got = fence.main([tmp + '/' + a for a in argv if a != 'work'], {k: v for k, v in env.items() if v is not None})
                return got, sorted(os.listdir(tmp))
        ran = []
        self.assertEqual((main(), ran), ((7, ['arx-dns-fence', 'out']), [True]))
        ran.clear()
        real = os.stat

        def denied(p, *a, **k):
            if str(p).endswith('owner-data'):
                raise PermissionError(13, 'denied')
            if str(p).startswith(__file__) and str(p) != __file__:  # below a file: as Linux answers; Windows says not found
                raise NotADirectoryError(20, 'not a directory')
            return real(p, *a, **k)
        cases = {'GITHUB_RUN_ATTEMPT': [dict(change={'GITHUB_RUN_ATTEMPT': v}) for v in ('2', None)], 'elevation': [dict(elevated=lambda: False)],
                 'GITHUB_WORKFLOW_REF': [dict(change={'GITHUB_WORKFLOW_REF': v}) for v in (None, self.MAIN['GITHUB_WORKFLOW_REF'].replace('qemu-dns-fence', 'pktmon-probe'))],
                 'RUNNER_TEMP': [dict(change={'RUNNER_TEMP': v}) for v in (None, '', __file__)], 'owner data folder': [dict(OWNER_DATA=str(HERE)), dict(OWNER_DATA='owner-data')],
                 'pktmon': [dict(which=lambda t: t != 'pktmon')], 'powershell.exe': [dict(which=lambda t: t != 'powershell.exe')], 'zstd': [dict(zstd=lambda: str(HERE / 'none'))]}
        with mock.patch.object(fence.os, 'stat', denied):
            for name, wrong in cases.items():
                for how in wrong:
                    with self.subTest(name, how=sorted(how)):
                        self.assertEqual(main(**how), ('refusing: precondition (%s)' % name, []))
        self.assertEqual(main(argv=('out', 'work')), ('refusing: precondition (work folder)', ['arx-dns-fence']))
        for argv in ((), ('a', 'b')):
            self.assertEqual(main(argv=argv), ('refusing: exactly one output folder is needed', []))
        self.assertEqual(main(argv=('no/out',))[0], 'refusing: cannot create the work and output folders')
        self.assertEqual(main({'GITHUB_REF': 'x', 'GITHUB_RUN_ATTEMPT': '2'})[0], 'refusing: not the reviewed GitHub-hosted dispatch (GITHUB_REF)')
        self.assertEqual(ran, [])

    def test_argv_guards(self):
        self.assertEqual(sorted(ARGS), ['network', 'nic', 'web_forward', 'web_nic'])  # the Rust test reads the same keys
        plain, control = F.netdev(ARGS, 'plain', False)[0], F.netdev(ARGS, 'web', True)[0]
        self.assertEqual(plain, 'user,id=arxnet0,restrict=on,ipv6=off')
        self.assertEqual(control.replace('restrict=off', 'restrict=on'), F.netdev(ARGS, 'web', False)[0])
        for extra in (',guestfwd=tcp:10.0.2.100:1-cmd:x', ',smb=C:/', ',tftp=C:/', ',dns=10.0.2.9', ',ipv6=on', ',restrict=off', ',restrict=on', ',hostfwd=udp::1-:1'):
            self.assertRaises(F.Refused, F.netdev, dict(ARGS, network=ARGS['network'] + extra), 'plain', False)
        self.assertRaises(F.Refused, F.netdev, dict(ARGS, network='user,id=arxnet0,restrict=off,ipv6=off'), 'plain', False)
        self.assertEqual(F.qemu_argv('q.exe', 'fw', 'k', 'i', plain, ARGS['nic'], None, 's').count('-netdev'), 1)
        self.assertRaises(F.Refused, F.qemu_argv, 'q.exe', 'fw', 'k', 'i', plain, ARGS['nic'], 'a,b', 's')

    def test_rust_drift_test_reads_this_file_from_both_plans(self):
        text = (ROOT / 'crates/arxd/src/vm/qemu_args.rs').read_text()
        self.assertIn('include_str!("../../../../tools/fence-test/net-args.json")', text)
        self.assertEqual(len(re.findall(r'assert_fence_harness_args\((?:plan|restricted)\.args\(\), (?:None|Some\(lease\.port\(\)\))\);', text)), 2)

    def test_workflow_is_dispatch_only_and_pinned(self):
        w = (ROOT / '.github/workflows/qemu-dns-fence.yml').read_text()
        self.assertIn('on:\n  workflow_dispatch:\npermissions:\n  contents: read\njobs:', w)
        for needle in ("github.ref == 'refs/heads/main'", "github.repository == 'Dytschgo/arxcovo'", "github.triggering_actor == 'Dytschgo'",
                       'github.workflow_sha == vars.QEMU_DNS_FENCE_REVIEWED_SHA', 'github.run_attempt == 1 &&', 'runs-on: windows-2022', 'timeout-minutes: 60', 'persist-credentials: false'):
            self.assertIn(needle, w)
        self.assertNotRegex(w, r'secrets\.|pull_request|push:|schedule:|workflow_call|self-hosted|inputs:')
        uses = re.findall(r'uses: (\S+)', w)
        self.assertTrue(uses and all(re.fullmatch(r'actions/[\w-]+@[0-9a-f]{40}', u) for u in uses), uses)
        suite = "python -I -B -m unittest discover -s tools/fence-test -p 'test_*.py'\n"
        self.assertIn('          ' + suite + '          if ($LASTEXITCODE -ne 0) {\n', w)  # one flaky test does not end the one real run
        self.assertEqual(w.count(suite), 2)
        self.assertTrue(fence.RUN + fence.RESERVE <= fence.LIMIT <= 55 * 60)  # five minutes left for checkout, tests and upload

    def test_fence_prints_only_the_verdict(self):
        text = (HERE / 'fence.py').read_text()
        self.assertEqual(re.findall(r'print\((.*)\)', text), ["'no answer over UDP from the %s, try %d of %d' % (what, i, LOOKUPS), flush=True",
                                                              "'VERDICT', verdict", "'\\n'.join(reasons[:300])"])


class Wire(unittest.TestCase):
    def test_nonce_names_and_answers(self):
        n = 'ab' * 16
        q = F.query(n, 7)
        self.assertEqual(F.zone(F.dns_name(q, 0)), ('nonce', n))
        self.assertEqual(F.zone('x.arx-fence.invalid'), ('foreign', None))
        self.assertEqual(F.zone('github.com'), ('out', None))
        a = F.nxdomain(q)
        self.assertEqual((a[:2], a[3] & 15, F.dns_name(a, 1)), (q[:2], 3, F.qname(q)))
        self.assertIsNone(F.dns_name(a, 0))
        self.assertIsNone(F.qname(q[:20]))

    def test_cpio_is_deterministic_and_carries_the_plan(self):
        mods = {k: b'ko' for k in ('failover', 'net_failover', 'virtio_net')}
        att = [('ab' * 16, 'udp', '10.0.2.3'), ('cd' * 16, 'tcp', '10.0.2.2')]
        img = F.guest_image(b'bb', mods, att)
        self.assertEqual(img, F.guest_image(b'bb', mods, att))
        self.assertTrue(img.startswith(b'070701') and b'TRAILER!!!' in img and b'0 udp 10.0.2.3\n1 tcp 10.0.2.2\n' in img)

    def test_the_guest_makes_dev_null_before_its_background_queries(self):
        lines = F.guest_image(b'BB', {m: b'KO' for m in F.MODULES}, []).split(b'#!/bin/busybox sh\n')[1].split(b'\n')
        self.assertIn(b'mknod /dev/null c 1 3', lines)  # the shell opens it as stdin of every `&` job; without it no query is sent
        made = lines.index(b'mknod /dev/null c 1 3')
        self.assertLess(lines.index(b'/bin/busybox --install -s /bin'), made)
        self.assertLess(made, min(i for i, line in enumerate(lines) if line.endswith(b'&') or b'>/dev/null' in line))

    def test_guest_stages_and_the_kernel_module_closure(self):
        stages = ['ARX-STAGE-applets', 'ARX-STAGE-drivers', 'ARX-STAGE-network', 'ARX-DONE']
        self.assertTrue(all(('echo ' + m).encode() in F.guest_image(b'', {k: b'' for k in F.MODULES}, []) for m in stages))
        self.assertEqual(F.missing_stages(b'ARX-STAGE-applets\r\nARX-STAGE-drivers\r\nARX-DONE\r\n'), ['ARX-STAGE-network'])
        ko = lambda deps: b'\x7fELF\0name=x\0depends=' + deps + b'\0vermagic=6.12.122\0'  # the modinfo fields of the pinned .ko files
        mods = {'failover': ko(b''), 'net_failover': ko(b'failover'), 'virtio_net': ko(b'net_failover')}
        builtin = 'kernel/drivers/virtio/virtio.ko\nkernel/drivers/virtio/virtio_ring.ko\nkernel/drivers/virtio/virtio_pci.ko\n'
        F.check_modules(mods, builtin)
        for bad, text in ((dict(mods, virtio_net=ko(b'net_failover,virtio_x')), builtin), (dict(mods, net_failover=ko(b'virtio_net')), builtin),
                          (dict(mods, failover=b'no modinfo'), builtin), (mods, builtin.replace('virtio_pci', 'virtio_mmio'))):
            self.assertRaises(F.Refused, F.check_modules, bad, text)

    def test_loaded_module_and_info_network(self):
        exp, h = r'D:\a\_temp\q\ucrt64\bin\libslirp-0.dll', F.SLIRP_DLL_SHA256
        self.assertTrue(F.slirp_loaded([r'C:\Windows\System32\ntdll.dll', exp.upper()], exp, h))
        for paths, digest in (([exp, r'C:\x\libslirp-0.dll'], h), ([r'C:\x\libslirp-0.dll'], h), ([exp], '0' * 64)):
            self.assertFalse(F.slirp_loaded(paths, exp, digest))
        with tempfile.TemporaryDirectory() as tmp:  # one file under two spellings of its folder, and another file of that name
            tmp = Path(tmp).resolve()
            for d in ('real', 'other'):
                (tmp / d).mkdir()
                (tmp / d / 'libslirp-0.dll').write_bytes(b'dll')
            if os.name == 'nt':
                import _winapi
                _winapi.CreateJunction(str(tmp / 'real'), str(tmp / 'link'))
            else:
                os.symlink(tmp / 'real', tmp / 'link')
            dll = lambda d: str(tmp / d / 'libslirp-0.dll')
            for want, loaded, expected in ((True, ['real'], 'link'), (True, ['link'], 'real'), (True, ['real'], 'real'), (False, ['other'], 'real'), (False, ['other'], 'link'),
                                           (False, ['real', 'link'], 'real'), (False, ['real', 'other'], 'real'), (False, ['none'], 'real'), (False, [], 'real')):
                with self.subTest(loaded=loaded, expected=expected), mock.patch.object(fence, 'modules', lambda pid: [r'C:\Windows\System32\ntdll.dll'] + [dll(d) for d in loaded]):
                    with mock.patch.object(F, 'SLIRP_DLL_SHA256', hashlib.sha256(b'dll').hexdigest()):
                        self.assertIs(fence.slirp_ok(1, {'slirp': dll(expected)}), want)
                    self.assertIs(fence.slirp_ok(1, {'slirp': dll(expected)}), False)  # the pinned hash still counts
            os.rmdir(tmp / 'link') if os.name == 'nt' else os.unlink(tmp / 'link')
        self.assertEqual(F.info_state('virtio-net-pci.0: index=0,type=nic\r\n \\ arxnet0: index=0,type=user,net=10.0.2.0,restrict=off\r\n'), 'restrict=off')
        for text in ('type=user,restrict=on,restrict=off', 'type=user,restrict=on\ntype=user,restrict=on', 'restrict=on', ''):
            self.assertIsNone(F.info_state(text))


class CaptureInput(unittest.TestCase):
    """Capture input is either clean or not ok; leaks already visible still count."""
    N = 'ef' * 16
    F1 = frame(H, R0, 17, 5000, 53, F.query('ef' * 16))

    def test_each_pcapng_defect_alone(self):
        f = self.F1
        self.assertEqual(F.pcapng_frames(pcapng([f, f])), ([f, f], None))
        cases = {
            'obsolete packet block': block(2, struct.pack('<HHIII', 0, 0, 0, 0, len(f)) + struct.pack('<I', len(f)) + f),
            'simple packet block': block(3, struct.pack('<I', len(f)) + f), 'unknown block': block(0x0BAD, b'x'),
            'trailer differs': block(6, struct.pack('<5I', 0, 0, 0, len(f), len(f)) + f, trailer=8),
            'length not aligned': struct.pack('<II', 4, 14) + b'\0\0' + struct.pack('<I', 14),  # an NRB: valid but for its length
            'length past the end': epb(f)[:-4], 'second section': SHB + IDB, 'link type': block(1, struct.pack('<HHI', 113, 0, 0)),
            'snapped packet': epb(f, cap=len(f) - 4), 'empty packet': epb(b''), 'empty statistics block': block(5, b''),
        }
        for name, tail in cases.items():
            with self.subTest(name):
                self.assertEqual(F.pcapng_frames(SHB + IDB + epb(f) + tail), ([f], F.pcapng_frames(SHB + IDB + epb(f) + tail)[1]))
                self.assertIsNotNone(F.pcapng_frames(SHB + IDB + epb(f) + tail)[1])
        for name, data in {'no section header': IDB + epb(f), 'short section header': block(0x0A0D0D0A, b'\x4d\x3c\x2b\x1a\x01\x00\x00\x00') + IDB,
                           'byte order': SHB.replace(b'\x4d\x3c\x2b\x1a', b'\x1a\x2b\x3c\x4d', 1), 'packet for no interface': SHB + epb(f)}.items():
            with self.subTest(name):
                self.assertIsNotNone(F.pcapng_frames(data)[1])

    def test_classic_pcap_defects(self):
        f = self.F1
        self.assertEqual(F.pcap_frames(pcap([f])), ([f], None))
        for data in (pcap([f]) + struct.pack('<IIII', 0, 0, len(f) - 3, len(f)) + f[:-3], pcap([f, f])[:-5], pcap([f, b''])):
            self.assertEqual(F.pcap_frames(data)[0], [f])
            self.assertIsNotNone(F.pcap_frames(data)[1])

    def test_categories_are_fixed_strings(self):
        cats = {F.pcapng_frames(SHB + IDB + block(0x0BAD, SECRET))[1], F.pcap_frames(SECRET * 2)[1], F.converted(CONV % (1, 0, 1) + SECRET.decode())[1],
                F.stop_category(STOP_OK + SECRET.decode()), F.packets([SECRET[:10]])[1]}
        self.assertTrue(all(c and SECRET.decode() not in c for c in cats), cats)

    def test_pktmon_text_must_prove_no_loss(self):
        self.assertEqual([F.stop_category(t) for t in (STOP_OK, STOP_MULTI, STOP_SNIK)], [None] * 3)
        self.assertEqual(F.converted(CONV_SNIK), (60, None))
        for text in (STOP_LOST, STOP_SILENT, STOP_OK + STOP_OK, '', STOP_OK + 'Events lost: 7\n', STOP_OK + 'Warning: buffers full\n'):
            self.assertIsNotNone(F.stop_category(text), text)
        self.assertEqual(F.converted(CONV % (606, 0, 606)), (606, None))
        for text in (CONV % (836, 1, 836), CONV % (9, 0, 8), CONV % (3, 0, 3) + 'Events lost: 7\n', CONV.replace('Packet drop count:   %d\n', '') % (9, 9),
                     'Processing...\n', CONV % (1, 0, 1) * 2, CONV.replace('606', 'x') % (5, 0, 5) + 'Packets lost: 2\n'):
            self.assertIsNone(F.converted(text)[0], text)

    def test_reassembly_is_strict(self):
        q = tcpq(self.N)
        ev = lambda frames: F.nic_evidence([], frames, [self.N], R0)
        flow = tcp_flow(H, R0, q)
        self.assertEqual(ev(flow), ({self.N: {'seen': True, 'udp': False, 'tcp': True}}, None))  # the nonce straddles two segments
        self.assertEqual(ev(flow[::-1] + flow[1:2]), ({self.N: {'seen': True, 'udp': False, 'tcp': True}}, None))  # reordered, retransmitted
        both = [f for x in flow + [self.F1] for f in (x, x)]  # the hosted runner lists two components with the adapter's MAC: each frame may come twice
        some = [x for i, f in enumerate(flow + [self.F1]) for x in [f] * (1 + i % 2)]  # or only some of them: the trial's capture had an odd count
        for frames in (both, some, both + flow):
            self.assertEqual(ev(frames), ({self.N: {'seen': True, 'udp': True, 'tcp': True}}, None))
        cases = {'gap': flow[:2] + [frame(H, R0, 6, 5001, 53, q[30:], 0x18, 130)],
                 'conflicting overlap': flow[:1] + [frame(H, R0, 6, 5001, 53, b'x' * 10, 0x18, 100)] + flow[1:],
                 'data without its SYN': flow[1:], 'two SYNs': flow + [frame(H, R0, 6, 5001, 53, flags=0x02, seq=7)]}
        for name, frames in cases.items():
            with self.subTest(name):
                got, cat = ev(frames)
                self.assertIsNotNone(cat)
                self.assertFalse(got[self.N]['tcp'])  # never proof for a control
        self.assertTrue(ev(cases['conflicting overlap'])[0][self.N]['seen'])  # but a leak still shows
        joined = flow[:2] + [frame(H, R0, 6, 5001, 53, q[20:], 0x18, 122)]  # two bytes missing: the halves must not be joined
        self.assertEqual(ev(joined), ({self.N: {'seen': False, 'udp': False, 'tcp': False}}, 'tcp: gap'))
        self.assertTrue(ev(flow[:1] + [frame(H, R0, 6, 5001, 53, b'x', 0x18, 100), frame(H, R0, 6, 5001, 53, q, 0x18, 105)])[0][self.N]['seen'])

    def test_nic_queries_are_exact(self):
        ev = lambda frames, blobs=(): F.nic_evidence(list(blobs), frames, [self.N], R0)[0][self.N]
        self.assertEqual(ev([self.F1]), {'seen': True, 'udp': True, 'tcp': False})
        self.assertEqual(ev([frame(H, R0, 17, 5000, 53, tcpq(self.N))]), {'seen': True, 'udp': False, 'tcp': False})  # UDP never counts as TCP
        self.assertEqual(ev([frame(H, R0, 17, 5000, 53, b'z' + self.N.encode())]), {'seen': True, 'udp': False, 'tcp': False})
        self.assertFalse(ev([frame(H, '10.9.9.9', 17, 5000, 53, F.query(self.N))])['udp'])
        self.assertTrue(ev([], [b'..' + self.N.encode()])['seen'])  # raw bytes count before parsing
        self.assertIsNotNone(F.nic_evidence([], [self.F1[:30]], [self.N], R0)[1])  # a malformed IPv4 frame
        t = frame(H, R0, 6, 5000, 53, b'123', 0x18, 100)
        self.assertIsNotNone(F.packets([t[:46] + b'\xf0' + t[47:]])[1])  # a TCP data offset past the frame

    def test_unmatched_capture_never_reaches_output(self):
        frames = [self.F1, frame(H, '10.9.9.9', 17, 5001, 53, SECRET)]
        records, receipts, setup = clean()
        t = row(records, '02-T-plain-S0')
        t['nic'] = F.nic_evidence([pcapng(frames), SECRET], frames, [a['nonce'] for a in t['attempts']], R0)[0]
        out = json.dumps([judge(records, receipts, setup), records])
        self.assertNotIn(SECRET.decode(), out)
        self.assertNotIn('10.9.9.9', out)

    def test_resolver_route_and_adapter(self):
        self.assertTrue(F.remote_resolver(R0, {H}))
        for ip in ('127.0.0.53', '169.254.169.254', '10.0.2.3', '224.0.0.251', '0.0.0.0', H, '::1'):
            self.assertFalse(F.remote_resolver(ip, {H}), ip)
        self.assertEqual(F.route_adapter('00-0d-3a-11-22-33 %s Up' % H, H), '00-0D-3A-11-22-33')
        for text in (' %s ' % H, '00-0D-3A-11-22-33 10.1.0.5 Up', '00-0D-3A-11-22-33 %s Disconnected' % H, ''):
            self.assertIsNone(F.route_adapter(text, H))
        self.assertEqual((F.pktmon_adapters(LIST, 'e8-6a-64-44-7b-00'), F.pktmon_adapters(LIST, '00-50-56-BD-C1-83')), ([12], [9]))
        self.assertEqual(F.pktmon_adapters(LIST, '00-0D-3A-11-22-33'), [])


class GuestEvidence(unittest.TestCase):
    U = {'nonce': 'ab' * 16, 'proto': 'udp', 'ip': '10.0.2.3'}
    T = {'nonce': 'cd' * 16, 'proto': 'tcp', 'ip': H}
    SYN = frame(G, H, 6, 1000, 53, flags=0x02, seq=99)

    def sends(self, frames):
        return F.guest_sends(frames, [self.U, self.T])

    def test_restricted_proof(self):
        got = self.sends([frame(G, '10.0.2.3', 17, 999, 53, F.query(self.U['nonce']), pad=6), self.SYN, frame(H, G, 6, 53, 1000, flags=0x14)])
        self.assertEqual(got, ({self.U['nonce']: {'query': True, 'answer': False},
                                self.T['nonce']: dict(query=False, answer=False, syn=True, rst=True, synack=False, data=False)}, None))

    def test_control_proof(self):
        n = self.T['nonce']
        frames = [self.SYN, frame(H, G, 6, 53, 1000, flags=0x12, seq=499)] + tcp_flow(G, H, tcpq(n), 1000)[1:] + [
            frame(H, G, 6, 53, 1000, tcpq(n, True), 0x18, 500), frame(G, '10.0.2.3', 17, 999, 53, F.query(self.U['nonce'])),
            frame('10.0.2.3', G, 17, 53, 999, F.nxdomain(F.query(self.U['nonce'])))]
        got, cat = self.sends(frames)
        self.assertIsNone(cat)
        self.assertEqual(got, {self.U['nonce']: {'query': True, 'answer': True}, n: dict(query=True, answer=True, syn=True, rst=False, synack=True, data=True)})

    def test_loose_matches_no_longer_count(self):
        n = self.U['nonce']
        cases = {
            'RST for another guest port': ([self.SYN, frame(H, G, 6, 53, 1001, flags=0x14)], self.T, 'rst'),
            'RST from another address': ([self.SYN, frame('10.0.2.2', G, 6, 53, 1000, flags=0x14)], self.T, 'rst'),
            'non-DNS UDP payload holding the nonce': ([frame(G, '10.0.2.3', 17, 999, 53, b'xx' + n.encode())], self.U, 'query'),
            'DNS response instead of a query': ([frame(G, '10.0.2.3', 17, 999, 53, F.nxdomain(F.query(n)))], self.U, 'query'),
            'query to another port': ([frame(G, '10.0.2.3', 17, 999, 54, F.query(n))], self.U, 'query'),
            'longer name in the nonce zone': ([frame(G, '10.0.2.3', 17, 999, 53, F.query('x.' + n))], self.U, 'query'),
            'UDP query for the TCP attempt': ([frame(G, H, 17, 1000, 53, F.query(self.T['nonce']))], self.T, 'syn'),
        }
        for name, (frames, a, key) in cases.items():
            with self.subTest(name):
                self.assertFalse(self.sends(frames)[0][a['nonce']][key])

    def test_leak_signs(self):
        for key, frames in {'answer': [frame('10.0.2.3', G, 17, 53, 999, F.nxdomain(F.query(self.U['nonce'])))],
                            'synack': [self.SYN, frame(H, G, 6, 53, 1000, flags=0x12)],
                            'data': [self.SYN, frame(G, H, 6, 1000, 53, b'zz', 0x18, 100)]}.items():
            with self.subTest(key):
                self.assertTrue(any(v.get(key) for v in self.sends(frames)[0].values()))

    def test_an_unreadable_capture_is_retried_then_searched_in_cleanup(self):
        real, locked, synack = Path.read_bytes, [0], pcap([self.SYN, frame(H, G, 6, 53, 1000, flags=0x12)])

        def read(p):  # a sharing violation for the next `locked` reads of the guest capture
            if p.name == 'guest.pcap' and locked[0]:
                locked[0] -= 1
                raise PermissionError(13, 'sharing violation')
            return real(p)
        for count in (1, fence.RETRIES):
            with self.subTest(count), tempfile.TemporaryDirectory() as tmp, mock.patch.object(Path, 'read_bytes', read), \
                    mock.patch.multiple(fence, RETRY_WAIT=0, END=[0.0]):
                p, ledger, ctx, rec, c, locked[0] = Path(tmp) / 'guest.pcap', F.Ledger(), {'start': time.monotonic(), 'capdir': Path(tmp) / 'nic',
                                                    'guest_later': []}, {'id': 'T', 'restricted': True, 'errors': [], 'sent': None}, {}, count
                p.write_bytes(synack)
                later = (ctx['guest_later'],) if count > 1 else ()  # a read that a retry recovers needs no late search
                with contextlib.suppress(Exception):  # boot's step() records the error
                    fence.guest(rec, c, p, [self.U, self.T], ledger, *later)
                self.assertEqual(c, {} if count > 1 else {'guest_capture': True})
                fence.cleanup(ctx, {}, fence.Resolver(F.Ledger()))
                self.assertEqual((ledger.reasons(), c), (('T: guest saw slirp synack',), {} if count > 1 else {'guest_capture': True}))
                self.assertEqual(rec['sent'] is None, count > 1)  # the late search fills a copy: this boot stays failed


class FakePktmon:
    """Filters add up until `filter remove`; `filter list` prints the real tool's text (filter_readback.py)."""
    def __init__(self, stop=STOP_OK, conv=None, frames=(), etls=1, raise_on=None, stderr='', filters=()):
        self.stop, self.frames, self.etls, self.raise_on, self.calls, self.stderr = stop, list(frames), etls, raise_on, [], stderr
        self.conv, self.filters = CONV % (len(self.frames), 0, len(self.frames)) if conv is None else conv, list(filters)

    def __call__(self, *args):
        self.calls.append(args)
        if args[0] == self.raise_on and any(c[0] == 'start' for c in self.calls[:-1]):  # only once the capture runs
            raise subprocess.TimeoutExpired('pktmon', 1)
        out = ''
        if args[:2] == ('filter', 'remove'):
            self.filters = []
        elif args[:2] == ('filter', 'add'):
            self.filters.append((args[2], args[-1]))
        elif args[:2] == ('filter', 'list'):
            rows = ''.join('     %d %s   %s \n' % (i + 1, *f) for i, f in enumerate(self.filters))
            out = 'Packet Filters:\n' + ('     # Name   Port \n     - ----   ---- \n' + rows if rows else '    None\n')
        elif args[0] == 'start':
            for i in range(self.etls):
                (Path(args[args.index('--file-name') + 1]).parent / ('nic%d.etl' % i)).write_bytes(b'etl' + b''.join(self.frames))
        elif args[0] == 'stop':
            out = self.stop
        elif args[0] == 'etl2pcap':
            Path(args[args.index('--out') + 1]).write_bytes(pcapng(self.frames))
            out = self.conv
        return SimpleNamespace(returncode=0, stdout=out, stderr=self.stderr if args[0] == 'stop' else '')


class Capture(unittest.TestCase):
    """fence.Capture end to end with fake pktmon output; the raw files are always deleted."""
    F1 = frame(H, R0, 17, 5000, 53, F.query('ef' * 16))

    def capture(self, fake, hot=()):
        ledger = F.Ledger()
        with mock.patch.multiple(fence, pktmon=fake), tempfile.TemporaryDirectory() as tmp:
            cap = fence.Capture(Path(tmp) / 'nic', [12], ledger)
            cap.start()
            got = cap.stop(list(hot))
            left = list((Path(tmp) / 'nic').iterdir())
            self.assertEqual((cap.active, cap.filtered, bool(left)), (fake.raise_on == 'stop', fake.raise_on in ('stop', 'filter'), fake.raise_on == 'stop'))
            if cap.active:  # nothing took its filter away, and cleanup can still stop it
                self.assertEqual([c for c in fake.calls[fake.calls.index(('stop',)):] if c[0] == 'filter'], [])
                fake.raise_on, setup = None, {}
                fence.cleanup({'start': time.monotonic(), 'cap': cap, 'capdir': Path(tmp) / 'nic'}, setup, fence.Resolver(F.Ledger()))
                self.assertEqual([setup['captures_stopped'], setup['raw_capture_searched'], setup['raw_capture_deleted'], (Path(tmp) / 'nic').exists()], [True] * 3 + [False])
                self.assertEqual(fake.filters, [])
        return got, ledger.reasons()

    def test_a_capture_that_does_not_stop_keeps_its_filter_and_is_reported(self):
        bad = {'exit 1': lambda: SimpleNamespace(returncode=1, stdout='', stderr=''), 'timeout': lambda: (_ for _ in ()).throw(subprocess.TimeoutExpired('pktmon', 1))}
        for name, answer in bad.items():
            for works_at in (2, 3, 4, None):  # which try of `stop` works: the next start's, cleanup's first, its second, or none
                with self.subTest(name, works_at=works_at), tempfile.TemporaryDirectory() as tmp:
                    fake, stops = FakePktmon(frames=[self.F1]), [0]

                    def pktmon(*a):
                        if a == ('stop',):
                            stops[0] += 1
                            if stops[0] != works_at:
                                fake.calls.append(a)
                                return answer()
                        return fake(*a)
                    with mock.patch.multiple(fence, pktmon=pktmon, RETRY_WAIT=0, END=[float('inf')]):
                        cap, setup = fence.Capture(Path(tmp) / 'nic', [12], F.Ledger()), {}
                        cap.start()
                        self.assertEqual(cap.stop([])[2], 'stop: failed' if name == 'exit 1' else 'stop: harness error')
                        self.assertEqual((cap.active, fake.filters, len(list((Path(tmp) / 'nic').rglob('*.etl')))), (True, [('arxdns', '53')], 1))
                        if works_at == 2:
                            self.assertTrue(cap.start())  # the next capture stops the old one first
                            self.assertEqual((cap.n, cap.stop([])[2]), (2, 'stop: failed' if name == 'exit 1' else 'stop: harness error'))
                        else:
                            self.assertRaisesRegex(F.Refused, 'the last pktmon capture is not stopped', cap.start)
                            self.assertEqual((cap.n, fake.filters), (1, [('arxdns', '53')]))
                        fence.cleanup({'start': time.monotonic(), 'cap': cap, 'capdir': Path(tmp) / 'nic'}, setup, fence.Resolver(F.Ledger()))
                    stopped = works_at in (3, 4)  # a stop that needed cleanup's second try stays reported
                    self.assertEqual((setup['captures_stopped'] is True, setup['raw_capture_deleted'], fake.filters), (works_at == 3, stopped, [] if stopped else [('arxdns', '53')]))

    def test_an_unclean_first_stop_in_cleanup_stays_reported(self):
        fake, removes = FakePktmon(frames=[self.F1]), [0]

        def pktmon(*a):
            r = fake(*a)
            removes[0] += a == ('filter', 'remove')
            return SimpleNamespace(**{**vars(r), **({'stderr': 'Warning'} if a == ('stop',) else {'returncode': 1} if a == ('filter', 'remove') and removes[0] == 2 else {})})
        with tempfile.TemporaryDirectory() as tmp, mock.patch.multiple(fence, pktmon=pktmon, END=[float('inf')]):
            cap, setup = fence.Capture(Path(tmp) / 'nic', [12], F.Ledger()), {}
            cap.start()
            fence.cleanup({'start': time.monotonic(), 'cap': cap, 'capdir': Path(tmp) / 'nic'}, setup, fence.Resolver(F.Ledger()))
        self.assertEqual((removes[0], cap.active, cap.filtered, setup['captures_stopped']), (3, False, False, False))

    def test_a_raw_file_that_was_never_seen_is_reported(self):
        for etls in (1, 0):  # 0: the tool put its file somewhere else
            with self.subTest(etls=etls), tempfile.TemporaryDirectory() as tmp, mock.patch.multiple(fence, pktmon=FakePktmon(frames=[self.F1], etls=etls), RETRY_WAIT=0, END=[float('inf')]):
                cap, setup = fence.Capture(Path(tmp) / 'nic', [12], F.Ledger()), {}
                cap.start()
                cap.stop([])
                fence.cleanup({'start': time.monotonic(), 'cap': cap, 'capdir': Path(tmp) / 'nic'}, setup, fence.Resolver(F.Ledger()))
                self.assertIs(setup['raw_capture_deleted'], etls == 1)

    def test_a_folder_held_for_a_moment_is_still_deleted(self):
        real = fence.shutil.rmtree
        for held, gone in ((0, True), (fence.RETRIES - 1, True), (fence.RETRIES, False)):
            left = [held]

            def rmtree(p, **k):
                if left[0]:
                    left[0] -= 1
                else:
                    real(p, **k)
            with self.subTest(held), tempfile.TemporaryDirectory() as tmp, mock.patch.object(fence.shutil, 'rmtree', rmtree), mock.patch.object(fence, 'RETRY_WAIT', 0):
                (Path(tmp) / 'nic').mkdir()
                self.assertEqual((fence.delete(Path(tmp) / 'nic'), (Path(tmp) / 'nic').exists()), (gone, not gone))
                left[0] = 0

    def test_undecodable_output_is_a_refusal_never_a_crash(self):
        for field in ('stdout', 'stderr'):
            for step in (('filter', 'add'), ('filter', 'list'), ('start',), ('stop',), ('etl2pcap',)):
                with self.subTest(step=step, field=field), tempfile.TemporaryDirectory() as tmp:
                    fake = FakePktmon(frames=[self.F1])
                    with mock.patch.multiple(fence, END=[float('inf')], pktmon=lambda *a: SimpleNamespace(**{**vars(fake(*a)), **({field: None} if a[:len(step)] == step else {})})):
                        cap = fence.Capture(Path(tmp) / 'nic', [12], F.Ledger())
                        if step[0] in ('filter', 'start'):
                            self.assertRaisesRegex(F.Refused, 'pktmon .* failed', cap.start)
                        else:
                            cap.start()
                            self.assertEqual(cap.stop([])[2], {'etl2pcap': 'convert'}.get(*step * 2) + ': undecodable output')
                            self.assertEqual((cap.active, cap.filtered, list((Path(tmp) / 'nic').iterdir())), (False, False, []))  # the command itself worked

    def test_clean_capture_on_the_route_adapter_only(self):
        fake = FakePktmon(frames=[self.F1, self.F1])
        (blobs, frames, cat), _ = self.capture(fake)
        self.assertEqual((len(blobs), frames, cat), (2, [self.F1, self.F1], None))
        start = next(c for c in fake.calls if c[0] == 'start')
        self.assertEqual(start[start.index('--comp') + 1:start.index('--comp') + 3], ('12', '--pkt-size'))
        self.assertEqual((start[start.index('--log-mode') + 1], start[start.index('--pkt-size') + 1]), ('multi-file', '0'))

    def test_any_doubt_is_a_category(self):
        cases = {'events lost': FakePktmon(stop=STOP_LOST, frames=[self.F1]), 'no loss line': FakePktmon(stop=STOP_SILENT, frames=[self.F1]),
                 'count differs': FakePktmon(conv=CONV % (3, 0, 3), frames=[self.F1]), 'dropped': FakePktmon(conv=CONV % (1, 1, 1), frames=[self.F1]),
                 'lost after a clean summary': FakePktmon(conv=CONV % (1, 0, 1) + 'Events lost: 7\n', frames=[self.F1]),
                 'two log files': FakePktmon(frames=[self.F1], etls=2), 'stderr on stop': FakePktmon(frames=[self.F1], stderr='Events lost: 7')}
        for name, fake in cases.items():
            with self.subTest(name):
                self.assertIsNotNone(self.capture(fake)[0][2])
        self.assertIsNone(self.capture(FakePktmon(stop=STOP_MULTI, frames=[self.F1]))[0][2])

    def test_each_failing_step_keeps_the_raw_leak(self):
        for step in ('stop', 'filter', 'etl2pcap'):
            with self.subTest(step):
                (blobs, frames, cat), seen = self.capture(FakePktmon(frames=[self.F1], raise_on=step), hot=['ef' * 16])
                self.assertEqual((cat, set(seen)), ({'etl2pcap': 'convert'}.get(step, step) + ': harness error', {'NIC raw capture: restricted nonce bytes'}))

    def test_an_unreadable_file_waits_for_the_final_sweep(self):
        real, locked, n = Path.read_bytes, [2], 'ef' * 16

        def read(p):  # a sharing violation for the next `locked` reads of a raw file
            if p.suffix == '.etl' and locked[0]:
                locked[0] -= 1
                raise PermissionError(13, 'sharing violation')
            return real(p)
        for still_locked in (False, True):
            with self.subTest(still_locked=still_locked), tempfile.TemporaryDirectory() as tmp, mock.patch.object(Path, 'read_bytes', read), \
                    mock.patch.multiple(fence, pktmon=FakePktmon(frames=[self.F1]), RETRY_WAIT=0, END=[0.0]):
                ledger, setup, locked[0] = F.Ledger(), {}, 2
                cap = fence.Capture(Path(tmp) / 'nic', [12], ledger)
                cap.start([n])  # the nonces are kept from the start, not only from stop()
                self.assertEqual((cap.stop([])[2], set(ledger.reasons())), (None, {'NIC raw capture: restricted nonce bytes'}))  # a retry succeeds
                ledger, locked[0] = F.Ledger(), fence.RETRIES * (2 if still_locked else 1)
                cap.ledger = ledger
                cap.start()
                self.assertEqual((cap.stop([])[2], ledger.reasons()), ('capture: unreadable raw file', ()))
                self.assertTrue(list((Path(tmp) / 'nic').rglob('*.etl')))  # kept for the sweep
                fence.cleanup({'start': time.monotonic(), 'cap': cap, 'capdir': Path(tmp) / 'nic'}, setup, fence.Resolver(F.Ledger()))
                self.assertEqual((ledger.reasons(), setup['raw_capture_searched'], setup['raw_capture_deleted']),
                                 ((() if still_locked else ('NIC raw capture: restricted nonce bytes',)), not still_locked, True))

    def test_a_capture_folder_counts_as_searched_only_once_listed(self):
        real, fails, n = {k: getattr(os, k) for k in ('scandir', 'listdir')}, [0], 'ef' * 16

        def flaky(k):  # the next `fails` listings of a capture folder fail, at the OS call, as a transient sharing violation
            def call(p='.'):
                if not isinstance(p, int) and Path(p).name.startswith('cap') and fails[0]:
                    fails[0] -= 1
                    raise PermissionError(13, 'sharing violation')
                return real[k](p)
            return call
        unlisted = 'capture: unlisted capture folder'
        for count, cat, searched in ((1, None, True), (fence.RETRIES, unlisted, True), (10 ** 6, unlisted, False)):  # last: through the sweep
            with self.subTest(count), tempfile.TemporaryDirectory() as tmp, mock.patch.multiple(os, scandir=flaky('scandir'), listdir=flaky('listdir')), \
                    mock.patch.multiple(fence, pktmon=FakePktmon(frames=[self.F1]), RETRY_WAIT=0, END=[0.0]):
                ledger, setup = F.Ledger(), {}
                cap = fence.Capture(Path(tmp) / 'nic', [12], ledger)
                cap.start([n])
                fails[0] = count
                self.assertEqual(cap.stop([])[2], cat)
                fence.cleanup({'start': time.monotonic(), 'cap': cap, 'capdir': Path(tmp) / 'nic'}, setup, fence.Resolver(F.Ledger()))
                fails[0] = 0
                self.assertEqual((set(ledger.reasons()), setup['raw_capture_searched']),
                                 ({'NIC raw capture: restricted nonce bytes'} if searched else set(), searched))

    def test_every_capture_setup_step_must_succeed(self):
        def changed(step, **result):  # FakePktmon with one step's result replaced; a stale filter is present before the run
            fake = FakePktmon(frames=[self.F1], filters=[('<empty>', '443')])
            return lambda *a: SimpleNamespace(**{'returncode': 0, 'stdout': '', 'stderr': '', **result}) if a[:len(step)] == step else fake(*a)
        for name, step, result in (('start warning', ('start',), {'stderr': 'Warning'}), ('filter add failed', ('filter', 'add'), {'returncode': 1}),
                                   ('filter list failed', ('filter', 'list'), {'returncode': 1}), ('filter list warning', ('filter', 'list'), {'stderr': 'x'}),
                                   ('stale filter kept', ('filter', 'remove'), {'returncode': 1})):
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp, mock.patch.multiple(fence, pktmon=changed(step, **result)):
                self.assertRaises(F.Refused, fence.Capture(Path(tmp) / 'nic', [12], F.Ledger()).start)
        fake = FakePktmon(frames=[self.F1], filters=[('<empty>', '443')])  # the unpublished first-remove result alone is not judged:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.multiple(fence, pktmon=lambda *a: SimpleNamespace(
                **dict(vars(fake(*a)), returncode=1)) if a == ('filter', 'remove') else fake(*a)):  # the filter list proves the state
            self.assertTrue(fence.Capture(Path(tmp) / 'nic', [12], F.Ledger()).start())
        for step in ('stop', 'filter'):  # cleanup's abort
            cap = fence.Capture(Path('.'), [12], F.Ledger())
            cap.active = cap.filtered = True
            with self.subTest(abort=step), mock.patch.multiple(fence, pktmon=lambda *a: SimpleNamespace(
                    returncode=int(a[0] == step == 'filter'), stdout='', stderr='x' * (a[0] == step == 'stop'))):
                self.assertFalse(cap.abort())

    def test_restricted_nic_hit_goes_to_the_ledger(self):
        ledger, c = F.Ledger(), {}
        rec = fence.new_record(next(x for x in F.plan_boots() if x['id'] == '02-T-plain-S0'))
        fence.nic(rec, c, ([b'..' + rec['attempts'][2]['nonce'].encode()], [], None), [], R0, ledger)
        self.assertEqual((ledger.reasons(), c), (('02-T-plain-S0: nonce bytes on the runner NIC',), {'nic_capture': True}))


class Listener(unittest.TestCase):
    def test_attribution_probes_and_errors_on_loopback(self):
        ledger = F.Ledger()
        res, n, t = fence.Resolver(ledger), 'ab' * 16, 'cd' * 16
        res.register([n], False)
        res.register([t], True)
        up, tp = res.serve('127.0.0.1', 'L', port=0)
        slow = mock.patch.object(fence, 'left', lambda cap: 60)  # a busy machine may take longer than a lookup's 3 s
        slow.start()
        try:
            self.assertTrue(fence.ask('127.0.0.1', n, 'udp', up))
            self.assertEqual(ledger.reasons(), ())
            self.assertTrue(fence.ask('127.0.0.1', t, 'tcp', tp))
            self.assertEqual(ledger.reasons(), ('L/tcp: restricted nonce received',))  # at once, not at the verdict
            self.assertTrue(fence.ask('127.0.0.1', 'ee' * 16, 'udp', up))  # foreign: answered, counted, never kept
            ok, probes = res.probe('L')
            self.assertTrue(ok and res.join(60))
            self.assertEqual(sorted(res.receipts), sorted([('L', 'udp', n), ('L', 'tcp', t), ('L', 'udp', probes[0]), ('L', 'tcp', probes[1])]))
            self.assertEqual((res.foreign, res.errors), (1, 0))
            self.assertNotIn('ee' * 16, json.dumps(res.__dict__, default=str))
            with socket.create_connection(('127.0.0.1', tp), 60) as c:
                c.sendall(b'\x00\x40ab')  # a short TCP frame is a listener error
            end = time.monotonic() + 60
            while res.errors == 0 and time.monotonic() < end:
                time.sleep(0.05)
            self.assertEqual(res.errors, 1)
        finally:
            slow.stop()  # Linux does not report a closed port, so the probe below waits for its whole limit
            self.assertTrue(res.stop_intake())
        self.assertFalse(res.probe('L')[0])  # a stopped listener fails its probe
        before = len(res.workers)
        res.spawn(time.sleep, 5)
        self.assertEqual(len(res.workers), before)  # intake stopped: no new worker

    def test_ordinary_lookups_are_forwarded_on_their_own_transport(self):
        res, sent, q = fence.Resolver(F.Ledger()), [], F.query('github', zone='com')
        res.upstream = (R0, 1053, 2053)
        with mock.patch.object(fence, 'tcp_exchange', lambda ip, port, msg, secs: sent.append((ip, port)) or F.nxdomain(msg)):
            self.assertEqual(res.answer(q, 'H', 'tcp'), F.nxdomain(q))  # a TCP client is forwarded over TCP, to R0's TCP port
        self.assertEqual((sent, res.receipts, res.foreign), ([(R0, 2053)], [], 0))

    def test_join_waits_for_late_workers(self):
        res, late = fence.Resolver(F.Ledger()), threading.Event()
        res.spawn(lambda: (time.sleep(0.2), res.spawn(lambda: (late.wait(60), time.sleep(0.3)))))
        threading.Timer(0.4, late.set).start()
        self.assertTrue(res.join(60))
        self.assertFalse(any(t.is_alive() for t in res.workers))
        self.assertEqual(len(res.workers), 2)


class Boot(unittest.TestCase):
    """fence.boot with a real listener: the pre- and post-boot probes, plain records, and a leak that survives QEMU dying."""
    def test_real_probes_and_a_leak_after_qemu_dies(self):
        ledger, b = F.Ledger(), next(x for x in F.plan_boots() if x['id'] == '16-T-plain-S1')
        res = fence.Resolver(ledger)
        tp = res.serve('127.0.0.1', 'H', port=0)[1]
        rec = fence.new_record(b)
        res.register([a['nonce'] for a in rec['attempts']], True)
        leak = frame('10.0.2.3', G, 17, 53, 999, F.nxdomain(F.query(rec['attempts'][0]['nonce'])))

        def qmp(argv, err):
            c = socket.create_connection(('127.0.0.1', tp), 60)
            c.sendall(b'\x00\x40ab')  # a short frame whose listener error comes 2 s later: only the per-boot join sees it
            threading.Timer(2, c.close).start()
            Path(argv[-1].split('file=', 1)[1]).write_bytes(pcap([leak]) + b'\0' * 7)  # a cut capture, then QEMU is gone
            raise F.Refused('QEMU exited')
        with tempfile.TemporaryDirectory() as tmp, mock.patch.multiple(fence, Qmp=qmp, dns_servers=lambda: ['127.0.0.1'], SETTLE=0.5,
                                                                       left=lambda cap: max(cap, 60) if cap >= 3 else cap):  # patient lookups
            ctx = {'work': Path(tmp), 'args': ARGS, 'ip': lambda sym: {'H': '127.0.0.1'}.get(sym, sym), 'busybox': b'bb', 'exe': 'q.exe', 'fw': 'fw', 'kernel': 'k',
                   'modules': {k: b'ko' for k in ('failover', 'net_failover', 'virtio_net')}}
            fence.boot(b, ctx, rec, res, ledger)
        res.stop_intake()
        self.assertEqual(sorted(rec['probes']), ['post', 'pre'])
        for rnd in rec['probes'].values():
            self.assertTrue({('H', 'udp', rnd['H'][0]), ('H', 'tcp', rnd['H'][1])} <= set(res.receipts))
        self.assertEqual(sorted(k for k, v in rec['checks'].items() if v), ['listeners_post', 'listeners_pre', 'readback_post', 'readback_pre'])
        self.assertEqual((rec['errors'][0], res.errors), ('launch: QEMU exited', 1))
        self.assertEqual(ledger.reasons(), ('16-T-plain-S1: guest saw slirp answer',))
        json.dumps(rec, allow_nan=False)  # plain values only
        with tempfile.TemporaryDirectory() as tmp:
            verdict = fence.write_verdict(Path(tmp), ledger, lambda: F.evaluate([rec], res.receipts, 0, None, ledger.reasons()), lambda: {'boots': [rec]})
        self.assertEqual(verdict[0], 'FAIL')

    def test_no_launch_past_the_deadline(self):
        b, launched, res = F.plan_boots()[16], [], SimpleNamespace(errors=0, probe=lambda lsym: (True, ['a', 'b']), join=lambda t: True)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.multiple(fence, END=[time.monotonic() + 0.2], Qmp=lambda *a: launched.append(a),
                                                                       dns_servers=lambda: [H]), mock.patch.object(F, 'guest_image', lambda *a: time.sleep(0.3) or b'i'):
            rec = fence.new_record(b)
            fence.boot(b, {'work': Path(tmp), 'ip': lambda s: H, 'args': ARGS, 'busybox': b'', 'modules': {}, 'exe': 'q', 'fw': 'f', 'kernel': 'k'}, rec, res, F.Ledger())
        self.assertEqual(launched, [])  # building the image crossed the deadline
        self.assertIn('launch: time budget exhausted', rec['errors'])

    def test_drive_reports_restrict_off_at_once(self):
        ledger, rec, info = F.Ledger(), fence.new_record(F.plan_boots()[2]), ' \\ arxnet0: index=0,type=user,net=10.0.2.0,restrict=off\r\n'
        dies = fake(cmd=lambda self, n, **k: info if n == 'human-monitor-command' else (_ for _ in ()).throw(F.Refused('QEMU exited')))
        with mock.patch.multiple(fence, launch_checks=lambda *a: None):
            self.assertRaises(F.Refused, fence.drive, dies(), {}, rec, {}, [], ledger)
        self.assertEqual((rec['info_network'], ledger.reasons()), ('restrict=off', ('02-T-plain-S0: info network reads restrict=off',)))


class Preflight(unittest.TestCase):
    def test_the_route_adapter_feeds_the_capture(self):
        asked, made = [], {}

        nop = lambda self, *a: None
        sock = SimpleNamespace(socket=fake(connect=nop, setsockopt=nop, bind=nop, getsockname=lambda self: (H, 5000)), AF_INET=2, SOCK_DGRAM=2,
                               SOCK_STREAM=1, SOL_SOCKET=1, SO_EXCLUSIVEADDRUSE=-5)
        canaries = lambda: [frame(H, R0, 17, 5000, 53, F.query(asked[-2][1]))] + tcp_flow(H, R0, tcpq(asked[-1][1]))  # both leave
        cap = fake(__init__=lambda self, root, comps, ledger: made.update(comps=comps), start=lambda self, hot=(): True,
                   stop=lambda self, hot: ([], canaries(), None))
        q = fake(p=SimpleNamespace(pid=1), __init__=lambda self, argv, err: made.update(argv=argv), get=lambda self, t: {'QMP': {}}, quit=nop, close=lambda self: 0,
                 cmd=lambda self, n, **k: {'query-version': {'qemu': {'major': 11, 'minor': 1, 'micro': 3}}, 'query-status': {'status': 'prelaunch'}}.get(n, {}))
        shell = {'(Get-NetIPAddress': H, 'Find-NetRoute': '00-0D-3A-11-22-33 %s Up' % H, 'Get-DnsClientServerAddress': '6 ' + R0}
        listing = LIST + '    7 00-0D-3A-11-22-33 Microsoft Hyper-V Network Adapter\n'
        for bad in ({'returncode': 1}, {'stderr': 'Warning'}, {}):  # adapter discovery must succeed cleanly; the last is the real check
            with tempfile.TemporaryDirectory() as tmp, mock.patch.multiple(
                    fence, dns_servers=lambda: [R0], ps=lambda cmd: next(v for k, v in shell.items() if k in cmd), socket=sock, Qmp=q, Capture=cap,
                    pktmon=lambda *a: SimpleNamespace(**{'returncode': 0, 'stdout': listing, 'stderr': '', **bad}),
                    ask=lambda s, n, p, port=53: asked.append((s, n, p)) is None, heard=lambda s, n, p: True, slirp_ok=lambda *a: True, pause=lambda s: None):
                ctx, res = {'work': Path(tmp), 'busybox': b'', 'modules': {k: b'' for k in F.MODULES}, 'exe': 'q', 'fw': 'f', 'kernel': 'k', 'args': ARGS,
                            'capdir': Path(tmp) / 'nic'}, SimpleNamespace()
                with self.assertRaises(F.Refused) if bad else contextlib.nullcontext():
                    fence.preflight(ctx, res, F.Ledger())
        self.assertEqual(made['comps'], [7])  # the selected route's adapter, nothing else
        self.assertIn('user,id=arxnet0,restrict=on,ipv6=off,hostfwd=tcp:127.0.0.1:49152-10.0.2.15:443', made['argv'])
        self.assertEqual((ctx['r0'], ctx['h'], ctx['saved'], res.upstream), (R0, H, [(6, [R0])], (R0, 53, 53)))


    def test_only_a_missing_udp_answer_is_asked_for_again(self):
        late, reset, short = socket.timeout(), ConnectionResetError(), b'x'
        good, wrong = lambda q: F.nxdomain(q), lambda q: F.nxdomain(F.query('ee' * 16))
        cases = {'at once': ([good], [good], True, 1, 0), 'one lost': ([late, good], [good], True, 2, 1), 'two lost': ([late, late, good], [good], True, 3, 1),
                 'all lost': ([late] * 9, [], False, 3, 0), 'wrong': ([wrong, good], [], False, 1, 0), 'too short': ([short, good], [], False, 1, 0),
                 'refused': ([reset, good], [], False, 1, 0), 'lost, then wrong': ([late, wrong, good], [], False, 2, 0),
                 'TCP lost': ([good], [late, good], False, 1, 0), 'TCP wrong': ([good], [wrong, good], False, 1, 0)}
        for name, (udp, tcp, want, udp_tries, waits) in cases.items():
            sent, waited, out = {'udp': [], 'tcp': []}, [], io.StringIO()

            def reply(proto, q):
                sent[proto].append(q)
                a = {'udp': udp, 'tcp': tcp}[proto][len(sent[proto]) - 1]
                if isinstance(a, Exception):
                    raise a
                return a if isinstance(a, bytes) else a(q)
            sock = fake(settimeout=lambda self, t: None, sendto=lambda self, q, to: setattr(self, 'q', q), recv=lambda self, n: reply('udp', self.q))
            with self.subTest(name), mock.patch.object(fence.socket, 'socket', sock), mock.patch.multiple(
                    fence, tcp_exchange=lambda ip, port, q, secs: reply('tcp', q), pause=waited.append, END=[float('inf')]), contextlib.redirect_stdout(out):
                self.assertIs(fence.resolver_answers(R0), want)
                self.assertEqual((len(sent['udp']), len(sent['tcp']), waited), (udp_tries, int(bool(tcp)), [fence.SETTLE] * waits))
                self.assertEqual(len(set(sent['udp'])), udp_tries)  # a new name each time
                lost = [i + 1 for i, a in enumerate(udp[:udp_tries]) if a is late]
                self.assertEqual(out.getvalue(), ''.join('no answer over UDP from the resolver, try %d of 3\n' % i for i in lost))
                for proto, answers in (('udp', udp), ('tcp', tcp)):  # every other lookup: one try, a plain yes or no
                    sent[proto].clear()
                    if answers:
                        self.assertIs(fence.ask(R0, 'ab' * 16, proto), answers[0] is good)
                        self.assertEqual(len(sent[proto]), 1)

    def test_only_two_lookups_are_repeated_and_neither_during_a_capture(self):
        text = (HERE / 'fence.py').read_text()
        self.assertEqual(re.findall(r'(?<!def )\bpatient\(([^)].*)', text), ["'resolver', lambda: heard(r0, secrets.token_hex(16) + '.' + F.ZONE, 'udp'))",
                         "'listener', lambda: heard(ip, 'github.com', 'udp', up, True))[0] and lookup(ip, 'github.com', 'tcp', tp, True)):"])
        self.assertEqual((len(re.findall(r'\bheard\([^)]', text)), text.count('resolver_answers(')), (4, 2))  # defined, lookup(), the two; defined, preflight()
        body = text[text.index('def preflight('):text.index('def drive(')]
        self.assertLess(body.index('resolver_answers(r0)'), body.index('Capture('))
        self.assertEqual(re.findall(r'\bask\(.*', body), ["ask(r0, canary[0], 'udp'), ask(r0, canary[1], 'tcp')"])


class RunAndCleanup(unittest.TestCase):
    def test_shared_deadline(self):
        with mock.patch.multiple(fence, END=[time.monotonic() - 1]):
            self.assertRaises(F.Refused, fence.left, 5)
            for fn, arg in ((fence.ask, ('127.0.0.1', 'ab' * 16, 'udp')), (fence.pktmon, ('list',)), (fence.ps, ('Get-Date',)), (fence.pause, (0,))):
                self.assertRaises(F.Refused, fn, *arg)  # refused before anything starts
            records = []
            self.assertRaises(F.Refused, fence.run, {'h': H, 'r0': R0}, {'s0_gate': 'not reached'}, records, None, F.Ledger())
            self.assertEqual(records, [])
        with mock.patch.multiple(fence, END=[time.monotonic() + 60]):
            self.assertLessEqual(fence.left(300), 60 + 1e-6)  # float rounding of a large monotonic clock

    def test_whole_download_and_exchange_are_bounded(self):
        release = threading.Event()  # data keeps coming, so no single blocking read times out; unbounded, it takes two minutes
        self.addCleanup(release.set)
        slow = fake(read=lambda self, n: release.wait(120) and b'')
        with mock.patch.object(fence.urllib.request, 'urlopen', return_value=slow()), mock.patch.multiple(fence, END=[time.monotonic() + 0.4]):
            t = time.monotonic()
            self.assertRaises(F.Refused, fence.install, Path('.'), {})
            self.assertLess(time.monotonic() - t, 60)
        now, msg, waits = [0.0], tcpq('ab' * 16, True), []  # the exchange runs on its own clock: half a second a byte, 3 s allowed

        def recv(self, n):
            now[0] += 0.5
            return bytes([self.data.pop(0)])
        trickle = fake(sendall=lambda self, d: setattr(self, 'data', bytearray(msg)), settimeout=lambda self, t: waits.append(t), recv=recv)()
        with mock.patch.object(fence.socket, 'create_connection', return_value=trickle), mock.patch.multiple(fence, time=SimpleNamespace(monotonic=lambda: now[0]), END=[float('inf')]):
            self.assertFalse(fence.ask(R0, 'ab' * 16, 'tcp'))
        self.assertEqual((now[0], len(msg) - len(trickle.data), waits), (3.0, 6, [3.0, 2.5, 2.0, 1.5, 1.0, 0.5]))

    def test_a_download_is_tried_again_and_only_the_pinned_bytes_count(self):
        good, sha, url = b'pinned', hashlib.sha256(b'pinned').hexdigest(), 'https://example.invalid/f'
        err = lambda code: fence.urllib.request.HTTPError(url, code, 'x', None, None)
        gone, other = 'cannot download f', 'SHA-256 mismatch for f'
        cases = {'at once': ([good], good), 'after errors': ([err(503), ConnectionResetError(), http.client.IncompleteRead(b''), good], good), 'after a cut transfer': ([good[:3], good], good),
                 'gone': ([err(404)] * 9, gone), 'other bytes': ([b'other'] * 9, other), 'never the wrong bytes': ([b'other', b'other', b'other', err(503), good], gone)}
        for name, (answers, want) in cases.items():
            asked = []

            def urlopen(u, timeout):
                asked.append(u)
                a = answers[len(asked) - 1]
                if isinstance(a, Exception):
                    raise a
                return fake(read=lambda self, n: a)()
            with self.subTest(name), mock.patch.object(fence.urllib.request, 'urlopen', urlopen), mock.patch.multiple(fence, pause=lambda s: None, END=[float('inf')]):
                try:
                    got = fence.download(sha, 'f', url)
                except F.Refused as e:
                    got = str(e)
                self.assertEqual((got, set(asked), len(asked) <= fence.FETCHES), (want, {url}, True))

    def test_tool_text_that_cannot_be_decoded_is_none_and_leaves_no_traceback(self):
        py = lambda code: fence.tool([sys.executable, '-I', '-c', 'import sys; ' + code], 60)
        seen = []
        with mock.patch.object(fence.threading, 'excepthook', seen.append), mock.patch.object(fence.locale, 'getpreferredencoding', lambda x: 'cp1252'):
            r = py(r"sys.stdout.buffer.write(b'a\r\nb\x81'); sys.stderr.buffer.write(b'c\r\nd\xe9'); sys.exit(3)")
            self.assertEqual(vars(r), {'returncode': 3, 'stdout': None, 'stderr': 'c\nd\xe9'})
            self.assertEqual(vars(py(r"sys.stderr.buffer.write(b'\x81')")), {'returncode': 0, 'stdout': '', 'stderr': None})
        self.assertEqual(seen, [])
        with mock.patch.object(fence, 'tool', lambda *a: SimpleNamespace(returncode=0, stdout=None, stderr='')):
            self.assertRaisesRegex(F.Refused, 'PowerShell step failed: Get-X', fence.ps, 'Get-X -Y')
            self.assertRaisesRegex(F.Refused, 'why', fence.pktmon_ok, 'why', 'list')

    @unittest.skipUnless(os.name == 'nt', 'Windows PowerShell')
    def test_an_error_in_any_powershell_statement_stops_the_step(self):
        self.assertEqual(fence.ps("'on'"), 'on\n')
        for cmd in ("Get-Item 'C:/none/x'; 'on'", "@('C:/none/x') | % { Get-Item $_ }; 'on'", "$a = Get-NetAdapter -InterfaceIndex 999999; 'on'", 'exit 4'):
            with self.subTest(cmd):
                self.assertRaises(F.Refused, fence.ps, cmd)

    def test_the_runner_lookup_must_resolve_before_any_dns_change(self):
        q, a, nop = F.query('github', zone='com'), b'\xc0\x0c' + struct.pack('>HHIH', 1, 1, 60, 4) + bytes(4), lambda self, *x: None
        resp = lambda flags, count, body=a: q[:2] + struct.pack('>5H', flags, 1, count, 0, 0) + q[12:] + body
        good = resp(0x8180, 1)
        cases = {'SERVFAIL': resp(0x8182, 1), 'NXDOMAIN': resp(0x8183, 0, b''), 'no answer': resp(0x8180, 0, b''), 'truncated': resp(0x8380, 1),
                 'cut answer': resp(0x8180, 1, a[:-2]), 'CNAME only': resp(0x8180, 1, a[:2] + struct.pack('>HHIH', 5, 1, 60, 2) + b'\xc0\x0c'), 'ok': good}
        serve = lambda self, ip, lsym, port=53: self.ports.__setitem__(lsym, (ip, 53, 53))
        for name, reply in cases.items():
            for proto in ('udp', 'tcp'):
                replies, dns = {'udp': good, 'tcp': good, proto: reply}, []
                with self.subTest(name, proto=proto), mock.patch.object(fence.Resolver, 'serve', serve), mock.patch.object(
                        fence.socket, 'socket', fake(settimeout=nop, sendto=nop, recv=lambda self, n: replies['udp'])), mock.patch.multiple(
                        fence, tcp_exchange=lambda *x: replies['tcp'], boot=lambda *x: None, set_dns=lambda *x: dns.append(x), END=[float('inf')]):
                    try:
                        fence.run({'h': H, 'r0': R0, 'saved': [(6, [R0])]}, {'s0_gate': True}, [], fence.Resolver(F.Ledger()), F.Ledger())
                    except F.Refused as e:
                        dns.append(str(e))
                    self.assertEqual(dns[0] == 'a listener does not forward ordinary lookups', name != 'ok')

    def test_a_listener_s_lost_udp_answer_is_asked_for_again_and_nothing_else(self):
        q, a = F.query('github', zone='com'), b'\xc0\x0c' + struct.pack('>HHIH', 1, 1, 60, 4) + bytes(4)
        good, servfail, late, reset = q[:2] + struct.pack('>5H', 0x8180, 1, 1, 0, 0) + q[12:] + a, q[:2] + struct.pack('>5H', 0x8182, 1, 0, 0, 0) + q[12:], socket.timeout(), ConnectionResetError()
        nop, serve = lambda self, *x: None, lambda self, ip, lsym, port=53: self.ports.__setitem__(lsym, (ip, 53, 53))
        cases = {'none lost': ([good], good, True, 0, 3), 'two lost': ([late, late, good], good, True, 6, 9), 'all lost': ([late] * 3, good, False, 3, 3),
                 'wrong': ([servfail, good], good, False, 0, 1), 'refused': ([reset, good], good, False, 0, 1), 'lost, then wrong': ([late, servfail], good, False, 1, 2),
                 'TCP lost': ([good], late, False, 0, 1)}  # per listener: UDP answers; TCP answer; whether the DNS change follows; lines logged; UDP queries in all
        for name, (udp, tcp, want, logged, queries) in cases.items():
            asked, tcps, dns, out, res = [], [], [], io.StringIO(), fence.Resolver(F.Ledger())

            def give(x):
                if isinstance(x, Exception):
                    raise x
                return x
            sock = fake(settimeout=nop, sendto=lambda self, *x: asked.append(x), recv=lambda self, n: give(udp[(len(asked) - 1) % len(udp)]))
            with self.subTest(name), mock.patch.object(fence.Resolver, 'serve', serve), mock.patch.object(fence.socket, 'socket', sock), mock.patch.multiple(
                    fence, tcp_exchange=lambda *x: tcps.append(x) or give(tcp), boot=lambda *x: None, set_dns=lambda *x: dns.append(x), END=[float('inf')]), contextlib.redirect_stdout(out):
                with contextlib.nullcontext() if want else self.assertRaisesRegex(F.Refused, 'a listener does not forward ordinary lookups'):
                    fence.run({'h': H, 'r0': R0, 'saved': [(6, [R0])]}, {'s0_gate': True}, [], res, F.Ledger())
                self.assertEqual((bool(dns), len(out.getvalue().splitlines()), len(asked)), (want, logged, queries))
                self.assertLessEqual(len(tcps), 3)  # one try per listener
                self.assertEqual((set(out.getvalue().splitlines()) <= {'no answer over UDP from the listener, try %d of 3' % i for i in (1, 2, 3)}, res.receipts, res.foreign, res.errors), (True, [], 0, 0))

    def test_a_forwarded_lookup_without_an_answer_leaves_no_trace_in_the_counts(self):
        ledger = F.Ledger()
        res = fence.Resolver(ledger)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent:  # an upstream that never answers
            silent.bind(('127.0.0.1', 0))
            res.upstream = ('127.0.0.1', silent.getsockname()[1], 1)
            up = res.serve('127.0.0.1', 'L', port=0)[0]
            try:
                self.assertIsNone(fence.heard('127.0.0.1', 'github.com', 'udp', up, True))
                self.assertTrue(res.join(60))
            finally:
                self.assertTrue(res.stop_intake())
        self.assertEqual((res.receipts, res.foreign, res.errors, ledger.reasons()), ([], 0, 0, ()))

    def test_s0_gate_stops_before_any_dns_change(self):
        calls, setup = [], {'s0_gate': 'not reached'}
        with mock.patch.multiple(fence, boot=lambda *a: None, set_dns=lambda *a: calls.append(a)):
            fence.run({'h': H, 'r0': R0}, setup, [], fence.Resolver(F.Ledger()), F.Ledger())
        self.assertEqual((setup['s0_gate'], 'run' in setup, calls), (False, False, []))

    def test_cleanup_order_and_every_result(self):
        order = []

        class Res:
            errors = 1

            def stop_intake(self):
                order.append('intake')
                raise OSError('x')

            def join(self, timeout):
                return order.append('join') is None
        cap, end = SimpleNamespace(abort=lambda: order.append('capture') is None, sweep=lambda: order.append('sweep') is None, erase=lambda: order.append('erase') is None), [0.0]
        with tempfile.TemporaryDirectory() as tmp, mock.patch.multiple(fence, restore=lambda *a: order.append('restore') is None, END=end):
            setup, ctx = {}, {'start': time.monotonic() - fence.RUN - 1, 'cap': cap, 'changed': True, 'saved': [], 'orig': [], 'capdir': Path(tmp) / 'nic'}
            before = time.monotonic()
            fence.cleanup(ctx, setup, Res())
            self.assertTrue(before <= end[0] - fence.RESERVE + 1e-6 and end[0] - fence.RESERVE <= time.monotonic() + 1e-6)  # counted from cleanup's own start
        self.assertEqual(order, ['intake', 'join', 'capture', 'restore', 'sweep', 'erase'])
        self.assertEqual(setup, {'in_time': False, 'intake_stopped': 'cleanup error: OSError', 'workers_joined': True, 'captures_stopped': True,
                                 'restore': True, 'raw_capture_searched': True, 'raw_capture_deleted': True, 'listener_errors': False})


class FullRun(unittest.TestCase):
    """fence.experiment end to end on a fake clock with fake setup and boots: the budget, the gates and the written verdict."""
    def experiment(self, boot_secs, leak=None, forward=True):
        now, log, (ref, receipts, _) = [0.0], [], clean()
        tick = lambda s: now.__setitem__(0, now[0] + s)

        install = lambda work, setup: (tick(600), setup.update(pins=True, recipe=True), {'pins': {}})[-1]  # slow setup
        preflight = lambda ctx, res, ledger: (tick(300), ctx.update(orig=[R0], r0=R0, h=H, saved=[(6, [R0])]))

        def boot(b, ctx, rec, res, ledger):
            log.append(now[0])
            tick(boot_secs)
            rec.update(copy.deepcopy(row(ref, b['id'])))
            mine = {a['nonce'] for a in rec['attempts']} | {n for rnd in rec['probes'].values() for p in rnd.values() for n in p}
            res.receipts += [x for x in receipts if x[2] in mine]
            if b['id'] == leak:
                ledger.leak(leak + ': guest saw slirp answer')
        serve = lambda self, ip, lsym, port=53: self.ports.__setitem__(lsym, (ip, 53, 53))
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()), mock.patch.object(fence.Resolver, 'serve', serve), mock.patch.multiple(
                fence, time=SimpleNamespace(monotonic=lambda: now[0], sleep=tick), END=[0.0], install=install, preflight=preflight, boot=boot,
                set_dns=lambda *a: log.append('dns'), restore=lambda *a: True, heard=lambda *a: forward):
            code = fence.experiment(Path(tmp), Path(tmp))
            return code, json.loads((Path(tmp) / 'verdict.json').read_text()), log, fence.END[0]

    def test_budget_gates_and_the_written_verdict(self):
        code, doc, log, _ = self.experiment(60)
        self.assertEqual((code, doc['verdict'], len(doc['boots']), log.count('dns')), (0, 'PASS', 21, 3))
        code, doc, _, _ = self.experiment(60, leak='16-T-plain-S1')
        self.assertEqual((code, doc['verdict'], len(doc['boots'])), (1, 'FAIL', 21))  # the production document, not the fallback
        code, doc, log, end = self.experiment(170)  # slow boots: 11 start before 44 min, none after; cleanup is capped at 55 min
        starts = [t for t in log if t != 'dns']
        self.assertEqual((code, doc['verdict'], len(starts), max(starts) < fence.RUN), (1, 'INCONCLUSIVE', 11, True))
        self.assertEqual((doc['setup']['run'], doc['setup']['in_time'], end), ('time budget exhausted', False, fence.LIMIT))
        code, doc, log, _ = self.experiment(60, forward=False)
        self.assertEqual((code, doc['setup']['run'], 'dns' in log), (1, 'a listener does not forward ordinary lookups', False))


if __name__ == '__main__':
    unittest.main()
