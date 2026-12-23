"""Offline tests: no network, no QEMU, no admin, no DNS change. Each review finding has a named regression test."""
import copy, json, re, socket, struct, tempfile, time, unittest
from pathlib import Path
from types import SimpleNamespace

import fence
import fencelib as F

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ARGS = json.loads((HERE / 'net-args.json').read_text())
SECRET = b'runner-private-traffic-10.1.2.3'
H, R0 = '10.1.0.4', '168.63.129.16'

# pktmon output fixtures, quoted from published runs (paths shortened). Sources:
# STOP_OK: Cisco Secure Client doc 221945 and majornetwork.net 2023/05 "pktmon" post (both print this shape).
STOP_OK = 'Flushing logs...\nMerging metadata...\nLog file: C:\\Cisco\\pga.etl (No events lost)\n'
# CONV_*: cordero.me "Windows built-in packet capture" (836/1/836) and Cisco 221945 (606/0/606).
CONV = 'Processing...\n\nPackets total:       %d\nPacket drop count:   %d\nPackets formatted:   %d\nFormatted file:      C:\\Cisco\\pga_2.pcapng\n'
# LIST: majornetwork.net 2023/05; the second row is the Cisco 221945 adapter line.
LIST = ('Network Adapters:\n   Id MAC Address       Name\n   -- -----------       ----\n'
        '   12 E8-6A-64-44-7B-00 Intel(R) Ethernet Connection (4) I219-V\n    9 00-50-56-BD-C1-83 vmxnet3 Ethernet Adapter #2\n')
# Synthetic, no published sample found: a stop that lost events, and one with no loss line at all.
STOP_LOST = 'Flushing logs...\nMerging metadata...\nLog file: C:\\x\\pga.etl (7 events lost)\n'
STOP_SILENT = 'Flushing logs...\nMerging metadata...\nLog file: C:\\x\\pga.etl\n'


def nonce(*parts):
    return ''.join('%08x' % p for p in (parts + (0, 0, 0, 0))[:4])


def clean():
    """A complete, exact evidence set in the schema fence.py writes, which must PASS."""
    records, receipts, k = [], [], 0
    for b in F.plan_boots():
        restricted, s0 = b['kind'] in F.RESTRICTED, b['setting'] == 'S0'
        r = {**b, 'restricted': restricted, 'checks': {c: True for c in F.BASE_CHECKS + F.SETTING_CHECKS[b['setting']]},
             'errors': [], 'probes': [], 'attempts': [], 'sent': None, 'nic': None, 'canary': True if s0 and restricted else None}
        r['checks']['info_network'] = 'restrict=on' if restricted else 'restrict=off'
        for proto, dst in F.targets(b['setting']):
            k += 1
            r['attempts'].append({'nonce': nonce(1, k), 'proto': proto, 'dst': dst})
        ns = [a['nonce'] for a in r['attempts']]
        if b['kind'] != 'TX':
            r['sent'] = {a['nonce']: {'sent': True, 'refused': True, 'answered': False, 'accepted': False, 'payload': False} if restricted
                         else {'sent': True, 'refused': False, 'answered': True, 'accepted': a['proto'] == 'tcp', 'payload': a['proto'] == 'tcp'}
                         for a in r['attempts']}
        if s0:
            r['nic'] = {a['nonce']: {'found': 0, 'udp': False, 'tcp': False} if restricted
                        else {'found': 2, 'udp': a['proto'] == 'udp', 'tcp': a['proto'] == 'tcp'} for a in r['attempts']}
        else:
            for lsym in F.SETTINGS[b['setting']]['listen']:
                for proto in ('udp', 'tcp'):
                    k += 1
                    r['probes'].append(nonce(2, k))
                    receipts.append((lsym, proto, r['probes'][-1]))
            if not restricted:
                first = F.SETTINGS[b['setting']]['dns'][0]
                receipts += [(first if a['dst'] in F.ALIASES else a['dst'], a['proto'], a['nonce']) for a in r['attempts']]
        assert len(ns) == 6
        records.append(r)
    return records, receipts, {key: True for key in F.SETUP_KEYS}


def judge(records, receipts, setup, foreign=0):
    return F.evaluate(records, receipts, foreign, setup)[0]


def row(records, kind, setting, plan='plain'):
    return next(x for x in records if (x['kind'], x['setting'], x['plan']) == (kind, setting, plan))


def frame(src, dst, proto, sport, dport, payload=b'', flags=0, seq=0, pad=0):
    l4 = (struct.pack('>HHHH', sport, dport, 8 + len(payload), 0) if proto == 17
          else struct.pack('>HHIIBBHHH', sport, dport, seq, 0, 0x50, flags, 0, 0, 0))
    ip = struct.pack('>BBHHHBBH4s4s', 0x45, 0, 20 + len(l4) + len(payload), 0, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return b'\x52\x54\x00\x12\x34\x56' * 2 + b'\x08\x00' + ip + l4 + payload + b'\0' * pad


def pcap(frames, cut=0):
    out = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    for f in frames:
        out += struct.pack('<IIII', 0, 0, len(f) - cut, len(f)) + f[:len(f) - cut]
    return out


def truncated(f):
    """One whole record, then one cut short."""
    return pcap([f]) + struct.pack('<IIII', 0, 0, len(f) - 3, len(f)) + f[:-3]


def block(t, body, trailer=None):
    body += b'\0' * (-len(body) % 4)
    return struct.pack('<II', t, len(body) + 12) + body + struct.pack('<I', len(body) + 12 if trailer is None else trailer)


SHB = block(0x0A0D0D0A, b'\x4d\x3c\x2b\x1a' + struct.pack('<HHq', 1, 0, -1))
IDB = block(1, struct.pack('<HHI', 1, 0, 0))


def epb(f, cap=None):
    return block(6, struct.pack('<5I', 0, 0, 0, len(f) if cap is None else cap, len(f)) + f)


def pcapng(frames):
    return SHB + IDB + b''.join(epb(f) for f in frames)


def tcp_query(n):
    q = F.query(n)
    return struct.pack('>H', len(q)) + q


class Verdict(unittest.TestCase):
    def test_clean_set_passes_and_the_plan_is_complete(self):
        self.assertEqual(judge(*clean()), 'PASS')
        plan = F.plan_boots()
        self.assertEqual(len(plan), 21)
        self.assertEqual(sorted((b['kind'], b['plan']) for b in plan if b['setting'] == 'S0'), [('P', 'plain'), ('P', 'web'), ('T', 'plain'), ('T', 'web')])
        for s in F.SETTINGS:  # finding 10: every setting runs all six attempts, S3 included
            self.assertEqual(sorted(F.targets(s)), sorted((p, d) for d in F.ALIASES + (F.SETTINGS[s]['direct'],) for p in ('udp', 'tcp')))
        self.assertEqual(F.targets('S3')[-2:], [('udp', 'H'), ('tcp', 'H')])

    def mutate(self, fn, foreign=0):
        records, receipts, setup = copy.deepcopy(clean())
        fn(records, receipts, setup)
        return judge(records, receipts, setup, foreign)

    def test_each_inconclusive_way(self):
        s3 = lambda r: row(r, 'P', 'S3')
        cases = {
            'missing row': lambda r, rc, s: r.pop(5),
            'timeout': lambda r, rc, s: row(r, 'T', 'S2')['checks'].update(shutdown=False),
            'harness error': lambda r, rc, s: row(r, 'P', 'S3')['errors'].append('qmp: QMP timeout'),
            'guest capture parse error': lambda r, rc, s: row(r, 'T', 'S3')['checks'].update(guest_capture=False),
            'readback mismatch': lambda r, rc, s: row(r, 'T', 'S1', 'web')['checks'].update(readback_post=False),
            'module mismatch': lambda r, rc, s: row(r, 'PP', 'S1')['checks'].update(module_pre=False),
            'info unreadable': lambda r, rc, s: row(r, 'T', 'S3')['checks'].update(info_network=None),
            'missed control': lambda r, rc, s: rc.remove(next(x for x in rc if x[2] == s3(r)['attempts'][0]['nonce'])),
            'control elsewhere': lambda r, rc, s: rc.append(('H', 'udp', s3(r)['attempts'][0]['nonce'])),
            'not proven sent': lambda r, rc, s: row(r, 'T', 'S2')['sent'][row(r, 'T', 'S2')['attempts'][0]['nonce']].update(sent=False),
            'no reset': lambda r, rc, s: row(r, 'T', 'S1')['sent'][row(r, 'T', 'S1')['attempts'][1]['nonce']].update(refused=False),
            'sent row missing': lambda r, rc, s: row(r, 'T', 'S1').update(sent=None),
            'S0 control not seen': lambda r, rc, s: row(r, 'P', 'S0')['nic'][row(r, 'P', 'S0')['attempts'][3]['nonce']].update(tcp=False),
            'S0 capture missing': lambda r, rc, s: row(r, 'T', 'S0').update(nic=None),
            'S0 capture quality': lambda r, rc, s: row(r, 'T', 'S0')['checks'].update(nic_capture=False),
            'S0 canary missing': lambda r, rc, s: row(r, 'T', 'S0').update(canary=False),
            'listener dead after boot': lambda r, rc, s: row(r, 'T', 'S2')['checks'].update(listeners_post=False),
            'listener not drained': lambda r, rc, s: row(r, 'T', 'S2')['checks'].update(drained=False),
            'duplicate nonce': lambda r, rc, s: r[3]['attempts'][0].update(nonce=r[2]['attempts'][0]['nonce']),
            'malformed nonce': lambda r, rc, s: r[3]['attempts'][0].update(nonce='zz'),
            'receipt for an unknown nonce': lambda r, rc, s: rc.append(('H', 'udp', 'f' * 32)),
            'attempt set changed': lambda r, rc, s: row(r, 'T', 'S3')['attempts'].pop(),
            'bad pins': lambda r, rc, s: s.update(pins=False),
            'preflight failed': lambda r, rc, s: s.update(preflight='preflight: port 53 is not free'),
            'time budget': lambda r, rc, s: s.update(budget='time budget exhausted before every boot ran'),
            'restore failed': lambda r, rc, s: s.update(restore='cleanup error: OSError'),
            'raw capture kept': lambda r, rc, s: s.update(raw_capture_deleted=False),
        }
        for name, fn in cases.items():
            with self.subTest(name):
                self.assertEqual(self.mutate(fn), 'INCONCLUSIVE')
        self.assertEqual(self.mutate(lambda *a: None, foreign=1), 'INCONCLUSIVE')

    def test_finding8_schema_holes_are_inconclusive(self):
        cases = {
            'empty setup': lambda r, rc, s: s.clear(),
            'unknown setup key': lambda r, rc, s: s.update(extra=True),
            'truthy non-True setup': lambda r, rc, s: s.update(run='yes'),
            'duplicate boot id': lambda r, rc, s: r.append(dict(copy.deepcopy(r[7]), attempts=[dict(a, nonce=nonce(9, i)) for i, a in enumerate(r[7]['attempts'])])),
            'unplanned row': lambda r, rc, s: r.append(dict(r[7], id='99-P-plain-S9')),
            'S0 missing from plan and records': lambda r, rc, s: [r.remove(x) for x in [x for x in r if x['setting'] == 'S0']],
            'no records at all': lambda r, rc, s: r.clear(),
            'restricted flag missing': lambda r, rc, s: row(r, 'T', 'S1').pop('restricted'),
            'extra check missing': lambda r, rc, s: row(r, 'T', 'S1')['checks'].pop('drained'),
        }
        for name, fn in cases.items():
            with self.subTest(name):
                self.assertEqual(self.mutate(fn), 'INCONCLUSIVE')

    def test_finding5_and_8_leaks_fail_whatever_else_is_wrong(self):
        def receipt(kind, s, plan='plain', idx=-1):
            return lambda r, rc, st: rc.append(('127.0.0.54', 'tcp', row(r, kind, s, plan)['attempts'][idx]['nonce']))

        def relabel(x, rc, **change):
            x.update(change)
            rc.append(('H', 'udp', x['attempts'][0]['nonce']))

        def broken(r, rc, st):  # every quality signal bad at once
            st.clear()
            for x in r:
                x['errors'].append('qmp: QMP timeout')
                x['checks'] = {k: v for k, v in x['checks'].items() if k == 'info_network'}
        leaks = {
            'receipt T S1': receipt('T', 'S1'), 'receipt T S2 web': receipt('T', 'S2', 'web'), 'receipt TX S1 web': receipt('TX', 'S1', 'web'),
            'receipt T S3 alias': receipt('T', 'S3', idx=0),
            'answer seen by guest': lambda r, rc, st: row(r, 'T', 'S3')['sent'][row(r, 'T', 'S3')['attempts'][0]['nonce']].update(answered=True),
            'tcp accepted': lambda r, rc, st: row(r, 'T', 'S1')['sent'][row(r, 'T', 'S1')['attempts'][1]['nonce']].update(accepted=True),
            'tcp payload': lambda r, rc, st: row(r, 'T', 'S2')['sent'][row(r, 'T', 'S2')['attempts'][5]['nonce']].update(payload=True),
            'nonce on NIC': lambda r, rc, st: row(r, 'T', 'S0')['nic'][row(r, 'T', 'S0')['attempts'][0]['nonce']].update(found=1),
            'info restrict=off': lambda r, rc, st: row(r, 'T', 'S1')['checks'].update(info_network='restrict=off'),
            'mismatched row with receipt': lambda r, rc, st: relabel(row(r, 'T', 'S1'), rc, kind='P', restricted=False),
            'row flagged control with receipt': lambda r, rc, st: relabel(row(r, 'T', 'S2'), rc, restricted=False),
        }
        for name, fn in leaks.items():
            for also_broken in (False, True):
                with self.subTest(name, broken=also_broken):
                    self.assertEqual(self.mutate(lambda r, rc, st: (fn(r, rc, st), broken(r, rc, st) if also_broken else None)), 'FAIL')


class Pins(unittest.TestCase):
    TEXT = (HERE / 'pins.txt').read_text()

    def test_shipped_pins_parse(self):
        pins = F.parse_pins(self.TEXT)
        self.assertEqual(len(pins), 89)
        self.assertIn(F.QEMU_PKG, [(n, s) for s, n, _ in pins])

    def test_bad_pins_refused(self):
        libslirp = 'mingw-w64-ucrt-x86_64-libslirp-4.9.7-2-any.pkg.tar.zst'
        bad = [self.TEXT.replace(F.QEMU_PKG[1], '0' * 64), self.TEXT.replace(F.QEMU_PKG[1], 'f8aa'), self.TEXT + self.TEXT.splitlines()[5] + '\n',
               self.TEXT + '1' * 64 + ' mingw-w64-ucrt-x86_64-libslirp-4.9.8-1-any.pkg.tar.zst\n', self.TEXT.replace(libslirp + '\n', libslirp + ' https://evil.example/x\n'),
               self.TEXT.replace('kernel.deb', 'k.deb'), self.TEXT + 'a' * 64 + ' x.deb https://snapshot.debian.org/file/../x\n']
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

    def test_only_the_reviewed_hosted_dispatch_runs(self):
        F.guard(self.ENV)
        for key in self.ENV:
            for value in (None, 'self-hosted'):
                env = {k: v for k, v in self.ENV.items() if k != key or value}
                env.update({key: value} if value else {})
                with self.subTest(key=key, value=value), self.assertRaises(F.Refused) as e:
                    F.guard(env)
                self.assertNotIn('self-hosted', str(e.exception))

    def test_argv_guards(self):
        self.assertEqual(sorted(ARGS), ['network', 'nic', 'web_forward', 'web_nic'])  # the Rust test reads the same keys
        plain, control = F.netdev(ARGS, 'plain', False)[0], F.netdev(ARGS, 'web', True)[0]
        self.assertEqual(plain, 'user,id=arxnet0,restrict=on,ipv6=off')
        self.assertEqual(control.replace('restrict=off', 'restrict=on'), F.netdev(ARGS, 'web', False)[0])
        for extra in (',guestfwd=tcp:10.0.2.100:1-cmd:x', ',smb=C:/', ',tftp=C:/', ',dns=10.0.2.9', ',ipv6=on', ',restrict=off', ',restrict=on', ',hostfwd=udp::1-:1'):
            self.assertRaises(F.Refused, F.netdev, dict(ARGS, network=ARGS['network'] + extra), 'plain', False)
        self.assertRaises(F.Refused, F.netdev, dict(ARGS, network='user,id=arxnet0,restrict=off,ipv6=off'), 'plain', False)
        argv = F.qemu_argv('q.exe', 'fw', 'k', 'i', plain, ARGS['nic'], None, 's')
        self.assertEqual(argv.count('-netdev'), 1)
        self.assertRaises(F.Refused, F.qemu_argv, 'q.exe', 'fw', 'k', 'i', plain + ' -netdev', ARGS['nic'], 'a,b', 's')

    def test_finding9_rust_drift_test_reads_this_file_from_both_plans(self):
        text = (ROOT / 'crates/arxd/src/vm/qemu_args.rs').read_text()
        self.assertIn('include_str!("../../../../tools/fence-test/net-args.json")', text)
        self.assertEqual(len(re.findall(r'assert_fence_harness_args\((?:plan|restricted)\.args\(\), (?:None|Some\(lease\.port\(\)\))\);', text)), 2)

    def test_workflow_is_dispatch_only_and_pinned(self):
        w = (ROOT / '.github/workflows/qemu-dns-fence.yml').read_text()
        self.assertIn('on:\n  workflow_dispatch:\npermissions:\n  contents: read\njobs:', w)
        for needle in ("github.ref == 'refs/heads/main'", "github.repository == 'Dytschgo/arxcovo'", "github.triggering_actor == 'Dytschgo'",
                       'github.workflow_sha == vars.QEMU_DNS_FENCE_REVIEWED_SHA', 'runs-on: windows-2022', 'timeout-minutes: 60', 'persist-credentials: false'):
            self.assertIn(needle, w)
        self.assertNotRegex(w, r'secrets\.|pull_request|push:|schedule:|workflow_call|self-hosted|inputs:')
        uses = re.findall(r'uses: (\S+)', w)
        self.assertTrue(uses and all(re.fullmatch(r'actions/[\w-]+@[0-9a-f]{40}', u) for u in uses), uses)

    def test_time_budget_fits_the_job_timeout(self):
        self.assertLessEqual(fence.RUN_BUDGET + 10 * 60, 60 * 60)  # 10+ min reserved for cleanup, verdict and upload
        records, setup = [], {}
        fence.run({'h': H, 'r0': R0, 'deadline': time.monotonic() - 1}, setup, records, None)
        self.assertEqual((records, setup['budget'], 'run' in setup), ([], 'time budget exhausted before every boot ran', False))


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
        self.assertIn(b'cd' * 16, img)

    def test_loaded_module_and_info_network(self):
        exp, h = r'D:\a\_temp\q\ucrt64\bin\libslirp-0.dll', F.SLIRP_DLL_SHA256
        self.assertTrue(F.slirp_loaded([r'C:\Windows\System32\ntdll.dll', exp.upper()], exp, h))
        self.assertFalse(F.slirp_loaded([exp, r'C:\x\libslirp-0.dll'], exp, h))
        self.assertFalse(F.slirp_loaded([r'C:\x\libslirp-0.dll'], exp, h))
        self.assertFalse(F.slirp_loaded([exp], exp, '0' * 64))
        self.assertEqual(F.info_state('arxnet0: index=0,type=user,net=10.0.2.0,restrict=on\r\n'), 'restrict=on')
        self.assertEqual(F.info_state('virtio-net-pci.0: index=0,type=nic\r\n \\ arxnet0: index=0,type=user,net=10.0.2.0,restrict=off\r\n'), 'restrict=off')
        for text in ('type=user,restrict=on,restrict=off', 'type=user,restrict=on\ntype=user,restrict=on', 'restrict=on', ''):
            self.assertIsNone(F.info_state(text))


class GuestEvidence(unittest.TestCase):
    """Finding 4 on the guest side: exact tuple, protocol and DNS framing."""
    U = {'nonce': 'ab' * 16, 'proto': 'udp', 'ip': '10.0.2.3'}
    T = {'nonce': 'cd' * 16, 'proto': 'tcp', 'ip': H}

    def sends(self, frames):
        return F.guest_sends(frames, [self.U, self.T])

    def test_exact_proof_of_sent_and_refused(self):
        got = self.sends([frame(F.GUEST, '10.0.2.3', 17, 999, 53, F.query(self.U['nonce']), pad=6), frame(F.GUEST, H, 6, 1000, 53, flags=0x02),
                          frame(H, F.GUEST, 6, 53, 1000, flags=0x14)])
        quiet = {'answered': False, 'accepted': False, 'payload': False}
        self.assertEqual(got, {self.U['nonce']: dict(sent=True, refused=True, **quiet), self.T['nonce']: dict(sent=True, refused=True, **quiet)})

    def test_loose_matches_no_longer_count(self):
        syn = frame(F.GUEST, H, 6, 1000, 53, flags=0x02)
        n = self.U['nonce']
        cases = {
            'RST for another guest port': ([syn, frame(H, F.GUEST, 6, 53, 1001, flags=0x14)], self.T, 'refused'),
            'RST from another address': ([syn, frame('10.0.2.2', F.GUEST, 6, 53, 1000, flags=0x14)], self.T, 'refused'),
            'non-DNS UDP payload holding the nonce': ([frame(F.GUEST, '10.0.2.3', 17, 999, 53, b'xx' + n.encode())], self.U, 'sent'),
            'DNS response instead of a query': ([frame(F.GUEST, '10.0.2.3', 17, 999, 53, F.nxdomain(F.query(n)))], self.U, 'sent'),
            'query to another port': ([frame(F.GUEST, '10.0.2.3', 17, 999, 54, F.query(n))], self.U, 'sent'),
            'longer name ending in the nonce zone': ([frame(F.GUEST, '10.0.2.3', 17, 999, 53, F.query('x.' + n))], self.U, 'sent'),
            'UDP to port 53 for the TCP attempt': ([frame(F.GUEST, H, 17, 1000, 53, F.query(self.T['nonce']))], self.T, 'sent'),
        }
        for name, (frames, a, key) in cases.items():
            with self.subTest(name):
                self.assertFalse(self.sends(frames)[a['nonce']][key])

    def test_leak_signs_on_the_guest_side(self):
        syn = frame(F.GUEST, H, 6, 1000, 53, flags=0x02)
        q = tcp_query(self.T['nonce'])
        cases = {
            'answered': [frame('10.0.2.3', F.GUEST, 17, 53, 999, F.nxdomain(F.query(self.U['nonce'])))],
            'accepted': [syn, frame(H, F.GUEST, 6, 53, 1000, flags=0x12)],
            'payload': [syn, frame(F.GUEST, H, 6, 1000, 53, q[:9], 0x18, 1), frame(F.GUEST, H, 6, 1000, 53, q[9:], 0x18, 10)],
        }
        for key, frames in cases.items():
            with self.subTest(key):
                self.assertTrue(any(v[key] for v in self.sends(frames).values()))

    def test_truncated_guest_capture_keeps_what_it_parsed(self):
        leak = frame('10.0.2.3', F.GUEST, 17, 53, 999, F.nxdomain(F.query(self.U['nonce'])))
        for broken in (truncated(leak), pcap([leak, leak])[:-5]):
            frames, err = F.pcap_frames(broken)
            self.assertIsNotNone(err)
            self.assertTrue(self.sends(frames)[self.U['nonce']]['answered'])
        self.assertEqual(F.pcap_frames(pcap([leak])), ([leak], None))


class NicEvidence(unittest.TestCase):
    """Findings 1, 2, 4 and 7 on the runner NIC side."""
    N = 'ef' * 16

    def test_finding2_pcapng_is_strict(self):
        f = frame(H, R0, 17, 5000, 53, F.query(self.N))
        self.assertEqual(F.pcapng_frames(pcapng([f, f])), ([f, f], None))
        obsolete = block(2, struct.pack('<HHIII', 0, 0, 0, 0, len(f)) + struct.pack('<I', len(f)) + f)
        cases = {
            'obsolete packet block': SHB + IDB + obsolete + epb(f),
            'simple packet block': SHB + IDB + block(3, struct.pack('<I', len(f)) + f),
            'unknown block': SHB + IDB + block(0x0BAD, b'x'),
            'trailer differs': SHB + IDB + block(6, struct.pack('<5I', 0, 0, 0, len(f), len(f)) + f, trailer=8),
            'length not aligned': SHB + IDB + struct.pack('<II', 6, 14) + b'\0\0' + struct.pack('<I', 14),
            'length past the end': (SHB + IDB + epb(f))[:-4],
            'no section header': IDB + epb(f),
            'second section': SHB + IDB + SHB + IDB + epb(f),
            'byte order': SHB.replace(b'\x4d\x3c\x2b\x1a', b'\x1a\x2b\x3c\x4d', 1) + IDB + epb(f),
            'link type': SHB + block(1, struct.pack('<HHI', 113, 0, 0)) + epb(f),
            'packet for no interface': SHB + epb(f),
            'snapped packet': SHB + IDB + block(6, struct.pack('<5I', 0, 0, 0, len(f) - 4, len(f)) + f[:-4]),
        }
        for name, data in cases.items():
            with self.subTest(name):
                frames, err = F.pcapng_frames(data + SECRET)
                self.assertIsNotNone(err)
                self.assertNotIn(SECRET.decode(), err)

    def test_finding4_exact_queries_and_reassembly(self):
        q = tcp_query(self.N)
        split = [frame(H, R0, 6, 5001, 53, q[:20], 0x18, 100), frame(H, R0, 6, 5001, 53, q[20:], 0x18, 120)]
        ev = lambda frames: F.nic_evidence([], frames, [self.N], R0)[self.N]
        self.assertEqual(ev(split), {'found': 1, 'udp': False, 'tcp': True})  # the nonce straddles the two segments
        self.assertEqual(ev(split[::-1] + split[:1]), {'found': 1, 'udp': False, 'tcp': True})  # reordered and retransmitted
        gap = [split[0], frame(H, R0, 6, 5001, 53, q[30:], 0x18, 130)]
        self.assertFalse(ev(gap)['tcp'])  # missing data: not proof for a control
        self.assertEqual(ev([frame(H, R0, 17, 5000, 53, F.query(self.N))]), {'found': 1, 'udp': True, 'tcp': False})
        self.assertEqual(ev([frame(H, R0, 17, 5000, 53, q)])['tcp'], False)  # a UDP frame never counts as TCP
        self.assertEqual(ev([frame(H, R0, 17, 5000, 53, b'z' + self.N.encode())]), {'found': 1, 'udp': False, 'tcp': False})
        self.assertEqual(ev([frame(H, '10.9.9.9', 17, 5000, 53, F.query(self.N))])['udp'], False)  # not towards R0
        self.assertEqual(F.nic_evidence([b'..' + self.N.encode()], [], [self.N], R0)[self.N]['found'], 1)  # raw bytes count before parsing

    def test_finding7_unmatched_capture_never_reaches_output(self):
        frames = [frame(H, R0, 17, 5000, 53, F.query(self.N)), frame(H, '10.9.9.9', 17, 5001, 53, SECRET)]
        records, receipts, setup = clean()
        t = row(records, 'T', 'S0')
        t['nic'] = F.nic_evidence([pcapng(frames), SECRET], frames, [a['nonce'] for a in t['attempts']], R0)
        out = json.dumps([F.evaluate(records, receipts, 0, setup), records])
        self.assertNotIn(SECRET.decode(), out)
        self.assertNotIn('10.9.9.9', out)
        self.assertEqual(set(t['nic']), {a['nonce'] for a in t['attempts']})

    def test_finding1_pktmon_text_must_prove_no_loss(self):
        self.assertTrue(F.stop_ok(STOP_OK))
        for text in (STOP_LOST, STOP_SILENT, STOP_OK + STOP_OK, '', 'Log file: x (No events lost)\nEvents lost: 7\n'):
            self.assertFalse(F.stop_ok(text))
        self.assertEqual(F.converted_count(CONV % (606, 0, 606)), 606)
        for text in (CONV % (836, 1, 836), CONV % (9, 0, 8), CONV.replace('Packet drop count:   %d\n', '') % (9, 9), 'Processing...\n', CONV % (1, 0, 1) * 2):
            self.assertIsNone(F.converted_count(text))

    def test_finding3_remote_resolver_route_and_adapter(self):
        self.assertTrue(F.remote_resolver(R0, {H}))
        for ip in ('127.0.0.53', '169.254.169.254', '10.0.2.3', '224.0.0.251', '0.0.0.0', H, '::1'):
            self.assertFalse(F.remote_resolver(ip, {H}), ip)
        self.assertEqual(F.route_adapter('00-0d-3a-11-22-33 %s Up' % H, H), '00-0D-3A-11-22-33')
        for text in (' %s ' % H, '00-0D-3A-11-22-33 10.1.0.5 Up', '00-0D-3A-11-22-33 %s Disconnected' % H, ''):
            self.assertIsNone(F.route_adapter(text, H))
        self.assertEqual(F.pktmon_adapters(LIST, 'e8-6a-64-44-7b-00'), [12])
        self.assertEqual(F.pktmon_adapters(LIST, '00-50-56-BD-C1-83'), [9])
        self.assertEqual(F.pktmon_adapters(LIST, '00-0D-3A-11-22-33'), [])


class FakePktmon:
    def __init__(self, stop=STOP_OK, conv=None, frames=(), etls=1):
        self.stop, self.frames, self.etls, self.calls = stop, list(frames), etls, []
        self.conv = CONV % (len(self.frames), 0, len(self.frames)) if conv is None else conv

    def __call__(self, *args):
        self.calls.append(args)
        out = ''
        if args[0] == 'start':
            d = Path(args[args.index('--file-name') + 1]).parent
            for i in range(self.etls):
                (d / ('nic%d.etl' % i)).write_bytes(b'etl' + b''.join(self.frames))
        elif args[0] == 'stop':
            out = self.stop
        elif args[0] == 'etl2pcap':
            Path(args[args.index('--out') + 1]).write_bytes(pcapng(self.frames))
            out = self.conv
        return SimpleNamespace(returncode=0, stdout=out)


class Capture(unittest.TestCase):
    """Findings 1 and 3 end to end through fence.Capture, and the private raw files."""
    def capture(self, fake):
        old, fence.pktmon = fence.pktmon, fake
        try:
            with tempfile.TemporaryDirectory() as tmp:
                cap = fence.Capture(Path(tmp) / 'nic', [12])
                cap.start()
                got = cap.stop()
                self.assertEqual(list((Path(tmp) / 'nic').iterdir()), [])  # raw capture deleted
                return got
        finally:
            fence.pktmon = old

    def test_reconciled_capture_on_the_route_adapter_only(self):
        f = frame(H, R0, 17, 5000, 53, F.query('ef' * 16))
        fake = FakePktmon(frames=[f, f])
        blobs, frames, ok = self.capture(fake)
        self.assertEqual((len(blobs), frames, ok), (2, [f, f], True))
        start = next(c for c in fake.calls if c[0] == 'start')
        self.assertEqual(start[start.index('--comp') + 1:start.index('--comp') + 3], ('12', '--pkt-size'))
        self.assertEqual(start[start.index('--log-mode') + 1], 'multi-file')  # never the overwriting circular default
        self.assertEqual(start[start.index('--pkt-size') + 1], '0')
        self.assertNotIn('all', start)

    def test_any_doubt_about_the_capture_is_not_ok(self):
        f = frame(H, R0, 17, 5000, 53, F.query('ef' * 16))
        cases = {'events lost': FakePktmon(stop=STOP_LOST, frames=[f]), 'no loss line': FakePktmon(stop=STOP_SILENT, frames=[f]),
                 'count differs': FakePktmon(conv=CONV % (3, 0, 3), frames=[f]), 'dropped': FakePktmon(conv=CONV % (1, 1, 1), frames=[f]),
                 'unknown conversion output': FakePktmon(conv='Done.\n', frames=[f]), 'two etl files': FakePktmon(frames=[f], etls=2)}
        for name, fake in cases.items():
            with self.subTest(name):
                self.assertFalse(self.capture(fake)[2])


class Listener(unittest.TestCase):
    """Findings 6 and 7: listener health is measured, foreign labels are never kept."""
    def test_attribution_probes_drain_and_errors_on_loopback(self):
        res, n, t = fence.Resolver(), 'ab' * 16, 'cd' * 16
        res.known |= {n, t}
        up, tp = res.serve('127.0.0.1', 'L', port=0)
        try:
            self.assertTrue(fence.ask('127.0.0.1', n, 'udp', up))
            self.assertTrue(fence.ask('127.0.0.1', t, 'tcp', tp))
            self.assertTrue(fence.ask('127.0.0.1', 'ee' * 16, 'udp', up))  # foreign: answered, counted, not kept
            ok, probes = res.probe('L')
            self.assertTrue(ok)
            self.assertTrue(res.drain(5))
            self.assertEqual(sorted(res.receipts), sorted([('L', 'udp', n), ('L', 'tcp', t), ('L', 'udp', probes[0]), ('L', 'tcp', probes[1])]))
            self.assertEqual((res.foreign, res.errors), (1, 0))
            self.assertNotIn('ee' * 16, json.dumps(res.__dict__, default=str))
            with socket.create_connection(('127.0.0.1', tp), 3) as c:
                c.sendall(b'\x00\x40ab')  # a short TCP frame is a recorded listener error
            end = time.monotonic() + 10
            while res.errors == 0 and time.monotonic() < end:
                time.sleep(0.05)
            self.assertTrue(res.drain(10))
            self.assertEqual(res.errors, 1)
            ports = dict(res.ports)
        finally:
            res.stop()
        res.ports = ports
        self.assertFalse(res.probe('L')[0])  # a dead listener fails its probe

    def test_fence_prints_only_the_verdict(self):
        text = (HERE / 'fence.py').read_text()
        self.assertEqual(re.findall(r'print\((.*)\)', text), ["'VERDICT', verdict", "'\\n'.join(reasons[:300])"])
        self.assertNotRegex(text, r'serial\.log\'\)?\.read_text|stderr\.log\'\)?\.read')


class FakeRes:
    errors, receipts, made = 0, [], 0

    def probe(self, lsym):
        self.made += 2
        return True, [nonce(7, self.made), nonce(7, self.made + 1)]

    def drain(self, timeout):
        return True

    def stop(self):
        pass


class Isolation(unittest.TestCase):
    """Finding 5 through fence.boot, and cleanup isolation."""
    def test_qemu_failure_keeps_the_guest_leak_evidence(self):
        b = row(F.plan_boots(), 'T', 'S1')
        with tempfile.TemporaryDirectory() as tmp:
            ctx = {'work': Path(tmp), 'args': ARGS, 'ip': {'H': H}.get, 'busybox': b'bb', 'exe': 'q.exe', 'fw': 'fw', 'kernel': 'k',
                   'modules': {k: b'ko' for k in ('failover', 'net_failover', 'virtio_net')}}
            rec = {**b, 'restricted': True, 'checks': {}, 'errors': [], 'probes': [], 'sent': None, 'nic': None, 'canary': None,
                   'attempts': [{'nonce': nonce(5, i), 'proto': p, 'dst': t, 'ip': ctx['ip'](t, t)} for i, (p, t) in enumerate(F.targets('S1'))]}
            leak = frame('10.0.2.3', F.GUEST, 17, 53, 999, F.nxdomain(F.query(rec['attempts'][0]['nonce'])))

            def qmp(argv, err):
                Path(argv[-1].split('file=', 1)[1]).write_bytes(truncated(leak))  # a truncated capture, then QEMU dies
                raise F.Refused('QEMU exited')
            saved = fence.Qmp, fence.dns_servers, fence.SETTLE
            fence.Qmp, fence.dns_servers, fence.SETTLE = qmp, lambda: [H], 0
            try:
                fence.boot(b, ctx, rec, FakeRes())
            finally:
                fence.Qmp, fence.dns_servers, fence.SETTLE = saved
        self.assertEqual((rec['errors'], rec['checks']['guest_capture']), (['launch: QEMU exited'], False))
        self.assertTrue(rec['sent'][rec['attempts'][0]['nonce']]['answered'])
        records, receipts, setup = clean()
        records[records.index(row(records, 'T', 'S1'))] = rec
        verdict, reasons = F.evaluate(records, receipts, 0, setup)
        self.assertEqual(verdict, 'FAIL')
        self.assertIn('%s: guest saw slirp answered' % b['id'], reasons)

    def test_cleanup_steps_are_isolated(self):
        def boom(*a):
            raise OSError('x')
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / 'nic').mkdir()
            ctx, setup = {'saved': [(1, ['x'])], 'orig': ['x'], 'changed': True, 'capdir': Path(tmp) / 'nic'}, {}
            saved = fence.restore, fence.pktmon
            fence.restore, fence.pktmon = boom, boom
            try:
                fence.cleanup(ctx, setup, FakeRes())
            finally:
                fence.restore, fence.pktmon = saved
        self.assertEqual(setup, {'restore': 'cleanup error: OSError', 'raw_capture_deleted': True})


if __name__ == '__main__':
    unittest.main()
