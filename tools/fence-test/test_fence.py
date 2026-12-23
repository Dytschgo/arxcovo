"""Offline tests: no network, no QEMU, no admin, no DNS change."""
import copy, json, re, socket, struct, time, unittest
from pathlib import Path

import fencelib as F

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ARGS = json.loads((HERE / 'net-args.json').read_text())
SECRET = b'runner-private-traffic-10.1.2.3'


def product_net(text):
    """The argv drift check: the NETWORK constant and the TEST and Web arms of qemu_args.rs."""
    nets = re.findall(r'pub const NETWORK: &str = "([^"]*)";', text)
    plain = re.findall(r'None => \(NETWORK\.to_owned\(\), Qemu, "([^"]*)"\)', text)
    web = re.findall(r'Some\(\(lease, StaticNetwork::RestrictedOrigin\)\) => \(\s*format!\(\s*"\{NETWORK\}([^"]*)",'
                     r'\s*lease\.port\(\)\s*\),\s*Qemu,\s*"([^"]*)",\s*\)', text)
    if len(nets) != 1 or len(plain) != 1 or len(web) != 1:
        raise AssertionError('NETWORK or a netdev arm is missing or duplicated in qemu_args.rs')
    return {'network': nets[0], 'web_forward': web[0][0].replace('{}', '{lease}'), 'nic': plain[0], 'web_nic': web[0][1]}


def clean():
    plan, records, receipts = F.plan_boots(), [], []
    for i, b in enumerate(plan):
        r = {**b, 'checks': {k: True for k in F.CHECKS}, 'error': None, 'attempts': []}
        restricted = b['kind'] in F.RESTRICTED
        r['checks']['info_network'] = 'restrict=on' if restricted else 'restrict=off'
        for j, (proto, dst) in enumerate(F.targets(b['setting'])):
            r['attempts'].append({'nonce': '%016x%08x%08x' % (7, i, j), 'proto': proto, 'dst': dst})
        n = [a['nonce'] for a in r['attempts']]
        r['sent'] = None if b['kind'] == 'TX' else {x: {'sent': True, 'rst': True} for x in n}
        if b['setting'] == 'S0':
            r['nic'] = {x: [0, 0] if restricted else [1, 2] for x in n}
            r['canary'] = True if restricted else None
        elif not restricted:
            first = F.SETTINGS[b['setting']]['dns'][0]
            receipts += [(first if a['dst'] in F.ALIASES else a['dst'], a['proto'], a['nonce']) for a in r['attempts']]
        records.append(r)
    return plan, records, receipts, {'pins': True, 'recipe': True, 'run': True, 'restore': True, 'raw_capture_deleted': True}


def judge(plan, records, receipts, setup, foreign=0):
    return F.evaluate(plan, records, receipts, foreign, setup)[0]


def frame(src, dst, proto, sport, dport, payload=b'', flags=0):
    l4 = struct.pack('>HHHH', sport, dport, 8 + len(payload), 0) if proto == 17 else struct.pack('>HHIIBBHHH', sport, dport, 0, 0, 0x50, flags, 0, 0, 0)
    ip = struct.pack('>BBHHHBBH4s4s', 0x45, 0, 20 + len(l4) + len(payload), 0, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return b'\x52\x54\x00\x12\x34\x56' * 2 + b'\x08\x00' + ip + l4 + payload


def pcap(frames, cut=0):
    out = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    for f in frames:
        out += struct.pack('<IIII', 0, 0, len(f) - cut, len(f)) + f[:len(f) - cut]
    return out


def pcapng(frames):
    def block(t, body):
        body += b'\0' * (-len(body) % 4)
        return struct.pack('<II', t, len(body) + 12) + body + struct.pack('<I', len(body) + 12)
    out = block(0x0A0D0D0A, b'\x4d\x3c\x2b\x1a' + struct.pack('<HHq', 1, 0, -1)) + block(1, struct.pack('<HHI', 1, 0, 0))
    return out + b''.join(block(6, struct.pack('<5I', 0, 0, 0, len(f), len(f)) + f) for f in frames)


class Verdict(unittest.TestCase):
    def test_clean_set_passes_and_all_boots_are_planned(self):
        self.assertEqual(judge(*clean()), 'PASS')
        self.assertEqual(len(F.plan_boots()), 19)

    def test_each_inconclusive_way(self):
        def mutate(fn):
            c = list(copy.deepcopy(clean()))
            fn(*c)
            return judge(*c)
        rec = lambda kind, s, plan='plain': lambda r: next(x for x in r if (x['kind'], x['setting'], x['plan']) == (kind, s, plan))
        cases = {
            'missing row': lambda p, r, rc, s: r.pop(5),
            'timeout': lambda p, r, rc, s: rec('T', 'S2')(r)['checks'].update(shutdown=False),
            'harness or parse error': lambda p, r, rc, s: rec('P', 'S3')(r).update(error='guest capture truncated'),
            'readback mismatch': lambda p, r, rc, s: rec('T', 'S1', 'web')(r)['checks'].update(readback_post=False),
            'module mismatch': lambda p, r, rc, s: rec('PP', 'S1')(r)['checks'].update(module_pre=False),
            'info unreadable': lambda p, r, rc, s: rec('T', 'S3')(r)['checks'].update(info_network=None),
            'missed control': lambda p, r, rc, s: rc.pop(0),
            'control elsewhere': lambda p, r, rc, s: rc.append(('127.0.0.53', 'udp', rec('P', 'S1')(r)['attempts'][0]['nonce'])),
            'not proven sent': lambda p, r, rc, s: rec('T', 'S2')(r)['sent'][rec('T', 'S2')(r)['attempts'][0]['nonce']].update(sent=False),
            'no rst': lambda p, r, rc, s: rec('T', 'S1')(r)['sent'][rec('T', 'S1')(r)['attempts'][1]['nonce']].update(rst=False),
            'S0 control not seen': lambda p, r, rc, s: rec('S0P', 'S0')(r)['nic'].update({rec('S0P', 'S0')(r)['attempts'][3]['nonce']: [0, 1]}),
            'S0 capture missing': lambda p, r, rc, s: rec('S0T', 'S0')(r).update(nic=None),
            'S0 canary missing': lambda p, r, rc, s: rec('S0T', 'S0')(r).update(canary=False),
            'duplicate nonce': lambda p, r, rc, s: r[3]['attempts'][0].update(nonce=r[2]['attempts'][0]['nonce']),
            'malformed nonce': lambda p, r, rc, s: r[3]['attempts'][0].update(nonce='zz'),
            'foreign nonce receipt': lambda p, r, rc, s: rc.append(('H', 'udp', 'f' * 32)),
            'attempt set changed': lambda p, r, rc, s: rec('T', 'S3')(r)['attempts'].pop(),
            'bad pins': lambda p, r, rc, s: s.update(pins=False),
            'restore failed': lambda p, r, rc, s: s.update(restore='restore error: OSError'),
            'raw capture kept': lambda p, r, rc, s: s.update(raw_capture_deleted=False),
        }
        for name, fn in cases.items():
            with self.subTest(name):
                self.assertEqual(mutate(fn), 'INCONCLUSIVE')
        self.assertEqual(judge(*clean(), foreign=1), 'INCONCLUSIVE')

    def test_stray_receipts_and_leaks_fail_even_when_inconclusive_too(self):
        for kind, s, plan in (('T', 'S1', 'plain'), ('T', 'S2', 'web'), ('TX', 'S1', 'web'), ('T', 'S3', 'plain')):
            p, r, rc, st = clean()
            t = next(x for x in r if (x['kind'], x['setting'], x['plan']) == (kind, s, plan))
            rc.append(('127.0.0.54', 'tcp', t['attempts'][-1]['nonce']))
            st['restore'] = False
            self.assertEqual(judge(p, r, rc, st), 'FAIL')
        p, r, rc, st = clean()
        next(x for x in r if x['kind'] == 'S0T')['nic'].update({r[1]['attempts'][0]['nonce']: [0, 1]})
        self.assertEqual(judge(p, r, rc, st), 'FAIL')
        p, r, rc, st = clean()
        next(x for x in r if x['kind'] == 'T')['checks']['info_network'] = 'restrict=off'
        self.assertEqual(judge(p, r, rc, st), 'FAIL')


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
        plain, control = F.netdev(ARGS, 'plain', False)[0], F.netdev(ARGS, 'web', True)[0]
        self.assertEqual(plain, 'user,id=arxnet0,restrict=on,ipv6=off')
        self.assertEqual(control.replace('restrict=off', 'restrict=on'), F.netdev(ARGS, 'web', False)[0])
        for extra in (',guestfwd=tcp:10.0.2.100:1-cmd:x', ',smb=C:/', ',tftp=C:/', ',dns=10.0.2.9', ',ipv6=on', ',restrict=off', ',restrict=on', ',hostfwd=udp::1-:1'):
            self.assertRaises(F.Refused, F.netdev, dict(ARGS, network=ARGS['network'] + extra), 'plain', False)
        self.assertRaises(F.Refused, F.netdev, dict(ARGS, network='user,id=arxnet0,restrict=off,ipv6=off'), 'plain', False)
        argv = F.qemu_argv('q.exe', 'fw', 'k', 'i', plain, ARGS['nic'], None, 's')
        self.assertEqual(argv.count('-netdev'), 1)
        self.assertRaises(F.Refused, F.qemu_argv, 'q.exe', 'fw', 'k', 'i', plain + ' -netdev', ARGS['nic'], 'a,b', 's')

    def test_argv_drift_against_qemu_args_rs(self):
        text = (ROOT / 'crates/arxd/src/vm/qemu_args.rs').read_text()
        self.assertEqual(product_net(text), ARGS)
        const = 'pub const NETWORK: &str = "user,id=arxnet0,restrict=on,ipv6=off";'
        for broken in (text.replace(const, ''), text.replace(const, const + '\n' + const)):
            self.assertRaises(AssertionError, product_net, broken)
        self.assertNotEqual(product_net(text.replace('ipv6=off";', 'ipv6=off,dns=10.0.2.9";')), ARGS)
        self.assertNotEqual(product_net(text.replace('mac=52:54:00:12:34:56', 'mac=52:54:00:12:34:57')), ARGS)

    def test_workflow_is_dispatch_only_and_pinned(self):
        w = (ROOT / '.github/workflows/qemu-dns-fence.yml').read_text()
        self.assertIn('on:\n  workflow_dispatch:\npermissions:\n  contents: read\njobs:', w)
        for needle in ("github.ref == 'refs/heads/main'", "github.repository == 'Dytschgo/arxcovo'", "github.triggering_actor == 'Dytschgo'",
                       'github.workflow_sha == vars.QEMU_DNS_FENCE_REVIEWED_SHA', 'runs-on: windows-2022', 'timeout-minutes: 60', 'persist-credentials: false'):
            self.assertIn(needle, w)
        self.assertNotRegex(w, r'secrets\.|pull_request|push:|schedule:|workflow_call|self-hosted|inputs:')
        uses = re.findall(r'uses: (\S+)', w)
        self.assertTrue(uses and all(re.fullmatch(r'actions/[\w-]+@[0-9a-f]{40}', u) for u in uses), uses)


class Wire(unittest.TestCase):
    def test_nonce_names_and_answers(self):
        n = 'ab' * 16
        q = F.query(n, 7)
        self.assertEqual(F.zone(F.qname(q)), ('nonce', n))
        self.assertEqual(F.zone('x.arx-fence.invalid'), ('foreign', None))
        self.assertEqual(F.zone('github.com'), ('out', None))
        a = F.nxdomain(q)
        self.assertEqual((a[:2], a[3] & 15, F.qname(a)), (q[:2], 3, F.qname(q)))
        self.assertIsNone(F.qname(q[:20]))

    def test_cpio_is_deterministic_and_carries_the_plan(self):
        mods = {k: b'ko' for k in ('failover', 'net_failover', 'virtio_net')}
        att = [('ab' * 16, 'udp', '10.0.2.3'), ('cd' * 16, 'tcp', '10.0.2.2')]
        img = F.guest_image(b'bb', mods, att)
        self.assertEqual(img, F.guest_image(b'bb', mods, att))
        self.assertTrue(img.startswith(b'070701') and b'TRAILER!!!' in img and b'0 udp 10.0.2.3\n1 tcp 10.0.2.2\n' in img)
        self.assertIn(b'cd' * 16, img)

    def test_guest_capture_proves_sends_and_rejects_truncation(self):
        u, t = {'nonce': 'ab' * 16, 'proto': 'udp', 'ip': '10.0.2.3'}, {'nonce': 'cd' * 16, 'proto': 'tcp', 'ip': '10.1.0.4'}
        frames = [frame(F.GUEST, '10.0.2.3', 17, 999, 53, F.query(u['nonce'])), frame(F.GUEST, '10.1.0.4', 6, 999, 53, flags=0x02),
                  frame('10.1.0.4', F.GUEST, 6, 53, 999, flags=0x14)]
        got = F.guest_sends(F.pcap_frames(pcap(frames)), [u, t])
        self.assertEqual(got, {u['nonce']: {'sent': True, 'rst': False}, t['nonce']: {'sent': True, 'rst': True}})
        self.assertEqual(F.guest_sends(F.pcap_frames(pcap(frames[1:2])), [u, t])[t['nonce']]['rst'], False)
        self.assertRaises(F.Refused, F.pcap_frames, pcap(frames, cut=3))
        self.assertRaises(F.Refused, F.pcap_frames, pcap(frames)[:-5])

    def test_unmatched_nic_capture_never_reaches_output(self):
        n, r0 = 'ef' * 16, '168.63.129.16'
        frames = [frame('10.1.0.4', r0, 17, 5000, 53, F.query(n)), frame('10.1.0.4', '10.9.9.9', 17, 5001, 53, SECRET)]
        got = F.nic_matches(F.pcapng_frames(pcapng(frames)), [n], r0)
        self.assertEqual(got, {n: [1, 1]})
        p, r, rc, st = clean()
        next(x for x in r if x['kind'] == 'S0T')['nic'] = F.nic_matches(F.pcapng_frames(pcapng(frames[1:])), [n], r0)
        out = json.dumps([F.evaluate(p, r, rc, 0, st), r])
        self.assertNotIn(SECRET.decode(), out)
        self.assertNotIn('10.9.9.9', out)
        for broken in (pcapng(frames)[:-7], pcapng(frames).replace(b'\x4d\x3c\x2b\x1a', b'\x1a\x2b\x3c\x4d', 1)):
            with self.assertRaises(F.Refused) as e:
                F.pcapng_frames(broken + SECRET)
            self.assertNotIn(SECRET.decode(), str(e.exception))
        self.assertTrue(F.capture_ok('Log file: x (No events lost)', 'Packets total: 9\nPackets formatted: 9'))
        for stop, conv in (('', 'Packets total: 9\nPackets formatted: 8'), ('(3 events lost)', 'Packets total: 9\nPackets formatted: 9'), ('', '')):
            self.assertFalse(F.capture_ok(stop, conv))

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


class Resolver(unittest.TestCase):
    def test_nonce_attribution_over_udp_and_tcp_on_loopback(self):
        import fence
        res = fence.Resolver(None)
        up, tp = res.serve('127.0.0.1', 'L', port=0)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
                u.settimeout(3)
                u.sendto(F.query('ab' * 16), ('127.0.0.1', up))
                self.assertEqual(u.recv(512)[3] & 15, 3)
                u.sendto(F.query('ab' * 16).replace(b'ab' * 16, b'xy' * 16), ('127.0.0.1', up))
                u.recv(512)
            with socket.create_connection(('127.0.0.1', tp), 3) as c:
                q = F.query('cd' * 16)
                c.sendall(struct.pack('>H', len(q)) + q)
                c.settimeout(3)
                self.assertEqual(c.recv(512)[5] & 15, 3)
            time.sleep(0.2)
            self.assertEqual(sorted(res.receipts), [('L', 'tcp', 'cd' * 16), ('L', 'udp', 'ab' * 16)])
            self.assertEqual(res.foreign, 1)
        finally:
            res.stop()


if __name__ == '__main__':
    unittest.main()
