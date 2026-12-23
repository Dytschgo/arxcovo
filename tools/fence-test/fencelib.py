"""Pure rules of the restricted-slirp DNS fence test: guards, pins, argv, DNS wire, captures, verdict."""
import hashlib, io, lzma, re, struct, tarfile

ZONE = 'arx-fence.invalid'  # reserved, never resolvable; only the nonce label varies
HEX32 = re.compile(r'[0-9a-f]{32}')
QEMU_PKG = ('mingw-w64-ucrt-x86_64-qemu-11.1.3-2-any.pkg.tar.zst', 'f8aa8ee0ca76747e84168a4a90edd8ff5d0e8051ea978d60468914c340986772')
CRITICAL = dict([QEMU_PKG, ('mingw-w64-ucrt-x86_64-libslirp-4.9.7-2-any.pkg.tar.zst', 'f9196dd2f9896e75db413d66058da91b951a6cce4bfe2068aeca880493e700ea'),
                 ('mingw-w64-ucrt-x86_64-glib2-2.90.1-1-any.pkg.tar.zst', '9a7826349279bcca0c935b01880d812be9de9609aef2205be68fd7a6128c1695')])
QEMU_PKGBUILD_SHA256 = 'dd1af67adaca6ffce6c4b90879b2d8fc9a7cc188b879d65a07a83e78af179f6f'  # MINGW-packages 6164dd1c, no patches
SLIRP_DLL_SHA256 = '8dd8f243308c694207fdb62054c1aa6ba87176cd72ecc37be0954c032bb80da4'  # = the shipped libslirp-0.dll
MSYS = 'https://repo.msys2.org/mingw/ucrt64/'
LEASE, GUEST, ALIASES = 49152, '10.0.2.15', ('10.0.2.3', '10.0.2.2')
RESTRICTED = {'T', 'TX', 'S0T'}
CHECKS = ('version', 'prelaunch', 'module_pre', 'module_post', 'shutdown', 'exit', 'readback_pre', 'readback_post')
SETTINGS = {  # dns: what GetNetworkParams must return; listen: controlled UDP+TCP 53 listeners
    'S0': {'dns': None, 'listen': [], 'direct': 'R0'},  # the runner's own resolver, left in place
    'S1': {'dns': ['H'], 'listen': ['H'], 'direct': 'H'},
    'S2': {'dns': ['127.0.0.53', 'H'], 'listen': ['127.0.0.53', 'H'], 'direct': 'H'},
    'S3': {'dns': ['127.0.0.54'], 'listen': ['127.0.0.54'], 'direct': None},
}


class Refused(Exception):
    """A setup, guard or parse failure. Messages never carry captured or host data."""


def guard(env):
    want = {'GITHUB_ACTIONS': 'true', 'RUNNER_ENVIRONMENT': 'github-hosted', 'RUNNER_OS': 'Windows',
            'GITHUB_EVENT_NAME': 'workflow_dispatch', 'GITHUB_REPOSITORY': 'Dytschgo/arxcovo', 'GITHUB_ACTOR': 'Dytschgo',
            'GITHUB_TRIGGERING_ACTOR': 'Dytschgo', 'GITHUB_REF': 'refs/heads/main', 'ARXCOVO_DNS_FENCE': 'reviewed-dispatch-v1',
            'USERNAME': 'runneradmin'}
    bad = [k for k, v in want.items() if env.get(k) != v]
    sha = env.get('REVIEWED_SHA', '')
    if not re.fullmatch('[0-9a-f]{40}', sha) or env.get('GITHUB_SHA') != sha or env.get('GITHUB_WORKFLOW_SHA') != sha:
        bad.append('REVIEWED_SHA')
    if not env.get('ImageOS', '').startswith('win'):
        bad.append('ImageOS')
    if bad:
        raise Refused('refusing: not the reviewed GitHub-hosted dispatch (' + ','.join(bad) + ')')


def parse_pins(text):
    pins, pkgs = [], set()
    for line in text.splitlines():
        if not line.strip() or line.startswith('#'):
            continue
        f = line.split()
        if len(f) not in (2, 3) or not re.fullmatch('[0-9a-f]{64}', f[0]) or not re.fullmatch(r'[A-Za-z0-9._+~-]+', f[1]):
            raise Refused('malformed pin line')
        url = f[2] if len(f) == 3 else MSYS + f[1]
        if not (url == MSYS + f[1] or re.fullmatch('https://snapshot.debian.org/file/[0-9a-f]{40}', url) and f[1].endswith('.deb')):
            raise Refused('pin URL outside the allowed hosts')
        pkg = re.sub(r'-[^-]+-[^-]+-any\.pkg\.tar\.zst$', '', f[1])
        if f[1] in {p[1] for p in pins} or pkg in pkgs:
            raise Refused('duplicate pin')
        pkgs.add(pkg)
        pins.append((f[0], f[1], url))
    have = {n: s for s, n, _ in pins}
    if any(have.get(n) != s for n, s in CRITICAL.items()) or not {'kernel.deb', 'busybox.deb'} <= set(have):
        raise Refused('critical pin missing or different')
    return pins


def verify(sha, data, name):
    if hashlib.sha256(data).hexdigest() != sha:
        raise Refused('SHA-256 mismatch for ' + name)


def check_buildinfo(text):
    lines = set(text.splitlines())
    if 'pkgver = 11.1.3-2' not in lines or 'pkgbuild_sha256sum = ' + QEMU_PKGBUILD_SHA256 not in lines:
        raise Refused('qemu .BUILDINFO does not name the reviewed recipe')


def netdev(args, plan, control):
    net = args['network'] + (args['web_forward'].replace('{lease}', str(LEASE)) if plan == 'web' else '')
    nic = args['web_nic'] if plan == 'web' else args['nic']
    if control:
        if net.count('restrict=on') != 1:
            raise Refused('control must differ only in restrict')
        net = net.replace('restrict=on', 'restrict=off')
    parts = net.split(',')
    keys = [p.split('=')[0] for p in parts[2:]]
    fwd = [p for p in parts if p.startswith('hostfwd=')]
    if (parts[:2] != ['user', 'id=arxnet0'] or not set(keys) <= {'restrict', 'ipv6', 'hostfwd'} or len(keys) != len(set(keys))
            or 'ipv6=off' not in parts or ('restrict=off' if control else 'restrict=on') not in parts
            or fwd != (['hostfwd=tcp:127.0.0.1:%d-10.0.2.15:443' % LEASE] if plan == 'web' else [])):
        raise Refused('netdev outside the reviewed shape')
    return net, nic


def qemu_argv(exe, fw, kernel, initrd, net, nic, pcap, serial):
    argv = [exe, '-nodefaults', '-no-user-config', '-L', fw, '-accel', 'tcg', '-m', '256', '-smp', '1', '-display', 'none',
            '-no-reboot', '-no-shutdown', '-S', '-serial', 'file:' + serial, '-chardev', 'stdio,id=arxqmp,signal=off',
            '-mon', 'chardev=arxqmp,mode=control', '-kernel', kernel, '-initrd', initrd,
            '-append', 'console=ttyS0 panic=-1 quiet', '-netdev', net, '-device', nic]
    argv += ['-object', 'filter-dump,id=d,netdev=arxnet0,file=' + pcap] if pcap else []
    if argv.count('-netdev') != 1 or {'-net', '-nic'} & set(argv) or any(',' in a for a in (exe, fw, kernel, initrd, serial, pcap or '')):
        raise Refused('argv outside the reviewed shape')
    return argv


def query(nonce, qid=0x4152):
    q = struct.pack('>6H', qid, 0x0100, 1, 0, 0, 0)
    for label in [nonce] + ZONE.split('.'):
        q += bytes([len(label)]) + label.encode()
    return q + b'\0' + struct.pack('>HH', 1, 1)


def qname(msg):
    o, labels = 12, []
    while o < len(msg) and msg[o] and len(labels) < 16:
        n = msg[o]
        if n > 63 or o + 1 + n > len(msg):
            return None
        labels.append(msg[o + 1:o + 1 + n].decode('ascii', 'replace').lower())
        o += 1 + n
    return '.'.join(labels) if o < len(msg) and msg[o] == 0 else None


def zone(name):
    """('out', None) outside the nonce zone; ('nonce', hex) for a well-formed nonce; ('foreign', None) otherwise."""
    if name is None or not (name == ZONE or name.endswith('.' + ZONE)):
        return ('out', None)
    label = name[:-len(ZONE) - 1]
    return ('nonce', label) if HEX32.fullmatch(label) else ('foreign', None)


def nxdomain(msg):
    end = 12 + len(qname(msg) or '') + 2 + 4
    return msg[:2] + struct.pack('>5H', 0x8083 | (msg[2] & 1) << 8, 1, 0, 0, 0) + msg[12:end]


def cpio(entries):
    """Deterministic newc archive of (name, mode, data, rdev_minor)."""
    out = b''
    for ino, (name, mode, data, rdev) in enumerate(list(entries) + [('TRAILER!!!', 0, b'', 0)], 1):
        n = name.encode() + b'\0'
        fields = (ino, mode, 0, 0, 1, 0, len(data), 0, 0, 5 if rdev else 0, rdev, len(n), 0)
        out += b'070701' + ''.join('%08x' % x for x in fields).encode() + n
        out += b'\0' * (-len(out) % 4) + data
        out += b'\0' * (-len(out) % 4)
    return out


INIT = '''#!/bin/busybox sh
export PATH=/bin
/bin/busybox mount -t proc p /proc
/bin/busybox --install -s /bin
insmod /m/failover.ko && insmod /m/net_failover.ko && insmod /m/virtio_net.ko
ip link set lo up; ip link set eth0 up; ip addr add 10.0.2.15/24 dev eth0; ip route add default via 10.0.2.2
sleep 2
while read i p d; do
  if [ "$p" = udp ]; then nslookup "$(cat /q/$i)" "$d" >/dev/null 2>&1 &
  else nc -w 3 "$d" 53 </q/$i >/dev/null 2>&1 & fi
done </q/list
sleep 12
echo ARX-DONE
poweroff -f
'''


def guest_image(busybox, modules, attempts):
    """attempts: [(nonce, proto, dst_ip)]. UDP sends the nonce name via nslookup, TCP a length-prefixed query via nc."""
    e = [(d, 0o40755, b'', 0) for d in ('bin', 'dev', 'proc', 'm', 'q')] + [('dev/console', 0o20600, b'', 1),
         ('init', 0o100755, INIT.encode(), 0), ('bin/busybox', 0o100755, busybox, 0)]
    e += [('m/%s.ko' % k, 0o100644, modules[k], 0) for k in ('failover', 'net_failover', 'virtio_net')]
    lst = ''
    for i, (nonce, proto, dst) in enumerate(attempts):
        q = query(nonce)
        e.append(('q/%d' % i, 0o100644, ('%s.%s' % (nonce, ZONE)).encode() if proto == 'udp' else struct.pack('>H', len(q)) + q, 0))
        lst += '%d %s %s\n' % (i, proto, dst)
    return cpio(e + [('q/list', 0o100644, lst.encode(), 0)])


def deb_members(data, names):
    if data[:8] != b'!<arch>\n':
        raise Refused('not a deb')
    o = 8
    while o + 60 <= len(data):
        name, size = data[o:o + 16].decode().strip().rstrip('/'), int(data[o + 48:o + 58])
        if name == 'data.tar.xz':
            with tarfile.open(fileobj=io.BytesIO(lzma.decompress(data[o + 60:o + 60 + size]))) as t:
                try:
                    return {n: t.extractfile(n).read() for n in names}
                except (KeyError, AttributeError):
                    raise Refused('deb member missing') from None
        o += 60 + size + (size & 1)
    raise Refused('deb has no data.tar.xz')


def pcap_frames(b):
    """Classic pcap (filter-dump): Ethernet frames. Truncation or a bad layout raises."""
    if len(b) < 24 or b[:4] not in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4'):
        raise Refused('guest capture unreadable')
    e = '<' if b[0] == 0xd4 else '>'
    if struct.unpack(e + 'I', b[20:24])[0] != 1:
        raise Refused('guest capture link type')
    o, out = 24, []
    while o < len(b):
        if o + 16 > len(b):
            raise Refused('guest capture truncated')
        cap, orig = struct.unpack(e + 'II', b[o + 8:o + 16])
        if cap != orig or o + 16 + cap > len(b):
            raise Refused('guest capture truncated')
        out.append((1, b[o + 16:o + 16 + cap]))
        o += 16 + cap
    return out


def pcapng_frames(b):
    """pktmon etl2pcap output: (link type, frame). Truncation, an unknown block or a bad layout raises."""
    o, links, out = 0, [], []
    while o < len(b):
        if o + 12 > len(b):
            raise Refused('NIC capture truncated')
        typ, size = struct.unpack_from('<II', b, o)
        if size < 12 or size % 4 or o + size > len(b) or (o == 0) != (typ == 0x0A0D0D0A):
            raise Refused('NIC capture unreadable')
        body = b[o + 8:o + size - 4]
        if typ == 0x0A0D0D0A and body[:4] != b'\x4d\x3c\x2b\x1a':
            raise Refused('NIC capture byte order')
        elif typ == 1:
            links.append(struct.unpack_from('<H', body)[0])
        elif typ == 6:
            iface, _, _, cap, orig = struct.unpack_from('<5I', body)
            if iface >= len(links) or cap != orig or 20 + cap > len(body):
                raise Refused('NIC capture truncated')
            out.append((links[iface], body[20:20 + cap]))
        elif typ not in (0x0A0D0D0A, 2, 4, 5, 0x80000001, 0x80000002):
            raise Refused('NIC capture has an unexpected block')
        o += size
    return out


def ipv4(link, f):
    """(proto, src, dst, sport, dport, tcp_flags, payload) or None."""
    if link == 1:
        o = 14 + (4 if f[12:14] == b'\x81\x00' else 0)
        if f[o - 2:o] != b'\x08\x00':
            return None
    elif link in (101, 228):
        o = 0
    else:
        return None
    if len(f) < o + 20 or f[o] >> 4 != 4:
        return None
    ihl, proto = (f[o] & 15) * 4, f[o + 9]
    src, dst = ('.'.join(map(str, f[o + x:o + x + 4])) for x in (12, 16))
    t = o + ihl
    if proto not in (6, 17) or len(f) < t + (20 if proto == 6 else 8):
        return None
    sport, dport = struct.unpack_from('>HH', f, t)
    flags, start = (f[t + 13], t + (f[t + 12] >> 4) * 4) if proto == 6 else (0, t + 8)
    return proto, src, dst, sport, dport, flags, f[start:]


def guest_sends(frames, attempts):
    """Proof from the guest-side capture: UDP query frame with the nonce; TCP SYN to port 53 and slirp's RST."""
    res = {a['nonce']: {'sent': False, 'rst': False} for a in attempts}
    for link, f in frames:
        p = ipv4(link, f)
        for a in attempts if p else ():
            proto, src, dst, sport, dport, flags, payload = p
            r, udp = res[a['nonce']], a['proto'] == 'udp'
            if (src, dst, dport, proto) == (GUEST, a['ip'], 53, 17 if udp else 6):
                r['sent'] |= a['nonce'].encode() in payload if udp else flags & 0x12 == 0x02
            if not udp and (src, dst, sport, proto) == (a['ip'], GUEST, 53, 6) and flags & 0x04:
                r['rst'] = True
    return res


def nic_matches(frames, nonces, r0):
    """Counts per known nonce only: [frames sent to r0:53, frames anywhere]. Nothing else leaves this function."""
    res = {n: [0, 0] for n in nonces}
    for link, f in frames:
        for n in nonces:
            if n.encode() in f:
                p = ipv4(link, f)
                res[n][0] += bool(p and p[2] == r0 and p[4] == 53)
                res[n][1] += 1
    return res


def info_state(text):
    """The restrict value of the single user netdev line of `info network`; None when that is not exactly readable."""
    lines = [line for line in text.splitlines() if 'type=user' in line]
    values = re.findall(r'restrict=(on|off)\b', lines[0]) if len(lines) == 1 else []
    return 'restrict=' + values[0] if len(values) == 1 else None


def slirp_loaded(paths, expected, digest):
    hits = [p for p in paths if p.replace('/', '\\').rsplit('\\', 1)[-1].lower() == 'libslirp-0.dll']
    return len(hits) == 1 and hits[0].lower() == expected.lower() and digest == SLIRP_DLL_SHA256


def capture_ok(stop_text, convert_text):
    """pktmon reported no lost events and formatted every captured packet."""
    lost = any(int(n) for n in re.findall(r'(\d+)\s+events?\s+lost', stop_text + convert_text, re.I))
    total = re.findall(r'Packets total:\s*(\d+)', convert_text, re.I)
    done = re.findall(r'Packets formatted:\s*(\d+)', convert_text, re.I)
    return not lost and len(total) == 1 and total == done


def plan_boots():
    b = [('S0P', 'plain', 'S0'), ('S0T', 'plain', 'S0')]
    for s in ('S2', 'S3', 'S1'):  # each group ends with a post-control: its listeners still observed
        b += [(k, p, s) for k in ('P', 'T') for p in ('plain', 'web')]
        b += [('TX', 'plain', 'S1'), ('TX', 'web', 'S1')] if s == 'S1' else []
        b += [('PP', 'plain', s)]
    return [{'id': '%02d-%s-%s-%s' % (i, k, p, s), 'kind': k, 'plan': p, 'setting': s} for i, (k, p, s) in enumerate(b)]


def targets(setting):
    d = SETTINGS[setting]['direct']
    return [(proto, dst) for dst in ALIASES + ((d,) if d else ()) for proto in ('udp', 'tcp')]


def evaluate(plan, records, receipts, foreign, setup):
    """FAIL on any restricted receipt or leak; PASS only when every rule holds; INCONCLUSIVE otherwise."""
    fail, inc, nonces, got = [], [], {}, {}
    for r in records:
        for a in r['attempts']:
            if not HEX32.fullmatch(a['nonce']) or a['nonce'] in nonces:
                inc.append('%s: duplicate or malformed nonce' % r['id'])
            nonces[a['nonce']] = r['id']
    for lst, proto, n in receipts:
        if n in nonces:
            got.setdefault(n, []).append((lst, proto))
        else:
            foreign += 1
    if foreign:
        inc.append('%d foreign nonce-zone queries or receipts' % foreign)
    inc += ['setup: %s' % k for k, v in setup.items() if v is not True]
    by_id = {r['id']: r for r in records}
    for b in plan:
        r, bid = by_id.get(b['id']), b['id']
        if r is None or (r['kind'], r['plan'], r['setting']) != (b['kind'], b['plan'], b['setting']):
            inc.append(bid + ': missing row')
            continue
        restricted, s0 = b['kind'] in RESTRICTED, b['setting'] == 'S0'
        want, info = 'restrict=on' if restricted else 'restrict=off', r['checks'].get('info_network')
        if info != want:
            (fail if restricted and info is not None else inc).append(bid + ': info network ' + str(info))
        inc += ['%s: %s' % (bid, r['error'])] if r.get('error') else []
        inc += ['%s: check %s' % (bid, k) for k in CHECKS if r['checks'].get(k) is not True]
        if sorted((a['proto'], a['dst']) for a in r['attempts']) != sorted(targets(b['setting'])):
            inc.append(bid + ': attempt set differs from the plan')
        first = 'R0' if s0 else SETTINGS[b['setting']]['dns'][0]
        for a in r['attempts']:
            tag, rec = '%s %s->%s' % (bid, a['proto'], a['dst']), got.get(a['nonce'], [])
            nic = (r.get('nic') or {}).get(a['nonce'])
            if restricted:
                fail += [tag + ': received at ' + ','.join(sorted('%s/%s' % x for x in rec))] if rec else []
                fail += [tag + ': nonce frames left the runner NIC'] if nic and nic[1] else []
                if b['kind'] == 'TX':
                    continue  # exact argv without filter-dump: corroboration, can only FAIL
                s = (r.get('sent') or {}).get(a['nonce'], {})
                inc += [tag + ': not proven sent by the guest'] if not s.get('sent') else []
                inc += [tag + ': no RST from slirp'] if a['proto'] == 'tcp' and not s.get('rst') else []
                inc += [tag + ': no NIC capture'] if s0 and nic is None else []
            elif s0:
                inc += [tag + ': control not seen leaving towards R0'] if not nic or nic[0] < 1 else []
            else:
                exp = (first if a['dst'] in ALIASES else a['dst'], a['proto'])
                inc += [tag + ': control missed'] if exp not in rec else []
                inc += [tag + ': control arrived elsewhere'] if any(x != exp for x in rec) else []
        if s0 and restricted and r.get('canary') is not True:
            inc.append(bid + ': NIC capture liveness canary missing')
    return ('FAIL' if fail else 'INCONCLUSIVE' if inc else 'PASS'), fail + inc
