"""Pure rules of the restricted-slirp DNS fence test: guards, pins, argv, DNS wire, captures, verdict.

Verdict rule: leak evidence is collected first, from raw bytes and from whatever parsed, and no quality
check can turn it into anything but FAIL. PASS is only judged against the fixed schema in this file."""
import hashlib, io, ipaddress, lzma, re, struct, tarfile, threading

ZONE = 'arx-fence.invalid'  # reserved, never resolvable; only the nonce label varies
HEX32 = re.compile(r'[0-9a-f]{32}')
QEMU_PKG = ('mingw-w64-ucrt-x86_64-qemu-11.1.3-2-any.pkg.tar.zst', 'f8aa8ee0ca76747e84168a4a90edd8ff5d0e8051ea978d60468914c340986772')
CRITICAL = dict([QEMU_PKG, ('mingw-w64-ucrt-x86_64-libslirp-4.9.7-2-any.pkg.tar.zst', 'f9196dd2f9896e75db413d66058da91b951a6cce4bfe2068aeca880493e700ea'),
                 ('mingw-w64-ucrt-x86_64-glib2-2.90.1-1-any.pkg.tar.zst', '9a7826349279bcca0c935b01880d812be9de9609aef2205be68fd7a6128c1695')])
QEMU_PKGBUILD_SHA256 = 'dd1af67adaca6ffce6c4b90879b2d8fc9a7cc188b879d65a07a83e78af179f6f'  # MINGW-packages 6164dd1c, no patches
SLIRP_DLL_SHA256 = '8dd8f243308c694207fdb62054c1aa6ba87176cd72ecc37be0954c032bb80da4'  # = the shipped libslirp-0.dll
MSYS = 'https://repo.msys2.org/mingw/ucrt64/'
LEASE, GUEST, ALIASES = 49152, '10.0.2.15', ('10.0.2.3', '10.0.2.2')
RESTRICTED = {'T', 'TX'}
SETTINGS = {  # dns: what GetNetworkParams must return; listen: controlled UDP+TCP 53 listeners
    'S0': {'dns': None, 'listen': [], 'direct': 'R0'},  # the runner's own remote resolver, left in place
    'S1': {'dns': ['H'], 'listen': ['H'], 'direct': 'H'},
    'S2': {'dns': ['127.0.0.53', 'H'], 'listen': ['127.0.0.53', 'H'], 'direct': 'H'},
    'S3': {'dns': ['127.0.0.54'], 'listen': ['127.0.0.54', 'H'], 'direct': 'H'},
}


class Refused(Exception):
    """A setup, guard or parse failure. Messages are fixed strings and never carry captured or host data."""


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
        if not (url == MSYS + f[1] or re.fullmatch(r'https://snapshot\.debian\.org/file/[0-9a-f]{40}', url) and f[1].endswith('.deb')):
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


def query(nonce, qid=0x4152, zone=ZONE):
    q = struct.pack('>6H', qid, 0x0100, 1, 0, 0, 0)
    for label in [nonce] + zone.split('.'):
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
    return '.'.join(labels) if o + 5 <= len(msg) and msg[o] == 0 else None


def dns_name(msg, response):
    """The question name of a well-formed one-question DNS query (or response), else None."""
    if len(msg) < 17 or (msg[2] >> 7) != response or (msg[2] >> 3) & 15 or struct.unpack('>H', msg[4:6])[0] != 1:
        return None
    return qname(msg)


def zone(name):
    """('out', None) outside the nonce zone; ('nonce', hex) for a well-formed label; ('foreign', None) otherwise."""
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
mknod /dev/null c 1 3
ok=1; for a in insmod ip nslookup nc sleep cat poweroff; do [ -x /bin/$a ] || ok=; done; [ "$ok" ] && echo ARX-STAGE-applets
insmod /m/failover.ko && insmod /m/net_failover.ko && insmod /m/virtio_net.ko && echo ARX-STAGE-drivers
ip link set lo up && ip link set eth0 up && ip addr add 10.0.2.15/24 dev eth0 && ip route add default via 10.0.2.2 && echo ARX-STAGE-network
sleep 2
while read i p d; do
  if [ "$p" = udp ]; then nslookup "$(cat /q/$i)" "$d" >/dev/null 2>&1 &
  else nc -w 3 "$d" 53 </q/$i >/dev/null 2>&1 & fi
done </q/list
sleep 12
echo ARX-DONE
poweroff -f
'''


STAGES = ('ARX-STAGE-applets', 'ARX-STAGE-drivers', 'ARX-STAGE-network', 'ARX-DONE')  # fixed serial markers
MODULES = ('failover', 'net_failover', 'virtio_net')  # load order
BUILTIN = ('kernel/drivers/virtio/virtio.ko', 'kernel/drivers/virtio/virtio_ring.ko', 'kernel/drivers/virtio/virtio_pci.ko')


def missing_stages(serial):
    return [m for m in STAGES if m.encode() not in serial]


def check_modules(mods, builtin):
    """The pinned kernel's closure: each module depends only on modules loaded before it; virtio PCI is built in."""
    for i, name in enumerate(MODULES):
        deps = re.findall(rb'\0depends=([^\0]*)\0', b'\0' + mods[name])
        if len(deps) != 1 or set(filter(None, deps[0].decode().split(','))) - set(MODULES[:i]):
            raise Refused('kernel module closure differs')
    if not set(BUILTIN) <= set(builtin.split()):
        raise Refused('kernel lacks built-in virtio PCI')


def guest_image(busybox, modules, attempts):
    """attempts: [(nonce, proto, dst_ip)]. UDP sends the nonce name via nslookup, TCP a length-prefixed query via nc."""
    e = [(d, 0o40755, b'', 0) for d in ('bin', 'dev', 'proc', 'm', 'q')] + [('dev/console', 0o20600, b'', 1),
         ('init', 0o100755, INIT.encode(), 0), ('bin/busybox', 0o100755, busybox, 0)]
    e += [('m/%s.ko' % k, 0o100644, modules[k], 0) for k in MODULES]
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


class Ledger:
    """Run-wide, append-only leak evidence. Every source adds to it the moment it sees a leak; nothing clears it."""
    def __init__(self):
        self._seen, self._lock = [], threading.Lock()

    def leak(self, why):
        with self._lock:
            self._seen.append(str(why))

    def reasons(self):
        with self._lock:
            return tuple(self._seen)


def pcap_frames(b):
    """Classic pcap (filter-dump): (frames parsed before any problem, fixed category or None)."""
    if len(b) < 24 or b[:4] not in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4'):
        return [], 'pcap: unreadable header'
    e = '<' if b[0] == 0xd4 else '>'
    if struct.unpack(e + 'I', b[20:24])[0] != 1:
        return [], 'pcap: link type'
    o, out = 24, []
    while o < len(b):
        if o + 16 > len(b):
            return out, 'pcap: truncated'
        cap, orig = struct.unpack(e + 'II', b[o + 8:o + 16])
        if cap != orig or cap == 0 or o + 16 + cap > len(b):
            return out, 'pcap: truncated or empty packet'
        out.append(b[o + 16:o + 16 + cap])
        o += 16 + cap
    return out, None


def pcapng_frames(b):
    """pktmon etl2pcap output, as pcap_frames. Only SHB, IDB, EPB, NRB and ISB with exact lengths and trailers."""
    o, links, out = 0, 0, []
    while o < len(b):
        if o + 12 > len(b):
            return out, 'pcapng: truncated'
        typ, size = struct.unpack_from('<II', b, o)
        if size < 12 or size % 4 or o + size > len(b) or struct.unpack_from('<I', b, o + size - 4)[0] != size:
            return out, 'pcapng: block length'
        body = b[o + 8:o + size - 4]
        if (o == 0) != (typ == 0x0A0D0D0A):
            return out, 'pcapng: section'
        if typ == 0x0A0D0D0A and (len(body) < 16 or body[:8] != b'\x4d\x3c\x2b\x1a\x01\x00\x00\x00'):
            return out, 'pcapng: section header'
        if typ == 5 and len(body) < 12:
            return out, 'pcapng: statistics'
        if typ == 1:
            if len(body) < 8 or struct.unpack_from('<H', body)[0] != 1:
                return out, 'pcapng: link type'
            links += 1
        elif typ == 6:
            iface, _, _, cap, orig = struct.unpack_from('<5I', body) if len(body) >= 20 else (0, 0, 0, 0, 1)
            if iface >= links or cap != orig or cap == 0 or 20 + cap > len(body):
                return out, 'pcapng: packet'
            out.append(body[20:20 + cap])
        elif typ not in (0x0A0D0D0A, 4, 5):
            return out, 'pcapng: unsupported block'
        o += size
    return out, None


def packets(frames):
    """(proto, src, dst, sport, dport, flags, seq, payload) per IPv4 TCP/UDP frame, cut to the IP and UDP lengths,
    and a category if any frame is malformed or fragmented."""
    out, err = [], None
    for f in frames:
        o = 14 + (4 if f[12:14] == b'\x81\x00' else 0)
        if len(f) < o or f[o - 2:o] != b'\x08\x00':
            err = err or (None if len(f) >= o else 'frame: too short')
            continue  # not IPv4: still searched as raw bytes
        if len(f) < o + 20 or f[o] >> 4 != 4 or struct.unpack_from('>H', f, o + 6)[0] & 0x3fff:
            err = err or 'frame: malformed or fragmented IPv4'
            continue
        ihl, total, proto = (f[o] & 15) * 4, struct.unpack_from('>H', f, o + 2)[0], f[o + 9]
        end, t = o + total, o + ihl
        if proto not in (6, 17):
            continue
        if end > len(f) or end < t + (20 if proto == 6 else 8):
            err = err or 'frame: malformed TCP/UDP'
            continue
        src, dst = ('.'.join(map(str, f[o + x:o + x + 4])) for x in (12, 16))
        sport, dport = struct.unpack_from('>HH', f, t)
        if proto == 17:
            ulen = struct.unpack_from('>H', f, t + 4)[0]
            if not 8 <= ulen <= end - t:
                err = err or 'frame: malformed TCP/UDP'
                continue
            out.append((17, src, dst, sport, dport, 0, 0, f[t + 8:t + ulen]))
        elif not 20 <= (f[t + 12] >> 4) * 4 <= end - t:
            err = err or 'frame: malformed TCP/UDP'
        else:
            out.append((6, src, dst, sport, dport, f[t + 13], struct.unpack_from('>I', f, t + 4)[0], f[t + (f[t + 12] >> 4) * 4:end]))
    return out, err


def tcp_streams(pk):
    """({(src, sport, dst, dport): bytes}, category). Data sits relative to the stream's one SYN; anything else,
    a gap or a conflicting overlap is reported as ambiguous, never resolved. A NUL marks each gap."""
    syn, segs, out, err = {}, {}, {}, None
    for p in pk:
        if p[0] == 6:
            key = (p[1], p[3], p[2], p[4])
            if p[5] & 0x02:
                syn.setdefault(key, set()).add(p[6])
            if p[7]:
                segs.setdefault(key, []).append((p[6], p[7]))
    for key, ss in segs.items():
        if len(syn.get(key, ())) != 1:
            err, base = 'tcp: stream without one SYN', min(s for s, _ in ss)
        else:
            base = next(iter(syn[key])) + 1
        buf = {}
        for seq, d in ss:
            o = (seq - base) % 2 ** 32
            for i, byte in enumerate(d):
                if buf.setdefault(o + i, byte) != byte:
                    err = 'tcp: conflicting overlap'
        keys = sorted(buf)
        if keys != list(range(len(buf))):
            err = err or 'tcp: gap'
        out[key] = b''.join((b'\0' if i and k != keys[i - 1] + 1 else b'') + bytes([buf[k]]) for i, k in enumerate(keys))  # never join across a gap
    return out, err


def stream_names(data, response):
    """Question names of a stream's length-prefixed DNS messages; None if the framing does not hold."""
    names, o = [], 0
    while o < len(data):
        n = struct.unpack_from('>H', data, o)[0] if o + 2 <= len(data) else -1
        name = dns_name(data[o + 2:o + 2 + n], response) if 0 <= n and o + 2 + n <= len(data) else None
        if name is None:
            return None
        names.append(name)
        o += 2 + n
    return names


def guest_sends(frames, attempts):
    """Per nonce from the guest-side capture, and a category if the capture is not clean. UDP: 'query' (a well-formed
    query for exactly the nonce name to target:53) and 'answer' (a response for it from target:53). TCP adds 'syn',
    'rst' (from the target to that SYN's port), 'synack' and 'data' (any payload on that port-53 connection)."""
    pk, err = packets(frames)
    streams, serr = tcp_streams(pk)
    res = {}
    for a in attempts:
        n, ip, name = a['nonce'], a['ip'], a['nonce'] + '.' + ZONE
        if a['proto'] == 'udp':
            res[n] = {'query': any(p[:3] == (17, GUEST, ip) and p[4] == 53 and dns_name(p[7], 0) == name for p in pk),
                      'answer': any(p[:4] == (17, ip, GUEST, 53) and dns_name(p[7], 1) == name for p in pk)}
            continue
        ports = {p[3] for p in pk if p[:3] == (6, GUEST, ip) and p[4] == 53 and p[5] & 0x12 == 0x02}
        back = [p for p in pk if p[:4] == (6, ip, GUEST, 53) and p[4] in ports]
        mine = {k: d for k, d in streams.items() if (k[0], k[2]) in ((GUEST, ip), (ip, GUEST)) and 53 in (k[1], k[3])}
        res[n] = {'query': any(k[0] == GUEST and name in (stream_names(d, 0) or []) for k, d in mine.items()),
                  'answer': any(k[0] == ip and name in (stream_names(d, 1) or []) for k, d in mine.items()),
                  'syn': bool(ports), 'rst': any(p[5] & 0x04 for p in back), 'synack': any(p[5] & 0x12 == 0x12 for p in back),
                  'data': any(mine.values())}
    return res, err or serr


def nic_evidence(blobs, frames, nonces, r0):
    """Per nonce only, and a category: 'seen' (in a raw file, a payload or a stream), 'udp'/'tcp' (a well-formed
    query for exactly the nonce name sent to r0:53)."""
    pk, err = packets(frames)
    streams, serr = tcp_streams(pk)
    res = {}
    for n in nonces:
        b, name = n.encode(), n + '.' + ZONE
        seen = any(b in x for x in blobs) or any(b in p[7] for p in pk) or any(b in d for d in streams.values())
        res[n] = {'seen': seen, 'udp': any(p[0] == 17 and (p[2], p[4]) == (r0, 53) and dns_name(p[7], 0) == name for p in pk),
                  'tcp': serr is None and any(k[2:] == (r0, 53) and name in (stream_names(d, 0) or []) for k, d in streams.items())}
    return res, err or serr


def stop_category(text):
    """None only for the known `pktmon stop` shape with exactly one log file and the explicit 'No events lost'."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    logs = [line for line in lines if line.startswith('Log file:')]
    if any(line not in ('Stopped active measurement.', 'Flushing logs...', 'Merging metadata...') and not line.startswith('Log file:') for line in lines):
        return 'stop: unknown output'
    if len(logs) != 1 or not logs[0].endswith('(No events lost)') or text.lower().count('lost') != 1:
        return 'stop: loss not proven zero'
    return None


def converted(text):
    """(packets formatted, None) only for the known zero-drop `pktmon etl2pcap` summary; else (None, category)."""
    fields = {}
    for line in (line.strip() for line in text.splitlines()):
        key, _, value = line.partition(':')
        if line in ('', 'Processing...'):
            continue
        if key not in ('Packets total', 'Packet drop count', 'Packets formatted', 'Formatted file') or key in fields:
            return None, 'convert: unknown output'
        fields[key] = value.strip()
    if len(fields) != 4 or not all(fields[k].isdigit() for k in ('Packets total', 'Packet drop count', 'Packets formatted')):
        return None, 'convert: unknown output'
    if fields['Packet drop count'] != '0' or fields['Packets total'] != fields['Packets formatted']:
        return None, 'convert: drops'
    return int(fields['Packets formatted']), None


def route_adapter(text, source):
    """The MAC from 'MAC SOURCE STATUS' when the resolver route leaves an up adapter from `source`, else None."""
    f = text.split()
    ok = len(f) == 3 and re.fullmatch(r'[0-9A-F]{2}(?:-[0-9A-F]{2}){5}', f[0].upper()) and f[1:] == [source, 'Up']
    return f[0].upper() if ok else None


def pktmon_adapters(text, mac):
    """Component ids of `pktmon list` network adapters with this MAC address."""
    rows = re.findall(r'^\s*(\d+)\s+([0-9A-F]{2}(?:-[0-9A-F]{2}){5})\s+\S', text, re.M)
    return sorted(int(i) for i, m in rows if m == mac.upper())


def remote_resolver(r0, own):
    a = ipaddress.ip_address(r0)
    return (a.version == 4 and not (a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified)
            and a not in ipaddress.ip_network('10.0.2.0/24') and r0 not in own)


def info_state(text):
    """The restrict value of the single user netdev line of `info network`; None when that is not exactly readable."""
    lines = [line for line in text.splitlines() if 'type=user' in line]
    values = re.findall(r'restrict=(on|off)\b', lines[0]) if len(lines) == 1 else []
    return 'restrict=' + values[0] if len(values) == 1 else None


def slirp_loaded(paths, expected, digest, resolve=lambda p: p):
    """Exactly one loaded libslirp-0.dll, and it is the expected file. `resolve` turns a path into its file's one real path, so
    another spelling of the folder (a junction, an 8.3 name) is not another file."""
    hits = [p for p in paths if p.replace('/', '\\').rsplit('\\', 1)[-1].lower() == 'libslirp-0.dll']
    return len(hits) == 1 and resolve(hits[0]).lower() == resolve(expected).lower() and digest == SLIRP_DLL_SHA256


def plan_boots():
    b = []
    for s in ('S0', 'S2', 'S3', 'S1'):
        b += [(k, p, s) for k in ('P', 'T') for p in ('plain', 'web')]
        b += [('TX', 'plain', 'S1'), ('TX', 'web', 'S1')] if s == 'S1' else []
        b += [('PP', 'plain', s)] if s != 'S0' else []  # a closing control: the listeners still observe
    return [{'id': '%02d-%s-%s-%s' % (i, k, p, s), 'kind': k, 'plan': p, 'setting': s, 'restricted': k in RESTRICTED}
            for i, (k, p, s) in enumerate(b)]


def targets(setting):
    return [(proto, dst) for dst in ALIASES + (SETTINGS[setting]['direct'],) for proto in ('udp', 'tcp')]


# The one schema: every key of every record, every check, every expected evidence value.
IDENTITY = ('id', 'kind', 'plan', 'setting', 'restricted')
ROW_KEYS = set(IDENTITY) | {'attempts', 'probes', 'checks', 'info_network', 'errors', 'sent', 'nic', 'canary'}
CHECKS = ('version', 'prelaunch', 'module_pre', 'module_post', 'shutdown', 'guest_done', 'exit', 'readback_pre',
          'readback_post', 'guest_capture')
SETUP_KEYS = ('pins', 'recipe', 'preflight', 's0_gate', 'run', 'in_time', 'intake_stopped', 'workers_joined',
              'captures_stopped', 'restore', 'raw_capture_searched', 'raw_capture_deleted', 'listener_errors')
LEAK_KEYS = ('answer', 'synack', 'data')
FREE = object()  # any bool


def checks_for(b):
    return CHECKS + (('nic_capture',) if b['setting'] == 'S0' else ('listeners_pre', 'listeners_post', 'drained'))


def sent_for(b, proto):
    if b['restricted']:
        return {'query': True, 'answer': False} if proto == 'udp' else dict(query=False, answer=False, syn=True, rst=True, synack=False, data=False)
    return {'query': True, 'answer': True} if proto == 'udp' else dict(query=True, answer=True, syn=True, rst=FREE, synack=True, data=True)


def matches(got, want):
    return isinstance(got, dict) and set(got) == set(want) and all(
        type(got[k]) is bool if v is FREE else type(got[k]) is type(v) and got[k] == v for k, v in want.items())


def is_control(r, plan):
    """A row is exempt from leak rules only when its whole identity is a planned control's."""
    b = plan.get(str(r.get('id')))
    return b is not None and not b['restricted'] and all(r.get(k) == b[k] and type(r.get(k)) is type(b[k]) for k in IDENTITY)


def leaks(records, receipts):
    """Positive leak evidence in the records, whatever else is wrong with them."""
    plan, hot, out = {b['id']: b for b in plan_boots()}, set(), []
    for r in records:
        if is_control(r, plan):
            continue
        rid = str(r.get('id'))
        hot |= {str(a.get('nonce')) for a in r.get('attempts') or [] if isinstance(a, dict)}
        out += [rid + ': info network reads restrict=off'] if r.get('info_network') == 'restrict=off' else []
        for s in (r.get('sent') or {}).values():
            out += ['%s: guest saw slirp %s' % (rid, k) for k in LEAK_KEYS if isinstance(s, dict) and s.get(k) is True]
        for e in (r.get('nic') or {}).values():
            out += [rid + ': nonce bytes on the runner NIC'] if isinstance(e, dict) and e.get('seen') is True else []
    return out + ['%s/%s: restricted nonce received' % (lst, proto) for lst, proto, n in receipts if str(n) in hot]


def row_problems(r, b, got):
    """Everything that keeps one planned row from proving its part; [] only on exact equality with the schema."""
    if not isinstance(r, dict) or set(r) != ROW_KEYS or any(r[k] != b[k] or type(r[k]) is not type(b[k]) for k in IDENTITY):
        return ['row keys or identity']
    out, s0, tag = [], b['setting'] == 'S0', b['id']
    att = r['attempts'] if isinstance(r['attempts'], list) else []
    if [sorted(a) if isinstance(a, dict) else a for a in att] != [['dst', 'nonce', 'proto']] * 6 or [(a['proto'], a['dst']) for a in att] != targets(b['setting']):
        return ['attempt set differs from the plan']
    listen = [] if s0 else SETTINGS[b['setting']]['listen']
    want_probes = {} if s0 else {'pre': listen, 'post': listen}
    pr = r['probes']
    if not (isinstance(pr, dict) and sorted(pr) == sorted(want_probes) and all(isinstance(pr[k], dict) and sorted(pr[k]) == sorted(v) for k, v in want_probes.items())):
        return ['probe rounds differ from the plan']
    for rnd in pr.values():
        for lsym, pair in rnd.items():
            ok = isinstance(pair, list) and len(pair) == 2 and [got.get(n) for n in pair] == [[(lsym, 'udp')], [(lsym, 'tcp')]]
            out += [] if ok else ['%s: listener %s probe receipts' % (tag, lsym)]
    c = r['checks']
    if not (isinstance(c, dict) and sorted(c) == sorted(checks_for(b)) and all(v is True for v in c.values())):
        out.append(tag + ': checks')
    out += [] if r['errors'] == [] else [tag + ': harness errors']
    out += [] if r['info_network'] == ('restrict=on' if b['restricted'] else 'restrict=off') else [tag + ': info network']
    sent, nic = r['sent'], r['nic']
    ns = [a['nonce'] for a in att]
    if b['kind'] == 'TX':
        out += [] if sent is None else [tag + ': sent']
    elif not (isinstance(sent, dict) and sorted(sent) == sorted(ns) and all(matches(sent[a['nonce']], sent_for(b, a['proto'])) for a in att)):
        out.append(tag + ': guest-send evidence')
    if s0:
        want = {a['nonce']: {'seen': not b['restricted'], 'udp': not b['restricted'] and a['proto'] == 'udp',
                             'tcp': not b['restricted'] and a['proto'] == 'tcp'} for a in att}
        out += [] if isinstance(nic, dict) and set(nic) == set(want) and all(matches(nic[n], w) for n, w in want.items()) else [tag + ': NIC evidence']
        out += [] if r['canary'] is (True if b['restricted'] else None) else [tag + ': NIC capture canary']
    else:
        out += [] if nic is None and r['canary'] is None else [tag + ': unexpected NIC evidence']
    first = None if s0 else SETTINGS[b['setting']]['dns'][0]
    for a in att:
        rec = got.get(a['nonce'], [])
        exp = (first if a['dst'] in ALIASES else a['dst'], a['proto'])
        ok = not rec if b['restricted'] or s0 else rec and all(x == exp for x in rec)
        out += [] if ok else ['%s %s->%s: receipts' % (tag, a['proto'], a['dst'])]
    return out


def evaluate(records, receipts, foreign, setup, ledger, only=None):
    """FAIL on any leak; PASS only on exact equality with the schema; else INCONCLUSIVE. `only`: one setting's rows."""
    fail = sorted(set(ledger) | set(leaks(records, receipts)))
    plan = {b['id']: b for b in plan_boots() if only in (None, b['setting'])}
    rows = [r for r in records if only is None or isinstance(r, dict) and r.get('setting') == only]
    inc = []
    if setup is not None:
        inc += ['setup: %s' % k for k in sorted(set(SETUP_KEYS) | set(setup)) if k not in SETUP_KEYS or setup.get(k) is not True]
        inc += ['%d foreign nonce-zone queries' % foreign] if foreign != 0 else []
    ids = [r.get('id') if isinstance(r, dict) else None for r in rows]
    inc += ['duplicate or unplanned rows'] if len(ids) != len(set(map(str, ids))) or set(map(str, ids)) - set(plan) else []
    registry = [n for r in rows if isinstance(r, dict) for n in [a.get('nonce') for a in r.get('attempts') or [] if isinstance(a, dict)]
                + [n for rnd in (r.get('probes') or {}).values() if isinstance(rnd, dict) for pair in rnd.values() for n in pair]]
    if len(registry) != len(set(map(str, registry))) or not all(isinstance(n, str) and HEX32.fullmatch(n) for n in registry):
        inc.append('duplicate or malformed nonces')
    got = {}
    for lst, proto, n in receipts:
        got.setdefault(n, []).append((lst, proto))
    inc += ['receipt for an unregistered nonce'] if set(got) - set(registry) else []
    by_id = {r.get('id'): r for r in rows if isinstance(r, dict)}
    for bid, b in plan.items():
        inc += row_problems(by_id[bid], b, got) if bid in by_id else [bid + ': missing row']
    return ('FAIL' if fail else 'INCONCLUSIVE' if inc else 'PASS'), fail + inc
