"""Pure rules of the restricted-slirp DNS fence test: guards, pins, argv, DNS wire, captures, verdict.

Verdict rule: leak evidence is collected first, from raw bytes and from whatever parsed, and no quality
check can turn it into anything but FAIL. PASS is only judged against the fixed schema in this file."""
import hashlib, io, ipaddress, lzma, re, struct, tarfile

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
SETUP_KEYS = ('pins', 'recipe', 'preflight', 'run', 'budget', 'listeners', 'restore', 'raw_capture_deleted')
BASE_CHECKS = ('version', 'prelaunch', 'module_pre', 'module_post', 'shutdown', 'guest_done', 'exit', 'readback_pre', 'readback_post', 'guest_capture')
SETTING_CHECKS = {'S0': ('nic_capture',), 'S1': ('listeners_pre', 'listeners_post', 'drained')}
SETTING_CHECKS['S2'] = SETTING_CHECKS['S3'] = SETTING_CHECKS['S1']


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
    """Classic pcap (filter-dump). Returns (frames parsed before any problem, fixed error or None)."""
    if len(b) < 24 or b[:4] not in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4'):
        return [], 'guest capture unreadable'
    e = '<' if b[0] == 0xd4 else '>'
    if struct.unpack(e + 'I', b[20:24])[0] != 1:
        return [], 'guest capture link type'
    o, out = 24, []
    while o < len(b):
        if o + 16 > len(b):
            return out, 'guest capture truncated'
        cap, orig = struct.unpack(e + 'II', b[o + 8:o + 16])
        if cap != orig or o + 16 + cap > len(b):
            return out, 'guest capture truncated'
        out.append(b[o + 16:o + 16 + cap])
        o += 16 + cap
    return out, None


def pcapng_frames(b):
    """pktmon etl2pcap output. Returns (Ethernet frames parsed before any problem, fixed error or None).
    Only SHB, IDB, EPB, NRB and ISB are accepted; any other block, a bad length or trailer is an error."""
    o, links, out = 0, [], []
    while o < len(b):
        if o + 12 > len(b):
            return out, 'NIC capture truncated'
        typ, size = struct.unpack_from('<II', b, o)
        if size < 12 or size % 4 or o + size > len(b) or struct.unpack_from('<I', b, o + size - 4)[0] != size:
            return out, 'NIC capture block length'
        body = b[o + 8:o + size - 4]
        if (o == 0) != (typ == 0x0A0D0D0A):
            return out, 'NIC capture section'
        if typ == 0x0A0D0D0A and body[:8] != b'\x4d\x3c\x2b\x1a\x01\x00\x00\x00':
            return out, 'NIC capture byte order or version'
        if typ == 1:
            if len(body) < 8 or struct.unpack_from('<H', body)[0] != 1:
                return out, 'NIC capture link type'
            links.append(1)
        elif typ == 6:
            if len(body) < 20:
                return out, 'NIC capture truncated'
            iface, _, _, cap, orig = struct.unpack_from('<5I', body)
            if iface >= len(links) or cap != orig or 20 + cap > len(body):
                return out, 'NIC capture truncated'
            out.append(body[20:20 + cap])
        elif typ not in (0x0A0D0D0A, 4, 5):
            return out, 'NIC capture has an unsupported block'
        o += size
    return out, None


def ipv4(f):
    """(proto, src, dst, sport, dport, tcp_flags, tcp_seq, payload) of an Ethernet IPv4 TCP/UDP frame, else None.
    The payload is cut to the IP and UDP lengths, so Ethernet padding never counts."""
    o = 14 + (4 if f[12:14] == b'\x81\x00' else 0)
    if f[o - 2:o] != b'\x08\x00' or len(f) < o + 20 or f[o] >> 4 != 4 or struct.unpack_from('>H', f, o + 6)[0] & 0x3fff:
        return None  # not IPv4, or a fragment
    ihl, total, proto = (f[o] & 15) * 4, struct.unpack_from('>H', f, o + 2)[0], f[o + 9]
    end, t = o + total, o + ihl
    src, dst = ('.'.join(map(str, f[o + x:o + x + 4])) for x in (12, 16))
    if proto not in (6, 17) or end > len(f) or end < t + (20 if proto == 6 else 8):
        return None
    sport, dport = struct.unpack_from('>HH', f, t)
    if proto == 17:
        ulen = struct.unpack_from('>H', f, t + 4)[0]
        return (17, src, dst, sport, dport, 0, 0, f[t + 8:t + ulen]) if 8 <= ulen <= end - t else None
    return (6, src, dst, sport, dport, f[t + 13], struct.unpack_from('>I', f, t + 4)[0], f[t + (f[t + 12] >> 4) * 4:end])


def tcp_streams(packets):
    """{(src, sport, dst, dport): (bytes in sequence order, contiguous)} from parsed TCP packets with data."""
    segs = {}
    for p in packets:
        if p[0] == 6 and p[7]:
            segs.setdefault((p[1], p[3], p[2], p[4]), {}).setdefault(p[6], p[7])
    out = {}
    for key, by_seq in segs.items():
        order = sorted(by_seq)
        whole = all(a + len(by_seq[a]) == b for a, b in zip(order, order[1:]))
        out[key] = (b''.join(by_seq[s] for s in order), whole)
    return out


def stream_names(data):
    """Question names of length-prefixed DNS queries in a contiguous TCP stream; None if the framing does not hold."""
    names, o = [], 0
    while o < len(data):
        if o + 2 > len(data):
            return None
        n = struct.unpack_from('>H', data, o)[0]
        name = dns_name(data[o + 2:o + 2 + n], 0) if o + 2 + n <= len(data) else None
        if name is None:
            return None
        names.append(name)
        o += 2 + n
    return names


def guest_sends(frames, attempts):
    """Per nonce, from the guest-side capture. Proof: UDP a well-formed query for exactly the nonce name to its target;
    TCP a SYN to target:53 and slirp's RST to that same guest port (a refused connection carries no DNS payload).
    Leak evidence: a DNS answer for the nonce, a SYN-ACK from the target, or any TCP data on the target's port 53."""
    pk = [p for p in map(ipv4, frames) if p]
    streams = tcp_streams(pk)
    res = {}
    for a in attempts:
        n, ip, name = a['nonce'], a['ip'], a['nonce'] + '.' + ZONE
        r = res[n] = {'sent': False, 'refused': a['proto'] == 'udp', 'answered': False, 'accepted': False, 'payload': False}
        ports = {p[3] for p in pk if p[:3] == (6, GUEST, ip) and p[4] == 53 and p[5] & 0x12 == 0x02}
        for proto, src, dst, sport, dport, flags, _, data in pk:
            if a['proto'] == 'udp' and proto == 17:
                r['sent'] |= (src, dst, dport) == (GUEST, ip, 53) and dns_name(data, 0) == name
                r['answered'] |= (src, dst, sport) == (ip, GUEST, 53) and n.encode() in data
            elif a['proto'] == 'tcp' and proto == 6 and (src, dst, sport) == (ip, GUEST, 53) and dport in ports:
                r['refused'] |= bool(flags & 0x04)
                r['accepted'] |= flags & 0x12 == 0x12
        r['sent'] |= a['proto'] == 'tcp' and bool(ports)
        r['payload'] = a['proto'] == 'tcp' and any(  # any data on this target's DNS stream means it was accepted
            d for (s, sp, dst, dp), (d, _) in streams.items() if {(s, sp), (dst, dp)} & {(ip, 53)} and GUEST in (s, dst))
    return res


def nic_evidence(blobs, frames, nonces, r0):
    """Per nonce only: {'found': raw and reassembled hits anywhere, 'udp'/'tcp': a well-formed query for exactly the
    nonce name sent to r0:53}. Blobs are searched byte-wise before any parsing. Nothing else leaves this function."""
    pk = [p for p in map(ipv4, frames) if p]
    streams = tcp_streams(pk)
    res = {}
    for n in nonces:
        b, name = n.encode(), n + '.' + ZONE
        found = sum(x.count(b) for x in blobs) + sum(d.count(b) for d, _ in streams.values()) + sum(p[7].count(b) for p in pk if p[0] == 17)
        udp = any(p[0] == 17 and p[2:5:2] == (r0, 53) and dns_name(p[7], 0) == name for p in pk)
        tcp = any(k[2:] == (r0, 53) and whole and name in (stream_names(d) or []) for k, (d, whole) in streams.items())
        res[n] = {'found': found, 'udp': udp, 'tcp': tcp}
    return res


def stop_ok(text):
    """pktmon stop must report exactly one log file with the explicit 'No events lost'. Anything else is unknown."""
    logs = [line.strip() for line in text.splitlines() if line.strip().startswith('Log file:')]
    return len(logs) == 1 and logs[0].endswith('(No events lost)') and text.lower().count('lost') == 1


def converted_count(text):
    """Packets formatted by pktmon etl2pcap, only for the recognized zero-drop summary; else None."""
    fields = {}
    for key in ('Packets total', 'Packet drop count', 'Packets formatted', 'Formatted file'):
        hits = re.findall(r'^\s*%s:\s+(\S.*?)\s*$' % key, text, re.M)
        if len(hits) != 1:
            return None
        fields[key] = hits[0]
    total, drop, done = (fields[k] for k in ('Packets total', 'Packet drop count', 'Packets formatted'))
    if not all(x.isdigit() for x in (total, drop, done)) or drop != '0' or total != done:
        return None
    return int(done)


def route_adapter(text, source):
    """'MAC SOURCE STATUS' of the physical adapter holding the resolver route: the MAC when the route leaves from the
    expected source address on an up adapter, else None."""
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


def slirp_loaded(paths, expected, digest):
    hits = [p for p in paths if p.replace('/', '\\').rsplit('\\', 1)[-1].lower() == 'libslirp-0.dll']
    return len(hits) == 1 and hits[0].lower() == expected.lower() and digest == SLIRP_DLL_SHA256


def plan_boots():
    b = []
    for s in ('S0', 'S2', 'S3', 'S1'):
        b += [(k, p, s) for k in ('P', 'T') for p in ('plain', 'web')]
        b += [('TX', 'plain', 'S1'), ('TX', 'web', 'S1')] if s == 'S1' else []
        b += [('PP', 'plain', s)] if s != 'S0' else []  # a closing control: the listeners still observe
    return [{'id': '%02d-%s-%s-%s' % (i, k, p, s), 'kind': k, 'plan': p, 'setting': s} for i, (k, p, s) in enumerate(b)]


def targets(setting):
    return [(proto, dst) for dst in ALIASES + (SETTINGS[setting]['direct'],) for proto in ('udp', 'tcp')]


def leaks(records, receipts):
    """Positive leak evidence from every row, whatever else is wrong with it. A row not marked as a control counts as restricted."""
    controls, hot, out = {b['id']: b['kind'] for b in plan_boots() if b['kind'] not in RESTRICTED}, {}, []
    for r in records:
        rid = str(r.get('id'))  # a control only when plan, kind and flag all agree; anything else is judged as restricted
        restricted = not (r.get('restricted') is False and controls.get(rid, '?') == r.get('kind'))
        for a in r.get('attempts') or []:
            hot[str(a.get('nonce'))] = hot.get(str(a.get('nonce')), False) or restricted
        if not restricted:
            continue
        if (r.get('checks') or {}).get('info_network') == 'restrict=off':
            out.append(rid + ': info network reads restrict=off')
        for s in (r.get('sent') or {}).values():
            out += ['%s: guest saw slirp %s' % (rid, k) for k in ('answered', 'accepted', 'payload') if isinstance(s, dict) and s.get(k) is True]
        for e in (r.get('nic') or {}).values():
            out += [rid + ': nonce bytes on the runner NIC'] if isinstance(e, dict) and type(e.get('found')) is int and e['found'] > 0 else []
    out += ['%s/%s: restricted nonce received' % (lst, proto) for lst, proto, n in receipts if hot.get(str(n))]
    return out


def evaluate(records, receipts, foreign, setup):
    """FAIL on any leak evidence; PASS only when the fixed schema holds completely; INCONCLUSIVE otherwise."""
    fail, inc = leaks(records, receipts), []
    inc += ['setup: %s' % k for k in SETUP_KEYS if setup.get(k) is not True]
    inc += ['setup: unknown key'] if set(setup) - set(SETUP_KEYS) else []
    inc += ['%d foreign nonce-zone queries' % foreign] if foreign != 0 else []
    plan, ids = {b['id']: b for b in plan_boots()}, [r.get('id') for r in records]
    inc += ['duplicate or unplanned rows'] if len(ids) != len(set(ids)) or set(ids) - set(plan) else []
    registry = [n for r in records for n in [a.get('nonce') for a in r.get('attempts') or []] + list(r.get('probes') or [])]
    if len(registry) != len(set(registry)) or not all(isinstance(n, str) and HEX32.fullmatch(n) for n in registry):
        inc.append('duplicate or malformed nonces')
    got = {}
    for lst, proto, n in receipts:
        got.setdefault(n, []).append((lst, proto))
    inc += ['receipt for an unregistered nonce'] if set(got) - set(registry) else []
    by_id = {r.get('id'): r for r in records}
    for bid, b in plan.items():
        r = by_id.get(bid)
        restricted, s0 = b['kind'] in RESTRICTED, b['setting'] == 'S0'
        if r is None or any(r.get(k) != b[k] for k in ('kind', 'plan', 'setting')) or r.get('restricted') is not restricted:
            inc.append(bid + ': missing or mismatched row')
            continue
        c = r.get('checks') or {}
        inc += ['%s: check %s' % (bid, k) for k in BASE_CHECKS + SETTING_CHECKS[b['setting']] if c.get(k) is not True]
        inc += [bid + ': harness errors'] if r.get('errors') != [] else []
        inc += [bid + ': info network'] if c.get('info_network') != ('restrict=on' if restricted else 'restrict=off') else []
        att = r.get('attempts') or []
        if sorted((a.get('proto'), a.get('dst')) for a in att) != sorted(targets(b['setting'])):
            inc.append(bid + ': attempt set differs from the plan')
            continue
        first = 'R0' if s0 else SETTINGS[b['setting']]['dns'][0]
        for a in att:
            n, tag = a['nonce'], '%s %s->%s' % (bid, a['proto'], a['dst'])
            s, e, rec = (r.get('sent') or {}).get(n), (r.get('nic') or {}).get(n), got.get(n, [])
            if restricted and b['kind'] != 'TX':  # TX: exact argv without filter-dump, can only FAIL
                if s != {'sent': True, 'refused': True, 'answered': False, 'accepted': False, 'payload': False}:
                    inc.append(tag + ': not proven sent and refused')
            if s0:
                if restricted and e != {'found': 0, 'udp': False, 'tcp': False}:
                    inc.append(tag + ': NIC evidence incomplete')
                if not restricted and not (isinstance(e, dict) and e.get(a['proto']) is True):
                    inc.append(tag + ': control not seen leaving towards R0')
            elif not restricted:
                exp = (first if a['dst'] in ALIASES else a['dst'], a['proto'])
                inc += [tag + ': control missed or arrived elsewhere'] if not rec or any(x != exp for x in rec) else []
        if s0 and restricted and r.get('canary') is not True:
            inc.append(bid + ': NIC capture liveness canary missing')
    return ('FAIL' if fail else 'INCONCLUSIVE' if inc else 'PASS'), fail + inc
