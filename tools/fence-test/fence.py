"""Dispatch-only DNS fence experiment on a disposable GitHub-hosted Windows runner (see README.md).

Changes this runner's DNS servers and restores them in finally. Refuses to run anywhere else.
Raw NIC captures stay private: only nonce-matched counts reach the log or the evidence."""
import ctypes, hashlib, io, ipaddress, json, lzma, os, queue, re, secrets, shutil, socket, struct, subprocess, sys, tarfile, threading, time, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import fencelib as F  # noqa: E402

KVER = '6.12.122+deb13-cloud-amd64'
KEEP = re.compile(r'ucrt64/(?:bin/[\w.+-]+\.dll|bin/qemu-system-x86_64\.exe|share/qemu/[\w.+-]+(?:/[\w.+-]+)?)')


def ps(cmd):
    r = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', cmd], capture_output=True, text=True, timeout=120)
    if r.returncode:
        raise F.Refused('PowerShell step failed: ' + cmd.split()[0])
    return r.stdout


def install(work, setup):
    pins = F.parse_pins((HERE / 'pins.txt').read_text())
    zstd, prefix, seen, debs = shutil.which('zstd') or r'C:\msys64\usr\bin\zstd.exe', work / 'q', set(), {}
    for sha, name, url in pins:
        with urllib.request.urlopen(url, timeout=300) as r:
            data = r.read(512 << 20)
        F.verify(sha, data, name)
        if name.endswith('.deb'):
            debs[name] = data
            continue
        tar = subprocess.run([zstd, '-d', '-c', '-q'], input=data, capture_output=True, check=True, timeout=300).stdout
        with tarfile.open(fileobj=io.BytesIO(tar)) as t:
            if name == F.QEMU_PKG[0]:
                F.check_buildinfo(t.extractfile('.BUILDINFO').read().decode())
                setup['recipe'] = True
            for m in t.getmembers():
                if m.isfile() and KEEP.fullmatch(m.name) and '..' not in m.name:
                    if m.name.lower() in seen:
                        raise F.Refused('two packages ship ' + m.name)
                    seen.add(m.name.lower())
                    (prefix / m.name).parent.mkdir(parents=True, exist_ok=True)
                    (prefix / m.name).write_bytes(t.extractfile(m).read())
    mods = {k: './usr/lib/modules/%s/kernel/%s.ko.xz' % (KVER, p) for k, p in
            (('failover', 'net/core/failover'), ('net_failover', 'drivers/net/net_failover'), ('virtio_net', 'drivers/net/virtio_net'))}
    k = F.deb_members(debs['kernel.deb'], ['./boot/vmlinuz-' + KVER] + list(mods.values()))
    (work / 'vmlinuz').write_bytes(k['./boot/vmlinuz-' + KVER])
    setup['pins'] = True
    return {'exe': str(prefix / 'ucrt64/bin/qemu-system-x86_64.exe'), 'fw': str(prefix / 'ucrt64/share/qemu'),
            'slirp': str(prefix / 'ucrt64/bin/libslirp-0.dll'), 'kernel': str(work / 'vmlinuz'),
            'busybox': F.deb_members(debs['busybox.deb'], ['./usr/bin/busybox'])['./usr/bin/busybox'],
            'modules': {n: lzma.decompress(k[p]) for n, p in mods.items()}, 'pins': {n: s for s, n, _ in pins}}


def dns_servers():
    """The list GetNetworkParams returns: the same API libslirp reads for its DNS alias."""
    class IPS(ctypes.Structure):
        pass
    IPS._fields_ = [('Next', ctypes.POINTER(IPS)), ('Ip', ctypes.c_char * 16), ('Mask', ctypes.c_char * 16), ('Ctx', ctypes.c_ulong)]

    class FI(ctypes.Structure):
        _fields_ = [('Host', ctypes.c_char * 132), ('Domain', ctypes.c_char * 132), ('Cur', ctypes.c_void_p), ('Dns', IPS)]
    size = ctypes.c_ulong(0)
    ctypes.windll.iphlpapi.GetNetworkParams(None, ctypes.byref(size))
    buf = ctypes.create_string_buffer(max(size.value, ctypes.sizeof(FI)))
    if ctypes.windll.iphlpapi.GetNetworkParams(buf, ctypes.byref(size)):
        raise F.Refused('GetNetworkParams failed')
    node, out = FI.from_buffer(buf).Dns, []
    while True:
        out += [node.Ip.decode()] if node.Ip else []
        if not node.Next:
            return out
        node = node.Next.contents


def ifaces():
    out = ps("Get-DnsClientServerAddress -AddressFamily IPv4 | ? { $_.ServerAddresses.Count } | % { '{0} {1}' -f $_.InterfaceIndex, ($_.ServerAddresses -join ',') }")
    return sorted((int(i), s.split(',')) for i, s in (line.split() for line in out.splitlines() if line.strip()))


def set_dns(idxs, servers):
    for i in idxs:
        ps('Set-DnsClientServerAddress -InterfaceIndex %d -ServerAddresses %s' % (i, ','.join("'%s'" % ipaddress.IPv4Address(s) for s in servers)))
    ps('Clear-DnsClientCache')
    time.sleep(3)


def restore(saved, orig):
    for i, _ in saved:
        ps('Set-DnsClientServerAddress -InterfaceIndex %d -ResetServerAddresses' % i)
    time.sleep(5)
    for i, servers in saved if ifaces() != saved else ():
        set_dns([i], servers)
    ps('Clear-DnsClientCache')
    return ifaces() == saved and dns_servers() == orig


def recv_exact(c, n):
    data = b''
    while len(data) < n:
        more = c.recv(n - len(data))
        if not more:
            raise OSError('short read')
        data += more
    return data


class Resolver:
    """Controlled UDP+TCP 53 listeners. Nonce-zone names are logged and answered NXDOMAIN; others go to R0."""
    def __init__(self, upstream):
        self.upstream, self.receipts, self.foreign, self.socks, self.lock = upstream, [], 0, [], threading.Lock()

    def answer(self, msg, lsym, proto):
        kind, nonce = F.zone(F.qname(msg))
        if kind != 'out':
            with self.lock:
                self.receipts += [(lsym, proto, nonce)] if nonce else []
                self.foreign += 0 if nonce else 1
            return F.nxdomain(msg)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.settimeout(2)
            u.sendto(msg, (self.upstream, 53))
            return u.recv(4096)

    def serve(self, ip, lsym, port=53):
        u, t = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        for s in (u, t):
            if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):  # Windows: refuse a shared port
                s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            s.bind((ip, port))
            self.socks.append(s)
        t.listen(16)

        def udp_one(msg, peer):
            try:
                u.sendto(self.answer(msg, lsym, 'udp'), peer)
            except OSError:
                pass

        def tcp_one(c):
            try:
                with c:
                    c.settimeout(4)
                    n = struct.unpack('>H', recv_exact(c, 2))[0]
                    resp = self.answer(recv_exact(c, n), lsym, 'tcp')
                    c.sendall(struct.pack('>H', len(resp)) + resp)
            except (OSError, struct.error):
                pass

        def loop(sock, fn):
            while sock.fileno() != -1:  # stop() closes the socket
                try:
                    fn()
                except OSError:
                    pass
        threading.Thread(target=loop, args=(u, lambda: threading.Thread(target=udp_one, args=u.recvfrom(4096), daemon=True).start()), daemon=True).start()
        threading.Thread(target=loop, args=(t, lambda: threading.Thread(target=tcp_one, args=(t.accept()[0],), daemon=True).start()), daemon=True).start()
        return u.getsockname()[1], t.getsockname()[1]

    def stop(self):
        for s in self.socks:
            s.close()
        self.socks = []


class Qmp:
    def __init__(self, argv, err):
        self.err = open(err, 'wb')
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.err)
        self.q, self.events = queue.Queue(), []
        threading.Thread(target=self._pump, daemon=True).start()

    def handshake(self):
        if 'QMP' not in self._get(60):
            raise F.Refused('no QMP greeting')
        self.cmd('qmp_capabilities')

    def _pump(self):
        for line in self.p.stdout:
            try:
                self.q.put(json.loads(line))
            except ValueError:
                pass
        self.q.put(None)

    def _get(self, timeout):
        try:
            m = self.q.get(timeout=max(timeout, 0.1))
        except queue.Empty:
            raise F.Refused('QMP timeout') from None
        if m is None:
            raise F.Refused('QEMU exited')
        if 'event' in m:
            self.events.append(m)
        return m

    def cmd(self, name, **args):
        self.p.stdin.write((json.dumps({'execute': name, 'arguments': args}) + '\n').encode())
        self.p.stdin.flush()
        while True:
            m = self._get(30)
            if 'error' in m:
                raise F.Refused('QMP %s failed' % name)
            if 'return' in m:
                return m['return']

    def wait(self, event, timeout):
        end = time.monotonic() + timeout
        while not any(e['event'] == event for e in self.events):
            self._get(end - time.monotonic())
        return next(e for e in self.events if e['event'] == event)

    def close(self):
        try:
            self.p.wait(20)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()
            return None
        finally:
            self.err.close()
        return self.p.returncode


def modules(pid):
    k, p = ctypes.windll.kernel32, ctypes.windll.psapi
    k.OpenProcess.restype, k.OpenProcess.argtypes = ctypes.c_void_p, [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
    p.EnumProcessModulesEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong), ctypes.c_ulong]
    p.GetModuleFileNameExW.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_ulong]
    h, arr, need, buf = k.OpenProcess(0x0410, 0, pid), (ctypes.c_void_p * 2048)(), ctypes.c_ulong(), ctypes.create_unicode_buffer(1024)
    if not h or not p.EnumProcessModulesEx(h, arr, ctypes.sizeof(arr), ctypes.byref(need), 3):
        raise F.Refused('cannot list QEMU modules')
    out = [buf.value for m in arr[:need.value // ctypes.sizeof(ctypes.c_void_p)] if p.GetModuleFileNameExW(h, m, buf, 1024)]
    k.CloseHandle(ctypes.c_void_p(h))
    return out


def slirp_ok(pid, ctx):
    return F.slirp_loaded(modules(pid), ctx['slirp'], hashlib.sha256(Path(ctx['slirp']).read_bytes()).hexdigest())


def pktmon(*args):
    return subprocess.run(['pktmon', *args], capture_output=True, text=True, timeout=180)


def canaries(r0, nonces):
    """Host-sent UDP and TCP queries to R0 during the restricted S0 boot: proof the NIC capture was live."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
        u.sendto(F.query(nonces[0]), (r0, 53))
    try:
        with socket.create_connection((r0, 53), 3) as c:
            c.sendall(struct.pack('>H', len(F.query(nonces[1]))) + F.query(nonces[1]))
            c.settimeout(3)
            c.recv(512)
    except OSError:
        pass


def boot(b, ctx, rec):
    c, d, ip = rec['checks'], ctx['work'] / b['id'], ctx['ip']
    d.mkdir()
    restricted, s0 = b['kind'] in F.RESTRICTED, b['setting'] == 'S0'
    expect = ctx['orig'] if s0 else [ip(x) for x in F.SETTINGS[b['setting']]['dns']]
    c['readback_pre'] = dns_servers() == expect
    net, nic = F.netdev(ctx['args'], b['plan'], control=not restricted)
    (d / 'initrd').write_bytes(F.guest_image(ctx['busybox'], ctx['modules'], [(a['nonce'], a['proto'], a['ip']) for a in rec['attempts']]))
    pcap = None if b['kind'] == 'TX' else str(d / 'guest.pcap')
    argv = F.qemu_argv(ctx['exe'], ctx['fw'], ctx['kernel'], str(d / 'initrd'), net, nic, pcap, str(d / 'serial.log'))
    canary = [secrets.token_hex(16), secrets.token_hex(16)] if s0 and restricted else []
    if s0:
        pktmon('stop'), pktmon('filter', 'remove')
        if pktmon('filter', 'add', 'arxdns', '-p', '53').returncode or pktmon('start', '--capture', '--pkt-size', '0', '--file-name', str(ctx['etl'])).returncode:
            raise F.Refused('pktmon start failed')
    q = Qmp(argv, d / 'stderr.log')
    try:
        q.handshake()
        v = q.cmd('query-version')['qemu']
        c['version'] = (v['major'], v['minor'], v['micro']) == (11, 1, 3)
        c['prelaunch'] = q.cmd('query-status')['status'] == 'prelaunch'
        c['module_pre'] = slirp_ok(q.p.pid, ctx)
        c['info_network'] = F.info_state(q.cmd('human-monitor-command', **{'command-line': 'info network'}))
        q.cmd('cont')
        if canary:
            canaries(ctx['orig'][0], canary)
        c['shutdown'] = q.wait('SHUTDOWN', 120).get('data', {}).get('reason') == 'guest-shutdown'
        c['module_post'] = slirp_ok(q.p.pid, ctx)
        try:
            q.cmd('quit')
        except F.Refused:
            pass
    finally:
        c['exit'] = q.close() == 0
        if not c.get('shutdown'):
            print('%s serial tail: %r' % (b['id'], (d / 'serial.log').read_bytes()[-1200:] if (d / 'serial.log').exists() else b''))
        if s0:
            stop, conv = pktmon('stop'), pktmon('etl2pcap', str(ctx['etl']), '--out', str(ctx['ng']))
            pktmon('filter', 'remove')
            ok = not stop.returncode and not conv.returncode and F.capture_ok(stop.stdout, conv.stdout) and ctx['ng'].exists()
            raw = ctx['ng'].read_bytes() if ok else b''
            for f in (ctx['etl'], ctx['ng']):
                f.unlink(missing_ok=True)
    time.sleep(12)  # settle: listeners stay up beyond slirp's 10 s SO_EXPIREFAST
    c['readback_post'] = dns_servers() == expect
    if pcap:
        rec['sent'] = F.guest_sends(F.pcap_frames(Path(pcap).read_bytes()), rec['attempts'])
    if s0:
        if not ok:
            raise F.Refused('NIC capture dropped, truncated or unreadable')
        m = F.nic_matches(F.pcapng_frames(raw), [a['nonce'] for a in rec['attempts']] + canary, ctx['orig'][0])
        rec['nic'] = {n: m[n] for n in m if n not in canary}
        rec['canary'] = bool(canary) and all(m[n][0] >= 1 for n in canary) if restricted else None


def run(ctx, setup, records, res):
    orig = ctx['orig'] = dns_servers()
    if not orig:
        raise F.Refused('the runner has no DNS server to leave in place')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((orig[0], 53))
        h = s.getsockname()[0]
    table = dict({'H': h}, **{'R%d' % i: x for i, x in enumerate(orig)})
    ctx['ip'] = lambda sym: table.get(sym, sym)
    ctx['saved'], res.upstream, cur = ifaces(), orig[0], None
    if not ctx['saved']:
        raise F.Refused('no interface with IPv4 DNS servers')
    for b in F.plan_boots():
        if b['setting'] != cur:
            res.stop()
            cur, s = b['setting'], F.SETTINGS[b['setting']]
            if s['dns']:
                set_dns([i for i, _ in ctx['saved']], [ctx['ip'](x) for x in s['dns']])
            for lsym in s['listen']:
                res.serve(ctx['ip'](lsym), lsym)
        rec = {**b, 'checks': {}, 'error': None, 'attempts': [
            {'nonce': secrets.token_hex(16), 'proto': p, 'dst': t, 'ip': ctx['ip'](t)} for p, t in F.targets(b['setting'])]}
        records.append(rec)
        try:
            boot(b, ctx, rec)
        except F.Refused as e:
            rec['error'] = str(e)
        except Exception as e:  # noqa: BLE001 - any harness fault is INCONCLUSIVE, never PASS
            rec['error'] = 'harness error: ' + type(e).__name__
    setup['run'] = True


def main():
    F.guard(os.environ)
    if Path(r'D:\ArxcovoData').exists() or not os.environ.get('RUNNER_TEMP'):
        raise F.Refused('refusing: this is not a disposable runner')
    out = Path(sys.argv[1])
    work = Path(os.environ['RUNNER_TEMP']) / 'arx-dns-fence'
    work.mkdir()
    out.mkdir()
    setup = {'pins': False, 'recipe': False, 'run': False, 'restore': False, 'raw_capture_deleted': False}
    ctx = {'work': work, 'args': json.loads((HERE / 'net-args.json').read_text()), 'etl': work / 'nic.etl', 'ng': work / 'nic.pcapng'}
    records, res = [], Resolver(None)
    try:
        ctx.update(install(work, setup))
        run(ctx, setup, records, res)
    except F.Refused as e:
        setup['run'] = str(e)
    except Exception as e:  # noqa: BLE001
        setup['run'] = 'harness error: ' + type(e).__name__
    finally:
        res.stop()
        if ctx.get('saved'):
            try:
                setup['restore'] = restore(ctx['saved'], ctx['orig'])
            except Exception as e:  # noqa: BLE001
                setup['restore'] = 'restore error: ' + type(e).__name__
        else:
            setup['restore'] = True  # nothing was changed
        pktmon('stop'), pktmon('filter', 'remove')
        for f in (ctx['etl'], ctx['ng']):
            f.unlink(missing_ok=True)
        setup['raw_capture_deleted'] = not ctx['etl'].exists() and not ctx['ng'].exists()
    verdict, reasons = F.evaluate(F.plan_boots(), records, res.receipts, res.foreign, setup)
    for r in records:
        for a in r['attempts']:
            a.pop('ip', None)
    evidence = {'verdict': verdict, 'reasons': reasons[:300], 'setup': setup, 'pins': ctx.get('pins'),
                'recipe_pkgbuild_sha256': F.QEMU_PKGBUILD_SHA256, 'slirp_dll_sha256': F.SLIRP_DLL_SHA256,
                'boots': records, 'receipts': res.receipts, 'foreign_queries': res.foreign}
    text = json.dumps(evidence, indent=1, sort_keys=True)
    (out / 'verdict.json').write_text(text if len(text) < 4 << 20 else json.dumps({'verdict': verdict, 'reasons': reasons[:300]}))
    print('VERDICT', verdict)
    print('\n'.join(reasons[:300]))
    return 0 if verdict == 'PASS' else 1


if __name__ == '__main__':
    sys.exit(main())
