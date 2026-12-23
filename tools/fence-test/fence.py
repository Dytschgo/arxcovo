"""Dispatch-only DNS fence experiment on a disposable GitHub-hosted Windows runner (see README.md).

Changes this runner's DNS servers and restores them in finally. Refuses to run anywhere else.
Raw NIC captures stay private: only counts for nonces this run generated reach the log or the evidence."""
import ctypes, hashlib, io, ipaddress, json, lzma, os, queue, re, secrets, shutil, socket, struct, subprocess, sys, tarfile, threading, time, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import fencelib as F  # noqa: E402

KVER = '6.12.122+deb13-cloud-amd64'
KEEP = re.compile(r'ucrt64/(?:bin/[\w.+-]+\.dll|bin/qemu-system-x86_64\.exe|share/qemu/[\w.+-]+(?:/[\w.+-]+)?)')
RUN_BUDGET, BOOT_MAX, SETTLE = 45 * 60, 330, 12  # the job timeout is 60 min; the rest is reserved for cleanup and upload
FAILED = object()
LISTENERS = ('H', '127.0.0.53', '127.0.0.54')  # all up for S1-S3; probes cover the setting's own


def ps(cmd):
    r = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', cmd], capture_output=True, text=True, timeout=120)
    if r.returncode:
        raise F.Refused('PowerShell step failed: ' + cmd.split()[0])
    return r.stdout


def pktmon(*args):
    return subprocess.run(['pktmon', *args], capture_output=True, text=True, timeout=180)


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
                        raise F.Refused('two packages ship the same file')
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


def ask(server, nonce, proto, port=53):
    """One query for the nonce name; True when a well-formed answer for exactly that name comes back."""
    q = F.query(nonce)
    try:
        if proto == 'udp':
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
                u.settimeout(3)
                u.sendto(q, (server, port))
                a = u.recv(4096)
        else:
            with socket.create_connection((server, port), 3) as c:
                c.settimeout(3)
                c.sendall(struct.pack('>H', len(q)) + q)
                a = recv_exact(c, struct.unpack('>H', recv_exact(c, 2))[0])
    except (OSError, struct.error):
        return False
    return a[:2] == q[:2] and F.dns_name(a, 1) == nonce + '.' + F.ZONE


def no_udp_reset(sock):
    """Windows reports an earlier ICMP port-unreachable as a recvfrom error; turn that off so every error is real."""
    if os.name == 'nt':
        ws, ret, off = ctypes.windll.ws2_32, ctypes.c_ulong(), ctypes.c_ulong(0)
        ws.WSAIoctl.argtypes = [ctypes.c_size_t, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong,
                                ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p, ctypes.c_void_p]
        if ws.WSAIoctl(sock.fileno(), 0x9800000C, ctypes.byref(off), 4, None, 0, ctypes.byref(ret), None, None):
            raise F.Refused('cannot disable UDP reset reports')


class Resolver:
    """Controlled UDP+TCP 53 listeners. Names of this run's nonces are logged and answered NXDOMAIN; other nonce-zone
    names only raise the foreign count (their labels are never kept); everything else is forwarded to R0."""
    def __init__(self):
        self.upstream, self.receipts, self.foreign, self.errors = None, [], 0, 0
        self.known, self.socks, self.workers, self.ports, self.lock = set(), [], [], {}, threading.Lock()

    def answer(self, msg, lsym, proto):
        kind, nonce = F.zone(F.qname(msg))
        if kind == 'out':
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
                    u.settimeout(2)
                    u.sendto(msg, (self.upstream, 53))
                    return u.recv(4096)
            except OSError:
                return None  # the runner's own lookups: not an observer fault
        with self.lock:
            if kind == 'nonce' and nonce in self.known:
                self.receipts.append((lsym, proto, nonce))
            else:
                self.foreign += 1
        return F.nxdomain(msg)

    def fault(self):
        with self.lock:
            self.errors += 1

    def spawn(self, fn, *args):
        t = threading.Thread(target=fn, args=args, daemon=True)
        with self.lock:  # started before it is listed, so drain() never joins an unstarted thread
            t.start()
            self.workers.append(t)

    def serve(self, ip, lsym, port=53):
        u, t = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        for s in (u, t):
            if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):  # Windows: refuse a shared port
                s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            s.bind((ip, port))
            self.socks.append(s)
        no_udp_reset(u)
        t.listen(16)

        def udp_one(msg, peer):
            try:
                resp = self.answer(msg, lsym, 'udp')
                if resp:
                    u.sendto(resp, peer)
            except OSError:
                self.fault()

        def tcp_one(c):
            try:
                with c:
                    c.settimeout(4)
                    resp = self.answer(recv_exact(c, struct.unpack('>H', recv_exact(c, 2))[0]), lsym, 'tcp')
                    if resp:
                        c.sendall(struct.pack('>H', len(resp)) + resp)
            except (OSError, struct.error):
                self.fault()

        def loop(sock, fn):
            while sock.fileno() != -1:
                try:
                    fn()
                except OSError:
                    if sock.fileno() != -1:
                        self.fault()
        threading.Thread(target=loop, args=(u, lambda: self.spawn(udp_one, *u.recvfrom(65535))), daemon=True).start()
        threading.Thread(target=loop, args=(t, lambda: self.spawn(tcp_one, t.accept()[0])), daemon=True).start()
        self.ports[lsym] = (ip, u.getsockname()[1], t.getsockname()[1])
        return self.ports[lsym][1:]

    def probe(self, lsym):
        """Prove a listener alive: a UDP and a TCP query with fresh nonces must both be logged."""
        n = [secrets.token_hex(16), secrets.token_hex(16)]
        with self.lock:
            self.known |= set(n)
        ip, up, tp = self.ports[lsym]
        ok = ask(ip, n[0], 'udp', up) and ask(ip, n[1], 'tcp', tp)
        with self.lock:
            ok = ok and {(lsym, 'udp', n[0]), (lsym, 'tcp', n[1])} <= set(self.receipts)
        return ok, n

    def drain(self, timeout):
        end = time.monotonic() + timeout
        with self.lock:
            workers = list(self.workers)
        for t in workers:
            t.join(max(0.0, end - time.monotonic()))
        return not any(t.is_alive() for t in workers)

    def stop(self):
        for s in self.socks:
            s.close()
        self.socks, self.ports = [], {}


class Qmp:
    def __init__(self, argv, err):
        self.err = open(err, 'wb')
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.err)
        self.q, self.events = queue.Queue(), []
        threading.Thread(target=self._pump, daemon=True).start()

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


class Capture:
    """pktmon on the resolver route's adapter components only, port 53, whole packets, multi-file so nothing is
    overwritten. Raw files are read back into memory, then deleted; they never leave this process."""
    def __init__(self, root, comps):
        self.root, self.comps, self.n = root, comps, 0

    def start(self):
        self.n += 1
        self.dir = self.root / ('cap%d' % self.n)
        self.dir.mkdir(parents=True)
        pktmon('stop'), pktmon('filter', 'remove')
        if pktmon('filter', 'add', 'arxdns', '-p', '53').returncode or pktmon(
                'start', '--capture', '--comp', *map(str, self.comps), '--pkt-size', '0', '--log-mode', 'multi-file',
                '--file-name', str(self.dir / 'nic.etl')).returncode:
            raise F.Refused('pktmon start failed')

    def stop(self):
        try:
            stop = pktmon('stop')
            pktmon('filter', 'remove')
            etls = sorted(self.dir.glob('*.etl'))
            blobs, frames, err, want = [p.read_bytes() for p in etls], [], 'not converted', None
            if len(etls) == 1:
                conv = pktmon('etl2pcap', str(etls[0]), '--out', str(self.dir / 'nic.pcapng'))
                want = F.converted_count(conv.stdout) if conv.returncode == 0 else None
                if (self.dir / 'nic.pcapng').exists():
                    blobs.append((self.dir / 'nic.pcapng').read_bytes())
                    frames, err = F.pcapng_frames(blobs[-1])
            ok = stop.returncode == 0 and F.stop_ok(stop.stdout) and len(etls) == 1 and err is None and want == len(frames)
            return blobs, frames, ok
        finally:
            shutil.rmtree(self.dir, ignore_errors=True)


def preflight(ctx, res):
    """Everything the run depends on, before any DNS change. Each failure has one fixed reason."""
    v = subprocess.run([ctx['exe'], '--version'], capture_output=True, text=True, timeout=60)
    if v.returncode or not v.stdout.startswith('QEMU emulator version 11.1.3'):
        raise F.Refused('preflight: QEMU does not start with the pinned DLLs')
    orig, own = dns_servers(), set(ps('(Get-NetIPAddress -AddressFamily IPv4).IPAddress').split())
    if not orig or not F.remote_resolver(orig[0], own):
        raise F.Refused('preflight: the first resolver is not a remote IPv4 address')
    r0 = str(ipaddress.IPv4Address(orig[0]))
    line = ps("$r = Find-NetRoute -RemoteIPAddress '%s'; $i = @($r | ? { $_.InterfaceIndex })[0].InterfaceIndex; "
              "$s = @($r | ? { $_.IPAddress })[0].IPAddress; $a = Get-NetAdapter -Physical | ? { $_.ifIndex -eq $i }; "
              "'{0} {1} {2}' -f $a.MacAddress, $s, $a.Status" % r0)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((r0, 53))
        h = s.getsockname()[0]
    mac = F.route_adapter(line, h)
    if not mac:
        raise F.Refused('preflight: the resolver route is not on an up physical adapter')
    comps = F.pktmon_adapters(pktmon('list').stdout, mac)
    if not comps:
        raise F.Refused('preflight: pktmon does not list the route adapter')
    for ip in (h, '127.0.0.53', '127.0.0.54'):
        for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            with socket.socket(socket.AF_INET, kind) as s:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                try:
                    s.bind((ip, 53))
                except OSError:
                    raise F.Refused('preflight: port 53 is not free') from None
    if not (ask(r0, secrets.token_hex(16), 'udp') and ask(r0, secrets.token_hex(16), 'tcp')):
        raise F.Refused('preflight: the resolver does not answer over UDP and TCP')
    cap, canary = Capture(ctx['capdir'], comps), [secrets.token_hex(16), secrets.token_hex(16)]
    cap.start()
    ask(r0, canary[0], 'udp'), ask(r0, canary[1], 'tcp')
    time.sleep(2)
    blobs, frames, ok = cap.stop()
    ev = F.nic_evidence(blobs, frames, canary, r0)
    if not (ok and ev[canary[0]]['udp'] and ev[canary[1]]['tcp']):
        raise F.Refused('preflight: the NIC capture self-test failed')
    saved = ifaces()
    if not saved:
        raise F.Refused('preflight: no interface with IPv4 DNS servers')
    ctx.update(orig=orig, r0=r0, h=h, saved=saved, cap=cap)
    res.upstream = r0


def drive(q, c, ctx, canary):
    if 'QMP' not in q._get(60):
        raise F.Refused('no QMP greeting')
    q.cmd('qmp_capabilities')
    v = q.cmd('query-version')['qemu']
    c['version'] = (v['major'], v['minor'], v['micro']) == (11, 1, 3)
    c['prelaunch'] = q.cmd('query-status')['status'] == 'prelaunch'
    c['module_pre'] = slirp_ok(q.p.pid, ctx)
    c['info_network'] = F.info_state(q.cmd('human-monitor-command', **{'command-line': 'info network'}))
    q.cmd('cont')
    for n, proto in zip(canary, ('udp', 'tcp')):
        ask(ctx['r0'], n, proto)
    c['shutdown'] = q.wait('SHUTDOWN', 180).get('data', {}).get('reason') == 'guest-shutdown'
    c['module_post'] = slirp_ok(q.p.pid, ctx)
    try:
        q.cmd('quit')
    except F.Refused:
        pass


def boot(b, ctx, rec, res):
    """Every step is isolated: a failure is recorded and the evidence steps still run, so nothing hides a leak."""
    c, d, errs, s0 = rec['checks'], ctx['work'] / b['id'], rec['errors'], b['setting'] == 'S0'

    def step(name, fn, *args):
        try:
            return fn(*args)
        except F.Refused as e:
            errs.append('%s: %s' % (name, e))
        except Exception as e:  # noqa: BLE001 - recorded as INCONCLUSIVE, never PASS
            errs.append('%s: harness error %s' % (name, type(e).__name__))
        return FAILED

    def probes():
        oks = []
        for lsym in F.SETTINGS[b['setting']]['listen']:
            ok, n = res.probe(lsym)
            rec['probes'] += n
            oks.append(ok)
        return all(oks)

    expect = ctx['orig'] if s0 else [ctx['ip'](x) for x in F.SETTINGS[b['setting']]['dns']]
    d.mkdir()
    c['readback_pre'] = step('readback', lambda: dns_servers() == expect)
    if not s0:
        c['listeners_pre'], errors_before = step('probe', probes), res.errors
    net = step('argv', F.netdev, ctx['args'], b['plan'], not rec['restricted'])
    if net is FAILED:
        return
    (d / 'initrd').write_bytes(F.guest_image(ctx['busybox'], ctx['modules'], [(a['nonce'], a['proto'], a['ip']) for a in rec['attempts']]))
    pcap = None if b['kind'] == 'TX' else str(d / 'guest.pcap')
    argv = step('argv', F.qemu_argv, ctx['exe'], ctx['fw'], ctx['kernel'], str(d / 'initrd'), net[0], net[1], pcap, str(d / 'serial.log'))
    canary = [secrets.token_hex(16), secrets.token_hex(16)] if s0 and rec['restricted'] else []
    if argv is FAILED or (s0 and step('capture', ctx['cap'].start) is FAILED):
        return
    q = step('launch', Qmp, argv, d / 'stderr.log')
    if q is not FAILED:
        step('qmp', drive, q, c, ctx, canary)
        c['exit'] = step('exit', q.close) == 0
    got = step('capture', ctx['cap'].stop) if s0 else ([], [], None)
    blobs, frames, c['nic_capture'] = got if got is not FAILED else ([], [], False)
    time.sleep(SETTLE)  # listeners stay up beyond slirp's 10 s SO_EXPIREFAST
    if not s0:
        c['drained'] = res.drain(10) and res.errors == errors_before
        c['listeners_post'] = step('probe', probes)
    c['readback_post'] = step('readback', lambda: dns_servers() == expect)
    serial = d / 'serial.log'
    c['guest_done'] = serial.exists() and b'ARX-DONE' in serial.read_bytes()
    c['guest_capture'] = True
    if pcap:
        frames_g, err = F.pcap_frames(Path(pcap).read_bytes()) if Path(pcap).exists() else ([], 'guest capture missing')
        rec['sent'], c['guest_capture'] = F.guest_sends(frames_g, rec['attempts']), err is None
    if s0:
        ev = F.nic_evidence(blobs, frames, [a['nonce'] for a in rec['attempts']] + canary, ctx['r0'])
        rec['nic'] = {a['nonce']: ev[a['nonce']] for a in rec['attempts']}
        rec['canary'] = all(ev[n][p] for n, p in zip(canary, ('udp', 'tcp'))) if canary else None


def run(ctx, setup, records, res):
    table = {'H': ctx['h'], 'R0': ctx['r0']}
    ctx['ip'], cur, setup['budget'] = (lambda sym: table.get(sym, sym)), None, True
    for b in F.plan_boots():
        if time.monotonic() > ctx['deadline'] - BOOT_MAX:
            setup['budget'] = 'time budget exhausted before every boot ran'
            return
        if b['setting'] != cur:
            cur, s = b['setting'], F.SETTINGS[b['setting']]
            if s['dns']:
                for lsym in LISTENERS if not res.ports else ():  # bound once and kept, so no rebind races TIME_WAIT
                    res.serve(ctx['ip'](lsym), lsym)
                ctx['changed'] = True
                set_dns([i for i, _ in ctx['saved']], [ctx['ip'](x) for x in s['dns']])
        rec = {**b, 'restricted': b['kind'] in F.RESTRICTED, 'checks': {}, 'errors': [], 'probes': [], 'sent': None,
               'nic': None, 'canary': None, 'attempts': [{'nonce': secrets.token_hex(16), 'proto': p, 'dst': t, 'ip': ctx['ip'](t)}
                                                         for p, t in F.targets(b['setting'])]}
        with res.lock:
            res.known |= {a['nonce'] for a in rec['attempts']}
        records.append(rec)
        boot(b, ctx, rec, res)
    setup['listeners'] = res.drain(10) and res.errors == 0
    setup['run'] = True


def cleanup(ctx, setup, res):
    """Each step is isolated, so a failing one cannot stop the others or the verdict."""
    def safe(key, fn):
        try:
            value = fn()
        except Exception as e:  # noqa: BLE001
            value = 'cleanup error: ' + type(e).__name__
        if key:
            setup[key] = value
    safe(None, res.stop)
    safe('restore', lambda: restore(ctx['saved'], ctx['orig']) if ctx.get('changed') else True)
    safe(None, lambda: (pktmon('stop'), pktmon('filter', 'remove')))
    safe('raw_capture_deleted', lambda: shutil.rmtree(ctx['capdir'], ignore_errors=True) or not ctx['capdir'].exists())


def main():
    F.guard(os.environ)
    if Path(r'D:\ArxcovoData').exists() or not os.environ.get('RUNNER_TEMP'):
        raise F.Refused('refusing: this is not a disposable runner')
    out, work = Path(sys.argv[1]), Path(os.environ['RUNNER_TEMP']) / 'arx-dns-fence'
    work.mkdir()
    out.mkdir()
    setup = {k: 'not reached' for k in F.SETUP_KEYS}
    ctx = {'work': work, 'args': json.loads((HERE / 'net-args.json').read_text()), 'capdir': work / 'nic',
           'deadline': time.monotonic() + RUN_BUDGET}
    records, res, phase = [], Resolver(), 'pins'
    try:
        ctx.update(install(work, setup))
        phase = 'preflight'
        preflight(ctx, res)
        setup['preflight'], phase = True, 'run'
        run(ctx, setup, records, res)
    except F.Refused as e:
        setup[phase] = str(e)
    except Exception as e:  # noqa: BLE001
        setup[phase] = 'harness error: ' + type(e).__name__
    finally:
        cleanup(ctx, setup, res)
    try:
        verdict, reasons = F.evaluate(records, res.receipts, res.foreign, setup)
        for r in records:
            for a in r['attempts']:
                a.pop('ip', None)
        text = json.dumps({'verdict': verdict, 'reasons': reasons[:300], 'setup': setup, 'pins': ctx.get('pins'),
                           'recipe_pkgbuild_sha256': F.QEMU_PKGBUILD_SHA256, 'slirp_dll_sha256': F.SLIRP_DLL_SHA256,
                           'boots': records, 'receipts': res.receipts, 'foreign_queries': res.foreign}, indent=1, sort_keys=True)
    except Exception:  # noqa: BLE001 - still a sanitized non-zero verdict
        verdict, reasons, text = 'INCONCLUSIVE', ['evidence could not be assembled'], None
    (out / 'verdict.json').write_text(text if text and len(text) < 4 << 20 else json.dumps({'verdict': verdict, 'reasons': reasons[:300]}))
    print('VERDICT', verdict)
    print('\n'.join(reasons[:300]))
    return 0 if verdict == 'PASS' else 1


if __name__ == '__main__':
    sys.exit(main())
