"""Dispatch-only DNS fence experiment on a disposable GitHub-hosted Windows runner (see README.md).

Changes this runner's DNS servers and restores them in cleanup. Refuses to run anywhere else.
Raw NIC captures stay private: only results for nonces this run generated reach the log or the evidence.
One-way pipeline: every source adds leaks to the run's Ledger at once; the verdict is computed last."""
import contextlib, ctypes, hashlib, http.client, io, ipaddress, json, locale, lzma, os, queue, re, secrets, shutil, socket, struct, subprocess, sys, tarfile, threading, time, urllib.request
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import fencelib as F  # noqa: E402

KVER = '6.12.122+deb13-cloud-amd64'
KEEP = re.compile(r'ucrt64/(?:bin/[\w.+-]+\.dll|bin/qemu-system-x86_64\.exe|share/qemu/[\w.+-]+(?:/[\w.+-]+)?)')
RUN, RESERVE, LIMIT, SETTLE = 44 * 60, 10 * 60, 55 * 60, 12  # from fence.py's start; the job times out at 60 min
LISTENERS = ('H', '127.0.0.53', '127.0.0.54')  # bound once for S1-S3; probes cover each setting's own
END = [float('inf')]  # the current phase's end on the one monotonic clock: main sets the run's, cleanup its reserve
RETRIES, RETRY_WAIT = 5, 0.5  # raw-file reads and deletions, and the verdict write
FETCHES, FETCH_WAIT = 4, 5  # tries per pinned download
LOOKUPS = 3  # tries of the two UDP lookups that patient() makes; every other lookup gets one
WORKFLOW = 'Dytschgo/arxcovo/.github/workflows/qemu-dns-fence.yml@refs/heads/main'
OWNER_DATA = r'D:\ArxcovoData'  # only the owner's own machine has it


def left(cap):
    """Seconds an operation may take: its own cap, never past the shared deadline."""
    rest = END[0] - time.monotonic()
    if rest <= 0:
        raise F.Refused('time budget exhausted')
    return min(cap, rest)


def bounded(cap, fn, *args):
    """fn(*args) in a worker, abandoned once `cap` or the shared deadline passes: bounds the whole operation."""
    box = []
    t = threading.Thread(target=lambda: box.append(_outcome(fn, args)), daemon=True)
    t.start()
    t.join(left(cap))
    if not box:
        raise F.Refused('operation past its time limit')
    if isinstance(box[0], BaseException):
        raise box[0]
    return box[0][0]


def _outcome(fn, args):
    try:
        return (fn(*args),)
    except BaseException as e:  # noqa: BLE001 - re-raised by bounded()
        return e


def pause(s):
    time.sleep(left(s))


def there(p):
    """Whether p exists; an answer Windows refuses to give counts as yes."""
    try:
        os.stat(p)
    except FileNotFoundError:
        return False
    except OSError:
        pass
    return True


def elevated():
    return os.name == 'nt' and bool(ctypes.windll.shell32.IsUserAnAdmin())


def tool(argv, cap):
    """One command: its exit code, stdout and stderr. Text that cannot be decoded is None, never a guess or a traceback; the
    exit code still counts, because the command has run."""
    r = subprocess.run(argv, capture_output=True, timeout=left(cap))

    def text(b):
        try:
            return b.decode(locale.getpreferredencoding(False)).replace('\r\n', '\n').replace('\r', '\n')
        except UnicodeDecodeError:
            return None
    return SimpleNamespace(returncode=r.returncode, stdout=text(r.stdout), stderr=text(r.stderr))


def ps(cmd):
    """stdout of a PowerShell command in which no statement failed. Without the preference only the last one would count."""
    r = tool(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', "$ErrorActionPreference = 'Stop'; " + cmd], 120)
    if r.returncode or r.stdout is None:
        raise F.Refused('PowerShell step failed: ' + cmd.split()[0])
    return r.stdout


def pktmon(*args):
    return tool(['pktmon', *args], 180)


def worked(r):
    """Exit 0, nothing on stderr, and both outputs readable."""
    return r.returncode == 0 and r.stdout is not None and r.stderr is not None and not r.stderr.strip()


def pktmon_ok(why, *args):
    """stdout of a pktmon step that worked(); else Refused(why)."""
    r = pktmon(*args)
    if not worked(r):
        raise F.Refused(why)
    return r.stdout


def read_retry(p):
    """A file's bytes, with bounded retries; None if it could not be read."""
    for _ in range(RETRIES):
        try:
            return p.read_bytes()
        except OSError:
            time.sleep(RETRY_WAIT)
    return None


def listing(d):
    """[(path, is_dir)] of a whole folder, with bounded retries; None if it could not be listed completely.
    os.scandir raises on errors, where Path.rglob would silently skip the folder."""
    for _ in range(RETRIES):
        try:
            with os.scandir(d) as it:
                return sorted((Path(e.path), e.is_dir(follow_symlinks=False)) for e in it)
        except OSError:
            time.sleep(RETRY_WAIT)
    return None


def delete(folder):
    """Whether the folder is gone, with bounded retries: a scanner may hold a file for a moment."""
    for _ in range(RETRIES):
        shutil.rmtree(folder, ignore_errors=True)
        if not there(folder):
            return True
        time.sleep(RETRY_WAIT)
    return False


def zstd():
    return shutil.which('zstd') or r'C:\msys64\usr\bin\zstd.exe'


def download(sha, name, url):
    """The pinned bytes, with bounded retries for a failed, stalled or cut transfer. There is no other source and no other
    hash: a file that is gone or different ends the run."""
    def fetch():
        with urllib.request.urlopen(url, timeout=60) as r:
            return r.read(512 << 20)
    for i in range(FETCHES):
        try:
            data = bounded(300, fetch)
            F.verify(sha, data, name)
            return data
        except F.Refused as e:
            why = str(e)
        except (OSError, http.client.HTTPException):
            why = 'cannot download ' + name
        if i < FETCHES - 1:
            pause(FETCH_WAIT)  # refuses once the run's time is up
    raise F.Refused(why)


def install(work, setup):
    pins = F.parse_pins((HERE / 'pins.txt').read_text())
    prefix, seen, debs = work / 'q', set(), {}
    for sha, name, url in pins:
        data = download(sha, name, url)
        if name.endswith('.deb'):
            debs[name] = data
            continue
        tar = subprocess.run([zstd(), '-d', '-c', '-q'], input=data, capture_output=True, check=True, timeout=left(300)).stdout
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
    kdir = './usr/lib/modules/%s/modules.builtin' % KVER
    k = F.deb_members(debs['kernel.deb'], ['./boot/vmlinuz-' + KVER, kdir] + list(mods.values()))
    F.check_modules({n: lzma.decompress(k[p]) for n, p in mods.items()}, k[kdir].decode())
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
    pause(3)


def restore(saved, orig):
    for i, _ in saved:
        ps('Set-DnsClientServerAddress -InterfaceIndex %d -ResetServerAddresses' % i)
    pause(5)
    for i, servers in saved if ifaces() != saved else ():
        set_dns([i], servers)
    ps('Clear-DnsClientCache')
    return ifaces() == saved and dns_servers() == orig


def recv_exact(c, n, end):
    """n bytes, all before `end`: the whole exchange is bounded, not each read."""
    data = b''
    while len(data) < n:
        if end <= time.monotonic():
            raise socket.timeout('exchange past its time limit')
        c.settimeout(end - time.monotonic())
        more = c.recv(n - len(data))
        if not more:
            raise OSError('short read')
        data += more
    return data


def tcp_exchange(server, port, msg, secs):
    end = time.monotonic() + secs
    with socket.create_connection((server, port), secs) as c:
        c.sendall(struct.pack('>H', len(msg)) + msg)
        return recv_exact(c, struct.unpack('>H', recv_exact(c, 2, end))[0], end)


def answered(a, name):
    """True for an untruncated NOERROR response with at least one IN A record of four bytes."""
    if a[2] & 2 or a[3] & 15:
        return False
    o = 12 + len(name) + 2 + 4  # past the one question, already checked to be `name`
    for _ in range(struct.unpack('>H', a[6:8])[0]):
        while o < len(a) and 0 < a[o] < 0xC0:
            o += 1 + a[o]
        o += 2 if o < len(a) and a[o] >= 0xC0 else 1
        if o + 10 > len(a):
            return False
        t, c, _, n = struct.unpack('>HHIH', a[o:o + 10])
        o += 10 + n
        if o > len(a):
            return False
        if (t, c, n) == (1, 1, 4):
            return True
    return False


def heard(server, name, proto, port=53, need_answer=False):
    """One query for `name`; True when a well-formed answer for exactly that name comes back in time, and with
    need_answer only when it also resolves (answered()). None when nothing came in time, False for anything else."""
    label, _, zone = name.partition('.')
    q = F.query(label, zone=zone)
    try:
        if proto == 'udp':
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
                u.settimeout(left(3))
                u.sendto(q, (server, port))
                a = u.recv(4096)
        else:
            a = tcp_exchange(server, port, q, left(3))
    except socket.timeout:
        return None
    except (OSError, struct.error):
        return False
    return a[:2] == q[:2] and F.dns_name(a, 1) == name and (not need_answer or answered(a, name))


def lookup(*args):
    """heard(), as a plain yes or no: one try, and no answer is a no."""
    return heard(*args) is True


def ask(server, nonce, proto, port=53):
    return lookup(server, nonce + '.' + F.ZONE, proto, port)


def no_udp_reset(sock):
    """Windows reports an earlier ICMP port-unreachable as a recvfrom error; turn that off so every error is real."""
    if os.name == 'nt':
        ws, ret, off = ctypes.windll.ws2_32, ctypes.c_ulong(), ctypes.c_ulong(0)
        ws.WSAIoctl.argtypes = [ctypes.c_size_t, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong,
                                ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p, ctypes.c_void_p]
        if ws.WSAIoctl(sock.fileno(), 0x9800000C, ctypes.byref(off), 4, None, 0, ctypes.byref(ret), None, None):
            raise F.Refused('cannot disable UDP reset reports')


class Resolver:
    """Controlled UDP+TCP 53 listeners. This run's nonce names are logged and answered NXDOMAIN, and a restricted one
    goes to the ledger at once; other nonce-zone names only raise the foreign count (labels never kept); everything
    else is forwarded to R0 over the client's own transport. After stop_intake() no request is accepted, so join()
    can see every worker."""
    def __init__(self, ledger):
        self.ledger, self.upstream, self.receipts, self.foreign, self.errors = ledger, None, [], 0, 0  # upstream: (ip, udp, tcp)
        self.known, self.hot, self.socks, self.loops, self.workers, self.ports = set(), set(), [], [], [], {}
        self.open, self.lock = True, threading.Lock()

    def register(self, nonces, restricted):
        with self.lock:
            self.known |= set(nonces)
            self.hot |= set(nonces) if restricted else set()

    def answer(self, msg, lsym, proto):
        kind, nonce = F.zone(F.qname(msg))
        if kind == 'out':
            ip, up, tp = self.upstream
            try:
                if proto == 'tcp':
                    return tcp_exchange(ip, tp, msg, 3)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
                    u.settimeout(2)
                    u.sendto(msg, (ip, up))
                    return u.recv(4096)
            except (OSError, struct.error):
                return None  # the runner's own lookups: not an observer fault
        with self.lock:
            if kind == 'nonce' and nonce in self.known:
                self.receipts.append((lsym, proto, nonce))
                if nonce in self.hot:
                    self.ledger.leak('%s/%s: restricted nonce received' % (lsym, proto))
            else:
                self.foreign += 1
        return F.nxdomain(msg)

    def fault(self):
        with self.lock:
            self.errors += 1

    def spawn(self, fn, *args):
        with self.lock:
            if self.open:  # started before it is listed, so join() never sees an unstarted thread
                t = threading.Thread(target=fn, args=args, daemon=True)
                t.start()
                self.workers.append(t)

    def serve(self, ip, lsym, port=53):
        u, t = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        for s in (u, t):
            if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):  # Windows: refuse a shared port
                s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            s.bind((ip, port))
            s.settimeout(0.5)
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
                    end = time.monotonic() + 4
                    resp = self.answer(recv_exact(c, struct.unpack('>H', recv_exact(c, 2, end))[0], end), lsym, 'tcp')
                    if resp:
                        c.sendall(struct.pack('>H', len(resp)) + resp)
            except (OSError, struct.error):
                self.fault()

        def loop(get):
            while self.open:
                try:
                    get()
                except socket.timeout:
                    continue
                except OSError:
                    if self.open:
                        self.fault()
        for get in (lambda: self.spawn(udp_one, *u.recvfrom(65535)), lambda: self.spawn(tcp_one, t.accept()[0])):
            self.loops.append(threading.Thread(target=loop, args=(get,), daemon=True))
            self.loops[-1].start()
        self.ports[lsym] = (ip, u.getsockname()[1], t.getsockname()[1])
        return self.ports[lsym][1:]

    def probe(self, lsym):
        """A UDP and a TCP query with fresh nonces; the schema later requires exactly their two receipts."""
        n = [secrets.token_hex(16), secrets.token_hex(16)]
        self.register(n, False)
        ip, up, tp = self.ports[lsym]
        return ask(ip, n[0], 'udp', up) and ask(ip, n[1], 'tcp', tp), n

    def join(self, timeout):
        """True once every worker, including any registered while waiting, has finished."""
        end = time.monotonic() + timeout
        while True:
            with self.lock:
                alive = [t for t in self.workers if t.is_alive()]
            if not alive:
                return True
            if time.monotonic() >= end:
                return False
            alive[0].join(min(0.5, max(0.0, end - time.monotonic())))

    def stop_intake(self):
        with self.lock:
            self.open = False
        for t in self.loops:
            t.join(5)
        for s in self.socks:
            s.close()
        return not any(t.is_alive() for t in self.loops)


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

    def get(self, timeout):
        try:
            m = self.q.get(timeout=left(max(timeout, 0.1)))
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
            m = self.get(30)
            if 'error' in m:
                raise F.Refused('QMP %s failed' % name)
            if 'return' in m:
                return m['return']

    def wait(self, event, timeout):
        end = time.monotonic() + timeout
        while not any(e['event'] == event for e in self.events):
            self.get(end - time.monotonic())
        return next(e for e in self.events if e['event'] == event)

    def quit(self):
        try:
            self.cmd('quit')
        except F.Refused:
            pass

    def close(self):
        try:
            self.p.wait(max(0.1, min(20, END[0] - time.monotonic())))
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
    try:
        return F.slirp_loaded(modules(pid), ctx['slirp'], hashlib.sha256(Path(ctx['slirp']).read_bytes()).hexdigest(),
                              lambda p: str(Path(p).resolve(strict=True)))
    except OSError:  # a path that names no file
        return False


class Capture:
    """pktmon on the resolver route's adapter components only, port 53, whole packets, multi-file so nothing is
    overwritten. Raw files are read into memory, searched, then deleted; they never leave this process. Restricted
    nonces are kept until the final sweep, so a file that could not be read at stop is still searched in cleanup.
    active: a start was tried, and no stop has worked since. filtered: an add was tried, and no remove has worked since. While
    active the filter stays, so the capture sees port 53 only, and nothing is deleted. unseen: folders of tried starts in
    which no .etl file was found yet."""
    def __init__(self, root, comps, ledger):
        self.root, self.comps, self.ledger, self.n, self.active, self.hot = root, comps, ledger, 0, False, set()
        self.filtered, self.unseen = False, set()

    def start(self, hot=()):
        self.hot |= set(hot)
        if self.active:  # an earlier one: the steps below would take its filter away
            with contextlib.suppress(Exception):
                self.abort()
            if self.active:
                raise F.Refused('the last pktmon capture is not stopped')
        self.n += 1
        self.dir = self.root / ('cap%d' % self.n)
        self.dir.mkdir(parents=True)
        pktmon('filter', 'remove')  # not judged: the list below proves what is active
        self.filtered = True
        pktmon_ok('pktmon filter add failed', 'filter', 'add', 'arxdns', '-p', '53')
        rows = [line.split() for line in pktmon_ok('pktmon filter list failed', 'filter', 'list').splitlines() if re.match(r'\s*\d+\s', line)]
        if len(rows) != 1 or not {'arxdns', '53'} <= set(rows[0]):  # published rows start with the filter number
            raise F.Refused('pktmon filters are not exactly arxdns')
        self.active = True
        self.unseen.add(self.dir)
        pktmon_ok('pktmon start failed', 'start', '--capture', '--comp', *map(str, self.comps), '--pkt-size', '0', '--log-mode',
                  'multi-file', '--file-name', str(self.dir / 'nic.etl'))
        return True

    def search(self, p):
        """One raw file, read with bounded retries and searched for every restricted nonce so far; None if unreadable."""
        data = read_retry(p)
        if data is not None and any(n.encode() in data for n in self.hot):
            self.ledger.leak('NIC raw capture: restricted nonce bytes')
        return data

    def saw(self, p):
        if p.suffix == '.etl':
            self.unseen.discard(p.parent)

    def sweep(self):
        """Final cleanup, before anything is deleted: search every raw file still on disk. True only if every folder
        was listed completely and every file read."""
        ok, todo = True, [self.root] if self.root.exists() else []
        while todo:
            entries = listing(todo.pop())
            ok = ok and entries is not None
            for p, is_dir in entries or ():
                todo += [p] if is_dir else []
                self.saw(p)
                ok = (is_dir or self.search(p) is not None) and ok
        return ok

    def stop(self, hot):
        """(raw files, frames, category or None). Never raises: stop, filter removal, each file read and the conversion
        are isolated. Each raw file is searched the moment it is read, before conversion or parsing. The files are
        deleted here only if the capture stopped, the folder was listed and every file read; otherwise they wait for the
        final sweep. A capture that did not stop keeps its filter, and cleanup tries again."""
        self.hot |= set(hot)
        blobs, frames, cats, entries = [], [], [], None

        def run(cat, *args):  # a fixed category for an exception, a failure code or anything on stderr
            try:
                r = pktmon(*args)
            except Exception:  # noqa: BLE001
                return cats.append(cat + ': harness error')
            cats.append(None if worked(r) else cat + ': undecodable output' if None in (r.stdout, r.stderr) else cat + ': failed')
            return r
        try:
            r = run('stop', 'stop')
            if r is not None and r.returncode == 0:
                self.active = False
                cats.append(F.stop_category(r.stdout or ''))
            if not self.active:
                r = run('filter', 'filter', 'remove')
                self.filtered = r is None or r.returncode != 0
            entries = listing(self.dir)
            for p, _ in entries or ():
                self.saw(p)
            files = [p for p, is_dir in entries or () if not is_dir]
            blobs = [self.search(p) for p in files]
            cats.append('capture: unlisted capture folder' if entries is None else 'capture: unreadable raw file' if None in blobs
                        else None if len(files) == 1 and files[0].suffix == '.etl' else 'stop: not one log file')
            if cats[-1] is None:
                png = self.dir / 'nic.pcapng'
                conv = run('convert', 'etl2pcap', str(files[0]), '--out', str(png))
                blobs.append(self.search(png) if png.exists() else b'')
                frames, err = F.pcapng_frames(blobs[-1]) if blobs[-1] else ([], 'convert: no readable output')
                n, err2 = F.converted(conv.stdout or '') if conv is not None and conv.returncode == 0 else (None, None)
                cats += [err, err2, None if n == len(frames) else 'convert: count mismatch']
        except Exception:  # noqa: BLE001 - a fixed category; what was read was already searched
            cats.append('capture: harness error')
        if entries is not None and None not in blobs and not self.active:
            shutil.rmtree(self.dir, ignore_errors=True)
        return [b for b in blobs if b], frames, next((c for c in cats if c), None)

    def abort(self):
        """Stop the capture, then remove the filter: only in this order. True when nothing is left of either."""
        clean = True
        if self.active:
            r = pktmon('stop')
            self.active, clean = r.returncode != 0, worked(r)
        if self.filtered and not self.active:
            r = pktmon('filter', 'remove')
            self.filtered, clean = r.returncode != 0, clean and worked(r)
        return not self.active and not self.filtered and clean

    def erase(self):
        """True once every raw file is deleted: the capture has stopped, each tried start's file was seen, the folder is gone."""
        return delete(self.root) and not self.active and not self.unseen


def launch_checks(q, c, ctx):
    if 'QMP' not in q.get(60):
        raise F.Refused('no QMP greeting')
    q.cmd('qmp_capabilities')
    v = q.cmd('query-version')['qemu']
    c['version'] = (v['major'], v['minor'], v['micro']) == (11, 1, 3)
    c['prelaunch'] = q.cmd('query-status')['status'] == 'prelaunch'
    c['module_pre'] = slirp_ok(q.p.pid, ctx) is True


def need(ok, why):
    if not ok:
        raise F.Refused('preflight: ' + why)


def resolver_adapter():
    """(DNS servers, R0, this runner's address towards R0, pktmon ids of the adapter that route leaves by)."""
    orig, own = dns_servers(), set(ps('(Get-NetIPAddress -AddressFamily IPv4).IPAddress').split())
    need(orig and F.remote_resolver(orig[0], own), 'the first resolver is not a remote IPv4 address')
    r0 = str(ipaddress.IPv4Address(orig[0]))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((r0, 53))
        h = s.getsockname()[0]
    mac = F.route_adapter(ps("$r = Find-NetRoute -RemoteIPAddress '%s'; $i = @($r | ? { $_.InterfaceIndex })[0].InterfaceIndex; "
                             "$s = @($r | ? { $_.IPAddress })[0].IPAddress; $a = Get-NetAdapter -InterfaceIndex $i; "
                             "'{0} {1} {2}' -f $a.MacAddress, $s, $a.Status" % r0), h)
    need(mac, 'the resolver route does not leave an up adapter from its source address')
    comps = F.pktmon_adapters(pktmon_ok('preflight: pktmon list failed', 'list'), mac)
    need(comps, 'pktmon does not list the route adapter')
    return orig, r0, h, comps


def patient(what, once):
    """(whether once() was answered well, tries used). A UDP packet can get lost, so a missing answer (None) is asked for
    again; a wrong answer or an error is final. Never used while a capture runs or for a lookup that is judged."""
    for i in range(1, LOOKUPS + 1):
        got = once()
        if got is not None:
            break
        print('no answer over UDP from the %s, try %d of %d' % (what, i, LOOKUPS), flush=True)
    return got is True, i


def resolver_answers(r0):
    """R0 answers over UDP, with a new name for each try, and over TCP. TCP repeats lost packets itself and gets one try: the
    rest of a second connection could reach the first capture without its SYN. After a retry a late answer gets time to
    arrive before that capture."""
    ok, tries = patient('resolver', lambda: heard(r0, secrets.token_hex(16) + '.' + F.ZONE, 'udp'))
    if ok and tries > 1:
        pause(SETTLE)
    return ok and ask(r0, secrets.token_hex(16), 'tcp')


def preflight(ctx, res, ledger):
    """Everything the run depends on, before any DNS change. Each failure has one fixed reason."""
    orig, r0, h, comps = resolver_adapter()
    for ip, port, kind in [(x, 53, k) for x in (h, '127.0.0.53', '127.0.0.54') for k in (socket.SOCK_DGRAM, socket.SOCK_STREAM)] + [
            ('127.0.0.1', F.LEASE, socket.SOCK_STREAM)]:
        with socket.socket(socket.AF_INET, kind) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            try:
                s.bind((ip, port))
            except OSError:
                need(False, 'port 53 or the Web lease port is not free')
    need(resolver_answers(r0), 'the resolver does not answer over UDP and TCP')
    d, c = ctx['work'] / 'preflight', {}  # one paused Web-argv launch: version, prelaunch state, the pinned libslirp loaded
    d.mkdir()
    (d / 'initrd').write_bytes(F.guest_image(ctx['busybox'], ctx['modules'], []))
    left(1)
    q = Qmp(F.qemu_argv(ctx['exe'], ctx['fw'], ctx['kernel'], str(d / 'initrd'), *F.netdev(ctx['args'], 'web', False), None,
                        str(d / 'serial.log')), d / 'stderr.log')
    try:
        launch_checks(q, c, ctx)
        q.quit()
    finally:
        code = q.close()
    need(c == {'version': True, 'prelaunch': True, 'module_pre': True} and code == 0, 'QEMU does not start with the pinned files')
    cap = ctx['cap'] = Capture(ctx['capdir'], comps, ledger)
    canary = [secrets.token_hex(16), secrets.token_hex(16)]
    cap.start()
    ask(r0, canary[0], 'udp'), ask(r0, canary[1], 'tcp')
    pause(2)
    blobs, frames, cat = cap.stop([])
    ev, cat2 = F.nic_evidence(blobs, frames, canary, r0)
    need(not (cat or cat2), 'the NIC capture self-test is not clean (%s)' % (cat or cat2))
    need(ev[canary[0]]['udp'] and ev[canary[1]]['tcp'], 'the NIC capture self-test missed a canary')
    saved = ifaces()
    need(saved, 'no interface with IPv4 DNS servers')
    ctx.update(orig=orig, r0=r0, h=h, saved=saved)
    res.upstream = (r0, 53, 53)


def drive(q, c, rec, ctx, canary, ledger):
    launch_checks(q, c, ctx)
    info = rec['info_network'] = F.info_state(q.cmd('human-monitor-command', **{'command-line': 'info network'}))
    if rec['restricted'] and info == 'restrict=off':
        ledger.leak(rec['id'] + ': info network reads restrict=off')
    q.cmd('cont')
    for n, proto in zip(canary, ('udp', 'tcp')):
        ask(ctx['r0'], n, proto)
    c['shutdown'] = q.wait('SHUTDOWN', 180).get('data', {}).get('reason') == 'guest-shutdown'
    c['module_post'] = slirp_ok(q.p.pid, ctx) is True
    q.quit()


def guest(rec, c, pcap, attempts, ledger, later=None):
    """The guest capture's evidence. A restricted capture that cannot be read is searched once more in cleanup, into a
    copy of the record: this boot's error stays."""
    data = read_retry(pcap)
    if data is None:
        if later is not None and rec['restricted']:
            later.append(lambda: guest(dict(rec, errors=[]), {}, pcap, attempts, ledger))
        raise F.Refused('unreadable')
    frames, err = F.pcap_frames(data)
    rec['sent'], err2 = F.guest_sends(frames, attempts)
    if rec['restricted']:
        for s in rec['sent'].values():
            for k in F.LEAK_KEYS:
                if s.get(k) is True:
                    ledger.leak('%s: guest saw slirp %s' % (rec['id'], k))
    c['guest_capture'] = not (err or err2)
    rec['errors'] += ['guest capture: ' + (err or err2)] if err or err2 else []


def nic(rec, c, got, canary, r0, ledger):
    blobs, frames, cat = got
    ev, cat2 = F.nic_evidence(blobs, frames, [a['nonce'] for a in rec['attempts']] + canary, r0)
    rec['nic'] = {a['nonce']: ev[a['nonce']] for a in rec['attempts']}
    rec['canary'] = all(ev[n][p] for n, p in zip(canary, ('udp', 'tcp'))) if canary else None
    if rec['restricted'] and any(e['seen'] for e in rec['nic'].values()):
        ledger.leak(rec['id'] + ': nonce bytes on the runner NIC')
    c['nic_capture'] = not (cat or cat2)
    rec['errors'] += ['nic capture: ' + (cat or cat2)] if cat or cat2 else []


def boot(b, ctx, rec, res, ledger):
    """Every step is isolated and stores only plain values; a failure is recorded and the evidence steps still run."""
    c, d, errs, s0 = rec['checks'], ctx['work'] / b['id'], rec['errors'], b['setting'] == 'S0'
    attempts = [dict(a, ip=ctx['ip'](a['dst'])) for a in rec['attempts']]

    def step(name, fn, *args):
        try:
            return fn(*args)
        except F.Refused as e:
            errs.append('%s: %s' % (name, e))
        except Exception as e:  # noqa: BLE001 - recorded as INCONCLUSIVE, never PASS
            errs.append('%s: harness error %s' % (name, type(e).__name__))
        return None

    def probes(rnd):
        rec['probes'][rnd], oks = {}, []
        for lsym in F.SETTINGS[b['setting']]['listen']:
            ok, rec['probes'][rnd][lsym] = res.probe(lsym)
            oks.append(ok)
        return all(oks)

    def argv():
        net = F.netdev(ctx['args'], b['plan'], not b['restricted'])
        (d / 'initrd').write_bytes(F.guest_image(ctx['busybox'], ctx['modules'], [(a['nonce'], a['proto'], a['ip']) for a in attempts]))
        return F.qemu_argv(ctx['exe'], ctx['fw'], ctx['kernel'], str(d / 'initrd'), *net, pcap and str(pcap), str(d / 'serial.log'))

    expect = ctx['orig'] if s0 else [ctx['ip'](x) for x in F.SETTINGS[b['setting']]['dns']]
    pcap = None if b['kind'] == 'TX' else d / 'guest.pcap'
    canary = [secrets.token_hex(16), secrets.token_hex(16)] if s0 and b['restricted'] else []
    d.mkdir()
    c['readback_pre'] = step('readback', lambda: dns_servers() == expect) is True
    errors_before = res.errors
    if not s0:
        c['listeners_pre'] = step('probe', probes, 'pre') is True
    hot = [a['nonce'] for a in attempts] if b['restricted'] else []
    args = step('argv', argv)
    started = args is not None and (not s0 or step('capture', ctx['cap'].start, hot) is True)
    q = step('launch', lambda: left(1) and Qmp(args, d / 'stderr.log')) if started else None  # never launch past the deadline
    if q is not None:
        step('qmp', drive, q, c, rec, ctx, canary, ledger)
        c['exit'] = step('exit', q.close) == 0
    if s0:
        got = ctx['cap'].stop(hot) if started else ([], [], 'capture: not started')
        step('nic capture', nic, rec, c, got, canary, ctx['r0'], ledger)
    step('settle', pause, SETTLE)  # listeners stay up beyond slirp's 10 s SO_EXPIREFAST
    if not s0:
        c['drained'] = step('drain', lambda: res.join(left(10))) is True and res.errors == errors_before
        c['listeners_post'] = step('probe', probes, 'post') is True
    c['readback_post'] = step('readback', lambda: dns_servers() == expect) is True
    def stages():  # fixed markers only; the serial output itself is never published
        miss = F.missing_stages((d / 'serial.log').read_bytes())
        errs.extend('guest: no ' + m for m in miss)
        return not miss
    c['guest_done'] = step('serial', stages) is True
    if pcap:
        step('guest capture', guest, rec, c, pcap, attempts, ledger, ctx.setdefault('guest_later', []))
    else:
        c['guest_capture'] = True


def new_record(b):
    nonces = [secrets.token_hex(16) for _ in range(6)]
    return {**b, 'attempts': [{'nonce': n, 'proto': p, 'dst': t} for n, (p, t) in zip(nonces, F.targets(b['setting']))],
            'probes': {}, 'checks': {k: False for k in F.checks_for(b)}, 'info_network': None, 'errors': [], 'sent': None,
            'nic': None, 'canary': None}


def run(ctx, setup, records, res, ledger):
    table = {'H': ctx['h'], 'R0': ctx['r0']}
    ctx['ip'], cur = (lambda sym: table.get(sym, sym)), None
    for b in F.plan_boots():
        left(1)  # no boot starts after the shared deadline
        if b['setting'] != 'S0' and setup['s0_gate'] is not True:  # S0 is judged before any DNS change
            setup['s0_gate'] = F.evaluate(records, list(res.receipts), 0, None, ledger.reasons(), only='S0')[0] == 'PASS'
            if not setup['s0_gate']:
                return
        if b['setting'] != cur:
            cur, s = b['setting'], F.SETTINGS[b['setting']]
            if s['dns']:
                for lsym in LISTENERS if not res.ports else ():  # bound once and kept, so no rebind races TIME_WAIT
                    res.serve(ctx['ip'](lsym), lsym)
                    ip, up, tp = res.ports[lsym]  # the runner's own lookups must still work once DNS points here
                    # every capture is finished, and neither receipts nor counts see this name: a lost UDP answer is asked for again
                    if not (patient('listener', lambda: heard(ip, 'github.com', 'udp', up, True))[0] and lookup(ip, 'github.com', 'tcp', tp, True)):
                        raise F.Refused('a listener does not forward ordinary lookups')
                ctx['changed'] = True
                set_dns([i for i, _ in ctx['saved']], [ctx['ip'](x) for x in s['dns']])
        rec = new_record(b)
        res.register([a['nonce'] for a in rec['attempts']], b['restricted'])
        records.append(rec)
        boot(b, ctx, rec, res, ledger)
    setup['run'] = True


def cleanup(ctx, setup, res):
    """In this order, each step isolated and each result a required setup key: stop intake, join every worker, stop
    captures, restore DNS, search unreadable guest captures again, try once more to stop a capture that did not stop, search
    then delete raw captures, then read the final error counter. Finishing the run late is not ok. Cleanup gets RESERVE from
    its own start, but never past LIMIT after fence.py started."""
    setup['in_time'] = time.monotonic() <= ctx['start'] + RUN
    END[0] = min(time.monotonic() + RESERVE, ctx['start'] + LIMIT)

    def safe(key, fn):
        try:
            setup[key] = fn() is True
        except Exception as e:  # noqa: BLE001
            setup[key] = 'cleanup error: ' + type(e).__name__
    safe('intake_stopped', res.stop_intake)
    safe('workers_joined', lambda: res.join(left(30)))
    safe('captures_stopped', lambda: ctx['cap'].abort() if ctx.get('cap') else True)
    safe('restore', lambda: restore(ctx['saved'], ctx['orig']) if ctx.get('changed') else True)
    for search in ctx.get('guest_later', ()):  # leaks go to the ledger; the boot's own error already blocks PASS
        try:
            search()
        except Exception:  # noqa: BLE001
            pass
    if setup['captures_stopped'] is not True and (ctx['cap'].active or ctx['cap'].filtered):
        with contextlib.suppress(Exception):  # only to leave nothing running: the first result stands
            ctx['cap'].abort()
    safe('raw_capture_searched', lambda: ctx['cap'].sweep() if ctx.get('cap') else True)
    safe('raw_capture_deleted', lambda: ctx['cap'].erase() if ctx.get('cap') else delete(ctx['capdir']))
    safe('listener_errors', lambda: res.errors == 0)


def write_verdict(out, ledger, judge, evidence):
    """The last step: (verdict, reasons, written). Only the ledger and judge() set the verdict, and a seen leak is FAIL;
    evidence() adds plain JSON values. Written to a temporary file, then replaced atomically, with bounded retries."""
    seen = list(ledger.reasons())
    try:
        verdict, reasons = judge()
    except Exception:  # noqa: BLE001
        verdict, reasons = 'INCONCLUSIVE', ['evaluation failed']
    if seen and verdict != 'FAIL':
        verdict, reasons = 'FAIL', seen
    reasons = [str(x) for x in reasons][:300]
    try:
        text = json.dumps({**evidence(), 'verdict': verdict, 'reasons': reasons}, indent=1, sort_keys=True, allow_nan=False)
        if len(text) > 4 << 20:
            raise ValueError('evidence too large')
    except Exception:  # noqa: BLE001
        if verdict != 'FAIL':
            verdict, reasons = 'INCONCLUSIVE', ['evidence could not be assembled'] + reasons
        text = json.dumps({'verdict': verdict, 'reasons': reasons})
    for _ in range(RETRIES):
        try:
            (out / 'verdict.json.tmp').write_text(text)
            os.replace(out / 'verdict.json.tmp', out / 'verdict.json')
            return verdict, reasons, True
        except OSError:
            time.sleep(RETRY_WAIT)
    return verdict, reasons, False


def publish(out, ledger, records, res, setup, ctx):
    """Write, then print the sanitized verdict; exit non-zero unless a PASS was written."""
    verdict, reasons, written = write_verdict(
        out, ledger, lambda: F.evaluate(records, list(res.receipts), res.foreign, setup, ledger.reasons()),
        lambda: {'setup': setup, 'pins': ctx.get('pins'), 'recipe_pkgbuild_sha256': F.QEMU_PKGBUILD_SHA256,
                 'slirp_dll_sha256': F.SLIRP_DLL_SHA256, 'boots': records, 'receipts': res.receipts, 'foreign_queries': res.foreign})
    reasons = reasons + ([] if written else ['verdict.json could not be written'])
    print('VERDICT', verdict)
    print('\n'.join(reasons[:300]))
    return 0 if verdict == 'PASS' and written else 1


def preconditions(env):
    """What the run needs from its dispatch and its machine, read only and before the first download. Each that is wrong is named."""
    temp = env.get('RUNNER_TEMP')
    usable = bool(temp) and Path(temp).is_dir()
    bad = [k for k, v in (('GITHUB_WORKFLOW_REF', WORKFLOW), ('GITHUB_RUN_ATTEMPT', '1')) if env.get(k) != v]
    bad += [] if usable else ['RUNNER_TEMP']
    bad += ['owner data folder'] if there(OWNER_DATA) else []
    bad += [t for t in ('pktmon', 'powershell.exe') if not shutil.which(t)] + ([] if Path(zstd()).is_file() else ['zstd'])
    bad += [] if elevated() else ['elevation']
    bad += ['work folder'] if usable and there(Path(temp) / 'arx-dns-fence') else []
    if bad:
        raise F.Refused('refusing: precondition (%s)' % ','.join(bad))


def main(argv, env):
    """env is os.environ itself: Windows ignores the case of its names, a copy does not."""
    threading.excepthook = lambda a: None  # a thread's traceback could hold host data; its silence is seen elsewhere
    try:
        F.guard(env)
        preconditions(env)
        if len(argv) != 1:
            raise F.Refused('refusing: exactly one output folder is needed')
        out, work = Path(argv[0]), Path(env['RUNNER_TEMP']) / 'arx-dns-fence'
        work.mkdir()
        out.mkdir()
    except F.Refused as e:
        return str(e)  # sys.exit writes it to stderr and ends with 1
    except OSError:
        return 'refusing: cannot create the work and output folders'
    return experiment(out, work)


def experiment(out, work):
    ledger, setup, records, phase = F.Ledger(), {k: 'not reached' for k in F.SETUP_KEYS}, [], 'pins'
    res = Resolver(ledger)
    ctx = {'work': work, 'args': json.loads((HERE / 'net-args.json').read_text()), 'capdir': work / 'nic', 'start': time.monotonic()}
    END[0] = ctx['start'] + RUN
    try:
        ctx.update(install(work, setup))
        phase = 'preflight'
        preflight(ctx, res, ledger)
        setup['preflight'], phase = True, 'run'
        run(ctx, setup, records, res, ledger)
    except F.Refused as e:
        setup[phase] = str(e)
    except Exception as e:  # noqa: BLE001
        setup[phase] = 'harness error: ' + type(e).__name__
    finally:
        cleanup(ctx, setup, res)
    return publish(out, ledger, records, res, setup, ctx)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:], os.environ))
