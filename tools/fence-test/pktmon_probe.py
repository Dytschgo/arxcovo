"""Trial run of the pktmon steps of the DNS fence harness on a disposable GitHub-hosted runner (see README.md).

Answers one question: does fence.py read the real tool's output? It starts no QEMU, changes no DNS or network setting
and says nothing about the DNS rule. The steps and parsers are fence.py's and fencelib.py's own: a recorder stands in
for fence.pktmon, passes every call to the real one and keeps the result.
Only fixed strings, counts, exit codes and mask()ed text are printed, in the log and the job summary."""
import contextlib, ctypes, os, re, shutil, struct, sys, threading, time
from collections import ChainMap, Counter
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import fence  # noqa: E402
import fencelib as F  # noqa: E402

LABEL, ZONE = 'example', 'com'  # example.com is reserved for documentation (RFC 2606)
RUN, RESERVE = 4 * 60, 3 * 60  # seconds for the trial, then for its cleanup; the workflow step ends after 8 minutes
WORKFLOW = 'Dytschgo/arxcovo/.github/workflows/pktmon-probe.yml@refs/heads/main'
MAX_LINES, MAX_CHUNKS = 40, 40
OWNER_DATA = r'D:\ArxcovoData'  # only the owner's own machine has it
NOTHING, CONFIRMED = 'nothing was started', 'the trial confirmed its cleanup'
LEFT = 'a trial has begun; this step did not clean up after it'

# Words mask() may print: pktmon's own messages and ordinary error text. Words that adapters are named with (network,
# adapter, ethernet, virtual, vendors) are left out on purpose; the headings that need them are whole lines below.
WORDS = frozenset('''
a access active add added address administrator all allocated already an and any are argument as at be been before buffer
buffers bytes can cannot capture captured circular collected collection command commands communicate component components convert
converted could count counter counters create created data deleted denied destination determine did directory direction
display does driver drop dropped drops due during enable enabled end error errors etl etl2pcap etw event events exist exists
expected failed failure file files filter filters find flags flow flushing for format formatted formatting found free from full
function general has have help id if in inclusive info information initialize input installed invalid ip is it kb keyword keywords
level list loaded log logged logger logging logs long lost mac manifest-based manifest match max maximum mb measurement memory merging
message metadata min mode modified monitor monitored more must name no none not number of on one only open operation option or out
output overwritten packet packets parameter parameters path pcapng permission pktmon port privileges process processed processing
protocol provider providers read real-time multi-file reason received removed remove report requires reset resource resources
running service session set size skipped some specified start started state status stop stopped success successfully supported
system tcp the this time to too total trace tracelogging truncated type udp unable unexpected unknown unload unloaded unsupported
usage use used valid value version warning was were while with without wmi wpp write written you
zero nothing specify given same but both between flag length negative provided present arguments modifies support duplicate build console
arxdns
'''.split())
LINES = frozenset(('Network Adapters:', 'Network adapters', 'No Network Adapters present', 'Id MAC Address Name', 'No packet filters specified.'))
FILES = {'.etl': '<file.etl>', '.pcapng': '<file.pcapng>'}
MAC = re.compile(r'[0-9A-Fa-f]{2}(?:[-:][0-9A-Fa-f]{2}){5}')
IPV4 = re.compile(r'\d{1,3}(?:\.\d{1,3}){3}(?:[:/]\d+)?')
IPV6 = re.compile(r'(?=(?:[^:]*:){2})[0-9A-Fa-f:.]+(?:%\w+)?(?:/\d+)?')
CHUNK = re.compile(r'''([("'\[*]*)(.*?)([)\]"'.,:;!*]*)''', re.S)
ADDRESSES = ('<mac>', '<ipv4>', '<ipv6>')


def core(s):
    """One chunk without its outer punctuation: itself when allowlisted, else only its shape."""
    if MAC.fullmatch(s):
        return '<mac>'
    if IPV4.fullmatch(s):
        return '<ipv4>'
    if IPV6.fullmatch(s):
        return '<ipv6>'
    if s.isascii() and s.lower() in WORDS or s in ('', '0', '53', '#', '='):  # 0: "0 events lost"; 53: this run's own filter
        return s
    if re.fullmatch('-+', s):
        return '--'
    if re.fullmatch('[0-9]+', s):
        return '<n>'
    if re.fullmatch('0[xX][0-9A-Fa-f]+', s):
        return '<hex>'
    if s[s.rfind('.'):].lower() in FILES and '.' in s:
        return FILES[s[s.rfind('.'):].lower()]
    if len(re.findall('[:=]', s)) == 1:  # key:value without a space
        k, sep, v = re.split('([:=])', s)
        return core(k) + sep + core(v)
    return '<word>'


def mask_line(line):
    if ' '.join(line.split()) in LINES:
        return ' '.join(line.split())
    out, gaps = [], re.findall(r'\s+', line.strip())
    for i, chunk in enumerate(line.split()[:MAX_CHUNKS]):
        pre, s, post = CHUNK.fullmatch(chunk).groups()
        colons = post[:len(post) - len(post.lstrip(':'))]
        if IPV6.fullmatch(s + colons):  # an address may end in '::'
            s, post = s + colons, post[len(colons):]
        m = core(s)
        if m == '<word>' and out and out[-1][1] == '<word>':
            continue  # how many words a name has stays hidden
        gap = '' if not out else '<tab>' if '\t' in gaps[i - 1] else ' ' * min(2, len(gaps[i - 1]))
        out.append((gap, m, pre, post))
    if any(a in m for _, m, _, _ in out for a in ADDRESSES):  # an adapter or packet row: shapes only, no words at all
        row = [(g, ' '.join(re.findall('<[^>]+>', m)) or '<word>', '', '') for g, m, _, _ in out]
        out = [x for i, x in enumerate(row) if not (i and x[1] == row[i - 1][1] == '<word>')]
    return ''.join(g + pre + m + post for g, m, pre, post in out)


def mask(text):
    """Untrusted tool output as an allowlist sees it: known words, this run's constants and shapes. At most MAX_LINES."""
    lines = [line for line in str(text or '').splitlines() if line.strip()]
    return [mask_line(line) for line in lines[:MAX_LINES]] + (['(more lines not shown)'] if len(lines) > MAX_LINES else [])


BLOCKS = {0x0A0D0D0A: 'section', 1: 'interface', 2: 'old packet', 3: 'simple packet', 4: 'names', 5: 'statistics', 6: 'packet',
          9: 'journal', 10: 'secrets', 0x0BAD: 'custom', 0x40000BAD: 'custom'}
LINKS = {0: 'null', 1: 'ethernet', 101: 'raw ip', 105: 'wifi', 113: 'linux cooked', 127: 'radiotap'}


def pcapng_shape(b):
    """The block sequence of a refused pcapng file, in fixed names only: 'section, interface ethernet, packet x3'."""
    runs, o = [], 0
    while o < len(b):
        typ, size = struct.unpack_from('<II', b, o) if o + 12 <= len(b) else (None, 0)
        name = BLOCKS.get(typ, 'unknown block') if typ is not None else 'cut block'
        ok = typ is not None and size >= 12 and size % 4 == 0 and o + size <= len(b) and struct.unpack_from('<I', b, o + size - 4)[0] == size
        body = b[o + 8:o + size - 4] if ok else b''
        if typ == 1 and len(body) >= 8:
            name += ' ' + LINKS.get(struct.unpack_from('<H', body)[0], 'other link type')
        elif typ == 6 and len(body) >= 20:
            cap, orig = struct.unpack_from('<II', body, 12)
            name += ' cut short' if cap != orig else ' empty' if cap == 0 else ''
        elif typ == 0x0A0D0D0A and body[:8] != b'\x4d\x3c\x2b\x1a\x01\x00\x00\x00':
            name += ' with another version or byte order'
        name += '' if ok or typ is None else ' with a bad length'
        if runs and runs[-1][0] == name:
            runs[-1][1] += 1
        else:
            runs.append([name, 1])
        if not ok or len(runs) > MAX_CHUNKS:
            break
        o += size
    return ', '.join(n + (' x%d' % k if k > 1 else '') for n, k in runs) or 'empty file'


def there(p):
    """Whether p exists; an answer Windows refuses to give counts as yes."""
    try:
        os.stat(p)
    except FileNotFoundError:
        return False
    except OSError:
        pass
    return True


def done(work):
    return work.with_name(work.name + '.done')


def guard(env):
    """fencelib's guard with this workflow's own marker and SHA, plus its own workflow file and first attempt. The names
    differ from the experiment's on purpose: fencelib.guard refuses this job's environment as it stands.
    env is os.environ itself, never a copy: Windows ignores the case of names (ImageOS), and a plain dict does not."""
    marker = 'reviewed-dispatch-v1' if env.get('ARXCOVO_PKTMON_PROBE') == 'reviewed-probe-v1' else ''
    try:
        F.guard(ChainMap({'ARXCOVO_DNS_FENCE': marker, 'REVIEWED_SHA': env.get('PKTMON_PROBE_SHA', '')}, env))
    except F.Refused as e:  # a fixed text; name this workflow's own two variables
        raise F.Refused(str(e).replace('ARXCOVO_DNS_FENCE', 'ARXCOVO_PKTMON_PROBE').replace('REVIEWED_SHA', 'PKTMON_PROBE_SHA')) from None
    bad = [k for k in ('ARXCOVO_DNS_FENCE', 'REVIEWED_SHA') if k in env]
    bad += [k for k, v in (('GITHUB_WORKFLOW_REF', WORKFLOW), ('GITHUB_RUN_ATTEMPT', '1')) if env.get(k) != v]
    if bad:
        raise F.Refused('refusing: not the first attempt of the pktmon trial workflow (%s)' % ','.join(bad))


def elevated():
    return os.name == 'nt' and bool(ctypes.windll.shell32.IsUserAnAdmin())


def preconditions(env, mode):
    """What this process needs from the machine, read only. The cleanup step needs only the first two: a missing tool must
    not keep it from trying."""
    temp = env.get('RUNNER_TEMP')
    bad = [] if temp and Path(temp).is_dir() else ['RUNNER_TEMP']
    bad += ['owner data folder'] if Path(OWNER_DATA).exists() else []
    if mode != 'leftovers':
        bad += [t for t in ('pktmon', 'powershell.exe') if not shutil.which(t)] + ([] if elevated() else ['elevation'])
        work = work_folder(env)
        bad += ['trial folder'] if work and (there(work) or there(done(work))) else []
    if bad:
        raise F.Refused('refusing: precondition (%s)' % ','.join(bad))


def work_folder(env):
    return Path(env['RUNNER_TEMP']) / 'arx-pktmon-probe' if env.get('RUNNER_TEMP') else None


@contextlib.contextmanager
def swapped(module, **names):
    old = {k: getattr(module, k) for k in names}
    try:
        for k, v in names.items():
            setattr(module, k, v)
        yield
    finally:
        for k, v in old.items():
            setattr(module, k, v)


HEADINGS = frozenset('packet filters # name protocol port ports mac ip address vlan id ethertype dscp encapsulation vxlan'.split())


def only_ours(text):
    """Proof, in a layout the harness does not know, that `filter list` shows this run's filter on port 53 and nothing
    else: one row of an optional number 1, arxdns and 53; every other line only headings. Anything else is no proof."""
    rows = []
    for line in (text or '').splitlines():
        words = [w for w in (w.strip('.:,;()[]').lower() for w in line.split()) if w.strip('-')]
        if not set(words) <= HEADINGS:
            rows.append([w for w in words if w != '#'])
    return len(rows) == 1 and rows[0] in (['arxdns', '53'], ['1', 'arxdns', '53'], ['#1', 'arxdns', '53'])


class Recorder:
    """Stands in for fence.pktmon: every call reaches the real tool and is kept, and so is what is proven about its state.
    A step that may change something counts as done from the moment it is tried, whatever it returns. Only proof undoes that:
      running  True once a start is tried; False only after a later stop with exit 0
      filter   'present' once an add is tried; 'removed' after a remove with exit 0; 'none' only when a list with exit 0
               then shows no arxdns
      raw      per tried start, its folder and whether an .etl file was seen in it; one never seen is somewhere else
    `instead` answers the harness for a step it already refused, so one surprise does not hide the next; the real result is
    what is kept and reported. It is used only while usable() holds for the real result."""
    def __init__(self, real):
        self.real, self.calls, self.instead = real, [], {}
        self.running, self.filter, self.raw = False, 'none', {}

    def __call__(self, *args):
        step = ' '.join(args[:2] if args[0] == 'filter' else args[:1])
        call = SimpleNamespace(step=step, result=None, error=None, replaced=False)
        self.calls.append(call)
        if step == 'start':
            self.running = True
            self.raw[Path(args[args.index('--file-name') + 1]).parent] = False
        elif step == 'filter add':
            self.filter = 'present'
        try:
            call.result = r = self.real(*args)
        except BaseException as e:
            call.error = str(e) if isinstance(e, F.Refused) else type(e).__name__
            raise
        finally:
            if step == 'stop':
                self.look()  # before the harness deletes the folder
        if r.returncode == 0:
            if step == 'stop':
                self.running = False
            elif step == 'filter remove' and self.filter == 'present':
                self.filter = 'removed'
            elif step == 'filter list' and self.filter == 'removed' and isinstance(r.stdout, str) and 'arxdns' not in r.stdout:
                self.filter = 'none'
        call.replaced = step in self.instead and self.usable(step, r)
        return self.instead[step] if call.replaced else r

    def look(self):
        for d, seen in self.raw.items():
            with contextlib.suppress(OSError):
                self.raw[d] = seen or any(d.rglob('*.etl'))

    @staticmethod
    def usable(step, r):
        """Whether the trial may go on past this result: the command worked and, for the list, the filter is proven."""
        return r.returncode == 0 and (step != 'filter list' or only_ours(r.stdout))


CLEAN = SimpleNamespace(returncode=0, stdout='', stderr='')
STAND_IN = {'filter add': CLEAN, 'filter list': SimpleNamespace(returncode=0, stdout='1 arxdns 53\n', stderr=''), 'start': CLEAN}


def clean_result(r):
    """fence.pktmon_ok's own judgement of a result that is already there."""
    with swapped(fence, pktmon=lambda *a: r):
        try:
            fence.pktmon_ok('')
        except Exception:  # noqa: BLE001 - Refused, or output that Python could not decode and returned as None
            return False
    return True


class Trial:
    def __init__(self, work, out):
        self.work, self.out, self.rec = work, out, Recorder(fence.pktmon)
        self.cap, self.refusals, self.shown = None, 0, 0

    def say(self, line, *masked):
        self.out.append(line)
        print(line, flush=True)
        for m in masked:
            self.out.append('      | ' + m)
            print('      | ' + m, flush=True)

    def judge(self, name, refused, detail='', masked=()):
        """One parser line. `refused`: a fixed harness category or None; masked text appears only with a refusal."""
        self.refusals += refused is not None
        self.say('  %-26s %s%s' % (name, 'ACCEPTED' if refused is None else 'REFUSED (%s)' % refused, detail and '; ' + detail),
                 *(masked if refused is not None else ()))

    def tell(self, refused=None, judged=True, setup=False):
        """Report the pktmon calls made since the last tell(). refused: why the harness itself refused the last one."""
        for i in range(self.shown, len(self.rec.calls)):
            c, why = self.rec.calls[i], refused if i == len(self.rec.calls) - 1 else None
            self.shown = i + 1
            if c.result is None:
                self.refusals += judged
                self.say('pktmon %-19s no result (%s)' % (c.step, c.error))
                continue
            ok = c.replaced or clean_result(c.result)
            free = not judged or setup and c.step == 'filter remove'  # Capture.start() ignores that first result
            why = why or (None if ok or free else 'exit code or stderr')
            self.refusals += why is not None
            word = ('not judged by the harness' if free else 'REFUSED (%s)' % why if why else 'refused before, replaced by a clean result' if c.replaced
                    else 'ACCEPTED' + (', text judged below' if c.step in ('list', 'stop', 'etl2pcap') else ''))
            stdout, stderr = c.result.stdout, c.result.stderr  # None: Python could not decode it
            text = [] if ok and why is None else ['stdout: ' + m for m in mask(stdout)] + ['stderr: ' + m for m in mask(stderr)]
            self.say('pktmon %-19s exit %d; stderr %s; stdout %d lines; %s' % (
                c.step, int(c.result.returncode), 'undecodable' if stderr is None else 'not empty' if stderr.strip() else 'empty',
                len([x for x in (stdout or '').splitlines() if x.strip()]), word + ('; stdout undecodable' if stdout is None else '')), *text)

    def begin(self):
        """fence.Capture.start(), tried again past a step the harness refused, unless Recorder.usable() says pktmon's own
        result was no good or the step was already replaced."""
        while True:
            try:
                self.cap.start()
                self.tell(setup=True)
                return True
            except F.Refused as e:
                self.tell(str(e), setup=True)
            c = self.rec.calls[-1]
            if c.result is None or c.step in self.rec.instead or c.step not in STAND_IN or not self.rec.usable(c.step, c.result):
                self.say('the trial cannot go on past this step')
                return False
            self.say('trying the steps again; the harness is now shown a clean result for: ' + c.step)
            self.rec.instead[c.step] = STAND_IN[c.step]
            if self.rec.running:  # the refused start may have started
                self.cap.abort()
                self.tell(judged=False)
                if self.rec.running:
                    self.say('the trial cannot go on: the capture is not proven stopped')
                    return False

    def one_file(self, d):
        """fence.listing for Capture.stop(): the harness converts only a lone .etl file, so of several it gets the largest."""
        self.tell()
        entries = self.listing(d)
        if entries is None:
            self.judge('capture folder', 'capture: unlisted capture folder')
            return None
        files = [p for p, is_dir in entries if not is_dir]
        etls = [p for p in files if p.suffix == '.etl']
        lone = len(files) == 1 and bool(etls)
        self.judge('capture folder', None if lone else 'stop: not one log file', '%d .etl files, %d others' % (len(etls), len(files) - len(etls)))
        if lone or not etls:
            return entries
        self.say('  the largest .etl file alone is converted')
        return [(max(etls, key=lambda p: p.stat().st_size), False)]

    def run(self):
        self.say('pktmon trial: how the DNS fence harness reads the real tool. It says nothing about the DNS rule.')
        try:
            _, r0, _, comps = fence.resolver_adapter()
        except F.Refused as e:
            self.tell()
            last = self.rec.calls[-1].result if self.rec.calls else None
            return self.judge('resolver adapter', str(e), '', mask(last.stdout) if last and clean_result(last) else ())
        self.tell()
        self.judge('resolver adapter', None, '%d pktmon components' % len(comps))
        self.cap = fence.Capture(self.work / 'nic', comps, F.Ledger())
        if not self.begin():
            return
        for proto in ('udp', 'tcp'):
            answered = fence.lookup(r0, LABEL + '.' + ZONE, proto)
            self.judge('lookup over ' + proto, None if answered else 'no valid answer')
        fence.pause(2)  # as the harness's own capture self-test
        self.listing = fence.listing
        with swapped(fence, listing=self.one_file):
            blobs, frames, cat = self.cap.stop([])
        self.tell()
        self.parsers(blobs, frames, cat, r0)

    def parsers(self, blobs, frames, cat, r0):
        done = {c.step: c.result for c in self.rec.calls if c.result is not None}
        if 'stop' in done:
            self.judge('stop text', F.stop_category(done['stop'].stdout), '', mask(done['stop'].stdout))
        if 'etl2pcap' in done:
            n, why = F.converted(done['etl2pcap'].stdout)
            self.judge('etl2pcap text', why, '' if n is None else '%d packets' % n, mask(done['etl2pcap'].stdout))
            png = blobs[-1] if len(blobs) > 1 else b''
            self.judge('pcapng blocks', F.pcapng_frames(png)[1] if png else 'convert: no readable output', '%d frames' % len(frames),
                       ['blocks: ' + pcapng_shape(png)])
        pk, why = F.packets(frames)
        each = Counter(F.packets([f])[1] or 'accepted' for f in frames)
        self.judge('frames', why, ', '.join('%d %s' % (k, w) for w, k in sorted(each.items())))
        streams, why = F.tcp_streams(pk)
        kinds = Counter()
        for key, data in streams.items():
            alone = F.tcp_streams([p for p in pk if p[0] == 6 and (p[1], p[3], p[2], p[4]) == key])[1]
            kinds['%s %s' % ('own' if LABEL.encode() in data else 'other', alone or 'accepted')] += 1
        self.judge('tcp streams', why, ', '.join('%d %s' % (k, w) for w, k in sorted(kinds.items())))
        with swapped(F, ZONE=ZONE):
            ev = F.nic_evidence(blobs, frames, [LABEL], r0)[0][LABEL]
        self.judge('own lookups in the capture', None if all(ev.values()) else 'capture self-test missed a lookup',
                   ', '.join('%s %s' % ({'seen': 'raw bytes'}.get(k, k + ' query'), 'found' if v else 'missing') for k, v in ev.items()))
        self.judge('Capture.stop() as a whole', cat)

    def cleanup(self):
        """Stop the capture, remove the filter, delete the raw files; each isolated. True only when the recorder has proof of
        all three. The outer folder is the marker that arms the next workflow step, so it goes
        last and only on that proof."""
        fence.END[0] = time.monotonic() + RESERVE
        rec, raw = self.rec, self.work / 'nic'
        for _ in range(2):
            if rec.running:
                with contextlib.suppress(Exception):
                    self.cap.abort()
        for _ in range(2):
            if rec.filter == 'present':
                with contextlib.suppress(Exception):
                    fence.pktmon('filter', 'remove')
            if rec.filter == 'removed':
                with contextlib.suppress(Exception):
                    fence.pktmon('filter', 'list')
                if rec.filter == 'removed':  # still listed, or no answer: remove it again
                    rec.filter = 'present'
        rec.look()
        self.delete(raw)
        ok = {'capture stopped': not rec.running, 'filter removed': rec.filter == 'none',
              'raw files deleted': not rec.running and all(rec.raw.values()) and not there(raw)}
        if all(ok.values()):
            ok['raw files deleted'] = self.disarm()
        self.say('cleanup')
        self.tell(judged=False)
        for name, good in ok.items():
            tried = rec.raw or name == 'filter removed' and any(c.step == 'filter add' for c in rec.calls)
            self.say('  %-26s %s' % (name, 'NOT CONFIRMED' if not good else 'yes, checked' if tried else 'nothing to do'))
        return all(ok.values())

    @staticmethod
    def delete(folder):
        for _ in range(fence.RETRIES):
            shutil.rmtree(folder, ignore_errors=True)
            if not there(folder):
                break
            time.sleep(fence.RETRY_WAIT)

    def disarm(self):
        """Turn the marker folder, empty by now, into the record of a confirmed cleanup: one rename, so there is always
        exactly one of the two once a trial has begun, and neither only if none did."""
        for _ in range(fence.RETRIES):
            with contextlib.suppress(OSError):
                os.rename(self.work, done(self.work))
                return True
            time.sleep(fence.RETRY_WAIT)
        return False


def trial(work, out):
    """0 only when the harness accepted every step and the cleanup is confirmed."""
    work.mkdir()  # a folder that is already there is not ours to clear: the next workflow step stays armed
    t, finished, clean = Trial(work, out), False, False
    fence.END[0] = time.monotonic() + RUN
    with swapped(fence, pktmon=t.rec):
        try:
            t.run()
            finished = True
        except Exception as e:  # noqa: BLE001 - fixed messages or the type name only: a traceback could hold host data
            t.tell(judged=False)
            t.say('the trial stopped early: ' + (str(e) if isinstance(e, F.Refused) else 'error ' + type(e).__name__))
        finally:
            try:
                clean = t.cleanup()
            except Exception as e:  # noqa: BLE001
                t.say('cleanup error ' + type(e).__name__)
    good = finished and clean and t.refusals == 0
    t.say('RESULT ' + ('the harness reads every pktmon step' if good else
                       '%d refused; trial %s; cleanup %s' % (t.refusals, 'finished' if finished else 'stopped early', 'confirmed' if clean else 'NOT CONFIRMED')))
    return 0 if good else 1


def leftovers(work, out):
    """The always() step. The folder is there exactly when the trial was killed or lacked proof of its cleanup; then nothing
    is taken as known: a capture runs, the filter is present and the raw files are unseen until shown otherwise."""
    t = Trial(work, out)
    if not there(work):
        confirmed = there(done(work))
        t.say('nothing left behind: ' + CONFIRMED if confirmed else NOTHING + ': there is no trial folder')
        return 0 if confirmed else 2
    t.cap = fence.Capture(work / 'nic', [], F.Ledger())
    t.cap.active = t.rec.running = True
    t.rec.filter, t.rec.raw = 'present', {work / 'nic': False}
    with swapped(fence, pktmon=t.rec):
        return 0 if t.cleanup() else 1


def main(argv, env):
    """Exit code 0: accepted and confirmed. 1: something was refused or is unconfirmed. 2: nothing was started.
    Mode `guard` runs every check of `trial` and stops there."""
    threading.excepthook = lambda a: None  # e.g. undecodable output inside subprocess: never a traceback in the log
    out, mode = [], argv[0] if len(argv) == 1 else None
    try:
        guard(env)
        if mode not in ('guard', 'trial', 'leftovers'):
            raise F.Refused('refusing: unknown mode')
        preconditions(env, mode)
        if mode == 'guard':
            print('every guard and precondition passed; ' + NOTHING)
            return 0
        code = (trial if mode == 'trial' else leftovers)(work_folder(env), out)
    except BaseException as e:  # noqa: BLE001 - a cancelled run too: the cleanup has already run
        print(str(e) if isinstance(e, F.Refused) else 'error ' + type(e).__name__)
        work = work_folder(env)  # only looked at: a refused step touches nothing
        left, confirmed = work is not None and there(work), work is not None and there(done(work))
        print(LEFT if left else CONFIRMED if confirmed else NOTHING)
        code = 1 if left or confirmed else 2
    if out and env.get('GITHUB_STEP_SUMMARY'):
        with contextlib.suppress(OSError), open(env['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as f:
            f.write('```text\n' + '\n'.join(out) + '\n```\n')
    return code


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:], os.environ))
