"""Does this hosted runner's own DNS server still answer over TCP once the client has closed its sending side? (see README.md)

In the experiment's guest, `nc` closes that side right after the query. This asks the server the same way, with plain
sockets: no QEMU, no capture, no DNS change, and no name of the experiment. The result is only printed and never fails the job.
Only fixed strings and numbers are printed."""
import errno, os, socket, struct, sys, threading, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import fence  # noqa: E402
import fencelib as F  # noqa: E402
import filter_readback as R  # noqa: E402

PORT, LIMIT, TRIES, PAUSE = 53, 3, 10, 0.01  # seconds for a whole try; the pause is about the guest's own, 6 to 8 ms
VARIANTS = {'A': 'sending side stays open', 'B': 'closed right after the query', 'C': 'closed %d ms after the query' % (PAUSE * 1000)}
GONE = {errno.ENOTCONN, 10057}  # closing a side of a connection that was already reset; the number is Windows'
# Public names of domain registries, one for each try: a name asked for twice would be answered faster the second time.
NAMES = ['nic.' + tld for tld in 'at be br ch cl co cr cz de dk es eu fi fr gr hu io is it jp kr lu lv mx nl pl pt se si sk'.split()]
MOSTLY = 8  # of 10


def attempt(server, name, variant):
    """(how the try ended, seconds). Any complete DNS answer to this very question counts, also "no such name"."""
    start = time.perf_counter()  # monotonic() moves in steps of 16 ms on the runner
    label, _, zone = name.partition('.')
    q, data, connected = F.query(label, zone=zone), b'', False

    def rest():
        t = start + LIMIT - time.perf_counter()
        if t <= 0:
            raise socket.timeout
        return t
    try:
        with socket.create_connection((server, PORT), LIMIT) as c:
            connected = True
            c.sendall(struct.pack('>H', len(q)) + q)
            if variant == 'C':
                time.sleep(PAUSE)
            if variant != 'A':
                c.shutdown(socket.SHUT_WR)
            while len(data) < 2 or len(data) < 2 + struct.unpack('>H', data[:2])[0]:
                c.settimeout(rest())
                more = c.recv(4096)
                if not more:
                    how = 'closed'
                    break
                data += more
            else:
                a = data[2:]
                how = 'answer' if a[:2] == q[:2] and F.dns_name(a, 1) == name else 'another answer'
    except socket.timeout:
        how = 'timeout'
    except ConnectionError:
        how = 'reset'
    except OSError as e:
        how = 'reset' if e.errno in GONE else 'error'
    if not connected:
        how = 'no connection (%s)' % how
    elif data and 'answer' not in how:
        how += ' after part of an answer'
    return how, time.perf_counter() - start


def judged(answers):
    """The rule that was fixed before the first run."""
    a, b = answers['A'], answers['B']
    if a >= MOSTLY and b <= TRIES - MOSTLY:
        return 'CONFIRMED: this DNS server mostly answers while the sending side is open, and mostly not once it is closed'
    return 'NOT CONFIRMED: that needs at least %d answers of %d for A and at most %d for B' % (MOSTLY, TRIES, TRIES - MOSTLY)


def check():
    server, results = fence.dns_servers()[0], {v: [] for v in VARIANTS}
    print('DNS over TCP to this runner\'s own server, %d tries each, at most %d s for a try' % (TRIES, LIMIT))
    names = iter(NAMES)
    for i in range(TRIES):
        for v in VARIANTS:
            how, secs = attempt(server, next(names), v)
            results[v].append((how, secs))
            print('  %s try %2d  %-10s %7.1f ms' % (v, i + 1, how, secs * 1000), flush=True)
    for v, text in VARIANTS.items():
        ends = [how for how, _ in results[v]]
        times = sorted(secs * 1000 for how, secs in results[v] if how == 'answer')
        print('%s, %s: %s%s' % (v, text, ', '.join('%d %s' % (ends.count(e), e) for e in sorted(set(ends))),
                                '; answers after %.1f to %.1f ms' % (times[0], times[-1]) if times else ''))
    print('RESULT ' + judged({v: sum(how == 'answer' for how, _ in r) for v, r in results.items()}))


def main(env):
    """0 whatever the server does. 2: refused, and nothing was sent."""
    threading.excepthook = lambda a: None
    try:
        R.guard(env)
    except Exception as e:  # noqa: BLE001
        print(str(e) if isinstance(e, F.Refused) else 'error ' + type(e).__name__)
        return 2
    try:
        check()
    except Exception as e:  # noqa: BLE001 - fixed messages or the type name only
        print('RESULT none: ' + (str(e) if isinstance(e, F.Refused) else 'error ' + type(e).__name__))
    return 0


if __name__ == '__main__':
    sys.exit(main(os.environ))
