"""Read-only facts about the hosted windows-2022 runner that the DNS fence experiment depends on (see README.md): whether
every pinned file is still served, whether the harness reads this runner's resolver, route and adapter, and how many
interfaces have DNS servers. It downloads nothing, changes nothing, sends no lookup and captures nothing.
Only fixed strings, counts, public package names and letters that stand for addresses are printed."""
import contextlib, http.client, os, sys, threading, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import fence  # noqa: E402
import fencelib as F  # noqa: E402
import filter_readback as R  # noqa: E402

TRIES, WAIT = 3, 2


def served(url):
    """Whether a HEAD request for the pinned file is answered with 200, in a few tries."""
    for i in range(TRIES):
        with contextlib.suppress(OSError, http.client.HTTPException):  # HTTP error codes too
            with urllib.request.urlopen(urllib.request.Request(url, method='HEAD'), timeout=30) as r:
                return r.status == 200
        time.sleep(WAIT * (i < TRIES - 1))
    return False


def pins():
    all_pins = F.parse_pins((HERE / 'pins.txt').read_text())
    with ThreadPoolExecutor(8) as pool:
        gone = [name for (_, name, _), ok in zip(all_pins, pool.map(served, [url for _, _, url in all_pins])) if not ok]
    print('pinned files: %d of %d served' % (len(all_pins) - len(gone), len(all_pins)))
    for name in gone:
        print('  not served: ' + name)
    return not gone


def letters(*lists):
    """The same lists with a letter for each distinct address, in order of appearance."""
    seen = list(dict.fromkeys(a for x in lists for a in x))
    return [' '.join(chr(65 + seen.index(a)) for a in x) or 'none' for x in lists]


def dns():
    _, _, _, comps = fence.resolver_adapter()
    print('resolver, route and adapter: read; %d pktmon components' % len(comps))
    params, saved = fence.dns_servers(), fence.ifaces()
    shown = letters(params, *(s for _, s in saved))
    print('GetNetworkParams: ' + shown[0])
    print('interfaces with IPv4 DNS servers: %d' % len(saved))
    for s in shown[1:]:
        print('  ' + s)
    return len(saved) == 1 and saved[0][1] == params  # as S1 to S3 assume: what is set on the one interface is what is read back


def main(env):
    """0: everything is as the experiment needs it. 1: not so. 2: refused, and nothing was run."""
    threading.excepthook = lambda a: None
    try:
        R.guard(env)
    except Exception as e:  # noqa: BLE001
        print(str(e) if isinstance(e, F.Refused) else 'error ' + type(e).__name__)
        return 2
    good = True
    for fact in (pins, dns):
        try:
            good = fact() and good
        except Exception as e:  # noqa: BLE001 - fixed messages or the type name only
            print('%s: %s' % (fact.__name__, str(e) if isinstance(e, F.Refused) else 'error ' + type(e).__name__))
            good = False
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main(os.environ))
