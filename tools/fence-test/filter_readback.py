"""What `pktmon filter list` really prints on a GitHub-hosted runner: with no filter, with this harness's filter, and
again with none (see README.md). It lists, adds and removes that one filter and nothing else: no capture, no lookup, no
DNS change, no QEMU. It is not the pktmon trial, leaves nothing for it to find and says nothing about the DNS rule."""
import contextlib, os, re, shutil, sys, threading, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import fence  # noqa: E402
import fencelib as F  # noqa: E402
import pktmon_probe as P  # noqa: E402

RUN, RESERVE = 45, 45  # seconds for the readback, then for the removal; the workflow step ends after 2 minutes
STEPS = {'list': ('filter', 'list'), 'add': ('filter', 'add', 'arxdns', '-p', '53'), 'remove': ('filter', 'remove')}  # all it can run
# The real texts, first read on windows-2022 in run 51603750609. Any other text fails the step, so the fixtures stay true.
EMPTY = 'Packet Filters:\n    None\n'
OURS = 'Packet Filters:\n     # Name   Port \n     - ----   ---- \n     1 arxdns   53 \n'
WANT = {'GITHUB_ACTIONS': 'true', 'RUNNER_ENVIRONMENT': 'github-hosted', 'RUNNER_OS': 'Windows', 'ImageOS': 'win22', 'USERNAME': 'runneradmin',
        'GITHUB_EVENT_NAME': 'pull_request', 'GITHUB_REPOSITORY': 'Dytschgo/arxcovo'}
WORKFLOW = 'Dytschgo/arxcovo/.github/workflows/fence-guards.yml@'
OTHERS = ('ARXCOVO_PKTMON_PROBE', 'PKTMON_PROBE_SHA', 'ARXCOVO_DNS_FENCE', 'REVIEWED_SHA', 'ARXCOVO_BOOT_CHECK', 'BOOT_CHECK_SHA')  # the dispatch-only jobs'


def guard(env):
    """Only the pull-request job on a disposable runner. Both dispatch-only jobs are refused here, as this one is there."""
    bad = [k for k, v in WANT.items() if env.get(k) != v] + [k for k in OTHERS if k in env]
    bad += [] if env.get('GITHUB_WORKFLOW_REF', '').startswith(WORKFLOW) else ['GITHUB_WORKFLOW_REF']
    bad += ['owner data folder'] if P.there(P.OWNER_DATA) else []
    bad += ([] if shutil.which('pktmon') else ['pktmon']) + ([] if P.elevated() else ['elevation'])
    if bad:
        raise F.Refused('refusing: not the hosted guard job (%s)' % ','.join(bad))


def plain(line):
    """Whether a line holds only known words, our filter's name, port and number, and dashes, so its spacing may show too."""
    words = [re.fullmatch(r'[#(]?(.*?)[.:,)]?', w)[1] for w in line.split()]
    return not re.search(r'[^\x20-\x7e\t\r\n]', line) and all(
        w.lower() in P.WORDS | P.HEADINGS or w in ('', '1', '53') or not w.strip('-') for w in words)


def show(name, text):
    print('  %s: %s' % (name, 'undecodable' if text is None else '%d characters' % len(text)))
    for line in (text or '').splitlines(True)[:P.MAX_LINES]:
        print('    ' + (repr(line) if plain(line) else 'masked: ' + P.mask_line(line)))


def run(step):
    """One of STEPS through the harness's own call; its stdout if it worked as the harness demands, else None."""
    try:
        r = fence.pktmon(*STEPS[step])
    except BaseException as e:
        print('pktmon filter %s: no result (%s)' % (step, type(e).__name__))
        raise
    print('pktmon filter %s: exit %d' % (step, r.returncode), flush=True)
    show('stdout', r.stdout)
    show('stderr', r.stderr)
    return r.stdout if r.returncode == 0 and r.stderr == '' else None


def removed():
    """Remove our filter until the list is empty again."""
    fence.END[0] = time.monotonic() + RESERVE
    for _ in range(2):
        with contextlib.suppress(Exception):
            run('remove')
            if run('list') == EMPTY:
                return True
    return False


def readback():
    fence.END[0] = time.monotonic() + RUN
    first, ours, gone = run('list'), None, False
    if first != EMPTY:
        print('RESULT the first list is not the known empty one: nothing was changed')
        return 1
    try:
        if run('add') is not None:
            ours = run('list')
    except Exception:  # noqa: BLE001 - run() has named it
        pass
    finally:  # also when cancelled
        gone = removed()
        print('RESULT our filter alone: %s; removed again: %s' % ('as known' if ours == OURS else 'NOT AS KNOWN', 'yes, checked' if gone else 'NOT CONFIRMED'))
    return 0 if gone and ours == OURS else 1


def main(env):
    """0: every list read as known and the filter is gone. 1: not so. 2: refused, and nothing was run."""
    threading.excepthook = lambda a: None  # never a traceback in the log
    try:
        guard(env)
    except Exception as e:  # noqa: BLE001
        print(str(e) if isinstance(e, F.Refused) else 'error ' + type(e).__name__)
        return 2
    try:
        return readback()
    except BaseException as e:  # noqa: BLE001 - a traceback could hold host data
        print('error ' + type(e).__name__)
        return 1


if __name__ == '__main__':
    sys.exit(main(os.environ))
