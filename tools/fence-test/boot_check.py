"""One boot of the DNS fence experiment's guest, without a network, on a disposable GitHub-hosted runner (see README.md).

Answers one question: does the pinned guest boot under the pinned QEMU there, and how long does it take? Every step is
fence.py's own. The one change is `-nic none` where a real boot has its network card, so nothing here can send a query.
It says nothing about the DNS rule. Only fixed strings, numbers and the processor's name are printed."""
import contextlib, json, os, re, shutil, stat, sys, threading, time
from collections import ChainMap
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import fence  # noqa: E402
import fencelib as F  # noqa: E402

WORKFLOW = 'Dytschgo/arxcovo/.github/workflows/guest-boot-check.yml@refs/heads/main'
THEIRS = ('ARXCOVO_DNS_FENCE', 'REVIEWED_SHA', 'ARXCOVO_PKTMON_PROBE', 'PKTMON_PROBE_SHA')  # the experiment's and the trial's
RUN, RESERVE = 340, 50  # seconds for the check, then for its cleanup; the workflow step ends after 7 minutes
BOOT, POLL = 180, 0.05  # fence.drive's own limit for a guest; how often the serial file is read
OWNER_DATA = fence.OWNER_DATA
# Parts of the real run that this check cannot measure, in seconds: guesses on the high side, and named as such in the output.
PREFLIGHT, DNS_CHANGES, OTHER_STEPS = 30, 40, 5
MARKERS = dict(zip(F.STAGES, ('applets', 'drivers', 'network', 'end')))
NOTHING, CONFIRMED = 'nothing was started', 'the check confirmed its cleanup'
LEFT = 'a check has begun; this step did not clean up after it'
# Ends every process started from this check's own QEMU folder and prints how many are left.
OURS = r"Get-Process | ? { $_.Path -like '*\arx-boot-check\w\q\*' }"
END_QEMU = '$p = @(%s); $p | Stop-Process -Force; $p | Wait-Process -Timeout 20; @(%s).Count' % (OURS, OURS)


def guard(env):
    """fencelib's guard with this workflow's own marker and SHA, plus its own workflow file and first attempt. Neither the
    experiment's nor the trial's variables may be there. env is os.environ itself: a copy would not ignore the case of names."""
    marker = 'reviewed-dispatch-v1' if env.get('ARXCOVO_BOOT_CHECK') == 'reviewed-boot-v1' else ''
    try:
        F.guard(ChainMap({'ARXCOVO_DNS_FENCE': marker, 'REVIEWED_SHA': env.get('BOOT_CHECK_SHA', '')}, env))
    except F.Refused as e:  # a fixed text; name this workflow's own two variables
        raise F.Refused(str(e).replace('ARXCOVO_DNS_FENCE', 'ARXCOVO_BOOT_CHECK').replace('REVIEWED_SHA', 'BOOT_CHECK_SHA')) from None
    bad = [k for k in THEIRS if k in env]
    bad += [k for k, v in (('GITHUB_WORKFLOW_REF', WORKFLOW), ('GITHUB_RUN_ATTEMPT', '1')) if env.get(k) != v]
    if bad:
        raise F.Refused('refusing: not the first attempt of the guest boot check workflow (%s)' % ','.join(bad))


def temp_folder(env):
    """Whether RUNNER_TEMP is a folder; None when the system does not say."""
    try:
        return bool(env.get('RUNNER_TEMP')) and stat.S_ISDIR(os.stat(env['RUNNER_TEMP']).st_mode)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return None


def work_folder(env):
    """None when there is certainly no temp folder: nothing can have begun there. Systems differ on a path below a file, so
    none is asked about."""
    return None if temp_folder(env) is False else Path(env['RUNNER_TEMP']) / 'arx-boot-check'


def done(work):
    return work.with_name(work.name + '.done')


def preconditions(env, mode):
    """What this process needs from the machine, read only. The cleanup step needs only the first two: a missing tool must
    not keep it from trying."""
    usable = temp_folder(env) is True
    bad = [] if usable else ['RUNNER_TEMP']
    bad += ['owner data folder'] if fence.there(OWNER_DATA) else []
    if mode != 'leftovers':
        bad += ([] if shutil.which('powershell.exe') else ['powershell.exe']) + ([] if Path(fence.zstd()).is_file() else ['zstd'])
        work = work_folder(env)
        bad += ['check folder'] if usable and (fence.there(work) or fence.there(done(work))) else []
    if bad:
        raise F.Refused('refusing: precondition (%s)' % ','.join(bad))


def processor():
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'HARDWARE\DESCRIPTION\System\CentralProcessor\0') as k:
            name = str(winreg.QueryValueEx(k, 'ProcessorNameString')[0])
    except (ImportError, OSError):
        name = ''
    return ' '.join(re.sub(r'[^A-Za-z0-9 ()@.+-]', ' ', name).split())[:80] or 'unknown'


def install(folder):
    """(fence.install's result, seconds spent in downloads, seconds for the rest, files). The timer only wraps fence.download."""
    real, took = fence.download, []

    def timed(*args):
        t = time.monotonic()
        try:
            return real(*args)
        finally:
            took.append(time.monotonic() - t)
    start, fence.download = time.monotonic(), timed
    try:
        ctx = fence.install(folder, {})
    finally:
        fence.download = real
    return ctx, sum(took), time.monotonic() - start - sum(took), len(took)


def boot_argv(ctx, d):
    """The argv of the experiment's restricted plain boot without a guest capture (TX), its network card replaced."""
    net, nic = F.netdev(json.loads((HERE / 'net-args.json').read_text()), 'plain', False)
    argv = F.qemu_argv(ctx['exe'], ctx['fw'], ctx['kernel'], str(d / 'initrd'), net, nic, None, str(d / 'serial.log'))
    if argv[-4:] != ['-netdev', net, '-device', nic]:
        raise F.Refused('the machine arguments do not end with the network card')
    return argv[:-4] + ['-nic', 'none']


def watch(serial, seen, stop):
    """Note when the serial file first holds anything and each marker. One found only after QEMU ended has no time."""
    while True:
        last = stop.is_set()
        try:
            data = serial.read_bytes()
        except OSError:
            data = b''
        now = None if last else time.monotonic()
        for key, there in [('output', bool(data))] + [(m, m.encode() in data) for m in MARKERS]:
            if there:
                seen.setdefault(key, now)
        seen['bytes'] = max(len(data), seen.get('bytes', 0))
        if last:
            return
        stop.wait(POLL)


def margin(setup, boot):
    """(seconds the real run has for each boot, seconds left over in all) for `setup` seconds of download and unpacking and
    `boot` seconds from a QEMU launch to its end, which include the guest's own 14 seconds of sleep."""
    n = len(F.plan_boots())
    rest = fence.RUN - setup - PREFLIGHT - DNS_CHANGES - n * (fence.SETTLE + OTHER_STEPS)
    return rest / n, rest - n * boot


def one_boot(ctx, d, say):
    """Launch, check, run and end QEMU as fence.boot and fence.drive do. (whether all of it was as it should be, seconds)"""
    (d / 'initrd').write_bytes(F.guest_image(ctx['busybox'], ctx['modules'], []))
    argv, c, seen, stop, at, why = boot_argv(ctx, d), {}, {}, threading.Event(), {}, None
    fence.left(1)
    launch = time.monotonic()
    q = fence.Qmp(argv, d / 'stderr.log')
    try:
        watcher = threading.Thread(target=watch, args=(d / 'serial.log', seen, stop), daemon=True)
        watcher.start()
        fence.launch_checks(q, c, ctx)
        at['ready'] = time.monotonic()
        q.cmd('cont')
        c['power-off'] = q.wait('SHUTDOWN', BOOT).get('data', {}).get('reason') == 'guest-shutdown'
        at['off'] = time.monotonic()
        c['module_post'] = fence.slirp_ok(q.p.pid, ctx) is True
        q.quit()
    except F.Refused as e:
        why = str(e)
    except OSError:  # its input is closed
        why = 'QEMU exited'
    except BaseException:  # cancelled: the runner allows only seconds, so do not wait for QEMU to end by itself
        q.p.kill()
        raise
    finally:
        code = q.close()
        took = time.monotonic() - launch
        stop.set()
    watcher.join(5)

    def line(name, t, since=launch):
        say('  %-34s %s' % (name, 'not reached' if t is None else '%6.1f s' % (t - since)))
    line('QEMU start, paused and checked', at.get('ready'))
    say('  after the guest was started:')
    for key, name in [('output', 'first serial output')] + [(m, 'marker ' + n) for m, n in MARKERS.items()]:
        if name == 'marker network' and key not in seen:
            say('  %-34s not there, as it must be without a network card' % name)
        elif key in seen and (seen[key] is None or 'ready' not in at):
            say('  %-34s there, time not known' % name)
        else:
            line(name, seen.get(key), at.get('ready'))
    line('power-off', at.get('off'), at.get('ready'))
    line('QEMU launch to end', launch + took)
    names = {'version': 'QEMU is 11.1.3', 'prelaunch': 'it waits before the guest starts', 'module_pre': 'the pinned libslirp file is loaded',
             'power-off': 'the guest powered itself off', 'module_post': 'the pinned libslirp file is still loaded'}
    for key, name in names.items():
        say('  %-42s %s' % (name, {True: 'yes', False: 'NO'}.get(c.get(key), 'not reached')))
    ended = 'had to be killed' if code is None else 'exit code %d (0x%08X)' % (code, code & 0xFFFFFFFF)
    try:
        errors = len((d / 'stderr.log').read_bytes().splitlines())
    except OSError:
        errors = -1
    say('  QEMU %s; %d lines on stderr; %d bytes of serial output' % (ended, errors, seen.get('bytes', 0)))
    if why:
        say('  stopped waiting for QEMU: ' + why)
    markers = [m for m in MARKERS if m in seen] == [m for m in MARKERS if MARKERS[m] != 'network']
    return why is None and code == 0 and markers and set(c) == set(names) and all(c.values()), took


def check(inner, say):
    """True only when the guest booted, ran to its end and powered off, and the real run has the time for 21 of them."""
    say('Guest boot check: one boot without a network. It says nothing about the DNS rule.')
    say('  processor: %s; %d logical processors' % (processor(), os.cpu_count() or 0))
    ctx, download, unpack, files = install(inner)
    say('  %-34s %6.1f s' % ('download and hash of %d files' % files, download))
    say('  %-34s %6.1f s' % ('unpack', unpack))
    d = inner / 'boot'
    d.mkdir()
    good, took = one_boot(ctx, d, say)
    if not good:
        say('  no time estimate: this boot was not a complete one')
        return False
    each, spare = margin(download + unpack, took)
    say('  the real run has %d s for %d boots. Taken off: %.0f s download and unpack (measured), %d s preflight (assumed),' % (
        fence.RUN, len(F.plan_boots()), download + unpack, PREFLIGHT))
    say('  %d s DNS changes (assumed), and for each boot %d s fixed wait and %d s other steps (assumed)' % (DNS_CHANGES, fence.SETTLE, OTHER_STEPS))
    say('  that leaves %.1f s for each boot; this one took %.1f s; to spare in all: %.0f s' % (each, took, spare))
    return spare > 0


def cleanup(work, say):
    """End QEMU, delete the files, then turn the empty marker folder into the record of a confirmed cleanup. Each needs
    the one before it: while a QEMU may still run, the folder stays and the next workflow step tries again."""
    fence.END[0] = time.monotonic() + RESERVE
    ended = gone = False
    for _ in range(2):
        with contextlib.suppress(Exception):
            ended = ended or fence.ps(END_QEMU).strip() == '0'
    if ended and fence.delete(work / 'w'):
        for _ in range(fence.RETRIES):
            with contextlib.suppress(OSError):
                os.rename(work, done(work))
                gone = True
                break
            time.sleep(fence.RETRY_WAIT)
    for name, ok in (('no QEMU of this check is running', ended), ('its files are deleted', gone)):
        say('  %-34s %s' % (name, 'yes, checked' if ok else 'NOT CONFIRMED'))
    return gone


def boot(work, say):
    work.mkdir()  # a folder that is already there is not ours to clear
    (work / 'w').mkdir()
    good = clean = False
    fence.END[0] = time.monotonic() + RUN
    try:
        good = check(work / 'w', say)
    except Exception as e:  # noqa: BLE001 - fixed messages or the type name only
        say('the check stopped early: ' + (str(e) if isinstance(e, F.Refused) else 'error ' + type(e).__name__))
    finally:
        clean = cleanup(work, say)
    say('RESULT %s; cleanup %s' % ('the guest boots here and there is time for all boots' if good else 'NOT as needed, see above',
                                   'confirmed' if clean else 'NOT CONFIRMED'))
    return 0 if good and clean else 1


def leftovers(work, say):
    """The always() step. The folder is there exactly when the check was killed or could not prove its cleanup."""
    if fence.there(work):
        return 0 if cleanup(work, say) else 1
    confirmed = fence.there(done(work))
    say('nothing left behind: ' + (CONFIRMED if confirmed else NOTHING))
    return 0 if confirmed else 2


def main(argv, env):
    """Exit code 0: as needed and cleaned up. 1: something was not. 2: nothing was started. Mode `guard` runs every check
    that comes before `boot` and stops there."""
    threading.excepthook = lambda a: None  # never a traceback in the log
    out, mode = [], argv[0] if len(argv) == 1 else None

    def say(line):
        out.append(line)
        print(line, flush=True)
    try:
        guard(env)
        if mode not in ('guard', 'boot', 'leftovers'):
            raise F.Refused('refusing: unknown mode')
        preconditions(env, mode)
        if mode == 'guard':
            print('every guard and precondition passed; ' + NOTHING)
            return 0
        code = (boot if mode == 'boot' else leftovers)(work_folder(env), say)
    except BaseException as e:  # noqa: BLE001 - a cancelled run too: the cleanup has already run
        print(str(e) if isinstance(e, F.Refused) else 'error ' + type(e).__name__)
        work = work_folder(env)  # only looked at: a refused step touches nothing
        left, confirmed = work is not None and fence.there(work), work is not None and fence.there(done(work))
        print(LEFT if left else CONFIRMED if confirmed else NOTHING)
        code = 1 if left or confirmed else 2
    if out and env.get('GITHUB_STEP_SUMMARY'):
        with contextlib.suppress(OSError), open(env['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as f:
            f.write('```text\n' + '\n'.join(out) + '\n```\n')
    return code


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:], os.environ))
