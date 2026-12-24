"""Offline tests of the filter readback. No test here can reach the real pktmon: subprocess.run is a fake throughout."""
import contextlib, io, re, subprocess, sys, tempfile, unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import fence
import fencelib as F
import filter_readback as R
import pktmon_probe as P
import test_fence as T
import test_pktmon_probe as TP

ENV = {**R.WANT, 'GITHUB_WORKFLOW_REF': R.WORKFLOW + 'refs/pull/1/merge'}
NONE = 'Packet Filters:\n    None\n'
ROWS = 'Packet Filters:\n     # Name    Port\n     - ----    ----\n%s'
ALLOWED = {('pktmon', 'filter', 'list'), ('pktmon', 'filter', 'add', 'arxdns', '-p', '53'), ('pktmon', 'filter', 'remove')}


class Tool:
    """subprocess.run for the three filter commands. fail: {call number: kind}, as test_pktmon_probe.Tool."""
    def __init__(self, fail=None, rows=(), sticky=False, stderr='', text=None):
        self.fail, self.rows, self.sticky, self.calls, self.stderr, self.text = dict(fail or {}), list(rows), sticky, [], stderr, text

    def __call__(self, argv, **kw):
        kind, late, _ = self.fail.pop(len(self.calls), '').partition(' late')
        self.calls.append(tuple(argv))
        error = {'timeout': subprocess.TimeoutExpired('pktmon ' + T.H, 1), 'cancel': KeyboardInterrupt(), 'refused': F.Refused('x')}.get(kind)
        if kind and not late:
            if error:
                raise error
            return SimpleNamespace(returncode=1, stdout='', stderr='Error: %s\n' % T.H)
        out = ''
        if argv[2] == 'add':
            self.rows.append('arxdns 53')
        elif argv[2] == 'remove':
            self.rows = self.rows if self.sticky else []
        else:
            out = self.text or (ROWS % ''.join('     %d %s\n' % (i + 1, r) for i, r in enumerate(self.rows)) if self.rows else NONE)
        if error:
            raise error
        return SimpleNamespace(returncode=int(bool(kind)), stdout=out, stderr=self.stderr)


class Readback(unittest.TestCase):
    def go(self, tool, env=ENV, **patches):
        def never(*a, **k):
            self.fail('reached a capture, a lookup, DNS or QEMU')
        out = io.StringIO()
        others = {n: never for n in ('ps', 'lookup', 'resolver_adapter', 'Capture', 'experiment', 'install', 'preflight', 'main', 'socket', 'pause')}
        with mock.patch.multiple(fence, END=[0.0], **others), mock.patch.multiple(P, **{'elevated': lambda: True, 'OWNER_DATA': T.HERE / 'none', 'main': never, 'trial': never,
                                 'leftovers': never, 'Trial': never, **patches}), mock.patch.object(subprocess, 'run', tool), \
                mock.patch.object(subprocess, 'Popen', never), mock.patch.object(R.shutil, 'which', lambda t: t), contextlib.redirect_stdout(out):
            code = R.main(env)
        self.assertLessEqual(set(tool.calls), ALLOWED)
        self.assertEqual((TP.private(out.getvalue()), out.getvalue().isascii()), ([], True))
        return code, out.getvalue()

    def test_it_reads_adds_reads_removes_and_reads_again(self):
        tool = Tool()
        code, log = self.go(tool)
        self.assertEqual((code, tool.rows, [c[2] for c in tool.calls]), (0, [], ['list', 'add', 'list', 'remove', 'list']), log)
        self.assertIn(repr('     1 arxdns 53\n'), log)
        self.assertIn('RESULT our filter alone: read; removed again: yes, checked', log)

    def test_a_first_list_that_is_not_known_to_be_empty_changes_nothing(self):
        for name, tool in {'a filter': Tool(rows=['catchall 443']), 'ours already': Tool(rows=['arxdns 53']), 'unknown text': Tool(text='nothing\n'), 'no text': Tool(text='\n'),
                           'warning': Tool(stderr='x'), 'more after it': Tool(text=NONE + ' 1 a 53\n'), **{k: Tool(fail={0: k}) for k in ('exit 1', 'timeout', 'cancel', 'refused')}}.items():
            with self.subTest(name):
                code, log = self.go(tool)
                self.assertEqual((code, len(tool.calls)), (1, 1), log)

    def test_after_an_add_the_filter_goes_whatever_fails(self):
        for n in range(1, 5):
            for kind in ('exit 1', 'exit 1 late', 'timeout', 'timeout late', 'refused', 'cancel', 'cancel late'):
                with self.subTest(call=n, kind=kind):
                    tool = Tool(fail={n: kind})
                    code, log = self.go(tool)
                    self.assertEqual(tool.fail, {})
                    if n < 3 or 'cancel' not in kind:  # a second cancel, during the removal itself, may end it
                        self.assertEqual(tool.rows, [], log)
                    self.assertTrue(n > 2 or code == 1)
                    self.assertFalse('removed again: yes' in log and tool.rows)
        tool = Tool(sticky=True)
        code, log = self.go(tool)
        self.assertEqual((code, [c[2] for c in tool.calls].count('remove')), (1, 2))
        self.assertIn('removed again: NOT CONFIRMED', log)

    def test_foreign_text_is_masked_and_ours_is_shown_exactly(self):
        for line in ('     1 arxdns  53\n', ' - ----    ----\n', 'Packet Filters:\n', '\n', '    None\n', '  #1: arxdns 53'):
            self.assertTrue(R.plain(line), line)
        for line in (*TP.PRIVATE, '1.1.1.1', '53.53.1.53', '::1', '1::', '1 arxdns 443', '2 arxdns 53', 'x', '\x1b[31m', '\u0663', 'a\x0bb'):
            self.assertFalse(R.plain(line), line)
        _, log = self.go(Tool(text='%s at %s\n1 %s\n' % (TP.HOSTNAME, T.H, TP.FOREIGN)))
        self.assertEqual(log.count('masked: '), 2)

    def test_each_wrong_value_alone_refuses_and_runs_nothing(self):
        cases = [(k, {**{a: b for a, b in ENV.items() if a != k}, **v}, {}) for k in ENV for v in ({}, {k: 'other'})]
        cases += [(k, {**ENV, k: ''}, {}) for k in R.OTHERS]
        cases += [('owner data folder', ENV, {'OWNER_DATA': T.HERE}), ('elevation', ENV, {'elevated': lambda: False})]
        for name, env, patches in cases:
            with self.subTest(name):
                tool = Tool()
                self.assertEqual(self.go(tool, env, **patches), (2, 'refusing: not the hosted guard job (%s)\n' % name))
                self.assertEqual(tool.calls, [])
        with mock.patch.object(R.Path, 'exists', side_effect=PermissionError):  # no answer is not a no
            self.assertEqual(self.go(Tool()), (2, 'error PermissionError\n'))

    def test_the_real_entry_reads_the_real_environment(self):
        """A child process with this machine's environment and the fake tool; the workflow step itself is the unstubbed case."""
        code = ('import sys; sys.path.insert(0, %r); import filter_readback as R\ndef never(*a): print("reached")\nR.fence.pktmon = never; R.P.elevated = lambda: True\n'
                'R.P.OWNER_DATA = %r; R.shutil.which = lambda t: t\nsys.exit(R.main(R.os.environ))')
        base = {k: v for k, v in TP.os.environ.items() if k.upper() not in {x.upper() for x in (*ENV, *R.OTHERS)}}
        for change, want in (({}, 1), ({'ImageOS': 'win25'}, 2), ({'RUNNER_ENVIRONMENT': 'self-hosted'}, 2)):
            r = subprocess.run([sys.executable, '-I', '-B', '-c', code % (str(T.HERE), str(T.HERE / 'none'))], env={**base, **ENV, **change},
                               capture_output=True, text=True, timeout=60)
            self.assertEqual((r.returncode, 'reached' in r.stdout, r.stderr), (want, want == 1, ''), r.stdout)

    def test_it_neither_is_nor_satisfies_a_trial_or_the_experiment(self):
        for env in (TP.Guards.ENV, T.Guards.ENV):
            self.assertEqual(self.go(Tool(), env)[0], 2)
        for g in (P.guard, F.guard):
            self.assertRaises(F.Refused, g, ENV)
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.go(Tool(), {**ENV, 'RUNNER_TEMP': tmp, 'GITHUB_STEP_SUMMARY': tmp + '/s'})[0], 0)
            self.assertEqual(list(Path(tmp).iterdir()), [])  # neither the trial's folder nor its .done

    def test_its_code_names_only_the_three_filter_commands(self):
        text = (T.HERE / 'filter_readback.py').read_text()
        self.assertEqual({('pktmon', *s) for s in R.STEPS.values()}, ALLOWED)
        self.assertEqual(set(re.findall(r'\bfence\.(\w+)', text)), {'pktmon', 'END'})
        self.assertEqual(set(re.findall(r'\bP\.(\w+)', text)), {'OWNER_DATA', 'elevated', 'WORDS', 'HEADINGS', 'MAX_LINES', 'mask_line', 'only_ours'})
        self.assertEqual(set(re.findall(r'\bF\.(\w+)', text)), {'Refused'})
        self.assertEqual(re.findall(r'^\s*(?:import|from) (.*)', text, re.M), ['contextlib, os, re, shutil, sys, time', 'pathlib import Path', 'fence  # noqa: E402',
                                                                              'fencelib as F  # noqa: E402', 'pktmon_probe as P  # noqa: E402'])
        self.assertNotRegex(text, r'subprocess|socket|os\.(?!environ)|open\(|write|mkdir|getattr|eval|exec|__import__')

    def test_the_workflow_runs_it_on_the_hosted_runner_only(self):
        w = (TP.WORKFLOWS / 'fence-guards.yml').read_text()
        self.assertEqual(re.findall(r'runs-on: (.*)', w), ['windows-2022'])
        self.assertEqual(re.findall(r'^ +run: (.*)', w, re.M), ["python -I -B -m unittest discover -v -s tools/fence-test -p 'test_*.py'", 'python -I -B tools/fence-test/filter_readback.py'])
        self.assertNotRegex(w, r'\benv:|vars\.|secrets\.|pull_request_target|self-hosted|continue-on-error')
        self.assertLess(R.RUN + R.RESERVE, 2 * 60)
        for path in TP.WORKFLOWS.glob('*.yml'):
            self.assertEqual('filter_readback' in path.read_text(encoding='utf-8'), path.name == 'fence-guards.yml', path.name)


if __name__ == '__main__':
    unittest.main()
