"""Offline tests of the runner facts: no network, and nothing that could change the machine."""
import contextlib, io, re, tempfile, unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import fence
import fencelib as F
import filter_readback as R
import runner_facts as X
import test_fence as T
import test_filter_readback as TR
import test_pktmon_probe as TP

ADAPTER = '    7 00-0D-3A-11-22-33 Microsoft Hyper-V Network Adapter\n'


class Facts(unittest.TestCase):
    def go(self, params=(T.R0,), dns='6 ' + T.R0, status=lambda url: 200, env=TR.ENV, listing=T.LIST + ADAPTER):
        """(exit code, log) with fake tools; every PowerShell and pktmon command is kept."""
        self.ran, self.asked, shell = [], [], {'(Get-NetIPAddress': T.H, 'Find-NetRoute': '00-0D-3A-11-22-33 %s Up' % T.H, 'Get-DnsClientServerAddress': dns}

        def tool(argv, cap):
            self.ran.append(argv)
            return SimpleNamespace(returncode=0, stdout=listing if argv[0] == 'pktmon' else next(v for k, v in shell.items() if k in argv[-1]), stderr='')

        def urlopen(req, timeout):
            self.asked.append((req.get_method(), req.full_url))
            got = status(req.full_url)
            if isinstance(got, Exception):
                raise got
            if got != 200:
                raise X.urllib.request.HTTPError(req.full_url, got, T.H, None, None)
            return T.fake(status=200)()
        nop, out = lambda self, *a: None, io.StringIO()
        sock = SimpleNamespace(socket=T.fake(connect=nop, getsockname=lambda self: (T.H, 5000)), AF_INET=2, SOCK_DGRAM=2)  # it cannot send
        with mock.patch.multiple(fence, tool=tool, dns_servers=lambda: list(params), socket=sock), mock.patch.object(X.urllib.request, 'urlopen', urlopen), \
                mock.patch.multiple(R.P, elevated=lambda: True, OWNER_DATA='none'), mock.patch.object(R.shutil, 'which', lambda t: t), mock.patch.object(X, 'WAIT', 0), \
                mock.patch.object(X.threading, 'excepthook', None), contextlib.redirect_stdout(out):
            code = X.main(env)
        self.assertEqual(TP.private(out.getvalue()), [])
        return code, out.getvalue()

    def test_the_known_runner(self):
        code, log = self.go()
        self.assertEqual((code, log), (0, 'pinned files: 90 of 90 served\nresolver, route and adapter: read; 1 pktmon components\nGetNetworkParams: A\n'
                                          'interfaces with IPv4 DNS servers: 1\n  A\n'))
        pins = F.parse_pins((T.HERE / 'pins.txt').read_text())
        self.assertEqual(sorted(self.asked), sorted(('HEAD', url) for _, _, url in pins))
        self.assertEqual([a for a in self.ran if a[0] != 'powershell.exe'], [['pktmon', 'list']])
        for argv in self.ran:  # read only
            self.assertNotRegex(argv[-1], r'(?i)\b(?:Set|Clear|New|Remove|Reset|Add|Start|Stop|Enable|Disable)-')

    def test_any_other_dns_shape_fails_without_showing_an_address(self):
        for params, dns, shown in (([T.R0], '', 'interfaces with IPv4 DNS servers: 0'), ([T.R0, '10.9.9.9'], '6 %s\n9 10.9.9.9' % T.R0, 'GetNetworkParams: A B'),
                                   ([T.R0], '6 %s\n9 %s' % (T.R0, T.R0), 'interfaces with IPv4 DNS servers: 2'), ([T.R0], '6 10.9.9.9', '  B')):
            with self.subTest(dns):
                code, log = self.go(params, dns)
                self.assertEqual(code, 1)
                self.assertIn(shown, log)
        code, log = self.go(listing=T.LIST)
        self.assertEqual((code, 'dns: preflight: pktmon does not list the route adapter' in log), (1, True))

    def test_a_pinned_file_that_is_gone_is_named_and_a_short_failure_is_not(self):
        code, log = self.go(status=lambda url: 404 if 'libslirp' in url else 200)
        self.assertEqual((code, re.findall('not served: (.*)', log)), (1, ['mingw-w64-ucrt-x86_64-libslirp-4.9.7-2-any.pkg.tar.zst']))
        seen = set()
        self.assertEqual(self.go(status=lambda url: 200 if url in seen else seen.add(url) or 503)[0], 0)
        for error in (X.http.client.BadStatusLine('x'), ConnectionResetError()):
            seen.clear()
            self.assertEqual(self.go(status=lambda url: 200 if url in seen else seen.add(url) or error)[0], 0)

    def test_it_runs_only_where_the_filter_readback_does(self):
        for env in ({}, TP.Guards.ENV, T.Guards.MAIN, {**TR.ENV, 'RUNNER_ENVIRONMENT': 'self-hosted'}):
            self.assertEqual((self.go(env=env)[0], self.ran, self.asked), (2, [], []))

    def test_no_script_leaves_a_thread_traceback(self):
        """A traceback from a thread could hold host data. Each main() silences them before anything else."""
        for run in (lambda: X.main({}), lambda: R.main({}), lambda: R.P.main([], {}), lambda: fence.main([], {})):
            with mock.patch.object(X.threading, 'excepthook', None), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
                run()
                t = X.threading.Thread(target=lambda: 1 / 0)
                t.start()
                t.join()
                self.assertEqual(err.getvalue(), '')

    def test_an_owner_data_folder_that_cannot_be_read_refuses(self):
        real = fence.os.stat

        def stat(p, *a, **k):
            if p == 'denied':
                raise PermissionError(13, 'denied')
            return real(p, *a, **k)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(fence.os, 'stat', stat), mock.patch.multiple(R.P, OWNER_DATA='denied', elevated=lambda: True), \
                mock.patch.object(fence.shutil, 'which', lambda t: t):
            self.assertRaisesRegex(F.Refused, r'\(owner data folder\)', R.P.preconditions, {'RUNNER_TEMP': tmp}, 'trial')
            self.assertRaisesRegex(F.Refused, r'\(owner data folder\)', R.guard, TR.ENV)

    def test_the_probe_names_only_the_temp_folder_when_that_is_a_file(self):
        real = fence.os.stat

        def stat(p, *a, **k):  # below a file: as Linux answers; Windows says not found
            if str(p).startswith(__file__) and str(p) != __file__:
                raise NotADirectoryError(20, 'not a directory')
            return real(p, *a, **k)
        with mock.patch.object(fence.os, 'stat', stat), mock.patch.multiple(R.P, OWNER_DATA='none', elevated=lambda: True), mock.patch.object(fence.shutil, 'which', lambda t: t):
            self.assertRaisesRegex(F.Refused, r'\(RUNNER_TEMP\)', R.P.preconditions, {'RUNNER_TEMP': __file__}, 'trial')
        self.assertEqual((fence.there('denied-not-there'), fence.there(Path(__file__))), (False, True))


if __name__ == '__main__':
    unittest.main()
