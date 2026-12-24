"""Offline tests of the half-close check, against a small DNS server on the loopback address."""
import contextlib, errno, io, re, socket, struct, threading, unittest
from unittest import mock

import fence
import fencelib as F
import filter_readback as R
import half_close as C
import test_fence as T
import test_filter_readback as TR
import test_pktmon_probe as TP


class Server:
    """Answers each query by `how`; 'drops' answers only while the client's sending side stays open for another 100 ms."""
    def __init__(self, how):
        self.how, self.names, self.s = how, [], socket.create_server(('127.0.0.1', 0))
        self.port, self.stop = self.s.getsockname()[1], threading.Event()
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                c = self.s.accept()[0]
            except OSError:
                return
            threading.Thread(target=self.one, args=(c,), daemon=True).start()

    def one(self, c):
        with contextlib.suppress(OSError), c:
            c.settimeout(5)
            q = c.recv(4096)[2:]
            self.names.append(F.dns_name(q, 0))
            a = F.nxdomain(q)
            if self.how == 'drops':
                c.settimeout(.1)
                with contextlib.suppress(socket.timeout):
                    if c.recv(1) == b'':
                        return
            elif self.how == 'closes':
                return
            elif self.how == 'resets':
                c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('HH' if fence.os.name == 'nt' else 'ii', 1, 0))
                return
            elif self.how == 'silent':
                self.stop.wait(5)
                return
            elif self.how == 'another':
                a = b'xx' + a[2:]
            data = struct.pack('>H', len(a)) + a
            if self.how == 'cut':
                c.sendall(data[:20])
                return
            for i in range(0, len(data), 9):  # in small pieces
                c.sendall(data[i:i + 9])

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.stop.set()
        self.s.close()


class HalfClose(unittest.TestCase):
    def go(self, how, env=TR.ENV, **patches):
        out = io.StringIO()
        with Server(how) as s, mock.patch.multiple(C, **{'PORT': s.port, 'LIMIT': 2, **patches}), mock.patch.object(fence, 'dns_servers', lambda: ['127.0.0.1']), \
                mock.patch.multiple(R.P, elevated=lambda: True, OWNER_DATA='none'), mock.patch.object(R.shutil, 'which', lambda t: t), \
                mock.patch.object(C.threading, 'excepthook', None), contextlib.redirect_stdout(out):
            code = C.main(env)
        self.assertEqual((TP.private(out.getvalue()), '127.0.0.1' in out.getvalue(), out.getvalue().isascii()), ([], False, True))
        return code, out.getvalue(), s.names

    def test_a_server_that_drops_half_closed_clients_confirms_the_suspicion(self):
        code, log, names = self.go('drops')
        self.assertEqual((code, names), (0, C.NAMES))
        self.assertEqual(re.findall(r'^  ([ABC]) try +(\d+)  (\w+) +\d+\.\d ms$', log, re.M),
                         [(v, str(i), 'answer' if v == 'A' else 'closed') for i in range(1, 11) for v in 'ABC'])
        self.assertRegex(log, r'A, sending side stays open: 10 answer; answers after \d+\.\d to \d+\.\d ms\nB, closed right after the query: 10 closed\n'
                              r'C, closed 10 ms after the query: 10 closed\nRESULT CONFIRMED: ')

    def test_a_server_that_does_not_care_does_not(self):
        code, log, _ = self.go('answers')
        self.assertEqual((code, log.count(': 10 answer;')), (0, 3), log)
        self.assertIn('RESULT NOT CONFIRMED: that needs at least 8 answers of 10 for A and at most 2 for B', log)

    def test_only_c_waits_before_it_closes(self):
        _, log, _ = self.go('answers', PAUSE=.5, TRIES=1)
        self.assertEqual([(v, float(ms) >= 490) for v, ms in re.findall(r'  ([ABC]) try +1  answer +(\d+\.\d) ms', log)], [('A', False), ('B', False), ('C', True)], log)

    def test_every_other_end_is_named(self):
        for how, limit, want in (('closes', 2, 'closed'), ('resets', 2, 'reset'), ('silent', .2, 'timeout'), ('another', 2, 'another answer'), ('cut', 2, 'closed after part of an answer')):
            with self.subTest(how):
                code, log, _ = self.go(how, LIMIT=limit, TRIES=1)
                self.assertEqual((code, log.count(': 1 %s\n' % want)), (0, 3), log)
                self.assertIn('RESULT NOT CONFIRMED', log)
        with socket.create_server(('127.0.0.1', 0)) as s:
            port = s.getsockname()[1]
        with mock.patch.multiple(C, PORT=port, LIMIT=2):  # nothing listens there now; Windows takes its time to say so
            self.assertRegex(C.attempt('127.0.0.1', 'nic.at', 'A')[0], r'\Ano connection \((?:reset|timeout)\)\Z')

    def test_each_system_s_answer_to_closing_a_connection_that_was_reset(self):
        for error, want in ((OSError(errno.ENOTCONN, 'x'), 'reset'), (OSError(10057, 'x'), 'reset'), (ConnectionResetError(10054, 'x'), 'reset'), (OSError(errno.EINVAL, 'x'), 'error')):
            def shutdown(self, how):
                raise error
            nop = lambda self, *a: None
            with mock.patch.object(C.socket, 'create_connection', lambda *a: T.fake(sendall=nop, settimeout=nop, shutdown=shutdown)()):
                self.assertEqual([C.attempt('x', 'nic.at', v)[0] for v in 'BC'], [want] * 2)

    def test_the_rule(self):
        for a, b, want in ((10, 0, True), (8, 2, True), (7, 0, False), (10, 3, False), (10, 10, False), (0, 0, False), (0, 10, False)):
            self.assertEqual(C.judged({'A': a, 'B': b, 'C': 5}).startswith('CONFIRMED'), want, (a, b))

    def test_an_error_never_fails_the_job_and_a_foreign_context_sends_nothing(self):
        code, log, names = self.go('answers', attempt=mock.Mock(side_effect=OSError(TP.HOSTNAME)))
        self.assertEqual((code, names, log.splitlines()[-1]), (0, [], 'RESULT none: error OSError'))
        for env in ({}, TP.Guards.ENV, T.Guards.MAIN, {**TR.ENV, 'RUNNER_ENVIRONMENT': 'self-hosted'}):
            code, log, names = self.go('answers', env)
            self.assertEqual((code, names, log.startswith('refusing: ')), (2, [], True))

    def test_the_names_are_public_and_new_for_each_try(self):
        self.assertEqual((len(set(C.NAMES)), len(C.NAMES)), (C.TRIES * len(C.VARIANTS),) * 2)
        for name in C.NAMES:
            self.assertRegex(name, r'\Anic\.[a-z]{2}\Z')
            self.assertEqual(F.zone(name), ('out', None))

    def test_its_code_reaches_no_other_part_of_the_harness(self):
        text = (T.HERE / 'half_close.py').read_text()
        self.assertEqual({m: set(re.findall(r'\b%s\.(\w+)' % m, text)) for m in ('fence', 'F', 'R')},
                         {'fence': {'dns_servers'}, 'F': {'Refused', 'dns_name', 'query'}, 'R': {'guard'}})
        self.assertNotRegex(text, r'subprocess|urllib|open\(|write|getattr|eval|exec\(|__import__')
        self.assertLess(C.LIMIT * C.TRIES * len(C.VARIANTS), 100)  # the step ends after 2 minutes


if __name__ == '__main__':
    unittest.main()
