//! Inject queued stops and ptrace results without tracing a live process.
use super::*;

const SYSCALL: i32 = (SIGTRAP | 0x80) << 8 | 0x7f;
const CLONE: i32 = PTRACE_EVENT_CLONE << 16 | SIGTRAP << 8 | 0x7f;
const SIGNAL: i32 = 15 << 8 | 0x7f;
pub(super) const STOPS: [(i32, usize); 3] = [
    (SYSCALL, PTRACE_GET_SYSCALL_INFO),
    (CLONE, PTRACE_GETEVENTMSG),
    (SIGNAL, PTRACE_SYSCALL),
];

fn completed() -> Witness {
    Witness {
        pid: 10,
        candidate: 20,
        clients: BTreeSet::from([20, 21, 22]),
        threads: [10, 11, 20, 21, 22].map(|tid| (tid, None)).into(),
        connections: vec![Connection {
            received: 224,
            eof_at: 10,
            rechecks: 2,
            client_closed_at: 11,
            ..Connection::default()
        }],
        ..Witness::default()
    }
}

fn exit_group(code: u64) -> [u64; 12] {
    let mut info = [0; 12];
    info[0] = 0xc000_003e_0000_0001;
    info[3] = 231;
    info[4] = code;
    info
}

pub(super) fn exiting() -> Witness {
    let mut w = completed();
    w.record_syscall(20, 80, &exit_group(3)).unwrap();
    w
}

fn refused(mut w: Witness, tid: i32, detaching: bool, error: isize) {
    for (stop, request) in STOPS {
        let before = w.unknown;
        w.event(tid, stop, detaching, |op, _, _, _| {
            if op == request || op == PTRACE_DETACH && request == PTRACE_SYSCALL {
                error
            } else {
                0
            }
        })
        .unwrap();
        assert_eq!(w.unknown, before + 1);
        assert_eq!(w.client_teardown_esrch, 0);
        assert!(w.exiting_siblings.is_empty());
        if detaching {
            w.threads.insert(tid, None);
        }
    }
}

#[test]
fn only_candidate_siblings_after_leader_exit_group_three() {
    for tid in [10, 11, 20] {
        refused(exiting(), tid, false, ESRCH);
    }
    refused(completed(), 21, false, ESRCH);
    refused(exiting(), 21, true, ESRCH);
    refused(exiting(), 21, false, -5);
    for (tid, nr, code) in [(20, 231, 0), (20, 60, 3), (21, 231, 3), (10, 231, 3)] {
        let mut w = completed();
        let mut info = exit_group(code);
        info[3] = nr;
        w.record_syscall(tid, 80, &info).unwrap();
        refused(w, 22, false, ESRCH);
    }
    for (size, header) in [
        (79, 0xc000_003e_0000_0001),
        (80, 1),
        (80, 0xc000_003e_0000_0003),
    ] {
        let mut w = completed();
        let mut info = exit_group(3);
        info[0] = header;
        w.record_syscall(20, size, &info).unwrap();
        assert_eq!(w.unknown, 1);
        refused(w, 21, false, ESRCH);
    }
}

#[test]
fn incomplete_exchange_never_defers_esrch() {
    for missing in 0..5 {
        let mut w = exiting();
        match missing {
            0 => w.connections[0].received = 223,
            1 => w.connections[0].eof_at = 0,
            2 => w.connections[0].rechecks = 1,
            3 => w.connections[0].client_closed_at = 0,
            _ => w.connections.clear(),
        }
        refused(w, 21, false, ESRCH);
    }
}

#[test]
fn teardown_cannot_erase_an_unexpected_receive_or_close() {
    for call in [[47, 9, 0, RECEIVE_FLAGS], [3, 9, 0, 0]] {
        let mut w = completed();
        w.connections[0] = Connection {
            client_tid: 20,
            client_fd: 9,
            send_entered: true,
            ..Connection::default()
        };
        w.client_exit(20, call, 0).unwrap();
        assert_eq!(w.unknown, 1);
        let recv = [47, 9, 0, RECEIVE_FLAGS];
        w.client_exit(20, recv, 224).unwrap();
        w.client_exit(20, recv, 0).unwrap();
        for _ in 0..2 {
            w.client_exit(20, [55, 9, 1, 57], 0).unwrap();
        }
        w.client_exit(20, [3, 9, 0, 0], 0).unwrap();
        w.record_syscall(20, 80, &exit_group(3)).unwrap();
        w.event(21, SYSCALL, false, |_, _, _, _| ESRCH).unwrap();
        w.event(21, 0x300, false, ptrace).unwrap();
        assert_eq!((w.unknown, w.client_teardown_esrch), (1, 1));
    }
}

#[test]
fn unexpected_or_missing_terminal_status_fails() {
    for (tid, status) in [(21, SIGNAL), (21, 9), (21, 0x100), (20, 9), (20, 0x100)] {
        let mut w = exiting();
        w.event(21, SYSCALL, false, |_, _, _, _| ESRCH).unwrap();
        w.event(tid, status, false, |_, _, _, _| 0).unwrap();
        assert_eq!(w.unknown, 1);
        if status == SIGNAL {
            w.event(21, 0x300, false, ptrace).unwrap();
            assert_eq!(w.unknown, 1);
        }
    }
    let mut w = exiting();
    for tid in [21, 22] {
        w.event(tid, SYSCALL, false, |_, _, _, _| ESRCH).unwrap();
    }
    w.event(20, 0x300, false, ptrace).unwrap();
    w.event(22, 0x300, true, ptrace).unwrap();
    assert_eq!(w.exiting_siblings, BTreeSet::from([21]));
    assert_eq!((w.unknown, w.client_teardown_esrch), (0, 2));
    let report = w.report();
    assert!(report.contains("\"unknown\":1,"));
    assert!(report.contains("\"detached\":false,"));
}
