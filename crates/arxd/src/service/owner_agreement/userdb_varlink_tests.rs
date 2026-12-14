use super::*;
use std::{
    io::{Read, Write},
    os::unix::net::UnixListener,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
    thread::JoinHandle,
    time::{Duration, Instant},
};

fn message(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn user_record(name: &str, uid: u32, gid: Option<u32>) -> Value {
    let mut record = json!({
        "userName": name,
        "uid": uid,
        "disposition": "regular",
        "shell": "/bin/bash",
    });
    if let Some(gid) = gid {
        record["gid"] = json!(gid);
    }
    record
}

fn record_reply(record: &Value) -> Vec<u8> {
    message(&json!({ "parameters": { "record": record, "incomplete": false } }))
}

fn user_reply(name: &str, uid: u32, gid: Option<u32>) -> Vec<u8> {
    record_reply(&user_record(name, uid, gid))
}

fn owner() -> User {
    User {
        name: "owner".into(),
        uid: 1000,
        gid: 1000,
        shell: "/bin/bash".into(),
    }
}

fn group_reply(name: &str, gid: u32) -> Vec<u8> {
    message(&json!({ "parameters": { "record": { "groupName": name, "gid": gid } } }))
}

fn error(name: &str) -> Vec<u8> {
    message(&json!({ "error": format!("io.systemd.UserDatabase.{name}"), "parameters": {} }))
}

fn membership(user: &str, group: &str, continues: bool) -> Vec<u8> {
    let mut reply = json!({ "parameters": { "userName": user, "groupName": group } });
    if continues {
        reply["continues"] = json!(true);
    }
    message(&reply)
}

/// The decoded answer, `None` when it refuses.
fn decode(query: Query<'_>, messages: &[Vec<u8>]) -> Option<Answer> {
    let views: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();
    answer(query, &views).ok()
}

#[test]
fn every_call_names_the_multiplexer_and_its_one_method() {
    for (query, method, parameters, more) in [
        (
            Query::UserName("owner"),
            "GetUserRecord",
            json!({ "userName": "owner", "service": SERVICE }),
            false,
        ),
        (
            Query::Uid(1000),
            "GetUserRecord",
            json!({ "uid": 1000, "service": SERVICE }),
            false,
        ),
        (
            Query::GroupName("sudo"),
            "GetGroupRecord",
            json!({ "groupName": "sudo", "service": SERVICE }),
            false,
        ),
        (
            Query::Gid(27),
            "GetGroupRecord",
            json!({ "gid": 27, "service": SERVICE }),
            false,
        ),
        (
            Query::Memberships("owner"),
            "GetMemberships",
            json!({ "userName": "owner", "service": SERVICE }),
            true,
        ),
    ] {
        let bytes = encode(query).unwrap();
        let (last, body) = bytes.split_last().unwrap();
        assert_eq!(*last, 0);
        assert!(!body.contains(&0));
        let value: Value = serde_json::from_slice(body).unwrap();
        assert_eq!(
            value["method"],
            json!(format!("io.systemd.UserDatabase.{method}"))
        );
        assert_eq!(value["parameters"], parameters);
        assert_eq!(value.get("more").is_some(), more, "{query:?}");
        if more {
            assert_eq!(value["more"], json!(true));
        }
    }
    assert_eq!(SERVICE, "io.systemd.Multiplexer");
    assert_eq!(MULTIPLEXER, "/run/systemd/userdb/io.systemd.Multiplexer");
}

#[test]
fn a_record_must_be_the_one_asked_for() {
    let owner = Answer::User(owner());
    assert_eq!(
        decode(
            Query::UserName("owner"),
            &[user_reply("owner", 1000, Some(1000))]
        ),
        Some(owner.clone())
    );
    assert_eq!(
        decode(Query::Uid(1000), &[user_reply("owner", 1000, Some(1000))]),
        Some(owner.clone())
    );
    // Without `gid`, the primary group is the UID.
    assert_eq!(
        decode(Query::UserName("owner"), &[user_reply("owner", 1000, None)]),
        Some(owner)
    );
    assert_eq!(
        decode(Query::GroupName("sudo"), &[group_reply("sudo", 27)]),
        Some(Answer::Group(Group {
            name: "sudo".into(),
            gid: 27
        }))
    );
    for (query, reply) in [
        (
            Query::UserName("owner"),
            user_reply("other", 1000, Some(1000)),
        ),
        (Query::Uid(1000), user_reply("owner", 1001, Some(1000))),
        (Query::UserName("owner"), group_reply("owner", 1000)),
        (Query::GroupName("sudo"), group_reply("wheel", 27)),
        (Query::Gid(27), group_reply("sudo", 28)),
        (Query::Gid(27), user_reply("sudo", 27, None)),
        (
            Query::UserName("owner"),
            user_reply("owner", u32::MAX, None),
        ),
        (Query::UserName("o:wner"), user_reply("o:wner", 1000, None)),
    ] {
        assert!(decode(query, &[reply]).is_none(), "{query:?}");
    }
}

#[test]
fn only_no_record_found_is_a_definitive_negative() {
    for query in [
        Query::UserName("owner"),
        Query::Uid(1000),
        Query::GroupName("sudo"),
        Query::Gid(27),
    ] {
        assert_eq!(
            decode(query, &[error("NoRecordFound")]),
            Some(Answer::Absent)
        );
        for other in [
            "ServiceNotAvailable",
            "BadService",
            "ConflictingRecordFound",
            "EnumerationNotSupported",
        ] {
            assert!(decode(query, &[error(other)]).is_none(), "{other}");
        }
        assert!(
            decode(
                query,
                &[message(
                    &json!({ "error": "org.varlink.service.MethodNotFound" })
                )]
            )
            .is_none()
        );
    }
    assert_eq!(
        decode(Query::Memberships("owner"), &[error("NoRecordFound")]),
        Some(Answer::Memberships(Vec::new()))
    );
    assert!(decode(Query::Memberships("owner"), &[error("ServiceNotAvailable")]).is_none());
}

#[test]
fn malformed_or_unexpected_messages_refuse() {
    let q = Query::UserName("owner");
    for bad in [
        b"".to_vec(),
        b"null".to_vec(),
        b"[]".to_vec(),
        b"{\"parameters\":".to_vec(),
        message(&json!({ "parameters": [] })),
        message(&json!({ "parameters": {}, "extra": 1 })),
        message(&json!({ "parameters": { "record": {} } })),
        message(
            &json!({ "parameters": { "record": { "userName": "owner", "uid": 1000 }, "x": 1 } }),
        ),
        message(
            &json!({ "parameters": { "record": { "userName": "owner", "uid": 1000 }, "incomplete": 1 } }),
        ),
        message(&json!({ "parameters": { "record": { "userName": "owner", "uid": "1000" } } })),
        message(&json!({ "parameters": { "record": { "userName": "owner", "uid": -1 } } })),
        message(&json!({ "parameters": { "record": { "userName": "", "uid": 1000 } } })),
        message(&json!({ "continues": "yes", "parameters": {} })),
    ] {
        assert!(
            decode(q, std::slice::from_ref(&bad)).is_none(),
            "{:?}",
            String::from_utf8_lossy(&bad)
        );
    }
    // A single-record call never continues, and nothing ends without a reply.
    let mut continued: Value = serde_json::from_slice(&user_reply("owner", 1000, None)).unwrap();
    continued["continues"] = json!(true);
    assert!(decode(q, &[message(&continued)]).is_none());
    assert!(decode(q, &[message(&continued), user_reply("owner", 1000, None)]).is_none());
    assert!(decode(q, &[]).is_none());
    // A definitive negative never continues.
    let mut negative: Value = serde_json::from_slice(&error("NoRecordFound")).unwrap();
    negative["continues"] = json!(true);
    assert!(decode(q, &[message(&negative)]).is_none());
}

#[test]
fn the_login_shell_is_kept_and_must_be_well_formed() {
    let mut zsh = user_record("owner", 1000, Some(1000));
    zsh["shell"] = json!("/usr/bin/zsh");
    for query in [Query::UserName("owner"), Query::Uid(1000)] {
        assert_eq!(
            decode(query, &[record_reply(&zsh)]),
            Some(Answer::User(User {
                shell: "/usr/bin/zsh".into(),
                ..owner()
            }))
        );
    }
    // A per-machine section without a shell leaves the record's own.
    let mut sectioned = user_record("owner", 1000, Some(1000));
    sectioned["perMachine"] = json!([{ "matchMachineId": ["0"], "memberOf": ["users"] }]);
    assert_eq!(
        decode(Query::UserName("owner"), &[record_reply(&sectioned)]),
        Some(Answer::User(owner()))
    );
    let base = user_record("owner", 1000, Some(1000));
    let mut bad = Vec::new();
    // Absent: systemd's fallback is build- and disposition-dependent.
    let mut absent = base.clone();
    absent.as_object_mut().unwrap().remove("shell");
    bad.push(absent);
    for shell in [
        json!(""),
        json!(null),
        json!(1),
        json!(true),
        json!(["/bin/bash"]),
        json!({ "path": "/bin/bash" }),
        json!(" /bin/bash"),
        json!("/bin/bash "),
        json!("/bin/ba:sh"),
        json!("/bin/ba\nsh"),
        json!("/bin/ba\u{0}sh"),
        json!(format!("/{}", "a".repeat(SHELL_BYTES))),
    ] {
        let mut record = base.clone();
        record["shell"] = shell;
        bad.push(record);
    }
    // A per-machine shell override, or a malformed per-machine list.
    for sections in [
        json!([{ "matchMachineId": ["0"], "shell": "/bin/sh" }]),
        json!(["x"]),
        json!({ "shell": "/bin/sh" }),
    ] {
        let mut record = base.clone();
        record["perMachine"] = sections;
        bad.push(record);
    }
    for record in &bad {
        for query in [Query::UserName("owner"), Query::Uid(1000)] {
            assert!(decode(query, &[record_reply(record)]).is_none(), "{record}");
        }
    }
}

#[test]
fn memberships_are_the_streamed_replies_for_this_user_only() {
    let q = Query::Memberships("owner");
    assert_eq!(
        decode(
            q,
            &[
                membership("owner", "users", true),
                membership("owner", "sudo", false)
            ]
        ),
        Some(Answer::Memberships(vec!["users".into(), "sudo".into()]))
    );
    assert_eq!(
        decode(q, &[membership("owner", "users", false)]),
        Some(Answer::Memberships(vec!["users".into()]))
    );
    for bad in [
        // Another user, a duplicate, an unterminated stream, an error after
        // replies, or an extra key.
        vec![membership("other", "users", false)],
        vec![
            membership("owner", "users", true),
            membership("owner", "users", false),
        ],
        vec![membership("owner", "users", true)],
        vec![membership("owner", "users", true), error("NoRecordFound")],
        vec![
            membership("owner", "users", true),
            error("ServiceNotAvailable"),
        ],
        vec![message(
            &json!({ "parameters": { "userName": "owner", "groupName": "users", "x": 1 } }),
        )],
        vec![message(&json!({ "parameters": { "userName": "owner" } }))],
    ] {
        assert!(decode(q, &bad).is_none());
    }
    let many: Vec<Vec<u8>> = (0..=MEMBERSHIPS)
        .map(|i| membership("owner", &format!("g{i}"), i < MEMBERSHIPS))
        .collect();
    assert!(decode(q, &many).is_none());
}

/// What the mock multiplexer does after reading one whole request.
enum Act {
    /// Write these bytes in two halves, then hold the connection open.
    Reply(Vec<u8>),
    /// Write these bytes at once, then hold the connection open.
    Whole(Vec<u8>),
    /// Write all but the last `n` bytes, pause until the client has read
    /// them, then write the rest in one final write.
    Tail(Vec<u8>, usize),
    /// Close without replying.
    Close,
    /// Never answer.
    Stall,
}

struct Mock {
    dir: PathBuf,
    path: PathBuf,
    request: std::sync::mpsc::Receiver<Vec<u8>>,
    // Dropped to let the server close its end.
    done: Option<std::sync::mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Mock {
    fn endpoint(&self) -> Endpoint<'_> {
        Endpoint {
            path: self.path.to_str().unwrap(),
            owner: rustix::process::getuid().as_raw(),
        }
    }

    fn request(&self) -> Value {
        let bytes = self.request.recv_timeout(Duration::from_secs(5)).unwrap();
        let (last, body) = bytes.split_last().unwrap();
        assert_eq!(*last, 0);
        serde_json::from_slice(body).unwrap()
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        // Release a held connection, unblock a server still waiting to
        // accept, then remove the directory.
        drop(self.done.take());
        let _ = std::os::unix::net::UnixStream::connect(&self.path);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn scratch() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "arx-userdb-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// One listener at a fresh socket path; it serves one connection with `act`.
fn mock(act: Act) -> Mock {
    let dir = scratch();
    let path = dir.join("io.systemd.Multiplexer");
    let listener = UnixListener::bind(&path).unwrap();
    let (send, request) = std::sync::mpsc::channel();
    let (done, hold) = std::sync::mpsc::channel::<()>();
    let thread = std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let mut bytes = Vec::new();
        let mut byte = [0; 1];
        while stream.read(&mut byte).is_ok_and(|n| n == 1) {
            bytes.push(byte[0]);
            if byte[0] == 0 {
                break;
            }
        }
        let _ = send.send(bytes);
        match act {
            Act::Reply(reply) => {
                let (first, second) = reply.split_at(reply.len() / 2);
                let _ = stream.write_all(first);
                let _ = stream.flush();
                std::thread::sleep(Duration::from_millis(10));
                let _ = stream.write_all(second);
            }
            Act::Whole(reply) => {
                let _ = stream.write_all(&reply);
            }
            Act::Tail(reply, n) => {
                let (head, tail) = reply.split_at(reply.len() - n);
                let _ = stream.write_all(head);
                let _ = stream.flush();
                std::thread::sleep(Duration::from_millis(100));
                let _ = stream.write_all(tail);
            }
            Act::Close => return,
            Act::Stall => {}
        }
        // Hold the stream open until the test is done with it.
        let _ = hold.recv();
    });
    Mock {
        dir,
        path,
        request,
        done: Some(done),
        thread: Some(thread),
    }
}

fn framed(messages: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for m in messages {
        out.extend_from_slice(m);
        out.push(0);
    }
    out
}

fn soon(ms: u64) -> Ns {
    now().unwrap() + ms * 1_000_000
}

#[test]
fn a_matching_record_over_the_socket_is_an_answer() {
    let server = mock(Act::Reply(framed(&[user_reply("owner", 1000, Some(1000))])));
    let answer = query(server.endpoint(), Query::UserName("owner"), soon(5_000));
    assert_eq!(answer.ok(), Some(Answer::User(owner())));
    let request = server.request();
    assert_eq!(
        request["method"],
        json!("io.systemd.UserDatabase.GetUserRecord")
    );
    assert_eq!(request["parameters"]["service"], json!(SERVICE));
}

#[test]
fn no_record_found_over_the_socket_is_absent() {
    let server = mock(Act::Reply(framed(&[error("NoRecordFound")])));
    assert_eq!(
        query(server.endpoint(), Query::GroupName("sudo"), soon(5_000)).ok(),
        Some(Answer::Absent)
    );
}

#[test]
fn streamed_memberships_arrive_whole() {
    let server = mock(Act::Reply(framed(&[
        membership("owner", "users", true),
        membership("owner", "sudo", false),
    ])));
    assert_eq!(
        query(server.endpoint(), Query::Memberships("owner"), soon(5_000)).ok(),
        Some(Answer::Memberships(vec!["users".into(), "sudo".into()]))
    );
    assert_eq!(server.request()["more"], json!(true));
}

#[test]
fn a_hidden_userdb_failure_over_the_socket_refuses() {
    for act in [
        Act::Reply(framed(&[error("ServiceNotAvailable")])),
        Act::Reply(framed(&[error("BadService")])),
        Act::Close,
        // A reply without its terminator never completes.
        Act::Reply(user_reply("owner", 1000, None)),
        // Bytes after the final reply.
        Act::Whole(framed(&[
            user_reply("owner", 1000, None),
            error("NoRecordFound"),
        ])),
    ] {
        let server = mock(act);
        assert!(query(server.endpoint(), Query::UserName("owner"), soon(500)).is_err());
    }
}

#[test]
fn a_stalled_multiplexer_refuses_at_the_deadline() {
    let server = mock(Act::Stall);
    let started = Instant::now();
    assert!(query(server.endpoint(), Query::UserName("owner"), soon(100)).is_err());
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn a_missing_foreign_or_non_socket_endpoint_refuses() {
    // No socket at all.
    let dir = scratch();
    let missing = dir.join("io.systemd.Multiplexer");
    let uid = rustix::process::getuid().as_raw();
    let endpoint = Endpoint {
        path: missing.to_str().unwrap(),
        owner: uid,
    };
    assert!(query(endpoint, Query::UserName("owner"), soon(500)).is_err());
    // A regular file at the name.
    std::fs::write(&missing, b"").unwrap();
    assert!(query(endpoint, Query::UserName("owner"), soon(500)).is_err());
    let _ = std::fs::remove_dir_all(&dir);
    // A listener owned by another UID than the expected one.
    let server = mock(Act::Reply(framed(&[user_reply("owner", 1000, None)])));
    let foreign = Endpoint {
        owner: uid.wrapping_add(1),
        ..server.endpoint()
    };
    assert!(query(foreign, Query::UserName("owner"), soon(500)).is_err());
    // An expired deadline refuses before connecting.
    let server = mock(Act::Reply(framed(&[user_reply("owner", 1000, None)])));
    assert!(query(server.endpoint(), Query::UserName("owner"), 0).is_err());
}

/// `reply` padded with JSON whitespace to exactly `framed` bytes, its `\0`
/// terminator included.
fn padded_reply(mut reply: Vec<u8>, framed: usize) -> Vec<u8> {
    assert!(reply.len() < framed);
    reply.resize(framed - 1, b' ');
    reply.push(0);
    reply
}

fn padded(framed: usize) -> Vec<u8> {
    padded_reply(user_reply("owner", 1000, Some(1000)), framed)
}

#[test]
fn a_frame_at_the_cap_including_its_terminator_is_an_answer() {
    let frame = padded(MESSAGE_BYTES);
    assert_eq!(frame.len(), MESSAGE_BYTES);
    for act in [
        Act::Whole(frame.clone()),
        Act::Reply(frame.clone()),
        Act::Tail(frame, 100),
    ] {
        let server = mock(act);
        assert_eq!(
            query(server.endpoint(), Query::UserName("owner"), soon(5_000)).ok(),
            Some(Answer::User(owner()))
        );
    }
}

#[test]
fn a_frame_one_byte_over_the_cap_refuses_before_decoding() {
    let frame = padded(MESSAGE_BYTES + 1);
    assert_eq!(frame.len(), MESSAGE_BYTES + 1);
    // The final read carries the terminator across the cap: the held
    // remainder is under the cap until then.
    for act in [
        Act::Tail(frame.clone(), 100),
        Act::Tail(frame.clone(), 1),
        Act::Whole(frame.clone()),
        Act::Reply(frame),
    ] {
        let server = mock(act);
        assert!(query(server.endpoint(), Query::UserName("owner"), soon(5_000)).is_err());
    }
    // A later frame in a stream is measured the same way.
    let mut stream = framed(&[membership("owner", "users", true)]);
    let last = membership("owner", "sudo", false);
    let mut over = stream.clone();
    over.extend_from_slice(&padded_reply(last.clone(), MESSAGE_BYTES + 1));
    let server = mock(Act::Tail(over, 100));
    assert!(query(server.endpoint(), Query::Memberships("owner"), soon(5_000)).is_err());
    stream.extend_from_slice(&padded_reply(last, MESSAGE_BYTES));
    let server = mock(Act::Tail(stream, 100));
    assert_eq!(
        query(server.endpoint(), Query::Memberships("owner"), soon(5_000)).ok(),
        Some(Answer::Memberships(vec!["users".into(), "sudo".into()]))
    );
}
