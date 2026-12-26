use super::{
    HEADER, Kind, PAYLOAD_LIMIT, State, Vm, check_address, decode, endpoint, fetch, read,
    same_endpoint, serve,
    server::{CONNECTIONS, encode},
};
use crate::{
    local::{Acceptor, Listener, platform, vm_supervisor_identity},
    service::Shutdown,
};
use serde_json::{Value, json};
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Far more than any lookup may take, for a slow test machine.
const SOON: Duration = Duration::from_secs(20);

/// An address that nobody else uses, in a directory that lives as long as this.
pub(crate) struct Address {
    pub(crate) text: String,
    _dir: tempfile::TempDir,
}

impl Address {
    pub(crate) fn new() -> Self {
        let dir = crate::service::application::tests::private_temp();
        #[cfg(unix)]
        let text = dir.path().join("d").to_str().unwrap().to_owned();
        #[cfg(windows)]
        let text = {
            let mut nonce = [0; 16];
            getrandom::fill(&mut nonce).unwrap();
            format!(r"\\.\pipe\arxcovo-status-{}", hex::encode(nonce))
        };
        Self { text, _dir: dir }
    }

    pub(crate) fn bind(&self) -> Listener {
        Listener::bind(&endpoint(&self.text).unwrap()).unwrap()
    }

    /// After another listener has ended. On Windows the runtime still has to
    /// close its pipe then.
    pub(crate) async fn bind_again(&self) -> Listener {
        let deadline = Instant::now() + SOON;
        loop {
            match Listener::bind(&endpoint(&self.text).unwrap()) {
                Ok(listener) => return listener,
                Err(error) => assert!(Instant::now() < deadline, "{error:#}"),
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

pub(crate) fn temporary() -> Vm {
    Vm {
        id: "ab".repeat(16),
        kind: Kind::Temporary,
        state: State::Running,
        vcpus: 2,
        memory_mib: 2048,
        disk_gib: 20,
        internet: false,
        expires_in_seconds: Some(3599),
    }
}

pub(crate) fn kept() -> Vm {
    Vm {
        id: "cd".repeat(16),
        kind: Kind::Static,
        state: State::Stopped,
        vcpus: 4,
        memory_mib: 4096,
        disk_gib: 40,
        internet: true,
        expires_in_seconds: None,
    }
}

/// What a peer would send that puts `payload` in a correct frame.
fn frame(payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(payload.len()).unwrap();
    [&HEADER[..], &length.to_be_bytes(), payload].concat()
}

async fn decoded(bytes: &[u8]) -> Option<Vec<Vm>> {
    decode(bytes).await.ok()
}

#[tokio::test]
async fn a_frame_has_exactly_the_agreed_fields() {
    let bytes = encode(vec![temporary(), kept()]).unwrap();
    assert_eq!(&bytes[..8], b"ARXSVMS1");
    let payload: Value = serde_json::from_slice(&bytes[12..]).unwrap();
    assert_eq!(
        payload,
        json!({"vms": [
            {
                "id": "abababababababababababababababab", "kind": "temporary",
                "state": "running", "vcpus": 2, "memoryMiB": 2048, "diskGiB": 20,
                "internet": false, "expiresInSeconds": 3599,
            },
            {
                "id": "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd", "kind": "static",
                "state": "stopped", "vcpus": 4, "memoryMiB": 4096, "diskGiB": 40,
                "internet": true, "expiresInSeconds": null,
            },
        ]})
    );
    assert_eq!(decoded(&bytes).await, Some(vec![temporary(), kept()]));
    let none = encode(Vec::new()).unwrap();
    assert_eq!(decoded(&none).await, Some(Vec::new()));
    let failed = Vm {
        state: State::CleanupFailed,
        ..temporary()
    };
    let failed = serde_json::to_value(failed).unwrap();
    assert_eq!(failed["state"], "cleanup_failed");
}

#[tokio::test]
async fn only_a_whole_frame_of_this_version_is_taken() {
    let good = encode(vec![temporary()]).unwrap();
    for end in 0..good.len() {
        assert_eq!(decoded(&good[..end]).await, None, "{end}");
    }
    let mut longer = good.clone();
    longer.push(b' ');
    assert_eq!(decoded(&longer).await, None);
    let mut other_version = good.clone();
    other_version[7] = b'2';
    assert_eq!(decoded(&other_version).await, None);
    // What an MCP endpoint could say.
    assert_eq!(decoded(b"OK\n").await, None);

    // Spaces are valid JSON, so only the length can refuse the second one.
    let padded = |length: usize| {
        let mut payload = br#"{"vms":[]}"#.to_vec();
        payload.resize(length, b' ');
        frame(&payload)
    };
    assert_eq!(decoded(&padded(PAYLOAD_LIMIT)).await, Some(Vec::new()));
    assert_eq!(decoded(&padded(PAYLOAD_LIMIT + 1)).await, None);
    // A length that is a lie takes no memory.
    let lie = [&HEADER[..], &u32::MAX.to_be_bytes(), b"{}"].concat();
    assert_eq!(decoded(&lie).await, None);
}

#[tokio::test]
async fn a_payload_is_taken_only_in_its_exact_shape() {
    let good = json!({"vms": [temporary(), kept()]});
    assert!(decoded(&frame(good.to_string().as_bytes())).await.is_some());

    let long = "a".repeat(33);
    for (at, key, bad) in [
        (0, "id", json!("AB".repeat(16))),
        (0, "id", json!("ab")),
        (0, "id", json!(long)),
        (0, "id", json!("../../../../../../../../../../ab")),
        (0, "id", json!("cd".repeat(16))),
        (0, "kind", json!("static")),
        (0, "kind", json!("other")),
        (0, "state", json!("removed")),
        (0, "state", json!("stopped")),
        (1, "state", json!("cleanup_failed")),
        (0, "state", json!("Running")),
        (0, "vcpus", json!(0)),
        (0, "vcpus", json!(9)),
        (0, "vcpus", json!(2.5)),
        (0, "vcpus", json!("2")),
        (0, "memoryMiB", json!(-1)),
        (0, "memoryMiB", json!(8193)),
        (0, "diskGiB", json!(0)),
        (0, "diskGiB", json!(u64::MAX)),
        (0, "internet", json!(1)),
        (0, "expiresInSeconds", json!(null)),
        (0, "expiresInSeconds", json!(14_401)),
        (0, "expiresInSeconds", json!(-1)),
        (1, "expiresInSeconds", json!(60)),
        // Nothing else may come along.
        (0, "name", json!("apps")),
        (0, "reason", json!("deleted on request")),
        (1, "forwards", json!([])),
        (1, "image", json!(null)),
    ] {
        let mut payload = good.clone();
        payload["vms"][at][key] = bad.clone();
        let bytes = frame(payload.to_string().as_bytes());
        assert_eq!(decoded(&bytes).await, None, "{key} {bad}");
    }
    for key in [
        "id",
        "kind",
        "state",
        "vcpus",
        "memoryMiB",
        "diskGiB",
        "internet",
        "expiresInSeconds",
    ] {
        // Of the static VM, whose expiry is null but has to be there.
        let mut payload = good.clone();
        payload["vms"][1].as_object_mut().unwrap().remove(key);
        let bytes = frame(payload.to_string().as_bytes());
        assert_eq!(decoded(&bytes).await, None, "without {key}");
    }
    for payload in [
        "",
        "null",
        "[]",
        "{}",
        r#"{"vms":null}"#,
        r#"{"vms":[],"vms":[]}"#,
        r#"{"vms":[],"token":""}"#,
        r#"{"vms":[]}{"vms":[]}"#,
    ] {
        assert_eq!(decoded(&frame(payload.as_bytes())).await, None, "{payload}");
    }
}

#[test]
fn a_server_sends_nothing_that_its_client_would_refuse() {
    let second = Vm {
        id: "ef".repeat(16),
        ..temporary()
    };
    for bad in [
        vec![temporary(), second.clone()],
        vec![temporary(), kept(), second],
        vec![Vm {
            id: "/state/vms".into(),
            ..temporary()
        }],
        vec![Vm {
            expires_in_seconds: None,
            ..temporary()
        }],
        vec![Vm {
            disk_gib: u32::MAX,
            ..kept()
        }],
    ] {
        assert!(encode(bad).is_err());
    }
}

#[tokio::test]
async fn each_lookup_gets_the_vms_of_that_moment_until_the_server_stops() {
    let address = Address::new();
    assert_eq!(fetch(&address.text).await, None);

    let lifetime = Arc::new(AtomicU32::new(100));
    let stop = Shutdown::default();
    let left = lifetime.clone();
    let vms = move || {
        Some(vec![Vm {
            expires_in_seconds: Some(left.fetch_sub(1, Ordering::Relaxed)),
            ..temporary()
        }])
    };
    let server = tokio::spawn(serve(address.bind(), vms, stop.clone()));
    for expected in (91..=100).rev() {
        let vms = fetch(&address.text).await.expect("an answer");
        assert_eq!(vms[0].expires_in_seconds, Some(expected));
    }

    // A second server cannot take the endpoint, and does not end the first.
    assert!(Listener::bind(&endpoint(&address.text).unwrap()).is_err());
    assert!(fetch(&address.text).await.is_some());

    stop.cancel();
    tokio::time::timeout(SOON, server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(fetch(&address.text).await, None);
    #[cfg(unix)]
    assert!(!Path::new(&address.text).exists());
    // Its endpoint is free for the next start.
    drop(address.bind_again().await);
}

#[tokio::test]
async fn peers_that_leave_or_stay_silent_hold_nobody_up() {
    let address = Address::new();
    let stop = Shutdown::default();
    let vms = || Some(vec![kept()]);
    let server = tokio::spawn(serve(address.bind(), vms, stop.clone()));
    let config = || super::ClientConfig {
        address: address.text.clone(),
        expected_server_identity: vm_supervisor_identity().unwrap(),
        token: String::new(),
    };
    for _ in 0..3 {
        drop(platform::connect(&config()).await.unwrap());
    }
    // None of these reads its answer or says anything.
    let mut silent = Vec::new();
    for _ in 0..CONNECTIONS {
        silent.push(platform::connect(&config()).await.unwrap());
    }
    // Nor does it matter what a peer sends: it is not read.
    let mut talking = platform::connect(&config()).await.unwrap();
    let _ = talking.write_all(b"ARX1 stop everything\n").await;

    let deadline = Instant::now() + SOON;
    while fetch(&address.text).await != Some(vec![kept()]) {
        assert!(Instant::now() < deadline);
    }
    assert!(!server.is_finished());
    stop.cancel();
    tokio::time::timeout(SOON, server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn busy_vms_are_asked_again_but_not_for_long() {
    let address = Address::new();
    let stop = Shutdown::default();
    let busy = Arc::new(AtomicUsize::new(3));
    let left = busy.clone();
    let vms = move || {
        let more = left.load(Ordering::Relaxed);
        left.store(more.saturating_sub(1), Ordering::Relaxed);
        (more == 0).then(Vec::new)
    };
    let server = tokio::spawn(serve(address.bind(), vms, stop.clone()));
    assert_eq!(fetch(&address.text).await, Some(Vec::new()));
    assert_eq!(busy.load(Ordering::Relaxed), 0);

    busy.store(usize::MAX, Ordering::Relaxed);
    let started = Instant::now();
    assert_eq!(fetch(&address.text).await, None);
    assert!(started.elapsed() < SOON);
    busy.store(0, Ordering::Relaxed);
    let deadline = Instant::now() + SOON;
    while fetch(&address.text).await.is_none() {
        assert!(Instant::now() < deadline);
    }
    stop.cancel();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_peer_that_never_answers_or_answers_wrongly_is_no_answer() {
    let address = Address::new();
    let mut listener = address.bind();
    // It connects, but nobody accepts or writes.
    let started = Instant::now();
    assert_eq!(fetch(&address.text).await, None);
    assert!(started.elapsed() < SOON);
    let _ = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;

    // One that stops in the middle of its frame, and one of another protocol.
    let good = encode(vec![kept()]).unwrap();
    for (bytes, stays) in [(good[..20].to_vec(), true), (b"OK\n".to_vec(), false)] {
        let peer = async {
            let mut stream = loop {
                if let Some(stream) = listener.accept().await.unwrap() {
                    break stream;
                }
            };
            stream.write_all(&bytes).await.unwrap();
            if stays {
                // Until the client gives up.
                let _ = tokio::time::timeout(SOON, stream.read(&mut [0])).await;
            }
        };
        let (answer, ()) = tokio::join!(fetch(&address.text), peer);
        assert_eq!(answer, None);
    }
}

#[tokio::test]
async fn the_other_end_must_be_this_login() {
    #[cfg(unix)]
    let stranger = "4294967294";
    #[cfg(windows)]
    let stranger = "S-1-5-18";
    let address = Address::new();
    let stop = Shutdown::default();
    let server = tokio::spawn(serve(address.bind(), || Some(Vec::new()), stop.clone()));
    let refused = read(&address.text, stranger.into()).await.unwrap_err();
    assert_eq!(refused.to_string(), "endpoint identity mismatch");
    assert_eq!(fetch(&address.text).await, Some(Vec::new()));
    stop.cancel();
    server.await.unwrap().unwrap();

    // On Windows the pipe's access list refuses other logins, before `accept`.
    #[cfg(unix)]
    {
        let mut other = endpoint(&address.text).unwrap();
        other.client_identity = stranger.into();
        let stop = Shutdown::default();
        let listener = Listener::bind(&other).unwrap();
        let server = tokio::spawn(serve(listener, || Some(Vec::new()), stop.clone()));
        assert_eq!(fetch(&address.text).await, None);
        stop.cancel();
        server.await.unwrap().unwrap();
    }
}

/// What is there already is neither used nor removed, by either end.
#[cfg(unix)]
#[tokio::test]
async fn files_and_links_at_the_address_stay_as_they_are() {
    let address = Address::new();
    let path = Path::new(&address.text);
    std::fs::write(path, "mine").unwrap();
    assert!(Listener::bind(&endpoint(&address.text).unwrap()).is_err());
    assert_eq!(fetch(&address.text).await, None);
    assert_eq!(std::fs::read(path).unwrap(), b"mine");

    let target = path.with_file_name("target");
    std::fs::rename(path, &target).unwrap();
    std::os::unix::fs::symlink(&target, path).unwrap();
    assert!(Listener::bind(&endpoint(&address.text).unwrap()).is_err());
    assert_eq!(fetch(&address.text).await, None);
    assert_eq!(std::fs::read(&target).unwrap(), b"mine");
    std::fs::remove_file(path).unwrap();

    // Others may not reach the directory either.
    let shared = <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o750);
    std::fs::set_permissions(path.parent().unwrap(), shared).unwrap();
    assert!(Listener::bind(&endpoint(&address.text).unwrap()).is_err());
    assert_eq!(fetch(&address.text).await, None);
}

#[test]
fn an_address_is_local_and_not_the_installed_services() {
    let address = Address::new();
    check_address(&address.text).unwrap();
    let layout = crate::service::layout::Layout::system().unwrap();
    let service = layout.endpoint().to_str().unwrap();
    assert!(check_address(service).is_err());
    assert!(same_endpoint(layout.endpoint(), service));
    assert_eq!(
        same_endpoint(Path::new("/A/b"), "/a/B"),
        cfg!(windows),
        "only Windows pipe names ignore case"
    );
    #[cfg(windows)]
    assert!(check_address(&service.replace("arxd", "ArXd")).is_err());
    for bad in [
        "",
        "/",
        "s",
        "./s",
        "/run/../s",
        "/run//s",
        "/run/s/",
        "127.0.0.1:80",
        "http://127.0.0.1/",
        r"\\host\pipe\arxcovo-x",
        r"\\.\pipe\other",
        r"\\.\pipe\arxcovo-",
        r"\\.\pipe\arxcovo-a\b",
    ] {
        assert!(check_address(bad).is_err(), "{bad}");
    }
    assert!(check_address(&format!("/{}", "a".repeat(100))).is_err());
}
