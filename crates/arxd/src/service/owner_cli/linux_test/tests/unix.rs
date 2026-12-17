#![forbid(unsafe_code)]

use super::*;
use crate::local::{ClientConfig, LoadedClient};
use std::{
    os::unix::{fs::PermissionsExt, net::UnixListener as StdUnixListener},
    path::Path,
};
use tokio::net::{UnixListener, UnixStream};

fn private_dir() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        std::fs::metadata(directory.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    directory
}

async fn pair() -> (tempfile::TempDir, UnixStream, UnixStream) {
    let directory = private_dir();
    let socket = directory.path().join("control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let client = UnixStream::connect(socket).await.unwrap();
    let (server, _) = listener.accept().await.unwrap();
    (directory, client, server)
}

fn control_client(directory: &Path, socket: &Path, uid: &str) -> LoadedClient {
    let path = directory.join("client.json");
    std::fs::write(
        &path,
        json!({
            "address": socket,
            "expected_server_identity": uid,
            "token": TOKEN,
        })
        .to_string(),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    ClientConfig::load(&path).unwrap()
}

#[tokio::test]
async fn control_client_refuses_non_root_server_before_sending_credentials() {
    if rustix::process::geteuid().is_root() {
        eprintln!("non-root listener fixture requires an unprivileged test process");
        return;
    }
    let directory = private_dir();
    let endpoint = directory.path().join("arxd.sock");
    let listener = UnixListener::bind(&endpoint).unwrap();
    std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o600)).unwrap();
    let client = control_client(directory.path(), &endpoint, "0");
    let request = Request::Qualify.encode().unwrap();
    let (outcome, observed) = tokio::join!(
        send_request(&client, &endpoint, Verb::Qualify, &request),
        tokio::time::timeout(TIMEOUT, async {
            let (mut server, _) = listener.accept().await.unwrap();
            server.read(&mut [0]).await.unwrap()
        }),
    );
    assert_eq!(outcome.outcome, Outcome::Refused);
    assert_eq!(observed.unwrap(), 0);
}

#[tokio::test]
async fn control_client_rejects_invalid_configuration_before_connecting() {
    let directory = private_dir();
    let endpoint = directory.path().join("arxd.sock");
    let listener = StdUnixListener::bind(&endpoint).unwrap();
    listener.set_nonblocking(true).unwrap();
    std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o600)).unwrap();
    let request = Request::Qualify.encode().unwrap();
    let other_path = directory.path().join("other.sock");
    let uid = rustix::process::geteuid().as_raw().max(1).to_string();

    for (client, installed_endpoint) in [
        (
            control_client(directory.path(), &endpoint, "0").with_test_delegation(),
            endpoint.as_path(),
        ),
        (
            control_client(directory.path(), &endpoint, "0"),
            other_path.as_path(),
        ),
        (
            control_client(directory.path(), &endpoint, &uid),
            endpoint.as_path(),
        ),
    ] {
        assert_eq!(
            send_request(&client, installed_endpoint, Verb::Qualify, &request)
                .await
                .outcome,
            Outcome::Refused
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[tokio::test]
async fn real_socket_exchanges_all_five_outcomes() {
    for (verb, input, outcome) in [
        (Verb::Qualify, String::new(), Outcome::Qualified),
        (Verb::Activate, signed(Purpose::Activate), Outcome::Active),
        (Verb::Revoke, signed(Purpose::Revoke), Outcome::Revoked),
        (Verb::Qualify, String::new(), Outcome::Refused),
        (Verb::Qualify, String::new(), Outcome::Unconfirmed),
    ] {
        let (_directory, mut client, mut server) = pair().await;
        let frame = verb.request(input.as_bytes()).unwrap().encode().unwrap();
        let (actual, ()) = tokio::join!(exchange(&mut client, TOKEN, verb, &frame), async {
            authenticate(&mut server).await;
            let request = Request::read(&mut server).await.unwrap();
            assert_eq!(request.verb(), verb);
            let signed_record = match request {
                Request::Qualify | Request::Readback { .. } => None,
                Request::Activate { record } => Some((record, Purpose::Activate)),
                Request::Revoke { record } => Some((record, Purpose::Revoke)),
            };
            if let Some((record, purpose)) = signed_record {
                assert!(record.verify(purpose, public_key(&key(1)), NOW).is_ok());
            }
            outcome.send(verb, &mut server).await.unwrap();
        });
        assert_eq!(actual.outcome, outcome);
    }
}

#[tokio::test]
async fn real_socket_never_sends_a_request_without_ack() {
    let (_directory, mut client, mut server) = pair().await;
    let frame = Request::Qualify.encode().unwrap();
    let (outcome, ()) = tokio::join!(exchange(&mut client, TOKEN, Verb::Qualify, &frame), async {
        let mut got = [0; PREAMBLE_LEN];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(parse_preamble(&got), Ok(TOKEN));
        server.write_all(b"NO\n").await.unwrap();
        server.shutdown().await.unwrap();
    });
    assert_eq!(outcome.outcome, Outcome::Refused);
    client.shutdown().await.unwrap();
    assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
}

#[tokio::test]
async fn real_socket_disconnect_after_request_is_unconfirmed() {
    let (_directory, mut client, mut server) = pair().await;
    let frame = Request::Qualify.encode().unwrap();
    let (outcome, ()) = tokio::join!(
        exchange(&mut client, TOKEN, Verb::Qualify, &frame),
        async move {
            authenticate(&mut server).await;
            assert_eq!(
                Request::read(&mut server).await.unwrap().verb(),
                Verb::Qualify
            );
        }
    );
    assert_eq!(outcome.outcome, Outcome::Unconfirmed);
}
