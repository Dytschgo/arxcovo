#![forbid(unsafe_code)]

use super::*;
use tokio::net::{UnixListener, UnixStream};

async fn pair() -> (tempfile::TempDir, UnixStream, UnixStream) {
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let client = UnixStream::connect(socket).await.unwrap();
    let (server, _) = listener.accept().await.unwrap();
    (directory, client, server)
}

async fn authenticate(stream: &mut UnixStream) {
    let mut got = [0; PREAMBLE_LEN];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(parse_preamble(&got), Ok(TOKEN));
    stream.write_all(ACK).await.unwrap();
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
                Request::Qualify => None,
                Request::Activate { record } => Some((record, Purpose::Activate)),
                Request::Revoke { record } => Some((record, Purpose::Revoke)),
            };
            if let Some((record, purpose)) = signed_record {
                assert!(record.verify(purpose, public_key(&key(1)), NOW).is_ok());
            }
            outcome.send(verb, &mut server).await.unwrap();
        });
        assert_eq!(actual, outcome);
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
    assert_eq!(outcome, Outcome::Refused);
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
    assert_eq!(outcome, Outcome::Unconfirmed);
}

#[tokio::test]
async fn real_socket_partial_reply_times_out_on_one_deadline() {
    let (_directory, mut client, mut server) = pair().await;
    let frame = Request::Qualify.encode().unwrap();
    let (outcome, ()) = tokio::join!(exchange(&mut client, TOKEN, Verb::Qualify, &frame), async {
        authenticate(&mut server).await;
        assert_eq!(
            Request::read(&mut server).await.unwrap().verb(),
            Verb::Qualify
        );
        server.write_all(b"\0\0\0\x17{").await.unwrap();
    });
    // The listener deliberately keeps its write half open after a partial reply.
    assert_eq!(outcome, Outcome::Unconfirmed);
}
