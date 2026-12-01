use super::*;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[tokio::test(start_paused = true)]
async fn fixture_resume_sends_cont_then_powerdown_and_requires_guest_shutdown() {
    for guest_shutdown in [false, true] {
        let (host, simulator) = tokio::io::duplex(1024);
        let (reader, writer) = tokio::io::split(host);
        let qmp = Qmp {
            stream: Some(Stream {
                reader: BufReader::new(reader),
                writer,
                next_id: 1,
                pending: Vec::new(),
            }),
            started: true,
            installer: None,
        };
        let cancel = Shutdown::default();
        let simulate = async {
            let mut peer = BufReader::new(simulator);
            for (i, (operation, response)) in [
                ("query-status", r#"{"status":"paused","running":false}"#),
                ("cont", "{}"),
                ("system_powerdown", "{}"),
            ]
            .into_iter()
            .enumerate()
            {
                let id = i + 1;
                let mut command = String::new();
                peer.read_line(&mut command).await.unwrap();
                assert_eq!(
                    command,
                    format!("{{\"execute\":\"{operation}\",\"id\":{id}}}\r\n")
                );
                peer.get_mut()
                    .write_all(format!("{{\"return\":{response},\"id\":{id}}}\r\n").as_bytes())
                    .await
                    .unwrap();
            }
            if guest_shutdown {
                peer.get_mut().write_all(
                    b"{\"event\":\"SHUTDOWN\",\"data\":{\"guest\":true,\"reason\":\"guest-shutdown\"}}\r\n",
                ).await.unwrap();
            } else {
                assert_eq!(peer.read_line(&mut String::new()).await.unwrap(), 0);
            }
        };
        let ((), shutdown) = tokio::join!(
            simulate,
            qmp.resume_for_fixture_shutdown(&cancel, Instant::now() + POWERDOWN)
        );
        assert_eq!(
            shutdown,
            guest_shutdown.then_some(()).ok_or(ChannelError::Timeout)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn fixture_resume_never_sends_cont_after_the_trial_cutoff() {
    let (host, simulator) = tokio::io::duplex(1024);
    let (reader, writer) = tokio::io::split(host);
    let qmp = Qmp {
        stream: Some(Stream {
            reader: BufReader::new(reader),
            writer,
            next_id: 1,
            pending: Vec::new(),
        }),
        started: true,
        installer: None,
    };
    let cancel = Shutdown::default();
    // The trial cutoff passes while the paused status reply is in flight,
    // after the guard was consumed and before `cont` would be dispatched.
    let trial = Instant::now() + Duration::from_secs(1);
    let simulate = async {
        let mut peer = BufReader::new(simulator);
        let mut command = String::new();
        peer.read_line(&mut command).await.unwrap();
        assert_eq!(command, "{\"execute\":\"query-status\",\"id\":1}\r\n");
        // The paused status reply arrives after the cutoff. A resume bound
        // only by the release budget would still dispatch `cont` here.
        tokio::time::sleep(Duration::from_millis(1001)).await;
        let _ = peer
            .get_mut()
            .write_all(br#"{"return":{"status":"paused","running":false},"id":1}"#)
            .await;
        let _ = peer.get_mut().write_all(b"\r\n").await;
        let mut rest = String::new();
        // No `cont` or `system_powerdown` follows; the channel closes.
        assert_eq!(peer.read_line(&mut rest).await.unwrap(), 0, "{rest}");
    };
    let ((), resumed) = tokio::join!(simulate, qmp.resume_for_fixture_shutdown(&cancel, trial));
    assert_eq!(resumed, Err(ChannelError::Timeout));
}

fn held_channel(
    host: tokio::io::DuplexStream,
) -> Qmp<tokio::io::ReadHalf<tokio::io::DuplexStream>, tokio::io::WriteHalf<tokio::io::DuplexStream>>
{
    let (reader, writer) = tokio::io::split(host);
    Qmp {
        stream: Some(Stream {
            reader: BufReader::new(reader),
            writer,
            next_id: 1,
            pending: Vec::new(),
        }),
        started: true,
        installer: None,
    }
}

#[tokio::test(start_paused = true)]
async fn a_cont_reply_ready_with_the_cutoff_leads_to_no_powerdown_write() {
    let (host, simulator) = tokio::io::duplex(1024);
    let qmp = held_channel(host);
    let cancel = Shutdown::default();
    let trial = Instant::now() + Duration::from_secs(1);
    let simulate = async {
        let mut peer = BufReader::new(simulator);
        let mut command = String::new();
        peer.read_line(&mut command).await.unwrap();
        assert_eq!(command, "{\"execute\":\"query-status\",\"id\":1}\r\n");
        peer.get_mut()
            .write_all(b"{\"return\":{\"status\":\"paused\",\"running\":false},\"id\":1}\r\n")
            .await
            .unwrap();
        command.clear();
        peer.read_line(&mut command).await.unwrap();
        assert_eq!(command, "{\"execute\":\"cont\",\"id\":2}\r\n");
        // The reply becomes ready at the cutoff, together with the timer.
        // Tokio polls the ready I/O first, so only the explicit check before
        // the next write keeps `system_powerdown` off the wire.
        tokio::time::sleep_until(trial).await;
        let _ = peer
            .get_mut()
            .write_all(b"{\"return\":{},\"id\":2}\r\n")
            .await;
        let mut rest = String::new();
        assert_eq!(peer.read_line(&mut rest).await.unwrap(), 0, "{rest}");
    };
    let ((), resumed) = tokio::join!(simulate, qmp.resume_for_fixture_shutdown(&cancel, trial));
    assert_eq!(resumed, Err(ChannelError::Timeout));
}

// Every write (`query-status`, `cont`, `system_powerdown`) and every reply
// or event in the resume passes through this one check against the same
// captured instant, so the cutoff passing between a reply and the next
// write refuses that write.
#[tokio::test(start_paused = true)]
async fn the_trial_gate_refuses_at_and_after_the_captured_cutoff() {
    let trial = Instant::now() + Duration::from_secs(1);
    assert_eq!(before_trial(None), Ok(()));
    assert_eq!(before_trial(Some(trial)), Ok(()));
    tokio::time::advance(Duration::from_millis(999)).await;
    assert_eq!(before_trial(Some(trial)), Ok(()));
    tokio::time::advance(Duration::from_millis(1)).await;
    assert_eq!(before_trial(Some(trial)), Err(ChannelError::Timeout));
    tokio::time::advance(Duration::from_secs(5)).await;
    assert_eq!(before_trial(Some(trial)), Err(ChannelError::Timeout));
}
