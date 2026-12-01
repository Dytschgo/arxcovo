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
        let ((), shutdown) = tokio::join!(simulate, qmp.resume_for_fixture_shutdown(&cancel));
        assert_eq!(
            shutdown,
            guest_shutdown.then_some(()).ok_or(ChannelError::Timeout)
        );
    }
}
