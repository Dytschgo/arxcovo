#![forbid(unsafe_code)]

use super::*;
use std::thread;

#[test]
fn datagram_exchange_accepts_exact_packets_and_refuses_oversize() {
    for oversize in [false, true] {
        let (client, server) = QuotaDatagram::pair().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let helper = thread::spawn(move || {
            let mut buf = [0; REQUEST_BYTES + TAG_BYTES + 1];
            let request: Request = server.receive(&mut buf, deadline).unwrap();
            assert_eq!(request, [3; REQUEST_BYTES + TAG_BYTES]);
            let response = [4; RESPONSE_BYTES + TAG_BYTES + 1];
            let bytes = RESPONSE_BYTES + TAG_BYTES + usize::from(oversize);
            server.send(&response[..bytes], deadline).unwrap();
        });
        let result = client.exchange([3; REQUEST_BYTES + TAG_BYTES], deadline);
        helper.join().unwrap();
        if oversize {
            assert!(result.is_err());
        } else {
            assert_eq!(result.unwrap(), [4; RESPONSE_BYTES + TAG_BYTES]);
        }
    }
}
