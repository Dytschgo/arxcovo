#![forbid(unsafe_code)]

use super::super::contract::tests::pin;
use super::*;

const KEY: [u8; 32] = [81; 32];

struct Port {
    pin: LeasePin,
    response: Cell<Option<Response>>,
    last: Cell<u64>,
    replay: Cell<bool>,
}

impl QuotaPort for &Port {
    fn exchange(&self, request: Request, deadline: Instant) -> Result<Response, Denied> {
        assert!(deadline > Instant::now());
        if self.replay.get() {
            return self.response.get().ok_or(UNCONFIRMED);
        }
        let key = session_key(&KEY)?;
        let sequence = authenticate_request(&key, &self.pin, self.last.get(), &request)?;
        self.last.set(sequence);
        let response = usage_reply(&key, &request, 2, 8192);
        self.response.set(Some(response));
        Ok(response)
    }
}

#[test]
fn authenticated_usage_is_exact_and_old_responses_cannot_authorize_effects() {
    let pin = pin();
    let port = Port {
        pin,
        response: Cell::new(None),
        last: Cell::new(0),
        replay: Cell::new(false),
    };
    let client = QuotaClient::new(&pin, &KEY, Box::new(&port)).unwrap();
    let (usage, _) = client.observe(&pin).unwrap();
    assert_eq!(usage.live_objects, 2);
    assert_eq!(usage.charged_bytes, 8192);

    port.replay.set(true);
    assert!(client.observe(&pin).is_err());
    let turnover = LeasePin {
        generation: pin.generation + 1,
        ..pin
    };
    assert!(client.observe(&turnover).is_err());
    port.replay.set(false);
    assert!(client.observe(&pin).is_ok());
}

#[test]
fn authenticated_record_cannot_select_another_gid_reservation_or_writer() {
    let pin = pin();
    let key = session_key(&KEY).unwrap();
    let request = |pin: &LeasePin| {
        let payload = request_payload(pin, 1);
        let mut record = [0; REQUEST_BYTES + TAG_BYTES];
        record[..REQUEST_BYTES].copy_from_slice(&payload);
        record[REQUEST_BYTES..].copy_from_slice(tag(&key, b"request", &payload).as_ref());
        record
    };
    let mut modified = request(&pin);
    modified[REQUEST_BYTES - 9] ^= 1;
    assert!(authenticate_request(&key, &pin, 0, &modified).is_err());
    let mut foreign = pin;
    foreign.assignment.scope.gid += 1;
    assert!(authenticate_request(&key, &pin, 0, &request(&foreign)).is_err());
    foreign = pin;
    foreign.assignment.allocation.as_mut().unwrap().operation = [91; 16];
    assert!(authenticate_request(&key, &pin, 0, &request(&foreign)).is_err());
    foreign = pin;
    foreign.assignment.scope.baseline_bytes += 1;
    assert!(authenticate_request(&key, &pin, 0, &request(&foreign)).is_err());
    foreign = pin;
    foreign.assignment.limits.objects += 1;
    assert!(authenticate_request(&key, &pin, 0, &request(&foreign)).is_err());
    assert!(authenticate_request(&key, &pin, 1, &request(&pin)).is_err());
    assert_eq!(
        authenticate_request(&key, &pin, 0, &request(&pin)).unwrap(),
        1
    );
}
