use super::*;
use crate::vm::Clock;
use std::net::{IpAddr, Ipv4Addr};

const PASSWORD: &str = "fake-password-sentinel-for-session-test";
const BASE_UTC_MS: i64 = 1_795_435_200_000;

struct FakeClock(Mutex<ClockReading>);

impl FakeClock {
    fn new() -> Self {
        Self(Mutex::new(ClockReading {
            monotonic: Instant::now(),
            utc_ms: BASE_UTC_MS,
        }))
    }
}

impl Clock for FakeClock {
    fn now(&self) -> ClockReading {
        *self.0.lock().expect("clock lock")
    }
}

fn client_ip(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, last))
}

fn expect_ok<T>(result: Result<T, ApiError>, context: &str) -> T {
    match result {
        Ok(value) => value,
        Err(err) => panic!(
            "{context}: unexpected ApiError ({}, {})",
            err.status, err.code
        ),
    }
}

#[tokio::test]
async fn login_authenticate_and_logout_smoke() {
    let sessions = Arc::new(Sessions::new());
    let verifier = Arc::new(Verifier::cheap(PASSWORD));
    let clock = Arc::new(FakeClock::new());

    let (token, view) = expect_ok(
        sessions
            .clone()
            .login(
                verifier,
                clock.clone(),
                client_ip(1),
                None,
                "owner".to_owned(),
                Zeroizing::new(PASSWORD.to_owned()),
            )
            .await,
        "login succeeds",
    );

    let key = cookie_key(&token).expect("valid cookie token");
    let authed = expect_ok(
        sessions.authenticate(Some(key), clock.now(), Some(Some(&view.csrf_token)), false),
        "authenticate succeeds",
    );
    assert_eq!(authed.user.name, "owner");
    assert_eq!(authed.csrf_token, view.csrf_token);

    expect_ok(
        sessions.authenticate(Some(key), clock.now(), Some(Some(&view.csrf_token)), true),
        "logout revokes session",
    );
    let after_logout = sessions.authenticate(Some(key), clock.now(), None, false);
    assert!(after_logout.is_err());
}
