use super::*;
use crate::vm::Clock;
use axum::http::StatusCode;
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

    fn advance(&self, duration: Duration) {
        let mut reading = self.0.lock().expect("clock lock");
        reading.monotonic += duration;
        reading.utc_ms = reading
            .utc_ms
            .saturating_add(i64::try_from(duration.as_millis()).expect("duration fits in i64"));
    }
}

impl Clock for FakeClock {
    fn now(&self) -> ClockReading {
        *self.0.lock().expect("clock lock")
    }
}

fn client_ip(index: u16) -> IpAddr {
    let high = u8::try_from(index >> 8).expect("index high byte");
    let low = u8::try_from(index & 0xff).expect("index low byte");
    IpAddr::V4(Ipv4Addr::new(10, 0, high, low))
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

fn expect_err<T>(result: &Result<T, ApiError>, context: &str) -> ApiError {
    match result {
        Ok(_) => panic!("{context}: expected ApiError, got Ok"),
        Err(err) => *err,
    }
}

fn insert_synthetic_sessions(sessions: &Sessions, now: Instant, count: usize) -> Vec<Key> {
    let mut data = sessions.active.lock().expect("sessions lock");
    let mut keys = Vec::with_capacity(count);
    for idx in 0..count {
        let mut key = [0_u8; 32];
        key[..8].copy_from_slice(&(idx as u64).to_be_bytes());
        key[31] = 1;
        data.generation += 1;
        let generation = data.generation;
        data.sessions.insert(
            key,
            Session {
                created: now,
                touched: now,
                csrf: format!("csrf-token-{idx:06}"),
                generation,
                tickets: HashMap::new(),
                mint_rate: streams::Bucket::new(4, 1),
            },
        );
        keys.push(key);
    }
    keys
}

async fn login_with(
    sessions: &Arc<Sessions>,
    verifier: &Arc<Verifier>,
    clock: &Arc<FakeClock>,
    client: IpAddr,
    old: Option<Key>,
    username: &str,
    password: &str,
) -> Result<(String, SessionView), ApiError> {
    sessions
        .clone()
        .login(
            verifier.clone(),
            clock.clone(),
            client,
            old,
            username.to_owned(),
            Zeroizing::new(password.to_owned()),
        )
        .await
}

#[tokio::test]
async fn login_authenticate_and_logout_smoke() {
    let sessions = Arc::new(Sessions::new());
    let verifier = Arc::new(Verifier::cheap(PASSWORD));
    let clock = Arc::new(FakeClock::new());

    let (token, view) = expect_ok(
        login_with(
            &sessions,
            &verifier,
            &clock,
            client_ip(1),
            None,
            "owner",
            PASSWORD,
        )
        .await,
        "login succeeds",
    );

    let key = cookie_key(&token).expect("valid cookie token");
    let authed = expect_ok(
        sessions.authenticate(
            Some(key),
            clock.now(),
            CsrfCheck::Required(Some(&view.csrf_token)),
            false,
        ),
        "authenticate succeeds",
    );
    assert_eq!(authed.user.name, "owner");
    assert_eq!(authed.csrf_token, view.csrf_token);

    expect_ok(
        sessions.authenticate(
            Some(key),
            clock.now(),
            CsrfCheck::Required(Some(&view.csrf_token)),
            true,
        ),
        "logout revokes session",
    );
    let after_logout = expect_err(
        &sessions.authenticate(Some(key), clock.now(), CsrfCheck::Skip, false),
        "revoked session must fail",
    );
    assert_eq!(after_logout.status, StatusCode::UNAUTHORIZED);
    assert_eq!(after_logout.code, "unauthorized");
}

#[test]
fn cookie_key_validates_exact_length_lowercase_hex_and_sha256_digest() {
    let valid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let expected: Key = Sha256::digest(valid.as_bytes()).into();
    assert_ne!(expected, Key::default());
    assert_eq!(cookie_key(valid), Some(expected));

    let all_zeros = "0".repeat(64);
    let zeros_digest: Key = Sha256::digest(all_zeros.as_bytes()).into();
    assert_eq!(cookie_key(&all_zeros), Some(zeros_digest));
    assert_ne!(zeros_digest, expected);

    // Wrong lengths (including all-hex 63 and 65 chars).
    assert_eq!(cookie_key(""), None);
    assert_eq!(cookie_key(&"a".repeat(63)), None);
    assert_eq!(cookie_key(&"a".repeat(65)), None);

    // Exact length 64 with non-lowercase-hex bytes at ASCII range boundaries.
    for bad_char in ['/', ':', '`', 'g', 'A', 'F', ' ', '\n', '-', '_'] {
        let mut candidate = "0".repeat(63);
        candidate.push(bad_char);
        assert_eq!(candidate.len(), 64);
        assert_eq!(cookie_key(&candidate), None, "rejected {bad_char:?}");
    }

    // 64-byte multi-byte UTF-8 input is also rejected.
    let multibyte = "é".repeat(32);
    assert_eq!(multibyte.len(), 64);
    assert_eq!(cookie_key(&multibyte), None);
}

#[test]
fn failures_stale_record_and_exponential_backoff_boundaries() {
    let t0 = Instant::now();
    let empty = Failures::default();
    assert!(empty.stale(t0));
    assert_eq!(empty.retry_after(t0, 5), Duration::ZERO);

    // Missing timestamp with count >= threshold stays stale and returns zero without panicking.
    let stale_high = Failures {
        count: 5,
        last: None,
    };
    assert!(stale_high.stale(t0));
    assert_eq!(stale_high.retry_after(t0, 5), Duration::ZERO);

    let mut failures = Failures::default();
    for expected in 1..=4 {
        failures.record(t0);
        assert_eq!(failures.count, expected);
        assert!(!failures.stale(t0));
        assert_eq!(failures.retry_after(t0, 5), Duration::ZERO);
    }

    // Exact staleness boundary: FORGET_AFTER - 1ns is fresh; FORGET_AFTER is stale.
    let just_before_stale = t0 + FORGET_AFTER.saturating_sub(Duration::from_nanos(1));
    assert!(!failures.stale(just_before_stale));
    assert!(failures.stale(t0 + FORGET_AFTER));
    assert!(failures.stale(t0 + FORGET_AFTER + Duration::from_secs(1)));

    // Threshold 5 -> 1s, 6 -> 2s, 7 -> 4s, ..., 13 -> 256s, 14 -> capped at 256s.
    failures.record(t0);
    assert_eq!(failures.count, 5);
    assert_eq!(failures.retry_after(t0, 5), Duration::from_secs(1));
    assert_eq!(
        failures.retry_after(t0 + Duration::from_millis(400), 5),
        Duration::from_millis(600)
    );
    assert_eq!(
        failures.retry_after(t0 + Duration::from_secs(1), 5),
        Duration::ZERO
    );

    failures.record(t0);
    assert_eq!(failures.count, 6);
    assert_eq!(failures.retry_after(t0, 5), Duration::from_secs(2));

    failures.record(t0);
    assert_eq!(failures.count, 7);
    assert_eq!(failures.retry_after(t0, 5), Duration::from_secs(4));

    for _ in 0..6 {
        failures.record(t0);
    }
    assert_eq!(failures.count, 13);
    assert_eq!(failures.retry_after(t0, 5), Duration::from_secs(256));

    failures.record(t0);
    assert_eq!(failures.count, 14);
    assert_eq!(failures.retry_after(t0, 5), Duration::from_secs(256));

    // Recording at exact FORGET_AFTER resets stale counter to 1.
    let reset_at = t0 + FORGET_AFTER;
    failures.record(reset_at);
    assert_eq!(failures.count, 1);
    assert_eq!(failures.last, Some(reset_at));
    assert_eq!(failures.retry_after(reset_at, 5), Duration::ZERO);
}

#[tokio::test]
async fn login_enforces_per_client_backoff_and_clears_client_on_success() {
    let sessions = Arc::new(Sessions::new());
    let verifier = Arc::new(Verifier::cheap(PASSWORD));
    let clock = Arc::new(FakeClock::new());
    let client = client_ip(1);

    // 4 failures followed by success resets per-client failure state.
    for _ in 0..4 {
        let err = expect_err(
            &login_with(&sessions, &verifier, &clock, client, None, "owner", "bad").await,
            "bad password fails",
        );
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert_eq!(err.code, "unauthorized");
    }
    expect_ok(
        login_with(
            &sessions, &verifier, &clock, client, None, "owner", PASSWORD,
        )
        .await,
        "valid login before threshold succeeds",
    );
    assert!(
        !sessions
            .active
            .lock()
            .expect("sessions lock")
            .clients
            .contains_key(&client)
    );

    // Next 5 failures from client trigger 1s per-client backoff; 6th triggers 2s.
    for attempt in 0..5 {
        let user = if attempt == 0 { "other" } else { "owner" };
        let err = expect_err(
            &login_with(&sessions, &verifier, &clock, client, None, user, "wrong").await,
            "bad credential fails",
        );
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    }
    let throttled = expect_err(
        &login_with(
            &sessions, &verifier, &clock, client, None, "owner", PASSWORD,
        )
        .await,
        "5 failures throttle client",
    );
    assert_eq!(throttled.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(throttled.retry, Some(Duration::from_secs(1)));

    clock.advance(Duration::from_secs(1));
    let sixth = expect_err(
        &login_with(&sessions, &verifier, &clock, client, None, "owner", "wrong").await,
        "6th failure records 2s backoff",
    );
    assert_eq!(sixth.status, StatusCode::UNAUTHORIZED);
    let throttled_2s = expect_err(
        &login_with(
            &sessions, &verifier, &clock, client, None, "owner", PASSWORD,
        )
        .await,
        "6 failures throttle for 2s",
    );
    assert_eq!(throttled_2s.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(throttled_2s.retry, Some(Duration::from_secs(2)));
}

#[tokio::test]
async fn login_enforces_global_backoff_and_takes_max_with_client_wait() {
    let sessions = Arc::new(Sessions::new());
    let verifier = Arc::new(Verifier::cheap(PASSWORD));
    let clock = Arc::new(FakeClock::new());
    let client_a = client_ip(1);

    // Build 6 failures on client_a (2s backoff) and 6 across distinct clients (12 total -> 1s global).
    for _ in 0..5 {
        let _ = expect_err(
            &login_with(&sessions, &verifier, &clock, client_a, None, "owner", "bad").await,
            "client_a failure",
        );
    }
    clock.advance(Duration::from_secs(1));
    let _ = expect_err(
        &login_with(&sessions, &verifier, &clock, client_a, None, "owner", "bad").await,
        "client_a 6th failure",
    );
    for idx in 2..=7_u16 {
        let _ = expect_err(
            &login_with(
                &sessions,
                &verifier,
                &clock,
                client_ip(idx),
                None,
                "owner",
                "bad",
            )
            .await,
            "distinct client failure counts globally",
        );
    }

    // Fresh client hits the 1s global backoff.
    let global_wait = expect_err(
        &login_with(
            &sessions,
            &verifier,
            &clock,
            client_ip(99),
            None,
            "owner",
            PASSWORD,
        )
        .await,
        "global threshold 12 throttles fresh client",
    );
    assert_eq!(global_wait.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(global_wait.retry, Some(Duration::from_secs(1)));

    // client_a has a 2s client backoff vs 1s global backoff: max(1s, 2s) == 2s.
    let combined_wait = expect_err(
        &login_with(
            &sessions, &verifier, &clock, client_a, None, "owner", PASSWORD,
        )
        .await,
        "client wait overrides smaller global wait",
    );
    assert_eq!(combined_wait.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(combined_wait.retry, Some(Duration::from_secs(2)));

    // Once 1s global backoff elapses, a fresh client succeeds.
    clock.advance(Duration::from_secs(1));
    expect_ok(
        login_with(
            &sessions,
            &verifier,
            &clock,
            client_ip(99),
            None,
            "owner",
            PASSWORD,
        )
        .await,
        "fresh client succeeds once global backoff elapses",
    );
}

#[tokio::test]
async fn login_enforces_max_clients_cap_and_stale_client_eviction() {
    let sessions = Arc::new(Sessions::new());
    let verifier = Arc::new(Verifier::cheap(PASSWORD));
    let clock = Arc::new(FakeClock::new());
    let now = clock.now().monotonic;

    {
        let mut data = sessions.active.lock().expect("sessions lock");
        for idx in 0..MAX_CLIENTS {
            let ip = client_ip(u16::try_from(idx + 1).expect("client index fits in u16"));
            data.clients.insert(
                ip,
                Failures {
                    count: 1,
                    last: Some(now),
                },
            );
        }
        assert_eq!(data.clients.len(), MAX_CLIENTS);
    }

    // Unknown 257th client is rate-limited for 1s and does not grow the map.
    let overflow = expect_err(
        &login_with(
            &sessions,
            &verifier,
            &clock,
            client_ip(500),
            None,
            "owner",
            PASSWORD,
        )
        .await,
        "unknown client blocked when MAX_CLIENTS entries are fresh",
    );
    assert_eq!(overflow.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(overflow.retry, Some(Duration::from_secs(1)));
    assert_eq!(
        sessions.active.lock().expect("sessions lock").clients.len(),
        MAX_CLIENTS
    );

    // An existing tracked client below threshold 5 is not blocked by MAX_CLIENTS.
    expect_ok(
        login_with(
            &sessions,
            &verifier,
            &clock,
            client_ip(1),
            None,
            "owner",
            PASSWORD,
        )
        .await,
        "existing non-throttled client still logs in",
    );
    assert_eq!(
        sessions.active.lock().expect("sessions lock").clients.len(),
        MAX_CLIENTS - 1
    );

    // Refill slot to MAX_CLIENTS, then advance to FORGET_AFTER: stale entries are evicted.
    {
        let mut data = sessions.active.lock().expect("sessions lock");
        data.clients.insert(
            client_ip(1),
            Failures {
                count: 1,
                last: Some(now),
            },
        );
        assert_eq!(data.clients.len(), MAX_CLIENTS);
    }
    clock.advance(FORGET_AFTER);
    expect_ok(
        login_with(
            &sessions,
            &verifier,
            &clock,
            client_ip(500),
            None,
            "owner",
            PASSWORD,
        )
        .await,
        "stale clients are purged before MAX_CLIENTS check",
    );
    assert!(
        sessions
            .active
            .lock()
            .expect("sessions lock")
            .clients
            .is_empty()
    );
}

#[tokio::test]
async fn login_enforces_single_hash_slot_concurrency_fence() {
    let sessions = Arc::new(Sessions::new());
    let verifier = Arc::new(Verifier::cheap(PASSWORD));
    let clock = Arc::new(FakeClock::new());

    let held = sessions
        .hash_slot
        .clone()
        .try_acquire_owned()
        .expect("initial hash slot available");
    let busy = expect_err(
        &login_with(
            &sessions,
            &verifier,
            &clock,
            client_ip(1),
            None,
            "owner",
            PASSWORD,
        )
        .await,
        "concurrent login refused while hash_slot is held",
    );
    assert_eq!(busy.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(busy.code, "rate_limited");
    assert_eq!(busy.retry, Some(Duration::from_secs(1)));

    drop(held);
    expect_ok(
        login_with(
            &sessions,
            &verifier,
            &clock,
            client_ip(1),
            None,
            "owner",
            PASSWORD,
        )
        .await,
        "login succeeds once hash_slot is released",
    );
}

#[tokio::test]
async fn login_enforces_max_sessions_cap_and_rotation() {
    let sessions = Arc::new(Sessions::new());
    let verifier = Arc::new(Verifier::cheap(PASSWORD));
    let clock = Arc::new(FakeClock::new());
    let keys = insert_synthetic_sessions(&sessions, clock.now().monotonic, MAX_SESSIONS);

    // Full store rejects new login without an existing session key.
    let full_none = expect_err(
        &login_with(
            &sessions,
            &verifier,
            &clock,
            client_ip(1),
            None,
            "owner",
            PASSWORD,
        )
        .await,
        "MAX_SESSIONS rejects login without old key",
    );
    assert_eq!(full_none.status, StatusCode::SERVICE_UNAVAILABLE);

    // Full store also rejects login carrying an unknown old key.
    let unknown_old = [0xff_u8; 32];
    let full_unknown = expect_err(
        &login_with(
            &sessions,
            &verifier,
            &clock,
            client_ip(1),
            Some(unknown_old),
            "owner",
            PASSWORD,
        )
        .await,
        "MAX_SESSIONS rejects login with unknown old key",
    );
    assert_eq!(full_unknown.status, StatusCode::SERVICE_UNAVAILABLE);

    // Rotation carrying an active key succeeds at MAX_SESSIONS, revoking old and its stream.
    let rotating = keys[0];
    let conn = expect_ok(
        sessions.register_stream(Some(rotating), clock.clone()),
        "register stream on rotating session",
    );
    let stream = conn.stream();
    let (rotated_token, _) = expect_ok(
        login_with(
            &sessions,
            &verifier,
            &clock,
            client_ip(1),
            Some(rotating),
            "owner",
            PASSWORD,
        )
        .await,
        "rotation succeeds at MAX_SESSIONS",
    );
    let rotated_key = cookie_key(&rotated_token).expect("rotated token key");
    assert_eq!(
        sessions
            .active
            .lock()
            .expect("sessions lock")
            .sessions
            .len(),
        MAX_SESSIONS
    );
    assert_eq!(
        expect_err(
            &sessions.authenticate(Some(rotating), clock.now(), CsrfCheck::Skip, false),
            "rotated-out session is revoked",
        )
        .status,
        StatusCode::UNAUTHORIZED
    );
    assert!(stream.closing());
    expect_ok(
        sessions.authenticate(Some(rotated_key), clock.now(), CsrfCheck::Skip, false),
        "new rotated session is active",
    );
}

#[tokio::test]
async fn login_expires_stale_sessions_and_guards_generation_overflow() {
    let sessions = Arc::new(Sessions::new());
    let verifier = Arc::new(Verifier::cheap(PASSWORD));
    let clock = Arc::new(FakeClock::new());
    insert_synthetic_sessions(&sessions, clock.now().monotonic, MAX_SESSIONS);

    // Expiring all sessions before cap check frees capacity for a brand-new login.
    clock.advance(IDLE);
    let (fresh_token, _) = expect_ok(
        login_with(
            &sessions,
            &verifier,
            &clock,
            client_ip(2),
            None,
            "owner",
            PASSWORD,
        )
        .await,
        "login expires stale sessions before MAX_SESSIONS check",
    );
    let fresh_key = cookie_key(&fresh_token).expect("fresh token key");
    assert_eq!(
        sessions
            .active
            .lock()
            .expect("sessions lock")
            .sessions
            .len(),
        1
    );

    // Exhausted generation counter refuses login without revoking existing session.
    sessions.active.lock().expect("sessions lock").generation = u64::MAX;
    let gen_err = expect_err(
        &login_with(
            &sessions,
            &verifier,
            &clock,
            client_ip(2),
            Some(fresh_key),
            "owner",
            PASSWORD,
        )
        .await,
        "u64::MAX generation refuses login",
    );
    assert_eq!(gen_err.status, StatusCode::SERVICE_UNAVAILABLE);
    expect_ok(
        sessions.authenticate(Some(fresh_key), clock.now(), CsrfCheck::Skip, false),
        "failed rotation preserves old session",
    );
}

#[tokio::test]
async fn session_remaining_idle_absolute_expiry_and_view_bounds() {
    let sessions = Arc::new(Sessions::new());
    let verifier = Arc::new(Verifier::cheap(PASSWORD));
    let clock = Arc::new(FakeClock::new());

    let (token, initial_view) = expect_ok(
        login_with(
            &sessions,
            &verifier,
            &clock,
            client_ip(1),
            None,
            "owner",
            PASSWORD,
        )
        .await,
        "initial login succeeds",
    );
    let key = cookie_key(&token).expect("token key");
    let expected_initial =
        instant_string(BASE_UTC_MS + i64::try_from(IDLE.as_millis()).expect("IDLE ms fits in i64"))
            .ok()
            .expect("initial RFC3339");
    assert_eq!(initial_view.expires_at, expected_initial);

    // Renewing every 11h keeps session alive until ABSOLUTE (168h) clamps remaining time.
    for _ in 0..15 {
        clock.advance(Duration::from_hours(11));
        expect_ok(
            sessions.authenticate(Some(key), clock.now(), CsrfCheck::Skip, false),
            "session stays live under 11h cadence",
        );
    }
    // 15 * 11h = 165h elapsed -> only 3h remain until ABSOLUTE (168h), less than IDLE (12h).
    let clamped = expect_ok(
        sessions.authenticate(Some(key), clock.now(), CsrfCheck::Skip, false),
        "clamped view succeeds",
    );
    let expected_abs = instant_string(
        BASE_UTC_MS + i64::try_from(ABSOLUTE.as_millis()).expect("ABSOLUTE ms fits in i64"),
    )
    .ok()
    .expect("absolute RFC3339");
    assert_eq!(clamped.expires_at, expected_abs);

    // Unrepresentable UTC timestamp surfaces ApiError::UNAVAILABLE.
    let overflow_clock = ClockReading {
        monotonic: clock.now().monotonic,
        utc_ms: i64::MAX,
    };
    let overflow = expect_err(
        &sessions.authenticate(Some(key), overflow_clock, CsrfCheck::Skip, false),
        "unrepresentable utc_ms fails view formatting",
    );
    assert_eq!(overflow.status, StatusCode::SERVICE_UNAVAILABLE);

    // Advancing the final 3h hits absolute expiry.
    clock.advance(Duration::from_hours(3));
    let expired = expect_err(
        &sessions.authenticate(Some(key), clock.now(), CsrfCheck::Skip, false),
        "absolute expiry revokes session",
    );
    assert_eq!(expired.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn authenticate_enforces_key_and_csrf_fences() {
    let sessions = Arc::new(Sessions::new());
    let verifier = Arc::new(Verifier::cheap(PASSWORD));
    let clock = Arc::new(FakeClock::new());

    assert_eq!(
        expect_err(
            &sessions.authenticate(None, clock.now(), CsrfCheck::Skip, false),
            "missing key returns unauthorized",
        )
        .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        expect_err(
            &sessions.authenticate(Some([0x11_u8; 32]), clock.now(), CsrfCheck::Skip, false),
            "unknown key returns unauthorized",
        )
        .status,
        StatusCode::UNAUTHORIZED
    );

    let (token, view) = expect_ok(
        login_with(
            &sessions,
            &verifier,
            &clock,
            client_ip(1),
            None,
            "owner",
            PASSWORD,
        )
        .await,
        "login succeeds",
    );
    let key = cookie_key(&token).expect("valid token key");
    let t0 = clock.now();

    assert_eq!(
        expect_err(
            &sessions.authenticate(Some(key), t0, CsrfCheck::Required(None), false),
            "missing CSRF header refused",
        )
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        expect_err(
            &sessions.authenticate(
                Some(key),
                t0,
                CsrfCheck::Required(Some("wrong-csrf")),
                false
            ),
            "wrong CSRF token refused",
        )
        .status,
        StatusCode::FORBIDDEN
    );
    expect_ok(
        sessions.authenticate(
            Some(key),
            t0,
            CsrfCheck::Required(Some(&view.csrf_token)),
            false,
        ),
        "matching CSRF token accepted",
    );
}

#[tokio::test]
async fn authenticate_enforces_monotonic_renewal_stream_wake_and_revocation() {
    let sessions = Arc::new(Sessions::new());
    let verifier = Arc::new(Verifier::cheap(PASSWORD));
    let clock = Arc::new(FakeClock::new());

    let (token, view) = expect_ok(
        login_with(
            &sessions,
            &verifier,
            &clock,
            client_ip(1),
            None,
            "owner",
            PASSWORD,
        )
        .await,
        "login succeeds",
    );
    let key = cookie_key(&token).expect("valid token key");
    let t0 = clock.now();

    let conn = expect_ok(
        sessions.register_stream(Some(key), clock.clone()),
        "register stream on session",
    );
    let stream = conn.stream();
    let mut rev = stream.revision().expect("stream revision receiver");
    rev.borrow_and_update();

    // Authenticate at now == touched: NOT renewed, so stream is NOT woken.
    expect_ok(
        sessions.authenticate(
            Some(key),
            t0,
            CsrfCheck::Required(Some(&view.csrf_token)),
            false,
        ),
        "same-timestamp auth succeeds",
    );
    assert!(
        !rev.has_changed().expect("watch open"),
        "same timestamp must not wake stream"
    );

    // Authenticate at now > touched: renewed, so stream IS woken and touched advances.
    clock.advance(Duration::from_secs(30));
    let t1 = clock.now();
    expect_ok(
        sessions.authenticate(Some(key), t1, CsrfCheck::Skip, false),
        "later-timestamp auth renews session",
    );
    assert!(
        rev.has_changed().expect("watch open"),
        "advancing touched must wake stream"
    );
    rev.borrow_and_update();

    // Authenticate at now < touched (older reading): NOT renewed, stream NOT woken, touched preserved.
    expect_ok(
        sessions.authenticate(Some(key), t0, CsrfCheck::Skip, false),
        "older reading stays valid without regressing touched",
    );
    assert!(
        !rev.has_changed().expect("watch open"),
        "older timestamp must not wake stream"
    );
    assert_eq!(
        sessions
            .active
            .lock()
            .expect("sessions lock")
            .sessions
            .get(&key)
            .expect("session present")
            .touched,
        t1.monotonic
    );

    // Authenticate with revoke=true removes session and closes its stream with Close::SESSION.
    expect_ok(
        sessions.authenticate(
            Some(key),
            t1,
            CsrfCheck::Required(Some(&view.csrf_token)),
            true,
        ),
        "revocation succeeds",
    );
    assert!(stream.closing());
    assert!(matches!(
        stream.commit(),
        Some(Write::Close(close, _)) if close.code == Close::SESSION.code
    ));
    assert_eq!(
        expect_err(
            &sessions.authenticate(Some(key), t1, CsrfCheck::Skip, false),
            "revoked session fails subsequent auth",
        )
        .status,
        StatusCode::UNAUTHORIZED
    );
}
