//! Role selection and reserved near misses (ADR 0101, "Reserved near misses
//! refuse at ELF entry").

use super::{Fixture, accepts, refuses};
use crate::Token;
use crate::refuse::Refuse;

const ARXD: &str = "/usr/local/libexec/arxcovo/arxd";
const ABI: &str = "--unit-abi=d2-1";

fn arxd(argv: &[&str], env: &[&str]) -> Result<Token, Refuse> {
    Fixture::plain(argv, env).outcome()
}

fn b1(argv: &[&str], env: &[&str]) -> Result<Token, Refuse> {
    Fixture::plain(argv, env).run_b1().0
}

#[test]
fn ordinary_vectors_stay_ordinary() {
    for argv in [
        &[][..],
        &["arxd"][..],
        &["arxd", "service", "status"][..],
        &[ARXD, "service", "status"][..],
        &["arxd", "service"][..],
        &["arxd", "--help"][..],
        &["arxd", "serve"][..],
        &["arxd", "service", "install"][..],
    ] {
        assert_eq!(
            arxd(argv, &["HOME=/root", "TERM=xterm"]),
            Ok(Token::Ordinary),
            "{argv:?}"
        );
    }
}

#[test]
fn the_environment_never_selects_a_role() {
    let env = [
        "INVOCATION_ID=0123456789abcdeffedcba9876543210",
        "NOTIFY_SOCKET=/run/systemd/notify",
    ];
    assert_eq!(
        arxd(&["arxd", "service", "status"], &env),
        Ok(Token::Ordinary)
    );
}

#[test]
fn service_run_near_misses_refuse_before_ordinary_dispatch() {
    for argv in [
        &["arxd", "service", "run", ABI][..],
        &["/usr/bin/arxd", "service", "run", ABI][..],
        &["/usr/local/libexec/arxcovo/arxd2", "service", "run", ABI][..],
        &["", "service", "run", ABI][..],
        &[ARXD, "service", "run"][..],
        &[ARXD, "service", "run", "--unit-abi=d2-0"][..],
        &[ARXD, "service", "run", ABI, "extra"][..],
        &[ARXD, "service", "run", "", ABI][..],
        &["arxd", "service", "run"][..],
    ] {
        assert_eq!(arxd(argv, &[]), Err(Refuse::ReservedNearMiss), "{argv:?}");
    }
}

#[test]
fn service_stop_cleanup_near_misses_refuse_before_ordinary_dispatch() {
    for argv in [
        &["arxd", "service", "stop-cleanup", ABI][..],
        &["/usr/local/bin/arxd", "service", "stop-cleanup", ABI][..],
        &[ARXD, "service", "stop-cleanup"][..],
        &[ARXD, "service", "stop-cleanup", "--unit-abi=d2-1 "][..],
        &[ARXD, "service", "stop-cleanup", ABI, ABI][..],
    ] {
        assert_eq!(arxd(argv, &[]), Err(Refuse::ReservedNearMiss), "{argv:?}");
    }
}

#[test]
fn exact_b1_actor_vector_with_empty_environment_is_role4() {
    assert_eq!(arxd(&["arxd", "b1-actor", ABI], &[]), Ok(Token::B1Actor));
}

#[test]
fn b1_actor_refuses_any_environment() {
    assert_eq!(
        arxd(&["arxd", "b1-actor", ABI], &["PATH=/usr/bin"]),
        Err(Refuse::EnvironmentNotEmpty)
    );
    assert_eq!(
        arxd(&["arxd", "b1-actor", ABI], &[""]),
        Err(Refuse::EnvironmentNotEmpty)
    );
}

#[test]
fn malformed_b1_actor_vectors_refuse() {
    for argv in [
        &["arxd", "b1-actor"][..],
        &[ARXD, "b1-actor", ABI][..],
        &["arxcovo-b1", "b1-actor", ABI][..],
        &["arxd", "b1-actor", ABI, "x"][..],
        &["arxd", "b1-actor", "--unit-abi=d2-2"][..],
        &["arxd", "b1-actor", "linux-test-actor"][..],
    ] {
        assert_eq!(arxd(argv, &[]), Err(Refuse::ReservedNearMiss), "{argv:?}");
    }
}

#[test]
fn exact_role3_vector_with_empty_environment_is_accepted() {
    assert_eq!(b1(&["arxcovo-b1", ABI], &[]), Ok(Token::B1Attestor));
}

#[test]
fn malformed_arxcovo_b1_vectors_refuse() {
    for argv in [
        &[][..],
        &["arxcovo-b1"][..],
        &["/usr/local/libexec/arxcovo/arxcovo-b1", ABI][..],
        &["arxcovo-b1", ABI, "x"][..],
        &["arxcovo-b1", "--unit-abi=d2-0"][..],
        &["arxd", "b1-actor", ABI][..],
        &["arxcovo-b1", "linux-test-actor"][..],
    ] {
        assert_eq!(b1(argv, &[]), Err(Refuse::B1Vector), "{argv:?}");
    }
    assert_eq!(
        b1(&["arxcovo-b1", ABI], &["A=b"]),
        Err(Refuse::EnvironmentNotEmpty)
    );
}

#[test]
fn the_legacy_test_route_stays_ordinary_and_separate() {
    for argv in [
        &["arxd", "linux-test-actor"][..],
        &["arxd", "--linux-test-bootstrap"][..],
        &[ARXD, "linux-test-actor"][..],
        &[ARXD, "--linux-test-bootstrap", "x"][..],
    ] {
        assert_eq!(arxd(argv, &["HOME=/root"]), Ok(Token::Ordinary), "{argv:?}");
    }
}

#[test]
fn test_words_mixed_with_role_words_refuse() {
    for argv in [
        &["arxd", "linux-test-actor", ABI][..],
        &["arxd", "--linux-test-bootstrap", "service"][..],
        &["arxd", "linux-test-actor", "run"][..],
        &["arxd", "linux-test-actor", "stop-cleanup"][..],
        &["arxd", "--linux-test-bootstrap", "b1-actor"][..],
        &["arxd", "linux-test-actor", "arxcovo-b1"][..],
        &["service", "linux-test-actor"][..],
    ] {
        assert_eq!(arxd(argv, &[]), Err(Refuse::TestMixed), "{argv:?}");
    }
}

#[test]
fn reserved_vectors_with_test_words_refuse_as_near_misses() {
    for argv in [
        &[ARXD, "service", "run", ABI, "linux-test-actor"][..],
        &["arxd", "service", "stop-cleanup", "--linux-test-bootstrap"][..],
        &["arxd", "b1-actor", "--linux-test-bootstrap"][..],
    ] {
        assert_eq!(arxd(argv, &[]), Err(Refuse::ReservedNearMiss), "{argv:?}");
    }
}

#[test]
fn an_overlong_argument_never_matches_a_role_word() {
    let long = "x".repeat(crate::host::MAX_STRING + 1);
    assert_eq!(arxd(&["arxd", &long, "b1-actor"], &[]), Ok(Token::Ordinary));
}

#[test]
fn role1_and_role2_vectors_take_the_full_validation() {
    accepts(Fixture::role1(), Token::ServiceRun);
    accepts(Fixture::role2(), Token::StopCleanup);
    // The exact vector without its world refuses rather than falling through.
    let mut f = Fixture::plain(&[ARXD, "service", "run", ABI], &[]);
    f.w.file("/proc/self/cgroup", b"0::/x/supervisor\n");
    refuses(f, Refuse::MissingKey);
}
