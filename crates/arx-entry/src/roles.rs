//! Role selection by exact `argv` (ADR 0101, "Roles" and "Reserved near misses
//! refuse at ELF entry"). The environment never selects a role.

use crate::Token;
use crate::ground::{self, Service};
use crate::host::Sys;
use crate::pins;
use crate::refuse::Refuse;
use crate::text::{eq, is};

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn arg_is(h: &Sys, i: usize, word: &[u8]) -> bool {
    is(h.arg(i), word)
}

/// Exact Role 1 (`run`) or Role 2 (`stop-cleanup`) vector.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn exact_service(h: &Sys, verb: &[u8]) -> bool {
    h.argc() == 4
        && arg_is(h, 0, pins::ARXD_PATH)
        && arg_is(h, 1, b"service")
        && arg_is(h, 2, verb)
        && arg_is(h, 3, pins::UNIT_ABI_FLAG)
}

/// `argv[1] == "service"` with `argv[2]` of `run` or `stop-cleanup`, or
/// `argv[1] == "b1-actor"`.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn reserved(h: &Sys) -> bool {
    (arg_is(h, 1, b"service") && (arg_is(h, 2, b"run") || arg_is(h, 2, b"stop-cleanup")))
        || arg_is(h, 1, b"b1-actor")
}

/// A word reserved for `service::linux_test_private_entry`.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn test_word(word: &[u8]) -> bool {
    eq(word, b"linux-test-actor") || eq(word, b"--linux-test-bootstrap")
}

/// A word of a Role 1, 2, 3 or 4 vector. The `argv[0]` image paths are not
/// role words: a TEST launch may name the installed image.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn role_word(word: &[u8]) -> bool {
    eq(word, b"service")
        || eq(word, b"run")
        || eq(word, b"stop-cleanup")
        || eq(word, b"b1-actor")
        || eq(word, b"arxcovo-b1")
        || eq(word, pins::UNIT_ABI_FLAG)
}

/// Does `argv` mix a TEST word with a role word?
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn mixes_test(h: &Sys) -> bool {
    let mut test = false;
    let mut role = false;
    let mut i = 0;
    let argc = h.argc();
    while i < argc {
        if let Some(word) = h.arg(i) {
            test |= test_word(word);
            role |= role_word(word);
        }
        i += 1;
    }
    test && role
}

/// Role 3 and Role 4 take no environment at all (`envp[0] == NULL`).
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn empty_environment(h: &Sys) -> Result<(), Refuse> {
    if h.envc() == 0 {
        Ok(())
    } else {
        Err(Refuse::EnvironmentNotEmpty)
    }
}

/// Classify and validate an `arxd` entry vector.
///
/// Returns the role token for the entry's success edge. Every reserved vector
/// must be the exact Role 1, 2 or 4 vector and pass that role's validation;
/// every other reserved vector, and every vector that mixes a TEST word with a
/// role word, refuses. Every remaining vector is ordinary dispatch.
///
/// # Errors
///
/// Returns the reason for a refusal. The Linux entry turns every refusal into
/// `exit_group(3)`.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
pub(crate) fn classify_arxd(h: &Sys) -> Result<Token, Refuse> {
    if reserved(h) {
        if exact_service(h, b"run") {
            ground::validate(h, Service::Run)?;
            return Ok(Token::ServiceRun);
        }
        if exact_service(h, b"stop-cleanup") {
            ground::validate(h, Service::StopCleanup)?;
            return Ok(Token::StopCleanup);
        }
        if h.argc() == 3
            && arg_is(h, 0, b"arxd")
            && arg_is(h, 1, b"b1-actor")
            && arg_is(h, 2, pins::UNIT_ABI_FLAG)
        {
            empty_environment(h)?;
            return Ok(Token::B1Actor);
        }
        return Err(Refuse::ReservedNearMiss);
    }
    if mixes_test(h) {
        return Err(Refuse::TestMixed);
    }
    Ok(Token::Ordinary)
}

/// Classify and validate an `arxcovo-b1` entry vector: only exact Role 3.
///
/// # Errors
///
/// Returns the reason for a refusal.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
pub(crate) fn classify_b1(h: &Sys) -> Result<Token, Refuse> {
    if h.argc() == 2 && arg_is(h, 0, b"arxcovo-b1") && arg_is(h, 1, pins::UNIT_ABI_FLAG) {
        empty_environment(h)?;
        return Ok(Token::B1Attestor);
    }
    Err(Refuse::B1Vector)
}
