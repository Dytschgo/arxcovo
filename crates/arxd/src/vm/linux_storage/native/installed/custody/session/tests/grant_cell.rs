//! The writer grant cell follows every writer turnover the custody thread publishes, refuses
//! with no writer or an unhealthy one, and never caches a withdrawn grant.
#![forbid(unsafe_code)]

use super::*;
use crate::vm::{
    linux_installed::WriterGrants,
    linux_test_admission::{Refusal, native::StorageWriterGrant},
};
use rustix::process::{Pid, getpid};

fn binding(seed: u8, number: i64) -> WriterBinding {
    WriterBinding {
        identity: [seed; 32],
        epoch: WriterEpoch {
            binding: [seed ^ 0x5a; 32],
            number,
        },
        journal: [0x10; 32],
        boot: [0x20; 16],
    }
}

fn grant(seed: u8, epoch: i64) -> StorageWriterGrant {
    StorageWriterGrant {
        binding: [seed ^ 0x5a; 32],
        epoch,
    }
}

#[test]
fn the_cell_always_reads_the_current_writer_and_follows_turnover() {
    let published = PublishedWriter::default();
    let cell = WriterGrantCell::new(published.clone());
    assert_eq!(cell.current(), Err(Refusal::Binding), "no writer yet");

    let live = || WriterHealth::of_pid(getpid()).unwrap();
    published.set(Some((binding(1, 1), live()))).unwrap();
    assert_eq!(cell.current(), Ok(grant(1, 1)));

    // Turnover: the custody thread publishes the next session; the same cell follows it.
    published.set(Some((binding(2, 2), live()))).unwrap();
    assert_eq!(cell.current(), Ok(grant(2, 2)), "no rebuild needed");
    let second = WriterGrantCell::new(published.clone());
    assert_eq!(
        second.current(),
        cell.current(),
        "every cell sees one writer"
    );

    // Withdrawal (fencing between sessions) leaves no stale grant behind.
    published
        .withdraw(None, Instant::now() + Duration::from_secs(1))
        .unwrap();
    assert_eq!(cell.current(), Err(Refusal::Binding), "withdrawn");

    published.set(Some((binding(3, 3), live()))).unwrap();
    assert_eq!(cell.current(), Ok(grant(3, 3)));
    published.set(None).unwrap();
    assert_eq!(cell.current(), Err(Refusal::Binding), "retired writer");
}

#[test]
fn an_exited_writer_peer_refuses_its_grant() {
    let mut child = std::process::Command::new("/usr/bin/sleep")
        .arg("10")
        .spawn()
        .unwrap();
    let pid = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
    let published = PublishedWriter::default();
    let cell = WriterGrantCell::new(published.clone());
    published
        .set(Some((binding(4, 4), WriterHealth::of_pid(pid).unwrap())))
        .unwrap();
    assert_eq!(cell.current(), Ok(grant(4, 4)));
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(cell.current(), Err(Refusal::Binding), "the writer exited");
}
