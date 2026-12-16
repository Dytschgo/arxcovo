//! Exercise the native, descriptor-relative reopen against real prepared files.
#![forbid(unsafe_code)]

use super::*;
use crate::vm::linux_storage::{
    native::effects::prepare_create::Preparation, preparation::restart_members,
};
use std::os::unix::fs::symlink;

#[test]
fn reopen_checks_the_complete_layout_and_never_follows_a_substituted_leaf() {
    run_case(|case| {
        let backend = case.fixture.custody(&case.enrollment, None);
        let writer =
            StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend)
                .unwrap();
        let clone = case.fresh(&writer, CloneLayout::Prepared);
        let allocation = clone.allocation();
        let session = clone.begin_preparation(&writer, NOW).unwrap();
        let (media, pair, seed) = prepare(case, &session, clone.golden_disk);
        clone
            .finish_preparation(&writer, &session, &media, pair, seed.pin)
            .unwrap()
            .unwrap();
        let scope = writer.guard.select_scope(allocation).unwrap();
        let members = case
            .store()
            .read_only(|db| restart_members(db, scope))
            .unwrap();
        let held = Preparation {
            writer: &writer.guard,
            allocation,
            scope,
        };
        {
            let [_, _, reader] = held.birth_media(&members, seed.pin).unwrap();
            let flags = rustix::fs::fcntl_getfl(&reader).unwrap();
            assert!(!flags.intersects(rustix::fs::OFlags::PATH | rustix::fs::OFlags::ACCMODE));
            assert_eq!(reader.metadata().unwrap().mode() & 0o7777, 0o400);
            assert_eq!(
                reader.metadata().unwrap().ino(),
                seed.path.metadata().unwrap().ino()
            );
            assert!(seed.pin.verify(reader, seed.pin.size).unwrap());
        }
        let reopen = || held.restart_media(&members, seed.pin);
        let [disk, vars] = reopen().unwrap();
        for (file, evidence) in [disk, vars].into_iter().zip(pair) {
            assert_eq!(file.metadata().unwrap().len(), evidence.pin.size);
            assert_eq!(
                u128::from(file.metadata().unwrap().ino()).to_le_bytes(),
                evidence.identity.file
            );
            assert!(
                rustix::fs::fcntl_getfl(file)
                    .unwrap()
                    .contains(rustix::fs::OFlags::RDWR)
            );
        }
        let mut replaced = members;
        replaced[3].1[0] ^= 1;
        assert!(held.restart_media(&replaced, seed.pin).is_err());
        let slot = seed.path.parent().unwrap();
        let path = slot.join("disk.qcow2");
        let saved = case.fixture.data.path().join("held-disk");
        fs::rename(&path, &saved).unwrap();
        symlink(&saved, &path).unwrap();
        assert!(reopen().is_err());
        fs::remove_file(&path).unwrap();
        fs::copy(&saved, &path).unwrap();
        assert!(reopen().is_err());
        fs::remove_file(&path).unwrap();
        fs::rename(&saved, &path).unwrap();
        fs::hard_link(&path, &saved).unwrap();
        assert!(reopen().is_err());
    });
}
