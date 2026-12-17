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

#[test]
fn seed_measurement_reads_only_the_recorded_seed_beneath_the_owner_slot() {
    use crate::vm::{
        linux_storage::{clone::writer::Allocation, native::effects::prepare_create::SeedIo},
        paths::FileIdentity,
    };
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
        let leaf = seed.path.clone();
        let slot = leaf.parent().unwrap().to_owned();
        // The owner-only slot the root supervisor cannot search without CAP_DAC_*.
        assert_eq!(slot.metadata().unwrap().mode() & 0o7777, 0o2700);
        let stat = leaf.metadata().unwrap();
        let id = FileIdentity {
            volume: stat.dev(),
            file: u128::from(stat.ino()).to_le_bytes(),
        };
        let generation = allocation.generation;
        let size = seed.pin.size;
        let digest = [0x5a; 32];
        let measure =
            |generation, id, size, io| held.measure_seed(&members, generation, id, size, Some(io));
        let ok = || measure(generation, id, size, SeedIo::Measurement(Some(digest)));
        // Exactly the 32-byte digest, idempotent, and nothing in the slot changes.
        let names = || {
            let mut names: Vec<_> = fs::read_dir(&slot)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        let listed = names();
        assert_eq!(ok().unwrap(), digest);
        assert_eq!(ok().unwrap(), digest);
        assert_eq!(names(), listed);
        assert_eq!(leaf.metadata().unwrap().ino(), stat.ino());
        assert_eq!(leaf.metadata().unwrap().mode() & 0o7777, 0o400);
        for io in [
            SeedIo::Measurement(None),
            SeedIo::Measurement(Some([0; 32])),
            SeedIo::EnableFailure,
        ] {
            assert!(measure(generation, id, size, io).is_err());
        }
        let good = SeedIo::Measurement(Some(digest));

        // Wrong or unrecorded generation, for this lease and for another slot.
        let mut other = generation;
        other[0] ^= 1;
        assert!(measure(other, id, size, good).is_err());
        let unrecorded = Preparation {
            writer: &writer.guard,
            allocation: Allocation {
                generation: other,
                ..allocation
            },
            scope,
        };
        assert!(
            unrecorded
                .measure_seed(&members, other, id, size, Some(good))
                .is_err()
        );

        // Replaced identity (st_ino or st_dev) and size mismatch.
        let mut inode = id;
        inode.file[0] ^= 1;
        let device = FileIdentity {
            volume: id.volume ^ 1,
            ..id
        };
        for (id, size) in [
            (inode, size),
            (device, size),
            (id, size + 1),
            (id, size - 1),
        ] {
            assert!(measure(generation, id, size, good).is_err());
        }
        let mut replaced = members;
        replaced[2].1[0] ^= 1;
        assert!(
            held.measure_seed(&replaced, generation, id, size, Some(good))
                .is_err()
        );
        assert_eq!(ok().unwrap(), digest);

        // Wrong mode.
        for mode in [0o600, 0o440, 0o444, 0o4400] {
            fs::set_permissions(&leaf, fs::Permissions::from_mode(mode)).unwrap();
            assert!(ok().is_err(), "{mode:o}");
        }
        fs::set_permissions(&leaf, fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(ok().unwrap(), digest);

        // A second link to the seed.
        let linked = case.fixture.data.path().join("seed-link");
        fs::hard_link(&leaf, &linked).unwrap();
        assert!(ok().is_err());
        fs::remove_file(&linked).unwrap();
        assert_eq!(ok().unwrap(), digest);

        // A symlink at cidata.iso, then a byte-identical replacement inode.
        let saved = case.fixture.data.path().join("held-seed");
        fs::rename(&leaf, &saved).unwrap();
        symlink(&saved, &leaf).unwrap();
        assert!(ok().is_err());
        fs::remove_file(&leaf).unwrap();
        fs::copy(&saved, &leaf).unwrap();
        fs::set_permissions(&leaf, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(ok().is_err());
        fs::remove_file(&leaf).unwrap();
        fs::rename(&saved, &leaf).unwrap();
        assert_eq!(ok().unwrap(), digest);

        // A symlink at prepare-<gen>.
        let moved = case.fixture.data.path().join("held-slot");
        fs::rename(&slot, &moved).unwrap();
        symlink(&moved, &slot).unwrap();
        assert!(ok().is_err());
        fs::remove_file(&slot).unwrap();
        fs::rename(&moved, &slot).unwrap();
        assert_eq!(ok().unwrap(), digest);
    });
}
