#![forbid(unsafe_code)]

use super::*;
use crate::vm::Refusal;

#[test]
fn fresh_open_descriptions_serialize_even_from_the_same_enrollment_fd() {
    let temp = tempfile::tempdir().unwrap();
    let enrollment = File::open(temp.path()).unwrap();
    let first = NativeWriter::acquire_workspace(enrollment.as_fd()).unwrap();
    let other_enrollment = File::open(temp.path()).unwrap();
    for supplied in [&enrollment, &other_enrollment] {
        assert!(matches!(
            NativeWriter::acquire_workspace(supplied.as_fd()),
            Err(Denied(Refusal::Busy))
        ));
    }
    drop(first);
    assert!(NativeWriter::acquire_workspace(other_enrollment.as_fd()).is_ok());
}

#[test]
fn relative_names_cannot_reach_other_storage_roots() {
    assert!(one_component(c"claim-001"));
    for name in [
        c"",
        c".",
        c"..",
        c"../static",
        c"../backups",
        c"/golden",
        c"child/slot",
    ] {
        assert!(!one_component(name));
    }
}

#[test]
fn a_second_process_gets_busy_until_the_writer_drops_its_description() {
    let temp = tempfile::tempdir().unwrap();
    let enrolled = File::open(temp.path()).unwrap();
    let first = NativeWriter::acquire_workspace(enrolled.as_fd()).unwrap();

    let test = module_path!().split_once("::").unwrap().1;
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("{test}::competing_workspace_lock_child"),
        ])
        .env("ARX_STORAGE_LOCK_FIXTURE", temp.path())
        .output()
        .unwrap();
    assert!(result.status.success());
    assert!(
        String::from_utf8(result.stdout)
            .unwrap()
            .contains("1 passed")
    );
    drop(first);
    assert!(NativeWriter::acquire_workspace(enrolled.as_fd()).is_ok());
}

#[test]
fn competing_workspace_lock_child() {
    let Some(path) = std::env::var_os("ARX_STORAGE_LOCK_FIXTURE") else {
        return;
    };
    let enrolled = File::open(path).unwrap();
    assert!(matches!(
        NativeWriter::acquire_workspace(enrolled.as_fd()),
        Err(Denied(Refusal::Busy))
    ));
}

#[test]
fn authority_serializes_before_asking_for_a_qualified_lease() {
    struct Unqualified(Cell<usize>);

    impl InstalledWriterIssuer for Unqualified {
        fn hold(&self, _: &Assignment) -> Result<Box<dyn InstalledWriterLease + '_>, Denied> {
            self.0.set(self.0.get() + 1);
            Err(UNCONFIRMED)
        }
    }

    impl MetadataObserver for Unqualified {
        fn exclude_balance(
            &self,
            _: BorrowedFd<'_>,
            _: Id,
            _: u64,
        ) -> Result<Box<dyn MetadataFence + '_>, crate::vm::linux_storage::NativeRefusal> {
            Err(UNKNOWN)
        }
    }

    let temp = tempfile::tempdir().unwrap();
    let enrolled = File::open(temp.path()).unwrap();
    let issuer = Unqualified(Cell::new(0));
    let assignment = contract::tests::pin().assignment;
    let authority = InstalledOwnerAuthority::new(
        assignment.enrollment,
        assignment.allocation,
        assignment.scope,
        assignment.limits,
        OwnerDirectories {
            workspace: enrolled.as_fd(),
            anchor_name: c"claim",
            anchor: enrolled.as_fd(),
            runtime: None,
        },
        &issuer,
        OwnerMetadata {
            observer: &issuer,
            outer: enrolled.as_fd(),
            fsid: [17; 16],
            profile: 32,
        },
    )
    .unwrap();
    let first = NativeWriter::acquire_workspace(enrolled.as_fd()).unwrap();
    assert!(matches!(authority.lock(), Err(Denied(Refusal::Busy))));
    assert_eq!(issuer.0.get(), 0);
    drop(first);
    assert!(matches!(
        authority.lock(),
        Err(Denied(Refusal::CleanupUnconfirmed))
    ));
    assert_eq!(issuer.0.get(), 1);
}
