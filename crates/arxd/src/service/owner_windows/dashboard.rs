//! Private credential custody for the Windows service dashboard.
use super::{
    Error, Failure, OpenError, ProtectedFiles, ProtectionPolicy, digest, optional, raw_open, read,
    structural,
};
use crate::{
    dashboard::password::{LOCK_FILE, PASSWORD_FILE, Verifier},
    service::ExitCode,
};
use std::{fs::File, path::Path};
use windows_sys::Win32::{
    Foundation::{GENERIC_READ, GENERIC_WRITE},
    Storage::FileSystem::{CREATE_NEW, FILE_SHARE_READ, OPEN_EXISTING, READ_CONTROL},
};

const RECORD_LIMIT: usize = 256;

fn check_lock(file: &File, policy: &ProtectionPolicy) -> Result<(), Failure> {
    policy.check(file, false)?;
    if file.metadata().map_err(|_| Failure::Io)?.len() != 0 {
        return Err(Failure::RecoveryRequired);
    }
    Ok(())
}

fn open_lock(dir: &Path) -> Result<Option<File>, Failure> {
    optional(&dir.join(LOCK_FILE), READ_CONTROL | GENERIC_READ, 0)
}

pub(in crate::service) fn load(dir: &Path) -> Result<(Verifier, File), ExitCode> {
    load_with(dir, &ProtectionPolicy::production())
}

fn load_with(dir: &Path, policy: &ProtectionPolicy) -> Result<(Verifier, File), ExitCode> {
    let lock = runtime_file(&dir.join(LOCK_FILE), 0)?;
    if lock.metadata().map_err(|_| ExitCode::Config)?.len() != 0 {
        return Err(ExitCode::Config);
    }
    policy
        .check(&lock, false)
        .map_err(|_| ExitCode::Permissions)?;
    let mut record = runtime_file(&dir.join(PASSWORD_FILE), FILE_SHARE_READ)?;
    policy
        .check(&record, false)
        .map_err(|_| ExitCode::Permissions)?;
    if record.metadata().map_err(|_| ExitCode::Config)?.len() > RECORD_LIMIT as u64 {
        return Err(ExitCode::Config);
    }
    let bytes = read(&mut record, RECORD_LIMIT, policy).map_err(|_| ExitCode::Config)?;
    let text = String::from_utf8(bytes).map_err(|_| ExitCode::Config)?;
    let verifier = Verifier::from_record(text).map_err(|_| ExitCode::Config)?;
    Ok((verifier, lock))
}

fn runtime_file(path: &Path, share: u32) -> Result<File, ExitCode> {
    let file = crate::win32::open_file(
        path,
        READ_CONTROL | GENERIC_READ,
        share,
        OPEN_EXISTING,
        None,
    )
    .map_err(|error| {
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            ExitCode::Permissions
        } else {
            ExitCode::Config
        }
    })?;
    structural(&file, false).map_err(|_| ExitCode::Layout)?;
    Ok(file)
}

fn read_record(dir: &Path, policy: &ProtectionPolicy) -> Result<Option<Vec<u8>>, Failure> {
    optional(
        &dir.join(PASSWORD_FILE),
        READ_CONTROL | GENERIC_READ,
        FILE_SHARE_READ,
    )?
    .map(|mut file| read(&mut file, RECORD_LIMIT, policy))
    .transpose()
}

#[cfg(not(test))]
pub(in crate::service) fn provision(guard: &super::OwnerGuard) -> Result<(), OpenError> {
    use super::{enable_restore, pin_private_dirs};
    use crate::dashboard::password::{password_record, prompt_password};
    let layout = guard.layout();
    let path = layout.dashboard_state();
    let policy = ProtectionPolicy::production();
    let _pins = pin_private_dirs(
        layout.private_dirs().iter().chain(std::iter::once(&path)),
        &policy,
        super::layout::check_windows_ancestor,
    )?;
    enable_restore()?;
    let files = ProtectedFiles { root: path, policy };
    provision_with(&files, || {
        let password = prompt_password().map_err(|_| Error::Config)?;
        password_record(&password).map_err(|_| Error::Config)
    })
}

fn provision_with(
    files: &ProtectedFiles,
    record: impl FnOnce() -> Result<String, Error>,
) -> Result<(), OpenError> {
    let lock = if let Some(lock) = open_lock(&files.root)? {
        lock
    } else {
        let descriptor = super::descriptor(&files.policy.creation_descriptor())?;
        let lock = raw_open(
            &files.root.join(LOCK_FILE),
            GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
            0,
            CREATE_NEW,
            Some(&descriptor),
        )?;
        lock.sync_all().map_err(|_| Failure::Io)?;
        lock
    };
    check_lock(&lock, &files.policy)?;
    let old = read_record(&files.root, &files.policy)?;
    let value = record()?;
    files.cleanup("dashboard-owner.phc.staging")?;
    let staged = files.stage(
        PASSWORD_FILE,
        value.as_bytes(),
        old.as_deref().map(digest),
        RECORD_LIMIT,
    )?;
    Ok(files.publish(staged)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dashboard::password::password_record;

    #[test]
    fn dashboard_provisioning_and_runtime_share_lock_and_atomically_rotate_record() {
        let tree = tempfile::tempdir().unwrap();
        let files = ProtectedFiles {
            root: tree.path().to_path_buf(),
            policy: ProtectionPolicy {
                fixture_owner: Some(crate::local::current_identity().unwrap()),
            },
        };
        assert!(matches!(
            load_with(&files.root, &files.policy),
            Err(ExitCode::Config)
        ));
        let hash = |value| password_record(value).map_err(|_| Error::Config);
        provision_with(&files, || hash("fixture password")).unwrap();
        let initial = read_record(&files.root, &files.policy).unwrap().unwrap();
        let (verifier, lock) = load_with(&files.root, &files.policy).unwrap();
        assert!(verifier.accepts("owner", "fixture password"));
        assert!(provision_with(&files, || panic!("lock must refuse before prompting")).is_err());
        drop(lock);
        assert!(provision_with(&files, || Err(Error::Config)).is_err());
        assert_eq!(
            read_record(&files.root, &files.policy).unwrap(),
            Some(initial.clone())
        );
        provision_with(&files, || hash("rotated fixture")).unwrap();
        assert_ne!(
            read_record(&files.root, &files.policy).unwrap().unwrap(),
            initial
        );
        let (verifier, _) = load_with(&files.root, &files.policy).unwrap();
        assert!(verifier.accepts("owner", "rotated fixture"));
        assert!(!verifier.accepts("owner", "fixture password"));
        assert!(!files.root.join("dashboard-owner.phc.staging").exists());
    }

    #[test]
    fn production_dashboard_descriptor_is_system_owned_and_private() {
        let descriptor =
            super::super::descriptor(&ProtectionPolicy::production().creation_descriptor())
                .unwrap();
        let protection =
            crate::service::native::windows_descriptor_protection(descriptor.as_ptr()).unwrap();
        use crate::service::layout::{Ace, Protection};
        let Protection::Windows {
            owner,
            protected,
            dacl_present,
            aces,
        } = protection
        else {
            panic!("expected Windows descriptor");
        };
        assert_eq!(owner, "S-1-5-18");
        assert!(protected && dacl_present);
        assert_eq!(aces.len(), 2);
        for (ace, expected) in aces.iter().zip(["S-1-5-18", "S-1-5-32-544"]) {
            assert!(matches!(ace, Ace::Allow { sid, .. } if sid == expected));
        }
    }
}
