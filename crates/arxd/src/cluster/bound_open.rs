//! Retained store construction; no production startup caller.

use rusqlite::{Connection, ffi};
use std::{ffi::CStr, fs::File, path::Path};

type IdentityAbi = ffi::ArxIdentityV1;
const _: () = {
    assert!(size_of::<IdentityAbi>() == 80);
    assert!(align_of::<IdentityAbi>() == 4);
    assert!(std::mem::offset_of!(IdentityAbi, magic) == 0);
    assert!(std::mem::offset_of!(IdentityAbi, abi_version) == 4);
    assert!(std::mem::offset_of!(IdentityAbi, struct_bytes) == 8);
    assert!(std::mem::offset_of!(IdentityAbi, status) == 12);
    assert!(std::mem::offset_of!(IdentityAbi, os_errno) == 16);
    assert!(std::mem::offset_of!(IdentityAbi, vfs_kind) == 20);
    assert!(std::mem::offset_of!(IdentityAbi, dev_lo) == 24);
    assert!(std::mem::offset_of!(IdentityAbi, dev_hi) == 28);
    assert!(std::mem::offset_of!(IdentityAbi, ino_lo) == 32);
    assert!(std::mem::offset_of!(IdentityAbi, ino_hi) == 36);
    assert!(std::mem::offset_of!(IdentityAbi, nlink_lo) == 40);
    assert!(std::mem::offset_of!(IdentityAbi, nlink_hi) == 44);
    assert!(std::mem::offset_of!(IdentityAbi, mode) == 48);
    assert!(std::mem::offset_of!(IdentityAbi, flags) == 52);
    assert!(std::mem::offset_of!(IdentityAbi, reserved) == 56);
};

#[derive(Debug, PartialEq, Eq)]
struct ObjectId(u64, u64);

#[cfg(any(unix, test))]
fn initial() -> IdentityAbi {
    IdentityAbi {
        magic: 0x4152_5849,
        abi_version: 1,
        struct_bytes: 80,
        status: u32::MAX,
        os_errno: 0,
        vfs_kind: 0,
        dev_lo: 0,
        dev_hi: 0,
        ino_lo: 0,
        ino_hi: 0,
        nlink_lo: 0,
        nlink_hi: 0,
        mode: 0,
        flags: 0,
        reserved: [0; 6],
    }
}
fn words(lo: u32, hi: u32) -> u64 {
    (u64::from(hi) << 32) | u64::from(lo)
}

// Format validation is deliberately distinct from real native identity evidence.
#[cfg(any(unix, test))]
fn decode(rc: i32, a: &IdentityAbi, kind: u32) -> Result<ObjectId, ()> {
    if rc != ffi::SQLITE_OK
        || a.magic != 0x4152_5849
        || a.abi_version != 1
        || a.struct_bytes != 80
        || a.status != 0
        || a.os_errno != 0
        || a.vfs_kind != kind
        || !(1..=2).contains(&kind)
        || a.flags != 0
        || a.reserved != [0; 6]
        || words(a.nlink_lo, a.nlink_hi) != 1
        || a.mode & 0o170_000 != 0o100_000
        || a.mode & 0o077 != 0
    {
        return Err(());
    }
    Ok(ObjectId(
        words(a.dev_lo, a.dev_hi),
        words(a.ino_lo, a.ino_hi),
    ))
}

fn qualify(db: &mut Connection) -> Result<(), ()> {
    // Exclusive borrow encloses all public SQLite handle operations. No callbacks/SQL.
    unsafe {
        if ffi::sqlite3_libversion_number() != 3_050_002
            || CStr::from_ptr(ffi::sqlite3_sourceid()).to_bytes() != b"2025-06-28 14:00:48 2af157d77fb1304a74176eaee7fbc7c7e932d946bf25325e9c26c91db19e3079"
            || ffi::sqlite3_arxcovo_bound_abi_v1() != 1
            || ffi::sqlite3_arxcovo_qualify_main_v1(db.handle()) != ffi::SQLITE_OK {
            return Err(());
        }
    }
    Ok(())
}

#[cfg(unix)]
fn guard_id(file: &File) -> Result<ObjectId, ()> {
    use std::os::unix::fs::MetadataExt;
    let m = file.metadata().map_err(|_| ())?;
    if !m.is_file()
        || m.nlink() != 1
        || m.mode() & 0o077 != 0
        || m.uid() != crate::unix_ffi::effective_uid()
    {
        return Err(());
    }
    // MetadataExt on macOS exposes signed dev_t through u64; reject negative origin.
    #[cfg(target_os = "macos")]
    if m.dev() > i32::MAX as u64 {
        return Err(());
    }
    Ok(ObjectId(m.dev(), m.ino()))
}
#[cfg(windows)]
fn windows_id(handle: windows_sys::Win32::Foundation::HANDLE) -> Result<ObjectId, ()> {
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        Storage::FileSystem::{
            FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_TYPE_DISK,
        },
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(());
    }
    // SAFETY: SQLite's borrowed file handle stays open through both queries.
    let borrowed = unsafe { std::os::windows::io::BorrowedHandle::borrow_raw(handle) };
    let info = if crate::win32::file_type(borrowed) == FILE_TYPE_DISK {
        crate::win32::file_information(borrowed)
    } else {
        None
    };
    let Some(info) = info else {
        return Err(());
    };
    if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || info.nNumberOfLinks != 1
    {
        return Err(());
    }
    Ok(ObjectId(
        u64::from(info.dwVolumeSerialNumber),
        words(info.nFileIndexLow, info.nFileIndexHigh),
    ))
}
#[cfg(windows)]
fn guard_id(file: &File) -> Result<ObjectId, ()> {
    use std::os::windows::io::AsRawHandle;
    windows_id(file.as_raw_handle())
}

fn actual_id(db: &mut Connection) -> Result<ObjectId, ()> {
    qualify(db)?;
    #[cfg(unix)]
    {
        let mut a = initial();
        let rc = unsafe {
            ffi::sqlite3_file_control(
                db.handle(),
                c"main".as_ptr(),
                ffi::ARX_FCNTL_IDENTITY_V1,
                std::ptr::from_mut(&mut a).cast(),
            )
        };
        let kind = if cfg!(target_os = "macos") { 2 } else { 1 };
        decode(rc, &a, kind)
    }
    #[cfg(windows)]
    {
        let mut borrowed: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
        let rc = unsafe {
            ffi::sqlite3_file_control(
                db.handle(),
                c"main".as_ptr(),
                29,
                std::ptr::from_mut(&mut borrowed).cast(),
            )
        };
        if rc != ffi::SQLITE_OK {
            return Err(());
        }
        // Borrowed only for this measurement; never close, adopt or return HANDLE.
        windows_id(borrowed)
    }
}

fn verify(db: &mut Connection, original: &File, path: &Path) -> Result<ObjectId, ()> {
    crate::config::checked_path(path).map_err(|_| ())?;
    crate::security::private(path).map_err(|_| ())?;
    crate::security::private(path.parent().ok_or(())?).map_err(|_| ())?;
    let before = guard_id(original)?;
    let actual = actual_id(db)?;
    if actual != before || guard_id(original)? != before {
        return Err(());
    }
    // Recheck path object without treating it as SQLite identity proof.
    if guard_id(&File::open(path).map_err(|_| ())?)? != before {
        return Err(());
    }
    crate::config::checked_path(path).map_err(|_| ())?;
    crate::security::private(path).map_err(|_| ())?;
    Ok(actual)
}

fn immutable(path: &Path) -> rusqlite::Result<Connection> {
    let text = path
        .to_str()
        .ok_or(rusqlite::Error::InvalidPath(path.to_owned()))?
        .replace('\\', "/");
    let text = text.strip_prefix("//?/").unwrap_or(&text);
    let mut uri = String::from("file:");
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"/:_- .".contains(&b) && b != b' ' {
            uri.push(b as char);
        } else {
            let _ = std::fmt::Write::write_fmt(&mut uri, format_args!("%{b:02X}"));
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    Connection::open_with_flags(
        uri,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_URI
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
}

use super::{
    enrollment::ClusterId,
    log_store::VoteLogStore,
    startup_plan::{Guard, Owner},
    state_store::{Init, StateStore, StoreError},
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BoundFailure {
    Intent,
    Layout,
    Inspection(super::startup_plan::Refusal),
    Unavailable,
    Identity,
    Open(StoreError),
    Init(StoreError),
    Unwind,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BoundAttempt {
    Ready,
    Begun,
    Failed(BoundFailure),
    Complete,
}
#[derive(Clone, Copy)]
pub(super) enum BoundIntent {
    Fresh(Init),
    #[cfg_attr(not(any(test, target_os = "linux")), expect(dead_code))]
    PublishedJoin(Init),
    UntouchedGenesis(Init),
    Recovery(ClusterId),
    Inspect(ClusterId),
}
#[derive(Clone, Copy)]
enum StoreKind {
    State,
    VoteLog,
}
impl StoreKind {
    fn stem(self) -> &'static str {
        match self {
            Self::State => "cluster-state",
            Self::VoteLog => "cluster-log",
        }
    }
}
// Duplicates of the original guard share the Windows lock's handle lifetime.
// Release the cooperative store lock explicitly after its connection has dropped,
// while preserving the original Owner's identity guard.
struct StoreLock(File);
impl Drop for StoreLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}
pub(super) struct BoundLease {
    _lock: StoreLock,
    guard: File,
    _identity: ObjectId,
}
pub(super) struct BoundDb {
    pub(super) db: Connection,
    pub(super) dir: PathBuf,
    pub(super) lease: BoundLease,
}
// Connection always drops before either cooperative lock or retained original.
#[derive(Default)]
struct Pending {
    db: Option<Connection>,
    bound: Option<BoundDb>,
    lock: Option<StoreLock>,
    guard: Option<File>,
}
pub(super) struct BoundStores<'owner> {
    state: Option<StateStore>,
    log: Option<VoteLogStore>,
    inspection_state: Option<BoundDb>,
    pending: Pending,
    staged: Vec<Guard>,
    owner: &'owner mut Owner,
    failure: Option<BoundFailure>,
    #[cfg(test)]
    accesses: usize,
    #[cfg(test)]
    opens: Vec<usize>,
}
// Owned slots outlive the short Owner borrow, including partial acquisitions.
pub(super) struct OwnedStores {
    state: Option<StateStore>,
    log: Option<VoteLogStore>,
    _inspection_state: Option<BoundDb>,
    _pending: Pending,
    _staged: Vec<Guard>,
    failure: Option<BoundFailure>,
    #[cfg(test)]
    accesses: usize,
    #[cfg(test)]
    opens: Vec<usize>,
}
impl OwnedStores {
    #[cfg(test)]
    pub(super) fn io_counts(&self) -> (usize, usize) {
        (self.accesses, self.opens.len())
    }
    #[cfg(test)]
    pub(super) fn pointers(&self) -> (usize, usize) {
        (
            self.log.as_ref().unwrap().bound_pointer(),
            self.state.as_ref().unwrap().bound_pointer(),
        )
    }
    #[cfg(any(test, target_os = "linux"))]
    pub(super) fn first_failure_for_learner(&self) -> super::startup_plan::Refusal {
        use super::startup_plan::Refusal;
        match self.failure {
            Some(BoundFailure::Inspection(reason)) => reason,
            Some(BoundFailure::Layout) => Refusal::Layout,
            _ => Refusal::Store,
        }
    }
    pub(super) fn take_pair(&mut self) -> Result<(StateStore, VoteLogStore), BoundFailure> {
        self.failure.map_or(Ok(()), Err)?;
        if self.state.is_none() || self.log.is_none() {
            return Err(BoundFailure::Unavailable);
        }
        // All validation precedes these infallible moves.
        Ok((self.state.take().unwrap(), self.log.take().unwrap()))
    }
}
// Deliberately dormant until separately authorized startup integration. Tests exercise
// this concrete entry point; no public capability or live caller is introduced.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "store-only slice has no live caller")
)]
impl<'owner> BoundStores<'owner> {
    pub(super) fn acquire(owner: &'owner mut Owner, intent: BoundIntent) -> Self {
        let mut stores = Self {
            state: None,
            log: None,
            inspection_state: None,
            pending: Pending::default(),
            staged: Vec::new(),
            owner,
            failure: None,
            #[cfg(test)]
            accesses: 0,
            #[cfg(test)]
            opens: Vec::new(),
        };
        match stores.owner.bound_attempt {
            BoundAttempt::Failed(f) => {
                stores.failure = Some(f);
                return stores;
            }
            BoundAttempt::Begun | BoundAttempt::Complete => {
                stores.failure = Some(BoundFailure::Unavailable);
                return stores;
            }
            BoundAttempt::Ready => {}
        }
        let valid = match intent {
            BoundIntent::Fresh(_) | BoundIntent::UntouchedGenesis(_) => {
                stores.owner.plan.mode == super::startup_plan::Mode::CreateFounder
            }
            BoundIntent::PublishedJoin(_) => false,
            BoundIntent::Recovery(_) => stores.owner.plan.mode.recovery(),
            BoundIntent::Inspect(_) => true,
        };
        if !valid {
            stores.failure = Some(BoundFailure::Intent);
            return stores;
        }
        stores.owner.bound_attempt = BoundAttempt::Begun;
        let result = catch_unwind(AssertUnwindSafe(|| stores.construct(intent)));
        match result {
            Ok(Ok(())) => stores.owner.bound_attempt = BoundAttempt::Complete,
            Ok(Err(f)) => stores.fail(f),
            Err(_) => stores.fail(BoundFailure::Unwind),
        }
        stores
    }
    pub(super) fn into_owned(self) -> OwnedStores {
        OwnedStores {
            state: self.state,
            log: self.log,
            _inspection_state: self.inspection_state,
            _pending: self.pending,
            _staged: self.staged,
            failure: self.failure,
            #[cfg(test)]
            accesses: self.accesses,
            #[cfg(test)]
            opens: self.opens,
        }
    }
    /// One Begun interval covers readonly inspection and writable acquisition.
    /// The caller's validation runs while every acquired slot remains owned.
    pub(super) fn operational<T>(
        owner: &'owner mut Owner,
        intent: BoundIntent,
        inspect: impl FnOnce(&mut Self) -> Result<T, BoundFailure>,
        validate: impl FnOnce(&T, &StateStore, &mut VoteLogStore) -> Result<(), BoundFailure>,
    ) -> (OwnedStores, Option<T>) {
        let mut stores = Self {
            state: None,
            log: None,
            inspection_state: None,
            pending: Pending::default(),
            staged: Vec::new(),
            owner,
            failure: None,
            #[cfg(test)]
            accesses: 0,
            #[cfg(test)]
            opens: Vec::new(),
        };
        let valid = match intent {
            BoundIntent::Fresh(_) | BoundIntent::UntouchedGenesis(_) => {
                stores.owner.plan.mode == super::startup_plan::Mode::CreateFounder
            }
            BoundIntent::PublishedJoin(_) => stores.owner.published_baseline().is_ok(),
            BoundIntent::Recovery(_) => stores.owner.plan.mode.recovery(),
            BoundIntent::Inspect(_) => false,
        };
        match stores.owner.bound_attempt {
            BoundAttempt::Failed(f) => stores.failure = Some(f),
            BoundAttempt::Begun | BoundAttempt::Complete => {
                stores.failure = Some(BoundFailure::Unavailable);
            }
            BoundAttempt::Ready if !valid => stores.fail(BoundFailure::Intent),
            BoundAttempt::Ready => {}
        }
        if stores.failure.is_some() {
            return (stores.into_owned(), None);
        }
        stores.owner.bound_attempt = BoundAttempt::Begun;
        let result = catch_unwind(AssertUnwindSafe(|| {
            let observed = inspect(&mut stores)?;
            // Successful readonly observations are retired in connection/lease order
            // under the continuously held original outer lock.
            stores.inspection_state = None;
            stores.pending = Pending::default();
            stores.construct(intent)?;
            validate(
                &observed,
                stores.state.as_ref().unwrap(),
                stores.log.as_mut().unwrap(),
            )?;
            Ok(observed)
        }));
        let observed = match result {
            Ok(Ok(value)) => {
                stores.owner.bound_attempt = BoundAttempt::Complete;
                Some(value)
            }
            Ok(Err(f)) => {
                stores.fail(f);
                None
            }
            Err(_) => {
                stores.fail(BoundFailure::Unwind);
                None
            }
        };
        (stores.into_owned(), observed)
    }
    pub(super) fn validate_owner_for_start(
        &mut self,
        validate: impl FnOnce(&Owner) -> Result<(), super::startup_plan::Refusal>,
    ) -> Result<(), BoundFailure> {
        #[cfg(test)]
        self.access();
        validate(self.owner).map_err(BoundFailure::Inspection)
    }
    pub(super) fn inspect_for_start<T>(
        &mut self,
        cluster: ClusterId,
        read: impl FnOnce(&Connection, &File, &Connection, &File) -> Result<T, StoreError>,
    ) -> Result<T, BoundFailure> {
        self.construct(BoundIntent::Inspect(cluster))?;
        self.inspect(read)
    }
    pub(super) fn inspect<T>(
        &mut self,
        read: impl FnOnce(&Connection, &File, &Connection, &File) -> Result<T, StoreError>,
    ) -> Result<T, BoundFailure> {
        self.status()?;
        let result = catch_unwind(AssertUnwindSafe(|| {
            let bound = self
                .pending
                .bound
                .as_ref()
                .ok_or(BoundFailure::Unavailable)?;
            if !bound
                .db
                .is_readonly("main")
                .map_err(|_| BoundFailure::Unavailable)?
            {
                return Err(BoundFailure::Unavailable);
            }
            let state = self
                .inspection_state
                .as_ref()
                .ok_or(BoundFailure::Unavailable)?;
            if !state
                .db
                .is_readonly("main")
                .map_err(|_| BoundFailure::Unavailable)?
            {
                return Err(BoundFailure::Unavailable);
            }
            let value = read(&state.db, &state.lease.guard, &bound.db, &bound.lease.guard)
                .map_err(BoundFailure::Init)?;
            self.owner
                .inspect_validate()
                .map_err(BoundFailure::Inspection)?;
            Ok(value)
        }));
        match result {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(f)) => {
                self.fail(f);
                Err(f)
            }
            Err(_) => {
                self.fail(BoundFailure::Unwind);
                Err(BoundFailure::Unwind)
            }
        }
    }
    // Closed store-only access; no raw connections, adapters or Engine escape.
    fn validate_pair(
        &mut self,
        validate: impl FnOnce(&StateStore, &mut VoteLogStore) -> Result<(), StoreError>,
    ) -> Result<(), BoundFailure> {
        self.status()?;
        validate(
            self.state.as_ref().ok_or(BoundFailure::Unavailable)?,
            self.log.as_mut().ok_or(BoundFailure::Unavailable)?,
        )
        .map_err(BoundFailure::Init)
    }
    fn fail(&mut self, f: BoundFailure) {
        self.failure = Some(f);
        self.owner.bound_attempt = BoundAttempt::Failed(f);
    }
    pub(super) fn status(&self) -> Result<(), BoundFailure> {
        self.failure.map_or(Ok(()), Err)
    }
    pub(super) fn first_failure(&self) -> Option<BoundFailure> {
        self.failure
    }
    #[cfg(test)]
    fn access(&mut self) {
        self.accesses += 1;
    }
    fn original(&mut self, name: &str, fresh: bool) -> Result<File, BoundFailure> {
        if fresh {
            let g = self
                .owner
                .bound_create(name)
                .map_err(|_| BoundFailure::Layout)?;
            self.staged.push(g);
            self.staged
                .last()
                .unwrap()
                .bound_duplicate()
                .map_err(|_| BoundFailure::Layout)
        } else {
            self.owner
                .bound_guard(name)
                .map_err(|_| BoundFailure::Layout)
        }
    }
    fn open(&mut self, kind: StoreKind, fresh: bool, readonly: bool) -> Result<(), BoundFailure> {
        #[cfg(test)]
        self.access();
        let stem = kind.stem();
        self.pending.lock = Some(StoreLock(
            self.original(&format!("{stem}.lock"), fresh).map_err(|f| {
                if readonly {
                    BoundFailure::Inspection(super::startup_plan::Refusal::Ownership)
                } else {
                    f
                }
            })?,
        ));
        self.pending
            .lock
            .as_ref()
            .unwrap()
            .0
            .try_lock()
            .map_err(|_| {
                if readonly {
                    BoundFailure::Inspection(super::startup_plan::Refusal::Ownership)
                } else {
                    BoundFailure::Open(StoreError::Io)
                }
            })?;
        self.pending.guard = Some(self.original(&format!("{stem}.sqlite3"), fresh)?);
        self.validate_open_layout(readonly)?;
        let path = self.owner.plan.state.join(format!("{stem}.sqlite3"));
        #[cfg(test)]
        {
            if matches!(kind, StoreKind::VoteLog) {
                tests::boundary("second", self)?;
            }
            tests::boundary("open", self)?;
        }
        #[cfg(test)]
        let path = tests::sqlite_open_path(&path);
        let flags = if readonly {
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
        } else {
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
        };
        self.pending.db = Some(
            if readonly {
                immutable(&path)
            } else {
                Connection::open_with_flags(&path, flags)
            }
            .map_err(|_| BoundFailure::Open(StoreError::Sql))?,
        );
        #[cfg(test)]
        self.opens
            .push(unsafe { self.pending.db.as_ref().unwrap().handle() } as usize);
        let identity = verify(
            self.pending.db.as_mut().unwrap(),
            self.pending.guard.as_ref().unwrap(),
            &path,
        )
        .map_err(|()| BoundFailure::Identity)?;
        self.validate_open_layout(readonly)?;
        self.pending.bound = Some(BoundDb {
            db: self.pending.db.take().unwrap(),
            dir: self.owner.plan.state.clone(),
            lease: BoundLease {
                _lock: self.pending.lock.take().unwrap(),
                guard: self.pending.guard.take().unwrap(),
                _identity: identity,
            },
        });
        Ok(())
    }
    fn validate_open_layout(&self, readonly: bool) -> Result<(), BoundFailure> {
        if readonly {
            self.owner
                .inspect_validate()
                .map_err(BoundFailure::Inspection)
        } else {
            self.owner
                .bound_validate(&self.staged, true)
                .map_err(|_| BoundFailure::Layout)
        }
    }
    fn require_v2(&self) -> Result<(), BoundFailure> {
        #[cfg(test)]
        tests::application_sql();
        let v: u32 = self
            .pending
            .bound
            .as_ref()
            .unwrap()
            .db
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .map_err(|_| BoundFailure::Init(StoreError::Sql))?;
        if v != 2 {
            return Err(BoundFailure::Init(StoreError::Unsupported));
        }
        Ok(())
    }
    fn construct_inspect(&mut self) -> Result<(), BoundFailure> {
        self.owner
            .inspect_validate()
            .map_err(BoundFailure::Inspection)?;
        self.open(StoreKind::State, false, true)?;
        self.inspection_state = self.pending.bound.take();
        self.open(StoreKind::VoteLog, false, true)?;
        #[cfg(test)]
        tests::pair_final();
        for (bound, kind) in [
            (self.inspection_state.as_mut().unwrap(), StoreKind::State),
            (self.pending.bound.as_mut().unwrap(), StoreKind::VoteLog),
        ] {
            verify(
                &mut bound.db,
                &bound.lease.guard,
                &bound.dir.join(format!("{}.sqlite3", kind.stem())),
            )
            .map_err(|()| BoundFailure::Identity)?;
        }
        self.owner
            .inspect_validate()
            .map_err(BoundFailure::Inspection)
    }
    fn validate_constructed_pair(&mut self) -> Result<(), BoundFailure> {
        self.validate_pair(|state, log| {
            let metadata = log.log_state()?;
            let valid = if let Some(applied) = state.applied() {
                if applied.index > i64::MAX as u64 {
                    return Err(StoreError::Corrupt);
                }
                let end = applied.index.checked_add(1).ok_or(StoreError::Corrupt)?;
                match metadata.purged {
                    Some(p) if p.index > applied.index => false,
                    Some(p) if p.index == applied.index => p == applied,
                    _ if metadata.last.is_none_or(|last| last.index < applied.index) => {
                        metadata.last < Some(applied)
                    }
                    _ => {
                        let rows = log.entries(applied.index, end, 1)?;
                        rows.len() == 1 && rows[0].0 == applied
                    }
                }
            } else {
                metadata.purged.is_none()
            };
            valid.then_some(()).ok_or(StoreError::Corrupt)
        })
    }
    fn construct(&mut self, intent: BoundIntent) -> Result<(), BoundFailure> {
        #[cfg(test)]
        self.access();
        let fresh = matches!(
            intent,
            BoundIntent::Fresh(_) | BoundIntent::PublishedJoin(_)
        );
        if matches!(intent, BoundIntent::PublishedJoin(_)) {
            self.owner
                .published_baseline()
                .map_err(|_| BoundFailure::Layout)?;
        } else if fresh {
            self.owner
                .fresh_baseline()
                .map_err(|_| BoundFailure::Layout)?;
        } else {
            self.owner.recheck().map_err(|f| {
                if matches!(intent, BoundIntent::Inspect(_)) {
                    BoundFailure::Inspection(f)
                } else {
                    BoundFailure::Layout
                }
            })?;
        }
        let init = match intent {
            BoundIntent::Fresh(i)
            | BoundIntent::PublishedJoin(i)
            | BoundIntent::UntouchedGenesis(i) => i,
            BoundIntent::Recovery(cluster) | BoundIntent::Inspect(cluster) => Init {
                cluster,
                first_free: std::num::NonZeroU64::new(1).unwrap(),
            },
        };
        if matches!(intent, BoundIntent::Inspect(_)) {
            return self.construct_inspect();
        }
        self.open(StoreKind::State, fresh, false)?;
        if !fresh {
            self.require_v2()?;
        }
        let initialized = StateStore::initialize_bound(self.pending.bound.as_mut().unwrap(), init)
            .map_err(BoundFailure::Init)?;
        self.state = Some(StateStore::from_initialized(
            self.pending.bound.take().unwrap(),
            initialized,
        ));
        // TRUNCATE may leave a zero journal; validate it before the next acquisition.
        self.owner
            .bound_validate(&self.staged, true)
            .map_err(|_| BoundFailure::Layout)?;
        self.open(StoreKind::VoteLog, fresh, false)?;
        if !fresh {
            self.require_v2()?;
        }
        let initialized =
            VoteLogStore::initialize_bound(self.pending.bound.as_mut().unwrap(), init.cluster)
                .map_err(BoundFailure::Init)?;
        self.log = Some(VoteLogStore::from_initialized(
            self.pending.bound.take().unwrap(),
            initialized,
        ));
        #[cfg(test)]
        tests::boundary("preflight", self)?;
        if !matches!(intent, BoundIntent::Recovery(_)) {
            let state = self.state.as_ref().unwrap();
            let log = self.log.as_mut().unwrap();
            if *state.state()
                != super::enrollment::EnrollmentState::new(init.cluster, init.first_free)
                || state.applied().is_some()
                || state.membership().is_some()
                || log.vote().map_err(BoundFailure::Init)?.is_some()
                || log
                    .log_state()
                    .map_err(BoundFailure::Init)?
                    .purged
                    .is_some()
                || log.live().map_err(BoundFailure::Init)? != 0
            {
                return Err(BoundFailure::Layout);
            }
        }
        self.validate_constructed_pair()?;
        if fresh {
            self.owner
                .bound_install(&mut self.staged)
                .map_err(|_| BoundFailure::Layout)?;
        } else {
            self.owner.recheck().map_err(|_| BoundFailure::Layout)?;
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod tests;
