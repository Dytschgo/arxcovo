//! ADR 0101 proof 2. Compile separately beside owner_compare in each role.
//! Only the fixed linked-libc entry point is exposed. No caller-selected NSS,
//! caching, fallback, account reduction or authority to execute.
//!
//! The enclosing operation must already have validated its inputs and role,
//! qualified the exact release, default dispatch and shared view, and arranged
//! an enforceable absolute deadline. These synchronous calls can block. A
//! successful libc return cannot prove freshness, uniqueness or completeness.
//! Peer authentication, local custody and final revalidation remain external.

use super::owner_compare::{Group, Lookup, Lookups, Membership, Passwd, Request};
use std::ffi::{CStr, CString};

const RECORD_BYTES: usize = 65_536;
const MAX_GROUPS: usize = 1024;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Error {
    InvalidLogin,
    Unavailable,
    Malformed,
    Inconsistent,
    Unverified,
}

/// Implement only inside the trusted integration for this single operation.
/// No production implementation or permissive default here. Fail closed on
/// unknowns. Evidence must cover this invocation, including hidden source
/// failures, aliases, truncation, caches and caller-dependent dispatch.
pub(super) trait Qualification {
    /// Check the live context and deadline before each call.
    fn check_live(&mut self, login: &str) -> Result<(), Error>;

    /// Independently establish a definitive negative for this exact lookup.
    /// Zero status plus NULL, errno or absence in local files alone cannot.
    fn confirm_absence(&mut self, login: &str, key: &CStr) -> Result<(), Error>;

    /// Establish complete, current, unambiguous results for all six calls,
    /// including getgrouplist (even when the reported counts agree).
    fn verify_complete(&mut self, answers: Lookups<'_>) -> Result<(), Error>;
}

struct User {
    login: String,
    uid: u32,
    primary_gid: u32,
    shell: Vec<u8>,
}

struct Mapping {
    name: Vec<u8>,
    gid: u32,
}

/// Records are private, owned copies. No libc pointers survive a call.
pub(super) struct Records {
    login_key: String,
    forward: User,
    reverse_uid: u32,
    reverse: User,
    primary_lookup_gid: u32,
    primary: Mapping,
    membership_gid: u32,
    raw: Vec<u32>,
    sudo: Option<Mapping>,
    wheel: Option<Mapping>,
}

impl Records {
    pub(super) fn lookups(&self) -> Lookups<'_> {
        fn named(mapping: &Option<Mapping>) -> Lookup<Group<'_>> {
            match mapping {
                Some(group) => Lookup::One(group.view()),
                None => Lookup::ConfirmedAbsent,
            }
        }
        Lookups {
            forward: Lookup::One(self.forward.view()),
            reverse_uid: self.reverse_uid,
            reverse: Lookup::One(self.reverse.view()),
            primary_lookup_gid: self.primary_lookup_gid,
            primary: Lookup::One(self.primary.view()),
            membership: Membership {
                login: &self.login_key,
                primary_gid: self.membership_gid,
                raw: &self.raw,
            },
            sudo: named(&self.sudo),
            wheel: named(&self.wheel),
        }
    }
}

// Inspect only our initialized buffer. Never follow a returned pointer or
// scan beyond the end, even if libc returns a pointer outside the buffer.
fn field(buffer: &[u8], pointer: *const u8) -> Result<&[u8], Error> {
    let offset = pointer
        .addr()
        .checked_sub(buffer.as_ptr().addr())
        .ok_or(Error::Malformed)?;
    let bytes = CStr::from_bytes_until_nul(buffer.get(offset..).ok_or(Error::Malformed)?)
        .map_err(|_| Error::Malformed)?
        .to_bytes();
    if bytes.is_empty() || bytes.iter().any(|b| matches!(b, b':' | b'\r' | b'\n')) {
        return Err(Error::Malformed);
    }
    Ok(bytes)
}

impl User {
    fn copy(
        buffer: &[u8],
        name: *const u8,
        uid: u32,
        primary_gid: u32,
        shell: *const u8,
    ) -> Result<Self, Error> {
        let login = std::str::from_utf8(field(buffer, name)?).map_err(|_| Error::Malformed)?;
        let shell = field(buffer, shell)?;
        if !(1000..u32::MAX).contains(&uid)
            || matches!(primary_gid, 0 | u32::MAX)
            || shell.ends_with(b"nologin")
            || shell.ends_with(b"false")
        {
            return Err(Error::Malformed);
        }
        Ok(Self {
            login: login.to_owned(),
            uid,
            primary_gid,
            shell: shell.to_vec(),
        })
    }

    fn view(&self) -> Passwd<'_> {
        Passwd {
            login: &self.login,
            uid: self.uid,
            primary_gid: self.primary_gid,
            shell: &self.shell,
        }
    }
}

impl Mapping {
    fn copy(buffer: &[u8], name: *const u8, gid: u32) -> Result<Self, Error> {
        let name = field(buffer, name)?;
        if name.contains(&b',') || gid == u32::MAX {
            return Err(Error::Malformed);
        }
        Ok(Self {
            name: name.to_vec(),
            gid,
        })
    }

    fn view(&self) -> Group<'_> {
        Group {
            name: &self.name,
            gid: self.gid,
        }
    }
}

enum PasswdKey<'a> {
    Name(&'a CStr),
    Uid(u32),
}

enum GroupKey {
    Gid(u32),
    Name(&'static CStr),
}

// The only non-native implementation is an inert test fixture.
trait Calls {
    fn passwd(&mut self, key: PasswdKey<'_>) -> Result<User, Error>;
    fn group(&mut self, key: GroupKey) -> Result<Option<Mapping>, Error>;
    fn groups(
        &mut self,
        login: &CStr,
        primary: u32,
        output: &mut [u32; MAX_GROUPS],
        count: &mut i32,
    ) -> i32;
}

fn returned<T>(status: i32, expected: *mut T, result: *mut T) -> Result<bool, Error> {
    if status != 0 {
        Err(Error::Unavailable)
    } else if result.is_null() {
        Ok(false) // No record. This says nothing about why.
    } else if result != expected {
        Err(Error::Malformed)
    } else {
        Ok(true)
    }
}

fn named_group(
    calls: &mut impl Calls,
    evidence: &mut impl Qualification,
    login: &str,
    key: &'static CStr,
    primary: &Mapping,
) -> Result<Option<Mapping>, Error> {
    evidence.check_live(login)?;
    let answer = calls.group(GroupKey::Name(key))?;
    if let Some(mapping) = &answer {
        if mapping.name != key.to_bytes() {
            return Err(Error::Inconsistent);
        }
    } else {
        evidence.confirm_absence(login, key)?;
    }
    if (primary.name == key.to_bytes()) != answer.as_ref().is_some_and(|g| g.gid == primary.gid) {
        return Err(Error::Inconsistent);
    }
    Ok(answer)
}

fn collect(
    login: &str,
    calls: &mut impl Calls,
    evidence: &mut impl Qualification,
) -> Result<Records, Error> {
    // Reuse only the syntax predicate here. Binding and stored IDs stay with
    // the candidate. No local ID or provider hint is an input to resolution.
    let login = Request::Bind { login }
        .login()
        .map_err(|_| Error::InvalidLogin)?;
    let key = CString::new(login).map_err(|_| Error::InvalidLogin)?;
    evidence.check_live(login)?;
    let forward = calls.passwd(PasswdKey::Name(&key))?;
    if forward.login != login {
        return Err(Error::Inconsistent);
    }
    let reverse_uid = forward.uid;
    evidence.check_live(login)?;
    let reverse = calls.passwd(PasswdKey::Uid(reverse_uid))?;
    if reverse.view() != forward.view() {
        return Err(Error::Inconsistent);
    }

    let primary_lookup_gid = forward.primary_gid;
    evidence.check_live(login)?;
    let primary = calls
        .group(GroupKey::Gid(primary_lookup_gid))?
        .ok_or(Error::Unavailable)?;
    if primary.gid != primary_lookup_gid {
        return Err(Error::Inconsistent);
    }

    let membership_gid = forward.primary_gid;
    let mut groups = [u32::MAX; MAX_GROUPS];
    let mut count = MAX_GROUPS as i32;
    evidence.check_live(login)?;
    let status = calls.groups(&key, membership_gid, &mut groups, &mut count);
    if status < 0 {
        return Err(Error::Unavailable);
    }
    if count != status || !(1..=MAX_GROUPS as i32).contains(&count) {
        return Err(Error::Malformed);
    }
    // Refuse any visible writes beyond the reported prefix. This conservative
    // check still cannot prove that libc returned every membership.
    let (raw, tail) = groups.split_at(count as usize);
    if tail.iter().any(|gid| *gid != u32::MAX) {
        return Err(Error::Malformed);
    }
    if raw.contains(&u32::MAX) || !raw.contains(&membership_gid) {
        return Err(Error::Malformed);
    }

    let sudo = named_group(calls, evidence, login, c"sudo", &primary)?;
    let wheel = named_group(calls, evidence, login, c"wheel", &primary)?;
    if matches!((&sudo, &wheel), (Some(s), Some(w)) if s.gid == w.gid) {
        return Err(Error::Inconsistent);
    }

    let records = Records {
        login_key: login.to_owned(),
        forward,
        reverse_uid,
        reverse,
        primary_lookup_gid,
        primary,
        membership_gid,
        raw: raw.to_vec(),
        sudo,
        wheel,
    };
    evidence.verify_complete(records.lookups())?;
    Ok(records)
}

/// This entry is compiled in the Linux test harness. Its only test refuses\n/// before any libc call. There is no qualified live caller yet.
/// Build once per role with its own qualified libc. This function cannot
/// identify the linked libc, its NSS modules or the origin of an answer.
#[cfg(target_os = "linux")]
pub(super) fn resolve_default(
    login: &str,
    evidence: &mut impl Qualification,
) -> Result<Records, Error> {
    collect(login, &mut linux::Linked, evidence)
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::ptr::null_mut;

    pub(super) struct Linked;

    impl Calls for Linked {
        fn passwd(&mut self, key: PasswdKey<'_>) -> Result<User, Error> {
            let mut record = libc::passwd {
                pw_name: null_mut(),
                pw_passwd: null_mut(),
                pw_uid: u32::MAX,
                pw_gid: u32::MAX,
                pw_gecos: null_mut(),
                pw_dir: null_mut(),
                pw_shell: null_mut(),
            };
            let mut result = null_mut();
            let mut buffer = vec![0xff_u8; RECORD_BYTES];
            let buf = buffer.as_mut_ptr().cast();
            let len = buffer.len();
            // SAFETY: the name is a live C string. The caller-owned record,
            // buffer and result slot are distinct and writable for the call.
            let status = unsafe {
                match key {
                    PasswdKey::Name(name) => {
                        libc::getpwnam_r(name.as_ptr(), &mut record, buf, len, &mut result)
                    }
                    PasswdKey::Uid(uid) => {
                        libc::getpwuid_r(uid, &mut record, buf, len, &mut result)
                    }
                }
            };
            if !returned(status, &raw mut record, result)? {
                return Err(Error::Unavailable);
            }
            User::copy(
                &buffer,
                record.pw_name.cast(),
                record.pw_uid,
                record.pw_gid,
                record.pw_shell.cast(),
            )
        }

        fn group(&mut self, key: GroupKey) -> Result<Option<Mapping>, Error> {
            let mut record = libc::group {
                gr_name: null_mut(),
                gr_passwd: null_mut(),
                gr_gid: u32::MAX,
                gr_mem: null_mut(),
            };
            let mut result = null_mut();
            let mut buffer = vec![0xff_u8; RECORD_BYTES];
            let buf = buffer.as_mut_ptr().cast();
            let len = buffer.len();
            // SAFETY: same independent writable storage as passwd. The only
            // name keys are static C strings. No gr_mem pointers are followed.
            let status = unsafe {
                match key {
                    GroupKey::Gid(gid) => libc::getgrgid_r(gid, &mut record, buf, len, &mut result),
                    GroupKey::Name(name) => {
                        libc::getgrnam_r(name.as_ptr(), &mut record, buf, len, &mut result)
                    }
                }
            };
            if !returned(status, &raw mut record, result)? {
                return Ok(None);
            }
            Mapping::copy(&buffer, record.gr_name.cast(), record.gr_gid).map(Some)
        }

        fn groups(
            &mut self,
            login: &CStr,
            primary: u32,
            output: &mut [u32; MAX_GROUPS],
            count: &mut i32,
        ) -> i32 {
            *count = output.len() as i32;
            // SAFETY: login is NUL terminated. The writable element count is
            // the exact array capacity. Only a validated prefix is consumed.
            unsafe { libc::getgrouplist(login.as_ptr(), primary, output.as_mut_ptr(), count) }
        }
    }
}

#[cfg(test)]
#[path = "owner_lookup_tests.rs"]
mod tests;
