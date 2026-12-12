//! Inert synthetic records only. No system calls or dispatch simulation.
use super::super::owner_compare::{Answers, GroupRow, LocalRows, Refusal};
use super::*;
use std::ptr::{null, null_mut};

pub(in super::super) const LOGIN: &str = "fixture";
const USER: Passwd<'static> = Passwd {
    login: LOGIN,
    uid: 1061,
    primary_gid: 1072,
    shell: b"/bin/sh",
};
const BASE: Group<'static> = Group {
    name: b"base",
    gid: USER.primary_gid,
};
const SUDO: Group<'static> = Group {
    name: b"sudo",
    gid: 27,
};
const WHEEL: Group<'static> = Group {
    name: b"wheel",
    gid: 10,
};

#[derive(Debug, PartialEq, Eq)]
pub(in super::super) enum Call {
    Forward(Vec<u8>),
    Reverse(u32),
    Primary(u32),
    Membership(Vec<u8>, u32),
    Named(Vec<u8>),
}

pub(in super::super) struct Fixture {
    pub(in super::super) packing: [Packing; 2],
    forward: Passwd<'static>,
    reverse: Passwd<'static>,
    primary: Option<Group<'static>>,
    sudo: Option<Group<'static>>,
    wheel: Option<Group<'static>>,
    pub(in super::super) raw: &'static [u32],
    counts: Option<(i32, i32)>,
    pub(in super::super) fail: Option<usize>,
    pub(in super::super) calls: Vec<Call>,
}

impl Default for Fixture {
    fn default() -> Self {
        Self {
            packing: [Packing::Adjacent; 2],
            forward: USER,
            reverse: USER,
            primary: Some(BASE),
            sudo: None,
            wheel: None,
            raw: &[BASE.gid],
            counts: None,
            fail: None,
            calls: Vec::new(),
        }
    }
}

impl Fixture {
    pub(in super::super) fn scripted(
        &mut self,
        login: &str,
        evidence: &mut impl Qualification,
    ) -> Result<Records, Error> {
        collect(login, self, evidence)
    }

    fn step(&mut self, call: Call) -> Result<(), Error> {
        self.calls.push(call);
        if self.fail == Some(self.calls.len()) {
            return Err(Error::Unavailable);
        }
        Ok(())
    }
    fn resolve(&mut self) -> Result<Records, Error> {
        collect(LOGIN, self, &mut Evidence::qualified())
    }
}

impl Calls for Fixture {
    fn passwd(&mut self, key: PasswdKey<'_>) -> Result<(User, Packing), Error> {
        let (record, layout) = match key {
            PasswdKey::Name(key) => {
                self.step(Call::Forward(key.to_bytes().to_vec()))?;
                (self.forward, self.packing[0])
            }
            PasswdKey::Uid(uid) => {
                self.step(Call::Reverse(uid))?;
                (self.reverse, self.packing[1])
            }
        };
        let buffer = [record.login.as_bytes(), b"\0", record.shell, b"\0"].concat();
        let shell = buffer[record.login.len() + 1..].as_ptr();
        let user = User::copy(
            &buffer,
            buffer.as_ptr(),
            record.uid,
            record.primary_gid,
            shell,
        )?;
        Ok((user, layout))
    }

    fn group(&mut self, key: GroupKey) -> Result<Option<Mapping>, Error> {
        let record = match key {
            GroupKey::Gid(gid) => {
                self.step(Call::Primary(gid))?;
                self.primary
            }
            GroupKey::Name(key) => {
                self.step(Call::Named(key.to_bytes().to_vec()))?;
                match key.to_bytes() {
                    b"sudo" => self.sudo,
                    b"wheel" => self.wheel,
                    _ => panic!("unexpected mapping key"),
                }
            }
        };
        record
            .map(|g| {
                let buffer = [g.name, b"\0"].concat();
                Mapping::copy(&buffer, buffer.as_ptr(), g.gid)
            })
            .transpose()
    }

    fn groups(
        &mut self,
        login: &CStr,
        primary: u32,
        output: &mut [u32; MAX_GROUPS],
        count: &mut i32,
    ) -> i32 {
        assert_eq!(*count, 1024);
        assert!(output.iter().all(|g| *g == u32::MAX));
        if self
            .step(Call::Membership(login.to_bytes().to_vec(), primary))
            .is_err()
        {
            return -1;
        }
        let n = self.raw.len().min(output.len());
        output[..n].copy_from_slice(&self.raw[..n]);
        let len = self.raw.len() as i32;
        let (status, reported) = self.counts.unwrap_or((len, len));
        *count = reported;
        status
    }
}

pub(in super::super) struct Evidence {
    live_checks: usize,
    expires_at: Option<usize>,
    negatives: Vec<Vec<u8>>,
    uncertain: Option<&'static [u8]>,
    complete: bool,
    final_checks: usize,
}

impl Evidence {
    pub(in super::super) fn expired() -> Self {
        Self {
            expires_at: Some(1),
            ..Self::qualified()
        }
    }

    pub(in super::super) fn qualified() -> Self {
        Self {
            live_checks: 0,
            expires_at: None,
            negatives: Vec::new(),
            uncertain: None,
            complete: true,
            final_checks: 0,
        }
    }
}

impl Qualification for Evidence {
    fn check_live(&mut self, login: &str) -> Result<(), Error> {
        assert_eq!(login, LOGIN);
        self.live_checks += 1;
        if self.expires_at == Some(self.live_checks) {
            return Err(Error::Unverified);
        }
        Ok(())
    }
    fn confirm_absence(&mut self, login: &str, key: &CStr) -> Result<(), Error> {
        assert_eq!(login, LOGIN);
        self.negatives.push(key.to_bytes().to_vec());
        if self.uncertain == Some(key.to_bytes()) {
            return Err(Error::Unverified);
        }
        Ok(())
    }
    fn verify_reply(&mut self, _: Lookups<'_>) -> Result<(), Error> {
        assert_eq!(self.final_checks, 1);
        Ok(())
    }
    fn verify_complete(&mut self, answers: Lookups<'_>, _: [Packing; 2]) -> Result<(), Error> {
        assert_eq!(answers.membership.login, LOGIN);
        self.final_checks += 1;
        if !self.complete {
            return Err(Error::Unverified);
        }
        Ok(())
    }
}

#[test]
fn invalid_request_makes_no_calls() {
    let mut f = Fixture::default();
    let mut e = Evidence::qualified();
    for login in ["", "123", "a:b", "a\0b", "x\n", &"é".repeat(129)] {
        assert_eq!(
            collect(login, &mut f, &mut e).err(),
            Some(Error::InvalidLogin)
        );
    }
    assert!(f.calls.is_empty());
    assert_eq!(e.live_checks, 0);
}

#[test]
fn each_call_is_fresh_and_uses_the_actual_forward_answers() {
    let other = Passwd {
        uid: 5011,
        primary_gid: 4022,
        shell: b"/bin/\xffsh",
        ..USER
    };
    let mut f = Fixture {
        forward: other,
        reverse: other,
        primary: Some(Group {
            name: b"\xffteam",
            gid: 4022,
        }),
        raw: &[0, 4022, 27, 4022, 10],
        sudo: Some(SUDO),
        wheel: Some(WHEEL),
        ..Fixture::default()
    };
    for _ in 0..2 {
        let mut e = Evidence::qualified();
        let records = collect(LOGIN, &mut f, &mut e).unwrap();
        assert_eq!(
            std::mem::take(&mut f.calls),
            [
                Call::Forward(LOGIN.as_bytes().to_vec()),
                Call::Reverse(5011),
                Call::Primary(4022),
                Call::Membership(LOGIN.as_bytes().to_vec(), 4022),
                Call::Named(b"sudo".to_vec()),
                Call::Named(b"wheel".to_vec()),
            ]
        );
        assert_eq!((e.live_checks, e.final_checks), (6, 1));
        assert!(e.negatives.is_empty());
        let a = records.lookups();
        assert!(matches!(a.forward, Lookup::One(p) if p == other));
        assert!(matches!(a.reverse, Lookup::One(p) if p == other));
        assert_eq!(a.reverse_uid, 5011);
        assert_eq!(
            (a.primary_lookup_gid, a.membership.primary_gid),
            (4022, 4022)
        );
        assert!(matches!(a.primary, Lookup::One(p) if Some(p) == f.primary));
        assert_eq!(a.membership.raw, f.raw);
        assert!(matches!(a.sudo, Lookup::One(SUDO)));
        assert!(matches!(a.wheel, Lookup::One(WHEEL)));
    }
}

#[test]
fn no_partial_answer_after_any_lookup_error_or_loss_of_evidence() {
    for index in 1..=6 {
        let mut f = Fixture {
            fail: Some(index),
            ..Fixture::default()
        };
        let mut e = Evidence::qualified();
        assert_eq!(
            collect(LOGIN, &mut f, &mut e).err(),
            Some(Error::Unavailable)
        );
        assert_eq!(f.calls.len(), index);
        assert_eq!(e.negatives.len(), usize::from(index == 6));
        assert_eq!(e.final_checks, 0);
        let mut f = Fixture::default();
        let mut e = Evidence {
            expires_at: Some(index),
            ..Evidence::qualified()
        };
        assert_eq!(
            collect(LOGIN, &mut f, &mut e).err(),
            Some(Error::Unverified)
        );
        assert_eq!(f.calls.len(), index - 1);
    }
    let mut e = Evidence {
        complete: false,
        ..Evidence::qualified()
    };
    let mut f = Fixture {
        sudo: Some(SUDO),
        wheel: Some(WHEEL),
        ..Fixture::default()
    };
    assert_eq!(
        collect(LOGIN, &mut f, &mut e).err(),
        Some(Error::Unverified)
    );
    assert_eq!((f.calls.len(), e.final_checks), (6, 1));
}

#[test]
fn every_negative_needs_its_own_confirmation() {
    for key in [b"sudo".as_slice(), b"wheel"] {
        let mut e = Evidence {
            uncertain: Some(key),
            ..Evidence::qualified()
        };
        assert_eq!(
            collect(LOGIN, &mut Fixture::default(), &mut e).err(),
            Some(Error::Unverified)
        );
        assert_eq!(e.negatives.last().unwrap(), key);
        assert_eq!(e.final_checks, 0);
    }
    let mut e = Evidence::qualified();
    let r = collect(LOGIN, &mut Fixture::default(), &mut e).unwrap();
    assert_eq!(e.negatives, [b"sudo".to_vec(), b"wheel".to_vec()]);
    assert!(matches!(r.lookups().sudo, Lookup::ConfirmedAbsent));
    assert!(matches!(r.lookups().wheel, Lookup::ConfirmedAbsent));
}

#[test]
fn record_status_and_pointer_identity_are_both_required() {
    let (mut a, mut b) = (0_u8, 1_u8);
    let expected = &raw mut a;
    let other = &raw mut b;
    for status in [-1, 1, 34] {
        for result in [null_mut(), expected, other] {
            assert_eq!(returned(status, expected, result), Err(Error::Unavailable));
        }
    }
    assert_eq!(returned(0, expected, other), Err(Error::Malformed));
    assert_eq!(returned(0, expected, null_mut()), Ok(false));
    assert_eq!(returned(0, expected, expected), Ok(true));
}

#[test]
fn only_bounded_terminated_fields_are_copied() {
    let mut buf = vec![0xff_u8; RECORD_BYTES];
    let start = buf.as_ptr();
    for pointer in [
        null(),
        start.wrapping_sub(1),
        start,
        start.wrapping_add(RECORD_BYTES),
        start.wrapping_add(RECORD_BYTES + 1),
    ] {
        assert_eq!(field(&buf, pointer), Err(Error::Malformed));
    }
    buf[RECORD_BYTES - 1] = 0;
    assert_eq!(field(&buf, start).unwrap().len(), RECORD_BYTES - 1);
    assert_eq!(
        field(&buf, start.wrapping_add(RECORD_BYTES - 1)),
        Err(Error::Malformed)
    );
    assert_eq!(
        User::copy(&buf, start, USER.uid, BASE.gid, start).err(),
        Some(Error::Malformed)
    );
    buf[..8].copy_from_slice(b"abc\0/sh\0");
    let user = User::copy(&buf, start, USER.uid, BASE.gid, start.wrapping_add(4)).unwrap();
    let group = Mapping::copy(&buf, start, BASE.gid).unwrap();
    buf.fill(0);
    assert_eq!(user.login, "abc");
    assert_eq!(user.shell, b"/sh");
    assert_eq!(group.name, b"abc");
}

#[test]
fn passwd_keys_ids_and_exact_shell_must_agree() {
    for changed in [
        Passwd {
            login: "alias",
            ..USER
        },
        Passwd { uid: 1062, ..USER },
        Passwd {
            primary_gid: 1073,
            ..USER
        },
        Passwd {
            shell: b"/bin/bash",
            ..USER
        },
    ] {
        for mut f in [
            Fixture {
                forward: changed,
                ..Fixture::default()
            },
            Fixture {
                reverse: changed,
                ..Fixture::default()
            },
        ] {
            assert_eq!(f.resolve().err(), Some(Error::Inconsistent));
            assert!(f.calls.len() <= 2);
        }
    }
    for changed in [
        Passwd { uid: 999, ..USER },
        Passwd {
            uid: u32::MAX,
            ..USER
        },
        Passwd {
            primary_gid: 0,
            ..USER
        },
        Passwd {
            primary_gid: u32::MAX,
            ..USER
        },
        Passwd { shell: b"", ..USER },
        Passwd {
            shell: b"/bin/false",
            ..USER
        },
        Passwd {
            shell: b"/sbin/nologin",
            ..USER
        },
        Passwd {
            shell: b"sh\n",
            ..USER
        },
        Passwd {
            shell: b"sh:x",
            ..USER
        },
        Passwd {
            shell: b"sh\r",
            ..USER
        },
    ] {
        for mut f in [
            Fixture {
                forward: changed,
                ..Fixture::default()
            },
            Fixture {
                reverse: changed,
                ..Fixture::default()
            },
        ] {
            assert_eq!(f.resolve().err(), Some(Error::Malformed));
        }
    }
}

#[test]
fn malformed_missing_and_aliased_mappings_are_refused() {
    let mut f = Fixture {
        primary: None,
        ..Fixture::default()
    };
    assert_eq!(f.resolve().err(), Some(Error::Unavailable));
    for name in [b"".as_slice(), b"bad:", b"a,b", b"bad\n"] {
        let mut f = Fixture {
            primary: Some(Group { name, ..BASE }),
            ..Fixture::default()
        };
        assert_eq!(f.resolve().err(), Some(Error::Malformed));
    }
    let mut bad = Fixture {
        sudo: Some(Group {
            gid: u32::MAX,
            ..SUDO
        }),
        ..Fixture::default()
    };
    assert_eq!(bad.resolve().err(), Some(Error::Malformed));
    for mut f in [
        Fixture {
            primary: Some(SUDO),
            ..Fixture::default()
        },
        Fixture {
            primary: Some(Group {
                name: b"wheel",
                ..BASE
            }),
            ..Fixture::default()
        },
        Fixture {
            sudo: Some(WHEEL),
            ..Fixture::default()
        },
        Fixture {
            wheel: Some(SUDO),
            ..Fixture::default()
        },
        Fixture {
            sudo: Some(Group {
                gid: BASE.gid,
                ..SUDO
            }),
            ..Fixture::default()
        },
        Fixture {
            sudo: Some(SUDO),
            wheel: Some(Group {
                gid: SUDO.gid,
                ..WHEEL
            }),
            ..Fixture::default()
        },
    ] {
        assert_eq!(f.resolve().err(), Some(Error::Inconsistent));
    }
    let group = Group {
        name: b"sudo",
        ..BASE
    };
    let mut f = Fixture {
        primary: Some(group),
        sudo: Some(group),
        ..Fixture::default()
    };
    assert!(f.resolve().is_ok());
}

#[test]
fn membership_counts_are_checked_before_slicing_without_repair() {
    for counts in [
        (-1, 1025),
        (0, 0),
        (1, -1),
        (1, 0),
        (0, 1),
        (2, 1),
        (1, 2),
        (2, 2),
        (1025, 1025),
        (i32::MAX, i32::MAX),
    ] {
        let mut f = Fixture {
            counts: Some(counts),
            ..Fixture::default()
        };
        let expected = if counts.0 < 0 {
            Error::Unavailable
        } else {
            Error::Malformed
        };
        assert_eq!(f.resolve().err(), Some(expected));
        assert_eq!(f.calls.len(), 4);
    }
    for raw in [&[][..], &[0, 27], &[BASE.gid, u32::MAX], &[BASE.gid; 1025]] {
        let mut f = Fixture {
            raw,
            ..Fixture::default()
        };
        assert_eq!(f.resolve().err(), Some(Error::Malformed));
    }
    let mut underreported = Fixture {
        raw: &[BASE.gid, 42],
        counts: Some((1, 1)),
        ..Fixture::default()
    };
    assert_eq!(underreported.resolve().err(), Some(Error::Malformed));
    let mut exact = Fixture {
        raw: &[BASE.gid; 1024],
        ..Fixture::default()
    };
    assert_eq!(
        exact.resolve().unwrap().lookups().membership.raw,
        &[BASE.gid; 1024]
    );
}

#[test]
fn valid_alternate_service_facts_reach_comparison_including_membership_only() {
    let candidate = Fixture::default().resolve().unwrap();
    let rows = [GroupRow {
        group: BASE,
        members: &[],
    }];
    let local = LocalRows {
        passwd: &[USER],
        groups: &rows,
    };
    let request = Request::Bound {
        login: LOGIN,
        identity: "1061",
        primary_gid: BASE.gid,
    };
    let prepared = request.prepare(local).unwrap();
    let host = Fixture::default().resolve().unwrap();
    let agreed = prepared
        .compare(Answers {
            candidate: candidate.lookups(),
            host: host.lookups(),
        })
        .unwrap();
    assert_eq!(
        (agreed.uid, agreed.primary_gid, agreed.administrative),
        (USER.uid, BASE.gid, false)
    );
    let other = Passwd {
        primary_gid: 4072,
        ..USER
    };
    for mut f in [
        Fixture {
            forward: other,
            reverse: other,
            primary: Some(Group {
                name: b"other",
                gid: 4072,
            }),
            raw: &[4072],
            ..Fixture::default()
        },
        Fixture {
            raw: &[BASE.gid, 42],
            ..Fixture::default()
        },
    ] {
        let host = f.resolve().unwrap();
        for req in [Request::Bind { login: LOGIN }, request] {
            let p = req
                .prepare(LocalRows {
                    passwd: &[USER],
                    groups: &rows,
                })
                .unwrap();
            assert_eq!(
                p.compare(Answers {
                    candidate: candidate.lookups(),
                    host: host.lookups()
                })
                .err(),
                Some(Refusal::Disagreement)
            );
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn partially_filled_native_records_do_not_supply_missing_ids() {
    use crate::service::linux_nss;

    // Even valid in-buffer strings cannot turn untouched numeric fields into
    // answers. In particular a missing group ID must not imply group zero.
    let fields = b"fixture\0/bin/sh\0";
    let record = linux_nss::empty_passwd();
    for (uid, gid) in [(record.pw_uid, USER.primary_gid), (USER.uid, record.pw_gid)] {
        assert_eq!(
            User::copy(fields, fields.as_ptr(), uid, gid, fields[8..].as_ptr()).err(),
            Some(Error::Malformed)
        );
    }
    let group = linux_nss::empty_group();
    assert_eq!(
        Mapping::copy(fields, fields.as_ptr(), group.gr_gid).err(),
        Some(Error::Malformed)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linked_entry_refuses_expired_context_before_lookup() {
    let mut evidence = Evidence::qualified();
    evidence.expires_at = Some(1);
    assert_eq!(
        resolve_default(LOGIN, &mut evidence).err(),
        Some(Error::Unverified)
    );
    assert_eq!((evidence.live_checks, evidence.final_checks), (1, 0));
    assert!(evidence.negatives.is_empty());
}

#[test]
fn packing_requires_bounded_native_strings_and_checks_the_nul_boundary() {
    let mut buffer = *b"x\0\x001061\x001072\0\0/nonexistent\0";
    let mut record = crate::service::linux_nss::empty_passwd();
    let start = buffer.as_mut_ptr();
    record.pw_passwd = start.cast();
    record.pw_dir = start.wrapping_add(14).cast();
    record.pw_gecos = start.wrapping_add(2).cast();
    assert!(packing(&buffer, &record) == Ok(Packing::Adjacent));
    record.pw_gecos = start.wrapping_add(13).cast();
    assert!(packing(&buffer, &record) == Ok(Packing::Separated));
    for invalid in [
        null_mut(),
        start.wrapping_sub(1),
        start.wrapping_add(buffer.len()),
    ] {
        record.pw_gecos = invalid.cast();
        assert!(packing(&buffer, &record) == Err(Error::Malformed));
    }
    record.pw_gecos = start.wrapping_add(2).cast();
    *buffer.last_mut().unwrap() = 1;
    assert!(packing(&buffer, &record) == Err(Error::Malformed));
}

#[path = "paired.rs"]
pub(in super::super) mod paired;
