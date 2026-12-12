//! Proposed private proof 2 payloads only. No transport, trust or authority.
//! Frame exactly one whole payload under authenticated custody. Use fresh
//! trusted context and clock samples on every call. The caller owns single
//! use, enforced timeouts, source qualification and all final rechecks.
#![forbid(unsafe_code)]

use super::owner_compare::{Group, Lookup, Lookups, Membership, Passwd, Request};

const REQUEST: &[u8; 8] = b"ARXACC\x01Q";
const REPLY: &[u8; 8] = b"ARXACC\x01R";
const LOGIN: usize = 256;
const SHELL: usize = 4096;
const NAME: usize = 256;
pub(super) const GROUPS: usize = 1024;
pub(super) const MAX_REQUEST: usize = 8 + 1 + 32 + 16 + 32 + 8 + 4 + 4 + 2 + LOGIN;
pub(super) const MAX_REPLY: usize = MAX_REQUEST
    + 2 * (2 + LOGIN + 8 + 2 + SHELL)
    + 4
    + 4
    + (2 + NAME + 4)
    + (2 + LOGIN + 4 + 2 + 4 * GROUPS)
    + (1 + 2 + 4 + 4)
    + (1 + 2 + 5 + 4);

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Error {
    Malformed,
    Context,
    Expired,
    Incomplete,
}

use Error::{Context, Expired, Incomplete, Malformed};
type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(super) enum Operation {
    Bind = 1,
    Revalidate = 2,
    Preflight = 3,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Epoch {
    pub boot: [u8; 16],
    pub release: [u8; 32],
}

/// Selected by the trusted call site. Local IDs come from Prepared::local_ids.
/// The service uses only login as a lookup argument, never the local IDs.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Call<'a> {
    pub operation: Operation,
    pub challenge: [u8; 32],
    pub epoch: Epoch,
    pub deadline_ns: u64,
    pub local_uid: u32,
    pub local_gid: u32,
    pub login: &'a str,
}

fn login(value: &str) -> Result<()> {
    Request::Bind { login: value }
        .login()
        .map(|_| ())
        .map_err(|_| Malformed)
}

fn ids(uid: u32, gid: u32) -> Result<()> {
    if !(1000..u32::MAX).contains(&uid) || matches!(gid, 0 | u32::MAX) {
        return Err(Malformed);
    }
    Ok(())
}

impl Call<'_> {
    fn check(self, now_ns: u64) -> Result<()> {
        if self.challenge == [0; 32] || self.epoch.boot == [0; 16] || self.epoch.release == [0; 32]
        {
            return Err(Context);
        }
        if now_ns >= self.deadline_ns {
            return Err(Expired);
        }
        login(self.login)?;
        ids(self.local_uid, self.local_gid)
    }

    fn header(self, kind: &[u8; 8], now_ns: u64) -> Result<Vec<u8>> {
        self.check(now_ns)?;
        let mut out = kind.to_vec();
        out.push(self.operation as u8);
        out.extend(self.challenge);
        out.extend(self.epoch.boot);
        out.extend(self.epoch.release);
        out.extend(self.deadline_ns.to_be_bytes());
        out.extend(self.local_uid.to_be_bytes());
        out.extend(self.local_gid.to_be_bytes());
        put(&mut out, self.login.as_bytes());
        Ok(out)
    }
}

// Called only after the field-specific bounds below have been checked.
fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let (value, rest) = self.0.split_at_checked(count).ok_or(Malformed)?;
        self.0 = rest;
        Ok(value)
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Malformed)
    }

    fn number(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.fixed()?))
    }

    fn count(&mut self) -> Result<usize> {
        Ok(usize::from(u16::from_be_bytes(self.fixed()?)))
    }

    fn field(&mut self, max: usize) -> Result<&'a [u8]> {
        let len = self.count()?;
        if !(1..=max).contains(&len) {
            return Err(Malformed);
        }
        self.take(len)
    }

    fn login(&mut self) -> Result<&'a str> {
        std::str::from_utf8(self.field(LOGIN)?).map_err(|_| Malformed)
    }

    fn header(&mut self, kind: &[u8; 8], now_ns: u64) -> Result<Call<'a>> {
        if self.take(kind.len())? != kind {
            return Err(Malformed);
        }
        let call = Call {
            operation: match self.fixed()? {
                [1] => Operation::Bind,
                [2] => Operation::Revalidate,
                [3] => Operation::Preflight,
                _ => return Err(Malformed),
            },
            challenge: self.fixed()?,
            epoch: Epoch {
                boot: self.fixed()?,
                release: self.fixed()?,
            },
            deadline_ns: u64::from_be_bytes(self.fixed()?),
            local_uid: self.number()?,
            local_gid: self.number()?,
            login: self.login()?,
        };
        call.check(now_ns)?;
        Ok(call)
    }

    fn passwd(&mut self) -> Result<Passwd<'a>> {
        Ok(Passwd {
            login: self.login()?,
            uid: self.number()?,
            primary_gid: self.number()?,
            shell: self.field(SHELL)?,
        })
    }

    fn group(&mut self) -> Result<Group<'a>> {
        Ok(Group {
            name: self.field(NAME)?,
            gid: self.number()?,
        })
    }

    fn named(&mut self) -> Result<Lookup<Group<'a>>> {
        match self.fixed()? {
            [0] => Ok(Lookup::ConfirmedAbsent),
            [1] => Ok(Lookup::One(self.group()?)),
            _ => Err(Malformed),
        }
    }

    fn end(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Malformed)
        }
    }
}

pub(super) fn encode_request(call: Call<'_>, now_ns: u64) -> Result<Vec<u8>> {
    call.header(REQUEST, now_ns)
}

/// The service knows its own enrolled epoch independently. The authenticated
/// request supplies the other fields. This decoding does not authorize a call.
pub(super) fn decode_request(bytes: &[u8], enrolled: Epoch, now_ns: u64) -> Result<Call<'_>> {
    if bytes.len() > MAX_REQUEST {
        return Err(Malformed);
    }
    let mut input = Reader(bytes);
    let call = input.header(REQUEST, now_ns)?;
    input.end()?;
    if call.epoch != enrolled {
        return Err(Context);
    }
    Ok(call)
}

fn one<T>(lookup: Lookup<T>) -> Result<T> {
    match lookup {
        Lookup::One(value) => Ok(value),
        _ => Err(Incomplete),
    }
}

fn field(bytes: &[u8], max: usize) -> Result<()> {
    if !(1..=max).contains(&bytes.len())
        || bytes
            .iter()
            .any(|b| matches!(b, b'\0' | b':' | b'\r' | b'\n'))
    {
        return Err(Malformed);
    }
    Ok(())
}

// Check representation on BOTH paths. Do not repair or collapse inconsistent
// facts. Prepared::compare must check relationships between keys and answers,
// membership completeness against the other views, and stored IDs.
fn validate(facts: Lookups<'_>) -> Result<()> {
    for record in [one(facts.forward)?, one(facts.reverse)?] {
        login(record.login)?;
        ids(record.uid, record.primary_gid)?;
        field(record.shell, SHELL)?;
        if record.shell.ends_with(b"false") || record.shell.ends_with(b"nologin") {
            return Err(Malformed);
        }
    }
    ids(facts.reverse_uid, facts.primary_lookup_gid)?;
    let group = one(facts.primary)?;
    field(group.name, NAME)?;
    if group.name.contains(&b',') || matches!(group.gid, 0 | u32::MAX) {
        return Err(Malformed);
    }
    let m = facts.membership;
    login(m.login)?;
    if matches!(m.primary_gid, 0 | u32::MAX)
        || !(1..=GROUPS).contains(&m.raw.len())
        || m.raw.contains(&u32::MAX)
    {
        return Err(Malformed);
    }
    for (key, answer) in [(b"sudo".as_slice(), facts.sudo), (b"wheel", facts.wheel)] {
        match answer {
            Lookup::One(group) if group.name == key && group.gid != u32::MAX => {}
            Lookup::One(_) => return Err(Malformed),
            Lookup::ConfirmedAbsent => {}
            _ => return Err(Incomplete),
        }
    }
    Ok(())
}

fn put_passwd(out: &mut Vec<u8>, record: Passwd<'_>) {
    put(out, record.login.as_bytes());
    out.extend(record.uid.to_be_bytes());
    out.extend(record.primary_gid.to_be_bytes());
    put(out, record.shell);
}

fn put_group(out: &mut Vec<u8>, group: Group<'_>) {
    put(out, group.name);
    out.extend(group.gid.to_be_bytes());
}

pub(super) fn encode_reply(call: Call<'_>, facts: Lookups<'_>, now_ns: u64) -> Result<Vec<u8>> {
    let mut out = call.header(REPLY, now_ns)?;
    validate(facts)?;
    put_passwd(&mut out, one(facts.forward)?);
    out.extend(facts.reverse_uid.to_be_bytes());
    put_passwd(&mut out, one(facts.reverse)?);
    out.extend(facts.primary_lookup_gid.to_be_bytes());
    put_group(&mut out, one(facts.primary)?);
    let m = facts.membership;
    put(&mut out, m.login.as_bytes());
    out.extend(m.primary_gid.to_be_bytes());
    out.extend((m.raw.len() as u16).to_be_bytes());
    for gid in m.raw {
        out.extend(gid.to_be_bytes());
    }
    for answer in [facts.sudo, facts.wheel] {
        match answer {
            Lookup::ConfirmedAbsent => out.push(0),
            Lookup::One(group) => {
                out.push(1);
                put_group(&mut out, group);
            }
            _ => return Err(Incomplete),
        }
    }
    Ok(out)
}

/// Borrow bytes and a caller-owned fixed buffer. Only the returned prefix is
/// evidence. On any error discard the entire exchange including buffer contents.
pub(super) fn decode_reply<'a>(
    bytes: &'a [u8],
    expected: Call<'_>,
    now_ns: u64,
    raw: &'a mut [u32; GROUPS],
) -> Result<Lookups<'a>> {
    if bytes.len() > MAX_REPLY {
        return Err(Malformed);
    }
    expected.check(now_ns)?;
    let mut input = Reader(bytes);
    if input.header(REPLY, now_ns)? != expected {
        return Err(Context);
    }
    let forward = Lookup::One(input.passwd()?);
    let reverse_uid = input.number()?;
    let reverse = Lookup::One(input.passwd()?);
    let primary_lookup_gid = input.number()?;
    let primary = Lookup::One(input.group()?);
    let login = input.login()?;
    let primary_gid = input.number()?;
    let count = input.count()?;
    if !(1..=GROUPS).contains(&count) {
        return Err(Malformed);
    }
    let raw = &mut raw[..count];
    for gid in raw.iter_mut() {
        *gid = input.number()?;
    }
    let facts = Lookups {
        forward,
        reverse_uid,
        reverse,
        primary_lookup_gid,
        primary,
        membership: Membership {
            login,
            primary_gid,
            raw,
        },
        sudo: input.named()?,
        wheel: input.named()?,
    };
    input.end()?;
    validate(facts)?;
    Ok(facts)
}

#[cfg(test)]
mod tests {
    use super::super::owner_compare::{Agreement, Answers, Refusal};
    use super::super::owner_local::with_local_rows;
    use super::*;
    use Lookup::{ConfirmedAbsent, One};

    const PW: &[u8] = b"fixture:x:1061:1072::/nonexistent:/bin/sh\n";
    const GR: &[u8] = b"base:x:1072:\nalternate:x:1073:\nextra:x:1074:fixture\nsudo:x:27:\n";
    const CALL: Call<'static> = Call {
        operation: Operation::Bind,
        challenge: [1; 32],
        epoch: Epoch {
            boot: [2; 16],
            release: [3; 32],
        },
        deadline_ns: 100,
        local_uid: 1061,
        local_gid: 1072,
        login: "fixture",
    };

    fn provider(changed: bool) -> Lookups<'static> {
        let group = if changed {
            Group {
                name: b"alternate",
                gid: 1073,
            }
        } else {
            Group {
                name: b"base",
                gid: 1072,
            }
        };
        let record = Passwd {
            login: "fixture",
            uid: 1061,
            primary_gid: group.gid,
            shell: b"/bin/sh",
        };
        Lookups {
            forward: One(record),
            reverse_uid: record.uid,
            reverse: One(record),
            primary_lookup_gid: group.gid,
            primary: One(group),
            membership: Membership {
                login: record.login,
                primary_gid: group.gid,
                raw: if changed {
                    &[1073, 1074]
                } else {
                    &[1072, 1074]
                },
            },
            sudo: One(Group {
                name: b"sudo",
                gid: 27,
            }),
            wheel: ConfirmedAbsent,
        }
    }

    fn exchange(call: Call<'_>, facts: Lookups<'_>) -> Vec<u8> {
        let request = encode_request(call, 10).unwrap();
        let received = decode_request(&request, call.epoch, 20).unwrap();
        assert!(received == call);
        encode_reply(received, facts, 30).unwrap()
    }

    // Unwrap the codec steps so no earlier refusal can satisfy a comparison test.
    fn decide(
        op: Operation,
        nonce: u8,
        prior: Option<(&str, u32)>,
        facts: Lookups<'_>,
    ) -> std::result::Result<Agreement, Refusal> {
        let login = CALL.login;
        let request = match (op, prior) {
            (Operation::Bind, None) => Request::Bind { login },
            (Operation::Revalidate | Operation::Preflight, Some((identity, primary_gid))) => {
                Request::Bound {
                    login,
                    identity,
                    primary_gid,
                }
            }
            _ => panic!("wrong synthetic call"),
        };
        with_local_rows(PW, GR, |rows| {
            let prepared = request.prepare(rows).unwrap();
            let (local_uid, local_gid) = prepared.local_ids();
            let call = Call {
                operation: op,
                challenge: [nonce; 32],
                local_uid,
                local_gid,
                ..CALL
            };
            let candidate = provider(false);
            let reply = exchange(call, facts);
            let mut raw = [0; GROUPS];
            let host = decode_reply(&reply, call, 40, &mut raw).unwrap();
            prepared.compare(Answers { candidate, host })
        })
    }

    #[test]
    fn paired_control_then_valid_changed_gid_reaches_comparison_on_every_path() {
        use Operation::*;
        let binding = decide(Bind, 1, None, provider(false)).unwrap();
        assert_eq!(
            (binding.uid, binding.primary_gid, binding.administrative),
            (1061, 1072, false)
        );
        let identity = binding.uid.to_string();
        let prior = Some((identity.as_str(), binding.primary_gid));
        for (i, op) in [(2, Revalidate), (3, Preflight)] {
            let a = decide(op, i, prior, provider(false)).unwrap();
            assert_eq!((a.uid, a.primary_gid), (binding.uid, binding.primary_gid));
        }
        for (i, op, stored) in [
            (4, Bind, None),
            (5, Revalidate, prior),
            (6, Preflight, prior),
        ] {
            assert_eq!(
                decide(op, i, stored, provider(true)).err(),
                Some(Refusal::Disagreement)
            );
        }
        assert_eq!(
            decide(Preflight, 7, Some((&identity, 1073)), provider(false)).err(),
            Some(Refusal::StoredIdsChanged)
        );
    }

    #[test]
    fn membership_only_and_gid_zero_drift_decline_without_reducing_to_admin() {
        for (nonce, gids) in [
            (1, &[1072][..]),
            (2, &[1072, 1074, 0][..]),
            (3, &[1072, 1074, 27][..]),
        ] {
            let mut f = provider(false);
            f.membership.raw = gids;
            assert_eq!(
                decide(Operation::Bind, nonce, None, f).err(),
                Some(Refusal::Disagreement)
            );
        }
        let mut f = provider(false);
        f.membership.raw = &[1074];
        assert_eq!(
            decide(Operation::Bind, 4, None, f).err(),
            Some(Refusal::Incomplete)
        );
    }

    #[test]
    fn raw_duplicates_order_and_explicit_absences_survive() {
        let mut f = provider(false);
        f.membership.raw = &[1074, 1072, 1072];
        let reply = exchange(CALL, f);
        let mut raw = [u32::MAX; GROUPS];
        let host = decode_reply(&reply, CALL, 99, &mut raw).unwrap();
        assert_eq!(host.membership.raw, &[1074, 1072, 1072]);
        assert!(matches!(host.wheel, ConfirmedAbsent));
        assert_eq!(one(host.sudo).unwrap().gid, 27);
        assert!(!decide(Operation::Bind, 2, None, f).unwrap().administrative);
        f.sudo = ConfirmedAbsent;
        f.wheel = One(Group {
            name: b"wheel",
            gid: 10,
        });
        let reply = exchange(CALL, f);
        let host = decode_reply(&reply, CALL, 99, &mut raw).unwrap();
        assert!(matches!(host.sudo, ConfirmedAbsent));
        assert_eq!(one(host.wheel).unwrap().gid, 10);
    }

    #[test]
    fn never_reconstruct_answer_or_key_from_another_field() {
        let original = provider(false);
        let mut f = original;
        f.reverse_uid += 1;
        f.primary_lookup_gid += 2;
        f.membership.primary_gid += 3;
        f.membership.login = "another";
        f.reverse = One(Passwd {
            login: "different",
            uid: 1080,
            primary_gid: 1081,
            shell: b"/other",
        });
        f.primary = One(Group {
            name: b"other",
            gid: 1082,
        });
        let reply = exchange(CALL, f);
        let mut raw = [0; GROUPS];
        let host = decode_reply(&reply, CALL, 40, &mut raw).unwrap();
        assert!(one(host.forward) == one(original.forward));
        assert!(one(host.reverse) == one(f.reverse));
        assert!(one(host.primary) == one(f.primary));
        assert_eq!(
            (
                host.reverse_uid,
                host.primary_lookup_gid,
                host.membership.primary_gid,
                host.membership.login
            ),
            (1062, 1074, 1075, "another")
        );
        assert_eq!(
            decide(Operation::Bind, 2, None, f).err(),
            Some(Refusal::Malformed)
        );
        let changed = Lookups {
            reverse: f.reverse,
            ..original
        };
        assert_eq!(
            decide(Operation::Bind, 3, None, changed).err(),
            Some(Refusal::Disagreement)
        );
    }

    fn refusal(bytes: &[u8], expected: Call<'_>, now: u64) -> Option<Error> {
        decode_reply(bytes, expected, now, &mut [0; GROUPS]).err()
    }

    #[test]
    fn each_context_component_is_bound_including_new_challenge_same_operation() {
        let reply = exchange(CALL, provider(false));
        let request = encode_request(CALL, 10).unwrap();
        for epoch in [
            Epoch {
                boot: [4; 16],
                ..CALL.epoch
            },
            Epoch {
                release: [4; 32],
                ..CALL.epoch
            },
        ] {
            assert_eq!(decode_request(&request, epoch, 20).err(), Some(Context));
            assert_eq!(refusal(&reply, Call { epoch, ..CALL }, 40), Some(Context));
        }
        for other in [
            Call {
                operation: Operation::Revalidate,
                ..CALL
            },
            Call {
                operation: Operation::Preflight,
                ..CALL
            },
            Call {
                challenge: [9; 32],
                ..CALL
            },
            Call {
                deadline_ns: 101,
                ..CALL
            },
            Call {
                local_uid: 1062,
                ..CALL
            },
            Call {
                local_gid: 1073,
                ..CALL
            },
            Call {
                login: "Fixture",
                ..CALL
            },
        ] {
            assert_eq!(refusal(&reply, other, 40), Some(Context));
        }
    }

    #[test]
    fn expiry_inclusive_at_each_boundary_and_no_extension() {
        let request = encode_request(CALL, 99).unwrap();
        let reply = exchange(CALL, provider(false));
        for now in [100, 101, u64::MAX] {
            assert_eq!(encode_request(CALL, now).err(), Some(Expired));
            assert_eq!(
                decode_request(&request, CALL.epoch, now).err(),
                Some(Expired)
            );
            assert_eq!(
                encode_reply(CALL, provider(false), now).err(),
                Some(Expired)
            );
            assert_eq!(refusal(&reply, CALL, now), Some(Expired));
        }
        let extended = exchange(
            Call {
                deadline_ns: 200,
                ..CALL
            },
            provider(false),
        );
        assert_eq!(refusal(&extended, CALL, 100), Some(Expired));
    }

    #[test]
    fn exact_version_direction_framing_and_field_syntax() {
        let q = encode_request(CALL, 10).unwrap();
        let r = exchange(CALL, provider(false));
        let bad_q = |b: &[u8]| assert!(decode_request(b, CALL.epoch, 20).is_err());
        let bad_r = |b: &[u8]| assert!(refusal(b, CALL, 40).is_some());
        for len in 0..q.len() {
            bad_q(&q[..len]);
        }
        for len in 0..r.len() {
            bad_r(&r[..len]);
        }
        bad_q(&r);
        bad_r(&q);
        for suffix in [&[0][..], &q, &r] {
            bad_q(&[&q[..], suffix].concat());
            bad_r(&[&r[..], suffix].concat());
        }
        for (offset, byte) in [
            (0, 0),
            (6, 2),
            (7, 0),
            (8, 4),
            (105, 0xff),
            (107, 0xff),
            (107, b':'),
            (107, 0),
        ] {
            let mut bytes = q.clone();
            bytes[offset] = byte;
            bad_q(&bytes);
            let mut bytes = r.clone();
            bytes[offset] = byte;
            bad_r(&bytes);
        }
        for offset in [q.len(), q.len() + 2, r.len() - 12, r.len() - 1] {
            let mut bytes = r.clone();
            bytes[offset] = 0xff;
            bad_r(&bytes);
        }
        let mut bytes = r.clone();
        let sudo = bytes.windows(4).position(|w| w == b"sudo").unwrap();
        bytes[sudo] = b'S';
        bad_r(&bytes);
        let mut bytes = r.clone();
        let shell = bytes.windows(7).position(|w| w == b"/bin/sh").unwrap();
        bytes[shell] = 0;
        bad_r(&bytes);
        // Two raw IDs followed by present sudo and absent wheel.
        let count = r.len() - 12 - 8 - 2;
        for n in [0u16, 1, 3, 1025, u16::MAX] {
            let mut bytes = r.clone();
            bytes[count..count + 2].copy_from_slice(&n.to_be_bytes());
            bad_r(&bytes);
        }
        let mut bytes = r;
        bytes[count + 2..count + 6].fill(0xff);
        bad_r(&bytes);
    }

    #[test]
    fn no_zero_context_invalid_login_or_uncertain_result() {
        for call in [
            Call {
                challenge: [0; 32],
                ..CALL
            },
            Call {
                epoch: Epoch {
                    boot: [0; 16],
                    ..CALL.epoch
                },
                ..CALL
            },
            Call {
                epoch: Epoch {
                    release: [0; 32],
                    ..CALL.epoch
                },
                ..CALL
            },
            Call {
                local_uid: 999,
                ..CALL
            },
            Call {
                local_gid: 0,
                ..CALL
            },
            Call {
                local_gid: u32::MAX,
                ..CALL
            },
            Call {
                login: "123",
                ..CALL
            },
            Call { login: "", ..CALL },
            Call {
                login: "a\n",
                ..CALL
            },
            Call {
                login: &"x".repeat(257),
                ..CALL
            },
        ] {
            assert!(encode_request(call, 10).is_err());
        }
        let f = provider(false);
        for facts in [
            Lookups {
                forward: ConfirmedAbsent,
                ..f
            },
            Lookups {
                reverse: Lookup::Ambiguous,
                ..f
            },
            Lookups {
                primary: ConfirmedAbsent,
                ..f
            },
            Lookups {
                sudo: Lookup::Unresolved,
                ..f
            },
            Lookups {
                wheel: Lookup::Ambiguous,
                ..f
            },
        ] {
            assert_eq!(encode_reply(CALL, facts, 30).err(), Some(Incomplete));
        }
    }

    #[test]
    fn exact_maxima_and_one_over_refuse_without_truncation() {
        let login = "x".repeat(256);
        let call = Call {
            login: &login,
            ..CALL
        };
        let shell = [b'x'; 4097];
        let name = [b'y'; 257];
        let gids = [1072; 1025];
        let record = Passwd {
            login: &login,
            uid: 1061,
            primary_gid: 1072,
            shell: &shell[..4096],
        };
        let mut f = Lookups {
            forward: One(record),
            reverse: One(record),
            primary: One(Group {
                name: &name[..256],
                gid: 1072,
            }),
            membership: Membership {
                login: &login,
                primary_gid: 1072,
                raw: &gids[..1024],
            },
            wheel: One(Group {
                name: b"wheel",
                gid: 10,
            }),
            ..provider(false)
        };
        let q = encode_request(call, 10).unwrap();
        let reply = exchange(call, f);
        assert_eq!((q.len(), reply.len()), (363, 13744));
        assert_eq!((MAX_REQUEST, MAX_REPLY), (q.len(), reply.len()));
        let mut raw = [0; GROUPS];
        let host = decode_reply(&reply, call, 40, &mut raw).unwrap();
        assert_eq!(host.membership.raw, &gids[..1024]);
        assert_eq!(encode_reply(call, host, 41).unwrap(), reply);
        assert!(decode_request(&[&q[..], &[0]].concat(), call.epoch, 20).is_err());
        assert_eq!(
            refusal(&[&reply[..], &[0]].concat(), call, 40),
            Some(Malformed)
        );
        let bad = |facts| assert_eq!(encode_reply(call, facts, 30).err(), Some(Malformed));
        bad(Lookups {
            forward: One(Passwd {
                shell: &shell,
                ..record
            }),
            ..f
        });
        bad(Lookups {
            primary: One(Group {
                name: &name,
                gid: 1072,
            }),
            ..f
        });
        for values in [&gids[..], &[], &[u32::MAX]] {
            f.membership.raw = values;
            bad(f);
        }
    }

    #[test]
    fn independently_spelled_preflight_with_changed_host_gid() {
        // Neither the framing nor the facts below use codec primitives.
        let call = Call {
            operation: Operation::Preflight,
            ..CALL
        };
        let context = [
            &[3u8][..],
            &[1; 32],
            &[2; 16],
            &[3; 32],
            b"\0\0\0\0\0\0\0\x64\0\0\x04\x25\0\0\x04\x30\0\x07fixture",
        ]
        .concat();
        let request = [b"ARXACC\x01Q".as_slice(), &context].concat();
        let reply = [
            b"ARXACC\x01R".as_slice(),
            &context,
            b"\0\x07fixture\0\0\x04\x25\0\0\x04\x31\0\x07/bin/sh",
            b"\0\0\x04\x25",
            b"\0\x07fixture\0\0\x04\x25\0\0\x04\x31\0\x07/bin/sh",
            b"\0\0\x04\x31\0\x09alternate\0\0\x04\x31",
            b"\0\x07fixture\0\0\x04\x31\0\x02\0\0\x04\x31\0\0\x04\x32",
            b"\x01\0\x04sudo\0\0\0\x1b\0",
        ]
        .concat();
        assert!(encode_request(call, 10).unwrap() == request);
        assert!(exchange(call, provider(true)) == reply);
        let mut raw = [0; GROUPS];
        let host = decode_reply(&reply, call, 40, &mut raw).unwrap();
        assert_eq!(host.primary_lookup_gid, 1073);
        assert_eq!(host.membership.raw, &[1073, 1074]);
    }
}
