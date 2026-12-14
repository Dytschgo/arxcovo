use super::super::super::owner_compare::{Group, Lookup, Membership, Passwd};
use super::super::{Epoch, Operation};
use super::*;
use crate::service::native::owner_handles::AccountFixture;

const UBUNTU: &str = "# /etc/nsswitch.conf\n#\n# Example configuration of GNU Name Service Switch functionality.\n\n\
passwd:         files systemd\ngroup:          files systemd\nshadow:         files systemd\n\
gshadow:        files systemd\n\nhosts:          files mdns4_minimal [NOTFOUND=return] dns\n\
networks:       files\n\nprotocols:      db files\nservices:       db files\nethers:         db files\n\
rpc:            db files\n\nnetgroup:       nis\n";

const ARCH: &str = "# Name Service Switch configuration file.\n# See nsswitch.conf(5) for details.\n\n\
passwd: files systemd\ngroup: files [SUCCESS=merge] systemd\nshadow: files systemd\ngshadow: files systemd\n\n\
publickey: files\n\nhosts: mymachines resolve [!UNAVAIL=return] files myhostname dns\nnetworks: files\n\n\
protocols: files\nservices: files\nethers: files\nrpc: files\n\nnetgroup: files\n";

#[test]
fn the_stock_ubuntu_and_arch_policies_are_allowed() {
    for text in [
        UBUNTU,
        ARCH,
        "passwd: files\ngroup: files\n",
        "passwd: files systemd\ngroup: files systemd\ninitgroups: files\n",
        "passwd:\tfiles\tsystemd # userdb\n\tgroup:  files [SUCCESS=merge] systemd\n",
        "passwd: systemd files\ngroup: systemd [SUCCESS=merge] files\n",
        "# comment only\npasswd: files\n#group: ldap\ngroup: files",
    ] {
        assert_eq!(allowed(text.as_bytes()), Ok(()), "{text:?}");
    }
}

#[test]
fn any_other_account_provider_or_action_refuses() {
    for (text, why) in [
        ("passwd: files sss\ngroup: files\n", Policy::Provider),
        ("passwd: files ldap\ngroup: files\n", Policy::Provider),
        ("passwd: files\ngroup: files nscd\n", Policy::Provider),
        ("passwd: compat\ngroup: compat\n", Policy::Provider),
        ("passwd: files winbind\ngroup: files\n", Policy::Provider),
        ("passwd: files nis\ngroup: files\n", Policy::Provider),
        (
            "passwd: files\ngroup: files\ninitgroups: files ldap\n",
            Policy::Provider,
        ),
        ("passwd: files Files\ngroup: files\n", Policy::Provider),
        (
            "passwd: files systemd [NOTFOUND=return]\ngroup: files\n",
            Policy::Provider,
        ),
        (
            "passwd: files [NOTFOUND=return] systemd\ngroup: files\n",
            Policy::Provider,
        ),
        (
            "passwd: files [SUCCESS=merge] systemd\ngroup: files\n",
            Policy::Provider,
        ),
        (
            "passwd: files\ngroup: files [NOTFOUND=return] systemd\n",
            Policy::Provider,
        ),
        (
            "passwd: files\ngroup: [SUCCESS=merge] files\n",
            Policy::Provider,
        ),
        (
            "passwd: files\ngroup: files [SUCCESS=merge]\n",
            Policy::Provider,
        ),
        (
            "passwd: files\ngroup: files [ SUCCESS=merge ] systemd\n",
            Policy::Provider,
        ),
        (
            "passwd: files\ngroup: files [SUCCESS=merge] [SUCCESS=merge] systemd\n",
            Policy::Provider,
        ),
        ("passwd: files files\ngroup: files\n", Policy::Provider),
        ("passwd:\ngroup: files\n", Policy::Provider),
        (
            "passwd: files\ngroup: files\npasswd: files\n",
            Policy::Duplicate,
        ),
        ("passwd: files\n", Policy::Missing),
        ("group: files\nhosts: files dns\n", Policy::Missing),
        ("passwd files\ngroup: files\n", Policy::Malformed),
        (
            "passwd: files \\\n systemd\ngroup: files\n",
            Policy::Malformed,
        ),
        ("passwd: files\ngroup: files\r\n", Policy::Malformed),
        ("Passwd: files\ngroup: files\n", Policy::Malformed),
        (": files\ngroup: files\n", Policy::Malformed),
        ("passwd: files\ngroup: files\0\n", Policy::Malformed),
        ("", Policy::Malformed),
    ] {
        assert_eq!(allowed(text.as_bytes()), Err(why), "{text:?}");
    }
    assert_eq!(
        allowed(b"passwd: files\ngroup: \xff\n"),
        Err(Policy::Malformed)
    );
    assert_eq!(allowed(&vec![b'#'; 65 << 10]), Err(Policy::Malformed));
}

const PASSWD: &[u8] = b"owner:x:1000:1000::/home/owner:/bin/bash\n";
const GROUP: &[u8] = b"owner:x:1000:\nusers:x:100:owner\n";
const NSS: &[u8] = b"passwd: files systemd\ngroup: files systemd\n";

struct Fake {
    now: Ns,
    passwd: Vec<u8>,
    group: Vec<u8>,
    nsswitch: Vec<u8>,
    nscd: bool,
    reads: usize,
}

impl Default for Fake {
    fn default() -> Self {
        Self {
            now: 1,
            passwd: PASSWD.to_vec(),
            group: GROUP.to_vec(),
            nsswitch: NSS.to_vec(),
            nscd: false,
            reads: 0,
        }
    }
}

impl Source for &mut Fake {
    fn now(&mut self) -> Observation<Ns> {
        Ok(self.now)
    }
    fn accounts(&mut self) -> Observation<(Vec<u8>, Vec<u8>)> {
        self.reads += 1;
        Ok((self.passwd.clone(), self.group.clone()))
    }
    fn nsswitch(&mut self) -> Observation<Vec<u8>> {
        Ok(self.nsswitch.clone())
    }
    fn no_nscd(&mut self) -> Observation<bool> {
        Ok(!self.nscd)
    }
}

const HELD: Held<'static> = Held {
    passwd: PASSWD,
    group: GROUP,
    nsswitch: NSS,
};

fn call(login: &str) -> Call<'_> {
    Call {
        operation: Operation::Bind,
        challenge: [1; 32],
        epoch: Epoch {
            boot: [2; 16],
            release: [3; 32],
        },
        deadline_ns: 100,
        local_uid: 1000,
        local_gid: 1000,
        login,
    }
}

fn live(role: Role, fake: &mut Fake) -> Live<'static, &mut Fake> {
    Live::new(role, call("owner"), HELD, fake, ())
}

const OWNER: Passwd<'static> = Passwd {
    login: "owner",
    uid: 1000,
    primary_gid: 1000,
    shell: b"/bin/bash",
};

fn answers(raw: &'static [u32]) -> Lookups<'static> {
    Lookups {
        forward: Lookup::One(OWNER),
        reverse_uid: 1000,
        reverse: Lookup::One(OWNER),
        primary_lookup_gid: 1000,
        primary: Lookup::One(Group {
            name: b"owner",
            gid: 1000,
        }),
        membership: Membership {
            login: "owner",
            primary_gid: 1000,
            raw,
        },
        sudo: Lookup::ConfirmedAbsent,
        wheel: Lookup::ConfirmedAbsent,
    }
}

const PACKING: [Packing; 2] = [Packing::Adjacent; 2];

#[test]
fn live_checks_need_the_same_login_cutoff_and_unchanged_files() {
    for role in [Role::Candidate, Role::Service] {
        let mut fake = Fake::default();
        assert_eq!(live(role, &mut fake).check_live("owner"), Ok(()));
        assert_eq!(fake.reads, 1);
        let mut fake = Fake::default();
        assert_eq!(
            live(role, &mut fake).check_live("other"),
            Err(Error::Unverified)
        );
        let mut fake = Fake {
            now: 100,
            ..Fake::default()
        };
        assert_eq!(
            live(role, &mut fake).check_live("owner"),
            Err(Error::Unverified)
        );
        let mut fake = Fake {
            passwd: b"owner:x:1000:1001::/home/owner:/bin/bash\n".to_vec(),
            ..Fake::default()
        };
        assert_eq!(
            live(role, &mut fake).check_live("owner"),
            Err(Error::Unverified)
        );
        let mut fake = Fake {
            group: b"owner:x:1000:\n".to_vec(),
            ..Fake::default()
        };
        assert_eq!(
            live(role, &mut fake).check_live("owner"),
            Err(Error::Unverified)
        );
    }
    // Only the host glibc service depends on the dispatch policy.
    for (nsswitch, service) in [
        (
            &b"passwd: files\ngroup: files\n"[..],
            Err(Error::Unverified),
        ),
        (b"passwd: files sss\ngroup: files\n", Err(Error::Unverified)),
    ] {
        let mut fake = Fake {
            nsswitch: nsswitch.to_vec(),
            ..Fake::default()
        };
        assert_eq!(live(Role::Service, &mut fake).check_live("owner"), service);
        assert_eq!(live(Role::Candidate, &mut fake).check_live("owner"), Ok(()));
    }
    // A held policy outside the allowlist refuses even when unchanged.
    let held = Held {
        nsswitch: b"passwd: files ldap\ngroup: files\n",
        ..HELD
    };
    let mut fake = Fake {
        nsswitch: held.nsswitch.to_vec(),
        ..Fake::default()
    };
    let mut service = Live::new(Role::Service, call("owner"), held, &mut fake, ());
    assert_eq!(service.check_live("owner"), Err(Error::Unverified));
}

#[test]
fn absence_needs_no_held_group_of_that_name_and_no_nscd() {
    for role in [Role::Candidate, Role::Service] {
        let mut fake = Fake::default();
        let mut q = live(role, &mut fake);
        assert_eq!(q.confirm_absence("owner", c"sudo"), Ok(()));
        assert_eq!(q.confirm_absence("owner", c"wheel"), Ok(()));
        assert_eq!(q.confirm_absence("owner", c"users"), Err(Error::Unverified));
        assert_eq!(q.confirm_absence("owner", c"root"), Err(Error::Unverified));
        assert_eq!(q.confirm_absence("other", c"sudo"), Err(Error::Unverified));
        let mut fake = Fake {
            nscd: true,
            ..Fake::default()
        };
        assert_eq!(
            live(role, &mut fake).confirm_absence("owner", c"sudo"),
            Err(Error::Unverified)
        );
    }
    let held = Held {
        group: b"owner:x:1000:\nwheel:x:10:\n",
        ..HELD
    };
    let mut fake = Fake {
        group: held.group.to_vec(),
        ..Fake::default()
    };
    let mut q = Live::new(Role::Candidate, call("owner"), held, &mut fake, ());
    assert_eq!(q.confirm_absence("owner", c"wheel"), Err(Error::Unverified));
    assert_eq!(q.confirm_absence("owner", c"sudo"), Ok(()));
}

#[test]
fn the_candidate_needs_answers_equal_to_the_held_decode() {
    const RAW: &[u32] = &[1000, 100];
    let mut fake = Fake::default();
    let mut q = live(Role::Candidate, &mut fake);
    assert_eq!(q.verify_complete(answers(RAW), PACKING), Ok(()));
    for raw in [&[1000][..], &[1000, 100, 7][..]] {
        assert_eq!(
            q.verify_complete(answers(raw), PACKING),
            Err(Error::Unverified)
        );
    }
    let mut other = answers(RAW);
    other.sudo = Lookup::One(Group {
        name: b"sudo",
        gid: 27,
    });
    assert_eq!(q.verify_complete(other, PACKING), Err(Error::Unverified));
    let mut unresolved = answers(RAW);
    unresolved.reverse = Lookup::Unresolved;
    assert_eq!(
        q.verify_complete(unresolved, PACKING),
        Err(Error::Unverified)
    );
    assert_eq!(q.verify_reply(answers(RAW)), Ok(()));
    let mut fake = Fake {
        nscd: true,
        ..Fake::default()
    };
    assert_eq!(
        live(Role::Candidate, &mut fake).verify_complete(answers(RAW), PACKING),
        Err(Error::Unverified)
    );
}

#[test]
fn the_service_reports_live_host_facts_and_never_verifies_a_reply() {
    let mut fake = Fake::default();
    let mut q = live(Role::Service, &mut fake);
    // A different host answer is a fact for the candidate to compare.
    assert_eq!(q.verify_complete(answers(&[1000]), PACKING), Ok(()));
    assert_eq!(
        q.verify_reply(answers(&[1000, 100])),
        Err(Error::Unverified)
    );
    let mut fake = Fake {
        nsswitch: b"passwd: files\ngroup: files\n".to_vec(),
        ..Fake::default()
    };
    assert_eq!(
        live(Role::Service, &mut fake).verify_complete(answers(&[1000]), PACKING),
        Err(Error::Unverified)
    );
}

#[test]
fn the_guard_lives_exactly_as_long_as_the_qualification() {
    struct Flag<'a>(&'a std::cell::Cell<bool>);
    impl Drop for Flag<'_> {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }
    let dropped = std::cell::Cell::new(false);
    let mut fake = Fake::default();
    let q = Live::new(
        Role::Service,
        call("owner"),
        HELD,
        &mut fake,
        Flag(&dropped),
    );
    assert!(!dropped.get());
    drop(q);
    assert!(dropped.get());
}

#[test]
fn the_host_source_rereads_the_enrolled_account_origin() {
    let fixture = AccountFixture::new(PASSWD, GROUP);
    let until = now().unwrap() + 60_000_000_000;
    let mut source = HostSource {
        origin: fixture.clone(),
        until,
    };
    assert_eq!(
        source.accounts().unwrap(),
        (PASSWD.to_vec(), GROUP.to_vec())
    );
    assert!(source.now().is_ok_and(|n| n < until));
    fixture.replace(
        crate::service::native::owner_handles::Database::Group,
        b"g:x:1:\n",
    );
    assert_eq!(source.accounts().unwrap().1, b"g:x:1:\n");
    // The live check sees the change.
    let mut q = Live::new(Role::Candidate, call("owner"), HELD, source, ());
    q.until = until;
    assert_eq!(q.check_live("owner"), Err(Error::Unverified));
}
