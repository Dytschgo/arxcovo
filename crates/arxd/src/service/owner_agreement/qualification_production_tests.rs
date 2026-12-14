use super::super::super::owner_compare::{Group, Lookup, Membership, Passwd};
use super::super::{Epoch, Operation};
use super::userdb::{Group as UserdbGroup, User};
use super::*;
use crate::service::native::owner_handles::AccountFixture;
use std::collections::BTreeMap;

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
    /// Scripted userdb answers by `{query:?}`; `None` is unavailable.
    /// Unscripted: `NoRecordFound` (no memberships for `Memberships`).
    userdb: BTreeMap<String, Option<Answer>>,
    asked: Vec<String>,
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
            userdb: BTreeMap::new(),
            asked: Vec::new(),
        }
    }
}

impl Fake {
    fn script(mut self, query: Query<'_>, answer: Option<Answer>) -> Self {
        self.userdb.insert(format!("{query:?}"), answer);
        self
    }
}

fn user(name: &str, uid: u32, gid: u32) -> Option<Answer> {
    user_with_shell(name, uid, gid, "/bin/bash")
}

fn user_with_shell(name: &str, uid: u32, gid: u32, shell: &str) -> Option<Answer> {
    Some(Answer::User(User {
        name: name.into(),
        uid,
        gid,
        shell: shell.into(),
    }))
}

fn group(name: &str, gid: u32) -> Option<Answer> {
    Some(Answer::Group(UserdbGroup {
        name: name.into(),
        gid,
    }))
}

fn members(names: &[&str]) -> Option<Answer> {
    Some(Answer::Memberships(
        names.iter().map(|n| (*n).to_owned()).collect(),
    ))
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
    fn userdb(&mut self, query: Query<'_>) -> Observation<Answer> {
        let key = format!("{query:?}");
        self.asked.push(key.clone());
        match self.userdb.get(&key) {
            Some(answer) => answer.clone().ok_or(Missing),
            None if matches!(query, Query::Memberships(_)) => Ok(Answer::Memberships(Vec::new())),
            None => Ok(Answer::Absent),
        }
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

#[test]
fn the_userdb_dispatch_follows_each_account_database() {
    let all = Userdb {
        passwd: true,
        group: true,
        initgroups: true,
    };
    assert_eq!(dispatch(UBUNTU.as_bytes()), Ok(all));
    assert_eq!(dispatch(ARCH.as_bytes()), Ok(all));
    assert_eq!(
        dispatch(b"passwd: files\ngroup: files\n"),
        Ok(Userdb::default())
    );
    assert_eq!(
        dispatch(b"passwd: files systemd\ngroup: files systemd\ninitgroups: files\n"),
        Ok(Userdb {
            initgroups: false,
            ..all
        })
    );
    // Without an `initgroups` line glibc uses `group`'s providers.
    assert_eq!(
        dispatch(b"passwd: files\ngroup: files [SUCCESS=merge] systemd\n"),
        Ok(Userdb {
            passwd: false,
            ..all
        })
    );
    assert_eq!(
        dispatch(b"passwd: files # systemd\ngroup: files\n"),
        Ok(Userdb::default())
    );
    assert!(dispatch(b"passwd: files ldap\ngroup: files\n").is_err());
}

const RAW: &[u32] = &[1000, 100];

fn complete(fake: &mut Fake) -> Result<(), Error> {
    live(Role::Service, fake).verify_complete(answers(RAW), PACKING)
}

#[test]
fn a_matching_userdb_record_passes() {
    let mut fake = Fake::default()
        .script(Query::UserName("owner"), user("owner", 1000, 1000))
        .script(Query::Uid(1000), user("owner", 1000, 1000))
        .script(Query::Gid(1000), group("owner", 1000))
        .script(Query::Memberships("owner"), members(&["users"]))
        .script(Query::GroupName("users"), group("users", 100));
    assert_eq!(complete(&mut fake), Ok(()));
    assert_eq!(
        fake.asked,
        [
            "UserName(\"owner\")",
            "Uid(1000)",
            "Gid(1000)",
            "GroupName(\"sudo\")",
            "GroupName(\"wheel\")",
            "Memberships(\"owner\")",
            "GroupName(\"users\")",
        ]
    );
    // Every call asks again: nothing is cached between requests.
    assert_eq!(complete(&mut fake), Ok(()));
    assert_eq!(fake.asked.len(), 14);
}

#[test]
fn a_definitive_negative_explained_by_the_held_files_passes() {
    // userdb knows nobody; `/etc/passwd` and `/etc/group` hold everything.
    let mut fake = Fake::default();
    assert_eq!(complete(&mut fake), Ok(()));
    assert_eq!(fake.asked.len(), 6);
    // A negative the held files cannot explain refuses.
    let mut fake = Fake::default();
    let mut other = answers(RAW);
    let stranger = Passwd {
        login: "owner",
        uid: 1001,
        primary_gid: 1000,
        shell: b"/bin/bash",
    };
    other.reverse_uid = 1001;
    other.reverse = Lookup::One(stranger);
    assert_eq!(
        live(Role::Service, &mut fake).verify_complete(other, PACKING),
        Err(Error::Unverified)
    );
}

#[test]
fn a_hidden_userdb_failure_refuses_even_with_matching_local_files() {
    // Each query in turn is unavailable (ServiceNotAvailable, a closed or
    // missing socket, a timeout or a malformed reply all arrive as this).
    for query in [
        Query::UserName("owner"),
        Query::Uid(1000),
        Query::Gid(1000),
        Query::GroupName("sudo"),
        Query::GroupName("wheel"),
        Query::Memberships("owner"),
    ] {
        let mut fake = Fake::default().script(query, None);
        assert_eq!(complete(&mut fake), Err(Error::Unavailable), "{query:?}");
    }
    let mut fake = Fake::default()
        .script(Query::Memberships("owner"), members(&["users"]))
        .script(Query::GroupName("users"), None);
    assert_eq!(complete(&mut fake), Err(Error::Unavailable));
    // The service's absence check needs userdb's negative too.
    let mut fake = Fake::default().script(Query::GroupName("sudo"), None);
    assert_eq!(
        live(Role::Service, &mut fake).confirm_absence("owner", c"sudo"),
        Err(Error::Unavailable)
    );
}

#[test]
fn a_divergent_userdb_record_refuses() {
    for fake in [
        Fake::default().script(Query::UserName("owner"), user("owner", 1001, 1000)),
        Fake::default().script(Query::UserName("owner"), user("owner", 1000, 1001)),
        Fake::default().script(Query::Uid(1000), user("other", 1000, 1000)),
        Fake::default().script(Query::Gid(1000), group("staff", 1000)),
        // A group the host reported absent exists in userdb.
        Fake::default().script(Query::GroupName("sudo"), group("sudo", 27)),
        Fake::default().script(Query::GroupName("wheel"), group("wheel", 10)),
        // A userdb membership missing from the host list.
        Fake::default()
            .script(Query::Memberships("owner"), members(&["users", "docker"]))
            .script(Query::GroupName("docker"), group("docker", 998)),
        // A membership whose group userdb cannot name.
        Fake::default().script(Query::Memberships("owner"), members(&["ghost"])),
        // A wrong kind of answer.
        Fake::default().script(Query::Memberships("owner"), Some(Answer::Absent)),
        Fake::default().script(Query::Gid(1000), user("owner", 1000, 1000)),
    ] {
        let mut fake = fake;
        assert_eq!(
            complete(&mut fake),
            Err(Error::Unverified),
            "{:?}",
            fake.userdb
        );
    }
    // A host GID that no source explains refuses.
    let mut fake = Fake::default();
    assert_eq!(
        live(Role::Service, &mut fake).verify_complete(answers(&[1000, 100, 7]), PACKING),
        Err(Error::Unverified)
    );
    let mut fake = Fake::default().script(Query::GroupName("sudo"), group("sudo", 27));
    assert_eq!(
        live(Role::Service, &mut fake).confirm_absence("owner", c"sudo"),
        Err(Error::Unverified)
    );
    // An expired cutoff refuses before asking.
    let mut fake = Fake {
        now: 100,
        ..Fake::default()
    };
    assert_eq!(complete(&mut fake), Err(Error::Unverified));
    assert!(fake.asked.is_empty());
}

#[test]
fn the_userdb_shell_must_equal_the_host_shell_both_ways() {
    let agreeing = || {
        Fake::default()
            .script(Query::UserName("owner"), user("owner", 1000, 1000))
            .script(Query::Uid(1000), user("owner", 1000, 1000))
    };
    // The same shell by name and by UID passes.
    let mut fake = agreeing();
    assert_eq!(complete(&mut fake), Ok(()));
    // Forward or reverse: same name, UID and GID, another shell.
    for query in [Query::UserName("owner"), Query::Uid(1000)] {
        let mut fake = agreeing().script(query, user_with_shell("owner", 1000, 1000, "/bin/sh"));
        assert_eq!(complete(&mut fake), Err(Error::Unverified), "{query:?}");
        // A shell userdb could not verify (absent, empty, non-string or
        // malformed) decodes as unavailable evidence.
        let mut fake = agreeing().script(query, None);
        assert_eq!(complete(&mut fake), Err(Error::Unavailable), "{query:?}");
    }
    // The host's reverse record alone disagrees with userdb on the shell.
    let mut fake = agreeing();
    let mut other = answers(RAW);
    other.reverse = Lookup::One(Passwd {
        shell: b"/usr/bin/zsh",
        ..OWNER
    });
    assert_eq!(
        live(Role::Service, &mut fake).verify_complete(other, PACKING),
        Err(Error::Unverified)
    );
    // A definitive negative is explained only by a held row with the host's
    // exact shell.
    let shells: [(&'static [u8], &'static [u8]); 2] = [
        (b"/usr/bin/zsh", b"/bin/bash"),
        (b"/bin/bash", b"/usr/bin/zsh"),
    ];
    for (forward, reverse) in shells {
        let mut fake = Fake::default();
        let mut other = answers(RAW);
        other.forward = Lookup::One(Passwd {
            shell: forward,
            ..OWNER
        });
        other.reverse = Lookup::One(Passwd {
            shell: reverse,
            ..OWNER
        });
        assert_eq!(
            live(Role::Service, &mut fake).verify_complete(other, PACKING),
            Err(Error::Unverified)
        );
    }
}

#[test]
fn merged_group_dispatch_checks_groups_and_memberships_only() {
    const MERGE: &[u8] = b"passwd: files\ngroup: files [SUCCESS=merge] systemd\n";
    let held = Held {
        nsswitch: MERGE,
        ..HELD
    };
    let merged = || Fake {
        nsswitch: MERGE.to_vec(),
        ..Fake::default()
    };
    let check = |fake: &mut Fake| {
        Live::new(Role::Service, call("owner"), held, fake, ())
            .verify_complete(answers(RAW), PACKING)
    };
    // The definitive negative: the held files explain every group.
    let mut fake = merged();
    assert_eq!(check(&mut fake), Ok(()));
    assert_eq!(
        fake.asked,
        [
            "Gid(1000)",
            "GroupName(\"sudo\")",
            "GroupName(\"wheel\")",
            "Memberships(\"owner\")",
        ]
    );
    // Merged records and memberships that agree.
    let mut fake = merged()
        .script(Query::Gid(1000), group("owner", 1000))
        .script(Query::Memberships("owner"), members(&["users"]))
        .script(Query::GroupName("users"), group("users", 100));
    assert_eq!(check(&mut fake), Ok(()));
    // UNAVAIL refuses: glibc would silently merge files alone.
    for query in [
        Query::Gid(1000),
        Query::GroupName("wheel"),
        Query::Memberships("owner"),
    ] {
        let mut fake = merged().script(query, None);
        assert_eq!(check(&mut fake), Err(Error::Unavailable), "{query:?}");
    }
    let mut fake = merged().script(Query::Memberships("owner"), members(&["docker"]));
    assert_eq!(check(&mut fake), Err(Error::Unverified));
    // The absence check asks for the group's definitive negative.
    let mut fake = merged();
    let mut q = Live::new(Role::Service, call("owner"), held, &mut fake, ());
    assert_eq!(q.confirm_absence("owner", c"wheel"), Ok(()));
    drop(q);
    assert_eq!(fake.asked, ["GroupName(\"wheel\")"]);
    let mut fake = merged().script(Query::GroupName("wheel"), None);
    let mut q = Live::new(Role::Service, call("owner"), held, &mut fake, ());
    assert_eq!(
        q.confirm_absence("owner", c"wheel"),
        Err(Error::Unavailable)
    );
}

#[test]
fn files_only_dispatch_and_the_candidate_never_ask_userdb() {
    const FILES: &[u8] = b"passwd: files\ngroup: files\n";
    let held = Held {
        nsswitch: FILES,
        ..HELD
    };
    let mut fake = Fake {
        nsswitch: FILES.to_vec(),
        ..Fake::default()
    }
    .script(Query::UserName("owner"), None);
    let mut q = Live::new(Role::Service, call("owner"), held, &mut fake, ());
    assert_eq!(q.verify_complete(answers(RAW), PACKING), Ok(()));
    assert_eq!(q.confirm_absence("owner", c"sudo"), Ok(()));
    drop(q);
    assert!(fake.asked.is_empty());
    // The static candidate reads files only, whatever the dispatch.
    let mut fake = Fake::default().script(Query::UserName("owner"), None);
    let mut q = live(Role::Candidate, &mut fake);
    assert_eq!(q.verify_complete(answers(RAW), PACKING), Ok(()));
    assert_eq!(q.confirm_absence("owner", c"sudo"), Ok(()));
    drop(q);
    assert!(fake.asked.is_empty());
}
