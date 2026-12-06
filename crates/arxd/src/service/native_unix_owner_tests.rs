use super::*;
use std::{cell::RefCell, ffi::CStr, io::Seek, io::Write};

const LOGIN: &CStr = c"owner";
const UID: u32 = 1000;
const GID: u32 = 1001;
const PASSWD: &str = "owner:x:1000:1001::/home/owner:/bin/sh\n";
const TRUSTED: Protection = Protection::Unix {
    uid: 0,
    gid: 0,
    mode: 0o644,
};

#[derive(Clone, Copy)]
struct Record {
    login: &'static [u8],
    shell: Option<&'static [u8]>,
    uid: u32,
    gid: u32,
}

const ELIGIBLE: Record = Record {
    login: b"owner\0",
    shell: Some(b"/bin/sh\0"),
    uid: UID,
    gid: GID,
};

struct FixtureNss {
    named: Record,
    reverse: Record,
    primary_group: bool,
    owner_binding: bool,
    calls: RefCell<Vec<&'static str>>,
}

impl Default for FixtureNss {
    fn default() -> Self {
        Self {
            named: ELIGIBLE,
            reverse: ELIGIBLE,
            primary_group: true,
            owner_binding: true,
            calls: RefCell::default(),
        }
    }
}

impl AccountNss for FixtureNss {
    fn passwd(
        &self,
        lookup: PasswdLookup<'_>,
        buffer: &mut [u8],
        strict: bool,
    ) -> Result<libc::passwd, Error> {
        let entry = match lookup {
            PasswdLookup::Name(login) => {
                assert_eq!(login, LOGIN);
                assert_eq!(strict, self.owner_binding);
                self.calls.borrow_mut().push("name");
                self.named
            }
            PasswdLookup::Uid(uid) => {
                assert_eq!(uid, UID);
                assert!(strict);
                self.calls.borrow_mut().push("uid");
                self.reverse
            }
        };
        let (login, shell) = buffer.split_at_mut(entry.login.len());
        login.copy_from_slice(entry.login);
        let shell_ptr = entry.shell.map_or(std::ptr::null_mut(), |value| {
            shell[..value.len()].copy_from_slice(value);
            shell.as_mut_ptr().cast()
        });
        Ok(libc::passwd {
            pw_name: login.as_mut_ptr().cast(),
            pw_passwd: std::ptr::null_mut(),
            pw_uid: entry.uid,
            pw_gid: entry.gid,
            pw_gecos: std::ptr::null_mut(),
            pw_dir: std::ptr::null_mut(),
            pw_shell: shell_ptr,
        })
    }

    fn primary_group_exists(&self, gid: u32, _: &mut [u8]) -> Result<bool, Error> {
        assert_eq!(gid, GID);
        self.calls.borrow_mut().push("gid");
        Ok(self.primary_group)
    }

    fn administrative(&self, login: &CStr, gid: u32) -> Result<bool, Error> {
        assert_eq!(login, LOGIN);
        assert_eq!(gid, GID);
        self.calls.borrow_mut().push("groups");
        Ok(true)
    }
}

fn observe_fixture(text: &str, protection: Protection) -> Result<Observed, Error> {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(text.as_bytes()).unwrap();
    file.rewind().unwrap();
    // Supply custody facts explicitly so the real policy can run as any user.
    Ok(Observed {
        file,
        _ancestors: vec![],
        protection,
    })
}

#[test]
fn linux_owner_resolves_protected_passwd_and_both_nss_directions() {
    let nss = FixtureNss::default();
    let owner = account_from_passwd("owner", true, observe_fixture(PASSWD, TRUSTED), &nss).unwrap();
    assert_eq!(owner.identity, "1000");
    assert_eq!(owner.gid, Some(GID));
    assert_eq!(owner.kind, AccountKind::User);
    assert!(owner.administrative);
    assert_eq!(*nss.calls.borrow(), ["name", "uid", "gid", "groups"]);
}

#[test]
fn linux_owner_refuses_disabled_or_malformed_shell_in_each_database() {
    let nss = FixtureNss::default();
    for disabled in ["", "/usr/sbin/nologin", "/bin/false"] {
        let text = format!("owner:x:1000:1001::/home/owner:{disabled}\n");
        assert_eq!(
            account_from_passwd("owner", true, observe_fixture(&text, TRUSTED), &nss).err(),
            Some(Error::Identity)
        );
    }
    assert!(nss.calls.borrow().is_empty());

    for shell in [
        Some(b"\0".as_slice()),
        Some(b"/usr/sbin/nologin\0"),
        Some(b"/bin/false\0"),
        Some(b"/bin/sh"), // No NUL inside the buffer.
        None,
    ] {
        let record = Record { shell, ..ELIGIBLE };
        let by_name = FixtureNss {
            named: record,
            ..FixtureNss::default()
        };
        assert_eq!(
            account_from_passwd("owner", true, observe_fixture(PASSWD, TRUSTED), &by_name).err(),
            Some(Error::Identity)
        );
        assert_eq!(*by_name.calls.borrow(), ["name"]);
        let by_uid = FixtureNss {
            reverse: record,
            ..FixtureNss::default()
        };
        assert_eq!(
            account_from_passwd("owner", true, observe_fixture(PASSWD, TRUSTED), &by_uid).err(),
            Some(Error::Identity)
        );
        assert_eq!(*by_uid.calls.borrow(), ["name", "uid"]);
    }
}

#[test]
fn linux_owner_refuses_reverse_identity_mismatch_and_missing_primary_group() {
    for reverse in [
        Record {
            uid: 1002,
            ..ELIGIBLE
        },
        Record {
            gid: 1002,
            ..ELIGIBLE
        },
        Record {
            login: b"alias\0",
            ..ELIGIBLE
        },
    ] {
        let nss = FixtureNss {
            reverse,
            ..FixtureNss::default()
        };
        assert_eq!(
            account_from_passwd("owner", true, observe_fixture(PASSWD, TRUSTED), &nss).err(),
            Some(Error::Identity)
        );
        assert_eq!(*nss.calls.borrow(), ["name", "uid"]);
    }
    let nss = FixtureNss {
        primary_group: false,
        ..FixtureNss::default()
    };
    assert_eq!(
        account_from_passwd("owner", true, observe_fixture(PASSWD, TRUSTED), &nss).err(),
        Some(Error::Identity)
    );
    assert_eq!(*nss.calls.borrow(), ["name", "uid", "gid"]);
}

#[test]
fn linux_owner_refuses_bad_path_custody_and_oversize_before_nss() {
    let nss = FixtureNss::default();
    for observed in [
        open(Path::new("relative/passwd"), false, true, true),
        observe_fixture(
            PASSWD,
            Protection::Unix {
                uid: 1000,
                gid: 0,
                mode: 0o644,
            },
        ),
        observe_fixture(
            PASSWD,
            Protection::Unix {
                uid: 0,
                gid: 0,
                mode: 0o666,
            },
        ),
    ] {
        assert_eq!(
            account_from_passwd("owner", true, observed, &nss).err(),
            Some(Error::Identity)
        );
    }
    assert!(nss.calls.borrow().is_empty());
    let duplicate = format!("{PASSWD}alias:x:01000:1001::/:/bin/sh\n");
    assert_eq!(
        account_from_passwd("owner", true, observe_fixture(&duplicate, TRUSTED), &nss).err(),
        Some(Error::Identity)
    );
    assert!(nss.calls.borrow().is_empty());

    let prefix = format!("{PASSWD}reader:x:1002:1002:");
    let suffix = ":/:/bin/sh\n";
    let filler = "x".repeat(1024 * 1024 - prefix.len() - suffix.len());
    let excess = format!("{prefix}{filler}x{suffix}");
    assert_eq!(
        account_from_passwd("owner", true, observe_fixture(&excess, TRUSTED), &nss).err(),
        Some(Error::Identity)
    );
    assert!(nss.calls.borrow().is_empty());
    let exact = format!("{prefix}{filler}{suffix}");
    assert!(account_from_passwd("owner", true, observe_fixture(&exact, TRUSTED), &nss).is_ok());
    assert_eq!(*nss.calls.borrow(), ["name", "uid", "gid", "groups"]);
}

#[test]
fn linux_legacy_numeric_lookup_keeps_its_original_nss_checks() {
    let nss = FixtureNss {
        named: Record {
            shell: Some(b"/bin/false\0"),
            ..ELIGIBLE
        },
        owner_binding: false,
        ..FixtureNss::default()
    };
    let account =
        account_from_passwd("1000", false, observe_fixture(PASSWD, TRUSTED), &nss).unwrap();
    assert_eq!(account.identity, "1000");
    assert_eq!(account.gid, Some(GID));
    assert_eq!(*nss.calls.borrow(), ["name", "groups"]);
}
