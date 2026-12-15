//! ADR 0101 D2-3 item 6 unprivileged default NSS observer (GNU, std only).
//!
//! The guest driver runs this program as the overlay's `arx-observer`
//! account (981:981, no supplementary groups, `no_new_privs`, empty
//! environment). It resolves the bound owner account through the guest's
//! default NSS configuration exactly as any unprivileged process would
//! (`passwd: systemd`, `group: files`), independently of the lookup service
//! and of `arxd`. It prints one JSON line of numeric facts and no account
//! names; the host compares it with the owner config and the attached
//! userdb image. Any failed resolution exits nonzero.

use std::ffi::{CStr, CString};
use std::fs;
use std::io::{self, Write};
use std::os::raw::{c_char, c_int};

const LOGIN: &str = "fixture";
const UID: u32 = 1061;

#[repr(C)]
struct Passwd {
    name: *mut c_char,
    passwd: *mut c_char,
    uid: u32,
    gid: u32,
    gecos: *mut c_char,
    dir: *mut c_char,
    shell: *mut c_char,
}

#[repr(C)]
struct Group {
    name: *mut c_char,
    passwd: *mut c_char,
    gid: u32,
    members: *mut *mut c_char,
}

unsafe extern "C" {
    fn getpwnam_r(
        name: *const c_char,
        pwd: *mut Passwd,
        buf: *mut c_char,
        len: usize,
        out: *mut *mut Passwd,
    ) -> c_int;
    fn getpwuid_r(
        uid: u32,
        pwd: *mut Passwd,
        buf: *mut c_char,
        len: usize,
        out: *mut *mut Passwd,
    ) -> c_int;
    fn getgrgid_r(
        gid: u32,
        grp: *mut Group,
        buf: *mut c_char,
        len: usize,
        out: *mut *mut Group,
    ) -> c_int;
    fn getgrnam_r(
        name: *const c_char,
        grp: *mut Group,
        buf: *mut c_char,
        len: usize,
        out: *mut *mut Group,
    ) -> c_int;
    fn getgrouplist(user: *const c_char, group: u32, groups: *mut u32, count: *mut c_int) -> c_int;
}

const BUF: usize = 64 * 1024;

fn fail<T>(what: &'static str) -> io::Result<T> {
    Err(io::Error::other(what))
}

/// (uid, gid, login equals `LOGIN`) of a passwd record, `None` when absent.
fn passwd(by: Result<&CStr, u32>) -> io::Result<Option<(u32, u32, bool)>> {
    let mut buf = vec![0 as c_char; BUF];
    // SAFETY: an all-zero passwd is a valid out-parameter of plain pointers
    // and integers; libc fills it from `buf`.
    let mut record: Passwd = unsafe { std::mem::zeroed() };
    let mut out = std::ptr::null_mut();
    // SAFETY: every pointer is valid for the call and `buf.len()` bounds it.
    let rc = unsafe {
        match by {
            Ok(name) => getpwnam_r(
                name.as_ptr(),
                &mut record,
                buf.as_mut_ptr(),
                buf.len(),
                &mut out,
            ),
            Err(uid) => getpwuid_r(uid, &mut record, buf.as_mut_ptr(), buf.len(), &mut out),
        }
    };
    if rc != 0 {
        return fail("passwd lookup");
    }
    if out.is_null() {
        return Ok(None);
    }
    // SAFETY: on success `record.name` points to a NUL-terminated string
    // inside `buf`.
    let same = unsafe { CStr::from_ptr(record.name) }.to_bytes() == LOGIN.as_bytes();
    Ok(Some((record.uid, record.gid, same)))
}

/// (gid, member count, `LOGIN` is a member) of a group, `None` when absent.
fn group(by: Result<&CStr, u32>) -> io::Result<Option<(u32, usize, bool)>> {
    let mut buf = vec![0 as c_char; BUF];
    // SAFETY: as in `passwd`.
    let mut record: Group = unsafe { std::mem::zeroed() };
    let mut out = std::ptr::null_mut();
    // SAFETY: every pointer is valid for the call and `buf.len()` bounds it.
    let rc = unsafe {
        match by {
            Ok(name) => getgrnam_r(
                name.as_ptr(),
                &mut record,
                buf.as_mut_ptr(),
                buf.len(),
                &mut out,
            ),
            Err(gid) => getgrgid_r(gid, &mut record, buf.as_mut_ptr(), buf.len(), &mut out),
        }
    };
    if rc != 0 {
        return fail("group lookup");
    }
    if out.is_null() {
        return Ok(None);
    }
    let (mut count, mut member) = (0, false);
    let mut at = record.members;
    // SAFETY: `gr_mem` is a NULL-terminated array of NUL-terminated strings
    // inside `buf`; the walk is bounded.
    unsafe {
        while !at.is_null() && !(*at).is_null() && count < 4096 {
            if CStr::from_ptr(*at).to_bytes() == LOGIN.as_bytes() {
                member = true;
            }
            count += 1;
            at = at.add(1);
        }
    }
    Ok(Some((record.gid, count, member)))
}

fn grouplist(login: &CStr, primary: u32) -> io::Result<Vec<u32>> {
    let mut groups = vec![0u32; 256];
    let mut count = groups.len() as c_int;
    // SAFETY: `groups` holds `count` entries; libc writes at most that many.
    let rc = unsafe { getgrouplist(login.as_ptr(), primary, groups.as_mut_ptr(), &mut count) };
    if rc < 0 || count < 0 || count as usize > groups.len() {
        return fail("grouplist");
    }
    groups.truncate(count as usize);
    groups.sort_unstable();
    if groups.windows(2).any(|pair| pair[0] == pair[1]) {
        return fail("duplicate membership");
    }
    Ok(groups)
}

fn list(v: &[u32]) -> String {
    format!(
        "[{}]",
        v.iter().map(u32::to_string).collect::<Vec<_>>().join(",")
    )
}

fn found(v: Option<(u32, usize, bool)>) -> String {
    match v {
        None => "null".into(),
        Some((gid, members, member)) => {
            format!("{{\"gid\":{gid},\"members\":{members},\"member\":{member}}}")
        }
    }
}

/// The observer's own credentials, so the host sees it ran unprivileged.
fn credentials() -> io::Result<String> {
    let status = fs::read_to_string("/proc/self/status")?;
    if status.len() > 64 * 1024 {
        return fail("status size");
    }
    let field = |key: &str| -> io::Result<String> {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .map(|v| v.trim().to_owned())
            .ok_or_else(|| io::Error::other("status field"))
    };
    let ids = |key: &str| -> io::Result<String> {
        let mut v = Vec::new();
        for item in field(key)?.split_whitespace() {
            v.push(
                item.parse::<u32>()
                    .map_err(|_| io::Error::other("status id"))?,
            );
        }
        Ok(list(&v))
    };
    let nnp: u32 = field("NoNewPrivs:")?
        .parse()
        .map_err(|_| io::Error::other("nnp"))?;
    let eff = field("CapEff:")?;
    if eff.len() != 16 || !eff.bytes().all(|b| b.is_ascii_hexdigit()) {
        return fail("cap_eff");
    }
    Ok(format!(
        "{{\"uid\":{},\"gid\":{},\"groups\":{},\"nnp\":{nnp},\"cap_eff\":\"{eff}\"}}",
        ids("Uid:")?,
        ids("Gid:")?,
        ids("Groups:")?
    ))
}

fn run() -> io::Result<String> {
    let login = CString::new(LOGIN).map_err(|_| io::Error::other("login"))?;
    let Some((uid, gid, true)) = passwd(Ok(&login))? else {
        return fail("account absent");
    };
    let reverse = match passwd(Err(UID))? {
        None => "null".into(),
        Some((uid, gid, same)) => {
            format!("{{\"uid\":{uid},\"gid\":{gid},\"same_login\":{same}}}")
        }
    };
    let primary = found(group(Err(gid))?);
    let groups = list(&grouplist(&login, gid)?);
    let sudo = CString::new("sudo").map_err(|_| io::Error::other("sudo"))?;
    let wheel = CString::new("wheel").map_err(|_| io::Error::other("wheel"))?;
    Ok(format!(
        "{{\"forward\":{{\"uid\":{uid},\"gid\":{gid}}},\"reverse\":{reverse},\
         \"primary_group\":{primary},\"groups\":{groups},\"sudo\":{},\"wheel\":{},\
         \"credentials\":{}}}",
        found(group(Ok(&sudo))?),
        found(group(Ok(&wheel))?),
        credentials()?
    ))
}

fn main() {
    let code = match run() {
        Ok(line) => {
            let mut out = io::stdout().lock();
            if out
                .write_all(line.as_bytes())
                .and_then(|()| out.flush())
                .is_ok()
            {
                0
            } else {
                1
            }
        }
        Err(_) => 1,
    };
    std::process::exit(code);
}
