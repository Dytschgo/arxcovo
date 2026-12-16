//! Read-only logind observations. Only root-owned bus names and exact service scopes.
#![forbid(unsafe_code)]
#[path = "guest_peer.rs"]
mod peer;
use super::{
    Clock, Missing, Observation,
    bus_production::{Bus, Caller},
    native_transport::Monotonic,
    production_wire::{self as wire, Method, require},
};
pub(crate) use peer::{Peer, Role};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const TICK: Duration = Duration::from_secs(1);
const MAX_GAP: Duration = Duration::from_millis(1750);
const LOGIN: &str = "org.freedesktop.login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";

fn property(
    bus: &mut Bus,
    owner: &str,
    path: &str,
    interface: &str,
    name: &str,
    until: u64,
) -> Observation<Vec<u8>> {
    let mut body = Vec::new();
    wire::string(&mut body, interface);
    wire::string(&mut body, name);
    bus.call(
        &Method {
            destination: owner,
            path,
            interface: "org.freedesktop.DBus.Properties",
            member: "Get",
            input: "ss",
            output: "v",
        },
        &body,
        None,
        until,
    )
}

fn login_owner(bus: &mut Bus, until: u64) -> Observation<String> {
    let mut driver = |member: &str, value: &str, output: &str| {
        let mut body = Vec::new();
        wire::string(&mut body, value);
        bus.call(
            &Method {
                destination: wire::DRIVER,
                path: wire::DRIVER_PATH,
                interface: wire::DRIVER,
                member,
                input: "s",
                output,
            },
            &body,
            None,
            until,
        )
    };
    let name = driver("GetNameOwner", LOGIN, "s")?;
    let name = wire::single_string(&name)?;
    require(
        wire::unique(name) && driver("GetConnectionUnixUser", name, "u")? == 0u32.to_le_bytes(),
    )?;
    Ok(name.to_owned())
}

// ListSessions returns a(susso). Bound every read by the already bounded bus frame.
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Observation<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Missing)?;
        let b = self.bytes.get(self.pos..end).ok_or(Missing)?;
        self.pos = end;
        Ok(b)
    }
    fn align(&mut self, n: usize) -> Observation<()> {
        require(
            self.take(self.pos.next_multiple_of(n) - self.pos)?
                .iter()
                .all(|&b| b == 0),
        )
    }
    fn number(&mut self) -> Observation<u32> {
        self.align(4)?;
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| Missing)?,
        ))
    }
    fn text(&mut self) -> Observation<&'a str> {
        let n = usize::try_from(self.number()?).map_err(|_| Missing)?;
        let bytes = self.take(n)?;
        require(!bytes.contains(&0) && self.take(1)? == [0])?;
        std::str::from_utf8(bytes).map_err(|_| Missing)
    }
}

fn paths(bytes: &[u8], uid: u32) -> Observation<Vec<&str>> {
    let mut c = Cursor { bytes, pos: 0 };
    let n = usize::try_from(c.number()?).map_err(|_| Missing)?;
    c.align(8)?;
    require(bytes.len() - c.pos == n)?;
    let mut found = Vec::new();
    while c.pos < bytes.len() {
        c.align(8)?;
        c.text()?;
        let owner = c.number()?;
        c.text()?;
        c.text()?;
        let path = c.text()?;
        require(
            path.strip_prefix("/org/freedesktop/login1/session/")
                .is_some_and(|id| {
                    !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                }),
        )?;
        if owner == uid {
            found.push(path);
        }
    }
    Ok(found)
}

#[derive(Default, PartialEq, Eq)]
struct Evidence {
    source: String,
    sessions: Vec<(String, u64)>,
    active: bool,
}

fn sessions(
    rows: &[u8],
    uid: u32,
    owner: &str,
    agents: &[String],
    mut get: impl FnMut(&str, &str) -> Observation<Vec<u8>>,
) -> Observation<Evidence> {
    let mut out = Evidence {
        source: owner.to_owned(),
        ..Evidence::default()
    };
    for path in paths(rows, uid)? {
        session(path, agents, &mut out, |name| get(path, name))?;
    }
    Ok(out)
}

fn session(
    path: &str,
    agents: &[String],
    out: &mut Evidence,
    mut get: impl FnMut(&str) -> Observation<Vec<u8>>,
) -> Observation<()> {
    let string = |b: Vec<u8>| -> Observation<String> {
        Ok(wire::single_string(b.strip_prefix(&[1, b's', 0, 0]).ok_or(Missing)?)?.to_owned())
    };
    // Service units are not interactive logins. A PAM Service name is
    // not a systemd unit identity and must never exempt a real terminal.
    let class = string(get("Class")?)?;
    match class.as_str() {
        "user" => {}
        "background" | "background-light" | "manager" | "manager-early" | "service" | "greeter"
        | "lock-screen" | "none" => return Ok(()),
        _ => return Err(Missing),
    }
    let kind = string(get("Type")?)?;
    match kind.as_str() {
        "tty" | "wayland" | "x11" | "mir" => {}
        "unspecified" | "service" => return Ok(()),
        _ => return Err(Missing),
    }
    let scope = string(get("Scope")?)?;
    require(scope.ends_with(".scope"))?;
    if agents.contains(&scope) {
        return Ok(());
    }
    let remote = get("Remote")?;
    let local = remote == wire::variant_bool(false);
    require(local || remote == wire::variant_bool(true))?;
    let observable = if kind == "tty" {
        !string(get("TTY")?)?.is_empty()
    } else {
        local
    };
    if !observable || get("IdleHint")? != wire::variant_bool(true) {
        out.active = true;
        return Ok(());
    }
    let stamp = get("IdleSinceHintMonotonic")?;
    let value = u64::from_le_bytes(
        stamp
            .strip_prefix(&[1, b't', 0, 0, 0, 0, 0, 0])
            .ok_or(Missing)?
            .try_into()
            .map_err(|_| Missing)?,
    );
    // Only use the hint as a change detector. Never backdate the local timer.
    require(value != 0 && value <= Monotonic.now()? / 1000)?;
    out.sessions.push((path.to_owned(), value));
    Ok(())
}

fn query(uid: u32, agents: &[String]) -> Observation<Evidence> {
    let until = Monotonic.now()?.checked_add(500_000_000).ok_or(Missing)?;
    let mut bus = Bus::open(Caller::Root, until)?;
    let owner = login_owner(&mut bus, until)?;
    let list = |bus: &mut Bus| {
        bus.call(
            &Method {
                destination: &owner,
                path: "/org/freedesktop/login1",
                interface: MANAGER,
                member: "ListSessions",
                input: "",
                output: "a(susso)",
            },
            &[],
            None,
            until,
        )
    };
    let first = list(&mut bus)?;
    let out = sessions(&first, uid, &owner, agents, |path, name| {
        property(
            &mut bus,
            &owner,
            path,
            "org.freedesktop.login1.Session",
            name,
            until,
        )
    })?;
    require(first == list(&mut bus)? && login_owner(&mut bus, until)? == owner)?;
    bus.quiet(until)?;
    Ok(out)
}

#[derive(Default)]
struct Timer {
    last: Option<(Instant, Evidence)>,
    start: Option<Instant>,
}

impl Timer {
    fn update(&mut self, now: Instant, sample: Option<Evidence>) {
        let Some(sample) = sample else {
            *self = Self::default();
            return;
        };
        let gap = self.last.as_ref().is_none_or(|(prev, evidence)| {
            now.checked_duration_since(*prev)
                .is_none_or(|d| d > MAX_GAP)
                || evidence != &sample
        });
        if gap || sample.active {
            // Allow an extra second for coarse terminal timestamps.
            self.start = Some(if sample.sessions.is_empty() {
                now
            } else {
                now + TICK
            });
        }
        self.last = Some((now, sample));
    }
    fn reading(&self, now: Instant) -> Option<(Instant, Instant)> {
        let (sample, _) = self.last.as_ref()?;
        (now.checked_duration_since(*sample)? <= MAX_GAP)
            .then_some((self.start?.min(*sample), *sample))
    }
}

/// Both processes run this same sampler. Losing the last handle stops the worker.
#[derive(Clone)]
pub(crate) struct Activity(Arc<Mutex<Timer>>);
impl Activity {
    // Opening a staged deployment is retried after a cold or refused
    // qualification. Keep the observer alive across those calls but never
    // transfer time between users, exclusion policies, or processes.
    pub(crate) fn service(uid: u32, agents: &[String]) -> std::io::Result<Self> {
        struct Watch {
            uid: u32,
            agents: Vec<String>,
            activity: Activity,
        }
        static CURRENT: Mutex<Option<Watch>> = Mutex::new(None);
        let mut current = CURRENT
            .lock()
            .map_err(|_| std::io::Error::other("activity unavailable"))?;
        if let Some(watch) = current.as_ref()
            && watch.uid == uid
            && watch.agents == agents
        {
            return Ok(watch.activity.clone());
        }
        let activity = Self::watch(uid, agents.to_vec())?;
        *current = Some(Watch {
            uid,
            agents: agents.to_vec(),
            activity: activity.clone(),
        });
        Ok(activity)
    }
    pub(crate) fn watch(uid: u32, agents: Vec<String>) -> std::io::Result<Self> {
        let value = Self(Arc::default());
        let weak = Arc::downgrade(&value.0);
        std::thread::Builder::new()
            .name("guest-activity".into())
            .spawn(move || {
                while let Some(timer) = weak.upgrade() {
                    let now = Instant::now();
                    let sample = query(uid, &agents).ok();
                    let Ok(mut guard) = timer.lock() else { break };
                    guard.update(now, sample);
                    drop(guard);
                    drop(timer);
                    std::thread::sleep(TICK.saturating_sub(now.elapsed()));
                }
            })?;
        Ok(value)
    }
    pub(crate) fn reading(&self) -> Option<(Instant, Instant)> {
        self.0.lock().ok()?.reading(Instant::now())
    }
    pub(crate) fn idle(&self) -> Option<bool> {
        self.idle_at(Instant::now())
    }
    fn idle_at(&self, now: Instant) -> Option<bool> {
        let (start, sampled) = self.0.lock().ok()?.reading(now)?;
        Some(sampled.checked_duration_since(start)? >= Duration::from_secs(600))
    }
}

#[cfg(test)]
fn login_row(uid: u32) -> Vec<u8> {
    // ListSessions a(susso), including array and struct alignment.
    let mut row = vec![0; 8];
    wire::string(&mut row, "1");
    row.resize(row.len().next_multiple_of(4), 0);
    row.extend(uid.to_le_bytes());
    wire::string(&mut row, "owner");
    wire::string(&mut row, "seat0");
    wire::string(&mut row, "/org/freedesktop/login1/session/_31");
    let size = u32::try_from(row.len() - 8).unwrap();
    row[..4].copy_from_slice(&size.to_le_bytes());
    row
}

#[cfg(test)]
fn sample(rows: &[u8], class: &str, kind: &str, tty: &str, idle: bool) -> Observation<Evidence> {
    let agents = [String::from("owner-agent.service")];
    sessions(rows, 1000, ":1.21", &agents, |path, key| {
        assert_eq!(path, "/org/freedesktop/login1/session/_31");
        Ok(match key {
            "Class" => wire::variant_string(class),
            "Type" => wire::variant_string(kind),
            "Scope" => wire::variant_string("session-1.scope"),
            "Remote" => wire::variant_bool(tty.starts_with("pts/")),
            "TTY" => wire::variant_string(tty),
            "IdleHint" => wire::variant_bool(idle),
            "IdleSinceHintMonotonic" => {
                let mut stamp = vec![1, b't', 0, 0, 0, 0, 0, 0];
                stamp.extend(1u64.to_le_bytes());
                stamp
            }
            _ => return Err(Missing),
        })
    })
}

#[cfg(test)]
pub(crate) fn pre_boot_readings() -> [Option<bool>; 4] {
    let origin = Instant::now();
    let end = origin + TICK * 600;
    let activity = Activity(Arc::default());
    let row = login_row(1000);
    for i in 0..=600 {
        let observed = sample(&row, "background", "unspecified", "", false).unwrap();
        activity
            .0
            .lock()
            .unwrap()
            .update(origin + TICK * i, Some(observed));
    }
    let idle = activity.idle_at(end);
    let stale = activity.idle_at(end + TICK * 2);
    activity.0.lock().unwrap().update(
        end + TICK * 3,
        sample(&row, "user", "tty", "pts/1", false).ok(),
    );
    let active = activity.idle_at(end + TICK * 3);
    let unavailable = sessions(&row, 1000, ":1.21", &[], |_, _| Err(Missing));
    activity
        .0
        .lock()
        .unwrap()
        .update(end + TICK * 4, unavailable.ok());
    [idle, stale, active, activity.idle_at(end + TICK * 4)]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn class_and_type_distinguish_owner_logins_from_agent_services() {
        let row = login_row(1000);
        for (class, kind) in [
            ("service", "tty"),
            ("background", "tty"),
            ("manager", "unspecified"),
            ("user", "unspecified"),
            ("user", "service"),
        ] {
            let evidence = sample(&row, class, kind, "pts/7", false).unwrap();
            assert!(!evidence.active && evidence.sessions.is_empty());
        }
        for (kind, tty) in [
            ("tty", "tty1"),
            ("tty", "pts/1"),
            ("wayland", ""),
            ("mir", ""),
            ("x11", ""),
        ] {
            assert!(sample(&row, "user", kind, tty, false).unwrap().active);
            let idle = sample(&row, "user", kind, tty, true).unwrap();
            assert!(!idle.active && idle.sessions.len() == 1);
        }
        assert!(
            !sample(&login_row(1001), "user", "tty", "tty1", false)
                .unwrap()
                .active
        );
        assert!(sample(&row, "user", "tty", "", true).unwrap().active);
        assert!(sample(&row, "user", "unknown", "", true).is_err());
        assert!(sample(&row, "", "tty", "tty1", false).is_err());
        assert_eq!(pre_boot_readings(), [Some(true), None, Some(false), None]);
    }

    #[test]
    fn empty_is_healthy_but_loss_gap_or_input_restarts_continuity() {
        let now = Instant::now();
        let mut timer = Timer::default();
        assert!(sample(&[0; 7], "user", "tty", "tty1", false).is_err());
        for i in 0..=600 {
            let empty = sample(&[0; 8], "user", "tty", "tty1", false).unwrap();
            timer.update(now + TICK * i, Some(empty));
        }
        let end = now + TICK * 600;
        assert_eq!(timer.reading(end), Some((now, end)));
        assert_eq!(timer.reading(end + TICK * 2), None);
        let session = |stamp| Evidence {
            sessions: vec![("one".into(), stamp)],
            ..Evidence::default()
        };
        for (i, sample) in [
            session(1),
            session(2),
            Evidence {
                active: true,
                ..Evidence::default()
            },
        ]
        .into_iter()
        .enumerate()
        {
            let t = end + TICK * u32::try_from(i + 1).unwrap();
            timer.update(t, Some(sample));
            assert_eq!(timer.reading(t), Some((t, t)));
        }
        timer.update(end + TICK * 4, None);
        assert_eq!(timer.reading(end + TICK * 4), None);
        timer.update(end + TICK * 5, Some(Evidence::default()));
        let t = end + TICK * 9;
        timer.update(t, Some(Evidence::default()));
        assert_eq!(timer.reading(t), Some((t, t)));
    }
}
