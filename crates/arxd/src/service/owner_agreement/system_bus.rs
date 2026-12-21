//! Read-only systemd queries over one authenticated, PID-1-pinned system bus.
//! Only these replies have the larger inventory limit. Authentication, driver
//! calls and outgoing requests retain the original small frame profile.
#![forbid(unsafe_code)]

use super::{
    super::{manager_production, unit_query::until},
    Bus, Caller, Method, Missing, Observation, connect, geteuid, require, wire,
};
use crate::vm::runtime::FRESHNESS;
use rustix::net::sockopt::{Timeout, set_socket_timeout};
use std::{os::fd::OwnedFd, time::Instant};

pub(crate) const OUTPUT_LIMIT: usize = 256 * 1024;
const MANAGER: &str = "org.freedesktop.systemd1.Manager";
const ROOT: &str = "/org/freedesktop/systemd1";

#[cfg(test)]
pub(crate) use super::tests::{Call, Style, error, reply, serve_scripted};

pub(crate) enum Query<'a> {
    /// `Properties.Get` for one property: `v`.
    Property {
        path: &'a str,
        interface: &'a str,
        name: &'a str,
    },
    /// `Properties.GetAll` for one interface of one object: `a{sv}`.
    Properties {
        path: &'a str,
        interface: &'a str,
    },
    GetUnit(&'a str),
    Enabled,
    Units {
        states: &'a [&'a str],
        pattern: &'a str,
    },
    Jobs,
}

fn strings(body: &mut Vec<u8>, values: &[&str]) -> Observation<()> {
    let mut data = Vec::new();
    for value in values {
        wire::string(&mut data, value);
    }
    body.resize(body.len().next_multiple_of(4), 0);
    body.extend(
        u32::try_from(data.len())
            .map_err(|_| Missing)?
            .to_le_bytes(),
    );
    body.extend(data);
    Ok(())
}

impl Query<'_> {
    fn encode<'a>(&'a self, owner: &'a str, body: &mut Vec<u8>) -> Observation<Method<'a>> {
        let (member, input, output) = match self {
            Self::Property {
                path,
                interface,
                name,
            } => {
                wire::string(body, interface);
                wire::string(body, name);
                return Ok(Method {
                    destination: owner,
                    path,
                    interface: "org.freedesktop.DBus.Properties",
                    member: "Get",
                    input: "ss",
                    output: "v",
                });
            }
            Self::Properties { path, interface } => {
                wire::string(body, interface);
                return Ok(Method {
                    destination: owner,
                    path,
                    interface: "org.freedesktop.DBus.Properties",
                    member: "GetAll",
                    input: "s",
                    output: "a{sv}",
                });
            }
            Self::GetUnit(name) => {
                wire::string(body, name);
                ("GetUnit", "s", "o")
            }
            Self::Enabled => {
                strings(body, &["enabled", "enabled-runtime"])?;
                strings(body, &[])?;
                ("ListUnitFilesByPatterns", "asas", "a(ss)")
            }
            Self::Units { states, pattern } => {
                strings(body, states)?;
                strings(body, &[pattern])?;
                ("ListUnitsByPatterns", "asas", "a(ssssssouso)")
            }
            Self::Jobs => ("ListJobs", "", "a(usssoo)"),
        };
        Ok(Method {
            destination: owner,
            path: ROOT,
            interface: MANAGER,
            member,
            input,
            output,
        })
    }
}

pub(crate) struct SystemBus {
    bus: Bus,
    owner: String,
}

// connect, sendmsg and recvmsg are nonblocking. Absolute poll deadlines
// also cover partial reads, independently of the kernel socket timeouts.
fn deadline(fd: &OwnedFd, cutoff: Instant) -> Observation<u64> {
    for direction in [Timeout::Recv, Timeout::Send] {
        let left = cutoff
            .checked_duration_since(Instant::now())
            .ok_or(Missing)?;
        require(!left.is_zero())?;
        set_socket_timeout(fd, direction, Some(left))?;
    }
    until(cutoff)
}

// Honour the caller's deadline, which already ends its observation window.
// No single call may outlive one FRESHNESS window from now. `deadline`
// refuses an expired or zero remaining time before anything is sent.
fn cutoff(by: Instant) -> Instant {
    by.min(Instant::now() + FRESHNESS)
}

impl SystemBus {
    pub(crate) fn open(by: Instant) -> Option<Self> {
        let cutoff = cutoff(by);
        // Both the supervisor/P0 and the ordinary owner can observe. Never
        // change identity or fall back to PID 1's private socket.
        let caller = if geteuid().is_root() {
            Caller::Root
        } else {
            Caller::Service
        };
        let fd = connect(caller, until(cutoff).ok()?).ok()?;
        Self::authenticate(fd, cutoff).ok()
    }

    fn authenticate(fd: OwnedFd, cutoff: Instant) -> Observation<Self> {
        let until = deadline(&fd, cutoff)?;
        let mut bus = Bus::authenticate(fd, until)?;
        let (_, owner) = bus.identity(until)?;
        Ok(Self { bus, owner })
    }

    #[cfg(test)]
    pub(crate) fn over_socket(fd: OwnedFd, by: Instant) -> Option<Self> {
        Self::authenticate(fd, cutoff(by)).ok()
    }

    pub(crate) fn query(&mut self, query: Query<'_>, by: Instant) -> Option<Vec<u8>> {
        let until = deadline(&self.bus.fd, cutoff(by)).ok()?;
        let mut body = Vec::new();
        let method = query.encode(&self.owner, &mut body).ok()?;
        let expected = self.bus.start_call(&method, &body, None, until).ok()??;
        let mut head = [0; 16];
        self.bus.read(&mut head, until).ok()?;
        // ERROR, signals and excessive lengths refuse before allocation.
        let len = wire::bounded_length(&head, OUTPUT_LIMIT).ok()?;
        let mut packet = vec![0; len];
        packet[..16].copy_from_slice(&head);
        self.bus.read(&mut packet[16..], until).ok()?;
        let value = wire::bounded_decode(&packet, &self.bus.client, expected, OUTPUT_LIMIT).ok()?;
        Some(value.to_vec())
    }

    pub(crate) fn unchanged(&mut self, by: Instant) -> Option<()> {
        let until = deadline(&self.bus.fd, cutoff(by)).ok()?;
        (self.bus.owner(until).ok()? == self.owner).then_some(())?;
        self.bus.quiet(until).ok()
    }
}

pub(crate) fn commands(body: &[u8]) -> Option<impl Iterator<Item = (String, Vec<String>)>> {
    let commands = manager_production::exec_commands(body, OUTPUT_LIMIT, OUTPUT_LIMIT / 44).ok()?;
    Some(commands.into_iter().map(|cmd| (cmd.path, cmd.argv)))
}

#[cfg(test)]
mod deadline_tests {
    use super::*;
    use std::{os::unix::net::UnixStream, time::Duration};

    #[test]
    fn a_call_keeps_the_callers_deadline_within_one_freshness_window() {
        let now = Instant::now();
        let later = now + Duration::from_millis(2500);
        assert_eq!(cutoff(later), later);
        let bounded = cutoff(now + Duration::from_secs(60));
        assert!(bounded <= Instant::now() + FRESHNESS);
        assert!(bounded >= now + FRESHNESS);
        let (client, _server) = UnixStream::pair().unwrap();
        let fd = OwnedFd::from(client);
        for expired in [now, now - Duration::from_millis(1)] {
            assert!(deadline(&fd, cutoff(expired)).is_err());
        }
        assert!(deadline(&fd, cutoff(later)).is_ok());
    }
}
