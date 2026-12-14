use super::*;
use crate::service::{
    owner_cli,
    owner_plan::{DROPIN, UNIT},
    release_manifest::{self, ReleaseError, Verified},
};
use std::{
    ffi::OsString,
    sync::{Arc, Mutex},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Release {
    Legacy,
    D21,
    D22,
}

impl Release {
    fn argv(self) -> Vec<OsString> {
        // f57df46b's exact ExecStart, the D2-1 release's exact ExecStart,
        // and the installed D2-2 artifact. Neither older tag is a production
        // option of this binary.
        let command = match self {
            Self::Legacy => "/usr/local/libexec/arxcovo/arxd service run",
            Self::D21 => "/usr/local/libexec/arxcovo/arxd service run --unit-abi=d2-1",
            Self::D22 => std::str::from_utf8(UNIT)
                .unwrap()
                .lines()
                .find_map(|line| line.strip_prefix("ExecStart="))
                .unwrap(),
        };
        let mut parts = command.split(' ');
        assert_eq!(parts.next(), Some("/usr/local/libexec/arxcovo/arxd"));
        parts.map(OsString::from).collect()
    }

    fn bound(self) -> u64 {
        match self {
            // Both earlier releases shipped the three-capability drop-in.
            Self::Legacy | Self::D21 => 0xc1,
            Self::D22 => {
                assert!(
                    std::str::from_utf8(DROPIN).unwrap().lines().any(|s| s
                        == "CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_CHOWN CAP_SETPCAP")
                );
                0x1c1
            }
        }
    }
}

#[derive(Default)]
struct Observations {
    verifications: usize,
    inventory_reads: usize,
    worker: Option<Pid>,
    stripped: [bool; 2],
    filters: usize,
    censuses: usize,
    releases: usize,
    entries: usize,
}

#[derive(Clone)]
struct Probe<const BOUND: u64> {
    main: Pid,
    inventory: Vec<u8>,
    live: u64,
    substitute: bool,
    /// The release verifier this activation runs on its main thread.
    verify: fn() -> Result<Verified, ReleaseError>,
    seen: Arc<Mutex<Observations>>,
}

thread_local! {
    static START: std::cell::Cell<Option<Probe<{ Kernel::BOUND }>>> = const { std::cell::Cell::new(None) };
}

pub(in crate::service::unix) fn take_start_probe() -> Option<impl Entry> {
    START.take()
}

impl<const BOUND: u64> Entry for Probe<BOUND> {
    type MainPin = ();
    const BOUND: u64 = BOUND;

    fn prepare_service(&self) -> Result<(), ExitCode> {
        // Never mutate the test process's umask or require root.
        Ok(())
    }

    fn verify_release(&self) -> Result<Verified, ReleaseError> {
        let mut seen = self.seen.lock().unwrap();
        // The initial main thread verifies, before any clone.
        assert_eq!(gettid(), self.main);
        assert!(seen.worker.is_none() && seen.inventory_reads == 0);
        seen.verifications += 1;
        drop(seen);
        (self.verify)()
    }

    fn inventory(&self, _: &layout::Layout) -> Result<Rights, layout::Error> {
        self.seen.lock().unwrap().inventory_reads += 1;
        crate::service::config::ServiceConfig::read_service_rights(&self.inventory)
    }

    fn pin_main(&self) -> Result<(Pid, ())> {
        Ok((self.main, ()))
    }

    fn profile(&self) -> Result<LiveProfile> {
        let mut seen = self.seen.lock().unwrap();
        let tid = gettid();
        if tid != self.main {
            assert_eq!(*seen.worker.get_or_insert(tid), tid);
        }
        let mut live = live_standard(self.live);
        if seen.stripped[usize::from(tid != self.main)] {
            live.sets = live_standard(ORDINARY_MASK).sets;
        }
        Ok(live)
    }

    fn set(&self, expected: CapabilitySets) -> Result<()> {
        assert_eq!(expected, live_standard(ORDINARY_MASK).sets);
        self.seen.lock().unwrap().stripped[usize::from(gettid() != self.main)] = true;
        Ok(())
    }

    fn install_seccomp(&self) -> Result<()> {
        let mut seen = self.seen.lock().unwrap();
        // The main TID installs once, after its own drop and before any clone.
        assert_eq!(gettid(), self.main);
        assert!(seen.stripped[0] && seen.worker.is_none());
        seen.filters += 1;
        Ok(())
    }

    fn roster(&self) -> Result<Vec<Pid>> {
        let mut seen = self.seen.lock().unwrap();
        seen.censuses += 1;
        let mut roster = vec![self.main];
        if let Some(worker) = seen.worker
            && !(self.substitute && seen.censuses == 3)
        {
            roster.push(worker);
        }
        roster.sort_unstable_by_key(|tid| tid.as_raw_pid());
        Ok(roster)
    }

    fn status(&self, _: Pid) -> Result<String> {
        Ok(CLOSED_STATUS.replace(
            "CapBnd:\t00000000000001c1",
            &format!("CapBnd:\t{BOUND:016x}"),
        ))
    }

    fn release(&self, channel: &SyncSender<()>) -> Result<()> {
        self.seen.lock().unwrap().releases += 1;
        Ok(channel.send(())?)
    }

    fn enter(&self, rights: Rights, release: Verified) -> ExitCode {
        self.seen.lock().unwrap().entries += 1;
        assert_eq!(rights, Rights::Standard);
        assert_eq!(release, verified());
        ExitCode::Clean
    }
}

// The pre-D2-1 main.rs:59-68 branch at f57df46b. Its reserved owner parser
// is still the same function: a tagged command exits there, before Tokio.
fn legacy(args: &[OsString], seen: &Mutex<Observations>) -> i32 {
    assert_eq!(args[0], "service");
    if args.len() == 2 && args[1] == "run" {
        seen.lock().unwrap().entries += 1;
        0
    } else {
        owner_cli::main(args)
    }
}

#[test]
fn legacy_reserved_parser_rejects_both_packaged_manager_commands_before_tokio() {
    let seen = Mutex::new(Observations::default());
    for prefix in ["ExecStart=", "ExecStopPost="] {
        let command = std::str::from_utf8(UNIT)
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix(prefix))
            .unwrap();
        let args: Vec<_> = command.split(' ').skip(1).map(OsString::from).collect();
        assert_eq!(legacy(&args, &seen), 2);
    }
    assert_eq!(seen.lock().unwrap().entries, 0);
}

#[derive(Clone, Copy)]
struct Installation {
    binary: Release,
    loaded: Release,
}

impl Installation {
    fn start(self, live: u64, inventory: Rights, substitute: bool, expected: ExitCode) {
        let args = self.loaded.argv();
        let seen = Arc::new(Mutex::new(Observations::default()));
        let mut config = crate::service::config::tests::fixture();
        config["rights"] = serde_json::to_value(inventory).unwrap();
        let probe = Probe::<{ Kernel::BOUND }> {
            main: gettid(),
            inventory: serde_json::to_vec(&config).unwrap(),
            live,
            substitute,
            // A matching release: these cases model the unit and bound.
            verify: || Ok(verified()),
            seen: seen.clone(),
        };
        let result = match self.binary {
            Release::Legacy => legacy(&args, &seen),
            // The modeled D2-1 binary: its own tag and its 0xc1 bound.
            Release::D21 => owner_cli::route_service(&args, Some("--unit-abi=d2-1"), || {
                crate::service::unix::run_installed(Probe::<ORDINARY_MASK> {
                    main: gettid(),
                    inventory: probe.inventory,
                    live,
                    substitute,
                    verify: || Ok(verified()),
                    seen: seen.clone(),
                })
            }),
            // This binary, through its production service entry.
            Release::D22 => {
                assert!(START.replace(Some(probe)).is_none());
                let code = owner_cli::service_entry(&args);
                assert_eq!(START.take().is_some(), self.loaded != Release::D22);
                code
            }
        };
        assert_eq!(
            result, expected as i32,
            "{:?} / {:?}",
            self.binary, self.loaded
        );
        let observed = seen.lock().unwrap();
        let routed = self.binary != Release::Legacy && self.binary == self.loaded;
        assert_eq!(observed.verifications, usize::from(routed));
        assert_eq!(observed.inventory_reads, usize::from(routed));
        assert_eq!(observed.entries, usize::from(expected == ExitCode::Clean));
        let cloned = self.binary != Release::Legacy && (expected == ExitCode::Clean || substitute);
        assert_eq!(observed.releases, usize::from(cloned && !substitute));
        assert_eq!(observed.worker.is_some(), cloned);
        assert_eq!(observed.stripped, [cloned; 2]);
        assert_eq!(observed.filters, usize::from(cloned));
        assert_eq!(observed.censuses, if cloned { 3 } else { 0 });
    }

    fn restart(self) {
        let expected = if self.binary == self.loaded {
            ExitCode::Clean
        } else {
            ExitCode::Usage
        };
        self.start(self.loaded.bound(), Rights::Standard, false, expected);
    }
}

#[test]
fn interrupted_upgrade_and_rollback_use_production_service_entry() {
    use Release::{D21, D22, Legacy};
    for (from, to) in [(Legacy, D21), (D21, Legacy), (D21, D22), (D22, D21)] {
        for binary_first in [true, false] {
            let mut install = Installation {
                binary: from,
                loaded: from,
            };
            install.restart();
            if binary_first {
                install.binary = to;
            } else {
                install.loaded = to;
            }
            // A failed start and automatic retry see the persisted split.
            install.restart();
            let interrupted = install;
            interrupted.restart();
            // Finish the missing half, or restore the replaced half.
            install.binary = to;
            install.loaded = to;
            install.restart();
            let mut rollback = interrupted;
            if binary_first {
                rollback.binary = from;
            } else {
                rollback.loaded = from;
            }
            rollback.restart();
        }
    }
}

#[test]
fn matching_tag_still_checks_live_bound_inventory_and_final_census() {
    for release in [Release::D21, Release::D22] {
        let install = Installation {
            binary: release,
            loaded: release,
        };
        // Each generation refuses the other's bound.
        let wrong = if release == Release::D21 {
            SERVICE_MASK
        } else {
            ORDINARY_MASK
        };
        for inventory in [Rights::Standard, Rights::Admin] {
            install.start(wrong, inventory, false, ExitCode::Layout);
            install.start(release.bound() | 0x200, inventory, false, ExitCode::Layout);
        }
        install.start(release.bound(), Rights::Admin, false, ExitCode::Config);
        install.start(release.bound(), Rights::Standard, true, ExitCode::Layout);
    }
}

/// ADR 0101 L1311–1316: a mismatched release refuses on the initial main
/// thread, through the production service entry and on both dispatch paths,
/// before the inventory read, any clone, the credential drop, the filter,
/// the activation receipt or Tokio (only `enter` reaches either).
#[test]
fn a_mismatched_release_refuses_before_any_thread_receipt_or_runtime() {
    // Missing compiled pins: the production verifier refuses before any
    // filesystem access.
    fn missing_pins() -> Result<Verified, ReleaseError> {
        release_manifest::verify_unpinned_arxd()
    }
    // Crossed helper/manifest bytes: a staged release whose `arx-lookup`
    // holds the `arxcovo-b1` image under the pinned manifest.
    fn crossed_bytes() -> Result<Verified, ReleaseError> {
        release_manifest::verify_crossed_lookup_arxd()
    }
    use release_manifest::Binary;
    assert_eq!(missing_pins(), Err(ReleaseError::UnpinnedReleaseBuild));
    assert_eq!(
        crossed_bytes(),
        Err(ReleaseError::CompiledMismatch(Binary::Lookup))
    );
    for verify in [missing_pins as fn() -> _, crossed_bytes] {
        for inventory in [Rights::Standard, Rights::Admin] {
            let seen = Arc::new(Mutex::new(Observations::default()));
            let mut config = crate::service::config::tests::fixture();
            config["rights"] = serde_json::to_value(inventory).unwrap();
            let probe = Probe::<{ Kernel::BOUND }> {
                main: gettid(),
                inventory: serde_json::to_vec(&config).unwrap(),
                live: Kernel::BOUND,
                substitute: false,
                verify,
                seen: seen.clone(),
            };
            assert!(START.replace(Some(probe)).is_none());
            let code = owner_cli::service_entry(&Release::D22.argv());
            assert!(START.take().is_none(), "the production entry ran");
            assert_eq!(code, ExitCode::Layout as i32, "{inventory:?}");
            let observed = seen.lock().unwrap();
            assert_eq!(observed.verifications, 1);
            assert_eq!(observed.inventory_reads, 0);
            // No worker thread, credential write, filter or census.
            assert!(observed.worker.is_none());
            assert_eq!(observed.stripped, [false; 2]);
            assert_eq!(observed.filters, 0);
            assert_eq!(observed.censuses, 0);
            assert_eq!(observed.releases, 0);
            // `enter` is the only path to the activation receipt, the
            // runtime directory and Tokio; neither dispatch reached it.
            assert_eq!(observed.entries, 0);
        }
    }
}
