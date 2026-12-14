//! Owner-only operation plans; deliberately no CLI, MCP route or native executor.
use super::owner_transactions::BatchObservation;
use super::{
    config::{Resolver, Rights, ServiceConfig},
    layout::{Error, Layout, Platform, Policy},
};
use std::path::{Path, PathBuf};
pub const UNIT: &[u8] = include_bytes!("../../../../packaging/linux/arxd.service");
pub const DROPIN: &[u8] =
    include_bytes!("../../../../packaging/linux/50-arxcovo-standard-rights.conf");
pub const PLIST: &[u8] = include_bytes!("../../../../packaging/macos/com.arxcovo.arxd.plist");
/// ADR 0101 D2-2 account lookup unit, installed beside `arxd.service`.
pub const LOOKUP_UNIT: &[u8] = include_bytes!("../../../../packaging/linux/arx-lookup.service");
/// The static `arx-lookup` account policy (lookup identity option 1).
pub const LOOKUP_SYSUSERS: &[u8] =
    include_bytes!("../../../../packaging/linux/arx-lookup.sysusers.conf");
pub const LOOKUP_SYSUSERS_PATH: &str = "/etc/sysusers.d/arx-lookup.conf";
pub use super::owner_query::{DROPIN_PATH, Expect, Gate, LOOKUP_UNIT_PATH};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConstantGate {
    Always,
    UnitAbsent,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Install,
    Start,
    Stop,
    Status,
    Uninstall,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scm {
    Register,
    Start,
    Stop,
    Status,
    Unregister,
}
/// Complete fixed SCM registration contract, consumed by the future adapter.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "Public SCM registration fields represent independent native settings"
)]
pub struct Registration {
    pub name: &'static str,
    pub image: PathBuf,
    pub args: [&'static str; 2],
    pub account: &'static str,
    pub own_process: bool,
    pub delayed_auto_start: bool,
    pub unrestricted_service_sid: bool,
    pub privileges: [&'static str; 4],
    pub preshutdown_ms: u32,
    pub restart_delays_ms: [u32; 2],
    pub reset_seconds: u32,
    pub restart_non_crash: bool,
}
pub(super) fn registration(l: &Layout) -> Registration {
    Registration {
        name: "arxd",
        image: l.binary().into(),
        args: ["service", "run"],
        account: "LocalSystem",
        own_process: true,
        delayed_auto_start: true,
        unrestricted_service_sid: true,
        privileges: [
            "SeTcbPrivilege",
            "SeAssignPrimaryTokenPrivilege",
            "SeIncreaseQuotaPrivilege",
            "SeChangeNotifyPrivilege",
        ],
        preshutdown_ms: 30000,
        restart_delays_ms: [5000, 30000],
        reset_seconds: 86400,
        restart_non_crash: true,
    }
}
/// Adapter must refuse wrong existing owner/mode, unsafe ancestors and reparse
/// points. No step authorizes taking over or repairing an existing object.
#[derive(Clone, PartialEq, Eq)]
pub enum Operation {
    Expect(Expect),
    /// Linux only, right after the stop's [`Expect::Unloaded`] and before any
    /// removal: prove that this generation's pinned post-stop completed for
    /// the activation being stopped (ADR 0101 upgrade step 2). The manager
    /// must report `ActiveState=inactive` and `Result=success`, every
    /// manager observation of the plan must have reported `Result=success`,
    /// the `done` receipt must match the running binary's generation and
    /// every invocation the plan observed, and the runtime directory must
    /// hold no activation residue. Missing, lost or ambiguous evidence
    /// refuses.
    PostStopSettled,
    /// Linux uninstall only, last: after the proof, both removals and the
    /// reload, retire the receipt the proof accepted with one unlink and a
    /// directory flush. The incoming generation then starts from no receipt
    /// and can be uninstalled before its first start (ADR 0014
    /// install → uninstall). A receipt changed since the proof refuses.
    RetirePostStop,
    /// Linux install and start, before any mutation or manager command:
    /// verify the installed release against this binary's compiled
    /// `arxcovo-b1` and `arx-lookup` digests and the root-owned
    /// `release.sha256` (ADR 0101 2026-12-14). A build without both
    /// compiled digests, a missing or malformed manifest, or any mismatched
    /// binary refuses.
    VerifyRelease,
    /// Linux install, stop and uninstall, right after the first manager
    /// expectation and before any mutation: the `arx-lookup.service` PID 1
    /// loaded is ours or absent. Its loaded fragment must be exactly
    /// `/etc/systemd/system/arx-lookup.service` with no drop-in at all, a
    /// lookup still loaded and active without its pinned unit file refuses,
    /// and any foreign, masked or unknown manager state refuses (ADR 0014,
    /// ADR 0101 D2-2).
    ExpectLookup,
    /// Linux start, right after the manager expectation and before
    /// `start arxd.service`, whose `Wants=` asks PID 1 to activate
    /// `arx-lookup.service`: everything [`Operation::ExpectLookup`] checks,
    /// and the lookup must be installed, not merely absent. Its pinned unit
    /// file must be present and PID 1 must have it loaded as ours; a lookup
    /// missing on disk or not loaded refuses as not installed (ADR 0014,
    /// ADR 0101 D2-2).
    ExpectLookupInstalled,
    /// Linux uninstall, after the post-stop proof and before any removal:
    /// settle `arx-lookup.service` as PID 1 reports it, not only as the
    /// disk does. A lookup PID 1 still runs is stopped by its fixed name
    /// when its pinned unit file is present and refused when it is not;
    /// the manager must then report it inactive with `Result=success` or
    /// not found before any removal, reload or receipt retirement. A
    /// failed lookup (`ActiveState=failed`, or inactive with any other
    /// `Result`) proves no shutdown and refuses, before and after the stop,
    /// and so does a foreign or unknown lookup.
    StopLookup,
    StartPreflight,
    ProvisionState,
    Verify {
        path: PathBuf,
        policy: Policy,
        required: bool,
    },
    EnsureDirectory {
        path: PathBuf,
        policy: Policy,
    },
    /// Exclusive create; existing bytes AND protection must be identical.
    Constant {
        path: PathBuf,
        bytes: &'static [u8],
        when: ConstantGate,
    },
    /// Same-directory private temp, explicit service owner/protection, flush,
    /// compare expected old bytes (None = exclusive create), atomic rename.
    /// Must not replace an object changed since validation; no symlink following.
    AtomicConfig {
        path: PathBuf,
        bytes: Vec<u8>,
        expected: Option<Vec<u8>>,
    },
    BatchRight {
        sid: String,
        add: bool,
    },
    RemoveConstant {
        path: PathBuf,
        expected: &'static [u8],
    },
    Scm {
        action: Scm,
        registration: Registration,
    },
    Command {
        program: &'static str,
        args: Vec<&'static str>,
        when: Gate,
    },
}
/// Fixed output only. Intentionally does not Debug-print Operation payloads.
pub struct Plan {
    operations: Vec<Operation>,
    transaction_only: bool,
}
/// This evidence must come from an owner-local native adapter, never MCP input.
pub struct OwnerContext<'a> {
    pub admin: bool,
    pub running_binary: &'a Path,
}
pub trait OsManager {
    /// # Errors
    ///
    /// Returns [`Error`] when the native manager refuses the operation. Unix apply
    /// can return [`Error::OwnerRequired`], [`Error::NativeAdapterMissing`],
    /// [`Error::Manager`], [`Error::Permissions`], [`Error::Layout`], [`Error::Config`],
    /// [`Error::Rights`], [`Error::Identity`], [`Error::Workspace`], [`Error::Active`],
    /// [`Error::NotInstalled`], and [`Error::Foreign`].
    fn apply(&mut self, operation: &Operation) -> Result<(), Error>;
}
impl Plan {
    #[cfg(test)]
    pub(super) fn test_operations_mut(&mut self) -> &mut [Operation] {
        &mut self.operations
    }
    #[must_use]
    pub fn operations(&self) -> &[Operation] {
        &self.operations
    }
    /// Stops on the first error. No automatic rollback/takeover after partial failure.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NativeAdapterMissing`] for a transaction-only plan, or any
    /// [`Error`] from [`OsManager::apply`].
    pub fn execute(&self, manager: &mut impl OsManager) -> Result<(), Error> {
        if self.transaction_only {
            return Err(Error::NativeAdapterMissing);
        }
        for op in &self.operations {
            manager.apply(op)?;
        }
        Ok(())
    }
}
pub struct MissingNativeAdapter;
impl OsManager for MissingNativeAdapter {
    fn apply(&mut self, _: &Operation) -> Result<(), Error> {
        Err(Error::NativeAdapterMissing)
    }
}
fn authorize(l: &Layout, c: &OwnerContext<'_>, install: bool) -> Result<(), Error> {
    if !c.admin {
        return Err(Error::OwnerRequired);
    }
    if install && c.running_binary != l.binary() {
        return Err(Error::Layout);
    }
    Ok(())
}
fn guards(l: &Layout) -> Vec<Operation> {
    let mut v = vec![Operation::Verify {
        path: l.binary().into(),
        policy: Policy::BinaryIntegrity,
        required: true,
    }];
    for path in l.private_dirs() {
        v.push(Operation::Verify {
            path: path.clone(),
            policy: Policy::PrivateDirectory,
            required: false,
        });
    }
    for (path, policy) in [
        (l.config(), Policy::PrivateFile),
        (l.state(), Policy::PrivateDirectory),
    ] {
        v.push(Operation::Verify {
            path: path.into(),
            policy,
            required: false,
        });
    }
    if l.platform() != Platform::Windows {
        v.push(Operation::Verify {
            path: l.endpoint().parent().unwrap().into(),
            policy: Policy::EndpointDirectory,
            required: false,
        });
    }
    v
}
fn manager(l: &Layout, action: Scm) -> Operation {
    match l.platform() {
        Platform::Windows => Operation::Scm {
            action,
            registration: registration(l),
        },
        Platform::Linux => Operation::Command {
            program: "/usr/bin/systemctl",
            when: Gate::Always,
            args: vec![
                match action {
                    Scm::Start => "start",
                    Scm::Stop => "stop",
                    Scm::Status => "is-active",
                    _ => unreachable!(),
                },
                "arxd.service",
            ],
        },
        Platform::Macos => Operation::Command {
            program: "/bin/launchctl",
            when: Gate::Always,
            args: match action {
                Scm::Start => vec!["bootstrap", "system", super::owner_query::PLIST_PATH],
                Scm::Stop => vec!["bootout", super::owner_query::LAUNCHD_TARGET],
                Scm::Status => vec!["print", super::owner_query::LAUNCHD_TARGET],
                _ => unreachable!(),
            },
        },
    }
}
fn reload() -> Operation {
    Operation::Command {
        program: "/usr/bin/systemctl",
        args: vec!["daemon-reload"],
        when: Gate::Always,
    }
}
/// Create the static `arx-lookup` account from the installed policy only.
fn sysusers() -> Operation {
    Operation::Command {
        program: "/usr/bin/systemd-sysusers",
        args: vec![LOOKUP_SYSUSERS_PATH],
        when: Gate::Always,
    }
}
fn unix_command(l: &Layout, verb: &'static str, when: Gate) -> Operation {
    let (program, args) = if l.platform() == Platform::Linux {
        ("/usr/bin/systemctl", vec![verb, "arxd.service"])
    } else if verb == "bootstrap" {
        (
            "/bin/launchctl",
            vec![verb, "system", super::owner_query::PLIST_PATH],
        )
    } else {
        (
            "/bin/launchctl",
            vec![verb, super::owner_query::LAUNCHD_TARGET],
        )
    };
    Operation::Command {
        program,
        args,
        when,
    }
}
fn unix_install(l: &Layout, operations: &mut Vec<Operation>) {
    let linux = l.platform() == Platform::Linux;
    operations.push(Operation::Expect(Expect::Installable));
    if linux {
        operations.push(Operation::ExpectLookup);
        operations.push(Operation::VerifyRelease);
    }
    for path in l.private_dirs() {
        operations.push(Operation::EnsureDirectory {
            path: path.clone(),
            policy: Policy::PrivateDirectory,
        });
    }
    operations.push(Operation::ProvisionState);
    if linux {
        // The lookup identity and unit precede the unit that wants it.
        operations.push(Operation::Constant {
            path: LOOKUP_SYSUSERS_PATH.into(),
            bytes: LOOKUP_SYSUSERS,
            when: ConstantGate::Always,
        });
        operations.push(sysusers());
        operations.push(Operation::Constant {
            path: LOOKUP_UNIT_PATH.into(),
            bytes: LOOKUP_UNIT,
            when: ConstantGate::Always,
        });
        operations.push(Operation::Constant {
            path: DROPIN_PATH.into(),
            bytes: DROPIN,
            when: ConstantGate::UnitAbsent,
        });
        operations.push(Operation::Constant {
            path: l.artifact().into(),
            bytes: UNIT,
            when: ConstantGate::Always,
        });
        operations.push(reload());
        operations.push(unix_command(l, "disable", Gate::Always));
    } else {
        operations.push(unix_command(l, "disable", Gate::Always));
        operations.push(Operation::Constant {
            path: l.artifact().into(),
            bytes: PLIST,
            when: ConstantGate::Always,
        });
    }
    operations.push(Operation::Expect(Expect::Unloaded));
}
fn unix_stop(l: &Layout, uninstall: bool, operations: &mut Vec<Operation>) {
    let linux = l.platform() == Platform::Linux;
    let stop = if linux { "stop" } else { "bootout" };
    operations.push(Operation::Expect(if uninstall {
        Expect::NotForeign
    } else {
        Expect::Installed
    }));
    if linux {
        operations.push(Operation::ExpectLookup);
    }
    operations.push(unix_command(
        l,
        "disable",
        if uninstall && linux {
            Gate::ArtifactPresent
        } else {
            Gate::Always
        },
    ));
    operations.push(unix_command(
        l,
        stop,
        if uninstall || !linux {
            Gate::Loaded
        } else {
            Gate::Always
        },
    ));
    operations.push(Operation::Expect(Expect::Unloaded));
    if linux {
        operations.push(Operation::PostStopSettled);
    }
    if uninstall {
        if linux {
            operations.push(Operation::StopLookup);
        }
        operations.push(Operation::RemoveConstant {
            path: l.artifact().into(),
            expected: if linux { UNIT } else { PLIST },
        });
        if linux {
            operations.push(Operation::RemoveConstant {
                path: DROPIN_PATH.into(),
                expected: DROPIN,
            });
            // The static `arx-lookup` account stays, like any
            // system account systemd-sysusers created.
            operations.push(Operation::RemoveConstant {
                path: LOOKUP_UNIT_PATH.into(),
                expected: LOOKUP_UNIT,
            });
            operations.push(Operation::RemoveConstant {
                path: LOOKUP_SYSUSERS_PATH.into(),
                expected: LOOKUP_SYSUSERS,
            });
            operations.push(reload());
            operations.push(Operation::RetirePostStop);
        }
    }
}
fn unix_plan(l: &Layout, action: Action) -> Result<Plan, Error> {
    let mut operations = guards(l);
    let linux = l.platform() == Platform::Linux;
    match action {
        Action::Status => return Err(Error::Manager), // read-only owner_query API
        Action::Install => unix_install(l, &mut operations),
        Action::Start if linux => {
            // `arxd.service` is `Type=notify` and runs the live owner
            // agreement before READY=1, so `start` returns only once that
            // agreement held. A failed start skips `enable` and preserves
            // any prior enablement (it never disables an already-enabled
            // unit); a failed `enable` leaves the started unit running
            // (ADR 0101 L1520–1524). The lookup `start` pulls in is checked
            // in PID 1 first: a foreign definition is never activated.
            operations.push(Operation::VerifyRelease);
            operations.push(Operation::StartPreflight);
            operations.push(Operation::Expect(Expect::Installed));
            operations.push(Operation::ExpectLookupInstalled);
            operations.push(unix_command(l, "start", Gate::Always));
            operations.push(unix_command(l, "enable", Gate::Always));
        }
        Action::Start => {
            operations.push(Operation::StartPreflight);
            operations.push(Operation::Expect(Expect::Installed));
            operations.push(unix_command(l, "enable", Gate::Always));
            operations.push(unix_command(l, "bootstrap", Gate::NotLoaded));
        }
        Action::Stop | Action::Uninstall => {
            unix_stop(l, action == Action::Uninstall, &mut operations);
        }
    }
    Ok(Plan {
        operations,
        transaction_only: false,
    })
}
/// # Errors
///
/// Returns [`Error`] when the caller is not authorized or the platform operations cannot be built.
pub fn owner_plan(l: &Layout, c: &OwnerContext<'_>, action: Action) -> Result<Plan, Error> {
    authorize(
        l,
        c,
        action == Action::Install
            || (l.platform() == Platform::Windows && action == Action::Uninstall),
    )?;
    if l.platform() != Platform::Windows {
        return unix_plan(l, action);
    }
    let mut operations = guards(l);
    match action {
        Action::Install => {
            for path in l.private_dirs() {
                operations.push(Operation::EnsureDirectory {
                    path: path.clone(),
                    policy: Policy::PrivateDirectory,
                });
            }
            match l.platform() {
                Platform::Windows => operations.push(Operation::Scm {
                    action: Scm::Register,
                    registration: registration(l),
                }),
                Platform::Linux => {
                    operations.push(Operation::Constant {
                        path: l.artifact().into(),
                        bytes: UNIT,
                        when: ConstantGate::Always,
                    });
                    operations.push(Operation::Constant {
                        path: DROPIN_PATH.into(),
                        bytes: DROPIN,
                        when: ConstantGate::Always,
                    });
                    operations.push(reload());
                }
                Platform::Macos => operations.push(Operation::Constant {
                    path: l.artifact().into(),
                    bytes: PLIST,
                    when: ConstantGate::Always,
                }),
            }
        }
        Action::Start => operations.push(manager(l, Scm::Start)),
        Action::Stop => operations.push(manager(l, Scm::Stop)),
        Action::Status => operations.push(manager(l, Scm::Status)),
        Action::Uninstall => {
            operations.push(manager(l, Scm::Stop));
            match l.platform() {
                Platform::Windows => operations.push(Operation::Scm {
                    action: Scm::Unregister,
                    registration: registration(l),
                }),
                Platform::Linux => {
                    operations.push(Operation::RemoveConstant {
                        path: l.artifact().into(),
                        expected: UNIT,
                    });
                    operations.push(Operation::RemoveConstant {
                        path: DROPIN_PATH.into(),
                        expected: DROPIN,
                    });
                    operations.push(reload());
                }
                Platform::Macos => operations.push(Operation::RemoveConstant {
                    path: l.artifact().into(),
                    expected: PLIST,
                }),
            }
        }
    }
    Ok(Plan {
        operations,
        transaction_only: l.platform() == Platform::Windows && action == Action::Uninstall,
    })
}
/// Windows requires `Some(observe_batch(...))` from the locked private session;
/// Unix requires None and has no LSA/provenance dependency. The config mirror
/// never authorizes ownership. Changing the build pin requires uninstall.
///
/// # Errors
///
/// Returns [`Error::OwnerRequired`] or [`Error::Layout`] when the caller is not
/// authorized, and [`Error::Config`], [`Error::Rights`], [`Error::Identity`], or
/// [`Error::Workspace`] when revalidation or serialization of the new or previous
/// config fails.
pub fn configure_plan(
    l: &Layout,
    c: &OwnerContext<'_>,
    config: &ServiceConfig,
    previous: Option<&ServiceConfig>,
    batch: Option<BatchObservation>,
    resolver: &impl Resolver,
) -> Result<Plan, Error> {
    authorize(l, c, l.platform() == Platform::Windows)?;
    if (l.platform() == Platform::Windows) != batch.is_some() {
        return Err(Error::Config);
    }
    config.revalidate(l, resolver)?;
    if let Some(old) = previous {
        old.revalidate(l, resolver)?;
        // Changing the build pin, the owner, or the profile requires uninstall.
        if old.build().map(|b| b.identity) != config.build().map(|b| b.identity)
            || old.owner_identity() != config.owner_identity()
        {
            return Err(Error::Identity);
        }
    }
    // Windows owner configure has its own surface. A Linux owner profile
    // (ADR 0091) has no build account and no batch right.
    if config.build().is_none() && l.platform() != Platform::Linux {
        return Err(Error::Identity);
    }
    let mut operations = guards(l);
    let granted = l.platform() == Platform::Windows
        && batch.is_some_and(|b| !b.present() || b.recorded_grant());
    if l.platform() == Platform::Windows
        && batch.is_some_and(|b| !b.present())
        && let Some(build) = config.build()
    {
        operations.push(Operation::BatchRight {
            sid: build.identity.into(),
            add: true,
        });
    }
    operations.push(Operation::AtomicConfig {
        path: l.config().into(),
        bytes: config.serialized(granted)?,
        expected: previous
            .map(|v| v.serialized(v.granted_batch_right()))
            .transpose()?,
    });
    if l.platform() == Platform::Linux {
        operations.push(if config.rights() == Rights::Standard {
            Operation::Constant {
                path: DROPIN_PATH.into(),
                bytes: DROPIN,
                when: ConstantGate::Always,
            }
        } else {
            Operation::RemoveConstant {
                path: DROPIN_PATH.into(),
                expected: DROPIN,
            }
        });
        operations.push(reload());
    }
    Ok(Plan {
        operations,
        transaction_only: l.platform() == Platform::Windows,
    })
}
/// Windows ignores config/resolver: use `owner_plan(Uninstall)` without a config,
/// then `uninstall_right` under the session lock. Unix retains revalidation.
///
/// # Errors
///
/// On non-Windows, [`ServiceConfig::revalidate`] returns [`Error::Config`],
/// [`Error::Rights`], [`Error::Identity`], or [`Error::Workspace`]. [`owner_plan`]
/// then returns [`Error::OwnerRequired`] or [`Error::Layout`].
pub fn uninstall_plan(
    l: &Layout,
    c: &OwnerContext<'_>,
    previous: &ServiceConfig,
    resolver: &impl Resolver,
) -> Result<Plan, Error> {
    if l.platform() != Platform::Windows {
        previous.revalidate(l, resolver)?;
    }
    owner_plan(l, c, Action::Uninstall)
}

#[cfg(test)]
mod tests;
