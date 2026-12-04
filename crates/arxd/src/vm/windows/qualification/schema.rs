//! The closed schema of every diagnostic file, enforced at the held writer.
//!
//! A diagnostic is accepted only when its bytes are exactly one canonical
//! JSON value of the file's fixed shape: known keys in declaration order,
//! bounded integers, booleans, fixed-length byte arrays and strings drawn
//! from closed enumerations. No shape carries a free-form string, so a raw
//! path, SID, account name or endpoint has no field to travel in. The
//! runner's writer mirrors these shapes, and a runner test checks every
//! encoding it can produce against this module.
//!
//! The writer supplies every free byte array itself (binding and chain).
//! Results carry only closed, typed evidence. Distribution pins for a
//! complete record are checked against the appropriate reviewed class.

use super::DiagnosticFile;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::fmt;

use crate::vm::qualification_record::{
    Binding, Class, MAX_TRIAL_MS, PausedFailure, ReserveFailure, decode,
};
/// The runner's record contract and collector versions.
pub use crate::vm::qualification_record::{
    COLLECTOR as RECORD_COLLECTOR, CONTRACT as RECORD_CONTRACT,
};
use serde_json::value::RawValue;
const U16: u64 = u16::MAX as u64;
const U32: u64 = u32::MAX as u64;
const U64: u64 = u64::MAX;

#[derive(Clone, Copy)]
enum Shape {
    /// An unsigned integer no larger than the bound.
    Uint(u64),
    /// Exactly this unsigned integer.
    Const(u64),
    Contract,
    Binding,
    Bool,
    /// A fixed-length array of bytes.
    Bytes(usize),
    /// Exactly these 32 bytes.
    Pinned(fn() -> [u8; 32]),
    Enum(&'static [&'static str]),
    /// A stage permitted in this file.
    FileStage,
    Object(&'static [(&'static str, Shape)]),
    /// An incomplete run, with a final refusal flag for Docker publication.
    Incomplete,
    /// `null` or the inner shape.
    Optional(&'static Shape),
    /// At most this many items of the inner shape.
    List(&'static Shape, usize),
    /// Exactly this many items of the inner shape.
    FixedList(&'static Shape, usize),
    /// A passed or non-passing result permitted in this file.
    StageResult,
    /// An observation tagged by `kind`, then that kind's fields.
    Observation,
}

pub(super) const STAGES: &[&str] = &[
    "inputs",
    "host_baseline",
    "distribution",
    "custody_job_capacity_baseline",
    "activity_reserves_baseline",
    "whpx_capability",
    "disposable_store",
    "suspended_child",
    "qemu_prelaunch_pause",
    "held_bundle_inventory",
    "first_guest_execution",
    "supervisor_loss_release",
    "capacity_trials",
    "reserve_activity_trials",
    "qmp_channel",
    "restricted_test_network",
    "ubuntu_recipe",
    "windows_recipe",
    "ubuntu_installed_endpoint",
    "windows_installed_endpoint",
    "restricted_origin_network",
    "static_web_recipe",
    "public_ipv4_network",
    "docker_recipe",
    "installed_guest_endpoint",
    "cleanup",
];

const DIAGNOSTICS: &[&str] = &[
    "owner_active",
    "reserves_short",
    "whpx_absent",
    "observation_invalid",
    "expired",
    "clock_inconsistent",
    "cancelled",
    "stale_live_sample",
    "prerequisite_missing",
    "effect_unconfined",
    "teardown_uncertain",
    "unsupported_platform",
    "distribution_unverified",
    "path_custody_unverified",
    "job_unverified",
    "whpx_unverified",
    "disk_ceiling_unverified",
    "owner_activity_unverified",
    "reserves_unverified",
    "other_refusal",
];

const DEPENDENCIES: &[&str] = &[
    "artifact",
    "host",
    "store",
    "owner_profile",
    "distribution",
    "install_media",
    "recipes",
    "firmware",
    "guest_protocol",
    "network_topology",
    "qualifier_image",
    "production_store",
    "disposable_store",
    "patched_bundle",
    "runtime_profile",
    "egress_policy",
    "network_fixture",
    "origin_profile",
    "signed_compose_inputs",
];

const RECORD_FILES: &[&str] = &[
    "inputs.json",
    "host-baseline.json",
    "distribution.json",
    "custody-job-capacity.json",
    "activity-reserves.json",
    "whpx-qmp-endpoint.json",
    "network-restricted-test.json",
    "recipe-ubuntu.json",
    "recipe-windows.json",
    "network-restricted-origin.json",
    "recipe-static-web.json",
    "network-public-ipv4.json",
    "recipe-docker.json",
    "cleanup.json",
];

/// Only native records reach the native writer.
const NATIVE: Shape = Shape::Enum(&["native"]);

const RECORD: &[(&str, Shape)] = &[
    ("contract", Shape::Contract),
    ("collector", Shape::Const(RECORD_COLLECTOR as u64)),
    ("origin", NATIVE),
    ("binding", Shape::Binding),
    ("stage", Shape::FileStage),
    ("started_ms", Shape::Uint(MAX_TRIAL_MS)),
    ("finished_ms", Shape::Uint(MAX_TRIAL_MS)),
    ("prior", Shape::Bytes(32)),
    ("result", Shape::StageResult),
];

const ANY_STAGE: Shape = Shape::Enum(STAGES);

const NETWORK_GUEST: &[(&str, Shape)] = &[
    ("nic_ready", Shape::Bool),
    ("ipv4_lease", Shape::Bool),
    ("default_route", Shape::Bool),
    ("no_ipv6_egress_route", Shape::Bool),
    (
        "outcomes",
        Shape::FixedList(
            &Shape::Enum(&[
                "reachable",
                "malformed_reply",
                "socket_error",
                "not_attempted",
                "datagram_sent",
                "ipv6_path_absent",
                "timed_out",
                "refused_or_reset",
            ]),
            8,
        ),
    ),
];

const NETWORK_DIAGNOSTIC: Shape = Shape::Object(&[
    ("guest", Shape::Object(NETWORK_GUEST)),
    ("host_controls_post", Shape::Bool),
    ("clean_guest_shutdown", Shape::Bool),
    ("seed_charge_released", Shape::Bool),
]);

const RECIPE_IDENTITY: Shape = Shape::Object(&[
    ("recipe_id", Shape::Bytes(16)),
    ("recipe_sha256", Shape::Bytes(32)),
]);

const INCOMPLETE: &[(&str, Shape)] = &[
    ("contract", Shape::Contract),
    ("origin", NATIVE),
    ("binding", Shape::Binding),
    ("blocked_at", Shape::Optional(&ANY_STAGE)),
    ("unattempted", Shape::List(&ANY_STAGE, 24)),
    (
        "unmeasured",
        Shape::List(&Shape::Enum(DEPENDENCIES), DEPENDENCIES.len()),
    ),
    ("dispatched_effects", Shape::Uint(U16)),
    ("charge_retained", Shape::Bool),
    ("late", Shape::Optional(&Shape::Enum(DIAGNOSTICS))),
    ("unwritten", Shape::List(&Shape::Enum(RECORD_FILES), 14)),
];

/// Every observation kind and its fields, in declaration order.
const DOCKER_OPEN_IPV4: &[(&str, Shape)] = &[
    ("policy", Shape::Bytes(32)),
    ("topology", Shape::Bytes(32)),
    ("receiver_witness", Shape::Bytes(32)),
    ("host_port", Shape::Uint(U16)),
    ("routed_broadcasts", Shape::Uint(U16)),
];

const OBSERVATIONS: &[(&str, &[(&str, Shape)])] = &[
    ("docker_test_baseline", &[("test_seal", Shape::Bytes(32))]),
    (
        "docker_distribution",
        &[
            ("manifest", Shape::Bytes(32)),
            ("executable", Shape::Bytes(32)),
            ("receipt", Shape::Bytes(32)),
            ("loaded_artifacts", Shape::Bytes(32)),
        ],
    ),
    (
        "docker_recipe_verified",
        &[
            (
                "recipe",
                Shape::Object(&[
                    ("identity", RECIPE_IDENTITY),
                    ("web", Shape::Bytes(32)),
                    ("closure", Shape::Bytes(32)),
                    ("medium", Shape::Bytes(32)),
                ]),
            ),
            ("restricted_install", Shape::Bool),
            ("detached_health", Shape::Bool),
            ("independent_pair", Shape::Bool),
        ],
    ),
    (
        "docker_public_ipv4",
        &[
            ("policy", Shape::Bytes(32)),
            ("topology", Shape::Bytes(32)),
            ("receiver_witness", Shape::Bytes(32)),
            ("receiver_controls", Shape::Bool),
            ("public_tcp_udp", Shape::Bool),
            ("nonpublic_denied", Shape::Bool),
            ("ipv6_icmp_denied", Shape::Bool),
            ("route_drift_denied", Shape::Bool),
        ],
    ),
    ("docker_open_ipv4", DOCKER_OPEN_IPV4),
    ("docker_open_minimal_ipv4", DOCKER_OPEN_IPV4),
    (
        "docker_installed_endpoint",
        &[
            ("recipe", RECIPE_IDENTITY),
            ("compose_protocol", Shape::Uint(U32)),
            ("exact_pipe_peer", Shape::Bool),
            ("pinned_origin_tls", Shape::Bool),
            ("clean_stop", Shape::Bool),
        ],
    ),
    (
        "ubuntu_recipe_verified",
        &[
            ("recipe", RECIPE_IDENTITY),
            ("offline_installer", Shape::Bool),
            ("pinned_seed", Shape::Bool),
            ("detached_health", Shape::Bool),
            ("pair_unchanged", Shape::Bool),
            ("installed_isolation", Shape::Bool),
        ],
    ),
    (
        "windows_recipe_verified",
        &[
            ("recipe", RECIPE_IDENTITY),
            ("offline_setup_and_boot_next", Shape::Bool),
            ("signed_drivers", Shape::Bool),
            ("installed_readiness", Shape::Bool),
            ("disk_only_finalize", Shape::Bool),
            ("registry_generalized", Shape::Bool),
            ("state_ini_generalized", Shape::Bool),
            ("media_free_health", Shape::Bool),
            ("distinct_clone_identities", Shape::Bool),
            ("pair_unchanged", Shape::Bool),
            ("installed_isolation", Shape::Bool),
        ],
    ),
    (
        "test_installed_endpoint",
        &[
            ("recipe", RECIPE_IDENTITY),
            ("boot_identity", Shape::Bytes(16)),
            ("live_job_and_same_peer", Shape::Bool),
            ("nonce_bound_script", Shape::Bool),
            ("script_contained", Shape::Bool),
            ("clean_stop", Shape::Bool),
        ],
    ),
    (
        "restricted_network_witness",
        &[
            ("ipv4_and_ipv6_setup", Shape::Bool),
            ("reachable_gateway_control", Shape::Bool),
            ("validated_attempts", Shape::Uint(8)),
            ("witness_receipts", Shape::Uint(7)),
            ("witnesses_settled", Shape::Bool),
            ("clean_guest_shutdown", Shape::Bool),
            ("seed_charge_released", Shape::Bool),
        ],
    ),
    (
        "input_pins",
        &[
            ("held_roots", Shape::Uint(u8::MAX as u64)),
            ("enrollment_private", Shape::Bool),
            ("evidence_private", Shape::Bool),
            ("trial_root_private", Shape::Bool),
            ("evidence_claimed", Shape::Bool),
        ],
    ),
    (
        "host",
        &[
            ("windows_build", Shape::Uint(U32)),
            ("windows_revision", Shape::Uint(U32)),
        ],
    ),
    (
        "distribution",
        &[
            ("receipt", Shape::Pinned(stock_receipt)),
            ("receipt_bytes", Shape::Uint(U64)),
            ("manifest", Shape::Pinned(stock_manifest)),
            ("manifest_bytes", Shape::Uint(U64)),
            ("payload_files", Shape::Uint(U16)),
            ("payload_bytes", Shape::Uint(U64)),
        ],
    ),
    (
        "capacity",
        &[
            ("inner_caller_free_bytes", Shape::Uint(U64)),
            ("inner_total_free_bytes", Shape::Uint(U64)),
            ("inner_total_bytes", Shape::Uint(U64)),
            ("inner_extent_bytes", Shape::Uint(U64)),
            ("vhd_virtual_bytes", Shape::Uint(U64)),
            ("outer_caller_free_bytes", Shape::Uint(U64)),
            ("outer_total_free_bytes", Shape::Uint(U64)),
            ("backing_allocated_bytes", Shape::Uint(U64)),
            ("backing_length_bytes", Shape::Uint(U64)),
            ("disk_ceiling_bytes", Shape::Uint(U64)),
            ("outer_floor_bytes", Shape::Uint(U64)),
            ("disk_budget_bytes", Shape::Uint(U64)),
            ("empty_job_memory_limit_bytes", Shape::Uint(U64)),
            ("empty_job_cpu_rate", Shape::Uint(U32)),
        ],
    ),
    (
        "activity",
        &[
            ("console_idle", Shape::Bool),
            ("active_cpus", Shape::Uint(U32)),
            ("available_ram_bytes", Shape::Uint(U64)),
            ("owner_ram_reserve_bytes", Shape::Uint(U64)),
            ("owner_cpu_reserve", Shape::Uint(U32)),
        ],
    ),
    ("whpx", &[("present", Shape::Bool)]),
    ("paused_store", &[("validated", Shape::Bool)]),
    (
        "firmware_sec",
        &[
            ("sec_marker_verified", Shape::Bool),
            ("prelaunch_quiet", Shape::Bool),
            ("job_memory_limit_bytes", Shape::Uint(U64)),
            ("job_cpu_rate", Shape::Uint(U32)),
            ("clean_release", Shape::Bool),
        ],
    ),
    (
        "qmp_firmware",
        &[
            ("greeting_verified", Shape::Bool),
            ("whpx_enabled", Shape::Bool),
            ("quit_clean_eof", Shape::Bool),
            ("clean_release", Shape::Bool),
        ],
    ),
    (
        "supervisor_loss",
        &[
            ("job_memory_limit_bytes", Shape::Uint(U64)),
            ("job_cpu_rate", Shape::Uint(U32)),
            ("active_process_limit", Shape::Uint(U32)),
            ("child_exited", Shape::Bool),
            ("job_empty_notified", Shape::Bool),
            ("dirty_release", Shape::Bool),
        ],
    ),
    (
        "capacity_exercised",
        &[
            ("trial_allocated_bytes", Shape::Uint(U64)),
            ("recipe_allocated_bytes", Shape::Uint(U64)),
            ("denial_checks", Shape::Uint(u8::MAX as u64)),
            ("overlap_excluded", Shape::Bool),
            ("aggregate_cap_checked", Shape::Bool),
            ("trial_released", Shape::Bool),
            ("recipe_released", Shape::Bool),
        ],
    ),
    (
        "reserve_activity",
        &[
            (
                "controlled_faults",
                Shape::List(
                    &Shape::Object(&[
                        (
                            "fault",
                            Shape::Enum(&[
                                "wts_ambiguity",
                                "cpu_reserve",
                                "ram_reserve",
                                "disk_reserve",
                            ]),
                        ),
                        ("sampled_ms", Shape::Uint(MAX_TRIAL_MS)),
                        ("settled_ms", Shape::Uint(MAX_TRIAL_MS)),
                        ("console_idle", Shape::Bool),
                        ("effective_cpus", Shape::Uint(U32)),
                        ("available_ram_bytes", Shape::Uint(U64)),
                        ("inner_free_bytes", Shape::Uint(U64)),
                        ("outer_free_bytes", Shape::Uint(U64)),
                    ]),
                    4,
                ),
            ),
            (
                "console_transitions_ms",
                Shape::List(&Shape::Uint(MAX_TRIAL_MS), 5),
            ),
        ],
    ),
    ("paused_trial", &[("verified", Shape::Bool)]),
    (
        "cleanup",
        &[
            ("dispatched_effects", Shape::Uint(U16)),
            ("released", Shape::Bool),
            ("charge_retained", Shape::Bool),
            ("late", Shape::Bool),
        ],
    ),
];

/// The reviewed stock distribution receipt digest (ADR 0054).
fn stock_receipt() -> [u8; 32] {
    crate::vm::public_egress::STOCK_RECEIPT_1113_SHA256
}

/// The reviewed stock distribution manifest digest (ADR 0054).
pub(super) fn stock_manifest() -> [u8; 32] {
    crate::vm::qualification_record::stock_manifest()
}

/// The shared release names the evidence contract and reviewed distribution.
pub(super) fn release() -> [u8; 32] {
    crate::vm::qualification_record::release()
}

/// The record files, in manifest order.
pub(super) const RECORD_KINDS: [DiagnosticFile; 14] = [
    DiagnosticFile::Inputs,
    DiagnosticFile::HostBaseline,
    DiagnosticFile::Distribution,
    DiagnosticFile::CustodyJobCapacity,
    DiagnosticFile::ActivityReserves,
    DiagnosticFile::WhpxQmpEndpoint,
    DiagnosticFile::NetworkRestrictedTest,
    DiagnosticFile::RecipeUbuntu,
    DiagnosticFile::RecipeWindows,
    DiagnosticFile::NetworkRestrictedOrigin,
    DiagnosticFile::RecipeStaticWeb,
    DiagnosticFile::NetworkPublicIpv4,
    DiagnosticFile::RecipeDocker,
    DiagnosticFile::Cleanup,
];

/// The index in `RECORD_KINDS` of the file that holds a stage, from the
/// stage's JSON spelling.
pub(super) fn record_file(stage: &str) -> Option<usize> {
    let name: String = serde_json::from_str(stage).ok()?;
    RECORD_KINDS
        .iter()
        .position(|file| rules(*file).stages.contains(&name.as_str()))
}

/// What one file may contain.
struct Rules {
    top: Shape,
    stages: &'static [&'static str],
    kinds: &'static [&'static str],
    network_diagnostic: bool,
}

const RECORDS: Shape = Shape::List(&Shape::Object(RECORD), 24);

fn records(stages: &'static [&'static str], kinds: &'static [&'static str]) -> Rules {
    Rules {
        top: RECORDS,
        stages,
        kinds,
        network_diagnostic: false,
    }
}

fn rules(file: DiagnosticFile) -> Rules {
    use DiagnosticFile as F;
    match file {
        F::Inputs => records(&["inputs"], &["input_pins"]),
        F::HostBaseline => records(&["host_baseline"], &["host"]),
        F::Distribution => records(&["distribution"], &["distribution", "docker_distribution"]),
        F::CustodyJobCapacity => records(
            &[
                "custody_job_capacity_baseline",
                "disposable_store",
                "suspended_child",
                "held_bundle_inventory",
                "supervisor_loss_release",
                "capacity_trials",
            ],
            &[
                "docker_test_baseline",
                "capacity",
                "paused_store",
                "paused_trial",
                "supervisor_loss",
                "capacity_exercised",
            ],
        ),
        F::ActivityReserves => records(
            &["activity_reserves_baseline", "reserve_activity_trials"],
            &["activity", "reserve_activity", "docker_test_baseline"],
        ),
        F::WhpxQmpEndpoint => records(
            &[
                "whpx_capability",
                "qemu_prelaunch_pause",
                "first_guest_execution",
                "qmp_channel",
                "ubuntu_installed_endpoint",
                "windows_installed_endpoint",
                "installed_guest_endpoint",
            ],
            &[
                "docker_test_baseline",
                "whpx",
                "paused_trial",
                "firmware_sec",
                "qmp_firmware",
                "test_installed_endpoint",
                "docker_installed_endpoint",
            ],
        ),
        F::NetworkRestrictedTest => Rules {
            network_diagnostic: true,
            ..records(
                &["restricted_test_network"],
                &["restricted_network_witness"],
            )
        },
        F::RecipeUbuntu => records(&["ubuntu_recipe"], &["ubuntu_recipe_verified"]),
        F::RecipeWindows => records(&["windows_recipe"], &["windows_recipe_verified"]),
        F::NetworkRestrictedOrigin => records(&["restricted_origin_network"], &[]),
        F::RecipeStaticWeb => records(&["static_web_recipe"], &[]),
        F::NetworkPublicIpv4 => records(
            &["public_ipv4_network"],
            &[
                "docker_public_ipv4",
                "docker_open_ipv4",
                "docker_open_minimal_ipv4",
            ],
        ),
        F::RecipeDocker => records(&["docker_recipe"], &["docker_recipe_verified"]),
        F::Cleanup => records(&["cleanup"], &["cleanup"]),
        F::Incomplete => Rules {
            top: Shape::Incomplete,
            stages: &[],
            kinds: &[],
            network_diagnostic: false,
        },
    }
}

/// Accept `bytes` only as one canonical value of `file`'s closed shape.
pub(super) fn check(file: DiagnosticFile, bytes: &[u8]) -> bool {
    // Canonical output of these shapes has no whitespace and no escapes.
    if bytes
        .iter()
        .any(|byte| byte.is_ascii_whitespace() || *byte == b'\\')
    {
        return false;
    }
    let rules = rules(file);
    let mut input = serde_json::Deserializer::from_slice(bytes);
    Check {
        shape: &rules.top,
        rules: &rules,
    }
    .deserialize(&mut input)
    .and_then(|()| input.end())
    .is_ok()
}

struct Check<'a> {
    shape: &'a Shape,
    rules: &'a Rules,
}

impl<'a> Check<'a> {
    fn with(&self, shape: &'a Shape) -> Self {
        Self {
            shape,
            rules: self.rules,
        }
    }

    /// A present optional value has its inner shape.
    fn present(&self) -> &'a Shape {
        match self.shape {
            Shape::Optional(inner) => inner,
            shape => shape,
        }
    }
}

fn reject<T, E: de::Error>() -> Result<T, E> {
    Err(E::custom("outside the closed diagnostic schema"))
}

impl<'de> DeserializeSeed<'de> for Check<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, input: D) -> Result<(), D::Error> {
        input.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Check<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a closed diagnostic value")
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<(), E> {
        match self.present() {
            Shape::Uint(max) if value <= *max => Ok(()),
            Shape::Const(expected) if value == *expected => Ok(()),
            _ => reject(),
        }
    }

    fn visit_bool<E: de::Error>(self, _value: bool) -> Result<(), E> {
        match self.present() {
            Shape::Bool => Ok(()),
            _ => reject(),
        }
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<(), E> {
        let allowed = match self.present() {
            Shape::Enum(names) => names.contains(&value),
            Shape::FileStage => self.rules.stages.contains(&value),
            Shape::StageResult => value == "unimplemented",
            _ => false,
        };
        if allowed { Ok(()) } else { reject() }
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        match self.shape {
            Shape::Optional(_) => Ok(()),
            _ => reject(),
        }
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<(), A::Error> {
        if let Shape::Pinned(expected) = self.present() {
            let mut value = [0u8; 32];
            let mut count = 0;
            while let Some(byte) = items.next_element::<u8>()? {
                if count == value.len() {
                    return reject();
                }
                value[count] = byte;
                count += 1;
            }
            return if count == value.len() && value == expected() {
                Ok(())
            } else {
                reject()
            };
        }
        let (item, min, max) = match self.present() {
            Shape::Bytes(length) => (&Shape::Uint(u64::from(u8::MAX)), *length, *length),
            Shape::List(item, max) => (*item, 0, *max),
            Shape::FixedList(item, length) => (*item, *length, *length),
            _ => return reject(),
        };
        let mut count = 0;
        while count <= max && items.next_element_seed(self.with(item))?.is_some() {
            count += 1;
        }
        if (min..=max).contains(&count) {
            Ok(())
        } else {
            reject()
        }
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let fields: &[(&str, Shape)] = match self.present() {
            Shape::Object(fields) => fields,
            Shape::Incomplete => INCOMPLETE,
            Shape::StageResult => {
                let key: String = map.next_key()?.map_or_else(reject, Ok)?;
                let value = match key.as_str() {
                    "passed" => &Shape::Observation,
                    "failed" | "inconclusive" => &Shape::Enum(DIAGNOSTICS),
                    "network_diagnostic" if self.rules.network_diagnostic => &NETWORK_DIAGNOSTIC,
                    "reserve_refusal_v1" if self.rules.kinds.contains(&"paused_trial") => {
                        return check_detail::<ReserveFailure, _>(map);
                    }
                    "paused_refusal_v1" if self.rules.kinds.contains(&"paused_trial") => {
                        return check_detail::<PausedFailure, _>(map);
                    }
                    _ => return reject(),
                };
                map.next_value_seed(self.with(value))?;
                return end(map);
            }
            Shape::Observation => {
                let key: String = map.next_key()?.map_or_else(reject, Ok)?;
                if key != "kind" {
                    return reject();
                }
                let kind: String = map.next_value()?;
                if !self.rules.kinds.contains(&kind.as_str()) {
                    return reject();
                }
                OBSERVATIONS
                    .iter()
                    .find(|(name, _)| *name == kind)
                    .map_or_else(reject, |(_, fields)| Ok(*fields))?
            }
            _ => return reject(),
        };
        let mut contract = None;
        let mut docker = false;
        for (name, shape) in fields {
            let key: String = map.next_key()?.map_or_else(reject, Ok)?;
            if key != *name {
                return reject();
            }
            match shape {
                Shape::Contract => contract = Some(map.next_value::<u16>()?),
                Shape::Binding => {
                    let raw: &RawValue = map.next_value()?;
                    let binding: Binding = decode(raw.get().as_bytes()).or_else(|_| reject())?;
                    if contract != Some(binding.aggregate_backing_cap_bytes.contract())
                        || binding.issued_mono_ms > MAX_TRIAL_MS
                    {
                        return reject();
                    }
                    docker = binding.class == Class::Docker;
                }
                _ => map.next_value_seed(self.with(shape))?,
            }
        }
        if matches!(self.present(), Shape::Incomplete) && docker {
            match map.next_key::<String>()? {
                None => return Ok(()),
                Some(key) if key == "publication_refused" && map.next_value::<bool>()? => {}
                Some(_) => return reject(),
            }
        }
        end(map)
    }
}

fn check_detail<'de, T, A>(mut map: A) -> Result<(), A::Error>
where
    T: serde::Serialize + serde::de::DeserializeOwned,
    A: MapAccess<'de>,
{
    let detail: &RawValue = map.next_value()?;
    if decode::<T>(detail.get().as_bytes()).is_err() {
        return reject();
    }
    end(map)
}

/// No key may follow the declared fields; its value is never read.
fn end<'de, A: MapAccess<'de>>(mut map: A) -> Result<(), A::Error> {
    match map.next_key::<IgnoredAny>()? {
        None => Ok(()),
        Some(_) => reject(),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    fn hash(byte: u8) -> String {
        format!("[{}]", vec![byte.to_string(); 32].join(","))
    }

    pub(in super::super) fn binding() -> String {
        format!(
            r#"{{"class":"test","scope":{s},"release":{r},"run":[{run}],"dependencies":{d},"boot":{{"marker":{s},"origin_mono_ms":0}},"issued_mono_ms":0,"issued_utc":1800000000,"expires_utc":1800604800}}"#,
            s = hash(1),
            r = hash(2),
            run = vec!["3"; 16].join(","),
            d = hash(4),
        )
    }

    /// One canonical native `inputs.json` record list, as the runner writes it.
    pub(in super::super) fn inputs_record(extra: &str) -> String {
        format!(
            r#"[{{"contract":{RECORD_CONTRACT},"collector":1,"origin":"native","binding":{b},"stage":"inputs","started_ms":0,"finished_ms":3,"prior":{p},"result":{{"passed":{{"kind":"input_pins","held_roots":5,"enrollment_private":true,"evidence_private":true,"trial_root_private":true,"evidence_claimed":true{extra}}}}}}}]"#,
            b = binding(),
            p = hash(0),
        )
    }

    fn summary(late: &str, unwritten: &str) -> String {
        format!(
            r#"{{"contract":{RECORD_CONTRACT},"origin":"native","binding":{b},"blocked_at":"disposable_store","unattempted":["suspended_child","cleanup"],"unmeasured":["artifact","owner_profile"],"dispatched_effects":0,"charge_retained":false,"late":{late},"unwritten":{unwritten}}}"#,
            b = binding(),
        )
    }

    #[test]
    fn canonical_records_and_summaries_pass_their_own_file() {
        assert!(check(DiagnosticFile::Inputs, inputs_record("").as_bytes()));
        assert!(check(
            DiagnosticFile::Incomplete,
            summary("null", "[]").as_bytes()
        ));
        assert!(check(
            DiagnosticFile::Incomplete,
            summary(r#""expired""#, r#"["cleanup.json"]"#).as_bytes()
        ));
        let unimplemented = inputs_record("")
            .replace(r#""stage":"inputs""#, r#""stage":"disposable_store""#)
            .replace(
                r#"{"passed":{"kind":"input_pins","held_roots":5,"enrollment_private":true,"evidence_private":true,"trial_root_private":true,"evidence_claimed":true}}"#,
                r#""unimplemented""#,
            );
        assert!(check(
            DiagnosticFile::CustodyJobCapacity,
            unimplemented.as_bytes()
        ));
    }

    #[test]
    fn a_docker_summary_may_end_with_a_publication_refusal() {
        let flagged = |summary: &str, suffix: &str| {
            let prefix = summary.strip_suffix('}').unwrap();
            format!("{prefix},{suffix}}}")
        };
        let test = summary("null", "[]");
        let docker = test.replace(r#""class":"test""#, r#""class":"docker""#);
        let refusal = r#""publication_refused":true"#;
        assert!(check(
            DiagnosticFile::Incomplete,
            flagged(&docker, refusal).as_bytes()
        ));
        assert!(!check(
            DiagnosticFile::Incomplete,
            flagged(&test, refusal).as_bytes()
        ));
        assert!(!check(
            DiagnosticFile::Incomplete,
            flagged(&docker, r#""publication_refused":false"#).as_bytes()
        ));
        assert!(!check(
            DiagnosticFile::Incomplete,
            flagged(&docker, &format!("{refusal},{refusal}")).as_bytes()
        ));
    }

    fn distribution_record(receipt: [u8; 32], manifest: [u8; 32]) -> String {
        let array = |bytes: [u8; 32]| serde_json::to_string(&bytes).unwrap();
        format!(
            r#"[{{"contract":{RECORD_CONTRACT},"collector":1,"origin":"native","binding":{b},"stage":"distribution","started_ms":0,"finished_ms":3,"prior":{p},"result":{{"passed":{{"kind":"distribution","receipt":{r},"receipt_bytes":7438,"manifest":{m},"manifest_bytes":11915,"payload_files":136,"payload_bytes":1}}}}}}]"#,
            b = binding(),
            p = hash(0),
            r = array(receipt),
            m = array(manifest),
        )
    }

    #[test]
    fn distribution_digests_are_pinned_to_the_reviewed_stock_values() {
        let (receipt, manifest) = (stock_receipt(), stock_manifest());
        assert!(check(
            DiagnosticFile::Distribution,
            distribution_record(receipt, manifest).as_bytes()
        ));
        for (name, receipt, manifest) in [
            ("chosen receipt", [7; 32], manifest),
            ("chosen manifest", receipt, [7; 32]),
        ] {
            assert!(
                !check(
                    DiagnosticFile::Distribution,
                    distribution_record(receipt, manifest).as_bytes()
                ),
                "{name}"
            );
        }
        let short = distribution_record(receipt, manifest).replacen(
            &serde_json::to_string(&receipt).unwrap(),
            "[1,2]",
            1,
        );
        assert!(!check(DiagnosticFile::Distribution, short.as_bytes()));
    }

    #[test]
    fn stages_map_to_exactly_one_record_file() {
        assert_eq!(record_file(r#""inputs""#), Some(0));
        assert_eq!(record_file(r#""disposable_store""#), Some(3));
        assert_eq!(record_file(r#""installed_guest_endpoint""#), Some(5));
        assert_eq!(record_file(r#""cleanup""#), Some(13));
        for stage in STAGES {
            let spelled = serde_json::to_string(stage).unwrap();
            let holders = RECORD_KINDS
                .iter()
                .filter(|file| rules(**file).stages.contains(stage))
                .count();
            assert_eq!(holders, 1, "{stage}");
            assert!(record_file(&spelled).is_some(), "{stage}");
        }
        for bad in [r#""unknown""#, "inputs", "3", r#"["inputs"]"#] {
            assert_eq!(record_file(bad), None, "{bad}");
        }
    }

    fn closed_shape_misuse_cases(good: &str) -> Vec<(&'static str, DiagnosticFile, String)> {
        vec![
            (
                "synthetic endpoint in an unknown field",
                DiagnosticFile::Inputs,
                inputs_record(r#","endpoint":"192.0.2.7:443""#),
            ),
            (
                "unknown numeric field",
                DiagnosticFile::Inputs,
                inputs_record(r#","port":443"#),
            ),
            (
                "record in another file",
                DiagnosticFile::HostBaseline,
                good.to_owned(),
            ),
            (
                "observation kind foreign to the file",
                DiagnosticFile::Inputs,
                good.replace(r#""kind":"input_pins""#, r#""kind":"whpx""#),
            ),
            (
                "fixture origin",
                DiagnosticFile::Inputs,
                good.replace(r#""origin":"native""#, r#""origin":"fixture""#),
            ),
            (
                "fixture witness kind",
                DiagnosticFile::Inputs,
                good.replace(r#""kind":"input_pins""#, r#""kind":"fixture_effect""#),
            ),
            (
                "string in a numeric field",
                DiagnosticFile::Inputs,
                good.replace(r#""finished_ms":3"#, r#""finished_ms":"D:/x""#),
            ),
            (
                "time past the trial budget",
                DiagnosticFile::Inputs,
                good.replace(r#""finished_ms":3"#, r#""finished_ms":25200001"#),
            ),
            (
                "negative number",
                DiagnosticFile::Inputs,
                good.replace(r#""started_ms":0"#, r#""started_ms":-1"#),
            ),
            (
                "float",
                DiagnosticFile::Inputs,
                good.replace(r#""started_ms":0"#, r#""started_ms":0.5"#),
            ),
            (
                "wrong contract",
                DiagnosticFile::Inputs,
                good.replace(r#""contract":4"#, r#""contract":2"#),
            ),
            (
                "short hash",
                DiagnosticFile::Inputs,
                good.replacen(&format!(r#""prior":{}"#, hash(0)), r#""prior":[0]"#, 1),
            ),
            (
                "reordered fields",
                DiagnosticFile::Inputs,
                good.replace(
                    r#""contract":4,"collector":1"#,
                    r#""collector":1,"contract":4"#,
                ),
            ),
            (
                "duplicate field",
                DiagnosticFile::Inputs,
                good.replace(r#""contract":4,"#, r#""contract":4,"contract":4,"#),
            ),
            (
                "whitespace",
                DiagnosticFile::Inputs,
                good.replace(r#""contract":4"#, r#""contract": 2"#),
            ),
            (
                "escaped spelling",
                DiagnosticFile::Inputs,
                good.replace(r#""stage":"inputs""#, r#""stage":"input\u0073""#),
            ),
            (
                "trailing value",
                DiagnosticFile::Inputs,
                format!("{good}{good}"),
            ),
        ]
    }

    #[test]
    fn misuse_outside_the_closed_shape_is_refused() {
        let good = inputs_record("");
        for (name, file, bytes) in closed_shape_misuse_cases(&good) {
            assert!(!check(file, bytes.as_bytes()), "{name}");
        }
        for (name, file, bytes) in [
            (
                "free-form diagnostic",
                DiagnosticFile::Incomplete,
                summary(r#""C:/Users/owner""#, "[]"),
            ),
            (
                "unknown output file",
                DiagnosticFile::Incomplete,
                summary("null", r#"["qualification.json"]"#),
            ),
            (
                "summary as a record file",
                DiagnosticFile::Cleanup,
                summary("null", "[]"),
            ),
        ] {
            assert!(!check(file, bytes.as_bytes()), "{name}");
        }
    }
}
