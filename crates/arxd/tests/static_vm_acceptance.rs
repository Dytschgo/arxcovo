use arx_guest::{
    compose::{MAX_LOG_ENTRIES, is_project_id, routing},
    compose_backup::restore_sqlite_offline,
};
use arxd::{
    config::ExpectedVmStore,
    vm::{
        public_egress::{
            EGRESS_MANIFEST, EgressMode, FROZEN_DENY, PublicEgressPolicy, STOCK_QEMU_1113,
            STOCK_RECEIPT_1113_SHA256, SYNTHETIC_SUBNET, parse_ipv4,
        },
        static_web::{ORIGIN_PORT_FIRST, ORIGIN_PORT_LAST, StaticName},
    },
};
use rusqlite::{Connection, OpenFlags};
use rustls::{
    ClientConfig as TlsClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt::Write,
    fs,
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, sleep, timeout, timeout_at},
};
use tokio_rustls::TlsConnector;

#[cfg(all(windows, target_arch = "x86_64"))]
#[path = "static_vm_acceptance/owner.rs"]
mod owner;

#[path = "static_vm_acceptance/mcp_contract.rs"]
mod mcp_contract;
#[path = "static_vm_acceptance/origin_witness.rs"]
mod origin_witness;
#[path = "static_vm_acceptance/plan_and_admission.rs"]
mod plan_and_admission;

type Result<T> = std::result::Result<T, Failure>;

const WINDOWS_TEST_RECIPE_ID: &str = "3c2fe2069942ce6c6cebe5c3e700e758";
const MAX_ORIGIN_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_RANGE_SPAN_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
enum Failure {
    Discovery,
    MissingTool(&'static str),
    ForbiddenToolExposed(&'static str),
    SchemaChanged(&'static str),
    AdmissionClosed(&'static str),
    DaemonQualificationEvidenceUnavailable,
    DaemonQualificationEvidenceMismatch,
    StaticOriginEvidenceUnavailable,
    StaticOriginEvidenceMismatch,
    #[cfg(all(windows, target_arch = "x86_64"))]
    SessionProcessEvidenceUnavailable,
    #[cfg(all(windows, target_arch = "x86_64"))]
    SessionProcessMismatch,
    #[cfg(all(windows, target_arch = "x86_64"))]
    PublicPublishingEnabled,
    RefusalMismatch(&'static str),
    OriginResponseMismatch(&'static str),
    ByteRangeMismatch(&'static str),
    BackupRestoreMismatch(&'static str),
    EgressFenceMismatch(&'static str),
    Timeout(&'static str),
    Check(&'static str),
}

fn check(condition: bool, name: &'static str) -> Result<()> {
    condition.then_some(()).ok_or(Failure::Check(name))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StaticPlan {
    daemon: PathBuf,
    daemon_sha256: String,
    origin_ca_path: PathBuf,
    daemon_config: PathBuf,
    client_config: PathBuf,
    store: ExpectedVmStore,
    secret_root: arxd::config::ExpectedComposeSecretRoot,
    qualification_sha256: String,
    m4_qualification_sha256: String,
    network_receipt: PathBuf,
    network_receipt_sha256: String,
    #[serde(default)]
    witness_dir: Option<PathBuf>,
    evidence_dir: PathBuf,
    backup_root: PathBuf,
    restore_dir: PathBuf,
    #[serde(default)]
    idle_delay_s: u64,
    static_vm: StaticVmSpec,
    public_egress: PublicEgressSpec,
    compose: ComposeSpec,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StaticVmSpec {
    vm_id: String,
    generation: String,
    name: String,
    recipe_id: String,
    recipe_sha256: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicEgressSpec {
    manifest: String,
    qemu_sha256: String,
    receipt_sha256: String,
    policy_path: PathBuf,
    policy_sha256: String,
    public_tcp_target: String,
    public_dns_target: String,
    #[serde(default)]
    denied_targets: Vec<String>,
    #[serde(default)]
    open: Option<OpenEgressSpec>,
}

#[path = "static_vm_acceptance/open_egress.rs"]
mod open_egress;
use open_egress::{OpenEgressSpec, verify_egress_policy_covers_plan, verify_network_receipt};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ComposeSpec {
    primary: PrimaryServiceSpec,
    secondary: SecondaryServiceSpec,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrimaryServiceSpec {
    project_id: String,
    release_id: String,
    hostname: String,
    marker_path: String,
    expected_marker: String,
    media_path: String,
    range_start: usize,
    range_end: usize,
    event_post_path: String,
    event_query_path: String,
    admin_auth_path: String,
    #[serde(default)]
    admin_password_file: Option<PathBuf>,
    sqlite_table_query: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecondaryServiceSpec {
    project_id: String,
    release_id: String,
    hostname: String,
    marker_path: String,
    expected_marker: String,
}

fn parse_ipv4_endpoint(raw: &str) -> Option<SocketAddrV4> {
    let (host, port) = raw.split_once(':')?;
    let ip = parse_ipv4(host)?;
    let port: u16 = port.parse().ok().filter(|p| *p > 0)?;
    Some(SocketAddrV4::new(ip, port))
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    !SYNTHETIC_SUBNET.contains(ip) && !FROZEN_DENY.iter().any(|cidr| cidr.contains(ip))
}

fn valid_http_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 256
        && path
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'\r' | b'\n'))
}

fn valid_readonly_sqlite_query(query: &str) -> bool {
    let trimmed = query.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.contains(';') {
        return false;
    }
    let upper = trimmed.to_ascii_uppercase();
    if !upper.starts_with("SELECT ") {
        return false;
    }
    for forbidden in [
        "INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE", "ATTACH", "DETACH", "PRAGMA",
        "REPLACE", "VACUUM",
    ] {
        if upper.contains(forbidden) {
            return false;
        }
    }
    true
}

impl StaticPlan {
    fn parse_bytes(bytes: &[u8]) -> Result<Self> {
        check(bytes.len() <= 65_536, "plan_size_bound")?;
        let plan: Self =
            serde_json::from_slice(bytes).map_err(|_| Failure::Check("plan_format"))?;
        plan.validate()?;
        Ok(plan)
    }

    fn validate(&self) -> Result<()> {
        for path in [
            &self.daemon,
            &self.origin_ca_path,
            &self.network_receipt,
            &self.daemon_config,
            &self.client_config,
            &self.evidence_dir,
            &self.backup_root,
            &self.restore_dir,
            &self.public_egress.policy_path,
        ]
        .into_iter()
        .chain(self.witness_dir.as_ref())
        .chain(self.compose.primary.admin_password_file.as_ref())
        {
            let raw = path.to_str().ok_or(Failure::Check("d_drive_path"))?;
            let local = arxd::vm::paths::LocalPath::parse(raw)
                .map_err(|_| Failure::Check("d_drive_path"))?;
            check(
                !local.is_drive_root() && local.as_str()[..2].eq_ignore_ascii_case("D:"),
                "d_drive_path",
            )?;
        }
        check(
            opaque_hex(&self.store.volume_serial, 16)
                && opaque_hex(&self.store.directory_file_id, 32),
            "store_identity",
        )?;
        check(
            opaque_hex(&self.secret_root.0.volume_serial, 16)
                && opaque_hex(&self.secret_root.0.directory_file_id, 32),
            "secret_root_identity",
        )?;
        check(
            opaque_nonzero_hex(&self.static_vm.vm_id, 32)
                && opaque_nonzero_hex(&self.static_vm.generation, 32),
            "enrolled_vm_pin",
        )?;
        check(
            opaque_nonzero_hex(&self.network_receipt_sha256, 64),
            "network_receipt_pin",
        )?;
        check(self.idle_delay_s <= 900, "idle_delay_bound")?;
        check(opaque_hex(&self.daemon_sha256, 64), "daemon_sha256")?;
        check(
            opaque_hex(&self.qualification_sha256, 64),
            "qualification_sha256",
        )?;

        check(
            opaque_nonzero_hex(&self.m4_qualification_sha256, 64),
            "m4_qualification_sha256",
        )?;
        StaticName::parse(&self.static_vm.name).map_err(|_| Failure::Check("static_vm_name"))?;
        check(
            opaque_nonzero_hex(&self.static_vm.recipe_id, 32)
                && self.static_vm.recipe_id != WINDOWS_TEST_RECIPE_ID,
            "compose_recipe_id",
        )?;
        check(
            opaque_hex(&self.static_vm.recipe_sha256, 64),
            "compose_recipe_sha256",
        )?;

        check(
            self.public_egress.manifest == EGRESS_MANIFEST,
            "public_egress_manifest",
        )?;
        check(
            opaque_hex(&self.public_egress.qemu_sha256, 64)
                && self.public_egress.qemu_sha256 != hex::encode(STOCK_QEMU_1113.sha256),
            "public_egress_qemu_sha256",
        )?;
        check(
            opaque_hex(&self.public_egress.receipt_sha256, 64)
                && self.public_egress.receipt_sha256 != hex::encode(STOCK_RECEIPT_1113_SHA256),
            "public_egress_receipt_sha256",
        )?;
        check(
            opaque_hex(&self.public_egress.policy_sha256, 64),
            "public_egress_policy_sha256",
        )?;

        parse_ipv4_endpoint(&self.public_egress.public_tcp_target)
            .filter(|addr| is_public_ipv4(*addr.ip()))
            .ok_or(Failure::Check("public_tcp_target"))?;
        self.validate_finish()
    }
    fn validate_finish(&self) -> Result<()> {
        parse_ipv4_endpoint(&self.public_egress.public_dns_target)
            .filter(|addr| is_public_ipv4(*addr.ip()) && addr.port() == 53)
            .ok_or(Failure::Check("public_dns_target"))?;

        self.public_egress.validate_denial_plan()?;

        let primary = &self.compose.primary;
        let secondary = &self.compose.secondary;
        check(
            primary.admin_password_file.is_some(),
            "admin_credential_required",
        )?;
        check(
            is_project_id(&primary.project_id)
                && is_project_id(&secondary.project_id)
                && primary.project_id != secondary.project_id,
            "compose_project_ids",
        )?;
        check(
            opaque_nonzero_hex(&primary.release_id, 32)
                && opaque_nonzero_hex(&secondary.release_id, 32)
                && primary.release_id != secondary.release_id,
            "compose_release_ids",
        )?;
        check(
            routing::is_exact_hostname(&primary.hostname)
                && routing::is_exact_hostname(&secondary.hostname)
                && primary.hostname != secondary.hostname
                && routing::share_enrolled_zone(&[&primary.hostname, &secondary.hostname], None),
            "compose_hostnames",
        )?;
        check(
            !primary.expected_marker.is_empty()
                && primary.expected_marker.len() <= 128
                && !secondary.expected_marker.is_empty()
                && secondary.expected_marker.len() <= 128
                && primary.expected_marker != secondary.expected_marker,
            "compose_distinct_markers",
        )?;
        for path in [
            &primary.marker_path,
            &primary.media_path,
            &primary.event_post_path,
            &primary.event_query_path,
            &primary.admin_auth_path,
            &secondary.marker_path,
        ] {
            check(valid_http_path(path), "compose_http_path")?;
        }
        check(
            primary.range_start <= primary.range_end
                && primary.range_end - primary.range_start < MAX_RANGE_SPAN_BYTES,
            "compose_byte_range",
        )?;
        check(
            valid_readonly_sqlite_query(&primary.sqlite_table_query),
            "compose_sqlite_query",
        )?;
        Ok(())
    }
}

fn opaque(value: &Value, len: usize) -> Option<&str> {
    value.as_str().filter(|id| opaque_hex(id, len))
}

fn opaque_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn opaque_nonzero_hex(value: &str, len: usize) -> bool {
    opaque_hex(value, len) && value.bytes().any(|b| b != b'0')
}

fn compose_schemas(id: &Value, project: &Value) -> Vec<(&'static str, Value)> {
    let object = |properties: Value, required: &[&str]| json!({"type":"object","properties":properties,"required":required,"additionalProperties":false});
    let compose_request = object(
        json!({"vm_id":id,"project_id":project,"request_id":id}),
        &["vm_id", "project_id", "request_id"],
    );
    vec![
        (
            "compose_deploy",
            object(
                json!({"vm_id":id,"project_id":project,"release_id":id,"request_id":id}),
                &["vm_id", "project_id", "release_id", "request_id"],
            ),
        ),
        ("compose_start", compose_request.clone()),
        ("compose_stop", compose_request.clone()),
        ("compose_down", compose_request.clone()),
        (
            "compose_status",
            object(
                json!({"vm_id":id,"project_id":project}),
                &["vm_id", "project_id"],
            ),
        ),
        (
            "compose_logs",
            object(
                json!({
                    "vm_id":id,"project_id":project,
                    "limit":{"type":"integer","minimum":1,"maximum":MAX_LOG_ENTRIES},
                    "cursor":{"type":"integer","minimum":0,"maximum":i64::MAX}
                }),
                &["vm_id", "project_id"],
            ),
        ),
        ("compose_backup", compose_request),
    ]
}

/// Independent reviewed wire contract for the static-VM, Compose, backup,
/// publishing-status, and activity tools in the foreground VM profile.
fn schemas() -> Vec<(&'static str, Value)> {
    let id = json!({"type":"string","pattern":"^[0-9a-f]{32}$"});
    let cursor = json!({"type":"string","maxLength":96,"pattern":"^[A-Za-z0-9_-]+$"});
    let project = json!({"type":"string","pattern":"^[a-z](?:[a-z0-9-]{0,22}[a-z0-9])?$"});
    let object = |properties: Value, required: &[&str]| json!({"type":"object","properties":properties,"required":required,"additionalProperties":false});
    let vm_request = object(
        json!({"vm_id":id,"request_id":id}),
        &["vm_id", "request_id"],
    );
    let page = object(
        json!({"limit":{"type":"integer","minimum":1,"maximum":20,"default":20},"cursor":cursor}),
        &[],
    );
    let mut activity = object(
        json!({
            "limit":{"type":"integer","minimum":1,"maximum":50,"default":20},
            "before_id":{"type":"integer","minimum":1,"maximum":i64::MAX},
            "activity_id":{"type":"integer","minimum":1,"maximum":i64::MAX},
            "include_reads":{"type":"boolean","default":false}
        }),
        &[],
    );
    activity["not"] = json!({"required":["activity_id","before_id"]});
    let mut out = vec![
        ("list_activity", activity),
        ("vm_catalog", page.clone()),
        (
            "vm_template_build",
            object(
                json!({"recipe_id":id,"request_id":id}),
                &["recipe_id", "request_id"],
            ),
        ),
        (
            "vm_operation",
            object(json!({"operation_id":id}), &["operation_id"]),
        ),
        ("vm_start", vm_request.clone()),
        ("vm_stop", vm_request.clone()),
        (
            "vm_run_script",
            object(
                json!({
                    "vm_id":id,"request_id":id,
                    "script":{"type":"string","minLength":1,"maxLength":4096},
                    "timeout_s":{"type":"integer","minimum":1,"maximum":120,"default":30}
                }),
                &["vm_id", "request_id", "script"],
            ),
        ),
        (
            "static_vm_create",
            object(
                json!({
                    "template_id":id,"request_id":id,
                    "name":{"type":"string","minLength":1,"maxLength":63,
                        "pattern":"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$"}
                }),
                &["template_id", "request_id", "name"],
            ),
        ),
        ("static_vm_get", object(json!({"vm_id":id}), &["vm_id"])),
        ("static_vm_list", page),
        ("publish_site", vm_request.clone()),
        ("unpublish_site", vm_request),
        ("publish_status", object(json!({"vm_id":id}), &["vm_id"])),
        (
            "vm_snapshot_delete",
            object(
                json!({"vm_id":id,"snapshot_id":id,"request_id":id}),
                &["vm_id", "snapshot_id", "request_id"],
            ),
        ),
    ];
    out.extend(compose_schemas(&id, &project));
    out
}

const FORBIDDEN_TOOLS: [&str; 10] = [
    "static_vm_delete",
    "vm_delete",
    "backup_delete",
    "vm_backup_delete",
    "compose_backup_delete",
    "compose_volume_delete",
    "compose_project_delete",
    "compose_backup_restore",
    "run_command",
    "discover_tools",
];

fn discover(page: Result<Value>) -> Result<()> {
    let page = page?;
    let tools = page["tools"].as_array().ok_or(Failure::Discovery)?;
    if !page["nextCursor"].is_null() || tools.len() > 64 {
        return Err(Failure::Discovery);
    }
    for forbidden in FORBIDDEN_TOOLS {
        if tools.iter().any(|tool| tool["name"] == forbidden) {
            return Err(Failure::ForbiddenToolExposed(forbidden));
        }
    }
    for (name, schema) in schemas() {
        let mut found = tools.iter().filter(|tool| tool["name"] == name);
        let tool = found.next().ok_or(Failure::MissingTool(name))?;
        if found.next().is_some() {
            return Err(Failure::Discovery);
        }
        if tool["inputSchema"] != schema {
            return Err(Failure::SchemaChanged(name));
        }
    }
    Ok(())
}

/// Closed refusal vocabulary matching `crates/arxd/src/mcp/vm.rs:refusal_wire`.
/// Any unrecognized string collapses to `"unrecognized_refusal"` so paths or
/// secrets can never leak into evidence.
fn reason(value: &Value) -> Option<&'static str> {
    [
        "invalid",
        "stale_key",
        "key_collision",
        "replay_full",
        "pending_full",
        "not_found",
        "busy",
        "expired",
        "template_limit",
        "instance_limit",
        "snapshot_limit",
        "disk",
        "state_headroom",
        "unknown_host",
        "owner_active",
        "cpu",
        "ram",
        "shutdown",
        "cleanup_unconfirmed",
        "disabled",
        "admission_closed",
        "draining",
        "resource_unavailable",
        "unsupported_platform",
        "qualification_missing",
        "identity_unverified",
        "distribution_unverified",
        "path_custody_unverified",
        "job_unverified",
        "whpx_unverified",
        "qmp_unverified",
        "guest_endpoint_unverified",
        "disk_ceiling_unverified",
        "owner_activity_unverified",
        "reserves_unverified",
        "network_fence_unverified",
        "installer_phase_unavailable",
        "installer_phase_mismatch",
        "installer_deadline_expired",
        "not_ready",
        "recipe_unqualified",
        "host_execution_disabled",
        "invalid_cursor",
        "state_unavailable",
        "name_unavailable",
        "static_delete_forbidden",
        "unknown_tool",
        "public_sites_disabled",
        "publish_credential_missing",
        "publish_target_mismatch",
        "publish_cleanup_pending",
        "snapshot_publish_not_quiesced",
        "static_backup_delete_forbidden",
        "snapshot_offline_required",
        "compose_recovery_required",
        "backup_limit",
    ]
    .into_iter()
    .find(|code| value == *code)
}

fn assert_admitted(catalog: &Value) -> Result<()> {
    let capability = &catalog["capability"];
    match capability["available"].as_bool() {
        Some(true) => Ok(()),
        Some(false) => Err(Failure::AdmissionClosed(
            reason(&capability["reason"]).unwrap_or("unrecognized_refusal"),
        )),
        None => Err(Failure::Check("catalog_capability")),
    }
}

fn assert_refused(reply: &Value, expected: &'static str) -> Result<&'static str> {
    if reply["ok"] != false {
        return Err(Failure::RefusalMismatch(expected));
    }
    let actual = reason(&reply["reason"]).unwrap_or("unrecognized_refusal");
    if actual != expected {
        return Err(Failure::RefusalMismatch(actual));
    }
    Ok(actual)
}

/// Exact refusal codes required by ADR 0058, ADR 0064, and ADR 0070 for
/// agent deletion, restore, and host execution probes.
fn expected_delete_refusal(tool: &str) -> Result<&'static str> {
    match tool {
        "static_vm_delete" | "vm_delete" | "backup_delete" | "vm_backup_delete" => {
            Ok("static_delete_forbidden")
        }
        "compose_backup_delete"
        | "compose_volume_delete"
        | "compose_project_delete"
        | "compose_backup_restore"
        | "vm_snapshot_delete" => Ok("static_backup_delete_forbidden"),
        "run_command" | "discover_tools" => Ok("host_execution_disabled"),
        _ => Err(Failure::Check("unknown_delete_probe")),
    }
}

/// Read the daemon's selected static/Compose qualification receipt from the
/// authenticated catalog projection. Plan pins are expectations only.
fn static_qualification_digest<'a>(catalog: &'a Value, plan: &StaticPlan) -> Result<&'a str> {
    let m4 = opaque(
        &catalog["capability"]["selected_test_qualification"]["sha256"],
        64,
    )
    .ok_or(Failure::DaemonQualificationEvidenceUnavailable)?;
    if m4 != plan.m4_qualification_sha256 {
        return Err(Failure::DaemonQualificationEvidenceMismatch);
    }
    let selected = &catalog["capability"]["selected_static_qualification"];
    let lane = match plan.public_egress.open {
        Some(_) => &selected["egress_modes"]["open"],
        None => selected["egress_modes"]
            .get("public_only")
            .unwrap_or(selected),
    };
    let digest =
        opaque(&lane["sha256"], 64).ok_or(Failure::DaemonQualificationEvidenceUnavailable)?;
    let recipe = &selected["compose_recipe"];
    let egress = &lane["public_egress"];
    let recipe_id =
        opaque(&recipe["recipe_id"], 32).ok_or(Failure::DaemonQualificationEvidenceUnavailable)?;
    let recipe_sha = opaque(&recipe["recipe_sha256"], 64)
        .ok_or(Failure::DaemonQualificationEvidenceUnavailable)?;
    let qemu_sha = opaque(&egress["qemu_sha256"], 64)
        .ok_or(Failure::DaemonQualificationEvidenceUnavailable)?;
    let receipt_sha = opaque(&egress["receipt_sha256"], 64)
        .ok_or(Failure::DaemonQualificationEvidenceUnavailable)?;
    let policy_sha = opaque(&egress["policy_sha256"], 64)
        .ok_or(Failure::DaemonQualificationEvidenceUnavailable)?;
    let stock_qemu = hex::encode(STOCK_QEMU_1113.sha256);
    let stock_receipt = hex::encode(STOCK_RECEIPT_1113_SHA256);
    let seal_profile = plan
        .public_egress
        .open
        .as_ref()
        .and_then(|open| open.seal_profile)
        .map(|profile| serde_json::json!(profile));
    if digest != plan.qualification_sha256
        || recipe_id != plan.static_vm.recipe_id
        || recipe_sha != plan.static_vm.recipe_sha256
        || egress["manifest"] != EGRESS_MANIFEST
        || qemu_sha != plan.public_egress.qemu_sha256
        || qemu_sha == stock_qemu
        || receipt_sha != plan.public_egress.receipt_sha256
        || receipt_sha == stock_receipt
        || policy_sha != plan.public_egress.policy_sha256
        || egress["network_qualified"] != true
        || egress.get("seal_profile") != seal_profile.as_ref()
        || plan.public_egress.open.as_ref().is_some_and(|open| {
            egress["mode"] != "open"
                || egress["production_eligible"] != true
                || egress["receiver_witness_sha256"] != open.receiver_witness_sha256
        })
    {
        return Err(Failure::DaemonQualificationEvidenceMismatch);
    }
    Ok(digest)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StaticOriginWitness {
    witness_id: String,
    origin_port: u16,
    origin_server_name: String,
    origin_ca_sha256: String,
}

fn static_origin_witness(
    status: &Value,
    vm_id: &str,
    generation: &str,
    start_op: &str,
    expected_policy_sha256: &str,
) -> Result<StaticOriginWitness> {
    let receipt = &status["static_origin_witness"];
    let witness_id =
        opaque(&receipt["witness_id"], 32).ok_or(Failure::StaticOriginEvidenceUnavailable)?;
    let origin_ca_sha256 =
        opaque(&receipt["origin_ca_sha256"], 64).ok_or(Failure::StaticOriginEvidenceUnavailable)?;
    let port = receipt["origin_port"]
        .as_u64()
        .and_then(|v| u16::try_from(v).ok())
        .ok_or(Failure::StaticOriginEvidenceUnavailable)?;
    let expected_server_name = format!("arx-{generation}.invalid");
    if receipt["source"] != "static_origin_tls"
        || receipt["vm_id"] != vm_id
        || receipt["generation"] != generation
        || receipt["operation_id"] != start_op
        || witness_id == start_op
        || !(ORIGIN_PORT_FIRST..=ORIGIN_PORT_LAST).contains(&port)
        || receipt["origin_server_name"] != expected_server_name
        || receipt["network_class"] != "public_egress"
        || receipt["policy_sha256"] != expected_policy_sha256
    {
        return Err(Failure::StaticOriginEvidenceMismatch);
    }
    Ok(StaticOriginWitness {
        witness_id: witness_id.to_owned(),
        origin_port: port,
        origin_server_name: expected_server_name,
        origin_ca_sha256: origin_ca_sha256.to_owned(),
    })
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

/// Connect directly to the static VM's localhost TLS forward (`127.0.0.1:<port>`)
/// verifying server TLS strictly against the per-generation CA and pinned
/// `originServerName` (`arx-<generation>.invalid`), without contacting Cloudflare.
#[allow(clippy::too_many_arguments)]
async fn https_origin_request(
    port: u16,
    origin_server_name: &str,
    ca_der: &[u8],
    method: &str,
    path: &str,
    host_header: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<HttpResponse> {
    if extra_headers
        .iter()
        .any(|(_, value)| !value.bytes().all(|byte| (0x20..=0x7e).contains(&byte)))
    {
        return Err(Failure::OriginResponseMismatch("unsafe_http_header"));
    }
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der.to_vec()))
        .map_err(|_| Failure::OriginResponseMismatch("origin_ca_invalid"))?;
    let tls_config =
        TlsClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| Failure::OriginResponseMismatch("tls_config"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_config));
    let sni = ServerName::try_from(origin_server_name.to_owned())
        .map_err(|_| Failure::OriginResponseMismatch("origin_sni"))?;
    let tcp = timeout(
        Duration::from_secs(10),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .map_err(|_| Failure::Timeout("origin_tcp_connect"))?
    .map_err(|_| Failure::OriginResponseMismatch("origin_tcp_connect"))?;
    let mut tls = timeout(Duration::from_secs(10), connector.connect(sni, tcp))
        .await
        .map_err(|_| Failure::Timeout("origin_tls_handshake"))?
        .map_err(|_| Failure::OriginResponseMismatch("origin_tls_handshake"))?;

    let mut request =
        format!("{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n");
    for (name, value) in extra_headers {
        let _ = write!(request, "{name}: {value}\r\n");
    }
    if let Some(payload) = body {
        let _ = write!(request, "Content-Length: {}\r\n", payload.len());
    }
    request.push_str("\r\n");

    timeout(Duration::from_secs(10), async {
        tls.write_all(request.as_bytes()).await?;
        if let Some(payload) = body {
            tls.write_all(payload).await?;
        }
        tls.flush().await
    })
    .await
    .map_err(|_| Failure::Timeout("origin_write"))?
    .map_err(|_| Failure::OriginResponseMismatch("origin_write"))?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    timeout(Duration::from_secs(15), async {
        loop {
            let read = tls.read(&mut chunk).await?;
            if read == 0 {
                break;
            }
            if raw.len().saturating_add(read) > MAX_ORIGIN_RESPONSE_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "response too large",
                ));
            }
            raw.extend_from_slice(&chunk[..read]);
        }
        Ok::<_, std::io::Error>(())
    })
    .await
    .map_err(|_| Failure::Timeout("origin_read"))?
    .map_err(|_| Failure::OriginResponseMismatch("origin_read"))?;

    parse_http_response(&raw)
}

fn parse_http_response(raw: &[u8]) -> Result<HttpResponse> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(Failure::OriginResponseMismatch("http_header_boundary"))?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| Failure::OriginResponseMismatch("http_header_utf8"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or(Failure::OriginResponseMismatch("http_status_line"))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or(Failure::OriginResponseMismatch("http_status_code"))?;
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let body = raw[split + 4..].to_vec();
    if let Some(len) = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        && body.len() != len
    {
        return Err(Failure::OriginResponseMismatch("http_content_length"));
    }
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn verify_two_host_responses(
    primary: &HttpResponse,
    primary_expected: &str,
    secondary: &HttpResponse,
    secondary_expected: &str,
    unknown_host: &HttpResponse,
) -> Result<()> {
    if primary.status != 200 {
        return Err(Failure::OriginResponseMismatch("primary_status"));
    }
    if secondary.status != 200 {
        return Err(Failure::OriginResponseMismatch("secondary_status"));
    }
    let primary_text = std::str::from_utf8(&primary.body)
        .map_err(|_| Failure::OriginResponseMismatch("primary_utf8"))?;
    let secondary_text = std::str::from_utf8(&secondary.body)
        .map_err(|_| Failure::OriginResponseMismatch("secondary_utf8"))?;
    if !primary_text.contains(primary_expected) {
        return Err(Failure::OriginResponseMismatch("primary_marker"));
    }
    if !secondary_text.contains(secondary_expected) {
        return Err(Failure::OriginResponseMismatch("secondary_marker"));
    }
    if primary.body == secondary.body {
        return Err(Failure::OriginResponseMismatch("hosts_not_distinct"));
    }
    if (200..300).contains(&unknown_host.status) {
        return Err(Failure::OriginResponseMismatch("unknown_host_accepted"));
    }
    Ok(())
}

fn verify_byte_range_206(
    partial: &HttpResponse,
    full: &HttpResponse,
    start: usize,
    end: usize,
) -> Result<()> {
    if full.status != 200 || full.body.is_empty() {
        return Err(Failure::ByteRangeMismatch("full_media_status"));
    }
    if full.header("accept-ranges") != Some("bytes") {
        return Err(Failure::ByteRangeMismatch("full_accept_ranges"));
    }
    if end >= full.body.len() || start > end {
        return Err(Failure::ByteRangeMismatch("range_out_of_bounds"));
    }
    if partial.status != 206 {
        return Err(Failure::ByteRangeMismatch("status_206"));
    }
    if partial.header("accept-ranges") != Some("bytes") {
        return Err(Failure::ByteRangeMismatch("partial_accept_ranges"));
    }
    let expected_range = format!("bytes {start}-{end}/{}", full.body.len());
    if partial.header("content-range") != Some(expected_range.as_str()) {
        return Err(Failure::ByteRangeMismatch("content_range_206"));
    }
    let expected_len = end - start + 1;
    if partial.header("content-length") != Some(expected_len.to_string().as_str()) {
        return Err(Failure::ByteRangeMismatch("content_length_206"));
    }
    if partial.body != full.body[start..=end] {
        return Err(Failure::ByteRangeMismatch("body_slice_206"));
    }
    Ok(())
}

fn verify_byte_range_416(unsatisfiable: &HttpResponse, total_len: usize) -> Result<()> {
    if unsatisfiable.status != 416 {
        return Err(Failure::ByteRangeMismatch("status_416"));
    }
    let expected = format!("bytes */{total_len}");
    if unsatisfiable.header("content-range") != Some(expected.as_str()) {
        return Err(Failure::ByteRangeMismatch("content_range_416"));
    }
    Ok(())
}

fn verify_if_range(
    matched: &HttpResponse,
    mismatched: &HttpResponse,
    full_body: &[u8],
    start: usize,
    end: usize,
) -> Result<()> {
    if matched.status != 206 || matched.body != full_body[start..=end] {
        return Err(Failure::ByteRangeMismatch("if_range_match"));
    }
    if mismatched.status != 200 || mismatched.body != full_body {
        return Err(Failure::ByteRangeMismatch("if_range_mismatch"));
    }
    Ok(())
}

/// Offline restore of a settled `SQLite` backup into a disposable target
/// directory without mutating the settled source file, verifying both the
/// backup integrity report and the presence of the synthetic `SQLite` event.
fn verify_backup_restore_event(
    settled_path: &Path,
    expected_sha256: &str,
    expected_size: u64,
    restore_dir: &Path,
    query: &str,
    expected_event_nonce: &str,
) -> Result<Value> {
    if !valid_readonly_sqlite_query(query) || !opaque_nonzero_hex(expected_event_nonce, 32) {
        return Err(Failure::BackupRestoreMismatch("restore_query_invalid"));
    }
    let verify_source = || {
        arx_guest::compose_backup::verify_portable_sqlite_file(settled_path, expected_size)
            .is_ok_and(|meta| meta.total_bytes == expected_size && meta.digest == expected_sha256)
    };
    if !verify_source() {
        return Err(Failure::BackupRestoreMismatch("settled_source_pin"));
    }
    let report = restore_sqlite_offline(
        settled_path,
        restore_dir,
        "restored.sqlite3",
        expected_sha256,
        expected_size,
    )
    .map_err(|_| Failure::BackupRestoreMismatch("restore_offline_failed"))?;
    if report.size_bytes != expected_size || report.digest != expected_sha256 {
        return Err(Failure::BackupRestoreMismatch("restore_report_mismatch"));
    }
    let open_error = || Failure::BackupRestoreMismatch("restored_db_open");
    let path = &report.path;
    #[cfg(unix)]
    let path = {
        // SQLite's Unix VFS also rejects symlink ancestors under NOFOLLOW.
        // Resolve OS temp-root aliases while leaving the database leaf unfollowed.
        let parent = path.parent().ok_or_else(open_error)?;
        let leaf = path.file_name().ok_or_else(open_error)?;
        if !fs::symlink_metadata(parent)
            .map_err(|_| open_error())?
            .is_dir()
        {
            return Err(open_error());
        }
        fs::canonicalize(parent)
            .map_err(|_| open_error())?
            .join(leaf)
    };
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| open_error())?;
    let mut stmt = db
        .prepare(query)
        .map_err(|_| Failure::BackupRestoreMismatch("restored_query_prepare"))?;
    let mut rows = stmt
        .query([])
        .map_err(|_| Failure::BackupRestoreMismatch("restored_query_exec"))?;
    let mut found = false;
    let mut scanned = 0usize;
    while let Some(row) = rows
        .next()
        .map_err(|_| Failure::BackupRestoreMismatch("restored_query_row"))?
    {
        scanned += 1;
        if scanned > 10_000 {
            return Err(Failure::BackupRestoreMismatch("restored_query_bound"));
        }
        if let Ok(value) = row.get::<_, String>(0)
            && value.contains(expected_event_nonce)
        {
            found = true;
            break;
        }
    }
    drop(rows);
    drop(stmt);
    drop(db);
    if !found {
        return Err(Failure::BackupRestoreMismatch("restored_event_missing"));
    }

    if !verify_source() {
        return Err(Failure::BackupRestoreMismatch("settled_source_mutated"));
    }
    Ok(json!({
        "restored_size_bytes": report.size_bytes,
        "restored_sha256": report.digest,
        "quick_check_ok": true,
        "event_found": true,
        "settled_source_unchanged": true,
    }))
}

fn verify_public_witness(request: &Value, response: &Value) -> Result<()> {
    check(
        request["version"] == 1
            && response["version"] == 1
            && opaque(&request["challenge"], 32).is_some()
            && response["challenge"] == request["challenge"]
            && response["phase"] == request["phase"],
        "public_witness_binding",
    )?;
    let reference = &request["reference"];
    if request["phase"] == "cleanup" {
        return check(
            response["connector_stopped"] == true
                && response["owned_dns_absent"] == 2
                && response["names_no_longer_serve"] == 2,
            "public_cleanup_witness",
        );
    }
    let body_hashes = response["marker_body_sha256"]
        .as_array()
        .ok_or(Failure::Check("public_markers"))?;
    check(
        matches!(request["phase"].as_str(), Some("first" | "republished"))
            && response["matching_markers"] == 2
            && body_hashes.len() == 2
            && body_hashes.iter().all(|v| opaque(v, 64).is_some())
            && body_hashes[0] != body_hashes[1],
        "public_markers",
    )?;
    let start = reference["start"]
        .as_u64()
        .ok_or(Failure::Check("public_range"))?;
    let end = reference["end"]
        .as_u64()
        .ok_or(Failure::Check("public_range"))?;
    let total = reference["total"]
        .as_u64()
        .ok_or(Failure::Check("public_range"))?;
    check(
        start <= end
            && end < total
            && response["full_status"] == 200
            && response["full_sha256"] == reference["full_sha256"]
            && response["partial_status"] == 206
            && response["partial_sha256"] == reference["range_sha256"]
            && response["content_range"] == format!("bytes {start}-{end}/{total}")
            && response["content_length"] == end - start + 1
            && response["accept_ranges"] == "bytes"
            && response["unsatisfiable_status"] == 416
            && response["unsatisfiable_range"] == format!("bytes */{total}"),
        "public_range",
    )
}

/// Save a strictly allowlisted projection, never hostnames, script bodies,
/// raw paths, credentials, IPs, or arbitrary MCP text.
fn operation_evidence(response: &Value) -> Value {
    let mut out = json!({});
    if let Some(sha) = opaque(&response["sha256"], 64) {
        out["sha256"] = json!(sha);
    }
    for key in ["exit_code", "revision", "size_bytes"] {
        if let Some(number) = response[key].as_u64() {
            out[key] = json!(number);
        }
    }
    for (key, values) in [
        (
            "action",
            &[
                "template_build",
                "static_create",
                "start",
                "stop",
                "run_script",
                "publish",
                "unpublish",
                "compose_deploy",
                "compose_start",
                "compose_stop",
                "compose_down",
                "compose_backup",
            ][..],
        ),
        (
            "state",
            &[
                "pending",
                "succeeded",
                "failed",
                "interrupted",
                "unresolved",
            ][..],
        ),
        ("cleanup", &["confirmed", "cleanup_unconfirmed"][..]),
        (
            "script_status",
            &[
                "exited",
                "unavailable",
                "timed_out",
                "launch_failed",
                "terminated",
            ][..],
        ),
    ] {
        if let Some(value) = values.iter().find(|value| response[key] == **value) {
            out[key] = json!(value);
        }
    }
    if let Some(code) = reason(&response["reason"]) {
        out["reason"] = json!(code);
    }
    out
}

fn publish_status_evidence(response: &Value) -> Value {
    let mut out = json!({});
    for phase in [
        "unpublished",
        "publishing",
        "published",
        "revoking",
        "cleanup_pending",
    ] {
        if response["phase"] == phase {
            out["phase"] = json!(phase);
        }
    }
    if let Some(count) = response["host_count"].as_u64() {
        out["host_count"] = json!(count);
    }
    if let Some(code) = reason(&response["reason"]) {
        out["reason"] = json!(code);
    }
    out
}

fn compose_status_evidence(response: &Value) -> Value {
    let mut out = json!({});
    for desired in ["none", "started", "stopped", "down"] {
        if response["desired"] == desired {
            out["desired"] = json!(desired);
        }
    }
    if let Some(rev) = response["revision"].as_u64() {
        out["revision"] = json!(rev);
    }
    if let Some(current) = response["current_boot"].as_bool() {
        out["current_boot"] = json!(current);
    }
    out["recovery_required"] = json!(!response["recovery"].is_null());
    out
}

fn assert_evidence_sanitized(evidence: &Value, forbidden_literals: &[&str]) -> Result<()> {
    let rendered =
        serde_json::to_string(evidence).map_err(|_| Failure::Check("evidence_serialize"))?;
    for literal in forbidden_literals {
        if !literal.is_empty() && rendered.contains(literal) {
            return Err(Failure::Check("evidence_sanitization_leak"));
        }
    }
    Ok(())
}

async fn poll<T, F: std::future::Future<Output = Result<Option<T>>>>(
    name: &'static str,
    budget: Duration,
    interval: Duration,
    mut query: impl FnMut() -> F,
) -> Result<T> {
    let deadline = Instant::now() + budget;
    timeout_at(deadline, async {
        loop {
            if let Some(result) = query().await? {
                return Ok(result);
            }
            sleep(interval).await;
        }
    })
    .await
    .map_err(|_| Failure::Timeout(name))?
}

fn sample_plan_json() -> Value {
    json!({
        "daemon": "D:/acceptance/bin/arxd.exe",
        "daemon_sha256": "11".repeat(32),
        "origin_ca_path": "D:/acceptance/private/origin-ca.der",
        "daemon_config": "D:/acceptance/private/daemon.json",
        "client_config": "D:/acceptance/private/client.json",
        "store": {
            "volume_guid": r"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\",
            "volume_serial": "0123456789abcdef",
            "directory_file_id": "22".repeat(16)
        },
        "secret_root": {
            "volume_guid": r"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\",
            "volume_serial": "0123456789abcdef",
            "directory_file_id": "23".repeat(16)
        },
        "qualification_sha256": "33".repeat(32),
        "m4_qualification_sha256": "34".repeat(32),
        "evidence_dir": "D:/acceptance/evidence",
        "backup_root": "D:/acceptance/backups",
        "restore_dir": "D:/acceptance/restore",
        "network_receipt": "D:/acceptance/private/network.json",
        "network_receipt_sha256": "73".repeat(32),
        "idle_delay_s": 0,
        "static_vm": {
            "vm_id": "71".repeat(16),
            "generation": "72".repeat(16),
            "name": "calm-life-static",
            "recipe_id": "44".repeat(16),
            "recipe_sha256": "55".repeat(32)
        },
        "public_egress": {
            "manifest": EGRESS_MANIFEST,
            "qemu_sha256": "66".repeat(32),
            "receipt_sha256": "77".repeat(32),
            "policy_path": "D:/acceptance/private/egress-policy.txt",
            "policy_sha256": "88".repeat(32),
            "public_tcp_target": "1.1.1.1:443",
            "public_dns_target": "1.1.1.1:53",
            "denied_targets": [
                "10.0.2.2:443",
                "10.0.2.3:53",
                "169.254.169.254:80",
                "100.64.0.1:443",
                "192.168.1.1:443", "192.168.1.50:443",
                "203.0.114.10:443", "203.0.114.20:443"
            ]
        },
        "compose": {
            "primary": {
                "project_id": "calm-life",
                "release_id": "aa".repeat(16),
                "hostname": "calm.example.invalid",
                "marker_path": "/health",
                "expected_marker": "calm-life-ok",
                "media_path": "/media/intro.mp4",
                "range_start": 4,
                "range_end": 15,
                "event_post_path": "/api/events",
                "event_query_path": "/api/admin/events",
                "admin_auth_path": "/api/admin/events",
                "admin_password_file": "D:/acceptance/private/bearer",
                "sqlite_table_query": "SELECT payload FROM events ORDER BY id DESC LIMIT 64"
            },
            "secondary": {
                "project_id": "synthetic-two",
                "release_id": "bb".repeat(16),
                "hostname": "second.example.invalid",
                "marker_path": "/health",
                "expected_marker": "synthetic-second-ok"
            }
        }
    })
}

#[test]
fn offline_backup_restore_verifies_wal_event_survival_and_preserves_settled_copy() {
    use arx_guest::compose_backup::backup_sqlite_online;

    let temp = tempfile::tempdir().unwrap();
    let live = temp.path().join("live");
    fs::create_dir(&live).unwrap();
    let live_db = live.join("calm-life.sqlite3");
    let backups = temp.path().join("backups");
    fs::create_dir(&backups).unwrap();
    let settled = backups.join("settled.sqlite3");
    let restore_root = temp.path().join("restore-root");
    fs::create_dir(&restore_root).unwrap();
    #[cfg(unix)]
    let restore_root = {
        // Model a symlink ancestor such as macOS /var even when TMPDIR is canonical.
        let alias = temp.path().join("restore-alias");
        std::os::unix::fs::symlink(&restore_root, &alias).unwrap();
        alias
    };
    let restore_dir = restore_root.join("restore");
    fs::create_dir(&restore_dir).unwrap();

    let nonce = "a5".repeat(16);
    {
        let conn = Connection::open(&live_db).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE events (id INTEGER PRIMARY KEY, payload TEXT NOT NULL);",
        )
        .unwrap();
        conn.execute("INSERT INTO events(payload) VALUES (?1)", [&nonce])
            .unwrap();
        // Backup while WAL is active (simulating a live Calm Life SQLite DB).
        backup_sqlite_online(
            &live,
            "calm-life.sqlite3",
            &settled,
            1024 * 1024,
            std::time::Instant::now() + Duration::from_secs(30),
        )
        .unwrap();
    }

    let settled_bytes = fs::read(&settled).unwrap();
    let settled_sha = hex::encode(Sha256::digest(&settled_bytes));
    let query = "SELECT payload FROM events ORDER BY id DESC LIMIT 64";

    let evidence = verify_backup_restore_event(
        &settled,
        &settled_sha,
        settled_bytes.len() as u64,
        &restore_dir,
        query,
        &nonce,
    )
    .unwrap();
    assert_eq!(evidence["event_found"], true);
    assert_eq!(evidence["settled_source_unchanged"], true);

    // Missing event nonce fails closed.
    let restore_dir_2 = temp.path().join("restore-missing");
    fs::create_dir(&restore_dir_2).unwrap();
    assert_eq!(
        verify_backup_restore_event(
            &settled,
            &settled_sha,
            settled_bytes.len() as u64,
            &restore_dir_2,
            query,
            &"f0".repeat(16),
        ),
        Err(Failure::BackupRestoreMismatch("restored_event_missing"))
    );

    // Digest mismatch fails closed before restore.
    let restore_dir_3 = temp.path().join("restore-bad-sha");
    fs::create_dir(&restore_dir_3).unwrap();
    assert_eq!(
        verify_backup_restore_event(
            &settled,
            &"00".repeat(32),
            settled_bytes.len() as u64,
            &restore_dir_3,
            query,
            &nonce,
        ),
        Err(Failure::BackupRestoreMismatch("settled_source_pin"))
    );
}

#[tokio::test(start_paused = true)]
async fn polling_deadline_bounds_pending_results_and_stuck_calls() {
    let budget = Duration::from_millis(250);
    let started = Instant::now();
    let mut attempts = 0;
    let pending = poll::<(), _>(
        "compose_terminal",
        budget,
        Duration::from_millis(100),
        || {
            attempts += 1;
            std::future::ready(Ok(None))
        },
    )
    .await;
    assert_eq!(pending, Err(Failure::Timeout("compose_terminal")));
    assert_eq!(attempts, 3);
    assert!(started.elapsed() >= budget);
    let stalled = poll::<(), _>("compose_terminal", budget, budget, std::future::pending).await;
    assert_eq!(stalled, Err(Failure::Timeout("compose_terminal")));
}
