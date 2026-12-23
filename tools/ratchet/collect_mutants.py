"""Run a scoped cargo-mutants sweep and summarize its outcomes for the scoreboard."""

import argparse
from decimal import ROUND_HALF_EVEN, Decimal
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
CARGO_MUTANTS_VERSION = "27.1.0"
SUMMARY_SCHEMA = 1
MAX_OUTCOMES_BYTES = 32 * 1024 * 1024
MAX_SUMMARY_BYTES = 1024 * 1024
MAX_SHARDS = 32
WINDOWS = "x86_64-pc-windows-msvc"
LINUX = "x86_64-unknown-linux-gnu"
BACKUP = "crates/arxd/src/vm/compose_backup.rs"
OWNER = "crates/arxd/src/vm/compose_backup_owner.rs"
CHECKED_CLOCK = "crates/arxd/src/cluster/consensus/checked_clock.rs"
BACKUP_PINS = {
    BACKUP: "88eacb49f285ddd741f0f9e5878c737f3e397a1e8b16d0250caeac0c26cd617a",
    OWNER: "e641fd1508efb31cd2e8d53707e2341c178885044bc903d8c4b0f188cbbd70c5",
}
VAULT_FILES = "crates/arxd/src/vault/files.rs"
DASHBOARD_TERMINAL = "crates/arxd/src/dashboard/streams/terminal.rs"
CPU_HISTORY = "crates/arxd/src/dashboard/cpu_history.rs"
DASHBOARD_READ = "crates/arxd/src/dashboard/read.rs"
DASHBOARD_ASSETS = "crates/arxd/src/dashboard/assets.rs"
PEER_RPC_WIRE = "crates/arxd/src/cluster/consensus/peer_rpc_wire.rs"
HIERARCHY_PARSE = "crates/arxd/src/exec/hierarchy/parse.rs"
CLUSTER_STARTUP_PLAN = "crates/arxd/src/cluster/startup_plan.rs"
VM_CONSOLE = "crates/arxd/src/vm/console.rs"
COMPOSE_LAYOUT = "crates/arx-guest/src/compose/layout.rs"
COMPOSE_CODEC = "crates/arx-guest/src/compose/codec.rs"
COMPOSE_RENDER = "crates/arx-guest/src/compose/render.rs"
COMPOSE_MANIFEST = "crates/arx-guest/src/compose/manifest.rs"
COMPOSE_WIRE = "crates/arx-guest/src/compose/wire.rs"
COMPOSE_ENGINE = "crates/arx-guest/src/compose/engine.rs"
COMPOSE_SECRETS = "crates/arx-guest/src/compose/service/secrets.rs"
COMPOSE_BACKUP = "crates/arx-guest/src/compose_backup.rs"
COMPOSE_ROUTING = "crates/arx-guest/src/compose.rs"
GUEST_PROTOCOL = "crates/arx-guest/src/protocol.rs"
GUEST_SESSION = "crates/arx-guest/src/session.rs"
GUEST_STATIC_ORIGIN = "crates/arx-guest/src/static_origin.rs"
GUEST_FIXTURE_PROBE = "crates/arx-guest/src/fixture_probe.rs"
GUEST_DOCKER_TRIAL = "crates/arx-guest/src/docker_trial.rs"
VM_QEMU_ARGS = "crates/arxd/src/vm/qemu_args.rs"
VAULT_FILES_PIN = {
    VAULT_FILES: "53b3fc543559504cfb21682b83f7add78b1b452ddfb66bc7aff15e69fe2f9052",
}


def mutation_labels(path, functions, lines=None):
    """Select full cargo-mutants labels, including expression and function-body replacements."""
    location = "[0-9]+" if lines is None else "(?:" + "|".join(map(str, lines)) + ")"
    names = "|".join(re.escape(name) for name in functions.split("|"))
    return rf"^{re.escape(path)}:{location}:[0-9]+: (?:replace |.* in )(?:{names})(?: -> .*| with .*|$)"


def backup_scope(platform, shards):
    # Measure shared functions on Windows and host-specific implementations on
    # their respective hosts. The file pins bind these ranges to the reviewed cfgs.
    if platform == WINDOWS:
        filters = [
            mutation_labels(BACKUP, "ManagedBackupDir::open|ManagedBackupDir::staging_path|"
                            "ManagedBackupDir::settled_path|staging_leaf_path|settled_leaf_path|"
                            "ensure_disjoint_roots|private_subdir|check_no_reparse|remove_attributed_file|"
                            "BackupNamespace::open|BackupHost::set_custody|BackupHost::reconcile_partials|"
                            "<impl BackupCustody for ManagedBackupDir>::begin_staging|"
                            "<impl BackupCustody for ManagedBackupDir>::namespace_id|"
                            "<impl BackupCustody for ManagedBackupDir>::cleanup_partial_staging|"
                            "<impl BackupHold for LocalBackupHold>::finish_committed|"
                            "<impl StagingWriter for LocalStagingWriter>::finish_and_publish|verify_held_staging|"
                            "<impl StagingWriter for LocalStagingWriter>::abort_and_cleanup"),
            mutation_labels(BACKUP, "directory_handle", (571, 581, 582)),
            mutation_labels(BACKUP, "is_reparse", range(983, 996)),
            mutation_labels(BACKUP, "BackupNamespace::link", range(623, 626)),
            mutation_labels(BACKUP, "open_exclusive_private|open_readonly_no_reparse", range(1017, 1073)),
            mutation_labels(BACKUP, "remove_verified", range(1080, 1106)),
            mutation_labels(BACKUP, "file_identity", range(1219, 1228)),
            mutation_labels(OWNER, "OwnerRetirementProof::backup_id|parse|backup_retire_cli|"
                            "require_authority|confirm|retire|now_ms"),
            mutation_labels(OWNER, "run", (91,)),
            mutation_labels(OWNER, "pinned_leaf|open_leaf|absent", (*range(250, 277), *range(285, 288),
                                                                    *range(312, 319))),
        ]
    else:
        filters = [
            mutation_labels(BACKUP, "directory_handle", (587,)),
            mutation_labels(BACKUP, "BackupNamespace::link|leaf_name", range(599, 621)),
            mutation_labels(BACKUP, "open_exclusive_private", range(1002, 1016)),
            mutation_labels(BACKUP, "remove_verified", range(1108, 1193)),
            mutation_labels(BACKUP, "file_identity", range(1199, 1214)),
            mutation_labels(OWNER, "pinned_leaf|open_leaf|open_at|absent|absent::missing",
                            (*range(278, 284), *range(290, 311), *range(321, 356))),
        ]
    # Exercise the ledger namespace decision, enrolled metadata byte cap,
    # and final capacity gate independently on both hosts.
    filters.extend([
        mutation_labels(BACKUP, "BackupHost::drive", (1429, 1471)),
        mutation_labels(BACKUP, "BackupIntent::rejects_extent", (177,)),
    ])
    return {
        "package": "arxd", "files": [BACKUP, OWNER], "tests": [],
        "lib_tests": "vm::compose_backup::", "shards": shards, "platform": platform,
        "source_pins": BACKUP_PINS, "include_re": "|".join(filters),
        "covers": "Compose backup custody: owner authority, namespace binding, "
                  "byte cap and capacity before staging, and attributable deletion",
    }


# A scope is a fixed set of mutated files and the tests that judge them:
# integration test targets (`tests`), or, for code only the package's own unit
# tests reach, one library test filter (`lib_tests`, with `tests` empty).
# Changing a scope changes what its score means, so the reader rejects
# summaries whose recorded scope differs from the definition here.
SCOPES = {
    "vm-policy": {
        "package": "arxd",
        "files": ["crates/arxd/src/vm/policy.rs"],
        "tests": ["vm_policy"],
        "covers": "VM host resource fence: owner idle, CPU and RAM reserve, "
                  "disk cap, free-space floor and lease bounds",
        "shards": 6,
    },
    "public-egress": {
        "package": "arxd",
        "files": ["crates/arxd/src/vm/public_egress.rs"],
        "tests": ["vm_public_egress", "vm_public_egress_policy"],
        # Mutants on these lines sit in items compiled only for another
        # platform than the sweep's x86_64 Windows target, so they would
        # build unchanged and count as missed. cargo-mutants names repeat
        # across platform variants of one function, so the exclusion is by
        # line. Each item pins the reviewed bytes from its cfg attribute
        # through its closing brace, and `file_sha256` pins the whole file.
        # `check_inactive` refuses a sweep when a pinned item or any other
        # byte of the file moves (README: re-pinning exclusions).
        "file_sha256": "00ed13e390b8d9eb784aebdffa63cbfa77dd46f17af78a82fb93e55684b44a46",
        "inactive_items": [
            {"lines": [1474, 1478], "excludes": [1477],
             "sha256": "45733e58c6d2a957131548dd47c3e3c6c6575450ed6bd1cc0305ac09bd2a45a0"},
            {"lines": [1497, 1501], "excludes": [1500],
             "sha256": "6d4e0c8a920f6cc8e99e6504b588c3d2f89c1373d07146dc710f0b39a22437ef"},
            {"lines": [1530, 1541], "excludes": [1532, 1535],
             "sha256": "22222656cd427ad3144f5b47a8ec4434476d508cdd9b39313df68942bc956c65"},
            {"lines": [1618, 1621], "excludes": [1620],
             "sha256": "94d28bd4c8f0ce1d770d1a8a276e644993942c27929249600c30bae734271d42"},
            {"lines": [1623, 1632], "excludes": [1625],
             "sha256": "816a9a16306ef3d6e8b7d06bc8a1940015d5c684f9451c48b2a6770ebfaa22fb"},
            {"lines": [1650, 1662], "excludes": [1652],
             "sha256": "0e4415f6a5e75490fd4eba8e3ab67cb94780a13bb4f0bb4a08098b0de2d96d87"},
        ],
        "covers": "Static VM egress fence: policy grammar and fingerprint, frozen "
                  "deny tables, CIDR fencing, per-flow matcher, route and uplink "
                  "checks, per-VM mode binding, binary qualification, admission, "
                  "and Windows and shared policy and executable custody",
        "shards": 12,
    },
    "vm-paths": {
        "package": "arxd",
        "files": ["crates/arxd/src/vm/paths.rs"],
        "tests": ["vm_paths", "vm_runtime"],
        "covers": "VM path fence and artifact custody: drive-local path spelling, "
                  "reserved device names, root containment and overlap, artifact "
                  "role binding and writability, and size-and-SHA-256 pins",
        "shards": 6,
    },
    "windows-security": {
        "package": "arxd",
        "files": ["crates/arxd/src/security.rs"],
        # `private` and the DPAPI helpers are `pub(crate)` or reached only by
        # the crate's own unit tests, so the library tests of this module judge.
        "tests": [],
        "lib_tests": "security::tests::",
        # The two `cfg(unix)` items (the Unix `private` and `private_metadata`)
        # build unchanged on the x86_64 Windows sweep. Same pin discipline as
        # public-egress: per-item bytes plus the whole file.
        "file_sha256": "3aa1764687f10bc7e30575b233c612611a8acdedfcc88397637bf30912b7664d",
        "inactive_items": [
            {"lines": [4, 7], "excludes": [6],
             "sha256": "0d0e0a770281f009ac7a339c9915dc1b55208e7186b4a86c93f0894936961a4b"},
            {"lines": [9, 18], "excludes": [11, 14],
             "sha256": "ee387e4e8936fbca53bee37f46d3dd07f697a8aa9088a22e5d5a204a81fc53a3"},
        ],
        "covers": "Private-file and DPAPI fence: the Windows owner-only DACL check "
                  "(current user, SYSTEM and Administrators only, deny ACEs inert, "
                  "other ACE types refused) and DPAPI user-scope blob form and "
                  "bounded current-user unprotect",
        "shards": 6,
    },
    "cluster-join-receipt": {
        "package": "arxd",
        "files": ["crates/arxd/src/cluster/join_receipt.rs"],
        "tests": [],
        "lib_tests": "cluster::join_receipt::tests::",
        "covers": "Cluster identity receipt: bounded public record, founder or "
                  "joiner origin, trusted history and certificate binding",
        "shards": 10,
    },
    "static-compose-custody": {
        "package": "arxd",
        "files": ["crates/arxd/src/config/static_compose.rs"],
        "tests": [],
        "lib_tests": "config::compose_custody_tests::",
        "covers": "Static Compose custody: selection pins, enrolled roots, "
                  "held-directory disjointness, enrollment isolation and revalidation",
        "shards": 3,
    },
    # Keep the 9- and 7-mutant slices of the 105- and 73-mutant inventories.
    "compose-backup-custody": backup_scope(WINDOWS, 12),
    "compose-backup-custody-unix": backup_scope(LINUX, 11),
    "agent-delete-fence": {
        "package": "arxd",
        "files": ["crates/arxd/src/mcp/vm/forwarded.rs"],
        "tests": [],
        "lib_tests": "service::owner_worker::vm::tests::",
        "covers": "Owner-worker VM forwarding fence: admitted tool names and schemas, "
                  "static VM and backup delete refusal, and dispatch reply framing",
        "shards": 2,
    },
    "foreground-mcp-delete-fence": {
        "package": "arxd",
        "files": ["crates/arxd/src/mcp/vm/delete_fence.rs"],
        "tests": [],
        "lib_tests": "mcp::vm::tests::",
        "covers": "Foreground MCP dispatch classification of owner-only static VM "
                  "and backup tool names and their typed refusals",
        "shards": 1,
    },
    "snapshot-admission-fence": {
        "package": "arxd",
        "files": ["crates/arxd/src/vm/controller/snapshots.rs"],
        "tests": [],
        "lib_tests": "vm::controller::",
        "covers": "Snapshot admission and delete fence: owned Compose backup refusal, "
                  "static publication quiesce, custody-uncertain shutdown, active/offline "
                  "checks, disk reservation, TEST-only native authority, and worker invariants",
        "shards": 4,
    },
    "vault-mcp-fence": {
        "package": "arxd",
        "files": ["crates/arxd/src/vault/mcp.rs"],
        "tests": [],
        "lib_tests": "vault::",
        "covers": "Vault MCP tool schemas and argument fence: closed object schemas, "
                  "ID/cursor/name/script bounds, activity-audit schema extension, "
                  "tool dispatch routing, explicit null and unknown-field rejection, "
                  "and structured reply framing",
        "shards": 3,
    },
    "vault-cursor-fence": {
        "package": "arxd",
        "files": ["crates/arxd/src/vault/read.rs"],
        "tests": [],
        "lib_tests": "vault::",
        "covers": "Vault pagination and cursor fence: bounded page limits (1..=20, "
                  "default 20), owner-scoped script/version/audit queries, version "
                  "and audit row projection, and HMAC-authenticated domain-separated "
                  "owner-bound constant-time pagination cursors",
        "shards": 3,
    },
    "vault-files-fence": {
        "package": "arxd",
        "files": [VAULT_FILES],
        "tests": [],
        "lib_tests": "vault::",
        "platform": WINDOWS,
        "source_pins": VAULT_FILES_PIN,
        # Exclude cfg(unix) blocks inside options (line 83), identity (line 100),
        # and sqlite_identity (lines 203-204) on the Windows sweep; the file pin
        # refuses any source edit until these ranges are re-reviewed.
        "include_re": "|".join([
            mutation_labels(
                VAULT_FILES,
                "open|open_bound|open_sqlite|check_file|verify_path|windows_identity",
            ),
            mutation_labels(VAULT_FILES, "options", (76, 92)),
            mutation_labels(VAULT_FILES, "identity", (111,)),
            mutation_labels(VAULT_FILES, "sqlite_identity", (145,)),
        ]),
        "covers": "Vault file custody fence: private state directory and lock binding, "
                  "sidecar refusal (-wal/-shm), nofollow/reparse-safe opens, single-link "
                  "Windows file identity, and SQLite main-database handle qualification",
        "shards": 3,
    },
    "service-owner-profile-fence": {
        "package": "arxd",
        "files": ["crates/arxd/src/service/config_owner_linux.rs"],
        "tests": [],
        "lib_tests": "service::config::",
        "covers": "Service owner-profile identity fence: Windows local/domain and "
                  "Entra ID owner SID validation, form-only owner VM-config path "
                  "checks, Linux owner UID and primary GID rules, static owner "
                  "profile checks, and Linux owner configure request validation",
        "shards": 4,
    },
    "dashboard-session-fence": {
        "package": "arxd",
        "files": ["crates/arxd/src/dashboard/session.rs"],
        "tests": [],
        "lib_tests": "dashboard::session::",
        "covers": "Dashboard session fence: cookie validation and SHA-256 keying, "
                  "idle and absolute expiry, per-client and global exponential login "
                  "backoff, MAX_CLIENTS and MAX_SESSIONS bounds and rotation, "
                  "single-slot hash concurrency fence, constant-time CSRF "
                  "verification, renewal, and revocation",
        "shards": 4,
    },
    "cluster-checked-clock": {
        "package": "arxd",
        "files": [CHECKED_CLOCK],
        "tests": [],
        "lib_tests": "cluster::consensus::checked_clock::tests::",
        "include_re": mutation_labels(
            CHECKED_CLOCK, "millis|observation|validate|<impl CheckedClock for HostClock>::sample_ms",
        ),
        "covers": "Checked clock duration conversion, wall and bracket bounds, and sampling entry point",
        "shards": 3,
        "platform": WINDOWS,
    },
    "cluster-enrollment-code-fence": {
        "package": "arxd",
        "files": ["crates/arxd/src/cluster/enrollment/code.rs"],
        "tests": [],
        "lib_tests": "cluster::enrollment::",
        "covers": "Cluster enrollment join-code fence: join-code generation and RNG "
                  "failure handling, domain-separated SHA-256 RedeemProof and "
                  "CodeVerifier derivation, redacting Debug impls on "
                  "JoinSecret/RedeemProof/JoinCode, bounded arxj2- transfer encoding "
                  "and parsing, ASCII whitespace trimming, 264-hex-digit check, and "
                  "domain-separated 4-byte SHA-256 checksum verification",
        "shards": 3,
    },
    "cluster-enrollment-transfer-fence": {
        "package": "arxd",
        "files": ["crates/arxd/src/cluster/enrollment/transfer.rs"],
        "tests": [],
        "lib_tests": "cluster::enrollment::transfer::",
        "covers": "Cluster enrollment transfer fence: bounded one-paste arxje1- "
                  "envelope framing, lowercase-hex and domain-separated SHA-256 "
                  "checksum verification, MAX_PASTE and MAX_ROOT bounds, canonical "
                  "inner JoinCode round-trip check, CA root fingerprint binding, "
                  "endpoint address/port/scope/flowinfo/special-IP rejection, "
                  "IPv4/IPv6 LocalRoute CIDR and longest-prefix-match route "
                  "fencing, and redacting Debug on OwnerPaste",
        "shards": 5,
    },
    "cluster-enrollment-registry-fence": {
        "package": "arxd",
        "files": ["crates/arxd/src/cluster/enrollment/registry.rs"],
        "tests": [],
        "lib_tests": "cluster::enrollment::",
        "covers": "Cluster enrollment registry fence: FoundMembers wire-limit cap "
                  "(MAX_FOUND_WIRE = 64), PeerRefusal display, authorize_peer and "
                  "bound_key cluster/member/key-binding refusal checks, found "
                  "founder-count (1..=MAX_MEMBERS), strict ascending node IDs, "
                  "next_node_id bound, duplicate-key rejection, idempotent replay "
                  "vs AlreadyFounded, and remove UnknownNode/replay/LastMember "
                  "refusals",
        "shards": 3,
    },
    "cluster-enrollment-anchor-fence": {
        "package": "arxd",
        "files": ["crates/arxd/src/cluster/enrollment/anchor.rs"],
        "tests": [],
        "lib_tests": "cluster::enrollment::anchor::",
        "covers": "Cluster enrollment anchor fence: AnchorQueryRefused uniform "
                  "refusal display, EnrollmentState::pending_voters founded/"
                  "cluster/time-skew/expiry/unspent checks, canonical "
                  "BoundVoters::observe/decode/encode/contains membership and "
                  "duplicate-key checks, and domain-separated SHA-256 "
                  "JoinAnchor derivation",
        "shards": 3,
    },
    "cluster-enrollment-codec-fence": {
        "package": "arxd",
        "files": ["crates/arxd/src/cluster/enrollment/codec.rs"],
        "tests": [],
        "lib_tests": "cluster::enrollment::",
        "covers": "Cluster enrollment state and command codec fence: Reader bounds "
                  "and flag checks, EnrollmentState encode/decode invariants "
                  "(MAX_TIME_MS, MAX_RECORDS, encoded byte bound, strict ascending "
                  "code IDs and member node IDs, unique actor/request and consumed "
                  "nodes, expiry/tombstone/skew/pending windows, MAX_PENDING, "
                  "MAX_MEMBERS, founded/members/records/key consistency), "
                  "encode_command/decode_command tags and MAX_FOUND_WIRE bound, "
                  "and validate_origins log-position checks",
        "shards": 8,
    },
    "cluster-pki-verify-fence": {
        "package": "arxd",
        "files": ["crates/arxd/src/cluster/pki/verify.rs"],
        "tests": [],
        "lib_tests": "cluster::pki::",
        "covers": "Cluster PKI peer verification fence: VerifyRefusal formatting and "
                  "error mapping, peer_identity size/trailing-byte/single-URI-SAN/"
                  "SPKI checks, PeerVerifier bounds/cluster/registry/target-node "
                  "authorization, TLS 1.3-only server and mandatory client cert "
                  "verification with TLS 1.2 refusal and resumption disabled, "
                  "AuthenticatedPeer handshake/protocol/single-cert extraction, "
                  "and check_sender node matching",
        "shards": 4,
    },
    "cluster-pki-ca-fence": {
        "package": "arxd",
        "files": ["crates/arxd/src/cluster/pki/ca.rs"],
        "tests": [],
        "lib_tests": "cluster::pki::",
        "covers": "Cluster PKI CA fence: ClusterCa::generate clock/validity/P-256 CA "
                  "creation, ClusterCa::load DER bounds/root-fingerprint/X.509 "
                  "self-issued/BasicConstraints/KeyUsage/algorithm/SAN/self-signature/"
                  "key-SPKI/expiry checks, spki_digest, fingerprint/cert_der, "
                  "leaf_validity/leaf_fits window bounds, and sign_leaf ticket-CSR "
                  "binding, serial formatting, leaf extensions, and MAX_CSR cap",
        "shards": 6,
    },
    "cluster-peer-wire": {
        "package": "arxd",
        "files": ["crates/arxd/src/cluster/consensus/peer_wire.rs"],
        "tests": [],
        "lib_tests": "cluster::consensus::peer_wire::tests::",
        "covers": "AppendEntries request and reply wire format: headers, routes, "
                  "log IDs, votes, entry payloads, and size and count limits",
        "shards": 4,
        "platform": WINDOWS,
    },
    "cluster-peer-rpc-framing": {
        "package": "arxd",
        "files": [PEER_RPC_WIRE],
        "tests": [],
        "lib_tests": "cluster::consensus::peer_rpc_wire::tests::",
        "include_re": mutation_labels(PEER_RPC_WIRE, "Kind::limit|Kind::reply|inspect_header|frame|body"),
        "covers": "ARXP/v2 RPC framing: kind caps and request-to-reply mapping, "
                  "version and route validation, and exact frame length",
        "shards": 4,
        "platform": WINDOWS,
    },
    "cluster-membership-fence": {
        "package": "arxd",
        "files": ["crates/arxd/src/cluster/membership.rs"],
        "tests": [],
        "lib_tests": "cluster::membership::",
        "covers": "Cluster membership-v1 fence: valid_address length (1..=200) and "
                  "ASCII character-set checks, Membership::new config/node/voter "
                  "count (1..=2 configs, 1..=16 nodes/voters), nonzero ID, and "
                  "node-table coverage checks, configs/nodes/into_parts accessors, "
                  "canonical encode with 4096-byte cap, and strict ascending, "
                  "canonical round-trip decode with trailing-byte and Reader bounds",
        "shards": 4,
    },
    "cluster-pki-csr-fence": {
        "package": "arxd",
        "files": ["crates/arxd/src/cluster/pki/csr.rs"],
        "tests": [],
        "lib_tests": "cluster::pki::",
        "covers": "Cluster PKI CSR fence: CsrError formatting, ProvenCsr::parse "
                  "empty/MAX_CSR size bounds, DER and trailing-byte checks, "
                  "Ed25519 and ECDSA P-256/SHA-256 key/signature algorithm and "
                  "parameter allowlist, rcgen signature verification and error "
                  "mapping, SPKI byte-equality check, and KeyDigest derivation/"
                  "digest accessor",
        "shards": 2,
    },
    "cluster-startup-plan": {
        "package": "arxd",
        "files": [CLUSTER_STARTUP_PLAN],
        "tests": [],
        "lib_tests": "cluster::startup_plan::tests::",
        "include_re": mutation_labels(CLUSTER_STARTUP_PLAN, "endpoint|Plan::parse|Plan::validate"),
        "covers": "Cluster startup plan JSON size, listener endpoint validation, "
                  "and disjoint layout paths",
        "shards": 4,
        "platform": WINDOWS,
    },
    "dashboard-cpu-history": {
        "package": "arxd",
        "files": [CPU_HISTORY],
        "tests": [],
        "lib_tests": "dashboard::cpu_history::tests::",
        "include_re": mutation_labels(
            CPU_HISTORY,
            "Range::dimensions|Range::series|Minute::mean|<impl Default for MinuteHistory>::default|"
            "slot|MinuteHistory::record|MinuteHistory::minute_mean|MinuteHistory::bucket_mean",
        ),
        "covers": "Dashboard CPU history: UTC minute indexing, ring retention and gaps, "
                  "sample and bucket coverage, rounding, range dimensions and bucket boundaries",
        "shards": 4,
    },
    "dashboard-terminal-output": {
        "package": "arxd",
        "files": [DASHBOARD_TERMINAL],
        "tests": [],
        "lib_tests": "dashboard::streams::",
        "include_re": mutation_labels(DASHBOARD_TERMINAL, "output_frames"),
        "covers": "Terminal output projection: cleanup and identity gates, "
                  "UTF-8 frame boundaries, shared byte budget, and truncation reporting",
        "shards": 2,
    },
    "dashboard-cpu-display": {
        "package": "arxd",
        "files": [DASHBOARD_READ],
        "tests": [],
        "lib_tests": "dashboard::tests::cpu_display::",
        "include_re": mutation_labels(DASHBOARD_READ, "cpu_object|used_percent_value|text"),
        "covers": "CPU JSON projection: UTF-16 model limit, core clamp and optional usage",
        "shards": 2,
        "platform": LINUX,
    },
    "dashboard-disk-display": {
        "package": "arxd",
        "files": [DASHBOARD_READ],
        "tests": [],
        "lib_tests": "dashboard::tests::",
        "include_re": mutation_labels(DASHBOARD_READ, "disk_object"),
        "covers": "Dashboard disk JSON: saturating total and free byte sums, safe integer cap, and null capacity",
        "shards": 1,
        "platform": LINUX,
    },
    "dashboard-asset-mime": {
        "package": "arxd",
        "files": [DASHBOARD_ASSETS],
        "tests": [],
        "lib_tests": "dashboard::assets::tests::",
        "include_re": mutation_labels(DASHBOARD_ASSETS, "mime"),
        "covers": "Dashboard asset filename extension to content type mapping",
        "shards": 1,
        "platform": WINDOWS,
    },
    "compose-layout": {
        "package": "arx-guest",
        "files": [COMPOSE_LAYOUT],
        "tests": [],
        "lib_tests": "compose::layout::tests::",
        "include_re": mutation_labels(
            COMPOSE_LAYOUT, "compose_project|network_name|volume_name|loopback_port",
        ),
        "covers": "Deterministic Compose project, network and volume names and "
                  "fixed loopback port arithmetic",
        "shards": 2,
        "platform": LINUX,
    },
    "compose-base64-encoder": {
        "package": "arx-guest",
        "files": [COMPOSE_CODEC],
        "tests": [],
        "lib_tests": "compose::codec::tests::",
        "include_re": mutation_labels(COMPOSE_CODEC, "encode_base64"),
        "covers": "Standard padded RFC 4648 Base64 output from encode_base64",
        "shards": 2,
        "platform": LINUX,
    },
    "vm-console-png": {
        "package": "arxd",
        "files": [VM_CONSOLE],
        "tests": [],
        "lib_tests": "vm::console::tests::",
        "include_re": mutation_labels(VM_CONSOLE, "Frame::from_png"),
        "covers": "VM console PNG admission: frame size, signature, chunk bounds and CRC, "
                  "dimensions, and required chunk ordering",
        "shards": 4,
        "platform": WINDOWS,
    },
    "vm-qemu-distribution": {
        "package": "arxd",
        "files": ["crates/arxd/src/vm/qemu_distribution.rs"],
        "tests": [],
        "lib_tests": "vm::qemu_distribution::tests::",
        "covers": "QEMU distribution identity and enrollment: exact receipt and manifest pins, "
                  "bounded manifest rows, executable bindings, and held payload verification",
        "shards": 4,
        "platform": WINDOWS,
    },
    "vm-aggregate-backing-cap": {
        "package": "arxd",
        "files": ["crates/arxd/src/vm/qualification_record/backing_cap.rs"],
        "tests": [],
        "lib_tests": "vm::qualification_record::backing_cap::tests::",
        "covers": "Qualification aggregate disk backing: approved byte ceilings, checked "
                  "allocation totals, wire representation, and release contract binding",
        "shards": 4,
        "platform": WINDOWS,
    },
    "guest-protocol": {
        "package": "arx-guest",
        "files": [GUEST_PROTOCOL],
        "tests": [],
        "lib_tests": "protocol::tests::",
        # The EOF writer mutant would include appended tests in its inventory diff.
        "include_re": mutation_labels(
            GUEST_PROTOCOL,
            "read_frame|read_bounded_frame|read_payload|read_bounded_payload|Payload::json|"
            "read_retrying_interrupts|read_remaining|decode|peek_tag|write_frame|"
            "<impl Message for Request>::validate|<impl Message for Response>::validate|"
            "validate_hello|validate_id|deserialize_exit_code",
        ),
        "covers": "Guest frame bounds, transport and JSON decoding, handshake and field validation",
        "shards": 4,
        "platform": WINDOWS,
    },
    "exec-hierarchy-parse": {
        "package": "arxd",
        "files": [HIERARCHY_PARSE],
        "tests": [],
        "lib_tests": "exec::hierarchy::parse::tests::",
        "include_re": mutation_labels(HIERARCHY_PARSE, "events|classify_entry"),
        "covers": "ADR 0020 cgroup2 cleanup: population event grammar and bounds, "
                  "and child and control entry classification",
        "shards": 4,
        "platform": WINDOWS,
    },
    "vm-qemu-args": {
        "package": "arxd",
        "files": [VM_QEMU_ARGS],
        "tests": [],
        "lib_tests": "vm::qemu_args::tests::",
        # The final block_path mutant would include the test module in its inventory diff.
        "include_re": mutation_labels(
            VM_QEMU_ARGS,
            "info_args|SnapshotInfo<'a>::checked|create_args|held_executable|custodied_policy|bind|cd|block",
        ),
        "covers": "QEMU inspection and creation arguments, snapshot validation, "
                  "public-egress and installer artifact custody, and block and CD arguments",
        "shards": 4,
        "platform": WINDOWS,
    },
    "guest-compose-render": {
        "package": "arx-guest",
        "files": [COMPOSE_RENDER],
        "tests": [],
        "lib_tests": "compose::render::tests::",
        "include_re": mutation_labels(
            COMPOSE_RENDER,
            "render|render_service|render_service_env_and_ports|"
            "render_service_storage_and_labels|render_top_level_resources|line",
        ),
        "covers": "Canonical Compose YAML: service limits, loopback ports, "
                  "volume and secret bindings, and log policy",
        "shards": 4,
        "platform": WINDOWS,
    },
    "guest-session": {
        "package": "arx-guest",
        "files": [GUEST_SESSION],
        "tests": [],
        "lib_tests": "session::tests::",
        "include_re": mutation_labels(GUEST_SESSION, "serve|serve_with_compose|run_script"),
        # The generated body replacement fails to compile because Response lacks Default.
        "exclude_re": rf"^{re.escape(GUEST_SESSION)}:93:5: replace run_script -> Response with Default::default\(\)$",
        "covers": "Guest handshake, legacy and Compose mode switches, and script dispatch",
        "shards": 4,
        "platform": WINDOWS,
    },
    "guest-compose-manifest": {
        "package": "arx-guest",
        "files": [COMPOSE_MANIFEST],
        "tests": [],
        "lib_tests": "compose::manifest::tests::",
        "include_re": mutation_labels(COMPOSE_MANIFEST, "check_environment|is_env_name"),
        "covers": "Compose environment name and value rules, uniqueness, and byte limits",
        "shards": 4,
        "platform": WINDOWS,
    },
    "guest-compose-wire": {
        "package": "arx-guest",
        "files": [COMPOSE_WIRE],
        "tests": [],
        "lib_tests": "compose::wire::tests::",
        "include_re": mutation_labels(COMPOSE_WIRE, "set_once|RequestFields::has_remaining"),
        "covers": "Compose request frame decoding rejects duplicate and variant-inapplicable fields",
        "shards": 4,
        "platform": WINDOWS,
    },
    "guest-compose-engine": {
        "package": "arx-guest",
        "files": [COMPOSE_ENGINE],
        "tests": [],
        "lib_tests": "compose::engine::tests::",
        "include_re": mutation_labels(COMPOSE_ENGINE, "parse_json_objects|find_label|is_container_id|"
                                      "parse_network_inventory|parse_volume_inventory|to_service_views"),
        "covers": "Compose engine bounded Docker inventory parsing and owned, foreign and duplicate "
                  "network, volume and service classification",
        "shards": 4,
        "platform": WINDOWS,
    },
    "guest-compose-codec-decode": {
        "package": "arx-guest",
        "files": [COMPOSE_CODEC],
        "tests": [],
        "lib_tests": "compose::codec::tests::",
        "include_re": mutation_labels(
            COMPOSE_CODEC,
            "decode_base64|decode_secret|sextet|base64_len|is_lower_hex|is_base64_text|sha256_hex",
        ),
        "covers": "Canonical padded Base64 decoding, secret decoding, hex and Base64 text validation, and SHA-256 hex",
        "shards": 4,
        "platform": WINDOWS,
    },
    "guest-compose-secrets-pure": {
        "package": "arx-guest",
        "files": [COMPOSE_SECRETS],
        "tests": [],
        "lib_tests": "compose::service::secrets::tests::",
        "include_re": mutation_labels(COMPOSE_SECRETS, "build_binding_from_op|updated_committed_bindings_if_matching|"
                                      "resolve_release_manifest|reserve_secret_epoch|ensure_secret_binding_capacity"),
        "covers": "Compose secret binding construction, committed binding update, release manifest resolution, "
                  "epoch reservation and bounded binding reclamation",
        "shards": 4,
        "platform": WINDOWS,
    },
    "guest-compose-wire-validate": {
        "package": "arx-guest",
        "files": [COMPOSE_WIRE],
        "tests": [],
        "lib_tests": "compose::wire::tests::",
        "include_re": mutation_labels(
            COMPOSE_WIRE,
            "ComposeRequest::validate_hello|ComposeRequest::validate_routes|"
            "ComposeRequest::validate_secret_or_backup|validate_hello|validate_id|field|is_compose_tag",
        ),
        "covers": "Compose hello version, challenge, generation and capability pins, route install, secret "
                  "and backup request field bounds, nonzero IDs, and Compose tag classification",
        "shards": 4,
        "platform": WINDOWS,
    },
    "guest-compose-engine-ps-mounts": {
        "package": "arx-guest",
        "files": [COMPOSE_ENGINE],
        "tests": [],
        "lib_tests": "compose::engine::tests::",
        "include_re": mutation_labels(COMPOSE_ENGINE, "parse_ps_attributed|parse_container_mounts|parse_ps"),
        "covers": "Compose engine project container attribution with state, health and revision, and exact "
                  "container mount inspection",
        "shards": 4,
        "platform": WINDOWS,
    },
    "guest-compose-engine-invocations": {
        "package": "arx-guest",
        "files": [COMPOSE_ENGINE],
        "tests": [],
        "lib_tests": "compose::engine::invocation_tests::",
        "include_re": mutation_labels(
            COMPOSE_ENGINE,
            "global|compose_with_file|compose|image_inspect|image_pull|volume_list|volume_label|"
            "volume_mountpoint|volume_create|compose_up|compose_recreate_file|compose_recreate|"
            "compose_stop|compose_down|container_stop|container_rm|container_inspect_mounts|"
            "network_list|network_rm|compose_ps",
        ),
        "covers": "Compose engine fixed Docker argv, project and revision paths, ownership labels, "
                  "timeouts and capture flags for every invocation builder",
        "shards": 4,
        "platform": WINDOWS,
    },
    "guest-compose-wire-decode": {
        "package": "arx-guest",
        "files": [COMPOSE_WIRE],
        "tests": [],
        "lib_tests": "compose::wire::decode_tests::",
        "include_re": mutation_labels(
            COMPOSE_WIRE,
            "take_field|RequestFields::read_field|RequestFields::build_core_request|"
            "RequestFields::build_ops_request",
        ),
        "covers": "Compose request construction: exact per-variant field extraction, required-field names, "
                  "the optional private route flag, and unknown-tag refusal",
        "shards": 4,
        "platform": WINDOWS,
    },
    "guest-static-origin": {
        "package": "arx-guest",
        "files": [GUEST_STATIC_ORIGIN],
        "tests": [],
        "lib_tests": "static_origin::tests::",
        "include_re": mutation_labels(
            GUEST_STATIC_ORIGIN,
            "<impl Message for Request>::validate|<impl Message for Response>::validate|"
            "serve|server_name|health_body",
        ),
        "covers": "Static origin provisioning: generation and nonce validation, certificate bounds, "
                  "the single-frame activation handshake, and TLS name and health body hex",
        "shards": 4,
        "platform": WINDOWS,
    },
    "guest-fixture-probe": {
        "package": "arx-guest",
        "files": [GUEST_FIXTURE_PROBE],
        "tests": [],
        "lib_tests": "fixture_probe::tests::",
        "include_re": mutation_labels(
            GUEST_FIXTURE_PROBE,
            "Plan::valid|Binding::valid|Attempt::validate|Probe::drift|Probe::valid|"
            "<impl Message for Request>::validate|<impl Message for Reply>::validate|"
            "read_frame|write_frame|Probe::matches",
        ),
        "covers": "Open-minimal fixture probe plans, attempt bindings, verb operands, "
                  "frame bounds, and verb-to-result matching",
        "shards": 4,
        "platform": WINDOWS,
    },
    "guest-docker-trial": {
        "package": "arx-guest",
        "files": [GUEST_DOCKER_TRIAL],
        "tests": [],
        "lib_tests": "docker_trial::tests::",
        "include_re": mutation_labels(
            GUEST_DOCKER_TRIAL,
            "package_digest|BootMode::value|Challenge::validate|Challenge::origin_name|Challenge::origin_health|"
            "Challenge::compose_nonce|<impl Message for TrialRequest>::validate|"
            "<impl Message for TrialResponse>::validate|Health::ready|secret_mount_matches|serve|compose_hello|"
            "matches_compose_ack|compose_ack|capability_names",
        ),
        "covers": "Docker trial package digest, boot modes, challenge names, trial frame bounds, health "
                  "readiness, secret tmpfs mountinfo, the detached and endpoint exchange, and the Compose hello",
        "shards": 4,
        "platform": WINDOWS,
    },
    "guest-compose-backup-pure": {
        "package": "arx-guest",
        "files": [COMPOSE_BACKUP],
        "tests": [],
        "lib_tests": "compose_backup::pure_tests::",
        "include_re": mutation_labels(COMPOSE_BACKUP, "is_db_basename|is_volume_slot|chunk_count|"
                                      "expected_chunk_len|verify_real_dir|verify_regular_no_follow|"
                                      "verify_disjoint_dirs"),
        # Two equivalent mutants. In chunk_count, the size guard reduced to
        # `== 0 && > MAX` is never true, yet the trailing `(1..=MAX_BACKUP_CHUNKS)`
        # filter still returns None for 0 and every size above MAX_BACKUP_BYTES.
        # In is_db_basename, the in-place token swap makes the separator guard
        # `".." || ('/' && '\')`; ".." is still refused there, and the byte
        # allowlist that follows refuses any '/' or '\' on its own.
        "exclude_re": rf"^{re.escape(COMPOSE_BACKUP)}:(?:145:25: replace \|\| with && in chunk_count|"
                      r"98:50: replace \|\| with && in is_db_basename)$",
        "covers": "Guest SQLite backup database basename and volume slot names, 16 KiB chunk count and "
                  "length math, and real-directory, no-follow regular-file and disjoint-directory guards",
        "shards": 4,
        "platform": WINDOWS,
    },
    "guest-compose-routing-ingress": {
        "package": "arx-guest",
        "files": [COMPOSE_ROUTING],
        "tests": [],
        "lib_tests": "compose::routing::ingress_tests::",
        # Routing table construction, route validation and nginx rendering stay
        # for a sibling scope; the Host, header and range models are test-only.
        "include_re": mutation_labels(
            COMPOSE_ROUTING,
            "routing::is_exact_hostname|routing::in_zone|routing::share_enrolled_zone|"
            "routing::is_service_name|routing::apply_nginx_config",
        ),
        "covers": "Compose ingress hostname, zone and service name rules, and atomic nginx stage, "
                  "validate, activate, reload and rollback",
        "shards": 4,
        "platform": WINDOWS,
    },
}
# Reviewed attribute lines that compile an item out of the x86_64 Windows sweep.
INACTIVE_GATES = {
    "#[cfg(unix)]",
    "#[cfg(not(windows))]",
    '#[cfg(all(windows, not(target_arch = "x86_64")))]',
}
# cargo-mutants exit codes that still produce a complete measurement:
# all caught, some missed, some timed out. Baseline and usage failures do not.
MEASURED_EXITS = {0, 2, 3}
OUTCOME_COUNTS = {
    "CaughtMutant": "caught",
    "MissedMutant": "missed",
    "Timeout": "timeout",
    "Unviable": "unviable",
}
COUNTS = tuple(OUTCOME_COUNTS.values())
SHA = re.compile(r"[0-9a-f]{40}")
SHARD = re.compile(r"(0|[1-9][0-9]?)/([1-9][0-9]?)")
TARGET = re.compile(r"[0-9a-z_]+-[0-9a-z_]+-[0-9a-z_]+(-[0-9a-z_]+)?")
# cargo-mutants emits the full package version when it qualifies the name.
SEMVER_NUMBER = r"(?:0|[1-9][0-9]*)"
SEMVER_PRERELEASE_ID = rf"(?:{SEMVER_NUMBER}|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
SEMVER_BUILD_ID = r"[0-9A-Za-z-]+"
SEMVER = (rf"{SEMVER_NUMBER}(?:\.{SEMVER_NUMBER}){{2}}"
          rf"(?:-{SEMVER_PRERELEASE_ID}(?:\.{SEMVER_PRERELEASE_ID})*)?"
          rf"(?:\+{SEMVER_BUILD_ID}(?:\.{SEMVER_BUILD_ID})*)?")
PACKAGE_NAME = r"[0-9A-Za-z_-]+"
PACKAGE_ARG = re.compile(rf"--package=({PACKAGE_NAME})(?:@{SEMVER})?")
CARGO_EXECUTABLE = re.compile(r"(?:.*[\\/])?cargo(?:\.exe)?", re.DOTALL)
# A library test filter names one module path and ends in `::`, so it selects
# that module's tests (e.g. `security::tests::`) and not a sibling's.
LIB_TESTS = re.compile(r"[a-z_][a-z0-9_]*(::[a-z_][a-z0-9_]*)*::")
MUTANT_LIST = "scope-mutants.json"
OUTCOMES = Path("mutants.out") / "outcomes.json"
# cargo-mutants 27.1.0 writes the unmutated baseline's cargo output here.
BASELINE_LOG = Path("mutants.out") / "log" / "baseline.log"
MAX_LOG_BYTES = 32 * 1024 * 1024
# cargo-mutants 27.1.0's process.rs quote_argv uses spaces between arguments
# and backslash escapes inside them, including for Windows path separators.
LOG_ARG = re.compile(r"""(?:\\[tnr \\'"]|[^ \\'"\t\r\n])+""")
LOG_CONTROL_ESCAPES = {"t": "\t", "n": "\n", "r": "\r"}
ELAPSED_SECONDS = r"[0-9]+\.[0-9]{2}s"
LIBTEST_RUNNING = re.compile(r"running [0-9]+ tests?")
LIBTEST_CASE = re.compile(r"test ([^\s\x00-\x1f\x7f]+) \.\.\. (ok|ignored(?:, [^\x00-\x1f\x7f]+)?)")
LIBTEST_RESULT = re.compile(r"test result: ok\. ([0-9]+) passed; 0 failed; ([0-9]+) ignored; 0 measured; "
                            rf"[0-9]+ filtered out; finished in {ELAPSED_SECONDS}")
SUCCESS_MARKER = "*** result: Success"


def cargo_status(label, payload):
    """One Cargo status line, plain or with Cargo's green status label."""
    label = f"{label:>12}"
    return re.compile(rf"(?:{label}|\x1b\[1m\x1b\[92m{label}\x1b\[0m) {payload}")


CARGO_FRESH = cargo_status("Fresh", rf"{PACKAGE_NAME} v{SEMVER}(?: \([^\x00-\x1f\x7f]+\))?")
CARGO_FINISHED = cargo_status("Finished", rf"`test` profile \[[a-z+ ]+\] target\(s\) in {ELAPSED_SECONDS}")
# Cargo prints the module filter without quotes on Windows and with single
# quotes on Linux. Require a matched pair when it quotes the filter.
CARGO_RUNNING = cargo_status(
    "Running", rf"`[^`\x00-\x1f\x7f]+ (?P<quote>')?(?P<filter>{LIB_TESTS.pattern})(?(quote)')`",
)


def scope_spec(scope):
    try:
        return SCOPES[scope]
    except KeyError:
        raise ValueError(f"Unknown mutation scope {scope!r}") from None


def judge(spec):
    """The scope's integration test targets and its library test filter (or None); exactly one judges."""
    tests, lib_tests = spec["tests"], spec.get("lib_tests")
    if lib_tests is None:
        if not tests:
            raise ValueError("A scope needs test targets or a library test filter")
        return tests, None
    if tests:
        raise ValueError("A scope is judged by test targets or by a library test filter, not both")
    if type(lib_tests) is not str or not LIB_TESTS.fullmatch(lib_tests):
        raise ValueError("A library test filter must be a module path ending in ::")
    return tests, lib_tests


def scope_filters(spec):
    """The source and label filters shared by the sweep and the listing."""
    argv = [arg for path in spec["files"] for arg in ("--file", path)]
    if "include_re" in spec:
        argv += ["--re", spec["include_re"]]
    if "exclude_re" in spec:
        argv += ["--exclude-re", spec["exclude_re"]]
    if inactive_lines(spec):
        (path,) = spec["files"]
        lines = "|".join(str(line) for line in inactive_lines(spec))
        # cargo-mutants matches --exclude-re against the `--list` name `PATH:LINE:COL: ...`.
        argv += ["--exclude-re", f"^{re.escape(path)}:({lines}):"]
    return argv


def inactive_lines(spec):
    """Every excluded line of a scope, in order."""
    return sorted(line for item in spec.get("inactive_items", ()) for line in item["excludes"])


def item_digest(source, lines):
    """SHA-256 of the exact bytes of 1-based lines `first..=last`, each with its LF."""
    first, last = lines
    rows = source.split(b"\n")
    if not 1 <= first <= last < len(rows):
        raise ValueError(f"Lines {first}-{last} are outside the file")
    return hashlib.sha256(b"".join(row + b"\n" for row in rows[first - 1:last])).hexdigest()


def file_digest(source):
    """SHA-256 of the file's exact bytes."""
    return hashlib.sha256(source).hexdigest()


def code_of(row):
    """A row without its whole-line plain `//` comment when that comment is inert.

    A comment line that holds no brace, quote or other comment delimiter can
    neither hide syntax from rustc nor move the brace count, so it may sit
    between a gate and an excluded line (e.g. a `// SAFETY:` note). Doc
    comments, comments after code and any other comment stay in the row, so
    the delimiter check below still refuses them.
    """
    stripped = row.strip()
    comment = stripped[2:]
    if (stripped.startswith("//") and comment[:1] not in ("/", "!")
            and not any(mark in comment for mark in ("{", "}", '"', "'", "/*", "*/", "//"))):
        return ""
    return row


def check_item(source, item):
    """One pinned item: its bytes are the reviewed bytes and its shape gates its excluded lines.

    The digest is authoritative. The shape check keeps a re-pin honest: the
    item starts with one reviewed inactive gate, its braces open on the next
    line and close only on its last line, every excluded line lies strictly
    inside, and no quote or comment delimiter sits between the gate and an
    excluded line, apart from inert whole-line `//` comments (`code_of`). Bytes outside the item are not part of this check. The
    whole-file pin in `check_inactive` covers them.
    """
    first, last = item["lines"]
    if item_digest(source, item["lines"]) != item["sha256"]:
        raise ValueError(f"Lines {first}-{last} differ from their reviewed bytes")
    rows = source.split(b"\n")[first - 1:last]
    text = [row.decode("utf-8") for row in rows]
    if text[0].strip() not in INACTIVE_GATES:
        raise ValueError(f"Line {first} is not a reviewed inactive gate")
    depth = 0
    for offset, row in enumerate(text[1:], start=1):
        depth += row.count("{") - row.count("}")
        if offset == 1 and not row.rstrip().endswith("{"):
            raise ValueError(f"Line {first + 1} does not open the gated item")
        if depth <= 0 and offset != len(text) - 1:
            raise ValueError(f"The gated item at line {first} closes before line {last}")
    if depth != 0 or text[-1].strip() != "}":
        raise ValueError(f"The gated item at line {first} does not close on line {last}")
    for line in item["excludes"]:
        if not first + 1 < line < last:
            raise ValueError(f"Line {line} is not inside the gated item at lines {first}-{last}")
        between = "".join(code_of(row) for row in text[1:line - first])
        if any(mark in between for mark in ('"', "'", "/*", "*/", "//")):
            raise ValueError(f"A literal or comment separates line {line} from its gate")


def check_inactive(spec, root=ROOT):
    """Refuse a sweep unless each excluded line is in its reviewed item and the whole file matches."""
    for path, digest in spec.get("source_pins", {}).items():
        if file_digest((Path(root) / path).read_bytes()) != digest:
            raise ValueError(f"{path}: file digest differs from its reviewed bytes; re-review platform ranges")
    items = spec.get("inactive_items", ())
    if not items:
        return
    (path,) = spec["files"]
    source = (Path(root) / path).read_bytes()
    for item in items:
        try:
            check_item(source, item)
        except (ValueError, UnicodeDecodeError) as error:
            raise ValueError(f"{path}: {error}; re-review exclusions") from None
    if file_digest(source) != spec.get("file_sha256"):
        raise ValueError(f"{path}: file digest differs from its reviewed bytes; re-review exclusions")


def pin_report(spec, root=ROOT):
    """The whole-file digest, then each item's lines, current digest and state, for a human re-pin."""
    if "source_pins" in spec:
        report = []
        for path, expected in spec["source_pins"].items():
            digest = file_digest((Path(root) / path).read_bytes())
            state = "pinned" if digest == expected else "REFUSED: re-review platform ranges"
            report.append(f"{path}: file sha256 {digest} {state}")
        return report
    items = spec.get("inactive_items", ())
    if not items:
        return []
    (path,) = spec["files"]
    source = (Path(root) / path).read_bytes()
    digest = file_digest(source)
    if digest == spec.get("file_sha256"):
        state = "pinned"
    else:
        state = "REFUSED: file digest differs from its reviewed bytes"
    report = [f"{path}: file sha256 {digest} {state}"]
    for item in items:
        first, last = item["lines"]
        digest = item_digest(source, item["lines"])
        try:
            check_item(source, item)
            state = "pinned"
        except (ValueError, UnicodeDecodeError) as error:
            state = f"REFUSED: {error}"
        report.append(f"{path}:{first}-{last} excludes {item['excludes']} sha256 {digest} {state}")
    return report


def matrix(scope, root=ROOT):
    """Workflow matrices: one job per shard of each selected scope, and one summary per scope."""
    scopes = sorted(SCOPES) if scope == "all" else [scope]
    for name in scopes:
        check_inactive(scope_spec(name), root)
    return {
        "shards": {"include": [{"scope": name, "shard": index, "shards": SCOPES[name]["shards"],
                                 "runner": "ubuntu-24.04" if SCOPES[name].get("platform") == LINUX else "windows-latest"}
                               for name in scopes for index in range(SCOPES[name]["shards"])]},
        "scopes": {"include": [{"scope": name, "shards": SCOPES[name]["shards"],
                                 "platform": SCOPES[name].get("platform", WINDOWS)} for name in scopes]},
    }


def mutants_argv(scope, output, *, jobs=1, shard=None):
    """The cargo-mutants command for a scope; the same argv runs locally and in CI."""
    spec = scope_spec(scope)
    if type(jobs) is not int or not 1 <= jobs <= 8:
        raise ValueError("cargo-mutants jobs must be 1 to 8")
    argv = ["cargo", "mutants", "--no-shuffle", "-j", str(jobs), "--test-package", spec["package"]]
    argv += scope_filters(spec)
    if shard is not None:
        shard_label(shard)
        argv += ["--shard", shard]
    # --cargo-arg reaches both the build and test phases; arguments after
    # `--` reach only the test phase, so the build would compile every target.
    tests, lib_tests = judge(spec)
    argv += ["-o", str(output), "--cargo-arg=--locked"]
    for target in tests:
        argv += ["--cargo-arg=--test", f"--cargo-arg={target}"]
    if lib_tests is not None:
        # `--lib` builds and runs only the library's unit-test binary. The
        # filter is a libtest name filter, so --cargo-test-arg passes it to the
        # test phase only: the build needs no filter.
        argv += ["--cargo-arg=--lib", f"--cargo-test-arg={lib_tests}"]
    return argv


def list_argv(scope):
    """List every mutant of a scope, unsharded, so a summary can prove full coverage."""
    spec = scope_spec(scope)
    return ["cargo", "mutants", "--list", "--json", "--no-shuffle", "--test-package", spec["package"],
            *scope_filters(spec)]


def canonical_command(scope):
    """Recorded with the score; omits the job count and output directory."""
    argv = mutants_argv(scope, "OUT")
    jobs = argv.index("-j")
    del argv[jobs:jobs + 2]
    return " ".join(argv)


def bounded_bytes(path, limit):
    with Path(path).open("rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path} exceeds the {limit} byte read limit")
    return data


def bounded_json(path, limit):
    return json.loads(bounded_bytes(path, limit))


def logged_argv(command):
    """Decode a cargo-mutants command header, or return no args for another message."""
    tokens = LOG_ARG.findall(command)
    if " ".join(tokens) != command:
        return []
    return [re.sub(r"\\(.)", lambda m: LOG_CONTROL_ESCAPES.get(m[1], m[1]), arg) for arg in tokens]


def baseline_tests(spec, log):
    """Names of the library tests a scope's baseline ran and passed, from its cargo-mutants log.

    A library judge whose filter selects nothing still passes its baseline, and
    every mutant then counts as missed, so the evidence must show tests ran.
    The scope's exact Test command must exit successfully and produce one
    libtest run with at least one passing test and matching per-test totals.
    libtest filters by substring, so every selected name must also start with
    the module path: a look-alike module elsewhere is refused, not counted.
    """
    _, lib_tests = judge(spec)
    if lib_tests is None:
        raise ValueError("Only a library-judged scope records baseline tests")
    try:
        lines = log.decode("utf-8").replace("\r\n", "\n").split("\n")
    except UnicodeDecodeError:
        raise ValueError("Baseline log is not UTF-8") from None
    tests = []
    for index, line in enumerate(lines):
        if line.startswith("*** "):
            argv = logged_argv(line[4:])
            if argv[1:2] == ["test"] and CARGO_EXECUTABLE.fullmatch(argv[0]) and "--no-run" not in argv[2:]:
                tests.append((index, argv[1:]))
    if len(tests) != 1 or not matches_phase_args(spec, "Test", tests[0][1]):
        raise ValueError("Baseline log does not hold the scope's one Test command")
    # Each hosted 27.1.0 baseline ends with the Test process result. The
    # last empty element is the line terminator, with no bytes after it.
    if lines[-2:] != [SUCCESS_MARKER, ""]:
        raise ValueError("Baseline log must end with the newline-terminated Test success marker")

    # Test reuses the Build output. Consume only the Cargo status rows that
    # precede the single libtest run, then validate every line through EOF.
    phase = lines[tests[0][0] + 1:-2]
    first_after_fresh = next((i for i, line in enumerate(phase) if not CARGO_FRESH.fullmatch(line)), len(phase))
    run = phase[first_after_fresh:]
    if len(run) < 8:
        raise ValueError("Baseline log must hold exactly one passing library test run")
    finished, executable, setup_gap, running_line, *case_lines, totals_gap, result_line, libtest_gap, marker_gap = run
    running_command = CARGO_RUNNING.fullmatch(executable)
    result = LIBTEST_RESULT.fullmatch(result_line)
    cases = [LIBTEST_CASE.fullmatch(line) for line in case_lines]
    if (not CARGO_FINISHED.fullmatch(finished) or not running_command or running_command["filter"] != lib_tests
            or not LIBTEST_RUNNING.fullmatch(running_line) or not result or None in cases
            or any((setup_gap, totals_gap, libtest_gap, marker_gap))):
        raise ValueError("Baseline log must hold exactly one passing library test run")
    names = [match[1] for match in cases]
    passed = sorted(match[1] for match in cases if match[2] == "ok")
    expected_running = f"running {len(cases)} {'test' if len(cases) == 1 else 'tests'}"
    if (len(set(names)) != len(names) or running_line != expected_running
            or result[1] != str(len(passed)) or result[2] != str(len(cases) - len(passed))):
        raise ValueError("Baseline log test lines disagree with its libtest totals")
    if not passed:
        raise ValueError(f"Baseline ran no test under {lib_tests}; every mutant would count as missed")
    stray = sorted(name for name in names if not name.startswith(lib_tests))
    if stray:
        raise ValueError(f"Baseline ran a test outside {lib_tests}: {stray[0]}")
    return passed


def count(value, name):
    if type(value) is not int or value < 0:
        raise ValueError(f"{name} must be a nonnegative integer")
    return value


def in_scope(spec, mutant):
    """A mutant record (listed or tested) belongs to the scope's package, files and labels."""
    name, path = mutant.get("name"), mutant.get("file")
    return (mutant.get("package") == spec["package"] and path in spec["files"]
            and type(name) is str and name.startswith(f"{path}:")
            and ("include_re" not in spec or re.search(spec["include_re"], name) is not None)
            and ("exclude_re" not in spec or re.search(spec["exclude_re"], name) is None))


def read_mutant_list(scope, document):
    """Names, in cargo-mutants order, of every mutant the scope defines."""
    spec = scope_spec(scope)
    if not isinstance(document, list) or not document:
        raise ValueError("Mutant list must be a nonempty JSON array")
    if not all(isinstance(mutant, dict) and in_scope(spec, mutant) for mutant in document):
        raise ValueError(f"Mutant list has a mutant outside scope {scope}")
    names = [mutant["name"] for mutant in document]
    if len(set(names)) != len(names):
        raise ValueError("Mutant list repeats a mutant")
    return names


def phase_argv(spec, phase):
    """The cargo arguments after the package that cargo-mutants runs for a phase of this scope."""
    targets, lib_tests = judge(spec)
    tests = [arg for target in targets for arg in ("--test", target)]
    # cargo-mutants 27.1.0 appends --cargo-arg values to both phases, then
    # --cargo-test-arg values to the Test phase only (cargo.rs `cargo_argv`).
    lib, test_filter = (["--lib"], [lib_tests]) if lib_tests is not None else ([], [])
    match phase:
        case "Build":
            return ["test", "--no-run", "--verbose", "--locked", *tests, *lib]
        case "Test":
            return ["test", "--verbose", "--locked", *tests, *lib, *test_filter]
        case _:
            raise ValueError(f"Unexpected cargo-mutants phase {phase!r}")


def matches_phase_args(spec, phase, args):
    """Accept the scope's exact phase arguments and one name or name@version package."""
    packages = [arg for arg in args if arg.startswith("--package")]
    rest = [arg for arg in args if not arg.startswith("--package")]
    package = PACKAGE_ARG.fullmatch(packages[0]) if len(packages) == 1 else None
    return package is not None and package[1] == spec["package"] and rest == phase_argv(spec, phase)


# cargo-mutants 27.1.0 records a failed process as `Failure(i32)` (process.rs `Exit`).
EXIT_CODE_MIN, EXIT_CODE_MAX = -2**31, 2**31 - 1


def phase_status(status):
    """Classify a recorded cargo-mutants 27.1.0 `Exit`; anything but a definite exit is None."""
    if status in ("Success", "Timeout"):
        return status
    if isinstance(status, dict) and list(status) == ["Failure"] and type(status["Failure"]) is int:
        if not EXIT_CODE_MIN <= status["Failure"] <= EXIT_CODE_MAX:
            raise ValueError("Outcome phase exit code is outside cargo-mutants' signed 32-bit range")
        if status["Failure"] != 0:
            return "Failure"
    return None


# The exact phases and process results cargo-mutants 27.1.0 records for each
# verdict it reaches (outcome.rs `summary`). A verdict is trusted only when its
# recorded phases produce it; the baseline must build and pass its tests.
VERDICT_PHASES = {
    "Baseline": {(("Build", "Success"), ("Test", "Success"))},
    "CaughtMutant": {(("Build", "Success"), ("Test", "Failure"))},
    "MissedMutant": {(("Build", "Success"), ("Test", "Success"))},
    "Unviable": {(("Build", "Failure"),)},
    "Timeout": {(("Build", "Timeout"),), (("Build", "Success"), ("Test", "Timeout"))},
}


def check_phases(spec, outcome, verdict):
    """The outcome's recorded cargo runs are the scope's exact Build and Test and produce `verdict`."""
    phases = outcome.get("phase_results")
    if not isinstance(phases, list) or not phases:
        raise ValueError("Outcome has no recorded cargo phases")
    for result in phases:
        argv = result.get("argv") if isinstance(result, dict) else None
        if not isinstance(argv, list) or len(argv) < 2 or not all(type(arg) is str for arg in argv):
            raise ValueError("Outcome phase has no argv")
        if not CARGO_EXECUTABLE.fullmatch(argv[0]):
            raise ValueError("Outcome phase did not run cargo")
        if not matches_phase_args(spec, result.get("phase"), argv[1:]):
            raise ValueError("Outcome phase command differs from the scope's package and test targets")
    recorded = tuple((result["phase"], phase_status(result.get("process_status"))) for result in phases)
    if recorded not in VERDICT_PHASES[verdict]:
        raise ValueError(f"{verdict} outcome is not backed by its recorded Build and Test phases")


def read_outcomes(scope, document):
    """Tally one cargo-mutants outcomes.json of a scope and cross-check its own totals."""
    spec = scope_spec(scope)
    if not isinstance(document, dict) or not isinstance(document.get("outcomes"), list):
        raise ValueError("outcomes.json must be an object with an outcomes list")
    if document.get("cargo_mutants_version") != CARGO_MUTANTS_VERSION:
        raise ValueError(f"Expected cargo-mutants {CARGO_MUTANTS_VERSION} outcomes")
    if document.get("end_time") is None:
        raise ValueError("cargo-mutants run did not finish")
    tally = dict.fromkeys(COUNTS, 0)
    missed, names, baselines = [], [], 0
    for outcome in document["outcomes"]:
        scenario, summary = outcome["scenario"], outcome["summary"]
        if scenario == "Baseline":
            if summary != "Success":
                raise ValueError(f"Baseline did not pass: {summary}")
            check_phases(spec, outcome, "Baseline")
            baselines += 1
            continue
        mutant = scenario["Mutant"]
        if not isinstance(mutant, dict) or not in_scope(spec, mutant):
            raise ValueError(f"Mutant outcome is outside scope {scope}")
        name = mutant["name"]
        if summary not in OUTCOME_COUNTS:
            raise ValueError(f"Unclassified mutant outcome {summary!r}")
        check_phases(spec, outcome, summary)
        tally[OUTCOME_COUNTS[summary]] += 1
        names.append(name)
        if summary == "MissedMutant":
            missed.append(name)
    if baselines != 1:
        raise ValueError("Expected exactly one passing baseline")
    for key in COUNTS:
        if count(document[key], key) != tally[key]:
            raise ValueError(f"outcomes.json {key} total disagrees with its outcomes")
    if count(document["total_mutants"], "total_mutants") != len(names) or document["success"] != 0:
        raise ValueError("outcomes.json mutant totals disagree with its outcomes")
    return tally, names, missed


def score_percent(caught, missed):
    if caught + missed == 0:
        raise ValueError("No caught or missed mutants: the score is undefined")
    ratio = Decimal(100 * caught) / Decimal(caught + missed)
    return float(ratio.quantize(Decimal("0.01"), rounding=ROUND_HALF_EVEN))


def shard_label(label):
    match = SHARD.fullmatch(label) if type(label) is str else None
    if not match or int(match[1]) >= int(match[2]) or int(match[2]) > MAX_SHARDS:
        raise ValueError("Shard must be K/N with 0 <= K < N <= 32")
    return int(match[1]), int(match[2])


def shard_slice(names, index, count):
    """cargo-mutants 27.1.0 default (slice) sharding: contiguous chunks of ceil(total / N)."""
    size = -(-len(names) // count)
    return names[index * size:(index + 1) * size]


def empty_receipt(scope, label):
    """An explicit empty shard result in place of cargo-mutants' outcomes.json."""
    return {"schema": "arxcovo/empty-mutant-shard/1", "scope": scope, "shard": label,
            "cargo_mutants_version": CARGO_MUTANTS_VERSION}


def summarize(scope, shards, mutant_lists, *, commit, platform, baseline_logs=None):
    """Merge the outcomes of every shard of one sweep into a summary document.

    `shards` pairs each shard label `K/N` (`0/1` for an unsharded run) with its
    outcomes.json. `mutant_lists` holds the scope's unsharded mutant list as
    recorded by each shard; they must agree. Together the shards must cover
    that list exactly: each shard holds its own slice and every mutant once.
    An empty slice requires an explicit empty receipt. A library-judged scope
    needs a baseline log for each populated shard, in shard order (None for
    an empty slice). Each baseline must run the same nonempty set of tests.
    """
    spec = scope_spec(scope)
    _, lib_tests = judge(spec)
    if lib_tests is None:
        if baseline_logs:
            raise ValueError("Only a library-judged scope takes baseline logs")
    else:
        if not baseline_logs or len(baseline_logs) != len(shards):
            raise ValueError("A library-judged scope needs each shard's baseline log")
    if not SHA.fullmatch(commit):
        raise ValueError("Commit must be a full lowercase SHA-1")
    if not TARGET.fullmatch(platform):
        raise ValueError("Platform must be a Rust target triple")
    if spec.get("platform", platform) != platform:
        raise ValueError("Platform differs from the mutation scope target")
    if not mutant_lists:
        raise ValueError("Expected the scope's mutant list")
    listed = read_mutant_list(scope, mutant_lists[0])
    if any(read_mutant_list(scope, other) != listed for other in mutant_lists[1:]):
        raise ValueError("Shards recorded different mutant lists")
    labels = [shard_label(label) for label, _ in shards]
    if not labels or len({count for _, count in labels}) != 1:
        raise ValueError("Every shard must name the same shard count")
    shard_count = labels[0][1]
    if sorted(index for index, _ in labels) != list(range(shard_count)):
        raise ValueError(f"Expected each of the {shard_count} shards exactly once")
    totals = dict.fromkeys(COUNTS, 0)
    missed = []
    ran = None
    for position, ((index, _), (label, document)) in enumerate(zip(labels, shards)):
        expected = shard_slice(listed, index, shard_count)
        empty = document == empty_receipt(scope, label)
        if empty and expected:
            raise ValueError(f"Shard {label} cannot report an empty slice when mutants are expected")
        if not expected:
            if not empty:
                raise ValueError(f"Shard {label} requires a matching empty shard receipt")
            continue
        if lib_tests is not None:
            log = baseline_logs[position]
            if log is None:
                raise ValueError(f"Shard {label} needs its library baseline log")
            tested = baseline_tests(spec, log)
            if ran is not None and tested != ran:
                raise ValueError("Shard baselines ran different library tests")
            ran = tested
        tally, names, shard_missed = read_outcomes(scope, document)
        if len(names) != len(expected) or set(names) != set(expected):
            raise ValueError(f"Shard {index}/{shard_count} outcomes differ from its slice of the scope's mutants")
        missed += shard_missed
        for key in COUNTS:
            totals[key] += tally[key]
    return {
        "schema_version": SUMMARY_SCHEMA,
        "scope": scope,
        "package": spec["package"],
        "files": spec["files"],
        "tests": spec["tests"],
        **({"lib_tests": lib_tests, "lib_tests_passed": len(ran)} if ran is not None else {}),
        "commit": commit,
        "platform": platform,
        "cargo_mutants_version": CARGO_MUTANTS_VERSION,
        "command": canonical_command(scope),
        "shards": shard_count,
        "total": len(listed),
        **totals,
        "score_percent": score_percent(totals["caught"], totals["missed"]),
        "missed_mutants": sorted(missed),
    }


def read_summary(document):
    """Validate a summary against the current scope definition before scoring it."""
    if document.get("schema_version") != SUMMARY_SCHEMA:
        raise ValueError("Unsupported mutation summary schema version")
    spec = scope_spec(document.get("scope"))
    for key in ("package", "files", "tests"):
        if document.get(key) != spec[key]:
            raise ValueError(f"Mutation summary {key} differs from its scope definition")
    if ("lib_tests" in document) != ("lib_tests" in spec) or document.get("lib_tests") != spec.get("lib_tests"):
        raise ValueError("Mutation summary lib_tests differs from its scope definition")
    if "lib_tests" in spec:
        if count(document.get("lib_tests_passed"), "lib_tests_passed") < 1:
            raise ValueError("Mutation summary lib_tests_passed must show its baseline ran tests")
    elif "lib_tests_passed" in document:
        raise ValueError("Mutation summary lib_tests_passed belongs only to a library judge")
    if document.get("cargo_mutants_version") != CARGO_MUTANTS_VERSION:
        raise ValueError(f"Expected a cargo-mutants {CARGO_MUTANTS_VERSION} summary")
    if document.get("command") != canonical_command(document["scope"]):
        raise ValueError("Mutation summary command differs from its scope definition")
    if not SHA.fullmatch(str(document.get("commit"))) or not TARGET.fullmatch(str(document.get("platform"))):
        raise ValueError("Mutation summary needs a full commit SHA and a target triple")
    if spec.get("platform", document["platform"]) != document["platform"]:
        raise ValueError("Platform differs from the mutation scope target")
    totals = {key: count(document.get(key), key) for key in COUNTS}
    if count(document.get("total"), "total") != sum(totals.values()):
        raise ValueError("Mutation summary total disagrees with its counts")
    missed = document.get("missed_mutants")
    if not isinstance(missed, list) or len(missed) != totals["missed"]:
        raise ValueError("Mutation summary missed list disagrees with its count")
    if document.get("score_percent") != score_percent(totals["caught"], totals["missed"]):
        raise ValueError("Mutation summary score disagrees with its counts")
    if not 1 <= count(document.get("shards"), "shards") <= MAX_SHARDS:
        raise ValueError("Mutation summary shard count is out of range")
    return document


def capture_mutant_list(argv):
    listing = subprocess.run(argv, cwd=ROOT, capture_output=True, check=True, timeout=600).stdout
    if len(listing) > MAX_OUTCOMES_BYTES:
        raise ValueError(f"Mutant list exceeds the {MAX_OUTCOMES_BYTES} byte read limit")
    return listing


def run(scope, output, jobs, shard):
    spec = scope_spec(scope)
    sweep = mutants_argv(scope, output, jobs=jobs, shard=shard)
    check_inactive(spec)
    if "platform" in spec:
        host = subprocess.run(["rustc", "--version", "--verbose"], cwd=ROOT, capture_output=True,
                              check=True, timeout=60).stdout.decode().splitlines()
        if f"host: {spec['platform']}" not in host:
            raise ValueError(f"Scope {scope} requires the {spec['platform']} toolchain")
    version = subprocess.run(["cargo", "mutants", "--version"], cwd=ROOT, capture_output=True,
                             check=True, timeout=60).stdout.decode().split()
    if version[-1:] != [CARGO_MUTANTS_VERSION]:
        raise ValueError(f"Expected cargo-mutants {CARGO_MUTANTS_VERSION}, found {' '.join(version)}")
    # Record the scope's full unsharded mutant list beside this shard's
    # outcomes, so the summary can prove the shards cover it exactly.
    list_command = list_argv(scope)
    listing = capture_mutant_list(list_command)
    names = read_mutant_list(scope, json.loads(listing))
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    (output / MUTANT_LIST).write_bytes(listing)
    if shard is not None and not shard_slice(names, *shard_label(shard)):
        # Confirm the tool's actual shard selection before recording an empty result.
        if json.loads(capture_mutant_list([*list_command, "--shard", shard])) != []:
            raise ValueError(f"cargo-mutants selected mutants for expected empty shard {shard}")
        destination = output / OUTCOMES
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(empty_receipt(scope, shard)), encoding="utf-8")
        print(f"Shard {shard} of {scope} is empty ({len(names)} mutants in scope)")
        return 0
    status = subprocess.run(sweep, cwd=ROOT).returncode
    if status not in MEASURED_EXITS:
        raise ValueError(f"cargo-mutants exited {status} without a complete measurement")
    if judge(spec)[1] is not None:
        # Fail the shard now when the library judge ran nothing or strayed.
        baseline_tests(spec, bounded_bytes(output / BASELINE_LOG, MAX_LOG_BYTES))
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    sweep = commands.add_parser("run", help="run cargo-mutants for one scope")
    sweep.add_argument("--scope", required=True, choices=sorted(SCOPES))
    sweep.add_argument("--output", required=True, type=Path)
    sweep.add_argument("--jobs", type=int, default=1)
    sweep.add_argument("--shard")
    merge = commands.add_parser("summarize", help="merge every shard's outcomes.json into a summary")
    merge.add_argument("--scope", required=True, choices=sorted(SCOPES))
    merge.add_argument("--commit", required=True)
    merge.add_argument("--platform", required=True)
    merge.add_argument("--mutants", required=True, action="append", type=Path,
                       help=f"a shard's {MUTANT_LIST}; repeat for every shard")
    merge.add_argument("--shard", required=True, action="append", nargs=2, metavar=("K/N", "OUTCOMES"),
                       help="a shard label and its outcomes.json; repeat for every shard (0/1 if unsharded)")
    merge.add_argument("--baseline-log", action="append", type=Path, default=[],
                       help="a library shard's baseline path, in shard order; empty receipts need no log file")
    kind = commands.add_parser("judge", help="print `lib` for a library-judged scope, else `tests`")
    kind.add_argument("--scope", required=True, choices=sorted(SCOPES))
    plan = commands.add_parser("matrix", help="print the workflow matrices as GitHub output lines")
    plan.add_argument("--scope", required=True, choices=["all", *sorted(SCOPES)])
    pins = commands.add_parser("pins", help="print the whole-file digest and each pinned exclusion item for re-review")
    pins.add_argument("--scope", required=True, choices=sorted(SCOPES))
    args = parser.parse_args()
    if args.action == "pins":
        for line in pin_report(scope_spec(args.scope)):
            print(line)
        return 0
    if args.action == "matrix":
        for name, value in matrix(args.scope).items():
            print(f"{name}={json.dumps(value, separators=(',', ':'))}")
        return 0
    if args.action == "run":
        return run(args.scope, args.output, args.jobs, args.shard)
    if args.action == "judge":
        print("tests" if judge(scope_spec(args.scope))[1] is None else "lib")
        return 0
    shards = [(label, bounded_json(path, MAX_OUTCOMES_BYTES)) for label, path in args.shard]
    if len(args.mutants) != len(shards):
        raise ValueError("Expected one scope mutant list per shard")
    lists = [bounded_json(path, MAX_OUTCOMES_BYTES) for path in args.mutants]
    if args.baseline_log and len(args.baseline_log) != len(shards):
        raise ValueError("Expected one baseline log path per library shard")
    logs = [None if document == empty_receipt(args.scope, label) else bounded_bytes(path, MAX_LOG_BYTES)
            for (label, document), path in zip(shards, args.baseline_log)]
    summary = summarize(args.scope, shards, lists, commit=args.commit, platform=args.platform,
                        baseline_logs=logs or None)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as error:
        sys.exit(f"Mutation measurement failed ({type(error).__name__}): {error}")
