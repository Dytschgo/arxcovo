use super::{inventory_reads::proof_wire, *};
use crate::{
    config::{Agent, Config},
    local::{self, Endpoint, Listener},
    vm::{
        guest::GuestChannel,
        qmp::Qmp,
        reaper::{CleanupWork, fixture::FixtureCustody},
    },
};
use anyhow::{Context, Result, ensure};
use rmcp::{
    RoleClient, ServiceExt, service::RunningService, transport::async_rw::AsyncRwTransport,
};
use std::{
    collections::{HashMap, HashSet},
    fs,
    sync::atomic::{AtomicI64, AtomicU64},
};
use tokio::{
    io::{
        AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf,
        split,
    },
    sync::Notify,
    task::{JoinHandle, JoinSet},
};

pub(super) const HOST: HostObservation = HostObservation {
    owner_idle: Some(true),
    logical_cpus: Some(4),
    available_ram: Some(u64::MAX),
    capacity: Some(Capacity {
        free_bytes: u64::MAX,
        managed_bytes: 0,
    }),
};
pub(super) const RESOURCES: Resources = Resources {
    vcpus: 1,
    guest_ram: 1024,
    overhead_ram: 1024,
};
pub(super) const RETAINED: DiskClaim = DiskClaim {
    staging: 0,
    images: 128,
    metadata: 0,
};
pub(super) const TRANSIENT: DiskClaim = DiskClaim {
    staging: 128,
    images: 128,
    metadata: 0,
};
pub(super) const UTC: i64 = 1_800_000_000_000;
const VAULT_CANARY: &str = "arx-vault-fixture-canary-a58c";
const VAULT_EXIT_0: &str = "echo arx-vault-fixture-canary-a58c; exit 0";
const VAULT_EXIT_7: &str = "echo arx-vault-fixture-canary-a58c; exit 7";
pub(super) const RECIPE: (Id, [u8; 32]) = ([3; 16], [4; 32]);
const WEB_DIGEST: [u8; 32] = [17; 32];
const WEB_RETAINED: DiskClaim = DiskClaim {
    images: 131_072,
    ..RETAINED
};
const WEB_TRANSIENT: DiskClaim = DiskClaim {
    images: 131_072,
    ..TRANSIENT
};
const WINDOWS_TRANSIENT: DiskClaim = DiskClaim {
    staging: 131_072,
    ..TRANSIENT
};
/// Hang guard for the fixture loopback TLS proof. A valid exchange
/// returns when both sides finish; this bound only stops a stuck socket.
/// Real TLS and I/O errors still return immediately and fence the boot.
const FIXTURE_TLS_DEADLINE: Duration = Duration::from_secs(10);
/// Outer hang guard for an expected static fixture start and the standalone
/// origin probe. Longer than [`FIXTURE_TLS_DEADLINE`] so a slow valid
/// exchange can publish its receipt. A settled operation returns immediately.
/// Other fixture operations keep the two-second guard in [`terminal`].
const FIXTURE_START_GUARD: Duration = Duration::from_secs(15);

// These fragments preserve libtest names. The absolute path prevents macro shadowing.
::std::include!("tests/fixture_custody.rs");
::std::include!("tests/fixture_runtime.rs");
::std::include!("tests/fixture_guest.rs");
::std::include!("tests/installed_service.rs");
::std::include!("tests/harness.rs");
::std::include!("tests/delete_fence.rs");
::std::include!("tests/publication_admission.rs");
::std::include!("tests/snapshot_replay.rs");
::std::include!("tests/snapshot_lifecycle.rs");
::std::include!("tests/snapshot_protection.rs");
::std::include!("tests/teardown.rs");
::std::include!("tests/compose_journey.rs");
::std::include!("tests/compose_replay.rs");
::std::include!("tests/publication_cleanup.rs");
::std::include!("tests/static_lifecycle.rs");
::std::include!("tests/foreground_journey.rs");
::std::include!("tests/publication_multihost.rs");
::std::include!("tests/backup_admission.rs");
::std::include!("tests/backup_settlement.rs");
::std::include!("tests/backup_transfer.rs");

#[cfg(all(windows, target_arch = "x86_64"))]
mod native_run_tests {
    ::std::include!("native_run/tests.rs");
}

::std::include!("vault_test_cases.rs");
