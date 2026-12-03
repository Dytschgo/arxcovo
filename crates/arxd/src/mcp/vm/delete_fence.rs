//! Foreground refusals for owner-only static VM and backup operations.

use super::Refusal;

pub(super) fn refusal(name: &str) -> Option<Refusal> {
    match name {
        "static_vm_delete" | "vm_delete" | "backup_delete" | "vm_backup_delete" => {
            Some(Refusal::StaticDeleteForbidden)
        }
        "compose_backup_delete"
        | "compose_volume_delete"
        | "compose_project_delete"
        | "compose_backup_restore" => Some(Refusal::StaticBackupDeleteForbidden),
        _ => None,
    }
}
