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

#[cfg(test)]
mod tests {
    use super::*;

    /// Simple VM mode (ADR 0105) brings its own delete tool. This fence keeps
    /// refusing every strict-path delete name and knows nothing of that one.
    #[test]
    fn simple_vm_mode_leaves_the_delete_fence_unchanged() {
        for name in [
            "static_vm_delete",
            "vm_delete",
            "backup_delete",
            "vm_backup_delete",
        ] {
            assert_eq!(refusal(name), Some(Refusal::StaticDeleteForbidden));
        }
        for name in [
            "compose_backup_delete",
            "compose_volume_delete",
            "compose_project_delete",
            "compose_backup_restore",
        ] {
            assert_eq!(refusal(name), Some(Refusal::StaticBackupDeleteForbidden));
        }
        assert_eq!(refusal("simple_vm_delete"), None);
        assert!(
            !super::super::ToolName::ALL
                .iter()
                .any(|tool| tool.name().starts_with("simple_vm_"))
        );
    }
}
