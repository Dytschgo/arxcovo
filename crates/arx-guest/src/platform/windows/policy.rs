//! PowerShell policy snapshot and script admission constraints.

use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, REG_DWORD, RRF_NOEXPAND, RRF_RT_ANY, RRF_RT_REG_DWORD,
    RegGetValueW,
};

use super::native::wide;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PolicyValue {
    Absent,
    Dword(u32),
    Other,
    Unreadable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PolicyRule {
    /// Any configured value overrides `-ExecutionPolicy Bypass` or the language mode.
    Unset,
    /// Logging that could copy payloads must be absent or explicitly zero.
    OffOrUnset,
    /// Must be present and zero. Windows PowerShell logs "suspicious" script
    /// blocks, including caller text, whenever script block logging is not
    /// configured. Only an explicit `EnableScriptBlockLogging = 0` turns that off.
    ExplicitlyOff,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Hive {
    /// Machine policy. It takes precedence for PowerShell's group policy lookup.
    Machine,
    /// The service account's own user policy, which scripts inherit (same user).
    User,
}

const POWERSHELL_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell";
const SCRIPT_BLOCK_POLICY: &str =
    r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging";
const MODULE_LOGGING_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging";
const TRANSCRIPTION_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription";
pub(super) const POLICY_VALUES: [(Hive, &str, &str, PolicyRule); 13] = [
    (
        Hive::Machine,
        POWERSHELL_POLICY,
        "ExecutionPolicy",
        PolicyRule::Unset,
    ),
    (
        Hive::Machine,
        POWERSHELL_POLICY,
        "EnableScripts",
        PolicyRule::Unset,
    ),
    (
        Hive::User,
        POWERSHELL_POLICY,
        "ExecutionPolicy",
        PolicyRule::Unset,
    ),
    (
        Hive::User,
        POWERSHELL_POLICY,
        "EnableScripts",
        PolicyRule::Unset,
    ),
    (
        Hive::Machine,
        SCRIPT_BLOCK_POLICY,
        "EnableScriptBlockLogging",
        PolicyRule::ExplicitlyOff,
    ),
    (
        Hive::User,
        SCRIPT_BLOCK_POLICY,
        "EnableScriptBlockLogging",
        PolicyRule::OffOrUnset,
    ),
    (
        Hive::Machine,
        SCRIPT_BLOCK_POLICY,
        "EnableScriptBlockInvocationLogging",
        PolicyRule::OffOrUnset,
    ),
    (
        Hive::User,
        SCRIPT_BLOCK_POLICY,
        "EnableScriptBlockInvocationLogging",
        PolicyRule::OffOrUnset,
    ),
    (
        Hive::Machine,
        MODULE_LOGGING_POLICY,
        "EnableModuleLogging",
        PolicyRule::OffOrUnset,
    ),
    (
        Hive::User,
        MODULE_LOGGING_POLICY,
        "EnableModuleLogging",
        PolicyRule::OffOrUnset,
    ),
    (
        Hive::Machine,
        TRANSCRIPTION_POLICY,
        "EnableTranscripting",
        PolicyRule::OffOrUnset,
    ),
    (
        Hive::User,
        TRANSCRIPTION_POLICY,
        "EnableTranscripting",
        PolicyRule::OffOrUnset,
    ),
    (
        Hive::Machine,
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        "__PSLockdownPolicy",
        PolicyRule::Unset,
    ),
];

fn rule_allows(rule: PolicyRule, value: PolicyValue) -> bool {
    matches!(
        (rule, value),
        (
            PolicyRule::Unset | PolicyRule::OffOrUnset,
            PolicyValue::Absent
        ) | (
            PolicyRule::OffOrUnset | PolicyRule::ExplicitlyOff,
            PolicyValue::Dword(0)
        )
    )
}

pub(super) fn policy_conflict(snapshot: &[PolicyValue; POLICY_VALUES.len()]) -> bool {
    POLICY_VALUES
        .iter()
        .zip(snapshot)
        .any(|((_, _, _, rule), value)| !rule_allows(*rule, *value))
}

pub(super) fn read_policy() -> [PolicyValue; POLICY_VALUES.len()] {
    POLICY_VALUES.map(|(hive, key, value, _)| read_policy_value(hive, key, value))
}

pub(super) fn read_policy_value(hive: Hive, key: &str, value: &str) -> PolicyValue {
    let root = match hive {
        Hive::Machine => HKEY_LOCAL_MACHINE,
        Hive::User => HKEY_CURRENT_USER,
    };
    let (key, value) = (wide(key), wide(value));
    let mut data = 0u32;
    // SAFETY: both calls use the same live NUL-terminated names. The first
    // asks only for metadata. The second requests a DWORD and supplies
    // initialized storage of its stated size, even if the value changes.
    let read = unsafe {
        let mut kind = 0;
        let mut size = 0;
        match RegGetValueW(
            root,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_ANY | RRF_NOEXPAND,
            &raw mut kind,
            null_mut(),
            &raw mut size,
        ) {
            ERROR_SUCCESS if kind == REG_DWORD => {}
            ERROR_SUCCESS => return PolicyValue::Other,
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => return PolicyValue::Absent,
            _ => return PolicyValue::Unreadable,
        }
        size = struct_size_u32::<u32>();
        RegGetValueW(
            root,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&raw mut data).cast(),
            &raw mut size,
        )
    };
    if read == ERROR_SUCCESS {
        PolicyValue::Dword(data)
    } else {
        PolicyValue::Unreadable
    }
}

fn struct_size_u32<T>() -> u32 {
    u32::try_from(std::mem::size_of::<T>()).expect("size fits in u32")
}
