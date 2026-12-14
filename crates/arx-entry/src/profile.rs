//! The closed two-profile `systemd` table (ADR 0101, owner decision
//! 2026-12-14, "Two-profile systemd table").
//!
//! The key is the exact D-Bus `org.freedesktop.systemd1.Manager` `Version`
//! string. Each row fixes the service's `PATH` and `LANG` and PID 1's exact
//! Manager `Environment`. There is no fallback, prefix or range match, and a
//! selected row never borrows a value from the other row.
//!
//! Every value is a byte string literal returned from a `match` arm, so it is
//! addressed RIP-relative in `.rodata`. A static table of slices would put
//! pointers in `.data.rel.ro`, and those are not yet relocated when the
//! pre-relocation entry runs.

use crate::refuse::Refuse;
use crate::text::eq;

/// One row of the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Profile {
    /// Row 1, the Proof 3 guest: `systemd=259.5-0ubuntu3`.
    Ubuntu2595,
    /// Row 2, Sentinel: Arch `systemd 262.1-1`.
    Arch2621,
}

impl Profile {
    /// The row whose `Version` is exactly `version`.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn of_version(version: &[u8]) -> Result<Profile, Refuse> {
        if eq(version, b"259.5-0ubuntu3") {
            Ok(Profile::Ubuntu2595)
        } else if eq(version, b"262.1-1-arch") {
            Ok(Profile::Arch2621)
        } else {
            Err(Refuse::ManagerVersion)
        }
    }

    /// The row's service `PATH`.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn path(self) -> &'static [u8] {
        match self {
            // `default_PATH()` of the guest's split `/usr/sbin` layout.
            Profile::Ubuntu2595 => b"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin",
            // Arch's `10-arch` system environment generator.
            Profile::Arch2621 => b"/usr/local/sbin:/usr/local/bin:/usr/bin",
        }
    }

    /// The row's service `LANG`.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn lang(self) -> &'static [u8] {
        match self {
            // The compile-time `LANG=` default.
            Profile::Ubuntu2595 => b"C.UTF-8",
            // Sentinel's `/etc/locale.conf`.
            Profile::Arch2621 => b"en_US.UTF-8",
        }
    }

    /// Element 0 of the row's Manager `Environment`.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn manager_lang(self) -> &'static [u8] {
        match self {
            Profile::Ubuntu2595 => b"LANG=C.UTF-8",
            Profile::Arch2621 => b"LANG=en_US.UTF-8",
        }
    }

    /// Element 1 of the row's Manager `Environment`.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn manager_path(self) -> &'static [u8] {
        match self {
            Profile::Ubuntu2595 => b"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin",
            Profile::Arch2621 => b"PATH=/usr/local/sbin:/usr/local/bin:/usr/bin",
        }
    }
}
