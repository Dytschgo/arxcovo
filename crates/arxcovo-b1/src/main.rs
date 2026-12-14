//! `arxcovo-b1`: the minimal static B1 attestor PIE (ADR 0101, Proof 3,
//! Role 3).
//!
//! The ELF entry is `_arx_entry` from `arx-entry`. It accepts only the exact
//! vector `["arxcovo-b1", "--unit-abi=<tag>"]` with an empty environment and
//! refuses everything else with `exit_group(3)` before relocation. Its success
//! edge stores token 3 in the gate and hands off to `_start`. `main` reaches
//! the Role 3 body only through the role-gate caller, which checks token 3.
//!
//! Proof 3 scope: the body re-verifies the vector and exits 0. It activates
//! no privilege.

#[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "musl"))]
mod role3 {
    use std::os::unix::ffi::OsStrExt;

    arx_entry::arx_entry_b1!();
    arx_entry::arx_entry_role_gate!("arx_role_gate_b1_main", "arx_b1_role3_entry", "3", body);

    unsafe extern "C" {
        /// The role-gate caller for `arx_b1_role3_entry` (token 3).
        pub(super) safe fn arx_role_gate_b1_main() -> !;
    }

    /// Role 3. Reached only through `arx_b1_role3_entry`.
    extern "C" fn body() -> ! {
        let args: Vec<_> = std::env::args_os().collect();
        let exact = args.len() == 2
            && args[0].as_bytes() == b"arxcovo-b1"
            && args[1].as_bytes() == arx_entry::pins::UNIT_ABI_FLAG;
        let empty = std::env::vars_os().next().is_none();
        std::process::exit(if exact && empty { 0 } else { 3 })
    }
}

fn main() {
    #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "musl"))]
    role3::arx_role_gate_b1_main();
    // Role 3 exists only in the static musl image.
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64", target_env = "musl")))]
    std::process::exit(3);
}
