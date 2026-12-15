//! `arxcovo-b1`: the minimal static B1 attestor PIE (ADR 0101, Proof 3,
//! Role 3).
//!
//! The ELF entry is `_arx_entry` from `arx-entry`. It accepts only the exact
//! vector `["arxcovo-b1", "--unit-abi=<tag>"]` with an empty environment and
//! refuses everything else with `exit_group(3)` before relocation. Its success
//! edge stores token 3 in the gate and hands off to `_start`. `main` reaches
//! the Role 3 body only through the role-gate caller, which checks token 3.
//!
//! The body is the D2-2 PR C2 transition (`arxcovo_b1::transition`): it
//! requires the supervised launch profile, drops `CAP_CHOWN` before any
//! socket, registers over the root-only `launch.sock`, drops to the owner and
//! executes the held `arxd` as Role 4. Run on its own (Proof 3's unsupervised
//! exact vector) it refuses before any socket with status 7; a returning held
//! exec exits 126.

#[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "musl"))]
mod role3 {
    arx_entry::arx_entry_b1!();
    arx_entry::arx_entry_role_gate!("arx_role_gate_b1_main", "arx_b1_role3_entry", "3", body);

    unsafe extern "C" {
        /// The role-gate caller for `arx_b1_role3_entry` (token 3).
        pub(super) safe fn arx_role_gate_b1_main() -> !;
    }

    /// Role 3. Reached only through `arx_b1_role3_entry`.
    extern "C" fn body() -> ! {
        std::process::exit(i32::from(arxcovo_b1::kernel::run_role3()))
    }
}

fn main() {
    #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "musl"))]
    role3::arx_role_gate_b1_main();
    // Role 3 exists only in the static musl image.
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64", target_env = "musl")))]
    std::process::exit(3);
}
