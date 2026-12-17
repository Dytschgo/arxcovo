//! Success-edge markers for the outside-guest shipping credential trace (ADR 0101 Option 2
//! shipping gate, X11A; `tools/shipping_trace`).
//!
//! Each function is the one success-only PC of its edge, so its entry may be pinned in the
//! release manifest. The functions do nothing at run time. The observer stops at the entry
//! and reads the System V argument registers: `extern "C"` fixes that register contract and
//! every value is passed by reference, so each register holds a user pointer.
//! `#[inline(never)]` keeps one out-of-line entry. `black_box` keeps the arguments live, and
//! a distinct tag per marker keeps the four bodies distinct, so LLVM function merging can
//! never alias two markers. The release keeps `.symtab`; the names stay mangled because
//! `#[unsafe(no_mangle)]` would need `unsafe`, and `tools/shipping_trace/generate_manifest.py`
//! resolves them by identifier instead. No privilege, grant, socket or I/O is involved.
#![forbid(unsafe_code)]

use core::hint::black_box;

/// Main releases the first ordinary thread after the bootstrap barrier
/// (`unix::bootstrap::handoff`, immediately before `Entry::release`).
#[inline(never)]
pub(crate) extern "C" fn arxcovo_trace_handoff() {
    black_box(0x6861_6e64_u32);
}

/// The original main TID closed the launch slot after the one B1 birth: P8 stripped and read
/// back, roster verified and `Closed` published (`launch::controller::claim`).
#[inline(never)]
pub(crate) extern "C" fn arxcovo_trace_closed() {
    black_box(0x636c_6f73_u32);
}

/// `registered_pair` succeeded through `register_launch` and `LivePair::open`. `actor_pid` is
/// the authenticated birth child (`rdi`).
#[inline(never)]
pub(crate) extern "C" fn arxcovo_trace_registered(actor_pid: &u32) {
    black_box((0x7265_6769_u32, actor_pid));
}

/// The joined session succeeded (P3), immediately before the shipping publication gate. The
/// pointers arrive in `rdi`, `rsi`, `rdx`, `rcx`, `r8` and `r9`.
#[inline(never)]
pub(crate) extern "C" fn arxcovo_trace_p3(
    actor_pid: &u32,
    launch_closure: &[u8; 32],
    workload_policy: &[u8; 32],
    network_policy: &[u8; 32],
    hierarchy_policy: &[u8; 32],
    policy_generation: &u64,
) {
    black_box((
        0x7033_u32,
        actor_pid,
        launch_closure,
        workload_policy,
        network_policy,
        hierarchy_policy,
        policy_generation,
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markers_are_inert_and_keep_their_arguments() {
        let (pid, generation, digest) = (7_u32, 9_u64, [0xc1; 32]);
        arxcovo_trace_handoff();
        arxcovo_trace_closed();
        arxcovo_trace_registered(&pid);
        arxcovo_trace_p3(&pid, &digest, &digest, &digest, &digest, &generation);
        assert_eq!((pid, generation, digest), (7, 9, [0xc1; 32]));
        // Four distinct entries: no two markers may share a PC.
        let entries = [
            arxcovo_trace_handoff as *const (),
            arxcovo_trace_closed as *const (),
            arxcovo_trace_registered as *const (),
            arxcovo_trace_p3 as *const (),
        ];
        for (index, entry) in entries.iter().enumerate() {
            assert!(!entries[index + 1..].contains(entry));
        }
    }
}
