//! The inherited supervisor filter for the standard Linux x86-64 service.
//!
//! The original single-threaded service main TID installs this under NNP
//! before it starts the ordinary bootstrap thread. The kernel copies the filter
//! to every later thread and child, and keeps it across exec. Denials return
//! `EPERM` so a caller sees an ordinary refusal; an unsupported syscall ABI
//! kills the whole process, as in the qualifier fence.
//!
//! The same audited installer also loads the ADR 0101 `arx-lookup` no-exec
//! filter (owner 2026-12-14, Option 1A): any `execve` or `execveat` kills the
//! whole lookup process, so a running lookup can never become another image.

use sha2::{Digest, Sha256};
use std::mem::{align_of, offset_of, size_of};

const LOAD_WORD_ABS: u16 = 0x20;
const JUMP_EQ: u16 = 0x15;
const JUMP_GE: u16 = 0x35;
const JUMP_SET: u16 = 0x45;
const RETURN: u16 = 0x06;

const NR_OFFSET: u32 = 0;
const ARCH_OFFSET: u32 = 4;
// seccomp_data.args[i] starts at 16 + 8 * i; x86-64 stores the low word first.
const ARG0_LO: u32 = 16;
const ARG1_LO: u32 = 24;
const ARG1_HI: u32 = 28;

const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
const X32_SYSCALL_BIT: u32 = 0x4000_0000;
const LEGACY_X32_START: u32 = 512;
const LEGACY_X32_END_EXCLUSIVE: u32 = 548;
const SYS_CLONE: u32 = 56;
const SYS_EXECVE: u32 = 59;
const SYS_EXECVEAT: u32 = 322;
const SYS_PRCTL: u32 = 157;
const SYS_UNSHARE: u32 = 272;
const SYS_SETNS: u32 = 308;

const PR_SET_KEEPCAPS: u32 = 8;
const PR_SET_SECUREBITS: u32 = 28;
const PR_CAP_AMBIENT: u32 = 47;
const PR_CAP_AMBIENT_RAISE: u32 = 2;

const CLONE_NEWTIME: u32 = 0x0000_0080;
const CLONE_NEWNS: u32 = 0x0002_0000;
const CLONE_NEWCGROUP: u32 = 0x0200_0000;
const CLONE_NEWUTS: u32 = 0x0400_0000;
const CLONE_NEWIPC: u32 = 0x0800_0000;
const CLONE_NEWUSER: u32 = 0x1000_0000;
const CLONE_NEWPID: u32 = 0x2000_0000;
const CLONE_NEWNET: u32 = 0x4000_0000;
/// Legacy clone passes only the low flag word to the kernel. `CLONE_NEWTIME`
/// overlaps its exit-signal byte, where 0x80 is never a valid signal; refusing
/// it there costs nothing and keeps the set identical to `clone3`/`unshare`.
const NAMESPACE_FLAGS: u32 = CLONE_NEWTIME
    | CLONE_NEWNS
    | CLONE_NEWCGROUP
    | CLONE_NEWUTS
    | CLONE_NEWIPC
    | CLONE_NEWUSER
    | CLONE_NEWPID
    | CLONE_NEWNET;

const KILL_PROCESS: u32 = 0x8000_0000;
const ALLOW: u32 = 0x7fff_0000;
const ERRNO: u32 = 0x0005_0000;
const DENY: u32 = ERRNO | 1; // EPERM on Linux x86-64

/// Linux UAPI `struct sock_filter`.
#[repr(C)]
#[derive(Clone, Copy)]
struct BpfInsn {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

const _: () = {
    assert!(size_of::<BpfInsn>() == 8);
    assert!(align_of::<BpfInsn>() == 4);
    assert!(offset_of!(BpfInsn, code) == 0);
    assert!(offset_of!(BpfInsn, jt) == 2);
    assert!(offset_of!(BpfInsn, jf) == 3);
    assert!(offset_of!(BpfInsn, k) == 4);
};

impl BpfInsn {
    const fn statement(code: u16, k: u32) -> Self {
        Self::branch(code, k, 0, 0)
    }

    const fn branch(code: u16, k: u32, jt: u8, jf: u8) -> Self {
        Self { code, jt, jf, k }
    }

    fn to_le_bytes(self) -> [u8; 8] {
        let [code_lo, code_hi] = self.code.to_le_bytes();
        let [k0, k1, k2, k3] = self.k.to_le_bytes();
        [code_lo, code_hi, self.jt, self.jf, k0, k1, k2, k3]
    }
}

const fn supervisor_policy() -> [BpfInsn; 26] {
    use BpfInsn as Insn;

    // Branch offsets count instructions beyond the next instruction. The two
    // shared verdicts sit at 24 (DENY) and 25 (ALLOW).
    [
        Insn::statement(LOAD_WORD_ABS, ARCH_OFFSET), // 0
        // i386 compat and every other audit architecture die here.
        Insn::branch(JUMP_EQ, AUDIT_ARCH_X86_64, 1, 0), // 1
        Insn::statement(RETURN, KILL_PROCESS),          // 2
        Insn::statement(LOAD_WORD_ABS, NR_OFFSET),      // 3
        // Linux before 5.4 could also dispatch 512..=547 without the x32 bit.
        Insn::branch(JUMP_GE, X32_SYSCALL_BIT, 2, 0), // 4
        Insn::branch(JUMP_GE, LEGACY_X32_START, 0, 2), // 5
        Insn::branch(JUMP_GE, LEGACY_X32_END_EXCLUSIVE, 1, 0), // 6
        Insn::statement(RETURN, KILL_PROCESS),        // 7
        Insn::branch(JUMP_EQ, SYS_PRCTL, 0, 10),      // 8
        // prctl dispatches on `int option`: only the low word of args[0]
        // selects the operation, whatever its high word holds.
        Insn::statement(LOAD_WORD_ABS, ARG0_LO),         // 9
        Insn::branch(JUMP_EQ, PR_SET_SECUREBITS, 13, 0), // 10
        Insn::branch(JUMP_EQ, PR_SET_KEEPCAPS, 0, 4),    // 11
        // Only the idempotent KEEP_CAPS clear passes: both words of args[1] zero.
        Insn::statement(LOAD_WORD_ABS, ARG1_LO),     // 12
        Insn::branch(JUMP_EQ, 0, 0, 10),             // 13
        Insn::statement(LOAD_WORD_ABS, ARG1_HI),     // 14
        Insn::branch(JUMP_EQ, 0, 9, 8),              // 15
        Insn::branch(JUMP_EQ, PR_CAP_AMBIENT, 0, 8), // 16
        // Any args[1] whose low word is RAISE is refused. A nonzero high word
        // only turns a kernel RAISE into EINVAL, so refusing it loses nothing.
        Insn::statement(LOAD_WORD_ABS, ARG1_LO), // 17
        Insn::branch(JUMP_EQ, PR_CAP_AMBIENT_RAISE, 5, 6), // 18
        Insn::branch(JUMP_EQ, SYS_UNSHARE, 4, 0), // 19
        Insn::branch(JUMP_EQ, SYS_SETNS, 3, 0),  // 20
        Insn::branch(JUMP_EQ, SYS_CLONE, 0, 3),  // 21
        // Legacy clone uses only the low flag word. clone3 keeps its flags
        // behind a user pointer and stays allowed for the cgroup/pidfd birth.
        Insn::statement(LOAD_WORD_ABS, ARG0_LO),       // 22
        Insn::branch(JUMP_SET, NAMESPACE_FLAGS, 0, 1), // 23
        Insn::statement(RETURN, DENY),                 // 24
        Insn::statement(RETURN, ALLOW),                // 25
    ]
}

/// The `arx-lookup` no-exec policy. Branch offsets as in
/// [`supervisor_policy`]; the shared kill verdict sits at 11.
const fn lookup_no_exec_policy() -> [BpfInsn; 12] {
    use BpfInsn as Insn;

    [
        Insn::statement(LOAD_WORD_ABS, ARCH_OFFSET), // 0
        // i386 compat and every other audit architecture die here.
        Insn::branch(JUMP_EQ, AUDIT_ARCH_X86_64, 1, 0), // 1
        Insn::statement(RETURN, KILL_PROCESS),          // 2
        Insn::statement(LOAD_WORD_ABS, NR_OFFSET),      // 3
        // Every x32 call dies, including its execve and execveat, and so does
        // the legacy 512..=547 range that Linux before 5.4 also dispatched.
        Insn::branch(JUMP_GE, X32_SYSCALL_BIT, 2, 0), // 4
        Insn::branch(JUMP_GE, LEGACY_X32_START, 0, 2), // 5
        Insn::branch(JUMP_GE, LEGACY_X32_END_EXCLUSIVE, 1, 0), // 6
        Insn::statement(RETURN, KILL_PROCESS),        // 7
        Insn::branch(JUMP_EQ, SYS_EXECVE, 2, 0),      // 8
        Insn::branch(JUMP_EQ, SYS_EXECVEAT, 1, 0),    // 9
        Insn::statement(RETURN, ALLOW),               // 10
        Insn::statement(RETURN, KILL_PROCESS),        // 11
    ]
}

/// SHA-256 of the reviewed x86-64 instruction bytes in kernel field order.
pub(crate) const SUPERVISOR_POLICY_SHA256: [u8; 32] = [
    0xff, 0xd6, 0x37, 0xed, 0x5a, 0xcc, 0x84, 0xff, 0x3b, 0x3e, 0x32, 0x14, 0xb7, 0xa5, 0x8c, 0xff,
    0xeb, 0x11, 0x71, 0x10, 0x92, 0xfe, 0x92, 0x9b, 0x1d, 0x47, 0x0b, 0x2d, 0xe3, 0x2a, 0xb7, 0x56,
];

/// SHA-256 of the reviewed `arx-lookup` no-exec instruction bytes.
pub(crate) const LOOKUP_NO_EXEC_POLICY_SHA256: [u8; 32] = [
    0x61, 0xf5, 0xd2, 0x3f, 0xe4, 0xd5, 0x5e, 0x92, 0xaf, 0xbb, 0x95, 0xa6, 0xcd, 0x24, 0xd4, 0x80,
    0x0f, 0x2a, 0x16, 0x88, 0xf2, 0x0c, 0x04, 0xc6, 0xaa, 0xc7, 0xad, 0x0c, 0x0e, 0x72, 0x98, 0xeb,
];

fn policy_digest(program: &[BpfInsn]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for &instruction in program {
        hasher.update(instruction.to_le_bytes());
    }
    hasher.finalize().into()
}

fn verified_policy_digest(program: &[BpfInsn]) -> Option<[u8; 32]> {
    let digest = policy_digest(program);
    (digest == SUPERVISOR_POLICY_SHA256).then_some(digest)
}

fn verified_lookup_digest(program: &[BpfInsn]) -> Option<[u8; 32]> {
    let digest = policy_digest(program);
    (digest == LOOKUP_NO_EXEC_POLICY_SHA256).then_some(digest)
}

/// Installs the pinned supervisor filter on every thread of the calling
/// process and returns its digest after the kernel accepts it.
///
/// The caller must already run under NNP with zero securebits. This function
/// checks both and never sets NNP itself: the unit owns that property.
///
/// # Errors
///
/// Returns an error if NNP is clear, any securebit is set, the program differs
/// from the pin, the kernel cannot confirm process-wide kill, or installation
/// fails or does not synchronize.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
))]
pub(crate) fn install_supervisor_filter() -> std::io::Result<[u8; 32]> {
    use rustix::thread::{capabilities_secure_bits, no_new_privs};
    use std::io;

    if !no_new_privs()? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "supervisor seccomp requires NNP",
        ));
    }
    if !capabilities_secure_bits()?.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "supervisor seccomp requires zero securebits",
        ));
    }
    let program = supervisor_policy();
    let digest = verified_policy_digest(&program).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "supervisor seccomp pin mismatch",
        )
    })?;
    install_filter(&program)?;
    Ok(digest)
}

/// Sets NNP and installs the pinned `arx-lookup` no-exec filter on every
/// thread of the calling process, returning its digest once the kernel
/// accepts it. From then on any `execve` or `execveat` by any thread kills
/// the whole process (`SECCOMP_RET_KILL_PROCESS`, Linux 4.14 and later).
///
/// Only the disposable lookup process may call this: it is permanent.
///
/// # Errors
///
/// Returns an error if NNP cannot be set or read back, the program differs
/// from the pin, the kernel cannot confirm process-wide kill, or installation
/// fails or does not synchronize.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
))]
pub(crate) fn install_lookup_no_exec_filter() -> std::io::Result<[u8; 32]> {
    use rustix::thread::{no_new_privs, set_no_new_privs};
    use std::io;

    // The lookup unit already sets NoNewPrivileges=yes; setting it again is
    // idempotent and keeps the filter loadable without CAP_SYS_ADMIN.
    set_no_new_privs(true)?;
    if !no_new_privs()? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "lookup seccomp requires NNP",
        ));
    }
    let program = lookup_no_exec_policy();
    let digest = verified_lookup_digest(&program)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "lookup seccomp pin mismatch"))?;
    install_filter(&program)?;
    Ok(digest)
}

/// Test-only: sets NNP and makes `perf_event_open` fail with `EACCES` on every thread of
/// this process, as a restrictive host policy would; every other syscall is allowed. Only a
/// re-executed single-purpose test child calls it.
#[cfg(all(
    test,
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
))]
pub(crate) fn install_perf_denial_for_test() -> std::io::Result<()> {
    const SYS_PERF_EVENT_OPEN: u32 = 298;
    const EACCES: u32 = 13;
    rustix::thread::set_no_new_privs(true)?;
    install_filter(&[
        BpfInsn::statement(LOAD_WORD_ABS, ARCH_OFFSET),
        BpfInsn::branch(JUMP_EQ, AUDIT_ARCH_X86_64, 1, 0),
        BpfInsn::statement(RETURN, KILL_PROCESS),
        BpfInsn::statement(LOAD_WORD_ABS, NR_OFFSET),
        BpfInsn::branch(JUMP_EQ, SYS_PERF_EVENT_OPEN, 0, 1),
        BpfInsn::statement(RETURN, ERRNO | EACCES),
        BpfInsn::statement(RETURN, ALLOW),
    ])
}

/// The one kernel entry for both pinned programs: confirm process-wide kill,
/// then load `program` with TSYNC on every thread of the calling process.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
))]
fn install_filter(program: &[BpfInsn]) -> std::io::Result<()> {
    use std::io;

    let filter = libc::sock_fprog {
        len: u16::try_from(program.len()).map_err(io::Error::other)?,
        filter: program.as_ptr().cast_mut().cast(),
    };
    let action = KILL_PROCESS;
    // SAFETY: GET_ACTION_AVAIL reads one live u32. SET_MODE_FILTER reads the
    // live C-layout sock_fprog and exactly len live C-layout instructions.
    // Both operations copy synchronously without writing to the pointed-to
    // data or retaining the pointers.
    let result = unsafe {
        if libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_GET_ACTION_AVAIL,
            0_u32,
            std::ptr::addr_of!(action),
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        // TSYNC also covers any thread the caller failed to rule out; a
        // diverging thread makes the kernel refuse rather than skip it.
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_TSYNC,
            std::ptr::addr_of!(filter),
        )
    };
    if result > 0 {
        return Err(io::Error::other("seccomp filter was not synchronized"));
    }
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
