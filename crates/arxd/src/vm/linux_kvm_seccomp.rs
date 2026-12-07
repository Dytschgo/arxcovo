//! The Linux x86-64 qualifier's pre-exec fence against guest entry.
//!
//! Install this only in the single-threaded qualifier bootstrap, after
//! supervisor placement and before executing the admitted QEMU. Installation
//! permanently restricts the calling thread and its future descendants.
#![allow(dead_code, reason = "the qualifier bootstrap is not wired yet")]

use sha2::{Digest, Sha256};
use std::mem::{align_of, offset_of, size_of};

const LOAD_WORD_ABS: u16 = 0x20;
const JUMP_EQ: u16 = 0x15;
const JUMP_GE: u16 = 0x35;
const AND: u16 = 0x54;
const RETURN: u16 = 0x06;

const NR_OFFSET: u32 = 0;
const ARCH_OFFSET: u32 = 4;
// The low words of seccomp_data.args[0] and args[1] on little-endian x86-64.
const CLONE_FLAGS_OFFSET: u32 = 16;
const IOCTL_REQUEST_OFFSET: u32 = 24;

const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
const X32_SYSCALL_BIT: u32 = 0x4000_0000;
const LEGACY_X32_START: u32 = 512;
const LEGACY_X32_END_EXCLUSIVE: u32 = 548;
const SYS_IOCTL: u32 = 16;
const SYS_CLONE: u32 = 56;
const SYS_FORK: u32 = 57;
const SYS_VFORK: u32 = 58;
const SYS_CLONE3: u32 = 435;
const KVM_RUN: u32 = 0xae80;

const CLONE_VM: u32 = 0x0100;
const CLONE_FS: u32 = 0x0200;
const CLONE_FILES: u32 = 0x0400;
const CLONE_SIGHAND: u32 = 0x0800;
const CLONE_THREAD: u32 = 0x0001_0000;
const REQUIRED_THREAD_FLAGS: u32 = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;

const KILL_PROCESS: u32 = 0x8000_0000;
const ALLOW: u32 = 0x7fff_0000;
const ERRNO: u32 = 0x0005_0000;
const DENY_PROCESS_CREATION: u32 = ERRNO | 1; // EPERM on Linux x86-64
const CLONE3_FALLBACK: u32 = ERRNO | 0x0026; // ENOSYS on Linux x86-64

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

const fn qualifier_policy() -> [BpfInsn; 24] {
    use BpfInsn as Insn;

    // Branch offsets count instructions beyond the next instruction.
    [
        Insn::statement(LOAD_WORD_ABS, ARCH_OFFSET),
        Insn::branch(JUMP_EQ, AUDIT_ARCH_X86_64, 1, 0),
        Insn::statement(RETURN, KILL_PROCESS),
        Insn::statement(LOAD_WORD_ABS, NR_OFFSET),
        // Linux before 5.4 could also dispatch 512..=547 without the x32 bit.
        Insn::branch(JUMP_GE, X32_SYSCALL_BIT, 2, 0),
        Insn::branch(JUMP_GE, LEGACY_X32_START, 0, 2),
        Insn::branch(JUMP_GE, LEGACY_X32_END_EXCLUSIVE, 1, 0),
        Insn::statement(RETURN, KILL_PROCESS),
        // Skip the ioctl handler for other syscalls. The FD is irrelevant.
        Insn::branch(JUMP_EQ, SYS_IOCTL, 0, 4),
        Insn::statement(LOAD_WORD_ABS, IOCTL_REQUEST_OFFSET),
        Insn::branch(JUMP_EQ, KVM_RUN, 0, 1),
        Insn::statement(RETURN, KILL_PROCESS),
        Insn::statement(RETURN, ALLOW),
        // fork and vfork share the process-creation refusal.
        Insn::branch(JUMP_EQ, SYS_FORK, 1, 0),
        Insn::branch(JUMP_EQ, SYS_VFORK, 0, 1),
        Insn::statement(RETURN, DENY_PROCESS_CREATION),
        Insn::branch(JUMP_EQ, SYS_CLONE3, 0, 1),
        Insn::statement(RETURN, CLONE3_FALLBACK),
        // Legacy clone requires all five REQUIRED_THREAD_FLAGS bits in its low word.
        // The high word is ignored and extra low-word flags go to the kernel.
        Insn::branch(JUMP_EQ, SYS_CLONE, 0, 4),
        Insn::statement(LOAD_WORD_ABS, CLONE_FLAGS_OFFSET),
        Insn::statement(AND, REQUIRED_THREAD_FLAGS),
        Insn::branch(JUMP_EQ, REQUIRED_THREAD_FLAGS, 1, 0),
        Insn::statement(RETURN, DENY_PROCESS_CREATION),
        Insn::statement(RETURN, ALLOW),
    ]
}

/// SHA-256 of the reviewed x86-64 instruction bytes in kernel field order.
pub(crate) const QUALIFIER_POLICY_SHA256: [u8; 32] = [
    0x6d, 0x6b, 0x71, 0xee, 0xce, 0xce, 0xfe, 0xd3, 0x4f, 0xfb, 0xa0, 0x92, 0xbc, 0x33, 0x3e, 0xf0,
    0x81, 0x5c, 0x27, 0xd9, 0xe1, 0xc4, 0x91, 0x31, 0x23, 0x72, 0xbd, 0x28, 0xc4, 0xab, 0x55, 0x1c,
];

fn verified_policy_digest(program: &[BpfInsn]) -> Option<[u8; 32]> {
    let mut hasher = Sha256::new();
    for &instruction in program {
        hasher.update(instruction.to_le_bytes());
    }
    let digest = hasher.finalize().into();
    (digest == QUALIFIER_POLICY_SHA256).then_some(digest)
}

/// Installs the pinned filter on the current thread and returns its digest
/// after the kernel accepts it. The bootstrap must exit on error.
///
/// # Errors
///
/// Returns an error if the program differs from the pin, if the kernel cannot
/// confirm support for process-wide kill, or if either installation step fails.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
))]
pub(crate) fn install_qualifier_filter() -> std::io::Result<[u8; 32]> {
    install_filter(0)
}

#[cfg(all(
    test,
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
))]
pub(in crate::vm) fn install_fixture_qualifier_filter() -> std::io::Result<[u8; 32]> {
    // Libtest runs the fixture on a worker. Synchronize the same pinned
    // program to its harness thread so the parent can inspect every task.
    install_filter(libc::SECCOMP_FILTER_FLAG_TSYNC)
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
))]
fn install_filter(flags: libc::c_ulong) -> std::io::Result<[u8; 32]> {
    use std::io;

    let program = qualifier_policy();
    let digest = verified_policy_digest(&program).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "qualifier seccomp pin mismatch")
    })?;
    let filter = libc::sock_fprog {
        len: u16::try_from(program.len()).map_err(io::Error::other)?,
        filter: program.as_ptr().cast_mut().cast(),
    };
    let action = KILL_PROCESS;
    // SAFETY: GET_ACTION_AVAIL reads one live u32. prctl takes four
    // unsigned-long values and no pointers for this option. SET_MODE_FILTER
    // reads the live C-layout sock_fprog and exactly len live C-layout
    // instructions. Both seccomp operations copy synchronously without
    // writing to the pointed-to data or retaining the pointers.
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
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1_u64, 0_u64, 0_u64, 0_u64) != 0 {
            return Err(io::Error::last_os_error());
        }
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            flags,
            std::ptr::addr_of!(filter),
        )
    };
    if result > 0 {
        return Err(io::Error::other("qualifier filter was not synchronized"));
    }
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(digest)
}

#[cfg(test)]
mod tests;
