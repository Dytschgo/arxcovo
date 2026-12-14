use super::{
    LOOKUP_NO_EXEC_POLICY_SHA256, SUPERVISOR_POLICY_SHA256, lookup_no_exec_policy,
    supervisor_policy, verified_lookup_digest, verified_policy_digest,
};

struct SeccompData {
    nr: u32,
    arch: u32,
    args: [u64; 6],
}

impl SeccompData {
    fn native(nr: u32) -> Self {
        Self {
            nr,
            arch: 0xc000_003e,
            args: [0; 6],
        }
    }

    fn call(nr: u32, args: &[u64]) -> Self {
        let mut data = Self::native(nr);
        data.args[..args.len()].copy_from_slice(args);
        data
    }

    fn to_le_bytes(&self) -> [u8; 64] {
        let mut bytes = [0; 64];
        bytes[..4].copy_from_slice(&self.nr.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.arch.to_le_bytes());
        // The instruction pointer occupies bytes 8..16 and is zero here.
        for (word, arg) in bytes[16..].chunks_exact_mut(8).zip(self.args) {
            word.copy_from_slice(&arg.to_le_bytes());
        }
        bytes
    }
}

/// Runs the exact instruction bytes. Each visited pc is recorded, so tests can
/// show that every instruction is reachable and every jump lands in bounds.
fn trace(data: &SeccompData, visited: &mut [bool; 26]) -> u32 {
    run(
        &supervisor_policy().map(super::BpfInsn::to_le_bytes),
        data,
        visited,
    )
}

/// Runs any exact instruction byte program, recording each visited pc.
fn run(instructions: &[[u8; 8]], data: &SeccompData, visited: &mut [bool]) -> u32 {
    assert_eq!(instructions.len(), visited.len());
    let data = data.to_le_bytes();
    let mut accumulator = 0;
    let mut pc = 0;
    loop {
        visited[pc] = true;
        let [code_lo, code_hi, jt, jf, k0, k1, k2, k3] = instructions[pc];
        let k = u32::from_le_bytes([k0, k1, k2, k3]);
        pc += 1;
        let code = u16::from_le_bytes([code_lo, code_hi]);
        // Only jumps may carry offsets; the kernel rejects stray fields.
        if !matches!(code, 0x15 | 0x35 | 0x45) {
            assert_eq!((jt, jf), (0, 0), "non-jump at {} has offsets", pc - 1);
        }
        match code {
            0x20 => {
                let offset = usize::try_from(k).unwrap();
                assert_eq!(offset % 4, 0);
                accumulator = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap());
            }
            0x15 => pc += usize::from(if accumulator == k { jt } else { jf }),
            0x35 => pc += usize::from(if accumulator >= k { jt } else { jf }),
            0x45 => pc += usize::from(if accumulator & k != 0 { jt } else { jf }),
            0x06 => return k,
            code => panic!("unexpected classic BPF opcode {code:#x}"),
        }
        assert!(pc < instructions.len(), "jump past the program end");
    }
}

fn interpret(data: &SeccompData) -> u32 {
    trace(data, &mut [false; 26])
}

const KILL: u32 = 0x8000_0000;
const ALLOW: u32 = 0x7fff_0000;
const EPERM: u32 = 0x0005_0001;

const PRCTL: u32 = 157;
const SECUREBITS: u64 = 28;
const AMBIENT: u64 = 47;
const HIGH: u64 = 1 << 32;
const NAMESPACE_BITS: [u64; 8] = [
    0x0000_0080, // CLONE_NEWTIME
    0x0002_0000, // CLONE_NEWNS
    0x0200_0000, // CLONE_NEWCGROUP
    0x0400_0000, // CLONE_NEWUTS
    0x0800_0000, // CLONE_NEWIPC
    0x1000_0000, // CLONE_NEWUSER
    0x2000_0000, // CLONE_NEWPID
    0x4000_0000, // CLONE_NEWNET
];

#[test]
fn the_reviewed_program_bytes_match_the_pin() {
    let mut program = supervisor_policy();
    assert_eq!(
        verified_policy_digest(&program),
        Some(SUPERVISOR_POLICY_SHA256)
    );
    program[24].k = ALLOW;
    assert_eq!(verified_policy_digest(&program), None);
}

#[test]
fn every_instruction_is_reached_and_ends_in_a_fixed_verdict() {
    let mut visited = [false; 26];
    let cases = [
        SeccompData {
            arch: 0x4000_0003,
            ..SeccompData::native(0)
        },
        SeccompData::native(0x4000_0000),
        SeccompData::native(512),
        SeccompData::native(511),
        SeccompData::call(PRCTL, &[28]),
        SeccompData::call(PRCTL, &[8, 0]),
        SeccompData::call(PRCTL, &[8, 1]),
        SeccompData::call(PRCTL, &[8, HIGH]),
        SeccompData::call(PRCTL, &[47, 2]),
        SeccompData::call(PRCTL, &[47, 1]),
        SeccompData::call(PRCTL, &[1]),
        SeccompData::native(272),
        SeccompData::native(308),
        SeccompData::call(56, &[0x1000_0011]),
        SeccompData::call(56, &[0x11]),
    ];
    let verdicts: Vec<_> = cases.iter().map(|c| trace(c, &mut visited)).collect();
    assert!(visited.iter().all(|&seen| seen), "unreached: {visited:?}");
    assert!(verdicts.iter().all(|v| [KILL, ALLOW, EPERM].contains(v)));
    // The program ends with its two shared verdicts.
    let program = supervisor_policy();
    assert_eq!((program[24].code, program[24].k), (0x06, EPERM));
    assert_eq!((program[25].code, program[25].k), (0x06, ALLOW));
}

#[test]
fn abi_guard_kills_compat_x32_and_legacy_x32_before_other_rules() {
    // AUDIT_ARCH_I386, AUDIT_ARCH_AARCH64 and an empty arch die even for the
    // numbers that x86-64 would allow or deny.
    for arch in [0x4000_0003, 0xc000_00b7, 0] {
        for nr in [0, PRCTL, 272, 308, 56] {
            let mut data = SeccompData::native(nr);
            data.arch = arch;
            assert_eq!(interpret(&data), KILL, "arch={arch:#x}, nr={nr}");
        }
    }
    // x32 numbers carry bit 30, including x32 prctl/unshare/setns/clone.
    for nr in [
        0x4000_0000,
        0x4000_0000 | PRCTL,
        0x4000_0110,
        0x4000_0202,
        u32::MAX,
    ] {
        assert_eq!(interpret(&SeccompData::native(nr)), KILL, "nr={nr:#x}");
    }
    for nr in 512..548 {
        assert_eq!(interpret(&SeccompData::native(nr)), KILL, "syscall {nr}");
    }
    for nr in [511, 548, 0x3fff_ffff] {
        assert_eq!(interpret(&SeccompData::native(nr)), ALLOW, "syscall {nr}");
    }
}

#[test]
fn securebits_are_refused_on_the_low_option_word_alone() {
    for high in [0, HIGH, 0xffff_ffff_0000_0000] {
        for value in [0, 1, 0x2f, u64::MAX] {
            let data = SeccompData::call(PRCTL, &[high | SECUREBITS, value]);
            assert_eq!(interpret(&data), EPERM, "option={:#x}", high | SECUREBITS);
        }
    }
    // A high word cannot impersonate the option: the kernel dispatches 1 here.
    assert_eq!(
        interpret(&SeccompData::call(PRCTL, &[(28 << 32) | 1])),
        ALLOW
    );
}

#[test]
fn only_the_zero_keep_caps_clear_is_allowed() {
    for high in [0, HIGH, 0xdead_beef_0000_0000] {
        assert_eq!(
            interpret(&SeccompData::call(PRCTL, &[high | 8, 0])),
            ALLOW,
            "option high={high:#x}"
        );
        for enable in [1, HIGH, HIGH | 1, 0x8000_0000_0000_0000, u64::MAX, 2] {
            let data = SeccompData::call(PRCTL, &[high | 8, enable]);
            assert_eq!(interpret(&data), EPERM, "KEEPCAPS({enable:#x})");
        }
    }
    // PR_GET_KEEPCAPS (7) and other arguments are untouched.
    assert_eq!(interpret(&SeccompData::call(PRCTL, &[7, 1])), ALLOW);
    assert_eq!(
        interpret(&SeccompData::call(PRCTL, &[8, 0, 1, 1, 1])),
        ALLOW
    );
}

#[test]
fn ambient_raise_is_refused_and_query_lower_clear_stay_allowed() {
    for high in [0, HIGH] {
        for cap in [0, 7, 8, 63, u64::MAX] {
            for raise in [2, HIGH | 2] {
                let data = SeccompData::call(PRCTL, &[high | AMBIENT, raise, cap]);
                assert_eq!(interpret(&data), EPERM, "RAISE({raise:#x}, {cap})");
            }
            for allowed in [1, 3, 4, 0, HIGH | 3] {
                let data = SeccompData::call(PRCTL, &[high | AMBIENT, allowed, cap]);
                assert_eq!(interpret(&data), ALLOW, "PR_CAP_AMBIENT({allowed:#x})");
            }
        }
    }
}

#[test]
fn ordinary_runner_prctl_calls_are_allowed() {
    // PR_CAPBSET_READ, PR_SET_NO_NEW_PRIVS, PR_GET_NO_NEW_PRIVS,
    // PR_GET_SECUREBITS, PR_SET_NAME and PR_GET_SECCOMP.
    for (option, arg) in [(23, 8), (38, 1), (39, 0), (27, 0), (15, 0), (21, 0)] {
        assert_eq!(interpret(&SeccompData::call(PRCTL, &[option, arg])), ALLOW);
    }
}

#[test]
fn unshare_and_setns_are_refused_in_every_form() {
    for args in [[0, 0], [0x1000_0000, 0], [u64::MAX, u64::MAX], [HIGH, 0]] {
        assert_eq!(interpret(&SeccompData::call(272, &args)), EPERM);
        assert_eq!(interpret(&SeccompData::call(308, &args)), EPERM);
    }
    // setns(-1, 0) is refused before the kernel would report EBADF.
    assert_eq!(
        interpret(&SeccompData::call(308, &[u64::from(u32::MAX), 0])),
        EPERM
    );
}

#[test]
fn legacy_clone_with_any_namespace_bit_is_refused() {
    let glibc_pthread_flags = 0x003d_0f00;
    let fork_flags = 0x0120_0011; // CHILD_SETTID | CHILD_CLEARTID | SIGCHLD
    for bit in NAMESPACE_BITS {
        for base in [0, 0x11, glibc_pthread_flags, fork_flags] {
            for high in [0, 0xffff_ffff_0000_0000] {
                let data = SeccompData::call(56, &[high | base | bit]);
                assert_eq!(interpret(&data), EPERM, "clone flag {bit:#x}");
            }
        }
    }
    let all = NAMESPACE_BITS.iter().fold(0, |all, bit| all | bit);
    assert_eq!(interpret(&SeccompData::call(56, &[all])), EPERM);
}

#[test]
fn thread_and_process_creation_and_exec_stay_allowed() {
    // clone without namespace bits, even with namespace bits in the ignored
    // high word, and with every other low-word bit set.
    let namespace_low = NAMESPACE_BITS.iter().fold(0, |all, bit| all | bit);
    for flags in [
        0x003d_0f00,
        0x0120_0011,
        0x11,
        0,
        namespace_low << 32,
        u64::from(u32::MAX) & !namespace_low,
    ] {
        assert_eq!(
            interpret(&SeccompData::call(56, &[flags])),
            ALLOW,
            "{flags:#x}"
        );
    }
    // fork, vfork, execve, execveat and clone3 with CLONE_INTO_CGROUP|PIDFD
    // behind its pointer; also capget, capset, socket, exit_group.
    for nr in [57, 58, 59, 322, 435, 125, 126, 41, 231] {
        let data = SeccompData::call(nr, &[0x1000_0000, 0x2000_0000]);
        assert_eq!(interpret(&data), ALLOW, "syscall {nr}");
    }
}

fn lookup(data: &SeccompData, visited: &mut [bool; 12]) -> u32 {
    run(
        &lookup_no_exec_policy().map(super::BpfInsn::to_le_bytes),
        data,
        visited,
    )
}

const EXECVE: u32 = 59;
const EXECVEAT: u32 = 322;

#[test]
fn the_lookup_no_exec_program_bytes_match_their_own_pin() {
    let mut program = lookup_no_exec_policy();
    assert_eq!(
        verified_lookup_digest(&program),
        Some(LOOKUP_NO_EXEC_POLICY_SHA256)
    );
    // Neither pin accepts the other program.
    assert_eq!(verified_policy_digest(&program), None);
    assert_eq!(verified_lookup_digest(&supervisor_policy()), None);
    program[11].k = ALLOW;
    assert_eq!(verified_lookup_digest(&program), None);
}

#[test]
fn the_lookup_filter_kills_every_exec_and_allows_everything_else() {
    let mut visited = [false; 12];
    for nr in [EXECVE, EXECVEAT] {
        assert_eq!(lookup(&SeccompData::native(nr), &mut visited), KILL);
        // Whatever the arguments.
        assert_eq!(
            lookup(&SeccompData::call(nr, &[1, 2, 3, u64::MAX]), &mut visited),
            KILL
        );
    }
    // x32 execve (520) and execveat (545), with or without the x32 bit, and
    // any other x32 number die; so does every foreign audit architecture.
    for nr in [0x4000_0208, 0x4000_0221, 520, 545, 0x4000_0000] {
        assert_eq!(lookup(&SeccompData::native(nr), &mut visited), KILL, "{nr}");
    }
    for arch in [0x4000_0003, 0xc000_00b7, 0] {
        for nr in [0, EXECVE, 11] {
            let data = SeccompData {
                arch,
                ..SeccompData::native(nr)
            };
            assert_eq!(lookup(&data, &mut visited), KILL);
        }
    }
    // Ordinary calls the lookup needs pass, including clone, prctl, unshare
    // and the neighbours of both exec numbers.
    for nr in [0, 1, 56, 58, 60, 157, 272, 321, 323, 435, 511, 548] {
        assert_eq!(
            lookup(&SeccompData::native(nr), &mut visited),
            ALLOW,
            "{nr}"
        );
    }
    assert!(visited.iter().all(|&seen| seen), "unreached: {visited:?}");
    let program = lookup_no_exec_policy();
    assert_eq!((program[10].code, program[10].k), (0x06, ALLOW));
    assert_eq!((program[11].code, program[11].k), (0x06, KILL));
}
