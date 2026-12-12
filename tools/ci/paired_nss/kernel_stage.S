# ADR 0101 x86-64 initramfs PID 1. One position-independent .text section,
# no interpreter, libc, relocations, arguments from the kernel or shell.
.text
.equ MS_RDONLY, 1
.equ MS_NOSUID, 2
.equ MS_NODEV, 4
.equ MS_NOEXEC, 8
.equ MS_MOVE, 8192

.macro checked nr
    mov $\nr, %eax
    syscall
    test %rax, %rax
    jne .Lstop
.endm

.macro mount source target type flags options
    lea \source(%rip), %rdi
    lea \target(%rip), %rsi
    lea \type(%rip), %rdx
    mov $\flags, %r10d
    lea \options(%rip), %r8
    checked 165
.endm

    mov $39, %eax                   # getpid
    syscall
    cmp $1, %eax
    jne .Lstop
    mount .Ldevtmpfs .Ldev .Ldevtmpfs MS_NOSUID|MS_NOEXEC .Lprivate

    # Allow built-in virtio probes up to 200 x 50 ms in the guest.
    mov $200, %ebx
.Lprobe:
    lea .Lvda(%rip), %rdi
    xor %esi, %esi
    mov $21, %eax                   # access(F_OK)
    syscall
    test %rax, %rax
    jne .Lwait
    lea .Lvdb(%rip), %rdi
    mov $21, %eax
    syscall
    test %rax, %rax
    je .Ldisks
.Lwait:
    lea .Ldelay(%rip), %rdi
    checked 35                      # nanosleep, no remainder
    dec %ebx
    jne .Lprobe
.Lstop:
    mov $1, %edi
    mov $231, %eax                  # exit_group: PID 1 failure, panic=1
    syscall
    ud2

.Ldisks:
    mount .Lvda .Lroot .Lext4 MS_RDONLY .Lnoload
    mount .Lvdb .Laccounts .Lext4 MS_RDONLY|MS_NOSUID|MS_NODEV|MS_NOEXEC .Lnoload
    lea .Lroot(%rip), %rdi
    checked 80                      # chdir
    mount .Ldev .Lchilddev .Lempty MS_MOVE .Lempty
    mount .Ldot .Lslash .Lempty MS_MOVE .Lempty
    lea .Ldot(%rip), %rdi
    checked 161                     # chroot
    lea .Lslash(%rip), %rdi
    checked 80

    mount .Ltmpfs .Lrun .Ltmpfs MS_NOSUID|MS_NODEV .Lprivate
    mount .Ltmpfs .Lvar .Ltmpfs MS_NOSUID|MS_NODEV .Lprivate
    mount .Ltmpfs .Ltmp .Ltmpfs MS_NOSUID|MS_NODEV .Lsticky
    mount .Lprocfs .Lproc .Lprocfs MS_NOSUID|MS_NODEV|MS_NOEXEC .Lempty
    mount .Lsysfs .Lsys .Lsysfs MS_NOSUID|MS_NODEV|MS_NOEXEC .Lempty

    lea .Lsystemd(%rip), %rdi
    pushq $0
    mov %rsp, %rdx                  # envp = { NULL }
    push %rdi
    mov %rsp, %rsi                  # argv = { systemd, NULL }
    mov $59, %eax                   # execve, preserve PID 1
    syscall
    jmp .Lstop

.Ldelay:    .quad 0, 50000000
.Lvda:      .asciz "/dev/vda"
.Lvdb:      .asciz "/dev/vdb"
.Lroot:     .asciz "/newroot"
.Laccounts: .asciz "/newroot/etc/userdb"
.Lext4:     .asciz "ext4"
.Lnoload:   .asciz "noload"
.Ldevtmpfs: .asciz "devtmpfs"
.Ldev:      .asciz "/dev"
.Lchilddev: .asciz "dev"
.Ldot:      .asciz "."
.Lslash:    .asciz "/"
.Ltmpfs:    .asciz "tmpfs"
.Lrun:      .asciz "/run"
.Lvar:      .asciz "/var"
.Ltmp:      .asciz "/tmp"
.Lprivate:  .asciz "mode=0755"
.Lsticky:   .asciz "mode=1777"
.Lprocfs:   .asciz "proc"
.Lproc:     .asciz "/proc"
.Lsysfs:    .asciz "sysfs"
.Lsys:      .asciz "/sys"
.Lsystemd:  .asciz "/usr/lib/systemd/systemd"
.Lempty:    .byte 0
