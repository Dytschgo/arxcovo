/*
 * Real x86_64 static-PIE fixtures for verify_entry (ADR 0101, Proof 3).
 *
 * test_verify_entry_elf.py preprocesses this file once per variant with
 * -DVARIANT_<NAME> and links it with -nostdlib -static-pie. With no VARIANT_*
 * macro it builds the passing fixture: bounded immediate syscalls (getuid,
 * getpid), a helper that reads .rodata, refusal through exit_group(3) + ud2,
 * and a direct jmp to _start on success.
 *
 * The GATED_* variants add a reserved path: _arx_entry stores role token 1 in
 * arx_entry_gate on its success edge, and role_gate_dispatch (called from
 * _start) runs service_run only after loading the gate and seeing token 1.
 */
#if defined(VARIANT_GATED_OK) || defined(VARIANT_GATED_ROGUE_CALL) || \
    defined(VARIANT_GATED_ROGUE_WRITE) || defined(VARIANT_GATED_UNCHECKED) || \
    defined(VARIANT_GATED_WRONG_TOKEN) || defined(VARIANT_GATED_NE_BRANCH)
#define GATED 1
#endif

        .section .note.GNU-stack,"",@progbits

        .section .rodata
        .p2align 3
arx_const:
        .quad 0x41

        .section .data.rel.ro,"aw"
        .p2align 3
        .type rel_slot,@object
rel_slot:
        .quad _start
        .size rel_slot, 8

#if defined(VARIANT_IRELATIVE)
        .type ifunc_slot,@object
ifunc_slot:
        .quad arx_ifunc
        .size ifunc_slot, 8
#endif

#if defined(GATED)
        .data
        .p2align 3
        .type arx_entry_gate,@object
arx_entry_gate:
        .quad 0
        .size arx_entry_gate, 8
#endif

        .section .text.arx_entry,"ax",@progbits
        .globl _arx_entry
        .type _arx_entry,@function
_arx_entry:
#if defined(VARIANT_RELOC_READ)
        mov rel_slot(%rip), %rax          /* relocated pointer before validation */
        test %rax, %rax
        je .Lrefuse
#endif
#if defined(VARIANT_CALL_OUTSIDE)
        call app_helper                    /* libc / allocator stand-in */
#endif
#if defined(VARIANT_TLS)
        mov %fs:0x28, %rax                 /* stack canary / TLS */
#endif
#if defined(VARIANT_NONCONST_SYSCALL)
        mov %rdi, %rax
        syscall
#endif
#if defined(VARIANT_EXECVE)
        mov $59, %eax
        syscall
#endif
#if defined(VARIANT_INDIRECT_CALL)
        lea arx_check(%rip), %rax
        call *%rax
#endif
#if defined(VARIANT_INDIRECT_JMP)
        lea .Lrefuse(%rip), %rax
        jmp *%rax
#endif
        mov $102, %eax                     /* getuid */
        syscall
        test %eax, %eax
#if defined(VARIANT_CHECK_TO_APP)
        jne app_entry                      /* failed check jumps into application code */
#else
        jne .Lrefuse
#endif
        mov $39, %eax                      /* getpid */
        syscall
        call arx_check
        test %eax, %eax
        jne .Lrefuse
#if defined(GATED)
        movq $1, arx_entry_gate(%rip)      /* role token 1 on the success edge */
#endif
        jmp _start
        .size _arx_entry, .-_arx_entry

        .type arx_check,@function
arx_check:
        mov arx_const(%rip), %rax
        sub $0x41, %eax
        ret
        .size arx_check, .-arx_check

        /* The refusal sits last so a missing ud2 runs off the section. */
.Lrefuse:
#if defined(VARIANT_EXIT_STATUS_1)
        mov $1, %edi
#elif defined(VARIANT_EXIT_STATUS_REG)
        mov %eax, %edi
#else
        mov $3, %edi
#endif
#if !defined(VARIANT_NO_EXIT)
        mov $231, %eax                     /* exit_group */
        syscall
#endif
#if defined(VARIANT_REFUSAL_TO_START)
        jmp _start                         /* refusal continues into the handoff */
#elif defined(VARIANT_REFUSAL_TO_APP)
        jmp app_entry                      /* refusal continues into application code */
#elif !defined(VARIANT_NO_UD2) && !defined(VARIANT_NO_EXIT)
        ud2
#endif

        .text
        .globl _start
        .type _start,@function
_start:
#if defined(GATED)
        call role_gate_dispatch
#endif
        xor %edi, %edi
        mov $231, %eax
        syscall
        hlt
        .size _start, .-_start

        .type app_helper,@function
app_helper:
        xor %eax, %eax
        ret
        .size app_helper, .-app_helper

        .type app_entry,@function
app_entry:
        xor %eax, %eax
        ret
        .size app_entry, .-app_entry

#if defined(VARIANT_IRELATIVE)
        .type arx_resolver,@function
arx_resolver:
        lea app_helper(%rip), %rax
        ret
        .size arx_resolver, .-arx_resolver
        .globl arx_ifunc
        .type arx_ifunc,@gnu_indirect_function
        .set arx_ifunc, arx_resolver
#endif

#if defined(GATED)
        .type role_gate_dispatch,@function
role_gate_dispatch:
#if defined(VARIANT_GATED_UNCHECKED)
        call service_run                   /* no gate check at all */
#else
        mov arx_entry_gate(%rip), %rax
#if defined(VARIANT_GATED_WRONG_TOKEN)
        cmp $2, %rax                       /* checks another role's token */
#else
        cmp $1, %rax
#endif
#if defined(VARIANT_GATED_NE_BRANCH)
        je 1f                              /* runs the service when the gate is NOT 1 */
#else
        jne 1f
#endif
        call service_run
1:
#endif
        ret
        .size role_gate_dispatch, .-role_gate_dispatch

        .type service_run,@function
service_run:
        xor %eax, %eax
        ret
        .size service_run, .-service_run
#endif
#if defined(VARIANT_GATED_ROGUE_CALL)
        .type rogue,@function
rogue:
        call service_run                   /* reserved path without the role gate */
        ret
        .size rogue, .-rogue
#endif
#if defined(VARIANT_GATED_ROGUE_WRITE)
        .type rogue_writer,@function
rogue_writer:
        movq $1, arx_entry_gate(%rip)      /* forges the role token after the handoff */
        ret
        .size rogue_writer, .-rogue_writer
#endif
