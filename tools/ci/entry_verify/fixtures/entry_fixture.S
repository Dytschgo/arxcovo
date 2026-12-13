/*
 * Real x86_64 static-PIE fixtures for verify_entry (ADR 0101, Proof 3).
 *
 * test_verify_entry_elf.py preprocesses this file once per variant with
 * -DVARIANT_<NAME> and links it with -nostdlib -static-pie. With no VARIANT_*
 * macro it builds the passing fixture: bounded immediate syscalls (getuid,
 * getpid), a helper that reads .rodata, refusal through exit_group(3) + ud2,
 * and a direct jmp to _start on success.
 */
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

#if defined(VARIANT_GATED_OK) || defined(VARIANT_GATED_ROGUE)
        .data
        .p2align 3
        .type arx_gate,@object
arx_gate:
        .quad 0
        .size arx_gate, 8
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
        jne .Lrefuse
        mov $39, %eax                      /* getpid */
        syscall
        call arx_check
        test %eax, %eax
        jne .Lrefuse
#if defined(VARIANT_GATED_OK) || defined(VARIANT_GATED_ROGUE)
        movb $1, arx_gate(%rip)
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
#if !defined(VARIANT_NO_UD2) && !defined(VARIANT_NO_EXIT)
        ud2
#endif

        .text
        .globl _start
        .type _start,@function
_start:
#if defined(VARIANT_GATED_OK) || defined(VARIANT_GATED_ROGUE)
        call role_gate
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

#if defined(VARIANT_GATED_OK) || defined(VARIANT_GATED_ROGUE)
        .type role_gate,@function
role_gate:
        call service_run
        ret
        .size role_gate, .-role_gate

        .type service_run,@function
service_run:
        xor %eax, %eax
        ret
        .size service_run, .-service_run
#endif
#if defined(VARIANT_GATED_ROGUE)
        .type rogue,@function
rogue:
        jmp service_run
        .size rogue, .-rogue
#endif
