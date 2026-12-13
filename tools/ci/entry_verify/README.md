# `verify_entry`: Proof 3 entry verifier

`verify_entry.py` is the independent ELF and machine-code verifier that the
[ADR 0101 Proof 3 decision](../../docs/adr/0101-limited-root-service-handshake.md#owner-decision-2026-12-13-d2-2-proof-3-entry-grounding-a1-and-b1)
requires. It audits a compiled x86_64 Linux static PIE (`arxd` and the
`arxcovo-b1` attestor once Proof 3 PR 2 lands). It checks that the code from
`e_entry` up to the success handoff to `_start` runs no relocation, libc,
allocator, TLS, constructor or Rust startup, and that every refusal is
`exit_group(3)` followed by `ud2`. The tool uses only the Python 3 standard
library.

```text
python3 -I -B tools/ci/entry_verify/verify_entry.py BINARY [--json]
    [--entry-symbol _arx_entry] [--handoff-symbol _start]
    [--entry-section .text.arx_entry]
    [--allow-gate-write-symbol SYM]
    [--gated-symbol SYM ...] [--role-gate-caller TARGET=CALLER ...]
    [--objdump PATH | --disassembly FILE]
```

Exit status 0 means every check passed. Status 1 means at least one violation,
and each one is printed as `FAIL <code> @<addr>: <detail>` or as JSON with
`--json`. Status 2 means the input cannot be audited: a malformed ELF, a missing
or inconsistent disassembly, or bad arguments.

## Checks

The ELF layer is a pure-Python ELF64 parser, so it runs on every OS. It checks:

- the ELF is ELF64 LSB, `EM_X86_64`, `ET_DYN` with `DF_1_PIE`, and has a
  non-zero `e_entry`;
- there is no `PT_INTERP` or `.interp` section;
- the dynamic section has no `DT_NEEDED`, `DT_RPATH`, `DT_RUNPATH`, `DT_AUDIT`,
  `DT_DEPAUDIT`, `DT_AUXILIARY`, `DT_FILTER`, `DT_VERNEED`, `DT_TEXTREL` or
  `DF_TEXTREL`;
- full RELRO is present: `PT_GNU_RELRO` and one of `DT_BIND_NOW`, `DF_BIND_NOW`
  or `DF_1_NOW`;
- `PT_GNU_STACK` is present without `PF_X`, and no `PT_LOAD` is both W and X;
- every dynamic and allocated relocation (`DT_RELA`, `DT_REL`, `DT_RELR`,
  `SHT_RELA`/`SHT_REL`/`SHT_RELR`) is `R_X86_64_RELATIVE` with no symbol and
  targets writable data. `DT_JMPREL`/PLT relocations, `R_X86_64_IRELATIVE`,
  text relocations and non-allocated relocation sections refuse;
- `.symtab` is present: `e_entry` equals `_arx_entry`, `_arx_entry` is an
  `STT_FUNC` inside the entry section, `_start` exists in code outside the
  entry section, and `e_entry` is neither `_start` nor a constructor or startup
  routine (`DT_INIT`, init arrays, `_dlstart`, `__libc_start_main` and others);
- the entry section is one non-empty, read-only `SHF_EXECINSTR` section inside
  one R+X, non-writable `PT_LOAD`, and no relocation targets it.

The code layer reads a GNU `objdump -d -z -w --insn-width=16` listing. It
checks the listing byte for byte against the file and requires contiguous
coverage of every audited section, so a stale, partial or zero-skipping listing
is refused. Starting at `e_entry`, the walk follows every path until it reaches
the direct `jmp _start` handoff or `exit_group(3)` followed by `ud2`. Calls are
followed into helpers, and a return site is walked only when the callee can
return. On those paths:

- every instruction lies in the entry section. A direct branch or call
  elsewhere refuses, except the unconditional `jmp _start` from
  `_arx_entry` itself;
- there is no indirect `call` or `jmp`, no `ret` in `_arx_entry` (helpers may
  `ret`), no recursion and no branch into the middle of an instruction;
- there is no `%fs`/`%gs` operand or prefix, no `int $0x80`, `sysenter`,
  `hlt`, `int3`, far transfer, TSX or other trap or privileged instruction,
  and no absolute memory operand;
- every RIP-relative operand, `lea` included, resolves into a readable,
  non-writable `PT_LOAD`. It must not touch a relocated slot, `.got`,
  `.got.plt`, `.init_array`, `.preinit_array`, `.fini_array`, `.dynamic`,
  `.data.rel.ro` or TLS. The only exception is `--allow-gate-write-symbol`: a
  `mov` store to that one writable object, immediately before the `jmp _start`
  in `_arx_entry`. The default is no exception;
- every `syscall` number is an immediate loaded into `%eax`/`%rax` in the same
  basic block. Only instructions with explicit register effects may sit in
  between. The number must be in the
  [allowlist](verify_entry.py) (`SYSCALL_ALLOWLIST`). `exit_group` must also
  have `%edi`/`%rdi` proven to be the immediate 3 and be followed directly by
  `ud2`. A `ud2` reached any other way refuses, and so does running off the end
  of the entry section;
- at least one `jmp _start` handoff is reachable.

With `--gated-symbol`, the verifier disassembles every executable section. It
refuses any direct call, jump or RIP-relative reference to a gated function
from a function other than its `--role-gate-caller`, and any relocated data
slot that holds a gated address. This is the
[ADR 0101](../../docs/adr/0101-limited-root-service-handshake.md) check that
`service run`, `stop-cleanup` and `b1-actor` are reachable only from their
role's entry success edge.

## Limits

A pass establishes the facts above and nothing more.

- The walk assumes the System V call and return discipline. A helper that
  rewrites its return address, or forms a pointer into writable data by
  register arithmetic on a read-only address, is outside what a static walk
  bounds. RIP-relative and absolute addressing are fully bounded. The PR 2
  entry source review covers register-relative accesses.
- Disassembly is GNU `objdump`'s linear sweep. In the entry section, the walk
  refuses any reachable address that is not an instruction boundary. Outside
  it, the gated-edge audit relies on the linear decode of every executable
  section.
- The final link must keep the entry section as its own output section. The
  default GNU ld script folds `.text.*` into `.text`. The fixtures link with
  `-Wl,--unique=.text.arx_entry`.

## Tests

- `test_verify_entry.py` runs everywhere, offline. It builds synthetic ELF64
  images with real x86_64 encodings and byte-identical listings
  (`synthetic_elf.py`).
- `test_verify_entry_elf.py` runs on Linux x86_64 only. It compiles
  `fixtures/entry_fixture.S` with the system `cc` into the passing static PIE
  and the ADR 0101 negative fixtures, then audits each one with the real
  `objdump`. It also runs the passing fixture once and expects exit status 3,
  or 0 as root. Without a toolchain it skips. CI sets
  `ARX_ENTRY_VERIFY_REQUIRE_ELF=1` so that a skip fails instead.

Both suites run in the `rust` job of `.github/workflows/ci.yml`. Live guest
behaviour is Proof 3 PR 3. Installed Linux host paths remain **unverified on
real hardware**.
