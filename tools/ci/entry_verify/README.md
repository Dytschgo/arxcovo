# `verify_entry`: Proof 3 entry verifier

`verify_entry.py` is the independent ELF and machine-code verifier that the
[ADR 0101 Proof 3 decision](../../../docs/adr/0101-limited-root-service-handshake.md#owner-decision-2026-12-13-d2-2-proof-3-entry-grounding-a1-and-b1)
requires. It audits a compiled x86_64 Linux static PIE (`arxd` and the
`arxcovo-b1` attestor once Proof 3 PR 2 lands). It checks that the code from
`e_entry` up to the success handoff to `_start` runs no relocation, libc,
allocator, TLS, constructor or Rust startup, and that every refusal is
`exit_group(3)` followed by `ud2`. With role gates it also checks that each
reserved path runs only after its own role's entry success edge. The tool uses
only the Python 3 standard library.

```text
python3 -I -B tools/ci/entry_verify/verify_entry.py BINARY [--json]
    [--entry-symbol _arx_entry] [--handoff-symbol _start]
    [--entry-section .text.arx_entry]
    [--allow-gate-write-symbol SYM]
    [--gated-symbol SYM ...] [--role-gate TARGET=CALLER:TOKEN ...]
    [--objdump PATH | --disassembly FILE]
```

Exit status 0 means every check passed. Status 1 means at least one violation,
and each one is printed as `FAIL <code> @<addr>: <detail>` or as JSON with
`--json`. Status 2 means the input cannot be audited: a malformed ELF, a missing
or inconsistent disassembly, or bad arguments. Inconsistent role-gate arguments
are bad arguments: a `--role-gate` target that is not a `--gated-symbol`, a
token outside `1..0x7fffffff`, a token shared by two targets, or role gates
without `--allow-gate-write-symbol`.

## ELF checks

The ELF layer is a pure-Python ELF64 parser, so it runs on every OS. It checks:

- the ELF is ELF64 LSB, `EM_X86_64`, `ET_DYN` with `DF_1_PIE`, and has a
  non-zero `e_entry`. `PT_DYNAMIC` must be present (`missing-dynamic`), since
  `DF_1_PIE` and `BIND_NOW` live there;
- there is no `PT_INTERP` or `.interp` section;
- the dynamic section has no `DT_NEEDED`, `DT_RPATH`, `DT_RUNPATH`, `DT_AUDIT`,
  `DT_DEPAUDIT`, `DT_AUXILIARY`, `DT_FILTER`, `DT_VERNEED`, `DT_TEXTREL` or
  `DF_TEXTREL`;
- full RELRO is present: `PT_GNU_RELRO` and one of `DT_BIND_NOW`, `DF_BIND_NOW`
  or `DF_1_NOW`. Each is checked whether or not `PT_DYNAMIC` exists;
- `PT_GNU_STACK` is present without `PF_X`, and no `PT_LOAD` is both W and X.
  No two `PT_LOAD` segments map the same virtual byte (`load-overlap`);
- every audited range is checked at every byte, not at its endpoints: it must
  be non-empty, covered by `PT_LOAD` memory with no unmapped gap, mapped by
  exactly one segment at each byte, and every covering segment must carry the
  required flags. Code ranges must also sit in one segment, within `p_filesz`;
- each relocation table (`DT_RELA`, `DT_REL`, `DT_RELR`) has a complete address,
  size and entry-size triple with the ELF64 entry size (24, 16, 8) and a whole
  number of entries. A partial or inconsistent triple is `reloc-metadata`.
  Allocated `SHT_RELA`/`SHT_REL`/`SHT_RELR` sections are read too. One view may
  name a slot only once (`reloc-duplicate`), and the dynamic and section views
  of a slot must agree on type, symbol and value (`reloc-conflict`). The two
  views must also describe the same table bytes per kind (RELA and REL extents
  merge when adjacent; RELR tables compare one by one) and hold exactly the
  same `(slot, type, symbol, value)` records (`reloc-view-mismatch`). For
  example, `DT_RELASZ = 0` beside a non-empty `.rela.dyn` refuses;
- every relocation is `R_X86_64_RELATIVE` with no symbol and targets writable
  data. `DT_JMPREL`/PLT relocations, `R_X86_64_IRELATIVE`, text relocations and
  non-allocated relocation sections refuse;
- `.symtab` is present: `e_entry` equals `_arx_entry`, `_arx_entry` is an
  `STT_FUNC` inside the entry section, `_start` exists in code outside the
  entry section, and `e_entry` is neither `_start` nor a constructor or startup
  routine (`DT_INIT`, init arrays, `_dlstart`, `__libc_start_main` and others);
- the entry section is one non-empty, read-only `SHF_EXECINSTR` section inside
  one R+X, non-writable `PT_LOAD`, within `p_filesz`, and no relocation targets
  it. Its `sh_offset` must be the file offset that `PT_LOAD` maps at its
  `sh_addr` (`entry-section-mapping`), so the audited bytes are the bytes the
  kernel runs. With a whole-binary audit, every other executable section must
  meet the same rule (`section-mapping`), and no two executable sections may
  overlap (`section-overlap`);
- `_start` lies inside one R+X, non-writable `PT_LOAD`, within `p_filesz`
  (`handoff-segment`).

`DT_RELR` and `SHT_RELR` are supported on purpose. Every RELR entry is an
`R_X86_64_RELATIVE`, which ADR 0101 permits, and current Linux toolchains emit
RELR with `-z pack-relative-relocs`. RELR and REL addends are the slot's
in-place file bytes. The verifier reads them for every check that needs a slot
value, including the gated-address check, and refuses a slot it cannot read
(`reloc-slot-unreadable`).

## Entry code checks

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
- every instruction is a recognised branch, `syscall`, `ud2` or one of an
  explicit allowlist of non-control-flow instructions: data movement, integer
  ALU, shifts and rotates, `cmp`/`test`/`set*`/`cmov*`, `lea`, `push`/`pop`,
  zero and sign extension, string instructions, SSE2 moves and integer compares, `nop`
  and `endbr64`. Anything else is `unknown-instruction`. `int $0x80`,
  `sysenter`, `hlt`, `int3`, far transfers, TSX and privileged instructions are
  `forbidden-instruction` or `legacy-syscall`;
- there is no indirect `call` or `jmp`, no `ret` in `_arx_entry` (helpers may
  `ret`), no recursion, no branch into the middle of an instruction, no
  `%fs`/`%gs` operand or prefix and no absolute memory operand;
- every RIP-relative operand, `lea` included, is checked over its exact byte
  width, taken from the size suffix, the register operand or the instruction
  (for example 16 for `movdqu`). An access whose width cannot be pinned is
  `operand-width-unknown`. Every byte of `[target, target + width)` must lie in
  readable, non-writable, file-backed `PT_LOAD` memory, mapped once and with no
  unmapped gap (`rip-unmapped`, `writable-access`, `rip-unreadable`,
  `load-overlap`, `rip-not-file-backed`). The range must not overlap a
  relocated slot, `.got`, `.got.plt`, `.init_array`, `.preinit_array`,
  `.fini_array`, `.dynamic`, `.data.rel.ro` or TLS;
- every `syscall` number is an immediate loaded into `%eax`/`%rax` in the same
  basic block. Only instructions with explicit register effects may sit in
  between. The number must be in the
  [allowlist](verify_entry.py) (`SYSCALL_ALLOWLIST`). `exit_group` must also
  have `%edi`/`%rdi` proven to be the immediate 3 and be followed directly by
  `ud2`. A `ud2` reached any other way refuses, and so does running off the end
  of the entry section;
- a refusal never continues into application code. If `exit_group` is not
  followed by `ud2`, the walk follows where control would go. Reaching `_start`,
  leaving the entry section or running off its end is
  `refusal-fallthrough-to-app`. A conditional branch whose target is `_start`
  or code outside the entry section is `check-branch-to-app`;
- at least one `jmp _start` handoff is reachable on a non-refusal path.

## Role gates and reserved paths

`--allow-gate-write-symbol SYM` names the gate object: a zero-initialised,
writable `STT_OBJECT` of 1, 2, 4 or 8 bytes outside every relocated slot and
protected section. In the entry section the only accepted reference to it is a
`mov` of an immediate token that covers exactly the whole object
(`gate-write-extent` otherwise) and sits directly before a root `jmp _start`
(`gate-write-misplaced` otherwise). The token must be one declared with
`--role-gate`, or non-zero when no role gate is declared (`gate-token-unknown`).
Each declared token must be written on at least one reachable success edge
(`gate-token-unwritten`). Because the store must be followed by the handoff
jmp, no refusal path can set a token. A handoff without a store leaves the gate
at zero, which is ordinary dispatch.

`--gated-symbol SYM` and `--role-gate TARGET=CALLER:TOKEN` audit every
executable section. The gate object or any gated symbol also turns on this
whole-binary audit:

- only `CALLER` may reach `TARGET`, by a direct call or jump to its start. Any
  other direct edge or RIP-relative reference is `gated-edge`. A caller that
  takes `TARGET`'s address is `role-gate-address-taken`. No relocated slot
  (`DT_RELA`, `DT_REL`, `DT_RELR` or a relocation section) may hold `TARGET`'s
  address (`gated-address-in-data`);
- nothing falls into `TARGET`. The check runs by virtual address across every
  executable section, so splitting code over two section names changes
  nothing. The last non-padding instruction before `TARGET` must be a `jmp`,
  `ret` or trap, or a trap (`int3`, `hlt`, `ud2`) must stop the bytes between
  it and `TARGET`. Listed `nop` padding and single-byte `0x90` bytes between
  sections slide on; any other byte between sections counts as a slide too.
  An unmapped or non-executable byte faults. A slide is `gated-fallthrough`.
  `TARGET` must also start at a listed instruction. Alignment padding after a
  `ret` or `jmp` is unreachable by fallthrough, but any branch, reference or
  relocated slot that points into that padding counts as reaching `TARGET`
  (`gated-edge`, `gated-address-in-data`);
- inside `CALLER`, a must-dataflow over its control-flow graph proves that every
  path to `TARGET` loaded the whole gate (`mov` or `movz` from its exact
  RIP-relative address) or compared it in memory, compared it with `TARGET`'s
  own token by `cmp $TOKEN`, and branched on equality (`je` taken or `jne` not
  taken). A path without that proof is `role-gate-unchecked`. A path after a
  different token's check is `role-gate-wrong-token`. A path on the inequality
  branch is `role-gate-inequal-branch`. Indirect transfers in `CALLER` are
  `role-gate-indirect`. An instruction outside the entry walk's allowlist is
  `role-gate-caller-unknown-instruction`, so the dataflow never guesses an
  instruction's effect. Code reaching `TARGET` that the dataflow cannot reach
  from `CALLER`'s entry is `role-gate-unreached`;
- outside the entry section, the gate is only read, by a role-gate caller, with
  a full-width load or compare. Any write, `lea` or other reference is
  `gate-reference`, and a relocated slot holding its address is
  `gate-address-in-data`. Nothing outside the entry section may reference the
  entry section or the padding just before it, and no code may fall or slide
  into its first byte under the same address-order rule as `TARGET`
  (`entry-section-reentered`). Nothing may enter a caller except at its start
  (`role-gate-caller-entered-mid`).

Without a `--role-gate`, any edge to a gated symbol refuses. This is the
[ADR 0101](../../../docs/adr/0101-limited-root-service-handshake.md) check that
`service run`, `stop-cleanup` and `b1-actor` are reachable only from the entry
success edge of their own role. Proof 3 PR 2 gives each role a distinct token,
written on that role's success edge.

## Limits

A pass establishes the facts above and nothing more.

- The walk assumes the System V call and return discipline. A helper that
  rewrites its return address, or forms a pointer into writable data by
  register arithmetic on a read-only address, is outside what a static walk
  bounds. RIP-relative and absolute addressing are fully bounded. The PR 2
  entry source review covers register-relative accesses.
- The gate audit bounds every RIP-relative and relocated reference to the gate.
  A write through a pointer built by register arithmetic, after the handoff, is
  outside it. No instruction or relocated slot may take the gate's address, so
  such a pointer needs arithmetic on an unrelated address.
- The verifier proves that a token was written on a success edge directly
  before the handoff. Which validation that edge follows is the PR 2 entry
  source review's job.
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
  `fixtures/entry_fixture.S` with the system `cc` into the passing static PIE,
  the gated fixture and the ADR 0101 negative fixtures, then audits each one
  with the real `objdump`. It also runs the passing fixture once and expects
  exit status 3, or 0 as root. Without a toolchain it skips. CI sets
  `ARX_ENTRY_VERIFY_REQUIRE_ELF=1` so that a skip fails instead.

Both suites run in the `rust` job of `.github/workflows/ci.yml`. Live guest
behaviour is Proof 3 PR 3. Installed Linux host paths remain **unverified on
real hardware**.
