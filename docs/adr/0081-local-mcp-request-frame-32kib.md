# ADR 0081 · Local MCP request frames are 32 KiB

PR #418 (`0c8b27a6`) raises the local MCP request frame limit. Response
frames stay at 64 KiB. This supersedes the 8 KiB request cap in
[ADR 0008](0008-local-inventory-mcp.md),
[ADR 0009](0009-service-lifecycle-and-dedicated-execution.md) and
[ADR 0011](0011-scoped-activity-history.md). Those ADRs keep their
historical text and point here.

## Decision

`FRAME_LIMIT` in `crates/arxd/src/local.rs` changes from `8192` to
`32 * 1024` (32768 bytes), including the terminating newline.
`RESPONSE_LIMIT` stays `65536`.

Vault validation counts script bytes, `1..=MAX_SCRIPT`, with
`MAX_SCRIPT = 4096` in `crates/arx-guest`, and rejects NUL. A control byte
JSON-escapes as `\u00XX` (six bytes), so a 4 KiB script can occupy 24576
bytes before the JSON-RPC envelope. 32768 bytes leaves room for that
envelope and its newline. Framing now accepts the worst-case script, and
vault validation still applies the byte limit. Oversized and incomplete
frames are withheld.

The same `FRAME_LIMIT` bounds the daemon pump (`forward_checked`), the
stdio bridge (`forward` / `forward_bounded`) and the rmcp server line
length (`with_max_line_length`). The closed VM profile still adds
`REWRITE_GROWTH` on the SDK decoder only. That growth allowance is
unchanged.

This is not the HTTP body cap. `crates/arxd/README.md` still limits HTTP
bodies to 8192 bytes. The M2 acceptance relay keeps
`REQUEST_LIMIT = 8192` in `tools/acceptance/m2/acceptance-stdio.py`. That
relay is not a vault path.

## Verification

`bridge_frames_are_bounded_and_partial_frames_are_withheld` forwards a
frame of exactly `FRAME_LIMIT` bytes including the newline, and withholds
a larger frame (`frame too large`) and a partial frame (`incomplete
frame`). `bridge_forwards_worst_case_escaped_vault_script` forwards a
fully escaped 4 KiB script with a 48-byte name. `vault_mcp_auth_scope_validation_replay_and_declarations`
drives the same 4096-byte U+0001 script through `journey` and asserts
`ok == true`.

Opus review 1 of #418 (`affac54c…`) recorded the missing ADR as P3-S1.
This ADR closes that note. The review's P3-S2 remains: hosted CI skips the
medium-integrity DACL test because GitHub-hosted Windows runs at High
integrity. Live vault execution stays **unverified on real hardware**.
