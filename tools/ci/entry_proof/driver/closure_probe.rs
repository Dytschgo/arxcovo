//! ADR 0101 D2-3 item 2 launch-closure probe (static musl, host side only).
//!
//! Linked against the stage-1 `arxcovo-b1` library of the triggering commit
//! (`--extern arxcovo_b1`), it prints the product's own
//! `arxcovo_b1::protocol::launch_closure` over two raw digests given as 64
//! lowercase hex digits each: the sealed read-back B1 and `arxd` images. The
//! host compares the line with its independent Python v3 encoder. It reads no
//! file, opens nothing and never runs in the guest.

use std::io::Write;

fn digest(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 || !bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in bytes.chunks_exact(2).enumerate() {
        let nibble = |b: u8| {
            if b.is_ascii_digit() {
                b - b'0'
            } else {
                b - b'a' + 10
            }
        };
        out[i] = nibble(pair[0]) << 4 | nibble(pair[1]);
    }
    Some(out)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(b1), Some(arxd)) = (
        args.first().and_then(|a| digest(a)),
        args.get(1).and_then(|a| digest(a)),
    ) else {
        std::process::exit(2);
    };
    if args.len() != 2 {
        std::process::exit(2);
    }
    let closure = arxcovo_b1::protocol::launch_closure(&b1, &arxd);
    let line: String = closure
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
        + "\n";
    let mut out = std::io::stdout().lock();
    if out
        .write_all(line.as_bytes())
        .and_then(|()| out.flush())
        .is_err()
    {
        std::process::exit(1);
    }
}
