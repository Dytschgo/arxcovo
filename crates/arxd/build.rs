//! Link the `arxd` static PIE with `_arx_entry` as its ELF entry and
//! the entry code in one `.text.arx_entry` output section (ADR 0101, Proof 3).
//!
//! The default GNU ld script folds `.text.*` into `.text`, and
//! `--unique=.text.arx_entry` would leave one output section per input
//! section. A small `INSERT` script instead collects every `.text.arx_entry`
//! input section into one output section after `.fini`, behind a `ud2` guard.
//! The rest of the default script is unchanged.
//!
//! On every target it also compiles the release `arxcovo-b1` and `arx-lookup`
//! digests (ADR 0101 Decision 4) into `OUT_DIR/release_digests.rs`; see
//! `build/release_digests.rs` for the environment rules.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[path = "build/release_digests.rs"]
mod release_digests;

/// Write the compiled release digests, or fail the build on an invalid or
/// incomplete release environment.
fn emit_release_digests(out: &Path) {
    println!("cargo::rerun-if-changed=build/release_digests.rs");
    for name in [
        release_digests::RELEASE,
        release_digests::B1,
        release_digests::LOOKUP,
    ] {
        println!("cargo::rerun-if-env-changed={name}");
    }
    let value = |name: &str| env::var_os(name);
    let (b1, lookup) = release_digests::digests(
        value(release_digests::RELEASE).as_deref(),
        value(release_digests::B1).as_deref(),
        value(release_digests::LOOKUP).as_deref(),
    )
    .unwrap_or_else(|message| panic!("arxd release digests: {message}"));
    fs::write(
        out.join("release_digests.rs"),
        release_digests::render(b1, lookup),
    )
    .expect("write the compiled release digests");
}

// Only the `arxd` binary: the package's other binaries, the library tests and
// the integration tests keep the ordinary `_start` entry and never read the
// gate. Cargo also applies `rustc-link-arg-bin` to the `arxd` binary's own
// unit-test harness, which therefore keeps `arx_entry_arxd!()` (`main.rs`).
const BIN: &str = "arxd";

const SCRIPT: &str = "\
SECTIONS
{
  .text.arx_entry_guard : { KEEP(*(.text.arx_entry_guard)) }
  .text.arx_entry : { *(.text.arx_entry) }
}
INSERT AFTER .fini;
";

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=RUSTC_LINKER");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    emit_release_digests(&out);
    let var = |name: &str| env::var(name).unwrap_or_default();
    if var("CARGO_CFG_TARGET_OS") != "linux"
        || var("CARGO_CFG_TARGET_ARCH") != "x86_64"
        || var("CARGO_CFG_TARGET_ENV") != "musl"
    {
        return;
    }
    let script = out.join("arx-entry.ld");
    fs::write(&script, SCRIPT).expect("write the entry linker script");
    // A bare lld linker takes linker flags directly; the default `cc` driver
    // takes them through -Wl.
    let lld = env::var_os("RUSTC_LINKER").is_some_and(|linker| {
        Path::new(&linker)
            .file_stem()
            .is_some_and(|stem| stem.to_string_lossy().contains("lld"))
    });
    let args = if lld {
        [
            "--entry=_arx_entry".to_owned(),
            "-zrelro".to_owned(),
            "-znow".to_owned(),
            format!("-T{}", script.display()),
        ]
    } else {
        [
            "-Wl,-e,_arx_entry".to_owned(),
            "-Wl,-z,relro".to_owned(),
            "-Wl,-z,now".to_owned(),
            format!("-Wl,-T,{}", script.display()),
        ]
    };
    for arg in args {
        println!("cargo::rustc-link-arg-bin={BIN}={arg}");
    }
}
