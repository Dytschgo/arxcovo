//! Marks the Linux `x86_64` musl build. Only there does the entry code run before
//! relocation, so only there must every entry function sit in `.text.arx_entry`.
fn main() {
    println!("cargo::rustc-check-cfg=cfg(arx_entry_text)");
    println!("cargo::rerun-if-changed=build.rs");
    let var = |name: &str| std::env::var(name).unwrap_or_default();
    if var("CARGO_CFG_TARGET_OS") == "linux"
        && var("CARGO_CFG_TARGET_ARCH") == "x86_64"
        && var("CARGO_CFG_TARGET_ENV") == "musl"
    {
        println!("cargo::rustc-cfg=arx_entry_text");
    }
}
