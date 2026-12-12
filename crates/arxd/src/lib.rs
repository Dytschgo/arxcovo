//! Authenticated foreground MCP server and a separate Unix execution library.
mod client_config;
pub mod config;
pub mod dashboard;
pub mod exec;
pub mod http;
pub mod local;
mod mcp;
mod owner_exec;
mod security;
pub mod service;
pub mod store;
#[cfg(unix)]
pub(crate) mod unix_ffi;
pub mod vault;
pub mod vm;
pub(crate) mod win32;

#[cfg(all(
    test,
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "musl",
    target_feature = "crt-static"
))]
mod static_sqlite_tests;

pub mod cluster;
pub mod development;
#[cfg(any(unix, test))]
pub mod unix_shim;
