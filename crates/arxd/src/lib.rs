//! Authenticated foreground MCP server and a separate Unix execution library.
#[cfg(feature = "full")]
mod client_config;
#[cfg(feature = "full")]
pub mod config;
#[cfg(feature = "full")]
pub mod dashboard;
#[cfg(feature = "full")]
pub mod exec;
#[cfg(feature = "full")]
pub mod http;
#[cfg(feature = "full")]
pub mod local;
#[cfg(feature = "full")]
mod mcp;
#[cfg(feature = "full")]
mod owner_exec;
#[cfg(feature = "full")]
mod security;
#[cfg(any(feature = "full", target_os = "linux"))]
pub mod service;
#[cfg(feature = "full")]
pub mod store;
#[cfg(all(unix, any(feature = "full", target_os = "linux")))]
#[cfg_attr(not(feature = "full"), allow(dead_code))]
pub(crate) mod unix_ffi;
#[cfg(feature = "full")]
pub mod vault;
#[cfg(feature = "full")]
pub mod vm;
#[cfg(feature = "full")]
pub(crate) mod win32;

#[cfg(feature = "full")]
pub mod cluster;
#[cfg(feature = "full")]
pub mod development;
#[cfg(any(unix, test))]
#[cfg(feature = "full")]
pub mod unix_shim;

#[cfg(all(
    test,
    feature = "full",
    any(target_os = "windows", target_os = "linux")
))]
mod perf;
