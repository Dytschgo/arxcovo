//! Authenticated foreground MCP server and a separate Unix execution library.
mod client_config;
pub mod config;
pub mod dashboard;
pub mod exec;
pub mod http;
pub mod local;
mod mcp;
#[cfg(any(test, target_os = "linux"))]
mod owner_exec;
mod security;
pub mod service;
pub mod store;
#[cfg(unix)]
pub(crate) mod unix_ffi;
pub mod vault;
pub mod vm;
pub(crate) mod win32;

pub mod cluster;
pub mod development;
#[cfg(any(unix, test))]
pub mod unix_shim;
