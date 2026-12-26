//! Hyper + rustls HTTP/1.1 & HTTP/2 executor adapter with per-phase timing telemetry.

pub mod client;
pub(crate) mod decompress;
pub(crate) mod proxy;
mod tls;

pub use client::HyperHttpExecutor;
