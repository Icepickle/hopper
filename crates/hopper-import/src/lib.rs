//! Open-standard importers and secret-free exporters for Hopper:
//! - cURL command import & redacted `Copy as cURL` export
//! - OpenAPI 3.0 / 3.1 & Swagger 2.0 (JSON / YAML) import with server/environment derivation
//! - Hopper secret-free native JSON collection export & collision-safe re-import

pub mod curl;
pub mod hopper_json;
pub mod openapi;

use hopper_core::DomainError;
use thiserror::Error;

pub use curl::{
    CurlShell, ParsedCurlRequest, export_request_as_curl, export_request_as_curl_for_shell,
    parse_curl,
};
pub use hopper_json::{
    HopperExportOptions, HopperExportSummary, export_collection_secret_free,
    import_hopper_collection_json,
};
pub use openapi::{
    OpenApiImportOverrides, OpenApiImportPreview, OpenApiServerPreview, parse_openapi_preview,
};

/// Errors produced by `hopper-import` parsers and exporters.
#[derive(Debug, Error)]
pub enum ImportError {
    #[error("input is empty")]
    EmptyInput,

    #[error("invalid cURL command: {0}")]
    InvalidCurl(String),

    #[error("failed to parse JSON document: {0}")]
    ParseJson(String),

    #[error("failed to parse YAML document: {0}")]
    ParseYaml(String),

    #[error("unsupported or invalid OpenAPI/Swagger specification: {0}")]
    UnsupportedSpec(String),

    #[error("unsupported Hopper collection schema version {found} (supported: {supported})")]
    UnsupportedSchemaVersion { found: u32, supported: u32 },

    #[error(transparent)]
    Domain(#[from] DomainError),
}
