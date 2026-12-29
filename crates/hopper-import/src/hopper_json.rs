//! Secret-free native Hopper collection JSON export and collision-safe re-import.

use std::collections::HashMap;

use hopper_core::{
    ApiRequest, COLLECTION_SCHEMA_VERSION, Collection, Environment, EnvironmentId, Folder,
    RequestId, TestCaseId,
};
use serde::Deserialize;

use crate::ImportError;

/// Options controlling secret-free native Hopper collection export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HopperExportOptions {
    /// When `true` (default), named environments are included with secret values stripped to `None`.
    /// When `false`, named environments are omitted entirely from the exported file.
    pub include_named_environments: bool,
}

impl Default for HopperExportOptions {
    fn default() -> Self {
        Self {
            include_named_environments: true,
        }
    }
}

/// Summary of secret, file-path, and environment sanitization performed during export or import.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HopperExportSummary {
    pub env_secrets_stripped: usize,
    pub auth_secrets_stripped: usize,
    pub named_environments_stripped: usize,
    pub file_paths_stripped: usize,
}

#[derive(Deserialize)]
struct SchemaProbe {
    schema_version: u32,
}

/// Exports `collection` as pretty Hopper JSON with **all** encrypted secret values stripped
/// to unset (`None`) while preserving original IDs (for clean Git diffs), variable key names,
/// and secret auth slots.
pub fn export_collection_secret_free(
    collection: &Collection,
    options: HopperExportOptions,
) -> Result<(String, HopperExportSummary), ImportError> {
    let mut sanitized = collection.clone();
    let mut named_environments_stripped = 0;

    if !options.include_named_environments {
        let env_ids: Vec<EnvironmentId> = sanitized
            .environments()
            .iter()
            .map(Environment::id)
            .collect();
        named_environments_stripped = env_ids.len();
        for env_id in env_ids {
            sanitized.remove_environment(env_id);
        }
    }

    let cleared = sanitized.clear_encrypted_secrets();
    let file_paths_stripped = sanitized.strip_local_file_paths();
    let summary = HopperExportSummary {
        env_secrets_stripped: cleared.env_secrets_cleared,
        auth_secrets_stripped: cleared.auth_secrets_cleared,
        named_environments_stripped,
        file_paths_stripped,
    };

    let mut json = serde_json::to_string_pretty(&sanitized)
        .map_err(|err| ImportError::ParseJson(err.to_string()))?;
    json.push('\n');
    Ok((json, summary))
}

/// Imports a Hopper collection JSON file, validating `schema_version`, defensively stripping
/// any encrypted secrets (foreign vault ciphertexts cannot be decrypted), and minting fresh
/// unique IDs so the imported collection never collides with existing collections in the workspace.
pub fn import_hopper_collection_json(
    raw: &str,
) -> Result<(Collection, HopperExportSummary), ImportError> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(ImportError::EmptyInput);
    }

    let probe: SchemaProbe =
        serde_json::from_str(trimmed).map_err(|err| ImportError::ParseJson(err.to_string()))?;
    if probe.schema_version != COLLECTION_SCHEMA_VERSION {
        return Err(ImportError::UnsupportedSchemaVersion {
            found: probe.schema_version,
            supported: COLLECTION_SCHEMA_VERSION,
        });
    }

    let mut parsed: Collection =
        serde_json::from_str(trimmed).map_err(|err| ImportError::ParseJson(err.to_string()))?;
    let cleared = parsed.clear_encrypted_secrets();
    let file_paths_stripped = parsed.strip_local_file_paths();
    let summary = HopperExportSummary {
        env_secrets_stripped: cleared.env_secrets_cleared,
        auth_secrets_stripped: cleared.auth_secrets_cleared,
        named_environments_stripped: 0,
        file_paths_stripped,
    };

    let fresh = clone_with_fresh_ids(&parsed)?;
    Ok((fresh, summary))
}

fn clone_with_fresh_ids(source: &Collection) -> Result<Collection, ImportError> {
    let mut out = Collection::new(source.name())?;
    out.set_description(source.description().map(str::to_owned));
    out.set_base_environment(source.base_environment().to_vec());
    out.set_auth(source.auth().clone());
    out.set_request_options(source.request_options().clone());
    out.set_proxy(source.proxy().clone());
    out.set_cookie_jar_enabled(source.cookie_jar_enabled());

    let mut env_id_map: HashMap<EnvironmentId, EnvironmentId> = HashMap::new();
    for env in source.environments() {
        let mut fresh_env = Environment::new(env.name())?;
        fresh_env.set_entries(env.entries().to_vec());
        env_id_map.insert(env.id(), fresh_env.id());
        out.add_environment(fresh_env);
    }
    if let Some(old_default) = source.default_environment_id()
        && let Some(&new_default) = env_id_map.get(&old_default)
    {
        out.set_default_environment(Some(new_default))?;
    }

    let mut req_id_map: HashMap<RequestId, RequestId> = HashMap::new();
    let mut case_id_map: HashMap<TestCaseId, TestCaseId> = HashMap::new();
    for folder in source.folders() {
        out.add_folder(clone_folder_fresh(
            folder,
            &mut req_id_map,
            &mut case_id_map,
        )?);
    }
    for req in source.requests() {
        out.add_request(clone_request_fresh(req, &mut req_id_map, &mut case_id_map)?);
    }
    out.set_tests(
        source
            .tests()
            .clone_with_remapped_ids(&req_id_map, &mut case_id_map),
    );
    Ok(out)
}

fn clone_folder_fresh(
    source: &Folder,
    req_id_map: &mut HashMap<RequestId, RequestId>,
    case_id_map: &mut HashMap<TestCaseId, TestCaseId>,
) -> Result<Folder, ImportError> {
    let mut folder = Folder::new(source.name())?;
    folder.set_environment_overrides(source.environment_overrides().to_vec());
    folder.set_auth(source.auth().clone());
    folder.set_request_options(source.request_options().clone());
    for sub in source.folders() {
        folder.add_folder(clone_folder_fresh(sub, req_id_map, case_id_map)?);
    }
    for req in source.requests() {
        folder.add_request(clone_request_fresh(req, req_id_map, case_id_map)?);
    }
    folder.set_tests(
        source
            .tests()
            .clone_with_remapped_ids(req_id_map, case_id_map),
    );
    Ok(folder)
}

fn clone_request_fresh(
    source: &ApiRequest,
    req_id_map: &mut HashMap<RequestId, RequestId>,
    case_id_map: &mut HashMap<TestCaseId, TestCaseId>,
) -> Result<ApiRequest, ImportError> {
    let mut req = ApiRequest::new(source.name(), source.method().clone(), source.url())?;
    req.set_description(source.description().map(str::to_owned));
    req.set_query_params(source.query_params().to_vec());
    req.set_headers(source.headers().to_vec());
    req.set_body(source.body().clone());
    req.set_auth(source.auth().clone());
    req.set_request_options(source.request_options().clone());
    req_id_map.insert(source.id(), req.id());
    req.set_tests(
        source
            .tests()
            .clone_with_remapped_ids(req_id_map, case_id_map),
    );
    Ok(req)
}
