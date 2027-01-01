//! Target selector resolution for `hopper-cli` delegating to `hopper_core::resolve_selector`.

use hopper_core::{
    AmbiguousCandidate, Collection, CollectionId, EnvironmentId, EnvironmentSelection, FolderId,
    RequestId, SelectorEntry, SelectorError, collect_collection_folder_selectors,
    collect_collection_request_selectors, resolve_selector,
};

use crate::error::CliError;

/// Resolves a collection selector (exact UUID or unique collection name) against `collections`.
pub fn resolve_collection<'a>(
    collections: &'a [Collection],
    selector: &str,
) -> Result<&'a Collection, CliError> {
    let entries: Vec<SelectorEntry<CollectionId>> = collections
        .iter()
        .map(|c| SelectorEntry {
            id: c.id(),
            short_name: c.name().to_owned(),
            relative_path: c.name().to_owned(),
            is_direct: true,
        })
        .collect();
    let id = resolve_selector(&entries, None, None, selector, CollectionId::from_uuid)
        .map_err(|err| map_selector_error("collection", err))?;
    collections
        .iter()
        .find(|c| c.id() == id)
        .ok_or_else(|| CliError::usage("not_found", format!("collection '{selector}' not found")))
}

/// Resolves a collection when `-c/--collection` is optional: if omitted, succeeds only when the
/// workspace contains a single collection (otherwise reports an actionable ambiguity error).
pub fn resolve_optional_collection<'a>(
    collections: &'a [Collection],
    selector: Option<&str>,
) -> Result<&'a Collection, CliError> {
    if let Some(sel) = selector {
        return resolve_collection(collections, sel);
    }
    match collections {
        [] => Err(CliError::failure(
            "no_collections",
            "no collections found in workspace",
        )),
        [only] => Ok(only),
        many => Err(CliError::ambiguous(
            "multiple collections exist in workspace; specify --collection <name-or-uuid>",
            many.iter()
                .map(|c| AmbiguousCandidate {
                    id: c.id().to_string(),
                    path: c.name().to_owned(),
                })
                .collect(),
        )),
    }
}

/// Resolves a folder inside `collection` by UUID, `./Name`, nested path, or unique short name.
pub fn resolve_folder(collection: &Collection, selector: &str) -> Result<FolderId, CliError> {
    let entries = collect_collection_folder_selectors(collection);
    resolve_selector(&entries, None, None, selector, FolderId::from_uuid)
        .map_err(|err| map_selector_error("folder", err))
}

/// Resolves a request inside `collection` (optionally scoped to `folder_id`) by UUID, `./Name`,
/// nested relative path, or unique short name (including slash-containing names like `GET /orders`).
pub fn resolve_request(
    collection: &Collection,
    folder_id: Option<FolderId>,
    selector: &str,
) -> Result<RequestId, CliError> {
    let entries = collect_collection_request_selectors(collection, folder_id);
    resolve_selector(&entries, None, None, selector, RequestId::from_uuid)
        .map_err(|err| map_selector_error("request", err))
}

/// Resolves a named environment inside `collection` by UUID or unique name.
pub fn resolve_named_environment(
    collection: &Collection,
    selector: &str,
) -> Result<EnvironmentId, CliError> {
    let entries: Vec<SelectorEntry<EnvironmentId>> = collection
        .environments()
        .iter()
        .map(|e| SelectorEntry {
            id: e.id(),
            short_name: e.name().to_owned(),
            relative_path: e.name().to_owned(),
            is_direct: true,
        })
        .collect();
    resolve_selector(&entries, None, None, selector, EnvironmentId::from_uuid)
        .map_err(|err| map_selector_error("environment", err))
}

/// Resolves an environment selector (`--env <name|uuid>` or `--base-only` or default) for `collection`.
pub fn resolve_environment_selection(
    collection: &Collection,
    env_selector: Option<&str>,
    base_only: bool,
) -> Result<(EnvironmentSelection, String), CliError> {
    if base_only {
        return Ok((EnvironmentSelection::BaseOnly, "Base Only".to_owned()));
    }
    if let Some(sel) = env_selector {
        let id = resolve_named_environment(collection, sel)?;
        let name = collection
            .find_environment(id)
            .map(|e| e.name().to_owned())
            .unwrap_or_else(|| id.to_string());
        return Ok((EnvironmentSelection::Named(id), name));
    }
    let label = collection
        .default_environment_id()
        .and_then(|id| collection.find_environment(id))
        .map(|e| e.name().to_owned())
        .unwrap_or_else(|| "Base Only".to_owned());
    Ok((EnvironmentSelection::Default, label))
}

fn map_selector_error(kind: &str, err: SelectorError) -> CliError {
    match err {
        SelectorError::UnknownUuid(s) => {
            CliError::usage("not_found", format!("unknown {kind} UUID '{s}'"))
        }
        SelectorError::OutsideScopeUuid(s) | SelectorError::OutsideScopeName(s) => {
            CliError::usage("not_found", format!("{kind} '{s}' is outside target scope"))
        }
        SelectorError::NotFoundDirect(s) => CliError::usage(
            "not_found",
            format!("{kind} '{s}' not found directly at root scope"),
        ),
        SelectorError::NotFound(s) => {
            CliError::usage("not_found", format!("{kind} '{s}' not found"))
        }
        SelectorError::AmbiguousDirect { target, candidates }
        | SelectorError::AmbiguousPath { target, candidates }
        | SelectorError::AmbiguousShortName { target, candidates } => CliError::ambiguous(
            format!(
                "ambiguous {kind} '{target}'; disambiguate with a relative path, './name', or UUID"
            ),
            candidates,
        ),
    }
}
