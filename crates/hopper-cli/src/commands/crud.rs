//! `hopper-cli collection | folder | request` CRUD and `request assert add` commands.

use std::io::{BufRead, Write};
use std::path::Path;

use hopper_core::{
    ApiRequest, AssertionRule, Collection, CollectionStore, DurationMatcher, Folder, HttpMethod,
    KeyValueEntry, RequestBody, StatusMatcher, StringMatcher, TestExpr, TreeNodeRef, ValueMatcher,
    analyze_delete_impact, prune_newly_broken_test_references, validate_assertion_rule,
};
use hopper_storage::LocalCollectionStore;
use serde::Serialize;

use crate::args::{
    CollectionAction, CollectionCommandArgs, FolderAction, FolderCommandArgs, OutputFormat,
    RequestAction, RequestAssertAction, RequestCommandArgs,
};
use crate::commands::tree::{CleanupSummaryJson, MutationImpactJson, render_mutation_impact_text};
use crate::commands::{
    CommandContext, count_collection_runnable_tests, load_workspace_collections, warn_load_errors,
};
use crate::error::{CliError, EXIT_FAILURE, EXIT_OK};
use crate::output::JsonEnvelope;
use crate::selector::{
    resolve_collection, resolve_folder, resolve_optional_collection, resolve_request,
};
use crate::vault::open_workspace_vault;

#[derive(Debug, Serialize)]
struct CollectionItemJson {
    id: String,
    name: String,
    revision: u64,
    folders: usize,
    requests: usize,
    environments: usize,
    runnable_tests: usize,
}

#[derive(Debug, Serialize)]
struct DeleteNodeResultJson {
    dry_run: bool,
    deleted: bool,
    kind: &'static str,
    id: String,
    name: String,
    collection_id: String,
    impact: MutationImpactJson,
    pruned: Option<CleanupSummaryJson>,
}

// ---------------------------------------------------------------------------
// collection
// ---------------------------------------------------------------------------

pub async fn execute_collection<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    args: &CollectionCommandArgs,
) -> Result<u8, CliError> {
    match &args.action {
        CollectionAction::Create { name, description } => {
            let vault =
                open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, false)
                    .await?;
            if !vault.status.is_writable() {
                return Err(CliError::failure(
                    "vault_locked",
                    "workspace vault is locked read-only; unlock the vault before creating collections",
                ));
            }
            let mut col = Collection::new(name.trim())
                .map_err(|err| CliError::usage("invalid_name", err.to_string()))?;
            if let Some(desc) = description {
                col.set_description(Some(desc.clone()));
            }
            let store = LocalCollectionStore::new(ctx.workspace_dir);
            store
                .save(&col)
                .await
                .map_err(|err| CliError::failure("storage_error", err.to_string()))?;

            let item = to_collection_item_json(&col);
            emit_result(
                ctx,
                "collection.create",
                &item,
                &format!("Created collection '{}' ({}).", item.name, item.id),
            )?;
            Ok(EXIT_OK)
        }
        CollectionAction::List => {
            let _vault =
                open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, true)
                    .await?;
            let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
            warn_load_errors(&load_errors, ctx.quiet, ctx.stderr);
            let items: Vec<CollectionItemJson> =
                collections.iter().map(to_collection_item_json).collect();

            match ctx.format {
                OutputFormat::Json => {
                    let json = JsonEnvelope::new("collection.list", &items).to_json_pretty()?;
                    writeln!(ctx.stdout, "{json}")
                        .map_err(|err| CliError::failure("io_error", err.to_string()))?;
                }
                OutputFormat::Text | OutputFormat::Junit => {
                    if items.is_empty() {
                        writeln!(ctx.stdout, "(no collections found)")
                            .map_err(|err| CliError::failure("io_error", err.to_string()))?;
                    } else {
                        for item in &items {
                            writeln!(
                                ctx.stdout,
                                "{} ({}) — {} folder(s), {} request(s), {} env(s), {} test(s)",
                                item.name,
                                item.id,
                                item.folders,
                                item.requests,
                                item.environments,
                                item.runnable_tests
                            )
                            .map_err(|err| CliError::failure("io_error", err.to_string()))?;
                        }
                    }
                }
            }
            Ok(EXIT_OK)
        }
        CollectionAction::Rename {
            collection,
            new_name,
        } => {
            let vault =
                open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, false)
                    .await?;
            if !vault.status.is_writable() {
                return Err(CliError::failure(
                    "vault_locked",
                    "workspace vault is locked read-only; unlock the vault before renaming collections",
                ));
            }
            let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
            warn_load_errors(&load_errors, ctx.quiet, ctx.stderr);
            let mut target = resolve_collection(&collections, collection)?.clone();
            let old_name = target.name().to_owned();
            target
                .rename(new_name.trim())
                .map_err(|err| CliError::usage("invalid_name", err.to_string()))?;
            target.bump_revision();
            LocalCollectionStore::new(ctx.workspace_dir)
                .save(&target)
                .await
                .map_err(|err| CliError::failure("storage_error", err.to_string()))?;

            let item = to_collection_item_json(&target);
            emit_result(
                ctx,
                "collection.rename",
                &item,
                &format!(
                    "Renamed collection '{}' -> '{}' ({}).",
                    old_name, item.name, item.id
                ),
            )?;
            Ok(EXIT_OK)
        }
        CollectionAction::Delete {
            collection,
            dry_run,
            yes,
        } => {
            let vault =
                open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, false)
                    .await?;
            let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
            warn_load_errors(&load_errors, ctx.quiet, ctx.stderr);
            let target = resolve_collection(&collections, collection)?;
            let id = target.id();
            let name = target.name().to_owned();

            #[derive(Serialize)]
            struct DeleteColJson {
                dry_run: bool,
                deleted: bool,
                id: String,
                name: String,
            }

            if *dry_run {
                let payload = DeleteColJson {
                    dry_run: true,
                    deleted: false,
                    id: id.to_string(),
                    name: name.clone(),
                };
                emit_result(
                    ctx,
                    "collection.delete",
                    &payload,
                    &format!("Would delete collection '{name}' ({id})."),
                )?;
                return Ok(EXIT_OK);
            }

            if !yes {
                return Err(CliError::usage(
                    "confirmation_required",
                    "pass --yes to confirm deleting a collection (or --dry-run to preview)",
                ));
            }
            if !vault.status.is_writable() {
                return Err(CliError::failure(
                    "vault_locked",
                    "workspace vault is locked read-only; unlock the vault before deleting collections",
                ));
            }

            LocalCollectionStore::new(ctx.workspace_dir)
                .delete(id)
                .await
                .map_err(|err| CliError::failure("storage_error", err.to_string()))?;

            let payload = DeleteColJson {
                dry_run: false,
                deleted: true,
                id: id.to_string(),
                name: name.clone(),
            };
            emit_result(
                ctx,
                "collection.delete",
                &payload,
                &format!("Deleted collection '{name}' ({id})."),
            )?;
            Ok(EXIT_OK)
        }
    }
}

// ---------------------------------------------------------------------------
// folder
// ---------------------------------------------------------------------------

pub async fn execute_folder<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    args: &FolderCommandArgs,
) -> Result<u8, CliError> {
    match &args.action {
        FolderAction::Add {
            name,
            collection,
            parent,
        } => {
            let vault =
                open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, false)
                    .await?;
            if !vault.status.is_writable() {
                return Err(CliError::failure(
                    "vault_locked",
                    "workspace vault is locked read-only; unlock the vault before adding folders",
                ));
            }
            let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
            warn_load_errors(&load_errors, ctx.quiet, ctx.stderr);
            let mut col = resolve_optional_collection(&collections, collection.as_deref())?.clone();
            let folder = Folder::new(name.trim())
                .map_err(|err| CliError::usage("invalid_name", err.to_string()))?;
            let fid = folder.id();
            let fname = folder.name().to_owned();

            let parent_id = if let Some(p_sel) = parent.as_deref() {
                let pid = resolve_folder(&col, p_sel)?;
                col.find_folder_mut(pid)
                    .ok_or_else(|| CliError::usage("not_found", "parent folder not found"))?
                    .add_folder(folder);
                Some(pid)
            } else {
                col.add_folder(folder);
                None
            };

            col.bump_revision();
            LocalCollectionStore::new(ctx.workspace_dir)
                .save(&col)
                .await
                .map_err(|err| CliError::failure("storage_error", err.to_string()))?;

            #[derive(Serialize)]
            struct FolderJson {
                collection_id: String,
                parent_folder_id: Option<String>,
                id: String,
                name: String,
            }
            let payload = FolderJson {
                collection_id: col.id().to_string(),
                parent_folder_id: parent_id.map(|id| id.to_string()),
                id: fid.to_string(),
                name: fname.clone(),
            };
            emit_result(
                ctx,
                "folder.add",
                &payload,
                &format!("Added folder '{fname}' ({fid}) in '{}'.", col.name()),
            )?;
            Ok(EXIT_OK)
        }
        FolderAction::Rename {
            folder,
            new_name,
            collection,
        } => {
            let vault =
                open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, false)
                    .await?;
            if !vault.status.is_writable() {
                return Err(CliError::failure(
                    "vault_locked",
                    "workspace vault is locked read-only; unlock the vault before renaming folders",
                ));
            }
            let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
            warn_load_errors(&load_errors, ctx.quiet, ctx.stderr);
            let mut col = resolve_optional_collection(&collections, collection.as_deref())?.clone();
            let fid = resolve_folder(&col, folder)?;
            let f = col
                .find_folder_mut(fid)
                .ok_or_else(|| CliError::usage("not_found", "folder not found"))?;
            let old_name = f.name().to_owned();
            f.rename(new_name.trim())
                .map_err(|err| CliError::usage("invalid_name", err.to_string()))?;
            let updated_name = f.name().to_owned();
            col.bump_revision();
            LocalCollectionStore::new(ctx.workspace_dir)
                .save(&col)
                .await
                .map_err(|err| CliError::failure("storage_error", err.to_string()))?;

            #[derive(Serialize)]
            struct RenameJson {
                collection_id: String,
                id: String,
                name: String,
            }
            let payload = RenameJson {
                collection_id: col.id().to_string(),
                id: fid.to_string(),
                name: updated_name.clone(),
            };
            emit_result(
                ctx,
                "folder.rename",
                &payload,
                &format!("Renamed folder '{old_name}' -> '{updated_name}' ({fid})."),
            )?;
            Ok(EXIT_OK)
        }
        FolderAction::Delete {
            folder,
            collection,
            dry_run,
            force,
            prune_broken,
        } => {
            delete_tree_node(
                ctx,
                collection.as_deref(),
                folder,
                true,
                *dry_run,
                *force,
                *prune_broken,
            )
            .await
        }
    }
}

// ---------------------------------------------------------------------------
// request
// ---------------------------------------------------------------------------

pub async fn execute_request<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    args: &RequestCommandArgs,
) -> Result<u8, CliError> {
    match &args.action {
        RequestAction::Add {
            name,
            collection,
            folder,
            method,
            url,
            description,
            headers,
            query_params,
            body,
            body_file,
            content_type,
        } => {
            let vault =
                open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, false)
                    .await?;
            if !vault.status.is_writable() {
                return Err(CliError::failure(
                    "vault_locked",
                    "workspace vault is locked read-only; unlock the vault before adding requests",
                ));
            }
            let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
            warn_load_errors(&load_errors, ctx.quiet, ctx.stderr);
            let mut col = resolve_optional_collection(&collections, collection.as_deref())?.clone();

            let parsed_method = parse_http_method(method)?;
            let mut req = ApiRequest::new(name.trim(), parsed_method, url.trim())
                .map_err(|err| CliError::usage("invalid_request", err.to_string()))?;
            if let Some(desc) = description {
                req.set_description(Some(desc.clone()));
            }
            if !headers.is_empty() {
                req.set_headers(parse_headers(headers)?);
            }
            if !query_params.is_empty() {
                req.set_query_params(parse_query_params(query_params)?);
            }
            if let Some(req_body) = load_request_body(
                body.as_deref(),
                body_file.as_deref(),
                content_type.as_deref(),
            )
            .await?
            {
                req.set_body(req_body);
            }

            let rid = req.id();
            let rname = req.name().to_owned();
            let rmethod = req.method().as_str().to_owned();
            let rurl = req.url().to_owned();

            let folder_id = if let Some(f_sel) = folder.as_deref() {
                let fid = resolve_folder(&col, f_sel)?;
                col.find_folder_mut(fid)
                    .ok_or_else(|| CliError::usage("not_found", "folder not found"))?
                    .add_request(req);
                Some(fid)
            } else {
                col.add_request(req);
                None
            };

            col.bump_revision();
            LocalCollectionStore::new(ctx.workspace_dir)
                .save(&col)
                .await
                .map_err(|err| CliError::failure("storage_error", err.to_string()))?;

            #[derive(Serialize)]
            struct RequestJson {
                collection_id: String,
                folder_id: Option<String>,
                id: String,
                name: String,
                method: String,
                url: String,
            }
            let payload = RequestJson {
                collection_id: col.id().to_string(),
                folder_id: folder_id.map(|id| id.to_string()),
                id: rid.to_string(),
                name: rname.clone(),
                method: rmethod.clone(),
                url: rurl.clone(),
            };
            emit_result(
                ctx,
                "request.add",
                &payload,
                &format!("Added [{rmethod}] '{rname}' ({rid}) -> {rurl}."),
            )?;
            Ok(EXIT_OK)
        }
        RequestAction::Update {
            request,
            collection,
            name,
            description,
            method,
            url,
            headers,
            body,
            body_file,
            clear_body,
            content_type,
        } => {
            let vault =
                open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, false)
                    .await?;
            if !vault.status.is_writable() {
                return Err(CliError::failure(
                    "vault_locked",
                    "workspace vault is locked read-only; unlock the vault before updating requests",
                ));
            }
            let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
            warn_load_errors(&load_errors, ctx.quiet, ctx.stderr);
            let mut col = resolve_optional_collection(&collections, collection.as_deref())?.clone();
            let rid = resolve_request(&col, None, request)?;

            let loaded_body = if *clear_body {
                Some(RequestBody::None)
            } else {
                load_request_body(
                    body.as_deref(),
                    body_file.as_deref(),
                    content_type.as_deref(),
                )
                .await?
            };
            let parsed_headers = if !headers.is_empty() {
                Some(parse_headers(headers)?)
            } else {
                None
            };
            let parsed_method = method.as_deref().map(parse_http_method).transpose()?;

            let req = col
                .find_request_mut(rid)
                .ok_or_else(|| CliError::usage("not_found", "request not found"))?;
            if let Some(new_name) = name {
                req.rename(new_name.trim())
                    .map_err(|err| CliError::usage("invalid_name", err.to_string()))?;
            }
            if let Some(desc) = description {
                req.set_description(if desc.is_empty() {
                    None
                } else {
                    Some(desc.clone())
                });
            }
            if let Some(m) = parsed_method {
                req.set_method(m);
            }
            if let Some(u) = url {
                req.set_url(u.trim());
            }
            if let Some(h) = parsed_headers {
                req.set_headers(h);
            }
            if let Some(b) = loaded_body {
                req.set_body(b);
            }

            let rname = req.name().to_owned();
            let rmethod = req.method().as_str().to_owned();
            let rurl = req.url().to_owned();

            col.bump_revision();
            LocalCollectionStore::new(ctx.workspace_dir)
                .save(&col)
                .await
                .map_err(|err| CliError::failure("storage_error", err.to_string()))?;

            #[derive(Serialize)]
            struct UpdatedReqJson {
                collection_id: String,
                id: String,
                name: String,
                method: String,
                url: String,
            }
            let payload = UpdatedReqJson {
                collection_id: col.id().to_string(),
                id: rid.to_string(),
                name: rname.clone(),
                method: rmethod.clone(),
                url: rurl.clone(),
            };
            emit_result(
                ctx,
                "request.update",
                &payload,
                &format!("Updated [{rmethod}] '{rname}' ({rid}) -> {rurl}."),
            )?;
            Ok(EXIT_OK)
        }
        RequestAction::Delete {
            request,
            collection,
            dry_run,
            force,
            prune_broken,
        } => {
            delete_tree_node(
                ctx,
                collection.as_deref(),
                request,
                false,
                *dry_run,
                *force,
                *prune_broken,
            )
            .await
        }
        RequestAction::Assert(assert_cmd) => match &assert_cmd.action {
            RequestAssertAction::Add {
                request,
                collection,
                status,
                content_type,
                header,
                json,
                xml,
                equals,
                contains,
                exists,
                not_null,
                duration_lt_ms,
            } => {
                let vault =
                    open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, false)
                        .await?;
                if !vault.status.is_writable() {
                    return Err(CliError::failure(
                        "vault_locked",
                        "workspace vault is locked read-only; unlock the vault before adding assertions",
                    ));
                }
                let (collections, load_errors) =
                    load_workspace_collections(ctx.workspace_dir).await?;
                warn_load_errors(&load_errors, ctx.quiet, ctx.stderr);
                let mut col =
                    resolve_optional_collection(&collections, collection.as_deref())?.clone();
                let rid = resolve_request(&col, None, request)?;

                let rule = build_cli_assertion_rule(
                    status.as_deref(),
                    content_type.as_deref(),
                    header.as_deref(),
                    json.as_deref(),
                    xml.as_deref(),
                    equals.as_deref(),
                    contains.as_deref(),
                    *exists,
                    *not_null,
                    *duration_lt_ms,
                )?;
                validate_assertion_rule(&rule)
                    .map_err(|msg| CliError::usage("invalid_assertion", msg))?;

                let req = col
                    .find_request_mut(rid)
                    .ok_or_else(|| CliError::usage("not_found", "request not found"))?;
                let rname = req.name().to_owned();
                let mut suite = req.tests().clone();
                suite.inline_assertions.push(rule);
                let total_assertions = suite.inline_assertions.len();
                req.set_tests(suite);

                col.bump_revision();
                LocalCollectionStore::new(ctx.workspace_dir)
                    .save(&col)
                    .await
                    .map_err(|err| CliError::failure("storage_error", err.to_string()))?;

                #[derive(Serialize)]
                struct AssertAddJson {
                    collection_id: String,
                    request_id: String,
                    request_name: String,
                    inline_assertions: usize,
                }
                let payload = AssertAddJson {
                    collection_id: col.id().to_string(),
                    request_id: rid.to_string(),
                    request_name: rname.clone(),
                    inline_assertions: total_assertions,
                };
                emit_result(
                    ctx,
                    "request.assert.add",
                    &payload,
                    &format!(
                        "Added inline assertion to '{rname}' ({rid}) (total: {total_assertions})."
                    ),
                )?;
                Ok(EXIT_OK)
            }
        },
    }
}

// ---------------------------------------------------------------------------
// Shared delete-with-impact helper (folder delete + request delete)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn delete_tree_node<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    collection_sel: Option<&str>,
    target_sel: &str,
    is_folder: bool,
    dry_run: bool,
    force: bool,
    prune_broken: bool,
) -> Result<u8, CliError> {
    let vault =
        open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, false).await?;
    let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
    warn_load_errors(&load_errors, ctx.quiet, ctx.stderr);
    let col = resolve_optional_collection(&collections, collection_sel)?;

    let (node, kind, id_str, name) = if is_folder {
        let fid = resolve_folder(col, target_sel)?;
        let fname = col
            .find_folder(fid)
            .map(|f| f.name().to_owned())
            .unwrap_or_else(|| fid.to_string());
        (TreeNodeRef::Folder(fid), "folder", fid.to_string(), fname)
    } else {
        let rid = resolve_request(col, None, target_sel)?;
        let rname = col
            .find_request(rid)
            .map(|r| r.name().to_owned())
            .unwrap_or_else(|| rid.to_string());
        (TreeNodeRef::Request(rid), "request", rid.to_string(), rname)
    };

    let impact = analyze_delete_impact(col, node)
        .map_err(|err| CliError::failure("delete_invalid", err.to_string()))?;

    let command_name = if is_folder {
        "folder.delete"
    } else {
        "request.delete"
    };

    if dry_run {
        let payload = DeleteNodeResultJson {
            dry_run: true,
            deleted: false,
            kind,
            id: id_str,
            name,
            collection_id: col.id().to_string(),
            impact: MutationImpactJson::from_impact(&impact),
            pruned: None,
        };
        emit_delete_output(ctx, command_name, &payload, &impact)?;
        return Ok(EXIT_OK);
    }

    if !vault.status.is_writable() {
        return Err(CliError::failure(
            "vault_locked",
            "workspace vault is locked read-only; unlock the vault before deleting items",
        ));
    }

    if impact.has_broken_tests() && !force && !prune_broken {
        let payload = DeleteNodeResultJson {
            dry_run: false,
            deleted: false,
            kind,
            id: id_str,
            name,
            collection_id: col.id().to_string(),
            impact: MutationImpactJson::from_impact(&impact),
            pruned: None,
        };
        emit_delete_output(ctx, command_name, &payload, &impact)?;
        if ctx.format == OutputFormat::Text && !ctx.quiet {
            let _ = writeln!(
                ctx.stderr,
                "Delete aborted: {} ancestor test reference(s) would break. Re-run with --dry-run, --force, or --prune-broken.",
                impact.broken_test_refs.len()
            );
        }
        return Ok(EXIT_FAILURE);
    }

    let mut updated = col.clone();
    match node {
        TreeNodeRef::Folder(fid) => {
            updated.remove_folder(fid);
        }
        TreeNodeRef::Request(rid) => {
            updated.remove_request(rid);
        }
    }
    let pruned = if prune_broken && !impact.broken_test_refs.is_empty() {
        let summary = prune_newly_broken_test_references(&mut updated, &impact.broken_test_refs);
        Some(CleanupSummaryJson {
            total_removed: summary.total_removed(),
            removed_cases: summary.removed_cases,
            removed_entrypoints: summary.removed_entrypoints,
        })
    } else {
        None
    };

    updated.bump_revision();
    LocalCollectionStore::new(ctx.workspace_dir)
        .save(&updated)
        .await
        .map_err(|err| CliError::failure("storage_error", err.to_string()))?;

    let payload = DeleteNodeResultJson {
        dry_run: false,
        deleted: true,
        kind,
        id: id_str,
        name,
        collection_id: col.id().to_string(),
        impact: MutationImpactJson::from_impact(&impact),
        pruned,
    };
    emit_delete_output(ctx, command_name, &payload, &impact)?;
    Ok(EXIT_OK)
}

fn emit_delete_output<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    command_name: &'static str,
    payload: &DeleteNodeResultJson,
    impact: &hopper_core::MutationImpact,
) -> Result<(), CliError> {
    match ctx.format {
        OutputFormat::Json => {
            let json = JsonEnvelope::new(command_name, payload).to_json_pretty()?;
            writeln!(ctx.stdout, "{json}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Text | OutputFormat::Junit => {
            let verb = if payload.dry_run {
                "Would delete"
            } else if payload.deleted {
                "Deleted"
            } else {
                "Blocked delete of"
            };
            writeln!(
                ctx.stdout,
                "{verb} {} '{}' ({}).",
                payload.kind, payload.name, payload.id
            )
            .map_err(|err| CliError::failure("io_error", err.to_string()))?;
            let impact_text = render_mutation_impact_text(impact);
            if !impact_text.is_empty() {
                write!(ctx.stdout, "{impact_text}")
                    .map_err(|err| CliError::failure("io_error", err.to_string()))?;
            }
            if let Some(pruned) = &payload.pruned
                && pruned.total_removed > 0
            {
                writeln!(
                    ctx.stdout,
                    "Pruned {} broken test case(s)/entrypoint(s).",
                    pruned.total_removed
                )
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn emit_result<R: BufRead, W: Write, E: Write, T: Serialize>(
    ctx: &mut CommandContext<'_, R, W, E>,
    command: &'static str,
    data: &T,
    text_line: &str,
) -> Result<(), CliError> {
    match ctx.format {
        OutputFormat::Json => {
            let json = JsonEnvelope::new(command, data).to_json_pretty()?;
            writeln!(ctx.stdout, "{json}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Text | OutputFormat::Junit => {
            writeln!(ctx.stdout, "{text_line}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
    }
    Ok(())
}

fn to_collection_item_json(col: &Collection) -> CollectionItemJson {
    fn count_folders(f: &Folder) -> usize {
        1 + f.folders().iter().map(count_folders).sum::<usize>()
    }
    fn count_reqs(f: &Folder) -> usize {
        f.requests().len() + f.folders().iter().map(count_reqs).sum::<usize>()
    }
    CollectionItemJson {
        id: col.id().to_string(),
        name: col.name().to_owned(),
        revision: col.revision(),
        folders: col.folders().iter().map(count_folders).sum(),
        requests: col.requests().len() + col.folders().iter().map(count_reqs).sum::<usize>(),
        environments: col.environments().len(),
        runnable_tests: count_collection_runnable_tests(col),
    }
}

fn parse_http_method(raw: &str) -> Result<HttpMethod, CliError> {
    let upper = raw.trim().to_ascii_uppercase();
    if upper.is_empty() {
        return Err(CliError::usage(
            "invalid_method",
            "HTTP method cannot be empty",
        ));
    }
    Ok(match upper.as_str() {
        "GET" => HttpMethod::Get,
        "POST" => HttpMethod::Post,
        "PUT" => HttpMethod::Put,
        "PATCH" => HttpMethod::Patch,
        "DELETE" => HttpMethod::Delete,
        "HEAD" => HttpMethod::Head,
        "OPTIONS" => HttpMethod::Options,
        other => HttpMethod::Custom(other.to_owned()),
    })
}

fn parse_headers(raw_headers: &[String]) -> Result<Vec<KeyValueEntry>, CliError> {
    let mut out = Vec::with_capacity(raw_headers.len());
    for raw in raw_headers {
        let Some((name, value)) = raw.split_once(':') else {
            return Err(CliError::usage(
                "invalid_header",
                format!("header '{raw}' must be in 'Name: Value' format"),
            ));
        };
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err(CliError::usage(
                "invalid_header",
                format!("header '{raw}' has an empty header name"),
            ));
        }
        out.push(KeyValueEntry::new(trimmed_name, value.trim()));
    }
    Ok(out)
}

fn parse_query_params(raw_params: &[String]) -> Result<Vec<KeyValueEntry>, CliError> {
    let mut out = Vec::with_capacity(raw_params.len());
    for raw in raw_params {
        let (name, value) = match raw.split_once('=') {
            Some((k, v)) => (k.trim(), v),
            None => (raw.trim(), ""),
        };
        if name.is_empty() {
            return Err(CliError::usage(
                "invalid_query",
                format!("query parameter '{raw}' has an empty name"),
            ));
        }
        out.push(KeyValueEntry::new(name, value));
    }
    Ok(out)
}

async fn load_request_body(
    inline: Option<&str>,
    file: Option<&Path>,
    content_type: Option<&str>,
) -> Result<Option<RequestBody>, CliError> {
    let text = if let Some(raw) = inline {
        raw.to_owned()
    } else if let Some(path) = file {
        tokio::fs::read_to_string(path).await.map_err(|err| {
            CliError::failure(
                "io_error",
                format!("failed reading body file '{}': {err}", path.display()),
            )
        })?
    } else {
        return Ok(None);
    };

    let mime = content_type.map(str::to_owned).unwrap_or_else(|| {
        let trimmed = text.trim();
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            "application/json".to_owned()
        } else if trimmed.starts_with('<') {
            "application/xml".to_owned()
        } else {
            "text/plain".to_owned()
        }
    });

    Ok(Some(RequestBody::Text {
        content: text,
        content_type: Some(mime),
    }))
}

#[allow(clippy::too_many_arguments)]
fn build_cli_assertion_rule(
    status: Option<&str>,
    content_type: Option<&str>,
    header: Option<&str>,
    json: Option<&str>,
    xml: Option<&str>,
    equals: Option<&str>,
    contains: Option<&str>,
    exists: bool,
    not_null: bool,
    duration_lt_ms: Option<u64>,
) -> Result<AssertionRule, CliError> {
    let kinds = usize::from(status.is_some())
        + usize::from(content_type.is_some())
        + usize::from(header.is_some())
        + usize::from(json.is_some())
        + usize::from(xml.is_some())
        + usize::from(duration_lt_ms.is_some());
    if kinds != 1 {
        return Err(CliError::usage(
            "invalid_assertion",
            "specify exactly one assertion kind: --status, --content-type, --header, --json, --xml, or --duration-lt-ms",
        ));
    }

    if let Some(raw) = status {
        let trimmed = raw.trim();
        let matcher = if let Some((a, b)) = trimmed.split_once("..") {
            let min = a.trim().parse::<u16>().map_err(|_| {
                CliError::usage("invalid_assertion", format!("invalid status min '{a}'"))
            })?;
            let max = b.trim().parse::<u16>().map_err(|_| {
                CliError::usage("invalid_assertion", format!("invalid status max '{b}'"))
            })?;
            StatusMatcher::Range { min, max }
        } else {
            let code = trimmed.parse::<u16>().map_err(|_| {
                CliError::usage(
                    "invalid_assertion",
                    format!("invalid status code '{trimmed}'"),
                )
            })?;
            StatusMatcher::Exact(code)
        };
        return Ok(AssertionRule::StatusCode { matcher });
    }

    if let Some(mime) = content_type {
        return Ok(AssertionRule::ContentType {
            matcher: StringMatcher::Contains(TestExpr::String(mime.trim().to_owned())),
        });
    }

    if let Some(hdr) = header {
        if let Some((name, val)) = hdr.split_once('=') {
            return Ok(AssertionRule::Header {
                name: name.trim().to_owned(),
                matcher: ValueMatcher::Equals(TestExpr::String(val.trim().to_owned())),
            });
        }
        return Ok(AssertionRule::Header {
            name: hdr.trim().to_owned(),
            matcher: ValueMatcher::Exists,
        });
    }

    if let Some(ms) = duration_lt_ms {
        return Ok(AssertionRule::DurationMs {
            matcher: DurationMatcher::LessThanMs(ms),
        });
    }

    let matcher = if let Some(eq) = equals {
        ValueMatcher::Equals(parse_cli_expr(eq, json.is_some()))
    } else if let Some(sub) = contains {
        ValueMatcher::Contains(TestExpr::String(sub.to_owned()))
    } else if not_null {
        ValueMatcher::NotNull
    } else if exists {
        ValueMatcher::Exists
    } else {
        return Err(CliError::usage(
            "invalid_assertion",
            "pair --json / --xml with one of --equals, --contains, --exists, or --not-null",
        ));
    };

    if let Some(path) = json {
        return Ok(AssertionRule::JsonPath {
            path: path.trim().to_owned(),
            matcher,
        });
    }
    if let Some(path) = xml {
        return Ok(AssertionRule::XmlPath {
            path: path.trim().to_owned(),
            matcher,
        });
    }

    unreachable!()
}

fn parse_cli_expr(raw: &str, infer_json_scalars: bool) -> TestExpr {
    let trimmed = raw.trim();
    if infer_json_scalars {
        if trimmed == "null" {
            return TestExpr::Null;
        }
        if trimmed == "true" {
            return TestExpr::Bool(true);
        }
        if trimmed == "false" {
            return TestExpr::Bool(false);
        }
        if let Ok(i) = trimmed.parse::<i64>() {
            return TestExpr::Integer(i);
        }
        if let Ok(f) = trimmed.parse::<f64>()
            && f.is_finite()
        {
            return TestExpr::Number(trimmed.to_owned());
        }
        if trimmed.len() >= 2
            && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
                || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
        {
            return TestExpr::String(trimmed[1..trimmed.len() - 1].to_owned());
        }
    }
    TestExpr::String(raw.to_owned())
}
