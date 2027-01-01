//! `hopper-cli tree move | prune` and shared `MutationImpact` rendering for Move & Delete.

use std::fmt::Write as _;
use std::io::{BufRead, Write};

use hopper_core::{
    Collection, CollectionStore, EnvironmentSelection, MoveDestination, MutationImpact,
    TreeNodeRef, analyze_move_impact, move_between_collections, move_within_collection,
    prune_broken_test_references, prune_newly_broken_test_references,
};
use hopper_storage::LocalCollectionStore;
use serde::Serialize;

use crate::args::{OutputFormat, TreeAction, TreeCommandArgs};
use crate::commands::{CommandContext, load_workspace_collections, warn_load_errors};
use crate::error::{CliError, EXIT_FAILURE, EXIT_OK};
use crate::output::JsonEnvelope;
use crate::selector::{
    resolve_collection, resolve_folder, resolve_optional_collection, resolve_request,
};
use crate::vault::open_workspace_vault;

#[derive(Debug, Serialize)]
pub struct BrokenRefJson {
    pub owner_label: String,
    pub case_name: Option<String>,
    pub target_id: String,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct EnvGapJson {
    pub item_label: String,
    pub lost_required: Vec<String>,
    pub lost_optional: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct InheritanceChangeJson {
    pub item_label: String,
    pub auth_changed: bool,
    pub options_changed: bool,
    pub proxy_changed: bool,
    pub cookie_jar_changed: bool,
}

#[derive(Debug, Serialize)]
pub struct CleanupSummaryJson {
    pub removed_cases: Vec<(String, String)>,
    pub removed_entrypoints: Vec<String>,
    pub total_removed: usize,
}

#[derive(Debug, Serialize)]
pub struct MutationImpactJson {
    pub broken_test_refs: Vec<BrokenRefJson>,
    pub prune_preview: CleanupSummaryJson,
    pub env_gaps: Vec<EnvGapJson>,
    pub inheritance_changes: Vec<InheritanceChangeJson>,
}

impl MutationImpactJson {
    #[must_use]
    pub fn from_impact(impact: &MutationImpact) -> Self {
        Self {
            broken_test_refs: impact
                .broken_test_refs
                .iter()
                .map(|br| BrokenRefJson {
                    owner_label: br.owner_label.clone(),
                    case_name: br.case_name.clone(),
                    target_id: br.target_id.to_string(),
                    reason: br.reason.clone(),
                })
                .collect(),
            prune_preview: CleanupSummaryJson {
                removed_cases: impact.prune_preview.removed_cases.clone(),
                removed_entrypoints: impact.prune_preview.removed_entrypoints.clone(),
                total_removed: impact.prune_preview.total_removed(),
            },
            env_gaps: impact
                .env_gaps
                .iter()
                .map(|g| EnvGapJson {
                    item_label: g.item_label.clone(),
                    lost_required: g.lost_required.clone(),
                    lost_optional: g.lost_optional.clone(),
                })
                .collect(),
            inheritance_changes: impact
                .inheritance_changes
                .iter()
                .map(|c| InheritanceChangeJson {
                    item_label: c.item_label.clone(),
                    auth_changed: c.auth_changed,
                    options_changed: c.options_changed,
                    proxy_changed: c.proxy_changed,
                    cookie_jar_changed: c.cookie_jar_changed,
                })
                .collect(),
        }
    }
}

/// Renders a human-readable summary of a [`MutationImpact`] (reused by `tree move` and `delete`).
#[must_use]
pub fn render_mutation_impact_text(impact: &MutationImpact) -> String {
    let mut out = String::new();
    if !impact.broken_test_refs.is_empty() {
        let _ = writeln!(
            out,
            "Broken test references ({}):",
            impact.broken_test_refs.len()
        );
        for br in &impact.broken_test_refs {
            let case_part = br
                .case_name
                .as_deref()
                .map(|c| format!(" :: {c}"))
                .unwrap_or_default();
            let _ = writeln!(out, "  ! {}{} — {}", br.owner_label, case_part, br.reason);
        }
        if !impact.prune_preview.is_empty() {
            let _ = writeln!(
                out,
                "Prune preview ({} item(s) would be removed with --prune-broken):",
                impact.prune_preview.total_removed()
            );
            for (owner, case_name) in &impact.prune_preview.removed_cases {
                let _ = writeln!(out, "  - case: {owner} :: {case_name}");
            }
            for ep in &impact.prune_preview.removed_entrypoints {
                let _ = writeln!(out, "  - entrypoint: {ep}");
            }
        }
    }
    if !impact.env_gaps.is_empty() {
        out.push_str("Environment visibility gaps:\n");
        for g in &impact.env_gaps {
            if !g.lost_required.is_empty() {
                let _ = writeln!(
                    out,
                    "  ~ {} loses required vars: {}",
                    g.item_label,
                    g.lost_required.join(", ")
                );
            }
            if !g.lost_optional.is_empty() {
                let _ = writeln!(
                    out,
                    "  ~ {} loses optional vars: {}",
                    g.item_label,
                    g.lost_optional.join(", ")
                );
            }
        }
    }
    if !impact.inheritance_changes.is_empty() {
        out.push_str("Inheritance changes:\n");
        for c in &impact.inheritance_changes {
            let mut flags = Vec::new();
            if c.auth_changed {
                flags.push("auth");
            }
            if c.options_changed {
                flags.push("options");
            }
            if c.proxy_changed {
                flags.push("proxy");
            }
            if c.cookie_jar_changed {
                flags.push("cookie_jar");
            }
            let _ = writeln!(out, "  ~ {} changed: {}", c.item_label, flags.join(", "));
        }
    }
    out
}

#[derive(Debug, Serialize)]
struct MoveResultJson {
    dry_run: bool,
    applied: bool,
    changed: bool,
    mode: &'static str,
    node_kind: &'static str,
    node_id: String,
    source_collection_id: String,
    dest_collection_id: String,
    dest_folder_id: Option<String>,
    impact: MutationImpactJson,
    pruned: Option<CleanupSummaryJson>,
}

#[derive(Debug, Serialize)]
struct PruneCollectionJson {
    collection_id: String,
    collection_name: String,
    summary: CleanupSummaryJson,
}

#[derive(Debug, Serialize)]
struct PruneReportJson {
    dry_run: bool,
    total_removed: usize,
    collections: Vec<PruneCollectionJson>,
}

pub async fn execute<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    args: &TreeCommandArgs,
) -> Result<u8, CliError> {
    match &args.action {
        TreeAction::Move {
            collection,
            folder,
            request,
            to_collection,
            to_folder,
            dry_run,
            force,
            prune_broken,
        } => {
            execute_move(
                ctx,
                collection.as_deref(),
                folder.as_deref(),
                request.as_deref(),
                to_collection.as_deref(),
                to_folder.as_deref(),
                *dry_run,
                *force,
                *prune_broken,
            )
            .await
        }
        TreeAction::Prune {
            collection,
            dry_run,
        } => execute_prune(ctx, collection.as_deref(), *dry_run).await,
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_move<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    src_col_sel: Option<&str>,
    folder_sel: Option<&str>,
    request_sel: Option<&str>,
    dst_col_sel: Option<&str>,
    dst_folder_sel: Option<&str>,
    dry_run: bool,
    force: bool,
    prune_broken: bool,
) -> Result<u8, CliError> {
    let vault =
        open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, false).await?;
    let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
    warn_load_errors(&load_errors, ctx.quiet, ctx.stderr);

    let src_col = resolve_optional_collection(&collections, src_col_sel)?;
    let dst_col = match dst_col_sel {
        Some(sel) => resolve_collection(&collections, sel)?,
        None => src_col,
    };

    let (node, node_kind, node_id_str) = if let Some(f_sel) = folder_sel {
        let fid = resolve_folder(src_col, f_sel)?;
        (TreeNodeRef::Folder(fid), "folder", fid.to_string())
    } else if let Some(r_sel) = request_sel {
        let rid = resolve_request(src_col, None, r_sel)?;
        (TreeNodeRef::Request(rid), "request", rid.to_string())
    } else {
        return Err(CliError::usage(
            "missing_target",
            "specify either --folder or --request to move",
        ));
    };

    let dest_folder_id = match dst_folder_sel {
        Some(f_sel) => Some(resolve_folder(dst_col, f_sel)?),
        None => None,
    };
    let dest = MoveDestination {
        collection_id: dst_col.id(),
        folder_id: dest_folder_id,
        index: None,
    };

    let impact = analyze_move_impact(
        src_col,
        dst_col,
        EnvironmentSelection::Default,
        EnvironmentSelection::Default,
        node,
        dest,
    )
    .map_err(|err| CliError::failure("move_invalid", err.to_string()))?;

    let mode = if prune_broken {
        "prune_broken"
    } else if force {
        "force"
    } else {
        "safe"
    };

    if dry_run {
        let payload = MoveResultJson {
            dry_run: true,
            applied: false,
            changed: false,
            mode,
            node_kind,
            node_id: node_id_str,
            source_collection_id: src_col.id().to_string(),
            dest_collection_id: dst_col.id().to_string(),
            dest_folder_id: dest_folder_id.map(|id| id.to_string()),
            impact: MutationImpactJson::from_impact(&impact),
            pruned: None,
        };
        emit_move_output(ctx, &payload, &impact)?;
        return Ok(EXIT_OK);
    }

    if !vault.status.is_writable() {
        return Err(CliError::failure(
            "vault_locked",
            "workspace vault is locked read-only; unlock the vault before moving items",
        ));
    }

    if impact.has_broken_tests() && !force && !prune_broken {
        let payload = MoveResultJson {
            dry_run: false,
            applied: false,
            changed: false,
            mode,
            node_kind,
            node_id: node_id_str,
            source_collection_id: src_col.id().to_string(),
            dest_collection_id: dst_col.id().to_string(),
            dest_folder_id: dest_folder_id.map(|id| id.to_string()),
            impact: MutationImpactJson::from_impact(&impact),
            pruned: None,
        };
        emit_move_output(ctx, &payload, &impact)?;
        if ctx.format == OutputFormat::Text && !ctx.quiet {
            let _ = writeln!(
                ctx.stderr,
                "Move aborted: {} ancestor test reference(s) would break. Re-run with --dry-run, --force, or --prune-broken.",
                impact.broken_test_refs.len()
            );
        }
        return Ok(EXIT_FAILURE);
    }

    let store = LocalCollectionStore::new(ctx.workspace_dir);
    let mut pruned_summary = None;
    let changed;

    if src_col.id() == dst_col.id() {
        let mut updated = src_col.clone();
        changed = move_within_collection(&mut updated, node, dest_folder_id, None)
            .map_err(|err| CliError::failure("move_failed", err.to_string()))?;
        if prune_broken && !impact.broken_test_refs.is_empty() {
            let summary =
                prune_newly_broken_test_references(&mut updated, &impact.broken_test_refs);
            pruned_summary = Some(CleanupSummaryJson {
                total_removed: summary.total_removed(),
                removed_cases: summary.removed_cases,
                removed_entrypoints: summary.removed_entrypoints,
            });
        }
        if changed || pruned_summary.as_ref().is_some_and(|p| p.total_removed > 0) {
            updated.bump_revision();
            store
                .save(&updated)
                .await
                .map_err(|err| CliError::failure("storage_error", err.to_string()))?;
        }
    } else {
        let mut updated_src = src_col.clone();
        let mut updated_dst = dst_col.clone();
        move_between_collections(
            &mut updated_src,
            &mut updated_dst,
            node,
            dest_folder_id,
            None,
        )
        .map_err(|err| CliError::failure("move_failed", err.to_string()))?;
        if prune_broken && !impact.broken_test_refs.is_empty() {
            let summary =
                prune_newly_broken_test_references(&mut updated_src, &impact.broken_test_refs);
            pruned_summary = Some(CleanupSummaryJson {
                total_removed: summary.total_removed(),
                removed_cases: summary.removed_cases,
                removed_entrypoints: summary.removed_entrypoints,
            });
        }
        // Destination-first atomic write guarantees zero data loss on crash (ADR-0007 §5).
        updated_dst.bump_revision();
        store
            .save(&updated_dst)
            .await
            .map_err(|err| CliError::failure("storage_error", err.to_string()))?;
        updated_src.bump_revision();
        store
            .save(&updated_src)
            .await
            .map_err(|err| CliError::failure("storage_error", err.to_string()))?;
        changed = true;
    }

    let payload = MoveResultJson {
        dry_run: false,
        applied: true,
        changed,
        mode,
        node_kind,
        node_id: node_id_str,
        source_collection_id: src_col.id().to_string(),
        dest_collection_id: dst_col.id().to_string(),
        dest_folder_id: dest_folder_id.map(|id| id.to_string()),
        impact: MutationImpactJson::from_impact(&impact),
        pruned: pruned_summary,
    };
    emit_move_output(ctx, &payload, &impact)?;
    Ok(EXIT_OK)
}

fn emit_move_output<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    payload: &MoveResultJson,
    impact: &MutationImpact,
) -> Result<(), CliError> {
    match ctx.format {
        OutputFormat::Json => {
            let json = JsonEnvelope::new("tree.move", payload).to_json_pretty()?;
            writeln!(ctx.stdout, "{json}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Text | OutputFormat::Junit => {
            let verb = if payload.dry_run {
                "Dry-run move"
            } else if payload.applied {
                "Moved"
            } else {
                "Blocked move"
            };
            writeln!(
                ctx.stdout,
                "{verb} {} ({}) from collection {} to collection {}{}",
                payload.node_kind,
                payload.node_id,
                payload.source_collection_id,
                payload.dest_collection_id,
                payload
                    .dest_folder_id
                    .as_deref()
                    .map(|f| format!(" / folder {f}"))
                    .unwrap_or_default()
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

async fn execute_prune<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    col_sel: Option<&str>,
    dry_run: bool,
) -> Result<u8, CliError> {
    let vault =
        open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, false).await?;
    if !dry_run && !vault.status.is_writable() {
        return Err(CliError::failure(
            "vault_locked",
            "workspace vault is locked read-only; unlock the vault before pruning tests",
        ));
    }

    let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
    warn_load_errors(&load_errors, ctx.quiet, ctx.stderr);

    let targets: Vec<&Collection> = if let Some(sel) = col_sel {
        vec![resolve_collection(&collections, sel)?]
    } else {
        collections.iter().collect()
    };

    let store = LocalCollectionStore::new(ctx.workspace_dir);
    let mut results = Vec::new();
    let mut total_removed = 0usize;

    for col in targets {
        let mut candidate = col.clone();
        let summary = prune_broken_test_references(&mut candidate);
        let removed = summary.total_removed();
        if removed > 0 {
            total_removed += removed;
            if !dry_run {
                candidate.bump_revision();
                store
                    .save(&candidate)
                    .await
                    .map_err(|err| CliError::failure("storage_error", err.to_string()))?;
            }
            results.push(PruneCollectionJson {
                collection_id: col.id().to_string(),
                collection_name: col.name().to_owned(),
                summary: CleanupSummaryJson {
                    total_removed: removed,
                    removed_cases: summary.removed_cases,
                    removed_entrypoints: summary.removed_entrypoints,
                },
            });
        }
    }

    let report = PruneReportJson {
        dry_run,
        total_removed,
        collections: results,
    };

    match ctx.format {
        OutputFormat::Json => {
            let json = JsonEnvelope::new("tree.prune", report).to_json_pretty()?;
            writeln!(ctx.stdout, "{json}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Text | OutputFormat::Junit => {
            if report.total_removed == 0 {
                writeln!(ctx.stdout, "No broken test references found.")
                    .map_err(|err| CliError::failure("io_error", err.to_string()))?;
            } else {
                let verb = if report.dry_run {
                    "Would prune"
                } else {
                    "Pruned"
                };
                writeln!(
                    ctx.stdout,
                    "{verb} {} broken test case(s)/entrypoint(s) across {} collection(s):",
                    report.total_removed,
                    report.collections.len()
                )
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
                for col in &report.collections {
                    writeln!(
                        ctx.stdout,
                        "  Collection: {} ({})",
                        col.collection_name, col.collection_id
                    )
                    .map_err(|err| CliError::failure("io_error", err.to_string()))?;
                    for (owner, case_name) in &col.summary.removed_cases {
                        writeln!(ctx.stdout, "    - case: {owner} :: {case_name}")
                            .map_err(|err| CliError::failure("io_error", err.to_string()))?;
                    }
                    for ep in &col.summary.removed_entrypoints {
                        writeln!(ctx.stdout, "    - entrypoint: {ep}")
                            .map_err(|err| CliError::failure("io_error", err.to_string()))?;
                    }
                }
            }
        }
    }

    Ok(EXIT_OK)
}
