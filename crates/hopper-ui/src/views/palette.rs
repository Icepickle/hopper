//! Keyboard-first Command Palette (`Ctrl+P`) for jumping to items, creating collections/folders/
//! requests, switching environments, and running workspace commands.

use eframe::egui::{self, Color32};
use egui_phosphor::regular as icons;
use hopper_core::{CollectionId, EnvironmentSelection, Folder, FolderId, TreeNodeRef};

use crate::state::{SelectedItem, VaultStatus, WorkspaceController};
use crate::views::{UiAction, method_label, pill_badge};

/// Transient UI state for an open Command Palette overlay.
#[derive(Debug, Clone)]
pub struct CommandPaletteState {
    pub query: String,
    pub selected_index: usize,
    pub focus_input: bool,
    pub last_pointer_pos: Option<egui::Pos2>,
}

impl Default for CommandPaletteState {
    fn default() -> Self {
        Self {
            query: String::new(),
            selected_index: 0,
            focus_input: true,
            last_pointer_pos: None,
        }
    }
}

/// Result returned by [`render_command_palette`] each frame.
pub enum PaletteOutcome {
    KeepOpen,
    Close,
    Execute(UiAction),
}

/// A single searchable action or navigation target in the Command Palette.
#[derive(Debug, Clone)]
pub struct PaletteEntry {
    pub category: &'static str,
    pub icon: &'static str,
    pub title: String,
    pub subtitle: String,
    pub action: UiAction,
}

/// Builds the full list of context-aware commands and workspace navigation items.
#[must_use]
pub fn build_palette_entries(
    controller: &WorkspaceController,
    dark_mode: bool,
) -> Vec<PaletteEntry> {
    let mut entries = Vec::new();
    let writable = controller.vault_status().is_writable();
    let selected = controller.selected();
    let active_col_id = selected.map(SelectedItem::collection_id);
    let active_parent_folder = active_parent_folder_id(controller, selected);

    append_create_palette_entries(
        controller,
        writable,
        active_col_id,
        active_parent_folder,
        &mut entries,
    );
    append_selection_palette_entries(controller, writable, selected, &mut entries);
    append_collection_test_palette_entries(controller, writable, &mut entries);
    append_save_palette_entries(controller, writable, &mut entries);
    append_environment_palette_entries(controller, active_col_id, &mut entries);
    append_import_export_palette_entries(
        controller,
        writable,
        active_col_id,
        active_parent_folder,
        &mut entries,
    );
    append_vault_and_app_palette_entries(controller, dark_mode, &mut entries);
    append_jump_palette_entries(controller, &mut entries);

    entries
}

fn append_create_palette_entries(
    controller: &WorkspaceController,
    writable: bool,
    active_col_id: Option<CollectionId>,
    active_parent_folder: Option<FolderId>,
    entries: &mut Vec<PaletteEntry>,
) {
    if !writable {
        return;
    }
    if let Some(col_id) = active_col_id {
        let scope_desc = describe_scope(controller, col_id, active_parent_folder);
        entries.push(PaletteEntry {
            category: "Create",
            icon: icons::PLUS,
            title: "New HTTP Request".to_owned(),
            subtitle: format!("Inside {scope_desc}"),
            action: UiAction::OpenNewRequestModal {
                collection_id: col_id,
                parent_folder_id: active_parent_folder,
            },
        });
        entries.push(PaletteEntry {
            category: "Create",
            icon: icons::FOLDER_PLUS,
            title: "New Folder".to_owned(),
            subtitle: format!("Inside {scope_desc}"),
            action: UiAction::OpenNewFolderModal {
                collection_id: col_id,
                parent_folder_id: active_parent_folder,
            },
        });
        entries.push(PaletteEntry {
            category: "Create",
            icon: icons::SLIDERS,
            title: "New Named Environment".to_owned(),
            subtitle: format!("In collection '{}'", collection_name(controller, col_id)),
            action: UiAction::OpenNewEnvironmentModal {
                collection_id: col_id,
            },
        });
    }
    entries.push(PaletteEntry {
        category: "Create",
        icon: icons::STACK,
        title: "New Collection".to_owned(),
        subtitle: "Create a new collection in the workspace".to_owned(),
        action: UiAction::OpenNewCollectionModal,
    });
}

fn append_selection_palette_entries(
    controller: &WorkspaceController,
    writable: bool,
    selected: Option<SelectedItem>,
    entries: &mut Vec<PaletteEntry>,
) {
    if let Some(SelectedItem::Request {
        collection_id,
        request_id,
    }) = selected
    {
        entries.push(PaletteEntry {
            category: "Request",
            icon: icons::PAPER_PLANE_RIGHT,
            title: "Send Current Request".to_owned(),
            subtitle: "Execute HTTP request (Ctrl+Enter)".to_owned(),
            action: UiAction::SendRequest(collection_id, request_id),
        });
        entries.push(PaletteEntry {
            category: "Request",
            icon: icons::CHECK_CIRCLE,
            title: "Validate Current Request".to_owned(),
            subtitle: "Run pre-flight checks without sending".to_owned(),
            action: UiAction::ValidateRequest(collection_id, request_id),
        });
        entries.push(PaletteEntry {
            category: "Request",
            icon: icons::TERMINAL,
            title: "Preview / Copy Current Request as cURL...".to_owned(),
            subtitle: "Inspect warnings, pick bash / PowerShell / cmd, edit & copy".to_owned(),
            action: UiAction::OpenCurlPreviewModal(collection_id, request_id),
        });
        if writable {
            let req_name = controller
                .find_collection(collection_id)
                .and_then(|c| c.find_request(request_id))
                .map(|r| r.name().to_owned())
                .unwrap_or_else(|| "Current Request".to_owned());
            entries.push(PaletteEntry {
                category: "Request",
                icon: icons::ARROWS_OUT_CARDINAL,
                title: format!("Move Request '{req_name}'..."),
                subtitle: "Move to another folder or collection with live impact check".to_owned(),
                action: UiAction::OpenMoveItemModal(
                    collection_id,
                    TreeNodeRef::Request(request_id),
                ),
            });
            entries.push(PaletteEntry {
                category: "Request",
                icon: icons::COPY_SIMPLE,
                title: "Duplicate Current Request".to_owned(),
                subtitle: "Create a sibling copy with a new ID".to_owned(),
                action: UiAction::DuplicateRequest(collection_id, request_id),
            });
        }
    }

    if let Some(SelectedItem::Folder {
        collection_id,
        folder_id,
    }) = selected
        && writable
    {
        let folder_name = controller
            .find_collection(collection_id)
            .and_then(|c| c.find_folder(folder_id))
            .map(|f| f.name().to_owned())
            .unwrap_or_else(|| "Current Folder".to_owned());
        entries.push(PaletteEntry {
            category: "Folder",
            icon: icons::ARROWS_OUT_CARDINAL,
            title: format!("Move Folder '{folder_name}'..."),
            subtitle: "Move folder and its contents to another folder or collection".to_owned(),
            action: UiAction::OpenMoveItemModal(collection_id, TreeNodeRef::Folder(folder_id)),
        });
        entries.push(PaletteEntry {
            category: "Folder",
            icon: icons::COPY_SIMPLE,
            title: "Duplicate Current Folder".to_owned(),
            subtitle: "Deep-copy folder and all nested requests".to_owned(),
            action: UiAction::DuplicateFolder(collection_id, folder_id),
        });
    }

    if let Some(sel) = selected
        && !matches!(sel, SelectedItem::Collection(_))
        && controller.item_has_tests(sel)
    {
        let label = match sel {
            SelectedItem::Folder {
                collection_id,
                folder_id,
            } => controller
                .find_collection(collection_id)
                .and_then(|c| c.find_folder(folder_id))
                .map(|f| format!("Folder '{}'", f.name()))
                .unwrap_or_else(|| "Current Folder".to_owned()),
            SelectedItem::Request {
                collection_id,
                request_id,
            } => controller
                .find_collection(collection_id)
                .and_then(|c| c.find_request(request_id))
                .map(|r| format!("Request '{}'", r.name()))
                .unwrap_or_else(|| "Current Request".to_owned()),
            SelectedItem::Collection(_) => unreachable!(),
        };
        entries.push(PaletteEntry {
            category: "Test",
            icon: icons::PLAY,
            title: format!("Run Tests: {label}"),
            subtitle: "Run bottom-up tests using active environment".to_owned(),
            action: UiAction::RunTests(sel),
        });
    }
}

fn append_collection_test_palette_entries(
    controller: &WorkspaceController,
    writable: bool,
    entries: &mut Vec<PaletteEntry>,
) {
    for col in controller.collections() {
        let col_item = SelectedItem::Collection(col.id());
        if !controller.item_has_tests(col_item) {
            continue;
        }
        let active_env_name = controller
            .active_environment(col.id())
            .and_then(|eid| col.find_environment(eid))
            .map(|e| e.name().to_owned())
            .unwrap_or_else(|| "Base Only".to_owned());
        entries.push(PaletteEntry {
            category: "Test",
            icon: icons::PLAY,
            title: format!("Run All Tests: {}", col.name()),
            subtitle: format!("Bottom-up suite with active environment ({active_env_name})"),
            action: UiAction::RunTests(col_item),
        });
        if !col.environments().is_empty() {
            entries.push(PaletteEntry {
                category: "Test",
                icon: icons::PLAY,
                title: format!("Run All Tests: {} [Env: Base Only]", col.name()),
                subtitle: "Run full collection test pyramid against Base Environment only"
                    .to_owned(),
                action: UiAction::RunTestsWithEnv {
                    item: col_item,
                    env: EnvironmentSelection::BaseOnly,
                    env_label: "Base Only".to_owned(),
                },
            });
            for env in col.environments() {
                entries.push(PaletteEntry {
                    category: "Test",
                    icon: icons::PLAY,
                    title: format!("Run All Tests: {} [Env: {}]", col.name(), env.name()),
                    subtitle: format!(
                        "Run full collection test pyramid using '{}' environment",
                        env.name()
                    ),
                    action: UiAction::RunTestsWithEnv {
                        item: col_item,
                        env: EnvironmentSelection::Named(env.id()),
                        env_label: env.name().to_owned(),
                    },
                });
            }
        }
    }

    if writable {
        for col in controller.collections() {
            let broken_count = controller.collection_broken_test_count(col.id());
            if broken_count > 0 {
                entries.push(PaletteEntry {
                    category: "Test",
                    icon: icons::BROOM,
                    title: format!(
                        "Clean Up Broken Test References ({broken_count}): {}",
                        col.name()
                    ),
                    subtitle: "Preview and prune broken test cases & orphaned entrypoints"
                        .to_owned(),
                    action: UiAction::OpenCleanupBrokenTestsModal(col.id()),
                });
            }
        }
    }
}

fn append_save_palette_entries(
    controller: &WorkspaceController,
    writable: bool,
    entries: &mut Vec<PaletteEntry>,
) {
    if writable && controller.dirty_count() > 0 {
        entries.push(PaletteEntry {
            category: "Save",
            icon: icons::FLOPPY_DISK,
            title: "Save Current Tab".to_owned(),
            subtitle: "Persist current draft (Ctrl+S)".to_owned(),
            action: UiAction::SaveCurrent,
        });
        entries.push(PaletteEntry {
            category: "Save",
            icon: icons::FLOPPY_DISK,
            title: format!("Save All ({} unsaved)", controller.dirty_count()),
            subtitle: "Persist all modified drafts (Ctrl+Shift+S)".to_owned(),
            action: UiAction::SaveAll,
        });
    }
}

fn append_environment_palette_entries(
    controller: &WorkspaceController,
    active_col_id: Option<CollectionId>,
    entries: &mut Vec<PaletteEntry>,
) {
    let Some(col_id) = active_col_id else {
        return;
    };
    let Some(col) = controller.find_collection(col_id) else {
        return;
    };
    let active_env = controller.active_environment(col_id);
    entries.push(PaletteEntry {
        category: "Environment",
        icon: icons::SLIDERS,
        title: "Switch Environment: Base Only".to_owned(),
        subtitle: if active_env.is_none() {
            format!("{} (active)", col.name())
        } else {
            col.name().to_owned()
        },
        action: UiAction::SetActiveEnvironment(col_id, None),
    });
    for env in col.environments() {
        let is_active = active_env == Some(env.id());
        entries.push(PaletteEntry {
            category: "Environment",
            icon: icons::SLIDERS,
            title: format!("Switch Environment: {}", env.name()),
            subtitle: if is_active {
                format!("{} (active)", col.name())
            } else {
                col.name().to_owned()
            },
            action: UiAction::SetActiveEnvironment(col_id, Some(env.id())),
        });
    }
    entries.push(PaletteEntry {
        category: "Environment",
        icon: icons::SLIDERS,
        title: "Open Collection Environments".to_owned(),
        subtitle: col.name().to_owned(),
        action: UiAction::JumpToEnvironments,
    });
}

fn append_import_export_palette_entries(
    controller: &WorkspaceController,
    writable: bool,
    active_col_id: Option<CollectionId>,
    active_parent_folder: Option<FolderId>,
    entries: &mut Vec<PaletteEntry>,
) {
    if writable {
        entries.push(PaletteEntry {
            category: "Import",
            icon: icons::DOWNLOAD_SIMPLE,
            title: "Import OpenAPI / Swagger File...".to_owned(),
            subtitle: "JSON or YAML specification".to_owned(),
            action: UiAction::OpenImportOpenApiDialog,
        });
        entries.push(PaletteEntry {
            category: "Create",
            icon: icons::TERMINAL,
            title: "Create Request from cURL...".to_owned(),
            subtitle: "Import a POSIX curl command into the workspace".to_owned(),
            action: UiAction::OpenImportCurlModal {
                collection_id: active_col_id,
                parent_folder_id: active_parent_folder,
            },
        });
        entries.push(PaletteEntry {
            category: "Import",
            icon: icons::FILE_CODE,
            title: "Import Hopper Collection JSON...".to_owned(),
            subtitle: "Import a secret-free .hopper.json export".to_owned(),
            action: UiAction::OpenImportHopperJsonDialog,
        });
    }
    if let Some(col_id) = active_col_id {
        entries.push(PaletteEntry {
            category: "Export",
            icon: icons::EXPORT,
            title: "Export Collection (Secret-Free JSON)...".to_owned(),
            subtitle: collection_name(controller, col_id),
            action: UiAction::OpenExportCollectionModal(col_id),
        });
    }
}

fn append_vault_and_app_palette_entries(
    controller: &WorkspaceController,
    dark_mode: bool,
    entries: &mut Vec<PaletteEntry>,
) {
    match controller.vault_status() {
        VaultStatus::Unlocked => entries.push(PaletteEntry {
            category: "Vault",
            icon: icons::LOCK,
            title: "Lock Vault".to_owned(),
            subtitle: "Wipe master key, OAuth2 tokens & revealed secrets (Ctrl+L)".to_owned(),
            action: UiAction::LockVault,
        }),
        VaultStatus::LockedReadOnly => entries.push(PaletteEntry {
            category: "Vault",
            icon: icons::LOCK_OPEN,
            title: "Unlock Vault...".to_owned(),
            subtitle: "Enter runtime master key".to_owned(),
            action: UiAction::OpenUnlockModal,
        }),
        VaultStatus::NoVault if controller.count_stored_secrets() == 0 => {
            entries.push(PaletteEntry {
                category: "Vault",
                icon: icons::KEY,
                title: "Initialize Master Key Vault...".to_owned(),
                subtitle: "Enable encrypted secret storage".to_owned(),
                action: UiAction::OpenInitVaultModal,
            });
        }
        VaultStatus::NoVault | VaultStatus::CorruptedVault => {
            entries.push(PaletteEntry {
                category: "Vault",
                icon: icons::WARNING,
                title: "Reset Vault & Clear Secrets...".to_owned(),
                subtitle: "Recover unreadable secret slots".to_owned(),
                action: UiAction::OpenResetVaultModal,
            });
        }
        VaultStatus::Closed => {}
    }

    entries.push(PaletteEntry {
        category: "Workspace",
        icon: icons::FOLDER_OPEN,
        title: "Open Workspace Folder...".to_owned(),
        subtitle: "Switch active Hopper folder (Ctrl+O)".to_owned(),
        action: UiAction::OpenWorkspaceDialog,
    });
    entries.push(PaletteEntry {
        category: "Settings",
        icon: icons::GEAR_SIX,
        title: "Open Settings...".to_owned(),
        subtitle: "Startup, history privacy & preview limits".to_owned(),
        action: UiAction::OpenSettingsModal,
    });
    entries.push(PaletteEntry {
        category: "Help",
        icon: icons::ARROWS_CLOCKWISE,
        title: "Check for Updates...".to_owned(),
        subtitle: "Manually check GitHub Releases (never runs automatically)".to_owned(),
        action: UiAction::OpenCheckForUpdatesModal,
    });
    entries.push(PaletteEntry {
        category: "View",
        icon: if dark_mode { icons::SUN } else { icons::MOON },
        title: if dark_mode {
            "Switch to Light Theme".to_owned()
        } else {
            "Switch to Dark Theme".to_owned()
        },
        subtitle: "Toggle Light / Dark visuals".to_owned(),
        action: UiAction::ToggleTheme,
    });
    entries.push(PaletteEntry {
        category: "View",
        icon: icons::SLIDERS,
        title: "Toggle Side-by-Side / Stacked Split".to_owned(),
        subtitle: "Rearrange Editor and Response panes".to_owned(),
        action: UiAction::ToggleSplitOrientation,
    });
}

fn append_jump_palette_entries(controller: &WorkspaceController, entries: &mut Vec<PaletteEntry>) {
    for col in controller.collections() {
        entries.push(PaletteEntry {
            category: "Jump",
            icon: icons::STACK,
            title: col.name().to_owned(),
            subtitle: "Collection".to_owned(),
            action: UiAction::SelectItem(SelectedItem::Collection(col.id())),
        });
        for req in col.requests() {
            entries.push(PaletteEntry {
                category: "Jump",
                icon: icons::GLOBE,
                title: format!("[{}] {}", method_label(req.method()), req.name()),
                subtitle: format!("{}  —  {}", col.name(), req.url()),
                action: UiAction::SelectItem(SelectedItem::Request {
                    collection_id: col.id(),
                    request_id: req.id(),
                }),
            });
        }
        for folder in col.folders() {
            append_folder_jump_entries(col.id(), col.name(), folder, entries);
        }
    }
}

/// Filters and ranks `entries` against space-separated case-insensitive query tokens.
#[must_use]
pub fn filter_palette_entries(entries: &[PaletteEntry], query: &str) -> Vec<usize> {
    let tokens: Vec<String> = query
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.is_empty() {
        return (0..entries.len()).collect();
    }

    let mut scored: Vec<(usize, u32)> = entries
        .iter()
        .enumerate()
        .filter_map(|(idx, entry)| {
            let title_low = entry.title.to_ascii_lowercase();
            let sub_low = entry.subtitle.to_ascii_lowercase();
            let cat_low = entry.category.to_ascii_lowercase();
            let mut score = 0u32;
            for tok in &tokens {
                if title_low.starts_with(tok) {
                    score += 100;
                } else if title_low.contains(tok) {
                    score += 60;
                } else if cat_low.contains(tok) {
                    score += 40;
                } else if sub_low.contains(tok) {
                    score += 20;
                } else {
                    return None;
                }
            }
            Some((idx, score))
        })
        .collect();

    scored.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    scored.into_iter().map(|(idx, _)| idx).collect()
}

/// Renders the Command Palette overlay with full modal backdrop and keyboard navigation.
pub fn render_command_palette(
    ctx: &egui::Context,
    state: &mut CommandPaletteState,
    controller: &WorkspaceController,
    dark_mode: bool,
) -> PaletteOutcome {
    let entries = build_palette_entries(controller, dark_mode);
    let matched = filter_palette_entries(&entries, &state.query);
    if !matched.is_empty() {
        state.selected_index = state.selected_index.min(matched.len() - 1);
    } else {
        state.selected_index = 0;
    }

    let mut outcome = PaletteOutcome::KeepOpen;

    let (esc, up, down, enter) = ctx.input(|i| {
        (
            i.key_pressed(egui::Key::Escape),
            i.key_pressed(egui::Key::ArrowUp),
            i.key_pressed(egui::Key::ArrowDown),
            i.key_pressed(egui::Key::Enter),
        )
    });

    if esc {
        return PaletteOutcome::Close;
    }
    let current_pointer_pos = ctx.input(|i| i.pointer.hover_pos());
    let pointer_moved = current_pointer_pos != state.last_pointer_pos;
    state.last_pointer_pos = current_pointer_pos;
    if down && !matched.is_empty() {
        state.selected_index = (state.selected_index + 1) % matched.len();
    }
    if up && !matched.is_empty() {
        state.selected_index = if state.selected_index == 0 {
            matched.len() - 1
        } else {
            state.selected_index - 1
        };
    }

    // Dimmed backdrop that blocks background clicks and closes palette on outside click.
    let screen = ctx.viewport_rect();
    egui::Area::new(egui::Id::unique("hopper_palette_backdrop"))
        .order(egui::Order::Middle)
        .fixed_pos(screen.min)
        .interactable(true)
        .show(ctx, |ui| {
            let (rect, resp) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
            ui.painter()
                .rect_filled(rect, 0.0, Color32::from_black_alpha(120));
            if resp.clicked() {
                outcome = PaletteOutcome::Close;
            }
        });

    egui::Window::new("Command Palette")
        .id(egui::Id::unique("hopper_command_palette_window"))
        .title_bar(false)
        .collapsible(false)
        .resizable(false)
        .order(egui::Order::Foreground)
        .anchor(egui::Align2::CENTER_TOP, [0.0, 64.0])
        .default_width(540.0)
        .min_width(420.0)
        .max_width(560.0)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(icons::COMMAND).strong());
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut state.query)
                        .hint_text("Type a command, request, folder, collection, or environment...")
                        .desired_width(ui.available_width() - 28.0),
                );
                if state.focus_input {
                    resp.request_focus();
                    state.focus_input = false;
                }
                if resp.changed() {
                    state.selected_index = 0;
                }
                if ui.small_button(icons::X).clicked() {
                    outcome = PaletteOutcome::Close;
                }
            });

            ui.separator();

            if matched.is_empty() {
                ui.add_space(12.0);
                ui.vertical_centered(|ui| {
                    ui.label(egui::RichText::new("No matching commands or items").weak());
                });
                ui.add_space(12.0);
            } else {
                egui::ScrollArea::vertical()
                    .max_height(340.0)
                    .show(ui, |ui| {
                        for (row_idx, &entry_idx) in matched.iter().enumerate() {
                            let entry = &entries[entry_idx];
                            let is_selected = row_idx == state.selected_index;
                            let fill = if is_selected {
                                ui.visuals().selection.bg_fill
                            } else {
                                Color32::TRANSPARENT
                            };
                            let frame_resp = egui::Frame::new()
                                .fill(fill)
                                .corner_radius(4.0)
                                .inner_margin(egui::Margin::symmetric(8, 5))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "{}  {}",
                                                entry.icon, entry.title
                                            ))
                                            .strong(),
                                        );
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                pill_badge(
                                                    ui,
                                                    entry.category,
                                                    Color32::from_rgb(100, 116, 139),
                                                );
                                            },
                                        );
                                    });
                                    if !entry.subtitle.is_empty() {
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(&entry.subtitle).small().weak(),
                                            )
                                            .truncate(),
                                        );
                                    }
                                });

                            let click_resp = ui.interact(
                                frame_resp.response.rect,
                                ui.make_persistent_id(("palette_row", entry_idx)),
                                egui::Sense::click(),
                            );
                            if click_resp.hovered() && pointer_moved && !up && !down {
                                state.selected_index = row_idx;
                            }
                            if click_resp.clicked() {
                                outcome = PaletteOutcome::Execute(entry.action.clone());
                            }
                            if is_selected && (up || down) {
                                frame_resp.response.scroll_to_me(Some(egui::Align::Center));
                            }
                        }
                    });
            }

            ui.separator();
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!(
                        "{} / {} Navigate   Enter Run   Esc Close",
                        icons::ARROW_UP,
                        icons::ARROW_DOWN
                    ))
                    .small()
                    .weak(),
                );
            });
        });

    if enter
        && matches!(outcome, PaletteOutcome::KeepOpen)
        && let Some(&entry_idx) = matched.get(state.selected_index)
    {
        outcome = PaletteOutcome::Execute(entries[entry_idx].action.clone());
    }

    outcome
}

fn append_folder_jump_entries(
    collection_id: CollectionId,
    prefix: &str,
    folder: &Folder,
    entries: &mut Vec<PaletteEntry>,
) {
    let full_path = format!("{prefix} / {}", folder.name());
    entries.push(PaletteEntry {
        category: "Jump",
        icon: icons::FOLDER,
        title: folder.name().to_owned(),
        subtitle: full_path.clone(),
        action: UiAction::SelectItem(SelectedItem::Folder {
            collection_id,
            folder_id: folder.id(),
        }),
    });
    for req in folder.requests() {
        entries.push(PaletteEntry {
            category: "Jump",
            icon: icons::GLOBE,
            title: format!("[{}] {}", method_label(req.method()), req.name()),
            subtitle: format!("{full_path}  —  {}", req.url()),
            action: UiAction::SelectItem(SelectedItem::Request {
                collection_id,
                request_id: req.id(),
            }),
        });
    }
    for child in folder.folders() {
        append_folder_jump_entries(collection_id, &full_path, child, entries);
    }
}

fn active_parent_folder_id(
    controller: &WorkspaceController,
    selected: Option<SelectedItem>,
) -> Option<FolderId> {
    match selected? {
        SelectedItem::Collection(_) => None,
        SelectedItem::Folder { folder_id, .. } => Some(folder_id),
        SelectedItem::Request {
            collection_id,
            request_id,
        } => {
            let col = controller.find_collection(collection_id)?;
            find_request_parent_folder(col.folders(), request_id)
        }
    }
}

fn find_request_parent_folder(
    folders: &[Folder],
    target: hopper_core::RequestId,
) -> Option<FolderId> {
    for folder in folders {
        if folder.requests().iter().any(|r| r.id() == target) {
            return Some(folder.id());
        }
        if let Some(found) = find_request_parent_folder(folder.folders(), target) {
            return Some(found);
        }
    }
    None
}

fn collection_name(controller: &WorkspaceController, col_id: CollectionId) -> String {
    controller
        .find_collection(col_id)
        .map(|c| c.name().to_owned())
        .unwrap_or_else(|| "Collection".to_owned())
}

fn describe_scope(
    controller: &WorkspaceController,
    col_id: CollectionId,
    parent_folder_id: Option<FolderId>,
) -> String {
    let col_name = collection_name(controller, col_id);
    match parent_folder_id.and_then(|fid| {
        controller
            .find_collection(col_id)
            .and_then(|c| c.find_folder(fid))
            .map(|f| f.name().to_owned())
    }) {
        Some(folder_name) => format!("'{col_name} / {folder_name}'"),
        None => format!("'{col_name}'"),
    }
}
