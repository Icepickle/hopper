//! Thin `egui` view modules rendering [`crate::state::WorkspaceController`].

pub mod editor;
pub mod modals;
pub mod palette;
pub mod response;
pub mod syntax;
pub mod toolbar;
pub mod tree;

use std::path::PathBuf;
use std::time::Duration;

use eframe::egui::{self, Color32};
use egui_phosphor::regular as icons;
use hopper_core::{CollectionId, EnvironmentId, FolderId, HttpMethod, RequestId, TreeNodeRef};

use crate::state::{SecretFieldKey, SelectedItem, TraceExportFormat};

/// Declarative UI commands emitted by view widgets and executed by [`crate::app::HopperApp`].
#[derive(Debug, Clone)]
pub enum UiAction {
    OpenWorkspaceDialog,
    OpenRecentWorkspace(PathBuf),
    RemoveRecentWorkspace(PathBuf),
    OpenNewCollectionModal,
    OpenNewFolderModal {
        collection_id: CollectionId,
        parent_folder_id: Option<FolderId>,
    },
    OpenNewRequestModal {
        collection_id: CollectionId,
        parent_folder_id: Option<FolderId>,
    },
    OpenNewEnvironmentModal {
        collection_id: CollectionId,
    },
    OpenImportOpenApiDialog,
    OpenImportCurlModal {
        collection_id: Option<CollectionId>,
        parent_folder_id: Option<FolderId>,
    },
    OpenImportHopperJsonDialog,
    OpenExportCollectionModal(CollectionId),
    OpenCurlPreviewModal(CollectionId, RequestId),
    OpenUnlockModal,
    OpenInitVaultModal,
    OpenResetVaultModal,
    LockVault,
    ToggleTheme,
    ResetLayout,
    ToggleSplitOrientation,
    OpenSettingsModal,
    OpenCommandPalette,
    OpenHelpModal,
    OpenCheckForUpdatesModal,
    SelectItem(SelectedItem),
    CloseTab(SelectedItem),
    DeleteCollection(CollectionId),
    DeleteFolder(CollectionId, FolderId),
    DuplicateFolder(CollectionId, FolderId),
    DeleteRequest(CollectionId, RequestId),
    DuplicateRequest(CollectionId, RequestId),
    OpenMoveItemModal(CollectionId, TreeNodeRef),
    OpenCleanupBrokenTestsModal(CollectionId),
    SearchHistoryUpdated,
    ClearSearchHistory,
    DeleteNamedEnvironment(CollectionId, EnvironmentId),
    SetDefaultEnvironment(CollectionId, Option<EnvironmentId>),
    SetActiveEnvironment(CollectionId, Option<EnvironmentId>),
    SaveCurrent,
    SaveAll,
    DiscardCurrent,
    ValidateRequest(CollectionId, RequestId),
    SendRequest(CollectionId, RequestId),
    CancelInFlight(RequestId),
    RunTests(SelectedItem),
    RunTestsWithEnv {
        item: SelectedItem,
        env: hopper_core::EnvironmentSelection,
        env_label: String,
    },
    FormatTestScript(SelectedItem),
    ClearTestReport,
    RevealSecret(SecretFieldKey),
    HideSecret(SecretFieldKey),
    DiscoverOidc {
        target: SecretFieldKey,
        issuer_url: String,
    },
    FetchOAuth2Token {
        target: SecretFieldKey,
        force_refresh: bool,
    },
    ClearOAuth2Token(SecretFieldKey),
    RefreshJwtToken(SecretFieldKey),
    ClearJwtToken(SecretFieldKey),
    ClearCollectionCookies(CollectionId),
    PickMultipartFile {
        request_id: RequestId,
        row_index: usize,
    },
    SaveResponseToFile(RequestId),
    SaveTraceToFile(RequestId, TraceExportFormat),
    CopyToClipboard {
        text: String,
        confirmation: String,
    },
    ReportError(String),
    JumpToEnvironments,
}

/// Formats a label prefixed with a Phosphor icon glyph.
#[must_use]
pub fn icon_label(icon: &str, text: &str) -> String {
    format!("{icon} {text}")
}

/// Formats a dropdown menu button label with a leading Phosphor icon and trailing caret.
#[must_use]
pub fn dropdown_label(icon: &str, text: &str) -> String {
    format!("{icon} {text} {}", icons::CARET_DOWN)
}

/// Short display label for an [`HttpMethod`].
#[must_use]
pub fn method_label(method: &HttpMethod) -> &str {
    match method {
        HttpMethod::Delete => "DEL",
        HttpMethod::Options => "OPT",
        HttpMethod::Custom(s) if s.is_empty() => "CUSTOM",
        other => other.as_str(),
    }
}

/// Color accent for an HTTP method badge.
#[must_use]
pub fn method_color(method: &HttpMethod) -> Color32 {
    match method {
        HttpMethod::Get => Color32::from_rgb(76, 175, 80),
        HttpMethod::Post => Color32::from_rgb(255, 167, 38),
        HttpMethod::Put => Color32::from_rgb(66, 165, 245),
        HttpMethod::Patch => Color32::from_rgb(171, 71, 188),
        HttpMethod::Delete => Color32::from_rgb(239, 83, 80),
        HttpMethod::Head | HttpMethod::Options => Color32::from_rgb(120, 144, 156),
        HttpMethod::Custom(_) => Color32::from_rgb(38, 198, 218),
    }
}

/// Color accent for an HTTP response status code.
#[must_use]
pub fn status_color(status: u16) -> Color32 {
    match status {
        200..=299 => Color32::from_rgb(76, 175, 80),
        300..=399 => Color32::from_rgb(66, 165, 245),
        400..=499 => Color32::from_rgb(255, 167, 38),
        _ => Color32::from_rgb(239, 83, 80),
    }
}

/// Human-friendly formatting for durations in milliseconds or seconds.
#[must_use]
pub fn format_duration(duration: Duration) -> String {
    let ms = duration.as_secs_f64() * 1000.0;
    if ms < 1.0 {
        format!("{:.2} ms", ms)
    } else if ms < 1000.0 {
        format!("{:.1} ms", ms)
    } else {
        format!("{:.2} s", duration.as_secs_f64())
    }
}

pub use hopper_core::format_bytes;

/// Helper rendering a compact colored pill badge.
pub fn pill_badge(ui: &mut egui::Ui, text: &str, color: Color32) {
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 36);
    egui::Frame::new()
        .fill(bg)
        .corner_radius(4.0)
        .inner_margin(egui::Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).color(color).strong().small());
        });
}
