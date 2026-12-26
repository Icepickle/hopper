//! Black-box integration tests validating AppConfig specs (`UI-013`, `UI-020`).

use tempfile::tempdir;

use hopper_core::{CollectionId, EnvironmentId};
use hopper_ui::config::{AppConfig, DEFAULT_MAX_RECENT_WORKSPACES};
use std::path::PathBuf;

/// Validates `specs/ui/workspace-ui.md` (UI-013).
#[test]
fn ui_013_app_config_deduplicates_caps_and_round_trips_recent_workspaces() {
    // Arrange
    let dir = tempdir().expect("temp dir");
    let cfg_path = dir.path().join("hopper").join("config.json");
    let mut config = AppConfig::default();

    // Act
    for idx in 0..10 {
        config.record_recent_workspace(PathBuf::from(format!("/ws/project-{idx}")));
    }
    // Re-opening project-2 moves it to index 0 without duplicating
    config.record_recent_workspace(PathBuf::from("/ws/project-2"));
    config.dark_mode = false;
    let col_id = CollectionId::new();
    let env_id = EnvironmentId::new();
    config.set_last_active_environment(col_id, Some(env_id));
    config.save_to(&cfg_path).expect("save config");
    let loaded = AppConfig::load_from(&cfg_path);

    // Assert
    assert_eq!(
        loaded.recent_workspaces.len(),
        DEFAULT_MAX_RECENT_WORKSPACES
    );
    assert_eq!(loaded.recent_workspaces[0], PathBuf::from("/ws/project-2"));
    assert!(!loaded.dark_mode);
    assert_eq!(
        loaded
            .last_active_environments
            .get(&col_id)
            .copied()
            .flatten(),
        Some(env_id)
    );
    assert_eq!(loaded, config);
}

/// Validates `specs/ui/workspace-ui.md` (UI-020).
#[test]
fn ui_020_settings_privacy_flags_and_history_trimming_persist_cleanly() {
    // Arrange
    let dir = tempdir().expect("temp dir");
    let cfg_path = dir.path().join("config.json");
    let mut config = AppConfig {
        reopen_last_workspace: true,
        remember_recent_workspaces: true,
        max_recent_workspaces: 3,
        persist_search_history: true,
        max_search_history: 2,
        inline_preview_limit_kib: 512,
        trace_body_limit_kib: 128,
        ..AppConfig::default()
    };

    // Act 1: Record more entries than limits -> capped
    for i in 0..5 {
        config.record_recent_workspace(PathBuf::from(format!("/ws/{i}")));
    }
    config.sync_search_history(&["alpha".to_owned(), "beta".to_owned(), "gamma".to_owned()]);
    config.save_to(&cfg_path).expect("save settings");
    let loaded = AppConfig::load_from(&cfg_path);

    // Act 2: Disabling privacy toggles clears stored histories
    let mut trimmed = loaded.clone();
    trimmed.remember_recent_workspaces = false;
    trimmed.persist_search_history = false;
    trimmed.normalize_and_trim();
    trimmed.record_recent_workspace(PathBuf::from("/ws/ignored"));

    // Assert
    assert!(loaded.reopen_last_workspace);
    assert_eq!(loaded.recent_workspaces.len(), 3);
    assert_eq!(loaded.saved_search_history, vec!["alpha", "beta"]);
    assert_eq!(loaded.inline_preview_limit_bytes(), 512 * 1024);
    assert_eq!(loaded.trace_body_limit_bytes(), 128 * 1024);

    assert!(trimmed.recent_workspaces.is_empty());
    assert!(trimmed.saved_search_history.is_empty());
}
