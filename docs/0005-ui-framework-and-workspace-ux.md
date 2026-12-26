# ADR-0005: Native UI Framework (`eframe`/`egui` + `egui_dock`) and Workspace UX Rules

**Status:** Accepted  
**Date:** 2026-12-24

## Context

With `hopper-core`, `hopper-storage`, `hopper-secrets`, and `hopper-http` established, Hopper needs a truly native, non-Electron desktop frontend targeting Linux and Windows first, featuring resizable tabbed panes, keyboard-friendly navigation, light/dark theming, and strict runtime master-key secret hygiene.

## Decisions

### 1. Native UI Stack: `eframe` / `egui` + `egui_dock` + `rfd`

- `crates/hopper-ui` uses `eframe 0.38` (`MIT OR Apache-2.0`, `glow` renderer by default for fast compile times and broad OpenGL compatibility, switchable to `wgpu`), `egui_dock 0.23` (`MIT`) for resizable split/tabbed panes, and `rfd 0.18` (`MIT`) for native OS folder/file dialogs.
- Transitive license audit verified **0 non-allowlist licenses** on Linux (`x86_64-unknown-linux-gnu`) and only `BSL-1.0` (`clipboard-win`, `error-code`) on Windows (`x86_64-pc-windows-msvc`), which is added to the permissive transitive allowlist in `AGENTS.md`.

### 2. MVVM-Style Separation for Portability & Testability

- `crates/hopper-ui` isolates UI state and orchestration into a **framework-agnostic `state` module** (`WorkspaceController`, `VaultStatus`, `TreeFilter`, `DraftEditor`, secret reveal masks, and async command handling) with zero `egui` types.
- The `views` module is a thin `egui` / `egui_dock` rendering shell over that state. This enables full AAA unit testing of UI behavior specs without a headless display server and preserves a clean migration path if Hopper later adopts another renderer (e.g., `gpui` or `iced`).

### 3. Explicit Save & Dirty Draft Model

- Editing fields inside an open request, folder, or collection modifies an in-memory draft (indicated with `*`) rather than writing on every keystroke.
- Committing via `Ctrl+S` or the toolbar **Save** action persists through `WorkspaceService` (incrementing `Collection::revision` and encrypting any newly entered secret values via `SecretVault`). This establishes a clean transaction boundary for future `TeamStore` / `DbStore` conflict detection and merge dialogs.
- Structural workspace actions (creating a collection, folder, or request; deleting an item) persist immediately when the workspace is writable.

### 4. Lazy Vault Initialization & Browse Locked (Read-Only) Mode

- **Empty workspace (no `vault.json`):** Starts in `VaultStatus::NoVault`. Users can immediately create collections, edit non-secret items, and execute non-secret requests without friction. Attempting to add or save a secret variable/credential (or clicking *Initialize Vault*) prompts to create a workspace master key and writes `vault.json`.
- **Existing workspace (`vault.json` present):** Opens in `VaultStatus::LockedReadOnly` and presents the Unlock dialog (with clear error feedback and retry on `VaultError::InvalidMasterKey`). Users may choose **Browse Locked (Read-Only)** to inspect non-secret collections and requests, while additions, edits, deletions, secret reveals, and exports remain disabled until unlocked.
- **Locking or switching workspaces:** Calls `MasterKeyVault::lock()` (zeroizing derived key material), drops any cached plaintext secret buffers, and clears all UI secret-unmask flags.

### 5. Secret Masking in the UI

- All secret environment variables and secret authentication credentials render masked by default.
- Revealing a secret requires an explicit per-field unmask toggle while the vault is unlocked; revealed plaintext is held only in transient `SecretText` (`Zeroizing<String>`) view state and never persisted or logged.

## Consequences

- **Positive:** Fast iteration, small dependency graph compared to heavier GPU frameworks, resizable 3-pane docking layout out of the box, zero-friction onboarding for non-secret workspaces, and strong security defaults.
- **Trade-off:** Immediate-mode widgets have a distinct developer-tool aesthetic and require deliberate keyboard focus handling; keeping UI state decoupled from `egui` ensures a future visual/framework overhaul remains low-risk.
