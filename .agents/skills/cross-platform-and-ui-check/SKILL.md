---
name: cross-platform-and-ui-check
description: >-
  Verifies Linux and Windows cross-platform compatibility and UI resizability
  requirements. Use when implementing or reviewing UI layouts, filesystem/OS
  integrations, platform-specific code, or cross-platform build checks.
---

# Cross-Platform & UI Verification

Hopper targets **Linux and Windows first** (with multi-platform portability in
mind) and requires resizable UIs where appropriate.

## Cross-Platform Checklist (Linux & Windows)

1. **Filesystem & paths**
   - Use `std::path::Path` and `PathBuf` rather than hardcoded `/` or `\`
     separators.
   - Do not assume Unix-only or Windows-only config/data paths directly in
     domain logic; isolate OS path resolution behind a platform/storage
     abstraction.
   - Account for filename restrictions (Windows reserved characters/names) and
     case-insensitive vs. case-sensitive filesystems.
   - Handle both `\n` and `\r\n` line endings cleanly when parsing user or
     serialized text files.

2. **Platform-specific code**
   - Minimize `#[cfg(target_os = ...)]` blocks and keep them isolated inside
     dedicated platform modules with uniform safe traits/functions.
   - Avoid spawning shell commands (`sh`, `cmd`, `powershell`) when pure Rust
     APIs exist.

## UI Resizability Checklist

3. **Fluid, resizable layouts**
   - Ensure the main window and logical panes (sidebar/collections, request
     builder, response viewer, headers/body editors) are resizable where
     appropriate.
   - Avoid fixed pixel dimensions for containers holding dynamic content; use
     flexible/proportional sizing with sensible minimum bounds and scrollbars.
   - Verify controls do not overlap, clip, or become unreachable at narrow,
     medium, or maximized window sizes.

## Verification Steps

4. **Run build & lint checks**
   ```bash
   cargo clippy --all-targets
   cargo test
   ```
   If cross-compilation targets are installed (e.g., Windows target on Linux or
   vice versa), run:
   ```bash
   cargo check --target <target-triple>
   ```

5. **Be explicit about verification gaps**
   - If you could only build/test on one OS (e.g., Linux only) or could not
     visually inspect UI resizing interactively, explicitly state that Windows
     execution and/or visual UI resizing remains **unverified**.
