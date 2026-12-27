# Hopper Roadmap

Hopper is a native Rust desktop API client built with security in the data model from day one: no Electron, no forced cloud account, and zero-plaintext secrets at rest.

> **Note on pace & scope:** Hopper is a personal, part-time project maintained at its own pace alongside a day job. Items below are directional ideas—not committed timelines or release promises.

---

## Shipped (`v0.1`)

- **Core HTTP/1.1 & HTTP/2 (`ALPN`) engine** (`hopper-http`) with per-phase wire telemetry (DNS, TCP, TLS, TTFB, body download), RFC 9110 cross-origin redirect stripping, bounded `gzip`/`deflate`/`br` decompression, and dual-stack IPv6 fallback.
- **Zero-plaintext secret vault** (`hopper-secrets`) using Argon2id + XChaCha20-Poly1305 with a runtime master key, zeroized memory buffers, read-only locked browsing, and non-destructive vault recovery.
- **3-layer cascading environments** (`Collection Base` → `Named Environment` / `Base Only` → `Folder Overrides`), required `{{var}}` and optional `{{?var}}` templates, environment-steerable request options, and inline variable source inspection.
- **Authentication & networking:** Bearer, Basic, API Key (Header/Query), OAuth2 Client Credentials + OIDC Discovery (in-memory zeroizing token cache), per-collection in-memory RFC 6265 Cookie Jar, and layered HTTP/SOCKS5 proxies with vault-encrypted passwords and `NO_PROXY`.
- **Bodies & diagnostics:** JSON/XML syntax highlighting and pretty-formatting, XML validation, URL-encoded & multipart file uploads, multi-issue pre-flight validation, and secret-redacted Markdown/JSON trace export.
- **Open-standard import & export:** OpenAPI 3.0/3.1 & Swagger 2.0 (JSON/YAML), cURL import & multi-shell preview (`bash`/`zsh`, PowerShell, `cmd`), and secret-free `.hopper.json` export/import.
- **Native desktop UI** (`eframe`/`egui` + `egui_dock`): resizable 3-pane workspace, per-tab concurrent requests, Command Palette (`Ctrl+P`), Light/Dark themes, and configurable privacy/history limits.

---

## Next Up

- **Tree Drag & Drop:** Reorder and move requests and folders within or across collections.
- **OpenAPI Spec Sync:** Re-import an updated OpenAPI/Swagger spec against an existing collection without overwriting local environments, secrets, or custom options.
- **Shared Core Execution Engine:** Lift remaining request orchestration, redacted trace formatting, and variable source inspection from `hopper-ui` into `hopper-core`, plus opt-in connection pooling and OAuth2 singleflight in `hopper-http`.
- **Declarative Assertions & Variable Extraction:** Built-in checks (status, headers, latency, JSONPath / XPath, body) and ephemeral response extractors for lightweight request chaining without requiring a scripting engine.

---

## Exploring *(No ETAs)*

- **CLI / CI Runner & Test Reporting:** Headless execution of collections and assertions for local terminals and CI pipelines.
- **Git-Friendly Directory Storage:** Evaluate a file-per-request `DirectoryCollectionStore` alongside `<uuid>.json` before stabilizing `v1.0` formats.
- **Modern Protocols:**
  - **Streaming HTTP & SSE (`text/event-stream`)** live event viewer.
  - **First-class GraphQL** (split Query + Variables editor, `__schema` introspection, streaming/subscriptions).
  - **WebSockets (`ws://` / `wss://`)** interactive session pane.
  - **gRPC** (`.proto` + Server Reflection over HTTP/2).
- **Multi-Step Workflows & Advanced Auth:** Data-driven request chains, mTLS client certificates, OAuth2 Authorization Code + PKCE, and optional sync/team storage adapters.

---

## Licensing & Voluntary Contributions

The existing desktop client and core crates (`hopper-core`, `hopper-http`, `hopper-secrets`, `hopper-storage`, `hopper-import`, `hopper-ui`) are licensed under the **MIT License** ([`LICENSE`](LICENSE)).

For transparency, future automation crates added to this repository—specifically the test workflow runner, CI runner, and detailed test reporting—are intended to be **free for personal use**, with a separate commercial license model for company usage. Their exact terms will be clearly documented in those crates' own license files when introduced.

Hopper is not actively seeking contributors right now, and review times may be slow. Voluntary bug reports and PRs are still welcome—if you plan to spend time on a larger change, please open an issue first so we can align before you invest effort:

- Keep direct dependencies strictly **MIT** or **Apache-2.0** (and transitive dependencies permissive).
- Preserve Hopper's security invariants (no plaintext secrets or master keys on disk, logs, or `Debug`).
- Keep behavior specs in [`specs/`](specs/) and black-box integration tests in sync with changes.
