# Hopper Roadmap

Hopper is a native Rust desktop API client built with security in the data model from day one: no Electron, no forced cloud account, and zero-plaintext secrets at rest.

> **Note on pace & scope:** Hopper is a personal, part-time project maintained at its own pace alongside a day job. Items below are directional ideas—not committed timelines or release promises.

---

## Shipped (`v0.1` – `v0.2`)

- **Core HTTP/1.1 & HTTP/2 (`ALPN`) engine** (`hopper-http`) with per-phase wire telemetry (DNS, TCP, TLS, TTFB, body download), RFC 9110 cross-origin redirect stripping, bounded `gzip`/`deflate`/`br` decompression, and dual-stack IPv6 fallback.
- **Zero-plaintext secret vault** (`hopper-secrets`) using Argon2id + XChaCha20-Poly1305 with a runtime master key, zeroized memory buffers, read-only locked browsing, and non-destructive vault recovery.
- **3-layer cascading environments** (`Collection Base` → `Named Environment` / `Base Only` → `Folder Overrides`), required `{{var}}` and optional `{{?var}}` templates, environment-steerable request options, and inline variable source inspection.
- **Authentication & networking:** Bearer, Basic, API Key (Header/Query), OAuth2 Client Credentials + OIDC Discovery (in-memory zeroizing token cache), per-collection in-memory RFC 6265 Cookie Jar, and layered HTTP/SOCKS5 proxies with vault-encrypted passwords and `NO_PROXY`.
- **Bodies & diagnostics:** JSON/XML syntax highlighting and pretty-formatting, XML validation, URL-encoded & multipart file uploads, multi-issue pre-flight validation, and secret-redacted Markdown/JSON trace export.
- **Declarative API testing & multi-step Test DSL** (`hopper-core` + `hopper-scripting`): inline request assertions with presets (status, `Content-Type`, body size, duration, headers, JSONPath, 1-based XPath, `regex-lite`), pure-Rust secret-safe `define` / `when` / `use` / `with` / `extract` / `return` Test DSL with downward-only static validation, cycle checks, canonical formatting, 4th ephemeral runtime override layer, bottom-up (`Request → Folder → Collection`) execution, `Inconclusive` zero-side-effect broken-reference outcomes, Command Palette per-environment **Run All Tests**, and redacted `TestRunReport` output.
- **Safe tree refactoring & impact analysis** (`hopper-core::tree_ops` + `hopper-ui`): move requests and folders within or across collections (`Ctrl+P` Command Palette & tree right-click) with live dry-run impact analysis (downward test breakage, newly lost environment variables, auth/options/proxy/cookie-jar drift), destination-first crash-safe cross-collection persistence, Force/Prune delete & move recovery, tree warning badges, and one-click **Clean Up Broken Test References**.
- **Open-standard import & export:** OpenAPI 3.0/3.1 & Swagger 2.0 (JSON/YAML), cURL import & multi-shell preview (`bash`/`zsh`, PowerShell, `cmd`), and secret-free `.hopper.json` export/import.
- **Native desktop UI** (`eframe`/`egui` + `egui_dock`): resizable 3-pane workspace, per-tab concurrent requests, Command Palette (`Ctrl+P`), Light/Dark themes, and configurable privacy/history limits.
- **Headless CLI & CI test runner** (`hopper-cli`): native zero-GUI binary sharing the same workspace files (`<uuid>.json` + `vault.json`) with `browse`, read-only `validate`, `run`, bottom-up `test` (`--all-envs`, `--base-only`, `--junit-output`, demand-driven secret decryption + fork-PR locked-vault `Inconclusive` degradation), `import`/`export` (OpenAPI, cURL file/stdin, bounded remote `http(s)://`, `.hopper.json`), `collection`/`folder`/`request`/`env`/`script`/`tree`/`vault` authoring & refactoring, `dsl-help`, `"schema_version": 1` JSON envelopes, and zero-`argv`-secret enforcement.

---

## Next Up

- **In-Folder Reordering:** Lightweight `Move Up` / `Move Down` (or intra-folder drag reorder) built on `hopper-core::tree_ops`'s existing indexed move support.
- **OpenAPI & `.hopper.json` Spec Sync:** Re-import an updated OpenAPI/Swagger or secret-free `.hopper.json` spec against an existing local collection without overwriting local environments, encrypted secrets, or custom options.
- **Connection Pooling & OAuth2 Singleflight:** Add opt-in HTTP keep-alive/HTTP/2 pooling in `hopper-http` and in-flight OAuth2 token deduplication in `hopper-core` on top of the shared core execution engine.

---

## Exploring *(No ETAs)*

- **Modern Protocols:**
  - **Streaming HTTP & SSE (`text/event-stream`)** live event viewer.
  - **First-class GraphQL** (split Query + Variables editor, `__schema` introspection, streaming/subscriptions).
  - **WebSockets (`ws://` / `wss://`)** interactive session pane.
  - **gRPC** (`.proto` + Server Reflection over HTTP/2).
- **Advanced Testing & Auth:** Data-driven test runs, visual workflow builder projected from the canonical Test AST, mTLS client certificates, OAuth2 Authorization Code + PKCE, and optional sync/team storage adapters.

---

## Licensing & Voluntary Contributions

Hopper (including all crates in this repository: `hopper-core`, `hopper-http`, `hopper-secrets`, `hopper-storage`, `hopper-import`, `hopper-scripting`, `hopper-cli`, and `hopper-ui`) is licensed under the **MIT License** ([`LICENSE`](LICENSE)).

Hopper is not actively seeking contributors right now, and review times may be slow. Voluntary bug reports and PRs are still welcome—if you plan to spend time on a larger change, please open an issue first so we can align before you invest effort:

- Keep direct dependencies strictly **MIT** or **Apache-2.0** (and transitive dependencies permissive).
- Preserve Hopper's security invariants (no plaintext secrets or master keys on disk, logs, or `Debug`).
- Keep behavior specs in [`specs/`](specs/) and black-box integration tests in sync with changes.
