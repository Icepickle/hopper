# Hopper

**Hopper** is a fast, native desktop API client written in **Rust**—no Electron, no forced cloud account, and security built into the data model from day one.

![Hopper Desktop UI](docs/screenshots/hopper-main.png)

---

## Why Hopper?

- **Native & lightweight:** Built on `eframe`/`egui` and `hyper` + `rustls` (Linux and Windows first)—low RAM usage and instant startup.
- **Local-first & Git-friendly:** Non-secret collections, requests, and environments are stored as clean, pretty-printed JSON files (`<uuid>.json`) with explicit schema versions.
- **Zero-plaintext secrets by design:** Every secret variable, auth credential, OAuth2 client secret, and collection proxy password is encrypted at rest using **Argon2id** (persisted, bounds-checked parameters) + **XChaCha20-Poly1305** protected by a **runtime master key** that is never written to disk. Sensitive memory buffers are zeroized on drop and lock.
- **Browse Read-Only When Locked:** Open any workspace folder without unlocking the vault to inspect non-secret requests, or recover non-destructively if a `vault.json` is lost or corrupted.

---

## Key Features

### Requests, Bodies & Validation
- **HTTP/1.1 & HTTP/2 (`ALPN`)** over `hyper` + `tokio-rustls` with IPv6 dual-stack fallback and RFC 9110 cross-origin redirect header stripping.
- **Automatic response decompression:** Advertises `Accept-Encoding: gzip, deflate, br`, transparently decodes stacked encodings with a built-in zip-bomb guard (64 MiB default in `hopper-http`), and preserves raw server-sent headers.
- **Rich request bodies:** JSON, XML, Raw Text, `application/x-www-form-urlencoded`, and `multipart/form-data` with local file uploads (50 MiB default per-file guard in `hopper-core`, read off the UI thread).
- **Zero-dependency syntax highlighting & formatting:** Light/Dark JSON & XML highlighting (including inline `{{var}}` tokens), JSON/XML pretty-formatting, and XML well-formedness validation.
- **Multi-issue pre-flight validation:** Collects all unresolved variables, malformed URLs, invalid RFC 9110 headers/methods, broken JSON/XML, and missing files at once (`Vec<ValidationIssue>`) before sending.
- **Declarative API testing & multi-step Test DSL:** Attach inline assertions (status code, `Content-Type`, body size, duration, headers, JSONPath, 1-based XPath, `regex-lite`) to requests and author secret-safe multi-step `define` / `when` / `use` / `with` / `extract` / `return` workflows across Request, Folder, and Collection tabs (`hopper-scripting`)—evaluated on **Send**, via right-click bottom-up **Run Tests**, or from the **Command Palette (`Ctrl+P`)** (including per-environment **Run All Tests**) with redacted `TestRunReport` results. See the [API Testing Guide](docs/testing-guide.md) and [Test DSL & AST Specification](docs/test-dsl-specification.md).

### Cascading Environments & Auth
- **3-layer cascading environments:** `Collection Base` → `Named Environment` (`Dev`, `QA`, `Prod`, or explicit `Base Only`) → `Folder Overrides`, with both required `{{var}}` and optional `{{?var}}` templates and an inline resolved-source inspector.
- **Environment-steerable request options:** Timeout, TLS verification (`verify_tls = "{{?verify_tls}}"`), and redirect limits cascade and expand from environment variables.
- **Authentication:** Inherit, Bearer Token, Basic Auth, API Key (Header or Query), and **OAuth2 Client Credentials** (`Basic Header` or `Request Body`) with **OIDC Discovery** and an in-memory, zeroizing token cache.

### Network & Diagnostics
- **Per-phase wire telemetry:** DNS lookup, TCP connect, TLS handshake (version, cipher suite, ALPN), TTFB, body download, and redacted redirect chains.
- **Secret-redacted trace export:** Copy or save complete request/response traces as **Markdown** or **JSON** with secrets, `Set-Cookie`, and sensitive URLs redacted.
- **Per-collection Cookie Jar:** Opt-in, RFC 6265-compliant, strictly in zeroized RAM per collection, and wiped on vault lock, workspace switch, or quit.
- **Layered HTTP & SOCKS5 Proxy:** Non-secret global default (`Direct`, `SystemEnv`, or unauthenticated `Manual`) in App Settings plus per-collection `ProxyConfig` overrides with vault-encrypted passwords and `NO_PROXY` (hosts, ports, IPv6, CIDR) support.

### Open-Standard Import & Export
- **OpenAPI 3.0/3.1 & Swagger 2.0 (JSON/YAML):** Derives named environments from `servers[]`, groups endpoints by tag folders, maps auth skeletons, and supports in-place base URL overrides.
- **cURL import & multi-shell preview:** Import POSIX `curl` commands (automatically isolating literal secrets) and preview/edit/copy exported commands for **POSIX `bash`/`zsh`**, **PowerShell (`curl.exe`)**, and **Windows `cmd`**.
- **Secret-free native `.hopper.json`:** Deterministic ID-preserving export with all encrypted secrets and machine-local upload paths stripped, plus collision-safe re-import.

### Keyboard-First Desktop UX & Headless CLI (`hopper-cli`)
- **Desktop GUI (`hopper`):** Resizable 3-pane dock (Collections tree with live search, multi-tab Editor with explicit Save & dirty `*`, Response & Trace viewer), **Command Palette (`Ctrl+P`)**, quick shortcuts (`Ctrl+O`, `Ctrl+S`, `Ctrl+Shift+S`, `Ctrl+Enter`, `Ctrl+K`, `Ctrl+L`), Light/Dark themes, and configurable privacy/history limits in Settings.
- **Headless CLI (`hopper-cli`):** Zero-GUI-dependency CLI sharing the exact same workspace files (`<uuid>.json` + `vault.json`) for CI/CD, terminals, and AI coding agents: `browse`, read-only `validate`, `run`, bottom-up `test` (with `HOPPER_MASTER_KEY`, fork-PR locked-vault `Inconclusive` degradation, `--all-envs`, and JUnit XML via `--junit-output`), `import`/`export` (OpenAPI, cURL file/stdin, bounded remote `http(s)://` URLs, secret-free `.hopper.json`), `collection`/`folder`/`request`/`env`/`script`/`tree move`/`tree prune`/`vault`, and embedded `dsl-help`. See [ADR-0008](docs/0008-headless-cli-architecture.md) and the [GitHub Actions CI example](docs/examples/github-actions-hopper-cli.yml).

---

## Getting Started

### Download Prebuilt Releases

You don't need to build Hopper from source to try it out. Prebuilt binaries for **Linux** and **Windows** are published on the [**Latest GitHub Release**](https://github.com/Icepickle/hopper/releases/latest):

- **Desktop GUI (`hopper`):** Linux AppImage (`.AppImage`), Linux archive (`.tar.gz`), and Windows archive (`.zip`).
- **Headless CLI (`hopper-cli`):** Standalone Linux (`.tar.gz`) and Windows (`.zip`) archives for terminals, CI/CD pipelines, and AI coding agents.

### Try the Demo Workspace

The repository includes a ready-to-use, secret-free [`demo/`](demo/) workspace (`HTTPBin Showcase`) authored entirely with `hopper-cli`:

- **In the desktop app (`hopper`):** click **Open Folder** (`Ctrl+O`) and select the [`demo/`](demo/) directory to explore cascading environments (`Dev`, `Staging`, `Prod`), folder overrides, inline assertions, and multi-step declarative DSL workflows right away.
- **In the CLI (`hopper-cli`):**
  ```bash
  hopper-cli -w ./demo browse
  hopper-cli -w ./demo validate --strict
  hopper-cli -w ./demo test
  ```

### Build from Source

#### Prerequisites

- **Rust toolchain** (`1.95+`, Edition 2024 — install via [rustup](https://rustup.rs/)).
- **Linux desktop build libraries** (required by `eframe`/`winit`/`glow`; native file dialogs use `xdg-desktop-portal` at runtime with no GTK compile-time dependency):
  - **Debian / Ubuntu:**
    ```bash
    sudo apt-get install -y pkg-config libxkbcommon-dev libwayland-dev libx11-dev libgl1-mesa-dev
    ```
  - **Fedora:**
    ```bash
    sudo dnf install -y pkg-config libxkbcommon-devel wayland-devel libX11-devel mesa-libGL-devel
    ```
  - **Solus:**
    ```bash
    sudo eopkg it pkg-config libxkbcommon-devel wayland-devel libx11-devel mesalib-devel
    ```
- **Windows:** Standard MSVC toolchain (`x86_64-pc-windows-msvc`).

#### Build & Run

```bash
# Run the native desktop client
cargo run -p hopper-ui

# Run the headless CLI
cargo run -p hopper-cli -- --help

# Run full workspace formatting, lint, and test checks
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

---

## Workspace Architecture

Hopper follows a clean, core-first workspace architecture with black-box Given-When-Then behavior specs under [`specs/`](specs/):

| Crate | Responsibility |
| :--- | :--- |
| `hopper-core` | Domain models, cascading environments, template expansion, XML/JSON/multipart validation, OAuth2/OIDC, Cookie Jar, Proxy config, and async port traits. |
| `hopper-http` | `hyper` + `tokio-rustls` HTTP/1.1 & HTTP/2 transport, wire telemetry, RFC 9110 redirects, `gzip`/`deflate`/`br` decompression, and HTTP/SOCKS5 proxies. |
| `hopper-secrets` | `Argon2id` key derivation + `XChaCha20-Poly1305` AEAD vault with zeroized memory handling. |
| `hopper-storage` | Atomic JSON persistence for collections (`<uuid>.json`) and vault headers (`vault.json`). |
| `hopper-import` | OpenAPI 3/Swagger 2 (JSON/YAML), cURL import/export, and secret-free `.hopper.json` export/import. |
| `hopper-scripting` | Hand-written pure-Rust Hopper Test DSL lexer, parser, downward-only static validator & cycle checker, canonical formatter, and multi-step bottom-up workflow runner. |
| `hopper-cli` | Native headless CLI (`hopper-cli`) for CI/CD test execution (text, JSON, JUnit XML), workspace validation, remote/local import/export, DSL scripting, tree refactoring, and AI-agent authoring. |
| `hopper-ui` | Native `eframe`/`egui` + `egui_dock` desktop frontend with framework-agnostic MVVM state layer. |

Architecture Decision Records live under [`docs/`](docs/), and directional ideas are tracked in [`ROADMAP.md`](ROADMAP.md).

---

## License & Attributions

Hopper (including all workspace crates: `hopper-core`, `hopper-http`, `hopper-secrets`, `hopper-storage`, `hopper-import`, `hopper-scripting`, `hopper-cli`, and `hopper-ui`) is licensed under the **MIT License** — see [`LICENSE`](LICENSE) for full terms.

Third-party crate licenses and embedded asset attributions (including **Phosphor Icons**, MIT) are documented in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
