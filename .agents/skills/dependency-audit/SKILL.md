---
name: dependency-audit
description: >-
  Audits candidate Rust crates and external libraries before adding them to
  Cargo.toml for public availability, MIT/Apache-2.0 direct license compliance,
  permissive transitive license compliance, and Linux/Windows support. Use
  whenever proposing, comparing, or adding any dependency.
---

# Dependency Audit

Run this checklist before adding any crate to `Cargo.toml` or recommending a
library to the user.

## License Policy

- **Public availability:** Must be publicly available (e.g., on `crates.io` with
  a public repository).
- **Direct dependencies:** Strictly `MIT`, `Apache-2.0`, or dual/multi-licensed
  where `MIT` or `Apache-2.0` can be elected (e.g., `MIT OR Apache-2.0`).
- **Transitive dependencies:** Allow `MIT`, `Apache-2.0`, `BSD-2-Clause`,
  `BSD-3-Clause`, `ISC`, `Zlib`, and `Unicode-3.0`.
- **Disallowed / escalate:** Any copyleft (`GPL`, `LGPL`, `AGPL`, `MPL`),
  proprietary, or missing/unknown license in direct or transitive dependencies
  must be flagged and must not be added silently.

## Steps

1. **Check necessity first**
   - Confirm the capability cannot be cleanly implemented with Rust's standard
     library or an already-approved workspace dependency.

2. **Inspect the candidate crate**
   Verify (and cite the source):
   - Public registry entry (`crates.io`) and active maintenance status.
   - Exact SPDX license expression for the target version.
   - Linux and Windows support, including any native/system library or C
     toolchain requirements.
   - Minimal feature flags needed (`default-features = false` where practical to
     shrink the transitive tree).

3. **Verify the transitive dependency tree**
   Once Cargo is initialized and the crate is resolved, inspect all transitive
   licenses using `cargo metadata` or `cargo deny` (if installed):
   ```bash
   cargo metadata --format-version 1 | python3 -c '
   import json, sys
   data = json.load(sys.stdin)
   for p in sorted(data["packages"], key=lambda x: x["name"]):
       print(f"{p[\"name\"]} {p[\"version\"]}: {p.get(\"license\") or p.get(\"license_file\") or \"UNKNOWN\"}")
   '
   ```
   (Or run `cargo deny check licenses` once `deny.toml` is configured.)
   Flag every package whose license falls outside the policy allowlist.

4. **Flag unverified claims explicitly**
   - If you cannot query `crates.io` or resolve `Cargo.lock` in the current
     environment (e.g., offline sandbox), state clearly which license/version
     details are **unverified** and require verification before finalizing the
     dependency.

5. **Present recommendation**
   - If multiple candidate crates fit (e.g., UI frameworks, HTTP clients, crypto
     libraries), present a concise comparison table covering license, platform
     support, maturity, and trade-offs, and wait for user approval before adding
     the dependency.
