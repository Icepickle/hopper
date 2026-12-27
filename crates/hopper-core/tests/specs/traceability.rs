//! Automated one-way spec traceability check.
//!
//! Ensures every `### <PREFIX>-<NNN>:` scenario in `specs/**/*.md`:
//! 1. Has a unique Scenario ID.
//! 2. Contains no inverted `**Mapped tests:**` code references.
//! 3. Is referenced by at least one black-box integration test under `crates/*/tests/`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    // CARGO_MANIFEST_DIR is `<workspace>/crates/hopper-core`
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn collect_files(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, ext, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some(ext) {
            out.push(path);
        }
    }
}

/// Parses `### <PREFIX>-<NNN>:` scenario headings from a spec Markdown file, returning both
/// valid scenario IDs and any malformed `### ` headings.
fn parse_scenario_ids(content: &str) -> (Vec<String>, Vec<String>) {
    let mut ids = Vec::new();
    let mut malformed = Vec::new();
    for line in content.lines() {
        let Some(rest) = line.strip_prefix("### ") else {
            continue;
        };
        let Some((id, title)) = rest.split_once(':') else {
            malformed.push(line.to_owned());
            continue;
        };
        let id = id.trim();
        let Some((prefix, num)) = id.split_once('-') else {
            malformed.push(line.to_owned());
            continue;
        };
        if !prefix.is_empty()
            && prefix
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            && !num.is_empty()
            && num.chars().all(|c| c.is_ascii_digit())
            && !title.trim().is_empty()
        {
            ids.push(id.to_owned());
        } else {
            malformed.push(line.to_owned());
        }
    }
    (ids, malformed)
}

fn is_test_attribute(line: &str) -> bool {
    let Some(inner) = line.strip_prefix("#[").and_then(|s| s.strip_suffix(']')) else {
        return false;
    };
    let trimmed = inner.trim();
    trimmed == "test"
        || trimmed == "tokio::test"
        || trimmed.starts_with("tokio::test(")
        || trimmed == "core::prelude::v1::test"
}

#[test]
fn all_spec_scenarios_are_unique_clean_and_covered_by_integration_tests() {
    // Arrange
    let root = workspace_root();
    let specs_dir = root.join("specs");
    let crates_dir = root.join("crates");

    let mut spec_files = Vec::new();
    collect_files(&specs_dir, "md", &mut spec_files);
    spec_files.sort();
    assert!(
        !spec_files.is_empty(),
        "expected Markdown files under specs/"
    );

    // Collect every Scenario ID and ensure zero `**Mapped tests:**` reverse links or malformed headings exist.
    let mut scenario_locations: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut duplicates = Vec::new();
    let mut reverse_links = Vec::new();
    let mut malformed_headings = Vec::new();

    for spec_path in &spec_files {
        let content = fs::read_to_string(spec_path).expect("read spec file");
        if content.contains("**Mapped tests:**") {
            reverse_links.push(spec_path.display().to_string());
        }
        let (ids, bad) = parse_scenario_ids(&content);
        for heading in bad {
            malformed_headings.push(format!("{}: {heading}", spec_path.display()));
        }
        for id in ids {
            if let Some(prev) = scenario_locations.insert(id.clone(), spec_path.clone()) {
                duplicates.push(format!(
                    "{id} defined in both {} and {}",
                    prev.display(),
                    spec_path.display()
                ));
            }
        }
    }

    // Collect all Rust source under `crates/*/tests/**/*.rs`.
    let mut test_files = Vec::new();
    if let Ok(entries) = fs::read_dir(&crates_dir) {
        for entry in entries.flatten() {
            let tests_dir = entry.path().join("tests");
            if tests_dir.is_dir() {
                collect_files(&tests_dir, "rs", &mut test_files);
            }
        }
    }

    // Extract active (non-#[ignore]) test function names across `crates/*/tests/**/*.rs`.
    let mut active_test_fns: BTreeSet<String> = BTreeSet::new();
    for test_path in &test_files {
        if test_path.file_name().and_then(|s| s.to_str()) == Some("traceability.rs") {
            continue;
        }
        let Ok(content) = fs::read_to_string(test_path) else {
            continue;
        };
        let mut saw_test_attr = false;
        let mut saw_ignore_attr = false;
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.starts_with("#[") {
                if is_test_attribute(line) {
                    saw_test_attr = true;
                }
                if line.starts_with("#[ignore") {
                    saw_ignore_attr = true;
                }
                continue;
            }
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            if saw_test_attr
                && !saw_ignore_attr
                && let Some(after_fn) = line
                    .strip_prefix("fn ")
                    .or_else(|| line.strip_prefix("async fn "))
                    .or_else(|| line.strip_prefix("pub fn "))
                    .or_else(|| line.strip_prefix("pub async fn "))
            {
                let fn_name = after_fn
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .next()
                    .unwrap_or("");
                if !fn_name.is_empty() {
                    active_test_fns.insert(fn_name.to_owned());
                }
            }
            // Any non-attribute item line (`fn`, `struct`, `enum`, `mod`, `impl`, `const`, etc.)
            // terminates pending outer attributes so they cannot bleed onto a later function.
            saw_test_attr = false;
            saw_ignore_attr = false;
        }
    }

    // Act
    let mut uncovered: BTreeSet<String> = BTreeSet::new();
    for id in scenario_locations.keys() {
        let snake_prefix = format!("{}_", id.to_ascii_lowercase().replace('-', "_"));
        let covered = active_test_fns.iter().any(|fn_name| {
            fn_name.starts_with(&snake_prefix) || fn_name == &snake_prefix[..snake_prefix.len() - 1]
        });
        if !covered {
            uncovered.insert(id.clone());
        }
    }

    // Assert
    assert!(
        reverse_links.is_empty(),
        "specs/ must not contain inverted `**Mapped tests:**` lines: {reverse_links:?}"
    );
    assert!(
        malformed_headings.is_empty(),
        "malformed `### <ID>: <title>` scenario headings in specs/: {malformed_headings:?}"
    );
    assert!(
        duplicates.is_empty(),
        "duplicate Scenario IDs found in specs/: {duplicates:?}"
    );
    assert!(
        uncovered.is_empty(),
        "Scenario IDs in specs/ without a black-box test in crates/*/tests/: {uncovered:?}"
    );
    assert!(
        scenario_locations.len() >= 80,
        "expected >= 80 spec scenarios, found {}",
        scenario_locations.len()
    );
}
