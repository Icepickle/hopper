//! Canonical, deterministic formatter converting a [`TestSuite`] AST back into clean Hopper Test
//! DSL text that round-trips losslessly through [`crate::compile_script`].

use std::fmt::Write;

use hopper_core::{
    AssertionRule, Collection, DurationMatcher, ExtractFormat, ExtractRule, NumericMatcher,
    ReturnExpr, StatusMatcher, StringMatcher, TestCase, TestExpr, TestInvocation, TestStep,
    TestSuite, TestVarBinding, ValueMatcher,
};

use crate::ScriptScope;
use crate::validate::ScopeIndex;

/// Formats `suite` at `scope` inside `collection` into canonical Hopper Test DSL text, resolving
/// stored `RequestId` / `TestCaseId` UUIDs into the shortest unambiguous friendly name or relative
/// path.
#[must_use]
pub fn format_suite(collection: &Collection, scope: ScriptScope, suite: &TestSuite) -> String {
    let idx = ScopeIndex::build(collection, scope, None);
    let mut blocks: Vec<String> = Vec::new();

    if !suite.inline_assertions.is_empty() {
        for chunk in group_expect_blocks(&suite.inline_assertions) {
            let mut s = String::new();
            write_expect_block(&mut s, &chunk, 0);
            blocks.push(s);
        }
    }

    if !suite.inline_extractions.is_empty() {
        for (format, rules) in group_inline_extractions(&suite.inline_extractions) {
            let mut s = String::new();
            write_extract_block(&mut s, format, &rules, None, 0);
            blocks.push(s);
        }
    }

    for case in &suite.cases {
        let mut s = String::new();
        write_test_case(&mut s, case, &idx);
        blocks.push(s);
    }

    for inv in &suite.entrypoints {
        let mut s = String::new();
        write_invocation(&mut s, inv, &idx, 0);
        blocks.push(s);
    }

    blocks.join("\n\n")
}

/// Formats only the `define` cases and top-level `when` entrypoints of `suite` (useful when
/// Request inline assertions are edited in the separate visual Assertions table).
#[must_use]
pub fn format_cases_and_entrypoints(
    collection: &Collection,
    scope: ScriptScope,
    suite: &TestSuite,
) -> String {
    let subset = TestSuite {
        inline_assertions: Vec::new(),
        inline_extractions: Vec::new(),
        cases: suite.cases.clone(),
        entrypoints: suite.entrypoints.clone(),
    };
    format_suite(collection, scope, &subset)
}

fn write_test_case(out: &mut String, case: &TestCase, idx: &ScopeIndex) {
    let _ = writeln!(out, "define {}({})", case.name, case.ctx_param);
    for step in &case.steps {
        match step {
            TestStep::When {
                target_case_id,
                with,
                alias,
            } => {
                let inv = TestInvocation {
                    target_case_id: *target_case_id,
                    with: with.clone(),
                    alias: alias.clone(),
                };
                write_invocation(out, &inv, idx, 2);
                out.push('\n');
            }
            TestStep::UseRequest { request_id, with } => {
                let target = idx.display_request_ref(*request_id);
                let _ = write!(out, "  use {}", format_target_ref(&target));
                if !with.is_empty() {
                    out.push_str(" with ");
                    write_binding_map(out, with);
                }
                out.push('\n');
            }
            TestStep::WithOverrides { entries } => {
                out.push_str("  with ");
                write_binding_map(out, entries);
                out.push('\n');
            }
            TestStep::Expect { assertions } => {
                for chunk in group_expect_blocks(assertions) {
                    write_expect_block(out, &chunk, 2);
                    out.push('\n');
                }
            }
            TestStep::Extract {
                format,
                entries,
                alias,
            } => {
                write_extract_block(out, *format, entries, alias.as_deref(), 2);
                out.push('\n');
            }
        }
    }
    if let Some(ret) = &case.return_value {
        match ret {
            ReturnExpr::Extract { format, entries } => {
                out.push_str("  return ");
                write_extract_expr_indented(out, *format, entries, 2);
                out.push('\n');
            }
            ReturnExpr::Object { entries } => {
                out.push_str("  return ");
                write_binding_map(out, entries);
                out.push('\n');
            }
        }
    }
    out.push_str("end");
}

fn write_invocation(out: &mut String, inv: &TestInvocation, idx: &ScopeIndex, indent: usize) {
    push_indent(out, indent);
    let target = idx.display_case_ref(inv.target_case_id);
    let _ = write!(out, "when {}", format_target_ref(&target));
    if !inv.with.is_empty() {
        out.push_str(" with ");
        write_binding_map(out, &inv.with);
    }
    if let Some(alias) = &inv.alias {
        let _ = write!(out, " as {alias}");
    }
}

fn write_binding_map(out: &mut String, entries: &[TestVarBinding]) {
    if entries.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{ ");
    for (i, entry) in entries.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = write!(
            out,
            "{}: {}",
            format_key_name(&entry.key),
            format_expr(&entry.value)
        );
    }
    out.push_str(" }");
}

/// Groups assertions into `expect { ... }` blocks while preserving exact ordering and avoiding
/// duplicate singular fields (`code`, `contentType`, `size`, `duration`) within the same block.
fn group_expect_blocks(rules: &[AssertionRule]) -> Vec<Vec<&AssertionRule>> {
    let mut blocks: Vec<Vec<&AssertionRule>> = Vec::new();
    let mut current: Vec<&AssertionRule> = Vec::new();

    for rule in rules {
        let conflicts = match rule {
            AssertionRule::StatusCode { .. } => current
                .iter()
                .any(|r| matches!(r, AssertionRule::StatusCode { .. })),
            AssertionRule::ContentType { .. } => current
                .iter()
                .any(|r| matches!(r, AssertionRule::ContentType { .. })),
            AssertionRule::BodySize { .. } => current
                .iter()
                .any(|r| matches!(r, AssertionRule::BodySize { .. })),
            AssertionRule::DurationMs { .. } => current
                .iter()
                .any(|r| matches!(r, AssertionRule::DurationMs { .. })),
            AssertionRule::Header { .. }
            | AssertionRule::JsonPath { .. }
            | AssertionRule::XmlPath { .. } => false,
        };
        if conflicts && !current.is_empty() {
            blocks.push(std::mem::take(&mut current));
        }
        current.push(rule);
    }
    if !current.is_empty() {
        blocks.push(current);
    }
    blocks
}

fn write_expect_block(out: &mut String, rules: &[&AssertionRule], indent: usize) {
    let mut fields: Vec<String> = Vec::new();
    let mut idx = 0;

    while idx < rules.len() {
        match rules[idx] {
            AssertionRule::StatusCode { matcher } => {
                fields.push(format!("code: {}", format_status_matcher(matcher)));
                idx += 1;
            }
            AssertionRule::ContentType { matcher } => {
                fields.push(format!("contentType: {}", format_string_matcher(matcher)));
                idx += 1;
            }
            AssertionRule::BodySize { matcher } => {
                fields.push(format!("size: {}", format_numeric_matcher(matcher)));
                idx += 1;
            }
            AssertionRule::DurationMs { matcher } => {
                fields.push(format!("duration: {}", format_duration_matcher(matcher)));
                idx += 1;
            }
            AssertionRule::Header { .. } => {
                let mut items = Vec::new();
                while idx < rules.len() {
                    if let AssertionRule::Header { name, matcher } = rules[idx] {
                        items.push(format_header_expect(name, matcher));
                        idx += 1;
                    } else {
                        break;
                    }
                }
                fields.push(format!("headers: [{}]", items.join(", ")));
            }
            AssertionRule::JsonPath { .. } => {
                let mut entries = Vec::new();
                while idx < rules.len() {
                    if let AssertionRule::JsonPath { path, matcher } = rules[idx] {
                        entries.push(format!(
                            "{}: {}",
                            format_string(path),
                            format_value_matcher(matcher)
                        ));
                        idx += 1;
                    } else {
                        break;
                    }
                }
                fields.push(format_nested_map("json", &entries, indent + 2));
            }
            AssertionRule::XmlPath { .. } => {
                let mut entries = Vec::new();
                while idx < rules.len() {
                    if let AssertionRule::XmlPath { path, matcher } = rules[idx] {
                        entries.push(format!(
                            "{}: {}",
                            format_string(path),
                            format_value_matcher(matcher)
                        ));
                        idx += 1;
                    } else {
                        break;
                    }
                }
                fields.push(format_nested_map("xml", &entries, indent + 2));
            }
        }
    }

    push_indent(out, indent);
    if fields.len() == 1 && !fields[0].contains('\n') {
        let _ = write!(out, "expect {{ {} }}", fields[0]);
        return;
    }

    out.push_str("expect {\n");
    for (i, field) in fields.iter().enumerate() {
        push_indent(out, indent + 2);
        out.push_str(field);
        if i + 1 < fields.len() {
            out.push(',');
        }
        out.push('\n');
    }
    push_indent(out, indent);
    out.push('}');
}

fn format_nested_map(name: &str, entries: &[String], indent: usize) -> String {
    if entries.len() == 1 {
        return format!("{name}: {{ {} }}", entries[0]);
    }
    let mut s = format!("{name}: {{\n");
    for (i, entry) in entries.iter().enumerate() {
        push_indent(&mut s, indent + 2);
        s.push_str(entry);
        if i + 1 < entries.len() {
            s.push(',');
        }
        s.push('\n');
    }
    push_indent(&mut s, indent);
    s.push('}');
    s
}

fn write_extract_block(
    out: &mut String,
    format: ExtractFormat,
    entries: &[ExtractRule],
    alias: Option<&str>,
    indent: usize,
) {
    push_indent(out, indent);
    write_extract_expr_indented(out, format, entries, indent);
    if let Some(a) = alias {
        let _ = write!(out, " as {a}");
    }
}

fn write_extract_expr_indented(
    out: &mut String,
    format: ExtractFormat,
    entries: &[ExtractRule],
    indent: usize,
) {
    let fmt_name = match format {
        ExtractFormat::Json => "json",
        ExtractFormat::Xml => "xml",
        ExtractFormat::Header => "header",
    };
    let _ = write!(out, "extract({fmt_name}) {{");
    if entries.is_empty() {
        out.push('}');
        return;
    }
    out.push('\n');
    for (i, rule) in entries.iter().enumerate() {
        push_indent(out, indent + 2);
        if rule.secret {
            out.push_str("secret ");
        }
        let _ = write!(
            out,
            "{}: {}",
            format_key_name(&rule.key),
            format_string(&rule.path)
        );
        if i + 1 < entries.len() {
            out.push(',');
        }
        out.push('\n');
    }
    push_indent(out, indent);
    out.push('}');
}

fn group_inline_extractions(rules: &[ExtractRule]) -> Vec<(ExtractFormat, Vec<ExtractRule>)> {
    let mut groups: Vec<(ExtractFormat, Vec<ExtractRule>)> = Vec::new();
    for rule in rules {
        let fmt = if rule.path.trim_start().starts_with('$') {
            ExtractFormat::Json
        } else if rule.path.trim_start().starts_with('/') {
            ExtractFormat::Xml
        } else {
            ExtractFormat::Header
        };
        if let Some((last_fmt, bucket)) = groups.last_mut()
            && *last_fmt == fmt
        {
            bucket.push(rule.clone());
            continue;
        }
        groups.push((fmt, vec![rule.clone()]));
    }
    groups
}

fn format_status_matcher(matcher: &StatusMatcher) -> String {
    match matcher {
        StatusMatcher::Exact(code) => code.to_string(),
        StatusMatcher::Range { min, max } => format!("{min}..{max}"),
        StatusMatcher::OneOf(codes) => format!(
            "[{}]",
            codes
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn format_string_matcher(matcher: &StringMatcher) -> String {
    match matcher {
        StringMatcher::Equals(e) => format!("== {}", format_expr(e)),
        StringMatcher::Contains(e) => format_expr(e),
        StringMatcher::StartsWith(e) => format!("startsWith {}", format_expr(e)),
        StringMatcher::EndsWith(e) => format!("endsWith {}", format_expr(e)),
        StringMatcher::Matches(pat) => format!("matches {}", format_string(pat)),
    }
}

fn format_numeric_matcher(matcher: &NumericMatcher) -> String {
    match matcher {
        NumericMatcher::Equals(n) => n.to_string(),
        NumericMatcher::NotEquals(n) => format!("!= {n}"),
        NumericMatcher::LessThan(n) => format!("< {n}"),
        NumericMatcher::LessOrEqual(n) => format!("<= {n}"),
        NumericMatcher::GreaterThan(n) => format!("> {n}"),
        NumericMatcher::GreaterOrEqual(n) => format!(">= {n}"),
        NumericMatcher::Bounds { min, max } => {
            let mut parts = Vec::new();
            if let Some(lo) = min {
                parts.push(format!("min: {lo}"));
            }
            if let Some(hi) = max {
                parts.push(format!("max: {hi}"));
            }
            format!("{{ {} }}", parts.join(", "))
        }
    }
}

fn format_duration_matcher(matcher: &DurationMatcher) -> String {
    match matcher {
        DurationMatcher::LessThanMs(ms) => format!("< {}", format_duration_ms(*ms)),
        DurationMatcher::LessOrEqualMs(ms) => format!("<= {}", format_duration_ms(*ms)),
        DurationMatcher::GreaterThanMs(ms) => format!("> {}", format_duration_ms(*ms)),
        DurationMatcher::GreaterOrEqualMs(ms) => format!(">= {}", format_duration_ms(*ms)),
    }
}

fn format_duration_ms(ms: u64) -> String {
    if ms > 0 && ms.is_multiple_of(1000) {
        format!("{}s", ms / 1000)
    } else {
        format!("{ms}ms")
    }
}

fn format_header_expect(name: &str, matcher: &ValueMatcher) -> String {
    if matches!(matcher, ValueMatcher::Exists) && !name.contains('=') {
        return format_string(name);
    }
    format!(
        "{}: {}",
        format_key_name(name),
        format_value_matcher(matcher)
    )
}

fn format_value_matcher(matcher: &ValueMatcher) -> String {
    match matcher {
        ValueMatcher::Exists => "exists".to_owned(),
        ValueMatcher::NotExists => "notExists".to_owned(),
        ValueMatcher::IsNull => "null".to_owned(),
        ValueMatcher::NotNull => "notNull".to_owned(),
        ValueMatcher::Equals(TestExpr::Null) => "== null".to_owned(),
        ValueMatcher::Equals(e) => format_expr(e),
        ValueMatcher::NotEquals(e) => format!("!= {}", format_expr(e)),
        ValueMatcher::LessThan(e) => format!("< {}", format_expr(e)),
        ValueMatcher::LessOrEqual(e) => format!("<= {}", format_expr(e)),
        ValueMatcher::GreaterThan(e) => format!("> {}", format_expr(e)),
        ValueMatcher::GreaterOrEqual(e) => format!(">= {}", format_expr(e)),
        ValueMatcher::Contains(e) => format!("contains {}", format_expr(e)),
        ValueMatcher::StartsWith(e) => format!("startsWith {}", format_expr(e)),
        ValueMatcher::EndsWith(e) => format!("endsWith {}", format_expr(e)),
        ValueMatcher::Matches(pat) => format!("matches {}", format_string(pat)),
    }
}

fn format_expr(expr: &TestExpr) -> String {
    match expr {
        TestExpr::String(s) => format_string(s),
        TestExpr::Integer(i) => i.to_string(),
        TestExpr::Number(n) => n.clone(),
        TestExpr::Bool(b) => b.to_string(),
        TestExpr::Null => "null".to_owned(),
        TestExpr::CtxPath(segs) => segs.join("."),
    }
}

fn format_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('\'');
    out
}

fn is_bare_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn format_key_name(key: &str) -> String {
    if is_bare_ident(key) && key != "secret" {
        key.to_owned()
    } else {
        format_string(key)
    }
}

fn format_target_ref(target: &str) -> String {
    let is_reserved = matches!(
        target,
        "define" | "end" | "when" | "use" | "with" | "as" | "return" | "expect" | "extract"
    );
    if is_bare_ident(target) && !is_reserved {
        target.to_owned()
    } else {
        format_string(target)
    }
}

fn push_indent(out: &mut String, count: usize) {
    for _ in 0..count {
        out.push(' ');
    }
}
