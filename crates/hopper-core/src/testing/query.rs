//! Pure-Rust JSONPath subset and standard 1-based XPath subset evaluators for declarative testing.

use serde_json::Value;
use thiserror::Error;

use crate::xml::{
    XmlToken, parse_tag_attributes, tokenize_xml, unescape_xml_entities, validate_xml_tokens,
};

/// Errors returned while parsing or evaluating a JSONPath or 1-based XPath query.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum QueryError {
    #[error("invalid JSONPath '{path}': {reason}")]
    InvalidJsonPath { path: String, reason: String },

    #[error("invalid XPath '{path}': {reason}")]
    InvalidXmlPath { path: String, reason: String },

    #[error("invalid XML document: {0}")]
    InvalidXmlDocument(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonSegment {
    Field(String),
    Index(isize),
    Length,
}

/// Validates a Hopper JSONPath subset expression pre-flight (`$`, `.field`, `['key']`, `[0]`,
/// `[-1]`, terminal `.length()`).
pub fn validate_json_path(path: &str) -> Result<(), QueryError> {
    parse_json_path(path).map(|_| ())
}

/// Evaluates a Hopper JSONPath subset expression against `root`.
///
/// Returns `Ok(Some(Value))` when found (including `Value::Number` for `.length()`),
/// `Ok(None)` when a path segment does not exist, or `Err(QueryError)` when `path` is malformed.
pub fn query_json_path(root: &Value, path: &str) -> Result<Option<Value>, QueryError> {
    let segments = parse_json_path(path)?;
    let mut current = root;

    for seg in segments {
        match seg {
            JsonSegment::Field(name) => match current.as_object().and_then(|obj| obj.get(&name)) {
                Some(next) => current = next,
                None => return Ok(None),
            },
            JsonSegment::Index(idx) => {
                let Some(arr) = current.as_array() else {
                    return Ok(None);
                };
                let resolved_idx = if idx >= 0 {
                    idx as usize
                } else {
                    let abs = idx.unsigned_abs();
                    let Some(pos) = arr.len().checked_sub(abs) else {
                        return Ok(None);
                    };
                    pos
                };
                match arr.get(resolved_idx) {
                    Some(next) => current = next,
                    None => return Ok(None),
                }
            }
            JsonSegment::Length => {
                let len = match current {
                    Value::Array(arr) => arr.len(),
                    Value::Object(map) => map.len(),
                    Value::String(s) => s.chars().count(),
                    _ => return Ok(None),
                };
                return Ok(Some(Value::Number(serde_json::Number::from(len))));
            }
        }
    }

    Ok(Some(current.clone()))
}

fn parse_json_path(path: &str) -> Result<Vec<JsonSegment>, QueryError> {
    let trimmed = path.trim();
    let Some(mut rest) = trimmed.strip_prefix('$') else {
        return Err(QueryError::InvalidJsonPath {
            path: path.to_owned(),
            reason: "JSONPath must start with '$'".to_owned(),
        });
    };

    let mut segments = Vec::new();
    while !rest.is_empty() {
        if let Some(after_dot) = rest.strip_prefix('.') {
            if let Some(after_len) = after_dot.strip_prefix("length()") {
                if !after_len.is_empty() {
                    return Err(QueryError::InvalidJsonPath {
                        path: path.to_owned(),
                        reason: "'.length()' must be the final segment".to_owned(),
                    });
                }
                segments.push(JsonSegment::Length);
                rest = "";
                continue;
            }
            let end = after_dot.find(['.', '[']).unwrap_or(after_dot.len());
            let field = &after_dot[..end];
            if field.is_empty() || field.contains(char::is_whitespace) || field.contains(']') {
                return Err(QueryError::InvalidJsonPath {
                    path: path.to_owned(),
                    reason: format!("invalid field segment '.{field}'"),
                });
            }
            segments.push(JsonSegment::Field(field.to_owned()));
            rest = &after_dot[end..];
        } else if let Some(after_open) = rest.strip_prefix('[') {
            if let Some(first) = after_open.bytes().next()
                && (first == b'\'' || first == b'"')
            {
                let quote = first as char;
                let (key, consumed) =
                    parse_quoted_key(&after_open[1..], quote).ok_or_else(|| {
                        QueryError::InvalidJsonPath {
                            path: path.to_owned(),
                            reason: "unclosed quoted bracket key".to_owned(),
                        }
                    })?;
                let after_quote = &after_open[1 + consumed..];
                let Some(after_close) = after_quote.strip_prefix(']') else {
                    return Err(QueryError::InvalidJsonPath {
                        path: path.to_owned(),
                        reason: "expected ']' after quoted key".to_owned(),
                    });
                };
                segments.push(JsonSegment::Field(key));
                rest = after_close;
            } else {
                let Some(close_idx) = after_open.find(']') else {
                    return Err(QueryError::InvalidJsonPath {
                        path: path.to_owned(),
                        reason: "unclosed '[' array index".to_owned(),
                    });
                };
                let idx_str = after_open[..close_idx].trim();
                let idx = idx_str
                    .parse::<isize>()
                    .map_err(|_| QueryError::InvalidJsonPath {
                        path: path.to_owned(),
                        reason: format!("invalid array index '{idx_str}'"),
                    })?;
                segments.push(JsonSegment::Index(idx));
                rest = &after_open[close_idx + 1..];
            }
        } else {
            return Err(QueryError::InvalidJsonPath {
                path: path.to_owned(),
                reason: format!("unexpected token at '{rest}' (expected '.' or '[')"),
            });
        }
    }

    Ok(segments)
}

fn parse_quoted_key(input: &str, quote: char) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut chars = input.char_indices();
    while let Some((idx, ch)) = chars.next() {
        if ch == '\\' {
            let (_, escaped) = chars.next()?;
            out.push(escaped);
        } else if ch == quote {
            return Some((out, idx + ch.len_utf8()));
        } else {
            out.push(ch);
        }
    }
    None
}

/// Lightweight parsed XML document used for evaluating 1-based XPath queries without external crates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlDocument {
    root: XmlElement,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct XmlElement {
    name: String,
    attrs: Vec<(String, String)>,
    text: String,
    children: Vec<XmlElement>,
}

impl XmlDocument {
    /// Validates and parses an XML 1.0 document into a lightweight DOM tree.
    pub fn parse(input: &str) -> Result<Self, QueryError> {
        let tokens = tokenize_xml(input).map_err(QueryError::InvalidXmlDocument)?;
        validate_xml_tokens(&tokens).map_err(QueryError::InvalidXmlDocument)?;

        let mut stack: Vec<XmlElement> = Vec::new();
        let mut root: Option<XmlElement> = None;

        for tok in tokens {
            match tok {
                XmlToken::Decl(_) | XmlToken::Comment(_) | XmlToken::Doctype(_) => {}
                XmlToken::CData(raw) => {
                    if let Some(current) = stack.last_mut() {
                        let inner = raw
                            .strip_prefix("<![CDATA[")
                            .and_then(|s| s.strip_suffix("]]>"))
                            .unwrap_or(raw);
                        current.text.push_str(inner);
                    }
                }
                XmlToken::Text(raw) => {
                    if let Some(current) = stack.last_mut() {
                        current.text.push_str(&unescape_xml_entities(raw));
                    }
                }
                XmlToken::SelfClosingTag { name, raw } => {
                    let elem = XmlElement {
                        name,
                        attrs: parse_tag_attributes(raw),
                        text: String::new(),
                        children: Vec::new(),
                    };
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(elem);
                    } else {
                        root = Some(elem);
                    }
                }
                XmlToken::OpenTag { name, raw } => {
                    stack.push(XmlElement {
                        name,
                        attrs: parse_tag_attributes(raw),
                        text: String::new(),
                        children: Vec::new(),
                    });
                }
                XmlToken::CloseTag(_) => {
                    if let Some(finished) = stack.pop() {
                        if let Some(parent) = stack.last_mut() {
                            parent.children.push(finished);
                        } else {
                            root = Some(finished);
                        }
                    }
                }
            }
        }

        root.map(|root| Self { root })
            .ok_or_else(|| QueryError::InvalidXmlDocument("missing root element".to_owned()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct XmlStep {
    tag: String,
    /// Standard 1-based XPath index (`1` = first matching element).
    index_1based: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum XmlTerminal {
    ElementText,
    Attribute(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedXmlPath {
    steps: Vec<XmlStep>,
    terminal: XmlTerminal,
}

/// Validates a standard 1-based Hopper XPath subset expression pre-flight
/// (`/root/child`, `/root/item[1]`, `/root/item[1]/@attr`, `/root/item[1]/text()`).
pub fn validate_xml_path(path: &str) -> Result<(), QueryError> {
    parse_xml_path(path).map(|_| ())
}

/// Evaluates a standard 1-based XPath subset expression against a parsed [`XmlDocument`].
pub fn query_xml_path(doc: &XmlDocument, path: &str) -> Result<Option<String>, QueryError> {
    let parsed = parse_xml_path(path)?;
    let Some(first) = parsed.steps.first() else {
        return Ok(None);
    };
    if doc.root.name != first.tag || first.index_1based != 1 {
        return Ok(None);
    }

    let mut current = &doc.root;
    for step in &parsed.steps[1..] {
        let mut matches = current.children.iter().filter(|c| c.name == step.tag);
        let Some(next) = matches.nth(step.index_1based - 1) else {
            return Ok(None);
        };
        current = next;
    }

    match parsed.terminal {
        XmlTerminal::ElementText => Ok(Some(current.text.trim().to_owned())),
        XmlTerminal::Attribute(attr_name) => Ok(current
            .attrs
            .iter()
            .find(|(k, _)| k == &attr_name)
            .map(|(_, v)| v.clone())),
    }
}

fn parse_xml_path(path: &str) -> Result<ParsedXmlPath, QueryError> {
    let trimmed = path.trim();
    let Some(rest) = trimmed.strip_prefix('/') else {
        return Err(QueryError::InvalidXmlPath {
            path: path.to_owned(),
            reason: "XPath must start with '/'".to_owned(),
        });
    };
    if rest.is_empty() || rest.ends_with('/') {
        return Err(QueryError::InvalidXmlPath {
            path: path.to_owned(),
            reason: "XPath cannot be empty or end with '/'".to_owned(),
        });
    }

    let raw_segments: Vec<&str> = rest.split('/').collect();
    let mut steps = Vec::new();
    let mut terminal = XmlTerminal::ElementText;

    for (idx, &seg) in raw_segments.iter().enumerate() {
        let is_last = idx + 1 == raw_segments.len();
        if seg.is_empty() {
            return Err(QueryError::InvalidXmlPath {
                path: path.to_owned(),
                reason: "empty XPath segment ('//') is not supported in v1 subset".to_owned(),
            });
        }
        if let Some(attr) = seg.strip_prefix('@') {
            if !is_last || attr.is_empty() {
                return Err(QueryError::InvalidXmlPath {
                    path: path.to_owned(),
                    reason: format!("attribute selector '{seg}' must be a non-empty final segment"),
                });
            }
            terminal = XmlTerminal::Attribute(attr.to_owned());
            continue;
        }
        if seg == "text()" {
            if !is_last {
                return Err(QueryError::InvalidXmlPath {
                    path: path.to_owned(),
                    reason: "'text()' must be the final segment".to_owned(),
                });
            }
            terminal = XmlTerminal::ElementText;
            continue;
        }

        if let Some((tag, bracket_rest)) = seg.split_once('[') {
            let Some(idx_str) = bracket_rest.strip_suffix(']') else {
                return Err(QueryError::InvalidXmlPath {
                    path: path.to_owned(),
                    reason: format!("unclosed '[' index predicate in '{seg}'"),
                });
            };
            if tag.is_empty() {
                return Err(QueryError::InvalidXmlPath {
                    path: path.to_owned(),
                    reason: format!("missing element name before '[' in '{seg}'"),
                });
            }
            let parsed_idx =
                idx_str
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| QueryError::InvalidXmlPath {
                        path: path.to_owned(),
                        reason: format!(
                            "invalid XPath index '{idx_str}' (expected positive integer >= 1)"
                        ),
                    })?;
            if parsed_idx == 0 {
                return Err(QueryError::InvalidXmlPath {
                    path: path.to_owned(),
                    reason:
                        "XPath indexing is 1-based; use [1] for the first element instead of [0]"
                            .to_owned(),
                });
            }
            steps.push(XmlStep {
                tag: tag.to_owned(),
                index_1based: parsed_idx,
            });
        } else {
            if seg.contains(']') {
                return Err(QueryError::InvalidXmlPath {
                    path: path.to_owned(),
                    reason: format!("unexpected ']' in '{seg}'"),
                });
            }
            steps.push(XmlStep {
                tag: seg.to_owned(),
                index_1based: 1,
            });
        }
    }

    if steps.is_empty() {
        return Err(QueryError::InvalidXmlPath {
            path: path.to_owned(),
            reason: "XPath must reference at least a root element".to_owned(),
        });
    }

    Ok(ParsedXmlPath { steps, terminal })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn json_path_supports_fields_quoted_keys_negative_indices_and_length() {
        // Arrange
        let doc = json!({
            "user": { "name": "Alice" },
            "x-trace.id": "trace-42",
            "items": [
                { "id": "a1" },
                { "id": "b2" },
                { "id": "c3" }
            ]
        });

        // Act & Assert
        assert_eq!(
            query_json_path(&doc, "$.user.name").unwrap(),
            Some(json!("Alice"))
        );
        assert_eq!(
            query_json_path(&doc, "$['x-trace.id']").unwrap(),
            Some(json!("trace-42"))
        );
        assert_eq!(
            query_json_path(&doc, "$.items[0].id").unwrap(),
            Some(json!("a1"))
        );
        assert_eq!(
            query_json_path(&doc, "$.items[-1].id").unwrap(),
            Some(json!("c3"))
        );
        assert_eq!(
            query_json_path(&doc, "$.items.length()").unwrap(),
            Some(json!(3))
        );
        assert_eq!(query_json_path(&doc, "$.items[-99]").unwrap(), None);
        assert!(validate_json_path("items[0]").is_err());
        assert!(validate_json_path("$.items.length().extra").is_err());
    }

    #[test]
    fn xml_path_enforces_standard_1_based_indexing_and_decodes_entities() {
        // Arrange
        let xml = r#"<?xml version="1.0"?>
        <order id="42">
            <item sku="A1">Widget &amp; Co</item>
            <item sku="B2"><![CDATA[Raw <Text>]]></item>
        </order>"#;
        let doc = XmlDocument::parse(xml).expect("parse xml");

        // Act & Assert
        assert_eq!(
            query_xml_path(&doc, "/order/@id").unwrap(),
            Some("42".to_owned())
        );
        assert_eq!(
            query_xml_path(&doc, "/order/item[1]").unwrap(),
            Some("Widget & Co".to_owned())
        );
        assert_eq!(
            query_xml_path(&doc, "/order/item[1]/@sku").unwrap(),
            Some("A1".to_owned())
        );
        assert_eq!(
            query_xml_path(&doc, "/order/item[2]/text()").unwrap(),
            Some("Raw <Text>".to_owned())
        );
        assert_eq!(query_xml_path(&doc, "/order/item[3]").unwrap(), None);

        let zero_err = validate_xml_path("/order/item[0]").expect_err("0-based XPath must fail");
        assert!(zero_err.to_string().contains("1-based"));
    }
}
