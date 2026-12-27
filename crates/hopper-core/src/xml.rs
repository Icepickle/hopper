//! Lightweight, zero-dependency XML well-formedness validation and pretty-printing.

/// Returns `true` for XML MIME types (`application/xml`, `text/xml`, `*+xml`).
#[must_use]
pub fn is_xml_content_type(content_type: &str) -> bool {
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    media_type == "application/xml" || media_type == "text/xml" || media_type.ends_with("+xml")
}

/// Validates basic XML 1.0 well-formedness (balanced tags, matching closing tags, properly
/// closed comments/CDATA/processing instructions/attribute quotes, attribute syntax, and a single
/// root element).
pub fn validate_xml(input: &str) -> Result<(), String> {
    let tokens = tokenize_xml(input)?;
    validate_xml_tokens(&tokens)
}

fn validate_xml_tokens(tokens: &[XmlToken<'_>]) -> Result<(), String> {
    let mut stack: Vec<&str> = Vec::new();
    let mut root_count = 0usize;

    for tok in tokens {
        match tok {
            XmlToken::Decl(_) | XmlToken::Comment(_) | XmlToken::Doctype(_) => {}
            XmlToken::CData(_) => {
                if stack.is_empty() {
                    return Err("CDATA section found outside root element".to_owned());
                }
            }
            XmlToken::Text(text) => {
                if stack.is_empty() && !text.trim().is_empty() {
                    return Err("unexpected character data outside root element".to_owned());
                }
            }
            XmlToken::SelfClosingTag { .. } => {
                if stack.is_empty() {
                    root_count += 1;
                }
            }
            XmlToken::OpenTag { name, .. } => {
                if stack.is_empty() {
                    root_count += 1;
                }
                stack.push(name.as_str());
            }
            XmlToken::CloseTag(name) => match stack.pop() {
                Some(open) if open == name => {}
                Some(open) => {
                    return Err(format!(
                        "mismatched closing tag '</{name}>' (expected '</{open}>')"
                    ));
                }
                None => {
                    return Err(format!("unexpected closing tag '</{name}>'"));
                }
            },
        }
    }

    if let Some(unclosed) = stack.last() {
        return Err(format!("unclosed XML tag '<{unclosed}>'"));
    }
    if root_count == 0 {
        return Err("XML document contains no root element".to_owned());
    }
    if root_count > 1 {
        return Err("XML document must contain a single root element".to_owned());
    }
    Ok(())
}

/// Pretty-prints well-formed XML with 2-space indentation, keeping leaf text elements inline.
pub fn format_xml_pretty(input: &str) -> Result<String, String> {
    let tokens = tokenize_xml(input)?;
    validate_xml_tokens(&tokens)?;
    let mut out = String::with_capacity(input.len() + 64);
    let mut depth = 0usize;
    let mut i = 0usize;

    while i < tokens.len() {
        match &tokens[i] {
            XmlToken::Decl(raw) | XmlToken::Comment(raw) | XmlToken::Doctype(raw) => {
                push_indent(&mut out, depth);
                out.push_str(raw.trim());
                out.push('\n');
                i += 1;
            }
            XmlToken::CData(raw) => {
                push_indent(&mut out, depth);
                out.push_str(raw);
                out.push('\n');
                i += 1;
            }
            XmlToken::SelfClosingTag { raw, .. } => {
                push_indent(&mut out, depth);
                out.push_str(raw.trim());
                out.push('\n');
                i += 1;
            }
            XmlToken::OpenTag { name, raw } => {
                // Keep `<tag>leaf text</tag>` or `<tag></tag>` compact on one line.
                if let Some(XmlToken::CloseTag(close)) = tokens.get(i + 1)
                    && close == name
                {
                    push_indent(&mut out, depth);
                    out.push_str(raw.trim());
                    out.push_str("</");
                    out.push_str(close);
                    out.push_str(">\n");
                    i += 2;
                    continue;
                }
                if let (Some(XmlToken::Text(text)), Some(XmlToken::CloseTag(close))) =
                    (tokens.get(i + 1), tokens.get(i + 2))
                    && close == name
                {
                    push_indent(&mut out, depth);
                    out.push_str(raw.trim());
                    out.push_str(text.trim());
                    out.push_str("</");
                    out.push_str(close);
                    out.push_str(">\n");
                    i += 3;
                    continue;
                }
                push_indent(&mut out, depth);
                out.push_str(raw.trim());
                out.push('\n');
                depth += 1;
                i += 1;
            }
            XmlToken::CloseTag(name) => {
                depth = depth.saturating_sub(1);
                push_indent(&mut out, depth);
                out.push_str("</");
                out.push_str(name);
                out.push_str(">\n");
                i += 1;
            }
            XmlToken::Text(text) => {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    push_indent(&mut out, depth);
                    out.push_str(trimmed);
                    out.push('\n');
                }
                i += 1;
            }
        }
    }

    Ok(out.trim_end_matches('\n').to_owned())
}

fn push_indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push_str("  ");
    }
}

enum XmlToken<'a> {
    Decl(&'a str),
    Comment(&'a str),
    Doctype(&'a str),
    CData(&'a str),
    OpenTag { name: String, raw: &'a str },
    SelfClosingTag { raw: &'a str },
    CloseTag(String),
    Text(&'a str),
}

fn tokenize_xml(input: &str) -> Result<Vec<XmlToken<'_>>, String> {
    let trimmed = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut tokens = Vec::new();
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'<' {
                i += 1;
            }
            tokens.push(XmlToken::Text(&trimmed[start..i]));
            continue;
        }

        let rest = &trimmed[i..];
        if let Some(after) = rest.strip_prefix("<!--") {
            let Some(rel_end) = after.find("-->") else {
                return Err("unclosed XML comment '<!--'".to_owned());
            };
            let end = 4 + rel_end;
            tokens.push(XmlToken::Comment(&rest[..end + 3]));
            i += end + 3;
        } else if let Some(after) = rest.strip_prefix("<![CDATA[") {
            let Some(rel_end) = after.find("]]>") else {
                return Err("unclosed XML CDATA section '<![CDATA['".to_owned());
            };
            let end = 9 + rel_end;
            tokens.push(XmlToken::CData(&rest[..end + 3]));
            i += end + 3;
        } else if let Some(after) = rest.strip_prefix("<?") {
            let Some(rel_end) = after.find("?>") else {
                return Err("unclosed XML processing instruction '<?'".to_owned());
            };
            let end = 2 + rel_end;
            tokens.push(XmlToken::Decl(&rest[..end + 2]));
            i += end + 2;
        } else if rest.starts_with("<!") {
            let Some(end) = find_doctype_end(rest)? else {
                return Err("unclosed XML declaration '<!'".to_owned());
            };
            tokens.push(XmlToken::Doctype(&rest[..=end]));
            i += end + 1;
        } else if rest.starts_with("</") {
            let Some(end) = rest.find('>') else {
                return Err("unclosed XML closing tag".to_owned());
            };
            let name = rest[2..end].trim();
            if !is_xml_name(name) {
                return Err(format!("invalid XML closing tag name '{name}'"));
            }
            tokens.push(XmlToken::CloseTag(name.to_owned()));
            i += end + 1;
        } else {
            let Some(end) = find_tag_end(rest)? else {
                return Err("unclosed XML opening tag '<'".to_owned());
            };
            let raw = &rest[..=end];
            let inner = &raw[1..raw.len() - 1];
            let (self_closing, inner_trimmed) = match inner.trim_end().strip_suffix('/') {
                Some(prefix) => (true, prefix.trim()),
                None => (false, inner.trim()),
            };
            let name_end = inner_trimmed
                .find(|c: char| c.is_ascii_whitespace())
                .unwrap_or(inner_trimmed.len());
            let name = &inner_trimmed[..name_end];
            if !is_xml_name(name) {
                return Err(format!("invalid XML tag name '{name}'"));
            }
            let attr_slice = inner_trimmed[name_end..].trim();
            validate_tag_attributes(name, attr_slice)?;
            if self_closing {
                tokens.push(XmlToken::SelfClosingTag { raw });
            } else {
                tokens.push(XmlToken::OpenTag {
                    name: name.to_owned(),
                    raw,
                });
            }
            i += end + 1;
        }
    }

    Ok(tokens)
}

/// Finds the closing `>` of a `<!DOCTYPE ...>` declaration, supporting internal `[ ... ]` subsets.
fn find_doctype_end(s: &str) -> Result<Option<usize>, String> {
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    let mut bracket_depth = 0usize;
    for (idx, &b) in bytes.iter().enumerate().skip(2) {
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'[' {
            bracket_depth += 1;
        } else if b == b']' {
            if bracket_depth == 0 {
                return Err("unexpected ']' inside XML declaration".to_owned());
            }
            bracket_depth -= 1;
        } else if b == b'>' && bracket_depth == 0 {
            return Ok(Some(idx));
        }
    }
    if quote.is_some() {
        return Err("unclosed quote inside XML declaration".to_owned());
    }
    if bracket_depth > 0 {
        return Err("unclosed '[' subset inside XML declaration".to_owned());
    }
    Ok(None)
}

/// Validates that the attribute portion of an opening/self-closing tag consists of well-formed
/// `name="value"` or `name='value'` pairs.
fn validate_tag_attributes(tag_name: &str, attrs: &str) -> Result<(), String> {
    let mut rest = attrs;
    while !rest.is_empty() {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        let name_end = rest
            .find(|c: char| c.is_ascii_whitespace() || c == '=')
            .unwrap_or(rest.len());
        let attr_name = &rest[..name_end];
        if !is_xml_name(attr_name) {
            return Err(format!(
                "invalid XML attribute name '{attr_name}' on '<{tag_name}>'"
            ));
        }
        rest = rest[name_end..].trim_start();
        let Some(after_eq) = rest.strip_prefix('=') else {
            return Err(format!(
                "expected '=' after XML attribute '{attr_name}' on '<{tag_name}>'"
            ));
        };
        rest = after_eq.trim_start();
        let quote = match rest.as_bytes().first().copied() {
            Some(b'"') => '"',
            Some(b'\'') => '\'',
            _ => {
                return Err(format!(
                    "expected quoted value for XML attribute '{attr_name}' on '<{tag_name}>'"
                ));
            }
        };
        let after_open_quote = &rest[1..];
        let Some(close_idx) = after_open_quote.find(quote) else {
            return Err(format!(
                "unclosed value for XML attribute '{attr_name}' on '<{tag_name}>'"
            ));
        };
        rest = &after_open_quote[close_idx + 1..];
        if !rest.is_empty() && !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
            return Err(format!(
                "missing whitespace after XML attribute '{attr_name}' on '<{tag_name}>'"
            ));
        }
    }
    Ok(())
}

fn find_tag_end(s: &str) -> Result<Option<usize>, String> {
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    for (idx, &b) in bytes.iter().enumerate().skip(1) {
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            return Ok(Some(idx));
        } else if b == b'<' {
            return Err("unexpected '<' inside XML tag".to_owned());
        }
    }
    if quote.is_some() {
        return Err("unclosed attribute quote inside XML tag".to_owned());
    }
    Ok(None)
}

fn is_xml_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_alphabetic() || first == '_' || first == ':') {
        return false;
    }
    chars.all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
}
