//! Zero-dependency JSON & XML syntax highlighting for `egui::TextEdit::layouter`.

use eframe::egui::text::{LayoutJob, TextFormat};
use eframe::egui::{Color32, FontId};

/// Supported syntax highlighting languages for request, response, and Test DSL editors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyntaxLanguage {
    Json,
    Xml,
    HopperDsl,
    Plain,
}

/// Detects the best highlighting language from a Content-Type header and payload prefix.
#[must_use]
pub fn detect_language(content_type: &str, text: &str) -> SyntaxLanguage {
    let ct = content_type.to_ascii_lowercase();
    if ct.contains("json") {
        return SyntaxLanguage::Json;
    }
    if ct.contains("xml") || ct.contains("html") {
        return SyntaxLanguage::Xml;
    }
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        SyntaxLanguage::Json
    } else if trimmed.starts_with('<') {
        SyntaxLanguage::Xml
    } else {
        SyntaxLanguage::Plain
    }
}

/// Produces a Light/Dark theme-aware [`LayoutJob`] highlighting JSON or XML (plus `{{var}}` templates).
#[must_use]
pub fn highlight_code(
    text: &str,
    lang: SyntaxLanguage,
    dark_mode: bool,
    wrap_width: f32,
) -> LayoutJob {
    let mut job = LayoutJob::default();
    job.wrap.max_width = wrap_width;
    let palette = Palette::for_theme(dark_mode);
    let font = FontId::monospace(13.0);

    match lang {
        SyntaxLanguage::Json => highlight_json(text, &palette, &font, &mut job),
        SyntaxLanguage::Xml => highlight_xml(text, &palette, &font, &mut job),
        SyntaxLanguage::HopperDsl => highlight_hopper_dsl(text, &palette, &font, &mut job),
        SyntaxLanguage::Plain => {
            push_with_templates(text, palette.plain, &palette, &font, &mut job)
        }
    }
    job
}

struct Palette {
    plain: Color32,
    key: Color32,
    string: Color32,
    number: Color32,
    keyword: Color32,
    punct: Color32,
    comment: Color32,
    template: Color32,
}

impl Palette {
    const fn for_theme(dark: bool) -> Self {
        if dark {
            Self {
                plain: Color32::from_rgb(220, 224, 230),
                key: Color32::from_rgb(130, 170, 255),
                string: Color32::from_rgb(152, 195, 121),
                number: Color32::from_rgb(209, 154, 102),
                keyword: Color32::from_rgb(198, 120, 221),
                punct: Color32::from_rgb(150, 158, 170),
                comment: Color32::from_rgb(112, 120, 134),
                template: Color32::from_rgb(255, 193, 7),
            }
        } else {
            Self {
                plain: Color32::from_rgb(36, 41, 47),
                key: Color32::from_rgb(5, 80, 174),
                string: Color32::from_rgb(17, 99, 41),
                number: Color32::from_rgb(149, 56, 0),
                keyword: Color32::from_rgb(130, 80, 223),
                punct: Color32::from_rgb(87, 96, 106),
                comment: Color32::from_rgb(110, 119, 129),
                template: Color32::from_rgb(176, 98, 0),
            }
        }
    }
}

fn push_span(job: &mut LayoutJob, text: &str, color: Color32, font: &FontId) {
    if !text.is_empty() {
        job.append(
            text,
            0.0,
            TextFormat {
                font_id: font.clone(),
                color,
                ..Default::default()
            },
        );
    }
}

fn push_with_templates(
    text: &str,
    base_color: Color32,
    palette: &Palette,
    font: &FontId,
    job: &mut LayoutJob,
) {
    let mut rest = text;
    while let Some(open) = rest.find("{{") {
        push_span(job, &rest[..open], base_color, font);
        let after = &rest[open + 2..];
        if let Some(close) = after.find("}}") {
            let end = open + 2 + close + 2;
            push_span(job, &rest[open..end], palette.template, font);
            rest = &rest[end..];
        } else {
            push_span(job, &rest[open..], base_color, font);
            return;
        }
    }
    push_span(job, rest, base_color, font);
}

fn highlight_json(text: &str, palette: &Palette, font: &FontId, job: &mut LayoutJob) {
    let bytes = text.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            push_span(job, &text[start..i], palette.plain, font);
            continue;
        }
        if b == b'"' {
            let start = i;
            i += 1;
            let mut escaped = false;
            while i < bytes.len() {
                let c = bytes[i];
                if escaped {
                    escaped = false;
                } else if c == b'\\' {
                    escaped = true;
                } else if c == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            // Look ahead past whitespace to distinguish object key (`"key":`) from string value.
            let mut look = i;
            while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                look += 1;
            }
            let color = if look < bytes.len() && bytes[look] == b':' {
                palette.key
            } else {
                palette.string
            };
            push_with_templates(&text[start..i], color, palette, font, job);
        } else if b == b'-' || b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_digit()
                    || matches!(bytes[i], b'.' | b'e' | b'E' | b'+' | b'-'))
            {
                i += 1;
            }
            push_span(job, &text[start..i], palette.number, font);
        } else if matches!(b, b'{' | b'}' | b'[' | b']' | b':' | b',') {
            if b == b'{'
                && i + 1 < bytes.len()
                && bytes[i + 1] == b'{'
                && let Some(close) = text[i + 2..].find("}}")
            {
                let end = i + 2 + close + 2;
                push_span(job, &text[i..end], palette.template, font);
                i = end;
                continue;
            }
            push_span(job, &text[i..i + 1], palette.punct, font);
            i += 1;
        } else if text[i..].starts_with("true") {
            push_span(job, &text[i..i + 4], palette.keyword, font);
            i += 4;
        } else if text[i..].starts_with("false") {
            push_span(job, &text[i..i + 5], palette.keyword, font);
            i += 5;
        } else if text[i..].starts_with("null") {
            push_span(job, &text[i..i + 4], palette.keyword, font);
            i += 4;
        } else {
            let ch_len = text[i..].chars().next().map_or(1, char::len_utf8);
            push_span(job, &text[i..i + ch_len], palette.plain, font);
            i += ch_len;
        }
    }
}

fn highlight_xml(text: &str, palette: &Palette, font: &FontId, job: &mut LayoutJob) {
    let bytes = text.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'<' {
                i += 1;
            }
            push_with_templates(&text[start..i], palette.plain, palette, font, job);
            continue;
        }

        let rest = &text[i..];
        if rest.starts_with("<!--") {
            let len = rest.find("-->").map_or(rest.len(), |p| p + 3);
            push_span(job, &rest[..len], palette.comment, font);
            i += len;
        } else if rest.starts_with("<![CDATA[") {
            let len = rest.find("]]>").map_or(rest.len(), |p| p + 3);
            push_span(job, &rest[..len], palette.number, font);
            i += len;
        } else if rest.starts_with("<?") {
            let len = rest.find("?>").map_or(rest.len(), |p| p + 2);
            push_span(job, &rest[..len], palette.keyword, font);
            i += len;
        } else {
            let end = find_xml_tag_close(rest).unwrap_or(rest.len());
            highlight_xml_tag(&rest[..end], palette, font, job);
            i += end;
        }
    }
}

fn find_xml_tag_close(s: &str) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (idx, &b) in s.as_bytes().iter().enumerate().skip(1) {
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            return Some(idx + 1);
        }
    }
    None
}

fn highlight_xml_tag(tag: &str, palette: &Palette, font: &FontId, job: &mut LayoutJob) {
    let bytes = tag.as_bytes();
    let mut i = 0usize;

    // Leading `<` or `</`
    if tag.starts_with("</") {
        push_span(job, "</", palette.punct, font);
        i = 2;
    } else if tag.starts_with('<') {
        push_span(job, "<", palette.punct, font);
        i = 1;
    }

    // Tag name
    let name_start = i;
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' && bytes[i] != b'/'
    {
        i += 1;
    }
    push_span(job, &tag[name_start..i], palette.key, font);

    // Attributes and closing `/>` or `>`
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            push_span(job, &tag[start..i], palette.plain, font);
        } else if b == b'"' || b == b'\'' {
            let start = i;
            let q = b;
            i += 1;
            while i < bytes.len() && bytes[i] != q {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            push_with_templates(&tag[start..i], palette.string, palette, font, job);
        } else if b == b'=' || b == b'/' || b == b'>' {
            push_span(job, &tag[i..i + 1], palette.punct, font);
            i += 1;
        } else {
            let start = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && !matches!(bytes[i], b'=' | b'/' | b'>' | b'"' | b'\'')
            {
                i += 1;
            }
            push_span(job, &tag[start..i], palette.keyword, font);
        }
    }
}

fn highlight_hopper_dsl(text: &str, palette: &Palette, font: &FontId, job: &mut LayoutJob) {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];

        // Coalesce whitespace runs into a single LayoutJob section.
        if b.is_ascii_whitespace() {
            let start = i;
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            push_span(job, &text[start..i], palette.plain, font);
            continue;
        }

        // Line comments: `# ...` or `// ...`
        if b == b'#' || (b == b'/' && i + 1 < len && bytes[i + 1] == b'/') {
            let start = i;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            push_span(job, &text[start..i], palette.comment, font);
            continue;
        }

        // Single- or double-quoted strings (highlighting `{{var}}` templates inside).
        if b == b'\'' || b == b'"' {
            let quote = b;
            let start = i;
            i += 1;
            while i < len && bytes[i] != b'\n' {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            push_with_templates(&text[start..i], palette.string, palette, font, job);
            continue;
        }

        // Numbers & durations (e.g., `200`, `500ms`, `2s`, `-1`).
        if b.is_ascii_digit() || (b == b'-' && i + 1 < len && bytes[i + 1].is_ascii_digit()) {
            let start = i;
            i += 1;
            while i < len
                && (bytes[i].is_ascii_digit()
                    || (bytes[i] == b'.' && i + 1 < len && bytes[i + 1].is_ascii_digit()))
            {
                i += 1;
            }
            if i + 1 < len && bytes[i] == b'm' && bytes[i + 1] == b's' {
                i += 2;
            } else if i < len && bytes[i] == b's' {
                i += 1;
            }
            push_span(job, &text[start..i], palette.number, font);
            continue;
        }

        // Identifiers, keywords, matchers, and fields.
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-')
            {
                i += 1;
            }
            let word = &text[start..i];
            let color = match word {
                "define" | "end" | "when" | "use" | "with" | "as" | "return" | "expect"
                | "extract" | "secret" => palette.keyword,
                "true" | "false" | "null" | "exists" | "notExists" | "notNull" | "contains"
                | "startsWith" | "endsWith" | "matches" => palette.number,
                "code" | "contentType" | "size" | "duration" | "headers" | "json" | "xml"
                | "header" | "min" | "max" => palette.key,
                _ => palette.plain,
            };
            push_span(job, word, color, font);
            continue;
        }

        // Punctuation & operators (preserving UTF-8 char boundaries).
        let ch = text[i..].chars().next().unwrap_or(' ');
        let next = i + ch.len_utf8();
        push_span(job, &text[i..next], palette.punct, font);
        i = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn highlight_json_coalesces_whitespace_runs_into_single_sections() {
        // Arrange
        let pretty = "{\n        \"key\": \"value\"\n}";

        // Act
        let job = highlight_code(pretty, SyntaxLanguage::Json, true, 400.0);

        // Assert: `{`, `\n        `, `"key"`, `:`, ` `, `"value"`, `\n`, `}` = 8 sections (not 16)
        assert_eq!(job.text, pretty);
        assert_eq!(job.sections.len(), 8);
    }
}
