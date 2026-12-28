//! Pure response body decoding, UTF-8 boundary slicing, and pretty formatting helpers.

use crate::execution::HttpResponse;
use crate::xml::{format_xml_pretty, is_xml_content_type};

/// Maximum response body size rendered inline to keep UIs responsive on large payloads.
pub const MAX_INLINE_PREVIEW_BYTES: usize = 256 * 1024;

/// Pre-decoded, theme-independent preview for an [`HttpResponse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponsePreview {
    pub raw_preview: String,
    pub pretty_preview: Option<String>,
    pub is_binary: bool,
    pub truncated: bool,
    pub decoding_note: Option<String>,
}

/// Decodes a UTF-8 byte slice safely, backing off up to 3 bytes if `truncated` split a
/// multi-byte UTF-8 character at the truncation boundary.
#[must_use]
pub fn decode_utf8_prefix(slice: &[u8], truncated: bool) -> Option<&str> {
    match std::str::from_utf8(slice) {
        Ok(s) => Some(s),
        Err(err) if truncated && err.error_len().is_none() => {
            std::str::from_utf8(&slice[..err.valid_up_to()]).ok()
        }
        Err(_) => None,
    }
}

/// Human-friendly formatting for byte sizes (`B`, `KiB`, `MiB`).
#[must_use]
pub fn format_bytes(bytes: usize) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    let b = bytes as f64;
    if b < KIB {
        format!("{bytes} B")
    } else if b < MIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{:.2} MiB", b / MIB)
    }
}

/// Decodes and pre-formats a response body using [`MAX_INLINE_PREVIEW_BYTES`], safely handling
/// UTF-8 char boundaries, Latin-1/ISO-8859-1 textual pages, compressed payloads, and binary
/// media types.
#[must_use]
pub fn build_response_preview(resp: &HttpResponse) -> ResponsePreview {
    build_response_preview_with_limit(resp, MAX_INLINE_PREVIEW_BYTES)
}

/// Decodes and pre-formats a response body, capping inline rendering at `max_preview_bytes`.
#[must_use]
pub fn build_response_preview_with_limit(
    resp: &HttpResponse,
    max_preview_bytes: usize,
) -> ResponsePreview {
    let content_type = resp
        .header("content-type")
        .unwrap_or("")
        .to_ascii_lowercase();
    let content_encoding = resp
        .header("content-encoding")
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    if resp.decoded_content_encoding.is_none()
        && !content_encoding.is_empty()
        && content_encoding != "identity"
    {
        return ResponsePreview {
            raw_preview: format!(
                "<compressed payload ({content_encoding}, {}) — use 'Save Body...' to write raw bytes to disk>",
                format_bytes(resp.body.len())
            ),
            pretty_preview: None,
            is_binary: true,
            truncated: false,
            decoding_note: Some(format!("Content-Encoding: {content_encoding}")),
        };
    }

    if is_binary_content_type(&content_type) {
        return ResponsePreview {
            raw_preview: format!(
                "<binary payload ({content_type}, {}) — use 'Save Body...' to write raw bytes to disk>",
                format_bytes(resp.body.len())
            ),
            pretty_preview: None,
            is_binary: true,
            truncated: false,
            decoding_note: None,
        };
    }

    let limit = max_preview_bytes.max(1024);
    let truncated = resp.body.len() > limit;
    let slice = if truncated {
        &resp.body[..limit]
    } else {
        &resp.body
    };

    // First try valid UTF-8, backing off up to 3 bytes if truncation split a multi-byte char.
    if let Some(valid_utf8) = decode_utf8_prefix(slice, truncated) {
        let pretty_preview = if !truncated {
            serde_json::from_str::<serde_json::Value>(valid_utf8)
                .ok()
                .and_then(|v| serde_json::to_string_pretty(&v).ok())
                .or_else(|| {
                    if is_xml_content_type(&content_type)
                        || valid_utf8.trim_start().starts_with('<')
                    {
                        format_xml_pretty(valid_utf8).ok()
                    } else {
                        None
                    }
                })
        } else {
            None
        };
        return ResponsePreview {
            raw_preview: valid_utf8.to_owned(),
            pretty_preview,
            is_binary: false,
            truncated,
            decoding_note: None,
        };
    }

    // Handle explicit ISO-8859-1 / Latin-1 / Windows-1252 or other textual responses cleanly.
    let explicit_latin1 = content_type.contains("iso-8859-1")
        || content_type.contains("latin1")
        || content_type.contains("windows-1252");
    if explicit_latin1 {
        let decoded: String = slice.iter().map(|&b| b as char).collect();
        return ResponsePreview {
            raw_preview: decoded,
            pretty_preview: None,
            is_binary: false,
            truncated,
            decoding_note: Some("Decoded as ISO-8859-1 / Latin-1".to_owned()),
        };
    }

    if is_textual_content_type(&content_type) || looks_like_text(slice) {
        let decoded = String::from_utf8_lossy(slice).into_owned();
        return ResponsePreview {
            raw_preview: decoded,
            pretty_preview: None,
            is_binary: false,
            truncated,
            decoding_note: Some("Decoded with UTF-8 lossy fallback".to_owned()),
        };
    }

    binary_fallback_preview(resp.body.len())
}

fn binary_fallback_preview(byte_len: usize) -> ResponsePreview {
    ResponsePreview {
        raw_preview: format!(
            "<binary payload: {} — use 'Save Body...' to write raw bytes to disk>",
            format_bytes(byte_len)
        ),
        pretty_preview: None,
        is_binary: true,
        truncated: false,
        decoding_note: None,
    }
}

fn is_binary_content_type(ct: &str) -> bool {
    ct.starts_with("image/")
        || ct.starts_with("audio/")
        || ct.starts_with("video/")
        || ct.starts_with("font/")
        || ct.starts_with("application/octet-stream")
        || ct.starts_with("application/pdf")
        || ct.starts_with("application/zip")
        || ct.starts_with("application/gzip")
}

fn is_textual_content_type(ct: &str) -> bool {
    ct.starts_with("text/")
        || ct.contains("json")
        || ct.contains("xml")
        || ct.contains("javascript")
        || ct.contains("ecmascript")
        || ct.contains("x-www-form-urlencoded")
        || ct.contains("graphql")
}

fn looks_like_text(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    if bytes.contains(&0) {
        return false;
    }
    let printable = bytes
        .iter()
        .filter(|&&b| matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7E | 0xA0..=0xFF))
        .count();
    printable * 100 >= bytes.len() * 85
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_utf8_prefix_backs_off_split_multibyte_char() {
        // Arrange: "ab" + 2-byte 'é' sliced mid-character at 3 bytes
        let bytes = "abé".as_bytes();
        let split_slice = &bytes[..3];

        // Act
        let decoded = decode_utf8_prefix(split_slice, true);

        // Assert
        assert_eq!(decoded, Some("ab"));
    }
}
