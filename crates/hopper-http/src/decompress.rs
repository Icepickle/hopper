//! Bounded HTTP response body decompression (`gzip`, `deflate`, `br`).

use std::io::Read;

use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use hopper_core::HttpError;

/// Default `Accept-Encoding` header sent by Hopper when the user did not supply one.
pub const DEFAULT_ACCEPT_ENCODING: &str = "gzip, deflate, br";

/// Default upper bound for decompressed HTTP response bodies (64 MiB) to guard against zip bombs.
pub const MAX_DECOMPRESSED_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Result of attempting automatic response decompression without mutating server-sent headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecompressedBody {
    pub body: Vec<u8>,
    /// Comma-joined `Content-Encoding` chain when decoded (e.g. `"gzip"` or `"gzip, br"`).
    pub decoded_encoding: Option<String>,
    /// Original compressed wire byte length before decoding.
    pub wire_len: Option<usize>,
}

/// Inspects `Content-Encoding` headers (leaving all server-sent headers intact) and transparently
/// decompresses `gzip`, `deflate`, and `br` payloads up to `max_bytes`.
pub fn decompress_response_body_with_limit(
    headers: &[(String, String)],
    body: Vec<u8>,
    max_bytes: usize,
) -> Result<DecompressedBody, HttpError> {
    if body.is_empty() {
        return Ok(DecompressedBody {
            body,
            decoded_encoding: None,
            wire_len: None,
        });
    }

    let encodings: Vec<String> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        .flat_map(|(_, v)| v.split(','))
        .map(|token| token.trim().to_ascii_lowercase())
        .filter(|token| !token.is_empty() && token != "identity")
        .collect();

    if encodings.is_empty() {
        return Ok(DecompressedBody {
            body,
            decoded_encoding: None,
            wire_len: None,
        });
    }

    // Only decode if every stacked encoding is supported; otherwise leave raw bytes intact.
    if !encodings
        .iter()
        .all(|e| matches!(e.as_str(), "gzip" | "x-gzip" | "deflate" | "br"))
    {
        return Ok(DecompressedBody {
            body,
            decoded_encoding: None,
            wire_len: None,
        });
    }

    let wire_len = body.len();
    let mut current = body;

    // RFC 9110 §8.4: decode stacked encodings in reverse order (last applied -> decoded first).
    for encoding in encodings.iter().rev() {
        current = match encoding.as_str() {
            "gzip" | "x-gzip" => {
                read_bounded(MultiGzDecoder::new(current.as_slice()), max_bytes, "gzip")?
            }
            "deflate" => decode_deflate(&current, max_bytes)?,
            "br" => read_bounded(
                brotli_decompressor::Decompressor::new(current.as_slice(), 4096),
                max_bytes,
                "br",
            )?,
            _ => unreachable!("all encodings validated above"),
        };
    }

    Ok(DecompressedBody {
        body: current,
        decoded_encoding: Some(encodings.join(", ")),
        wire_len: Some(wire_len),
    })
}

fn decode_deflate(input: &[u8], max_bytes: usize) -> Result<Vec<u8>, HttpError> {
    // RFC 9110 specifies zlib-wrapped deflate, but some servers emit raw deflate streams.
    match read_bounded(ZlibDecoder::new(input), max_bytes, "deflate") {
        Ok(decoded) => Ok(decoded),
        Err(zlib_err) => {
            if matches!(&zlib_err, HttpError::InvalidResponse(msg) if msg.contains("decompression limit"))
            {
                return Err(zlib_err);
            }
            read_bounded(DeflateDecoder::new(input), max_bytes, "deflate").map_err(|raw_err| {
                if matches!(&raw_err, HttpError::InvalidResponse(msg) if msg.contains("decompression limit"))
                {
                    raw_err
                } else {
                    zlib_err
                }
            })
        }
    }
}

fn read_bounded<R: std::io::Read>(
    reader: R,
    max_bytes: usize,
    encoding: &str,
) -> Result<Vec<u8>, HttpError> {
    let limit = (max_bytes as u64).saturating_add(1);
    let mut out = Vec::new();
    reader.take(limit).read_to_end(&mut out).map_err(|err| {
        HttpError::InvalidResponse(format!("failed to decode '{encoding}' body: {err}"))
    })?;
    if out.len() > max_bytes {
        return Err(HttpError::InvalidResponse(format!(
            "decoded '{encoding}' body exceeded decompression limit of {max_bytes} bytes"
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use flate2::Compression;
    use flate2::write::{DeflateEncoder, GzEncoder};

    use super::*;

    #[test]
    fn decompression_limit_rejects_oversized_gzip_payload() {
        // Arrange
        let headers = vec![("content-encoding".to_owned(), "gzip".to_owned())];
        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&vec![b'A'; 4096]).expect("write bomb");
        let bomb_bytes = enc.finish().expect("finish bomb");

        // Act
        let err = decompress_response_body_with_limit(&headers, bomb_bytes, 512).unwrap_err();

        // Assert
        assert!(matches!(
            err,
            HttpError::InvalidResponse(ref msg) if msg.contains("decompression limit")
        ));
    }

    #[test]
    fn multi_member_gzip_stream_decodes_all_members() {
        // Arrange
        let headers = vec![("content-encoding".to_owned(), "gzip".to_owned())];
        let mut enc1 = GzEncoder::new(Vec::new(), Compression::default());
        enc1.write_all(b"hello ").expect("write member 1");
        let mut combined = enc1.finish().expect("finish member 1");

        let mut enc2 = GzEncoder::new(Vec::new(), Compression::default());
        enc2.write_all(b"multi-member").expect("write member 2");
        combined.extend_from_slice(&enc2.finish().expect("finish member 2"));

        // Act
        let decoded =
            decompress_response_body_with_limit(&headers, combined, 1024).expect("decode multi-gz");

        // Assert
        assert_eq!(decoded.decoded_encoding.as_deref(), Some("gzip"));
        assert_eq!(decoded.body, b"hello multi-member");
    }

    #[test]
    fn raw_deflate_decompression_limit_error_is_preserved() {
        // Arrange
        let headers = vec![("content-encoding".to_owned(), "deflate".to_owned())];
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&vec![b'B'; 4096])
            .expect("write raw deflate bomb");
        let raw_deflate = enc.finish().expect("finish raw deflate");

        // Act
        let err = decompress_response_body_with_limit(&headers, raw_deflate, 256).unwrap_err();

        // Assert
        assert!(matches!(
            err,
            HttpError::InvalidResponse(ref msg) if msg.contains("decompression limit")
        ));
    }
}
