//! Line/column-tracked lexer for the Hopper Test DSL (`docs/test-dsl-specification.md`).

use std::fmt;

/// Source span (1-based line and column, plus byte offset/length) for diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScriptSpan {
    pub line: usize,
    pub column: usize,
    pub offset: usize,
    pub len: usize,
}

impl fmt::Display for ScriptSpan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}, col {}", self.line, self.column)
    }
}

/// Lexical token kind emitted by [`tokenize`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TokenKind {
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Colon,
    Comma,
    Dot,
    DotDot,
    EqEq,
    BangEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    String(String),
    Integer(i64),
    Number(String),
    DurationMs(u64),
    Ident(String),
    Eof,
}

/// Single lexical token with its source span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Token {
    pub kind: TokenKind,
    pub span: ScriptSpan,
}

/// Lexer failure with source location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LexError {
    pub span: ScriptSpan,
    pub message: String,
}

/// Tokenizes Hopper Test DSL source into a stream ending with [`TokenKind::Eof`].
pub(crate) fn tokenize(input: &str) -> Result<Vec<Token>, LexError> {
    let mut lexer = Lexer::new(input);
    let mut tokens = Vec::new();
    loop {
        let tok = lexer.next_token()?;
        let is_eof = tok.kind == TokenKind::Eof;
        tokens.push(tok);
        if is_eof {
            break;
        }
    }
    Ok(tokens)
}

struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    fn peek(&self) -> Option<char> {
        self.src[self.pos..].chars().next()
    }

    fn peek_byte(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn advance(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        if ch == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(ch)
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while let Some(ch) = self.peek() {
                if ch.is_whitespace() {
                    self.advance();
                } else {
                    break;
                }
            }
            if self.peek_byte(0) == Some(b'#')
                || (self.peek_byte(0) == Some(b'/') && self.peek_byte(1) == Some(b'/'))
            {
                while let Some(ch) = self.advance() {
                    if ch == '\n' {
                        break;
                    }
                }
                continue;
            }
            break;
        }
    }

    fn next_token(&mut self) -> Result<Token, LexError> {
        self.skip_ws_and_comments();
        let start_pos = self.pos;
        let start_line = self.line;
        let start_col = self.col;

        let Some(ch) = self.peek() else {
            return Ok(Token {
                kind: TokenKind::Eof,
                span: ScriptSpan {
                    line: start_line,
                    column: start_col,
                    offset: start_pos,
                    len: 0,
                },
            });
        };

        let make_span = |end_pos: usize| ScriptSpan {
            line: start_line,
            column: start_col,
            offset: start_pos,
            len: end_pos - start_pos,
        };

        match ch {
            '{' => {
                self.advance();
                Ok(Token {
                    kind: TokenKind::LBrace,
                    span: make_span(self.pos),
                })
            }
            '}' => {
                self.advance();
                Ok(Token {
                    kind: TokenKind::RBrace,
                    span: make_span(self.pos),
                })
            }
            '(' => {
                self.advance();
                Ok(Token {
                    kind: TokenKind::LParen,
                    span: make_span(self.pos),
                })
            }
            ')' => {
                self.advance();
                Ok(Token {
                    kind: TokenKind::RParen,
                    span: make_span(self.pos),
                })
            }
            '[' => {
                self.advance();
                Ok(Token {
                    kind: TokenKind::LBracket,
                    span: make_span(self.pos),
                })
            }
            ']' => {
                self.advance();
                Ok(Token {
                    kind: TokenKind::RBracket,
                    span: make_span(self.pos),
                })
            }
            ':' => {
                self.advance();
                Ok(Token {
                    kind: TokenKind::Colon,
                    span: make_span(self.pos),
                })
            }
            ',' => {
                self.advance();
                Ok(Token {
                    kind: TokenKind::Comma,
                    span: make_span(self.pos),
                })
            }
            '.' => {
                self.advance();
                if self.peek() == Some('.') {
                    self.advance();
                    Ok(Token {
                        kind: TokenKind::DotDot,
                        span: make_span(self.pos),
                    })
                } else {
                    Ok(Token {
                        kind: TokenKind::Dot,
                        span: make_span(self.pos),
                    })
                }
            }
            '=' => {
                self.advance();
                if self.peek() == Some('=') {
                    self.advance();
                    Ok(Token {
                        kind: TokenKind::EqEq,
                        span: make_span(self.pos),
                    })
                } else {
                    Err(LexError {
                        span: make_span(self.pos),
                        message:
                            "unexpected '=' (use '==' for equality or ':' for key-value pairs)"
                                .to_owned(),
                    })
                }
            }
            '!' => {
                self.advance();
                if self.peek() == Some('=') {
                    self.advance();
                    Ok(Token {
                        kind: TokenKind::BangEq,
                        span: make_span(self.pos),
                    })
                } else {
                    Err(LexError {
                        span: make_span(self.pos),
                        message: "unexpected '!' (did you mean '!='?)".to_owned(),
                    })
                }
            }
            '<' => {
                self.advance();
                if self.peek() == Some('=') {
                    self.advance();
                    Ok(Token {
                        kind: TokenKind::LtEq,
                        span: make_span(self.pos),
                    })
                } else {
                    Ok(Token {
                        kind: TokenKind::Lt,
                        span: make_span(self.pos),
                    })
                }
            }
            '>' => {
                self.advance();
                if self.peek() == Some('=') {
                    self.advance();
                    Ok(Token {
                        kind: TokenKind::GtEq,
                        span: make_span(self.pos),
                    })
                } else {
                    Ok(Token {
                        kind: TokenKind::Gt,
                        span: make_span(self.pos),
                    })
                }
            }
            '\'' | '"' => self.lex_string(ch, start_pos, start_line, start_col),
            '-' if self.peek_byte(1).is_some_and(|b| b.is_ascii_digit()) => {
                self.lex_number_or_duration(start_pos, start_line, start_col)
            }
            c if c.is_ascii_digit() => {
                self.lex_number_or_duration(start_pos, start_line, start_col)
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                self.lex_ident(start_pos, start_line, start_col)
            }
            other => {
                self.advance();
                Err(LexError {
                    span: make_span(self.pos),
                    message: format!("unexpected character '{other}'"),
                })
            }
        }
    }

    fn lex_string(
        &mut self,
        quote: char,
        start_pos: usize,
        start_line: usize,
        start_col: usize,
    ) -> Result<Token, LexError> {
        self.advance(); // consume opening quote
        let mut out = String::new();
        while let Some(ch) = self.advance() {
            if ch == quote {
                return Ok(Token {
                    kind: TokenKind::String(out),
                    span: ScriptSpan {
                        line: start_line,
                        column: start_col,
                        offset: start_pos,
                        len: self.pos - start_pos,
                    },
                });
            }
            if ch == '\n' {
                return Err(LexError {
                    span: ScriptSpan {
                        line: start_line,
                        column: start_col,
                        offset: start_pos,
                        len: self.pos - start_pos,
                    },
                    message: "unterminated string literal".to_owned(),
                });
            }
            if ch == '\\' {
                let esc = self.advance().ok_or_else(|| LexError {
                    span: ScriptSpan {
                        line: start_line,
                        column: start_col,
                        offset: start_pos,
                        len: self.pos - start_pos,
                    },
                    message: "unterminated escape sequence in string literal".to_owned(),
                })?;
                match esc {
                    '\\' => out.push('\\'),
                    '\'' => out.push('\''),
                    '"' => out.push('"'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => {
                        return Err(LexError {
                            span: ScriptSpan {
                                line: self.line,
                                column: self.col.saturating_sub(1),
                                offset: self.pos.saturating_sub(other.len_utf8() + 1),
                                len: other.len_utf8() + 1,
                            },
                            message: format!("unsupported escape sequence '\\{other}'"),
                        });
                    }
                }
            } else {
                out.push(ch);
            }
        }
        Err(LexError {
            span: ScriptSpan {
                line: start_line,
                column: start_col,
                offset: start_pos,
                len: self.pos - start_pos,
            },
            message: "unterminated string literal".to_owned(),
        })
    }

    fn lex_number_or_duration(
        &mut self,
        start_pos: usize,
        start_line: usize,
        start_col: usize,
    ) -> Result<Token, LexError> {
        let is_negative = self.peek() == Some('-');
        if is_negative {
            self.advance();
        }
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                self.advance();
            } else {
                break;
            }
        }

        // Only treat `.` as decimal point when NOT `..` (range operator) and followed by a digit.
        if self.peek_byte(0) == Some(b'.') && self.peek_byte(1).is_some_and(|b| b.is_ascii_digit())
        {
            self.advance(); // consume '.'
            while let Some(c) = self.peek() {
                if c.is_ascii_digit() {
                    self.advance();
                } else {
                    break;
                }
            }
            let raw = self.src[start_pos..self.pos].to_owned();
            let span = ScriptSpan {
                line: start_line,
                column: start_col,
                offset: start_pos,
                len: self.pos - start_pos,
            };
            if raw.parse::<f64>().is_ok_and(|f| f.is_finite()) {
                return Ok(Token {
                    kind: TokenKind::Number(raw),
                    span,
                });
            }
            return Err(LexError {
                span,
                message: format!("invalid numeric literal '{raw}'"),
            });
        }

        // Check for unsigned duration suffix (`ms` or `s`) — e.g., `500ms`, `2s`.
        if !is_negative {
            let num_end = self.pos;
            if self.peek_byte(0) == Some(b'm')
                && self.peek_byte(1) == Some(b's')
                && !self
                    .peek_byte(2)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                let digits = &self.src[start_pos..num_end];
                self.advance();
                self.advance();
                let span = ScriptSpan {
                    line: start_line,
                    column: start_col,
                    offset: start_pos,
                    len: self.pos - start_pos,
                };
                let ms = digits.parse::<u64>().map_err(|_| LexError {
                    span,
                    message: format!("duration literal '{digits}ms' out of range"),
                })?;
                return Ok(Token {
                    kind: TokenKind::DurationMs(ms),
                    span,
                });
            }
            if self.peek_byte(0) == Some(b's')
                && !self
                    .peek_byte(1)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                let digits = &self.src[start_pos..num_end];
                self.advance();
                let span = ScriptSpan {
                    line: start_line,
                    column: start_col,
                    offset: start_pos,
                    len: self.pos - start_pos,
                };
                let secs = digits.parse::<u64>().map_err(|_| LexError {
                    span,
                    message: format!("duration literal '{digits}s' out of range"),
                })?;
                let ms = secs.checked_mul(1000).ok_or_else(|| LexError {
                    span,
                    message: format!("duration literal '{digits}s' overflows milliseconds"),
                })?;
                return Ok(Token {
                    kind: TokenKind::DurationMs(ms),
                    span,
                });
            }
        }

        // Reject trailing identifier characters directly glued onto a number (e.g., `500min` or `3c1e...`).
        if let Some(next) = self.peek()
            && (next.is_ascii_alphabetic() || next == '_')
        {
            while let Some(c) = self.peek() {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    self.advance();
                } else {
                    break;
                }
            }
            let raw = &self.src[start_pos..self.pos];
            // Bare UUIDs starting with a digit (e.g., `3c1e7b10-...`) are allowed as `target_ref`
            // identifiers per the EBNF.
            if uuid::Uuid::parse_str(raw).is_ok() {
                return Ok(Token {
                    kind: TokenKind::Ident(raw.to_owned()),
                    span: ScriptSpan {
                        line: start_line,
                        column: start_col,
                        offset: start_pos,
                        len: self.pos - start_pos,
                    },
                });
            }
            return Err(LexError {
                span: ScriptSpan {
                    line: start_line,
                    column: start_col,
                    offset: start_pos,
                    len: self.pos - start_pos,
                },
                message: format!(
                    "invalid numeric or duration literal '{raw}' (use 'ms' or 's' for durations)"
                ),
            });
        }

        let raw = &self.src[start_pos..self.pos];
        let span = ScriptSpan {
            line: start_line,
            column: start_col,
            offset: start_pos,
            len: self.pos - start_pos,
        };
        let value = raw.parse::<i64>().map_err(|_| LexError {
            span,
            message: format!("integer literal '{raw}' out of range"),
        })?;
        Ok(Token {
            kind: TokenKind::Integer(value),
            span,
        })
    }

    fn lex_ident(
        &mut self,
        start_pos: usize,
        start_line: usize,
        start_col: usize,
    ) -> Result<Token, LexError> {
        while let Some(c) = self.peek() {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                self.advance();
            } else {
                break;
            }
        }
        Ok(Token {
            kind: TokenKind::Ident(self.src[start_pos..self.pos].to_owned()),
            span: ScriptSpan {
                line: start_line,
                column: start_col,
                offset: start_pos,
                len: self.pos - start_pos,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexer_tokenizes_ranges_durations_comments_uuids_and_escaped_strings() {
        // Arrange
        let src = r#"
            # hash comment
            // slash comment
            expect { code: 200..299, duration: < 2s, size: -1 }
            use 3c1e7b10-9a44-4d0e-8d12-55aa99110022 with { msg: "hi \"there\"\n" }
        "#;

        // Act
        let kinds: Vec<TokenKind> = tokenize(src)
            .expect("lex succeeds")
            .into_iter()
            .map(|t| t.kind)
            .collect();

        // Assert
        assert!(kinds.contains(&TokenKind::Integer(200)));
        assert!(kinds.contains(&TokenKind::DotDot));
        assert!(kinds.contains(&TokenKind::Integer(299)));
        assert!(kinds.contains(&TokenKind::DurationMs(2000)));
        assert!(kinds.contains(&TokenKind::Integer(-1)));
        assert!(kinds.contains(&TokenKind::Ident(
            "3c1e7b10-9a44-4d0e-8d12-55aa99110022".to_owned()
        )));
        assert!(kinds.contains(&TokenKind::String("hi \"there\"\n".to_owned())));
    }
}
