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
    Uuid(String),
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

    fn span_from(&self, start_pos: usize, start_line: usize, start_col: usize) -> ScriptSpan {
        ScriptSpan {
            line: start_line,
            column: start_col,
            offset: start_pos,
            len: self.pos - start_pos,
        }
    }

    fn single_token(
        &mut self,
        kind: TokenKind,
        start_pos: usize,
        start_line: usize,
        start_col: usize,
    ) -> Result<Token, LexError> {
        self.advance();
        Ok(Token {
            kind,
            span: self.span_from(start_pos, start_line, start_col),
        })
    }

    fn one_or_two_char_token(
        &mut self,
        second: char,
        when_two: TokenKind,
        when_one: TokenKind,
        start_pos: usize,
        start_line: usize,
        start_col: usize,
    ) -> Result<Token, LexError> {
        self.advance();
        let kind = if self.peek() == Some(second) {
            self.advance();
            when_two
        } else {
            when_one
        };
        Ok(Token {
            kind,
            span: self.span_from(start_pos, start_line, start_col),
        })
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
                span: self.span_from(start_pos, start_line, start_col),
            });
        };

        match ch {
            '{' => self.single_token(TokenKind::LBrace, start_pos, start_line, start_col),
            '}' => self.single_token(TokenKind::RBrace, start_pos, start_line, start_col),
            '(' => self.single_token(TokenKind::LParen, start_pos, start_line, start_col),
            ')' => self.single_token(TokenKind::RParen, start_pos, start_line, start_col),
            '[' => self.single_token(TokenKind::LBracket, start_pos, start_line, start_col),
            ']' => self.single_token(TokenKind::RBracket, start_pos, start_line, start_col),
            ':' => self.single_token(TokenKind::Colon, start_pos, start_line, start_col),
            ',' => self.single_token(TokenKind::Comma, start_pos, start_line, start_col),
            '.' => self.one_or_two_char_token(
                '.',
                TokenKind::DotDot,
                TokenKind::Dot,
                start_pos,
                start_line,
                start_col,
            ),
            '<' => self.one_or_two_char_token(
                '=',
                TokenKind::LtEq,
                TokenKind::Lt,
                start_pos,
                start_line,
                start_col,
            ),
            '>' => self.one_or_two_char_token(
                '=',
                TokenKind::GtEq,
                TokenKind::Gt,
                start_pos,
                start_line,
                start_col,
            ),
            '=' => {
                self.advance();
                if self.peek() == Some('=') {
                    self.advance();
                    Ok(Token {
                        kind: TokenKind::EqEq,
                        span: self.span_from(start_pos, start_line, start_col),
                    })
                } else {
                    Err(LexError {
                        span: self.span_from(start_pos, start_line, start_col),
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
                        span: self.span_from(start_pos, start_line, start_col),
                    })
                } else {
                    Err(LexError {
                        span: self.span_from(start_pos, start_line, start_col),
                        message: "unexpected '!' (did you mean '!='?)".to_owned(),
                    })
                }
            }
            '\'' | '"' => self.lex_string(ch, start_pos, start_line, start_col),
            '-' if self.peek_byte(1).is_some_and(|b| b.is_ascii_digit()) => {
                self.lex_number_or_duration(start_pos, start_line, start_col)
            }
            c if c.is_ascii_digit() => {
                if let Some(tok) = self.try_lex_bare_uuid(start_pos, start_line, start_col) {
                    Ok(tok)
                } else {
                    self.lex_number_or_duration(start_pos, start_line, start_col)
                }
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                self.lex_ident(start_pos, start_line, start_col)
            }
            other => {
                self.advance();
                Err(LexError {
                    span: self.span_from(start_pos, start_line, start_col),
                    message: format!("unexpected character '{other}'"),
                })
            }
        }
    }

    /// Recognizes unquoted hyphenated UUIDs starting with a digit (including UUIDs whose first 8
    /// hex digits are all decimal `0-9`, such as `12345678-9abc-4def-8012-34567890abcd`).
    fn try_lex_bare_uuid(
        &mut self,
        start_pos: usize,
        start_line: usize,
        start_col: usize,
    ) -> Option<Token> {
        let candidate = self.src.get(start_pos..start_pos + 36)?;
        if !candidate.is_ascii() {
            return None;
        }
        // Ensure the UUID is not immediately glued to more identifier characters.
        if self
            .bytes
            .get(start_pos + 36)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
        {
            return None;
        }
        uuid::Uuid::parse_str(candidate).ok()?;
        for _ in 0..36 {
            self.advance();
        }
        Some(Token {
            kind: TokenKind::Uuid(candidate.to_owned()),
            span: self.span_from(start_pos, start_line, start_col),
        })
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
                    span: self.span_from(start_pos, start_line, start_col),
                });
            }
            if ch == '\n' {
                return Err(LexError {
                    span: self.span_from(start_pos, start_line, start_col),
                    message: "unterminated string literal".to_owned(),
                });
            }
            if ch == '\\' {
                let esc = self.advance().ok_or_else(|| LexError {
                    span: self.span_from(start_pos, start_line, start_col),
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
            span: self.span_from(start_pos, start_line, start_col),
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
            let span = self.span_from(start_pos, start_line, start_col);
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
                let span = self.span_from(start_pos, start_line, start_col);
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
                let span = self.span_from(start_pos, start_line, start_col);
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

        // Reject trailing identifier characters directly glued onto a number (e.g., `500min`).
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
            return Err(LexError {
                span: self.span_from(start_pos, start_line, start_col),
                message: format!(
                    "invalid numeric or duration literal '{raw}' (use 'ms' or 's' for durations)"
                ),
            });
        }

        let raw = &self.src[start_pos..self.pos];
        let span = self.span_from(start_pos, start_line, start_col);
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
            span: self.span_from(start_pos, start_line, start_col),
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
            when 12345678-9abc-4def-8012-34567890abcd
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
        assert!(kinds.contains(&TokenKind::Uuid(
            "3c1e7b10-9a44-4d0e-8d12-55aa99110022".to_owned()
        )));
        assert!(kinds.contains(&TokenKind::Uuid(
            "12345678-9abc-4def-8012-34567890abcd".to_owned()
        )));
        assert!(kinds.contains(&TokenKind::String("hi \"there\"\n".to_owned())));
    }
}
