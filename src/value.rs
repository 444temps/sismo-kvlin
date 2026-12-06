//! A small document model with two strict readers: JSON (RFC 8259, plus JSON
//! Lines) and the EDN subset that Jepsen writes (`history.edn`). No external
//! dependency, bounded recursion, positions in every error.

use std::fmt;

/// A parsed value. Integers keep full 128-bit precision; EDN keywords and
/// symbols become strings without the leading colon.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// `null` / `nil`.
    Null,
    /// `true` / `false`.
    Bool(bool),
    /// An integer that fits in an `i128`.
    Int(i128),
    /// Any other number.
    Float(f64),
    /// A string, keyword or symbol.
    Str(String),
    /// An array, vector, list or set.
    Array(Vec<Value>),
    /// An object or map, keys in document order.
    Object(Vec<(String, Value)>),
}

impl Value {
    // The readers work on `doc.rs` since 1.2.1 (DEF-41); these accessors
    // stay for the generic document model and its tests.
    #[allow(dead_code)]
    pub(crate) fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(fields) => fields.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Every value of the field `key`, in document order: a key may repeat,
    /// and the readers must not pick one occurrence silently.
    #[allow(dead_code)]
    pub(crate) fn get_all<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a Value> + 'a {
        let fields: &[(String, Value)] = match self {
            Value::Object(fields) => fields,
            _ => &[],
        };
        fields.iter().filter(move |(k, _)| k == key).map(|(_, v)| v)
    }

    #[allow(dead_code)]
    pub(crate) fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }

    /// Canonical text, used to intern non-integer register values.
    pub(crate) fn canonical(&self) -> String {
        match self {
            Value::Null => "null".into(),
            Value::Bool(b) => b.to_string(),
            Value::Int(i) => i.to_string(),
            Value::Float(f) => format!("{f:?}"),
            Value::Str(s) => format!("{s:?}"),
            Value::Array(a) => {
                let parts: Vec<String> = a.iter().map(Value::canonical).collect();
                format!("[{}]", parts.join(","))
            }
            Value::Object(o) => {
                let parts: Vec<String> = o.iter().map(|(k, v)| format!("{k:?}:{}", v.canonical())).collect();
                format!("{{{}}}", parts.join(","))
            }
        }
    }
}

/// Where and why a document could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntaxError {
    /// `"JSON"` or `"EDN"`.
    pub format: &'static str,
    /// 1-based line.
    pub line: usize,
    /// 1-based column, in characters.
    pub column: usize,
    /// What went wrong.
    pub message: String,
    pub(crate) offset: usize,
}

impl SyntaxError {
    /// Byte offset of the error in the document, always on a character
    /// boundary. `column` counts characters, this counts bytes.
    pub fn byte_offset(&self) -> usize {
        self.offset
    }
}

impl fmt::Display for SyntaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} syntax error at line {}, column {}: {}", self.format, self.line, self.column, self.message)
    }
}

struct Reader<'a> {
    s: &'a [u8],
    text: &'a str,
    i: usize,
    depth: usize,
    max_depth: usize,
    format: &'static str,
    /// Floating-point literals that a double does not hold exactly (see
    /// [`decimal_exact`]): their double, and the literal as written.
    inexact: Vec<(u64, String)>,
}

impl<'a> Reader<'a> {
    fn new(text: &'a str, max_depth: usize, format: &'static str) -> Self {
        Reader { s: text.as_bytes(), text, i: 0, depth: 0, max_depth, format, inexact: Vec::new() }
    }

    /// Records `literal` when the double `v` it was read as denotes another
    /// number than the one written.
    fn note_float(&mut self, literal: &str, v: &Value) {
        if let Value::Float(f) = v {
            if !decimal_exact(literal, *f) {
                self.inexact.push((f.to_bits(), literal.to_string()));
            }
        }
    }

    fn err<T>(&self, msg: impl Into<String>) -> Result<T, SyntaxError> {
        self.err_at(self.i, msg)
    }

    /// An error at byte `at`, which may fall inside a multi-byte character:
    /// the error is then reported at the start of that character, so the
    /// text is never sliced off a character boundary.
    fn err_at<T>(&self, at: usize, msg: impl Into<String>) -> Result<T, SyntaxError> {
        let mut at = at.min(self.text.len());
        while !self.text.is_char_boundary(at) {
            at -= 1;
        }
        let before = &self.text[..at];
        let line = before.matches('\n').count() + 1;
        let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
        Err(SyntaxError { format: self.format, line, column, message: msg.into(), offset: at })
    }

    /// The character at byte `at`, if `at` starts one.
    fn char_at(&self, at: usize) -> Option<char> {
        self.text.get(at..).and_then(|t| t.chars().next())
    }

    /// An escape sequence whose character, at byte `at` (just after the
    /// backslash), is not understood. The character may span several bytes.
    fn invalid_escape<T>(&self, at: usize) -> Result<T, SyntaxError> {
        match self.char_at(at) {
            Some(c) => self.err_at(at, format!("invalid escape `\\{}`", c.escape_debug())),
            None => self.err_at(at, "invalid escape"),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn enter(&mut self) -> Result<(), SyntaxError> {
        self.depth += 1;
        if self.depth > self.max_depth {
            return self.err(format!("nesting deeper than {}", self.max_depth));
        }
        Ok(())
    }

    // -- JSON ------------------------------------------------------------

    fn json_ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.peek() {
            self.i += 1;
        }
    }

    fn json_value(&mut self) -> Result<Value, SyntaxError> {
        self.json_ws();
        match self.peek() {
            None => self.err("unexpected end of input"),
            Some(b'{') => {
                self.enter()?;
                self.i += 1;
                let mut fields = Vec::with_capacity(8);
                self.json_ws();
                if self.peek() == Some(b'}') {
                    self.i += 1;
                } else {
                    loop {
                        self.json_ws();
                        if self.peek() != Some(b'"') {
                            return self.err("expected a string key");
                        }
                        let k = self.json_string()?;
                        self.json_ws();
                        if self.peek() != Some(b':') {
                            return self.err("expected ':'");
                        }
                        self.i += 1;
                        let v = self.json_value()?;
                        fields.push((k, v));
                        self.json_ws();
                        match self.peek() {
                            Some(b',') => self.i += 1,
                            Some(b'}') => {
                                self.i += 1;
                                break;
                            }
                            _ => return self.err("expected ',' or '}'"),
                        }
                    }
                }
                self.depth -= 1;
                Ok(Value::Object(fields))
            }
            Some(b'[') => {
                self.enter()?;
                self.i += 1;
                let mut items = Vec::new();
                self.json_ws();
                if self.peek() == Some(b']') {
                    self.i += 1;
                } else {
                    loop {
                        items.push(self.json_value()?);
                        self.json_ws();
                        match self.peek() {
                            Some(b',') => self.i += 1,
                            Some(b']') => {
                                self.i += 1;
                                break;
                            }
                            _ => return self.err("expected ',' or ']'"),
                        }
                    }
                }
                self.depth -= 1;
                Ok(Value::Array(items))
            }
            Some(b'"') => Ok(Value::Str(self.json_string()?)),
            Some(b't') => self.literal("true", Value::Bool(true)),
            Some(b'f') => self.literal("false", Value::Bool(false)),
            Some(b'n') => self.literal("null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.json_number(),
            Some(c) => {
                let c = self.char_at(self.i).unwrap_or(c as char);
                self.err(format!("unexpected character {c:?}"))
            }
        }
    }

    fn literal(&mut self, word: &str, v: Value) -> Result<Value, SyntaxError> {
        if self.s[self.i..].starts_with(word.as_bytes()) {
            self.i += word.len();
            Ok(v)
        } else {
            self.err(format!("expected `{word}`"))
        }
    }

    fn json_number(&mut self) -> Result<Value, SyntaxError> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek() {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                while let Some(b'0'..=b'9') = self.peek() {
                    self.i += 1;
                }
            }
            _ => return self.err("malformed number"),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.i += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return self.err("malformed number: digit expected after '.'");
            }
            while let Some(b'0'..=b'9') = self.peek() {
                self.i += 1;
            }
        }
        if let Some(b'e' | b'E') = self.peek() {
            is_float = true;
            self.i += 1;
            if let Some(b'+' | b'-') = self.peek() {
                self.i += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return self.err("malformed number: digit expected in exponent");
            }
            while let Some(b'0'..=b'9') = self.peek() {
                self.i += 1;
            }
        }
        let literal = &self.text[start..self.i];
        let v = number_value(literal, is_float).map_or_else(|| self.err("malformed number"), Ok)?;
        self.note_float(literal, &v);
        Ok(v)
    }

    fn json_string(&mut self) -> Result<String, SyntaxError> {
        self.i += 1; // opening quote
        let mut out = String::new();
        loop {
            let run_start = self.i;
            while let Some(c) = self.peek() {
                if c == b'"' || c == b'\\' || c < 0x20 {
                    break;
                }
                self.i += 1;
            }
            out.push_str(&self.text[run_start..self.i]);
            match self.peek() {
                None => return self.err("unterminated string"),
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1;
                    let escape = self.i;
                    let Some(e) = self.peek() else { return self.err("unterminated escape") };
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let ch = if (0xD800..0xDC00).contains(&hi) {
                                if !self.s[self.i..].starts_with(b"\\u") {
                                    return self.err("unpaired high surrogate");
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return self.err("invalid low surrogate");
                                }
                                char::from_u32(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00))
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return self.err("unpaired low surrogate");
                            } else {
                                char::from_u32(hi)
                            };
                            match ch {
                                Some(c) => out.push(c),
                                None => return self.err("invalid unicode escape"),
                            }
                        }
                        _ => return self.invalid_escape(escape),
                    }
                }
                Some(_) => return self.err("control character in string"),
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, SyntaxError> {
        let digits = self.s.get(self.i..self.i + 4);
        let Some(digits) = digits else { return self.err("truncated \\u escape") };
        let text = std::str::from_utf8(digits).ok();
        match text.and_then(|t| u32::from_str_radix(t, 16).ok()) {
            Some(v) if digits.iter().all(u8::is_ascii_hexdigit) => {
                self.i += 4;
                Ok(v)
            }
            _ => self.err("invalid \\u escape"),
        }
    }

    // -- EDN -------------------------------------------------------------

    fn edn_ws(&mut self) {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\n' | b'\r' | b',') => self.i += 1,
                Some(b';') => {
                    while let Some(c) = self.peek() {
                        self.i += 1;
                        if c == b'\n' {
                            break;
                        }
                    }
                }
                _ => return,
            }
        }
    }

    fn edn_delimiter(c: u8) -> bool {
        matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b',' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'"' | b';')
    }

    fn edn_token(&mut self) -> &'a str {
        let start = self.i;
        while let Some(c) = self.peek() {
            if Self::edn_delimiter(c) {
                break;
            }
            self.i += 1;
        }
        &self.text[start..self.i]
    }

    fn edn_seq(&mut self, close: u8) -> Result<Vec<Value>, SyntaxError> {
        self.enter()?;
        self.i += 1;
        let mut items = Vec::new();
        loop {
            self.edn_ws();
            match self.peek() {
                None => return self.err("unterminated collection"),
                Some(c) if c == close => {
                    self.i += 1;
                    break;
                }
                Some(_) => {
                    if let Some(v) = self.edn_value()? {
                        items.push(v);
                    }
                }
            }
        }
        self.depth -= 1;
        Ok(items)
    }

    /// One form; `None` for a discarded `#_` form.
    fn edn_value(&mut self) -> Result<Option<Value>, SyntaxError> {
        self.edn_ws();
        let Some(c) = self.peek() else { return self.err("unexpected end of input") };
        let v = match c {
            b'{' => {
                let items = self.edn_seq(b'}')?;
                if items.len() % 2 != 0 {
                    return self.err("map with an odd number of forms");
                }
                let mut fields = Vec::with_capacity(items.len() / 2);
                let mut it = items.into_iter();
                while let (Some(k), Some(v)) = (it.next(), it.next()) {
                    let key = match k {
                        Value::Str(s) => s,
                        other => other.canonical(),
                    };
                    fields.push((key, v));
                }
                Value::Object(fields)
            }
            b'[' => Value::Array(self.edn_seq(b']')?),
            b'(' => Value::Array(self.edn_seq(b')')?),
            b'"' => Value::Str(self.edn_string()?),
            b'#' => {
                self.i += 1;
                match self.peek() {
                    Some(b'{') => Value::Array(self.edn_seq(b'}')?),
                    Some(b'_') => {
                        self.i += 1;
                        self.edn_value()?; // discarded
                        return Ok(None);
                    }
                    _ => {
                        // Tagged literal (#inst, #uuid, #jepsen.history.Op{...}):
                        // keep the tagged form itself.
                        let tag = self.edn_token();
                        if tag.is_empty() {
                            return self.err("empty tag");
                        }
                        self.enter()?;
                        let inner = loop {
                            match self.edn_value()? {
                                Some(v) => break v,
                                None => continue,
                            }
                        };
                        self.depth -= 1;
                        inner
                    }
                }
            }
            b'\\' => {
                self.i += 1;
                let tok = self.edn_token();
                let ch = match tok {
                    "newline" => "\n".to_string(),
                    "space" => " ".to_string(),
                    "tab" => "\t".to_string(),
                    "return" => "\r".to_string(),
                    "" => match self.peek() {
                        Some(c) => {
                            self.i += 1;
                            (c as char).to_string()
                        }
                        None => return self.err("truncated character literal"),
                    },
                    t => t.to_string(),
                };
                Value::Str(ch)
            }
            b')' | b']' | b'}' => return self.err(format!("unexpected {:?}", c as char)),
            _ => {
                let tok = self.edn_token();
                if tok.is_empty() {
                    return self.err(format!("unexpected character {:?}", c as char));
                }
                let v = edn_atom(tok).map_or_else(|| self.err(format!("unreadable token {tok:?}")), Ok)?;
                let literal = tok.strip_prefix('+').unwrap_or(tok);
                self.note_float(literal.strip_suffix('M').unwrap_or(literal), &v);
                v
            }
        };
        Ok(Some(v))
    }

    fn edn_string(&mut self) -> Result<String, SyntaxError> {
        self.i += 1;
        let mut out = String::new();
        loop {
            let run = self.i;
            while let Some(c) = self.peek() {
                if c == b'"' || c == b'\\' {
                    break;
                }
                self.i += 1;
            }
            out.push_str(&self.text[run..self.i]);
            match self.peek() {
                None => return self.err("unterminated string"),
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                _ => {
                    self.i += 1;
                    let escape = self.i;
                    let Some(e) = self.peek() else { return self.err("unterminated escape") };
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b't' => out.push('\t'),
                        b'r' => out.push('\r'),
                        b'u' => {
                            let v = self.hex4()?;
                            match char::from_u32(v) {
                                Some(c) => out.push(c),
                                None => return self.err("invalid unicode escape"),
                            }
                        }
                        _ => return self.invalid_escape(escape),
                    }
                }
            }
        }
    }
}

fn number_value(text: &str, is_float: bool) -> Option<Value> {
    if !is_float {
        if let Ok(i) = text.parse::<i128>() {
            return Some(Value::Int(i));
        }
    }
    text.parse::<f64>().ok().filter(|f| f.is_finite()).map(Value::Float)
}

fn edn_atom(tok: &str) -> Option<Value> {
    match tok {
        "nil" => return Some(Value::Null),
        "true" => return Some(Value::Bool(true)),
        "false" => return Some(Value::Bool(false)),
        _ => {}
    }
    if let Some(kw) = tok.strip_prefix(':') {
        return (!kw.is_empty()).then(|| Value::Str(kw.to_string()));
    }
    let b = tok.as_bytes();
    let numeric = b[0].is_ascii_digit() || (matches!(b[0], b'+' | b'-') && b.len() > 1 && b[1].is_ascii_digit());
    if numeric {
        let t = tok.strip_prefix('+').unwrap_or(tok);
        let digits = t.strip_prefix('-').unwrap_or(t).as_bytes();
        if digits.len() > 1 && digits[0] == b'0' && digits[1].is_ascii_digit() {
            return None; // EDN has no octal literals
        }
        if let Some(int) = t.strip_suffix('N') {
            return int.parse::<i128>().ok().map(Value::Int);
        }
        let t = t.strip_suffix('M').unwrap_or(t);
        let is_float = t.contains(['.', 'e', 'E']);
        return number_value(t, is_float);
    }
    Some(Value::Str(tok.to_string()))
}

/// Reads JSON: one value, or a stream of whitespace-separated values (JSON
/// Lines).
#[cfg(test)]
pub(crate) fn parse_json(text: &str, max_depth: usize) -> Result<Vec<Value>, SyntaxError> {
    parse_json_doc(text, max_depth).map(|d| d.values)
}

/// Top-level values, and the floating-point literals that a double does not
/// hold exactly (their double and the literal as written).
#[derive(Debug, Clone, Default)]
pub(crate) struct Document {
    pub values: Vec<Value>,
    pub inexact: Vec<(u64, String)>,
}

fn parse_json_doc(text: &str, max_depth: usize) -> Result<Document, SyntaxError> {
    let mut r = Reader::new(text, max_depth, "JSON");
    let mut out = Vec::new();
    loop {
        r.json_ws();
        if r.peek().is_none() {
            return Ok(Document { values: out, inexact: r.inexact });
        }
        if !out.is_empty() && !matches!(r.s.get(r.i.wrapping_sub(1)), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            return r.err("values must be separated by whitespace");
        }
        out.push(r.json_value()?);
    }
}

/// Reads a stream of EDN forms.
#[cfg(test)]
pub(crate) fn parse_edn(text: &str, max_depth: usize) -> Result<Vec<Value>, SyntaxError> {
    parse_edn_doc(text, max_depth).map(|d| d.values)
}

fn parse_edn_doc(text: &str, max_depth: usize) -> Result<Document, SyntaxError> {
    let mut r = Reader::new(text, max_depth, "EDN");
    let mut out = Vec::new();
    loop {
        r.edn_ws();
        if r.peek().is_none() {
            return Ok(Document { values: out, inexact: r.inexact });
        }
        if let Some(v) = r.edn_value()? {
            out.push(v);
        }
    }
}

/// The syntax a document is read with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputFormat {
    /// One JSON value, or JSON Lines (whitespace-separated JSON values).
    Json,
    /// A stream of EDN forms (Jepsen's `history.edn`).
    Edn,
}

/// Reads a document with the given syntax (no fallback), or, with `None`, as
/// [`parse_document`] does.
pub(crate) fn parse_document_as(
    text: &str,
    max_depth: usize,
    format: Option<InputFormat>,
) -> Result<Document, SyntaxError> {
    match format {
        Some(InputFormat::Json) => parse_json_doc(text, max_depth),
        Some(InputFormat::Edn) => parse_edn_doc(text, max_depth),
        None => {
            let json_err = match parse_json_doc(text, max_depth) {
                Ok(d) => return Ok(d),
                Err(e) => e,
            };
            match parse_edn_doc(text, max_depth) {
                Ok(d) => Ok(d),
                Err(e) if e.offset > json_err.offset => Err(e),
                Err(_) => Err(json_err),
            }
        }
    }
}

/// Is the decimal literal `literal` (JSON or EDN number syntax, no `N`/`M`
/// suffix) the same number as the double `f` it was read as? It is when the
/// shortest decimal that reads back as `f` has the same value: then two
/// different literals that a reader would round to the same double never both
/// pass, so a register value, a timestamp or a delta never depends on a
/// rounding the log did not make.
pub(crate) fn decimal_exact(literal: &str, f: f64) -> bool {
    match (decimal_key(literal), decimal_key(&format!("{f:e}"))) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// `(negative, significant digits, exponent)` with `value = digits × 10^exp`,
/// digits without leading or trailing zeros (zero is `(false, "", 0)`).
fn decimal_key(s: &str) -> Option<(bool, String, i64)> {
    let (neg, s) = match s.as_bytes().first()? {
        b'-' => (true, &s[1..]),
        b'+' => (false, &s[1..]),
        _ => (false, s),
    };
    let (mantissa, exp) = match s.find(['e', 'E']) {
        Some(i) => (&s[..i], s[i + 1..].parse::<i64>().ok()?),
        None => (s, 0),
    };
    let (int, frac) = match mantissa.find('.') {
        Some(i) => (&mantissa[..i], &mantissa[i + 1..]),
        None => (mantissa, ""),
    };
    if !int.bytes().chain(frac.bytes()).all(|b| b.is_ascii_digit()) || (int.is_empty() && frac.is_empty()) {
        return None;
    }
    let mut digits: String = format!("{int}{frac}");
    let mut exp = exp.checked_sub(frac.len() as i64)?;
    let lead = digits.len() - digits.trim_start_matches('0').len();
    digits.drain(..lead);
    while digits.ends_with('0') {
        digits.pop();
        exp = exp.checked_add(1)?;
    }
    if digits.is_empty() {
        return Some((false, String::new(), 0));
    }
    Some((neg, digits, exp))
}

/// Reads a document: JSON (one value or JSON Lines), or else a stream of EDN
/// forms (Jepsen's `history.edn`). Returns the top-level values. On failure,
/// reports the reader that understood more of the input.
pub fn parse_document(text: &str, max_depth: usize) -> Result<Vec<Value>, SyntaxError> {
    parse_document_as(text, max_depth, None).map(|d| d.values)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(text: &str) -> Value {
        let mut v = parse_document(text, 64).unwrap();
        assert_eq!(v.len(), 1, "{text}");
        v.remove(0)
    }

    #[test]
    fn json_scalars_and_escapes() {
        assert_eq!(one("18446744073709551615"), Value::Int(u64::MAX as i128));
        assert_eq!(one("-9223372036854775808"), Value::Int(i64::MIN as i128));
        assert_eq!(one("1.5e3"), Value::Float(1500.0));
        assert_eq!(one(r#""a\"b\\cé😀""#), Value::Str("a\"b\\cé😀".into()));
        assert!(parse_json(r#""\ud83d""#, 8).is_err());
        assert!(parse_json("01", 8).is_err());
        assert!(parse_json("1.", 8).is_err());
        assert!(parse_json("[1,]", 8).is_err());
        assert!(parse_json("\"a\u{1}\"", 8).is_err());
        assert!(parse_json("{}{}", 8).is_err());
        assert!(parse_document("01", 8).is_err(), "not JSON, and not EDN either");
    }

    #[test]
    fn json_lines_stream() {
        let v = parse_document("{\"a\":1}\n{\"a\":2}\n", 8).unwrap();
        assert_eq!(v.len(), 2);
    }

    #[test]
    fn depth_is_bounded() {
        let deep = "[".repeat(10_000) + &"]".repeat(10_000);
        let e = parse_document(&deep, 64).unwrap_err();
        assert!(e.message.contains("nesting"), "{e}");
    }

    #[test]
    fn edn_jepsen_ops() {
        let text = r#"
            {:type :invoke, :f :cas, :value [1 2], :process 0, :time 10, :index 0}
            ; a comment
            #jepsen.history.Op{:type :ok, :f :cas, :value [1 2], :process 0, :time 20}
            {:type :info :f :write :value 3N :process :nemesis :time 1.0e2 #_ :ignored}
        "#;
        let v = parse_document(text, 64).unwrap();
        assert_eq!(v.len(), 3);
        assert_eq!(v[0].get("f"), Some(&Value::Str("cas".into())));
        assert_eq!(v[0].get("value"), Some(&Value::Array(vec![Value::Int(1), Value::Int(2)])));
        assert_eq!(v[1].get("time"), Some(&Value::Int(20)));
        assert_eq!(v[2].get("value"), Some(&Value::Int(3)));
        assert_eq!(v[2].get("process"), Some(&Value::Str("nemesis".into())));
        assert_eq!(v[2].get("time"), Some(&Value::Float(100.0)));
    }

    #[test]
    fn errors_have_positions() {
        let e = parse_document("{\n  \"a\": tru\n}", 8).unwrap_err();
        assert_eq!(e.line, 2);
    }

    #[test]
    fn errors_name_whole_characters() {
        let e = parse_json("[1, é]", 8).unwrap_err();
        assert_eq!(e.message, "unexpected character 'é'");
        assert_eq!((e.column, e.byte_offset()), (5, 4));
        let e = parse_json("\"\\😀\"", 8).unwrap_err();
        assert_eq!(e.message, "invalid escape `\\😀`");
        assert_eq!((e.column, e.byte_offset()), (3, 2));
        let e = parse_edn("\"\\\u{0}\"", 8).unwrap_err();
        assert_eq!(e.message, "invalid escape `\\\\0`");
    }

    #[test]
    fn error_positions_never_split_a_character() {
        let r = Reader::new("aé", 8, "JSON");
        for at in 0..6 {
            let e = r.err_at::<()>(at, "x").unwrap_err();
            assert!(r.text.is_char_boundary(e.offset), "{at}");
            assert_eq!(e.column, if at < 1 { 1 } else if at < 3 { 2 } else { 3 }, "{at}");
        }
    }
}
