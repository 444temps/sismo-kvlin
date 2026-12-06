//! Arena document model for the event logs the readers convert (DEF-41).
//!
//! The generic document model (`value::Value`) allocates a `String` for
//! every key and every string, and a `Vec` for every object and array:
//! about thirteen allocations per event, and as many frees when the log is
//! dropped. On a log of 200 000 operations that was half of the reading
//! time (AUDIT.md, section 9.5). This model keeps every node in a few
//! vectors (`items` for array elements, `fields` for object fields), every
//! string without escape as a span of the input text, and tags every object
//! key once with the alias list it belongs to (`history::alias_tag`), so
//! that the readers' lookups compare bytes.
//!
//! A JSON log is read straight into it by a reader that follows the JSON
//! grammar of `value.rs` step for step but reports no error: on the first
//! doubt it gives up, and the log goes through `value.rs`, which produces
//! the same syntax error as before (message, line, column), or, if it
//! accepts the log after all, a document that is converted. An EDN log is
//! always converted. So the two readers never disagree on what is read, and
//! the fast one only ever saves time.

use crate::value::{self, InputFormat, SyntaxError, Value};

/// A value of a document: a handle, cheap to copy.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Node {
    Null,
    Bool(bool),
    Int(i64),
    /// An integer beyond `i64`: index into `Doc::big`.
    Big(u32),
    Float(f64),
    /// A string without escape: byte span of the text.
    Str(u32, u32),
    /// A string with escapes, or from a converted `Value`: index into
    /// `Doc::owned`.
    Owned(u32),
    /// `Doc::items[first..first + len]`.
    Array(u32, u32),
    /// `Doc::fields[first..first + len]`.
    Object(u32, u32),
}

/// A field of an object.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Field {
    /// `Str` or `Owned`.
    pub key: Node,
    /// `alias_tag(key)`.
    pub tag: u8,
    pub value: Node,
}

/// What a node holds.
#[derive(Debug, Clone, Copy)]
pub(crate) enum View<'d> {
    Null,
    Bool(bool),
    Int(i128),
    Float(f64),
    Str(&'d str),
    Array(&'d [Node]),
    Object(&'d [Field]),
}

pub(crate) struct Doc<'t> {
    text: &'t str,
    owned: Vec<String>,
    big: Vec<i128>,
    items: Vec<Node>,
    fields: Vec<Field>,
    /// Top-level values.
    pub values: Vec<Node>,
    /// Floating-point literals a double does not hold exactly: their
    /// double, and the literal as written (see `value::decimal_exact`).
    pub inexact: Vec<(u64, String)>,
}

impl<'t> Doc<'t> {
    fn empty(text: &'t str) -> Doc<'t> {
        Doc { text, owned: Vec::new(), big: Vec::new(), items: Vec::new(), fields: Vec::new(), values: Vec::new(), inexact: Vec::new() }
    }

    pub(crate) fn view(&self, n: Node) -> View<'_> {
        match n {
            Node::Null => View::Null,
            Node::Bool(b) => View::Bool(b),
            Node::Int(i) => View::Int(i as i128),
            Node::Big(i) => View::Int(self.big[i as usize]),
            Node::Float(f) => View::Float(f),
            Node::Str(s, l) => View::Str(&self.text[s as usize..(s + l) as usize]),
            Node::Owned(i) => View::Str(&self.owned[i as usize]),
            Node::Array(f, l) => View::Array(&self.items[f as usize..(f + l) as usize]),
            Node::Object(f, l) => View::Object(&self.fields[f as usize..(f + l) as usize]),
        }
    }

    pub(crate) fn str_of(&self, n: Node) -> Option<&str> {
        match self.view(n) {
            View::Str(s) => Some(s),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self, n: Node) -> Option<&[Node]> {
        match self.view(n) {
            View::Array(a) => Some(a),
            _ => None,
        }
    }

    pub(crate) fn is_object(&self, n: Node) -> bool {
        matches!(n, Node::Object(..))
    }

    pub(crate) fn is_null(&self, n: Node) -> bool {
        matches!(n, Node::Null)
    }

    /// The fields of an object (none for any other node).
    pub(crate) fn fields_of(&self, n: Node) -> &[Field] {
        match self.view(n) {
            View::Object(f) => f,
            _ => &[],
        }
    }

    /// The last value of the field `name`, as `Value::get`.
    pub(crate) fn get(&self, obj: Node, name: &str) -> Option<Node> {
        self.fields_of(obj).iter().rev().find(|f| self.str_of(f.key) == Some(name)).map(|f| f.value)
    }

    /// Structural equality, as `Value`'s: an integer never equals a float,
    /// objects compare field by field in order.
    pub(crate) fn eq(&self, a: Node, b: Node) -> bool {
        match (self.view(a), self.view(b)) {
            (View::Null, View::Null) => true,
            (View::Bool(x), View::Bool(y)) => x == y,
            (View::Int(x), View::Int(y)) => x == y,
            (View::Float(x), View::Float(y)) => x == y,
            (View::Str(x), View::Str(y)) => x == y,
            (View::Array(x), View::Array(y)) => x.len() == y.len() && x.iter().zip(y).all(|(&p, &q)| self.eq(p, q)),
            (View::Object(x), View::Object(y)) => {
                x.len() == y.len()
                    && x.iter().zip(y).all(|(p, q)| self.str_of(p.key) == self.str_of(q.key) && self.eq(p.value, q.value))
            }
            _ => false,
        }
    }

    /// Canonical text, as `Value::canonical`: what interns non-integer
    /// register values and names keys and processes.
    pub(crate) fn canonical(&self, n: Node) -> String {
        match self.view(n) {
            View::Null => "null".into(),
            View::Bool(b) => b.to_string(),
            View::Int(i) => i.to_string(),
            View::Float(f) => format!("{f:?}"),
            View::Str(s) => format!("{s:?}"),
            View::Array(a) => {
                let parts: Vec<String> = a.iter().map(|&x| self.canonical(x)).collect();
                format!("[{}]", parts.join(","))
            }
            View::Object(o) => {
                let parts: Vec<String> =
                    o.iter().map(|f| format!("{:?}:{}", self.str_of(f.key).unwrap_or(""), self.canonical(f.value))).collect();
                format!("{{{}}}", parts.join(","))
            }
        }
    }

    fn push_owned(&mut self, s: String) -> Node {
        self.owned.push(s);
        Node::Owned((self.owned.len() - 1) as u32)
    }

    fn push_int(&mut self, i: i128) -> Node {
        match i64::try_from(i) {
            Ok(i) => Node::Int(i),
            Err(_) => {
                self.big.push(i);
                Node::Big((self.big.len() - 1) as u32)
            }
        }
    }

    fn push_value(&mut self, v: Value, tag: fn(&str) -> u8) -> Node {
        match v {
            Value::Null => Node::Null,
            Value::Bool(b) => Node::Bool(b),
            Value::Int(i) => self.push_int(i),
            Value::Float(f) => Node::Float(f),
            Value::Str(s) => self.push_owned(s),
            Value::Array(a) => {
                let nodes: Vec<Node> = a.into_iter().map(|x| self.push_value(x, tag)).collect();
                let first = self.items.len();
                self.items.extend(nodes);
                Node::Array(first as u32, (self.items.len() - first) as u32)
            }
            Value::Object(o) => {
                let fields: Vec<Field> = o
                    .into_iter()
                    .map(|(k, x)| {
                        let t = tag(&k);
                        let value = self.push_value(x, tag);
                        Field { key: self.push_owned(k), tag: t, value }
                    })
                    .collect();
                let first = self.fields.len();
                self.fields.extend(fields);
                Node::Object(first as u32, (self.fields.len() - first) as u32)
            }
        }
    }

    /// The document `values` read by `value.rs`, converted.
    pub(crate) fn from_values(text: &'t str, values: Vec<Value>, inexact: Vec<(u64, String)>, tag: fn(&str) -> u8) -> Doc<'t> {
        let mut doc = Doc::empty(text);
        doc.values = values.into_iter().map(|v| doc.push_value(v, tag)).collect();
        doc.inexact = inexact;
        doc
    }

    /// Reads `text` in `format` (detected when `None`, as
    /// `value::parse_document_as`): JSON with the fast reader when it
    /// accepts the text, through `value.rs` otherwise.
    pub(crate) fn parse(
        text: &'t str,
        max_depth: usize,
        format: Option<InputFormat>,
        tag: fn(&str) -> u8,
    ) -> Result<Doc<'t>, SyntaxError> {
        if format != Some(InputFormat::Edn) {
            let mut doc = Doc::empty(text);
            if Fast::read(text, max_depth, tag, &mut doc).is_ok() {
                return Ok(doc);
            }
        }
        let d = value::parse_document_as(text, max_depth, format)?;
        Ok(Doc::from_values(text, d.values, d.inexact, tag))
    }
}

/// The JSON reader of `value.rs`, writing into a `Doc`; `Err(())` on any
/// input it would refuse (the caller then reads it with `value.rs`).
struct Fast<'t, 'd> {
    s: &'t [u8],
    text: &'t str,
    i: usize,
    depth: usize,
    max_depth: usize,
    tag: fn(&str) -> u8,
    doc: &'d mut Doc<'t>,
    item_stack: Vec<Node>,
    field_stack: Vec<Field>,
}

impl<'t, 'd> Fast<'t, 'd> {
    fn read(text: &'t str, max_depth: usize, tag: fn(&str) -> u8, doc: &'d mut Doc<'t>) -> Result<(), ()> {
        if text.len() > u32::MAX as usize / 2 {
            return Err(());
        }
        let mut r = Fast {
            s: text.as_bytes(),
            text,
            i: 0,
            depth: 0,
            max_depth,
            tag,
            doc,
            item_stack: Vec::new(),
            field_stack: Vec::with_capacity(32),
        };
        loop {
            r.ws();
            if r.peek().is_none() {
                return Ok(());
            }
            if !r.doc.values.is_empty() && !matches!(r.s.get(r.i.wrapping_sub(1)), Some(b' ' | b'\t' | b'\n' | b'\r')) {
                return Err(());
            }
            let v = r.value()?;
            r.doc.values.push(v);
        }
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    #[inline]
    fn ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.peek() {
            self.i += 1;
        }
    }

    fn enter(&mut self) -> Result<(), ()> {
        self.depth += 1;
        if self.depth > self.max_depth {
            return Err(());
        }
        Ok(())
    }

    fn value(&mut self) -> Result<Node, ()> {
        self.ws();
        match self.peek() {
            None => Err(()),
            Some(b'{') => {
                self.enter()?;
                self.i += 1;
                let base = self.field_stack.len();
                self.ws();
                if self.peek() == Some(b'}') {
                    self.i += 1;
                } else {
                    loop {
                        self.ws();
                        if self.peek() != Some(b'"') {
                            return Err(());
                        }
                        let key = self.string()?;
                        let tag = (self.tag)(self.doc.str_of(key).ok_or(())?);
                        self.ws();
                        if self.peek() != Some(b':') {
                            return Err(());
                        }
                        self.i += 1;
                        let value = self.value()?;
                        self.field_stack.push(Field { key, tag, value });
                        self.ws();
                        match self.peek() {
                            Some(b',') => self.i += 1,
                            Some(b'}') => {
                                self.i += 1;
                                break;
                            }
                            _ => return Err(()),
                        }
                    }
                }
                self.depth -= 1;
                let first = self.doc.fields.len();
                self.doc.fields.extend(self.field_stack.drain(base..));
                Ok(Node::Object(first as u32, (self.doc.fields.len() - first) as u32))
            }
            Some(b'[') => {
                self.enter()?;
                self.i += 1;
                let base = self.item_stack.len();
                self.ws();
                if self.peek() == Some(b']') {
                    self.i += 1;
                } else {
                    loop {
                        let v = self.value()?;
                        self.item_stack.push(v);
                        self.ws();
                        match self.peek() {
                            Some(b',') => self.i += 1,
                            Some(b']') => {
                                self.i += 1;
                                break;
                            }
                            _ => return Err(()),
                        }
                    }
                }
                self.depth -= 1;
                let first = self.doc.items.len();
                self.doc.items.extend(self.item_stack.drain(base..));
                Ok(Node::Array(first as u32, (self.doc.items.len() - first) as u32))
            }
            Some(b'"') => self.string(),
            Some(b't') => self.literal("true", Node::Bool(true)),
            Some(b'f') => self.literal("false", Node::Bool(false)),
            Some(b'n') => self.literal("null", Node::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => Err(()),
        }
    }

    fn literal(&mut self, word: &str, v: Node) -> Result<Node, ()> {
        if self.s[self.i..].starts_with(word.as_bytes()) {
            self.i += word.len();
            Ok(v)
        } else {
            Err(())
        }
    }

    fn number(&mut self) -> Result<Node, ()> {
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
            _ => return Err(()),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.i += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(());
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
                return Err(());
            }
            while let Some(b'0'..=b'9') = self.peek() {
                self.i += 1;
            }
        }
        let literal = &self.text[start..self.i];
        if !is_float {
            if let Ok(i) = literal.parse::<i128>() {
                return Ok(self.doc.push_int(i));
            }
        }
        let f = literal.parse::<f64>().ok().filter(|f| f.is_finite()).ok_or(())?;
        if !value::decimal_exact(literal, f) {
            self.doc.inexact.push((f.to_bits(), literal.to_string()));
        }
        Ok(Node::Float(f))
    }

    fn string(&mut self) -> Result<Node, ()> {
        self.i += 1; // opening quote
        let start = self.i;
        // The common case: no escape, a span of the text.
        while let Some(c) = self.peek() {
            if c == b'"' {
                let n = Node::Str(start as u32, (self.i - start) as u32);
                self.i += 1;
                return Ok(n);
            }
            if c == b'\\' || c < 0x20 {
                break;
            }
            self.i += 1;
        }
        let mut out = String::from(&self.text[start..self.i]);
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
                None => return Err(()),
                Some(b'"') => {
                    self.i += 1;
                    return Ok(self.doc.push_owned(out));
                }
                Some(b'\\') => {
                    self.i += 1;
                    let Some(e) = self.peek() else { return Err(()) };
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
                                    return Err(());
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(());
                                }
                                char::from_u32(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00))
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err(());
                            } else {
                                char::from_u32(hi)
                            };
                            match ch {
                                Some(c) => out.push(c),
                                None => return Err(()),
                            }
                        }
                        _ => return Err(()),
                    }
                }
                Some(_) => return Err(()),
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, ()> {
        let digits = self.s.get(self.i..self.i + 4).ok_or(())?;
        let text = std::str::from_utf8(digits).ok();
        match text.and_then(|t| u32::from_str_radix(t, 16).ok()) {
            Some(v) if digits.iter().all(u8::is_ascii_hexdigit) => {
                self.i += 4;
                Ok(v)
            }
            _ => Err(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tag(name: &str) -> u8 {
        match name {
            "f" => 1,
            "key" => 2,
            "value" => 3,
            _ => 255,
        }
    }

    /// The fast reader and `value.rs` read the same documents identically
    /// (canonical text of every value, inexact literals), and refuse the
    /// same texts with the same errors.
    #[test]
    fn fast_reader_agrees_with_the_generic_reader() {
        let corpus: &[&str] = &[
            r#"[{"f": "write", "key": "x", "value": 7, "start": 1, "end": 2}]"#,
            r#"{"f":"cas","value":[7, 8],"success":false,"start":1,"end":2}
               {"f":"read","value":null,"start":3}"#,
            r#"[1, -2, 0, 1.5, 1e3, -0.0, 12345678901234567890123, 170141183460469231731687303715884105728, 0.1, 0.10000000000000001, 1E400]"#,
            r#"["a\"b", "c\\d", "é\n\t\/", "😀", "", "plain"]"#,
            r#"[[[[]]], {}, {"a": {"b": [1, {"c": null}]}}, [true, false, null]]"#,
            r#"{"a": 1, "a": 2, "b": {"a": 3}}"#,
            "  \n [ 1 ] \n\n [2]  ",
            "[1][2]",
            r#"{"a" 1}"#,
            r#"[1,]"#,
            r#"["unterminated]"#,
            r#"["\x"]"#,
            r#"["\ud83d"]"#,
            r#"[01]"#,
            r#"[1.]"#,
            r#"[1e]"#,
            "[\"ctrl\u{1}\"]",
            "tru",
            "",
            "   ",
            "[1 2]",
            r#"{"deep": [[[[[[[[[[1]]]]]]]]]]}"#,
        ];
        for (n, text) in corpus.iter().enumerate() {
            for max_depth in [3, 128] {
                let generic = value::parse_document_as(text, max_depth, Some(InputFormat::Json));
                let mut doc = Doc::empty(text);
                let fast = Fast::read(text, max_depth, tag, &mut doc);
                match (fast, generic) {
                    (Ok(()), Ok(d)) => {
                        let want: Vec<String> = d.values.iter().map(Value::canonical).collect();
                        let got: Vec<String> = doc.values.iter().map(|&v| doc.canonical(v)).collect();
                        assert_eq!(got, want, "corpus {n}");
                        assert_eq!(doc.inexact, d.inexact, "corpus {n}");
                        // The conversion of the generic document reads the same.
                        let conv = Doc::from_values(text, d.values, d.inexact, tag);
                        let again: Vec<String> = conv.values.iter().map(|&v| conv.canonical(v)).collect();
                        assert_eq!(again, want, "corpus {n}");
                        for (&a, &b) in doc.values.iter().zip(&conv.values) {
                            assert!(doc.eq(a, a) && conv.eq(b, b), "corpus {n}");
                        }
                    }
                    (Err(()), Err(_)) => {}
                    (Ok(()), Err(e)) => panic!("corpus {n} (depth {max_depth}): fast reader accepted what value.rs refuses: {e}"),
                    (Err(()), Ok(_)) => panic!("corpus {n} (depth {max_depth}): fast reader refused a valid document"),
                }
                // Through `parse`, the error is value.rs's.
                let via = Doc::parse(text, max_depth, Some(InputFormat::Json), tag).map(|d| d.values.len());
                let direct = value::parse_document_as(text, max_depth, Some(InputFormat::Json)).map(|d| d.values.len());
                assert_eq!(via.as_ref().map_err(|e| e.to_string()), direct.as_ref().map_err(|e| e.to_string()), "corpus {n}");
            }
        }
    }

    /// A node is two words; a field three words and a tag.
    #[test]
    fn nodes_stay_small() {
        assert_eq!(std::mem::size_of::<Node>(), 16);
        assert!(std::mem::size_of::<Field>() <= 40);
    }

    #[test]
    fn lookups_and_equality() {
        let text = r#"{"f": "cas", "value": [1, 2], "key": "x", "key": "x", "n": 12345678901234567890123}"#;
        let doc = Doc::parse(text, 128, Some(InputFormat::Json), tag).unwrap();
        let obj = doc.values[0];
        assert!(doc.is_object(obj));
        let fields = doc.fields_of(obj);
        assert_eq!(fields.iter().map(|f| f.tag).collect::<Vec<_>>(), vec![1, 3, 2, 2, 255]);
        let keys: Vec<Node> = doc.fields_of(obj).iter().filter(|f| doc.str_of(f.key) == Some("key")).map(|f| f.value).collect();
        assert_eq!(keys.len(), 2);
        let (k1, k2) = (keys[0], doc.get(obj, "key").unwrap());
        assert!(doc.eq(k1, k2));
        assert_eq!(doc.str_of(k1), Some("x"));
        let v = doc.get(obj, "value").unwrap();
        assert_eq!(doc.as_array(v).map(<[Node]>::len), Some(2));
        assert!(!doc.eq(doc.as_array(v).unwrap()[0], doc.as_array(v).unwrap()[1]));
        assert!(matches!(doc.view(doc.get(obj, "n").unwrap()), View::Int(12345678901234567890123)));
        assert_eq!(doc.canonical(obj), r#"{"f":"cas","value":[1,2],"key":"x","key":"x","n":12345678901234567890123}"#);
        // EDN goes through value.rs.
        let edn = Doc::parse("{:f :read :value 1}", 128, Some(InputFormat::Edn), tag).unwrap();
        assert_eq!(edn.fields_of(edn.values[0]).len(), 2);
        assert_eq!(edn.fields_of(edn.values[0])[0].tag, 1);
    }
}
