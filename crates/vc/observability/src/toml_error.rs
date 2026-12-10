//! Toml error text without the value and the source line.
//!
//! The Display of a toml error quotes the source line, and the message of a
//! serde error has the unexpected value. Both can hold a credential. The
//! functions take the message, so this crate does not depend on `toml`.

use std::fmt;
use std::ops::Range;

/// Display cap for an unknown-key name. Control characters are escaped first,
/// then the escaped form is cut so a crafted key cannot inject a new log line
/// or a terminal escape, and cannot grow the line without bound.
const KEY_DISPLAY_MAX_CHARS: usize = 64;

/// Display cap for the escaped text of a document [`ParseKind::Syntax`].
const MESSAGE_DISPLAY_MAX_CHARS: usize = 256;

/// Fixed text for a serde message [`ParseKind::from_serde_message`] does not
/// recognise. The raw message is dropped, so a credential in it cannot render.
pub const UNRECOGNIZED_PARSE: &str = "unrecognized config parse error";

/// Category of a config parse failure. The unexpected value is never stored.
///
/// `rvc::config::ParseKind` is a re-export of this type. W4-C2 introduced it
/// for `config.toml`; the validators file uses the same classifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseKind {
    /// Toml's `message()` only, escaped and capped by [`escape_controls`]. The
    /// source snippet is not included.
    Syntax(String),
    /// Serde `invalid type`, keeping the static `expected` tail.
    InvalidType { expected: String },
    /// Serde `invalid value`, keeping the static `expected` tail.
    InvalidValue { expected: String },
    /// Serde `unknown variant`, keeping the static `expected` tail.
    UnknownVariant { expected: String },
    /// Serde `missing field`.
    MissingField(String),
    /// Toml/serde duplicate key, cut to 64 characters. Empty when the message
    /// names no key.
    DuplicateKey(String),
    /// Serde `invalid length`. The length and the value are not stored.
    InvalidLength,
    /// A message shape this parser does not recognise. Fixed text only.
    Other,
}

impl ParseKind {
    /// Classify a serde error message, keeping only the static `expected` tail.
    ///
    /// The "unexpected" half holds the operator's value and is dropped. A shape
    /// this function does not recognise becomes [`ParseKind::Other`].
    pub fn from_serde_message(message: &str) -> Self {
        let message = message.trim();
        if let Some(kind) = classify_serde_message(message) {
            return kind;
        }
        Self::Other
    }
}

impl fmt::Display for ParseKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(message) => f.write_str(message),
            Self::InvalidType { expected } => write!(f, "invalid type: expected {expected}"),
            Self::InvalidValue { expected } => write!(f, "invalid value: expected {expected}"),
            Self::UnknownVariant { expected } => write!(f, "unknown variant: expected {expected}"),
            Self::MissingField(name) => write!(f, "missing field `{name}`"),
            Self::DuplicateKey(name) if name.is_empty() => f.write_str("duplicate key"),
            Self::DuplicateKey(name) => write!(f, "duplicate key `{}`", escape_key(name)),
            Self::InvalidLength => f.write_str("invalid length"),
            Self::Other => f.write_str(UNRECOGNIZED_PARSE),
        }
    }
}

/// Where a toml error was raised.
#[derive(Clone, Copy)]
enum DeOrigin {
    /// `toml::from_str` of the file. Unrecognised messages stay [`ParseKind::Syntax`].
    Document,
    /// A value that already parsed. Unrecognised messages become [`ParseKind::Other`].
    Data,
}

/// A toml deserialize failure with the value and the source line removed.
///
/// `unknown_key` is set only for serde's `unknown field` message. It holds the
/// first 64 characters of the name. Display escapes and caps that name. Debug
/// keeps the raw name inside the `String` debug form, which escapes controls;
/// it does not include a source snippet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifiedToml {
    /// Key from `unknown field \`name\``, cut to 64 characters. `None` for
    /// every other failure.
    pub unknown_key: Option<String>,
    /// 1-based row from `err.span()` over the file text. Absent when toml has no span.
    pub line: Option<usize>,
    /// 1-based column from `err.span()` over the file text.
    pub column: Option<usize>,
    /// Fixed category. Ignored by Display when [`Self::unknown_key`] is set.
    pub kind: ParseKind,
}

impl fmt::Display for ClassifiedToml {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(key) = &self.unknown_key {
            return write!(f, "unknown key `{}`", escape_key(key));
        }
        write!(f, "{}", self.kind)?;
        if let (Some(line), Some(column)) = (self.line, self.column) {
            write!(f, " at line {line}, column {column}")?;
        }
        Ok(())
    }
}

/// Classify the message of a document-level toml error. `content` and `span`
/// supply line and column.
pub fn classify_document_message(
    message: &str,
    span: Option<Range<usize>>,
    content: Option<&str>,
) -> ClassifiedToml {
    classify_toml(message, line_column(content, span), DeOrigin::Document)
}

/// Classify the message of a semantic deserialize error. Unrecognised messages
/// become [`ParseKind::Other`] and line/column are absent.
pub fn classify_data_message(message: &str) -> ClassifiedToml {
    classify_toml(message, (None, None), DeOrigin::Data)
}

fn classify_toml(
    message: &str,
    (line, column): (Option<usize>, Option<usize>),
    origin: DeOrigin,
) -> ClassifiedToml {
    if let Some(key) = unknown_field_key(message) {
        return ClassifiedToml {
            unknown_key: Some(capped_name(&key)),
            line,
            column,
            kind: ParseKind::Other,
        };
    }
    if message.trim_start().starts_with("unknown field") {
        return ClassifiedToml { unknown_key: None, line, column, kind: ParseKind::Other };
    }
    if serde_data_prefix(message) {
        return ClassifiedToml {
            unknown_key: None,
            line,
            column,
            kind: ParseKind::from_serde_message(message),
        };
    }
    if let Some(key) = dotted_key_name(message) {
        return ClassifiedToml {
            unknown_key: None,
            line,
            column,
            kind: ParseKind::Syntax(format!("dotted key `{}`", escape_key(key))),
        };
    }

    let kind = match origin {
        DeOrigin::Data => ParseKind::Other,
        DeOrigin::Document => ParseKind::Syntax(escape_controls(message)),
    };
    ClassifiedToml { unknown_key: None, line, column, kind }
}

fn dotted_key_name(message: &str) -> Option<&str> {
    let rest = message.trim_start().strip_prefix("dotted key `")?;
    let end = rest.find('`')?;
    let key = &rest[..end];
    if key.is_empty() {
        None
    } else {
        Some(key)
    }
}

fn classify_serde_message(message: &str) -> Option<ParseKind> {
    if message.starts_with("invalid type:") {
        return Some(match expected_tail(message, "invalid type:") {
            Some(expected) => ParseKind::InvalidType { expected },
            None => ParseKind::Other,
        });
    }
    if message.starts_with("invalid value:") {
        return Some(match expected_tail(message, "invalid value:") {
            Some(expected) => ParseKind::InvalidValue { expected },
            None => ParseKind::Other,
        });
    }
    if message.starts_with("unknown variant") {
        return Some(match expected_tail(message, "unknown variant") {
            Some(expected) => ParseKind::UnknownVariant { expected },
            None => ParseKind::Other,
        });
    }
    if message.starts_with("missing field") {
        return Some(match backtick_payload(message) {
            Some(name) => ParseKind::MissingField(name),
            None => ParseKind::Other,
        });
    }
    if message.starts_with("duplicate key") {
        let name = backtick_payload(message).unwrap_or_default();
        return Some(ParseKind::DuplicateKey(capped_name(&name)));
    }
    if message.starts_with("invalid length") {
        return Some(ParseKind::InvalidLength);
    }
    None
}

fn serde_data_prefix(message: &str) -> bool {
    let message = message.trim_start();
    message.starts_with("invalid type:")
        || message.starts_with("invalid value:")
        || message.starts_with("unknown variant")
        || message.starts_with("missing field")
        || message.starts_with("duplicate key")
        || message.starts_with("invalid length")
}

/// Text after the last `, expected ` marker. `None` when that tail is missing,
/// so the unexpected half (which holds the value) is never returned.
fn expected_tail(message: &str, prefix: &str) -> Option<String> {
    let rest = message.strip_prefix(prefix)?;
    let marker = ", expected ";
    let idx = rest.rfind(marker)?;
    let tail = rest[idx + marker.len()..].trim();
    if tail.is_empty() {
        None
    } else {
        Some(tail.to_string())
    }
}

fn backtick_payload(message: &str) -> Option<String> {
    let start = message.find('`')?;
    let rest = &message[start + '`'.len_utf8()..];
    let end = rest.find('`')?;
    Some(rest[..end].to_string())
}

/// Key of serde's `` unknown field `KEY`, expected … `` message.
///
/// The key can hold a backtick, so the end is found from the serde tail: the
/// last `` `, expected `` marker, or `` `, there are no fields``. The tail names
/// only fields of the schema. A message without one of these tails gives no
/// key, so the caller drops it as [`ParseKind::Other`].
fn unknown_field_key(message: &str) -> Option<String> {
    let rest = message.trim_start().strip_prefix("unknown field `")?;
    let end = rest
        .strip_suffix("`, there are no fields")
        .map(str::len)
        .or_else(|| rest.rfind("`, expected "))?;
    Some(rest[..end].to_string())
}

fn line_column(
    content: Option<&str>,
    span: Option<Range<usize>>,
) -> (Option<usize>, Option<usize>) {
    let (Some(content), Some(span)) = (content, span) else {
        return (None, None);
    };
    let (line, column) = offset_to_line_column(content, span.start);
    (Some(line), Some(column))
}

fn offset_to_line_column(content: &str, offset: usize) -> (usize, usize) {
    let mut line = 1usize;
    let mut column = 1usize;
    for (idx, ch) in content.char_indices() {
        if idx >= offset {
            break;
        }
        if ch == '\n' {
            line += 1;
            column = 1;
        } else {
            column += 1;
        }
    }
    (line, column)
}

/// Escape controls so a document `Syntax` message cannot split a log line, and
/// cap the escaped form at 256 characters.
///
/// The sentence after the controls is the diagnostic, so the cap is larger
/// than the cap of [`escape_key`].
pub fn escape_controls(text: &str) -> String {
    escape_capped(text, MESSAGE_DISPLAY_MAX_CHARS)
}

/// Escape controls in a key name and cap the escaped form at 64 characters.
pub fn escape_key(key: &str) -> String {
    escape_capped(key, KEY_DISPLAY_MAX_CHARS)
}

/// Escape each character that [`needs_escape`] names. An escape is never cut:
/// the text stops before the first piece that does not fit in `max_chars`.
fn escape_capped(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    for ch in text.chars() {
        let piece = match ch {
            '\n' => "\\n".to_string(),
            '\r' => "\\r".to_string(),
            '\t' => "\\t".to_string(),
            c if needs_escape(c) => format!("\\u{{{:x}}}", u32::from(c)),
            c => c.to_string(),
        };
        let len = piece.chars().count();
        if count + len > max_chars {
            break;
        }
        count += len;
        out.push_str(&piece);
    }
    out
}

/// C0 and C1 controls and DEL, the line and paragraph separators, and the bidi
/// controls. Each one can end a log line, start a terminal escape, or reorder
/// the text that an operator sees.
fn needs_escape(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{2028}' | '\u{2029}'
                | '\u{61c}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// The first `KEY_DISPLAY_MAX_CHARS` characters of a name from a message.
/// Display shows no more than that, so Debug does not hold more either.
fn capped_name(name: &str) -> String {
    name.chars().take(KEY_DISPLAY_MAX_CHARS).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `unknown field` with no backtick payload is [`ParseKind::Other`], not the raw message.
    #[test]
    fn unknown_field_without_a_key_drops_the_message() {
        let classified = classify_document_message(
            "unknown field without a backtick SECRET",
            Some(8..9),
            Some("value = 1"),
        );
        assert_eq!(classified.unknown_key, None);
        assert_eq!(classified.kind, ParseKind::Other);
        assert_eq!(classified.to_string(), format!("{UNRECOGNIZED_PARSE} at line 1, column 9"));
        assert!(!format!("{classified:?}").contains("SECRET"), "{classified:?}");
    }

    /// A document message that is not a serde shape is syntax text with controls escaped.
    /// A data message of that kind is dropped.
    #[test]
    fn other_messages_are_escaped_in_a_document_and_dropped_in_data() {
        let message = "broken header\nSECRET";
        let document = classify_document_message(message, None, None);
        assert_eq!(document.kind, ParseKind::Syntax("broken header\\nSECRET".into()));
        assert_eq!(document.to_string(), "broken header\\nSECRET");
        assert_eq!(classify_data_message(message).to_string(), UNRECOGNIZED_PARSE);
    }

    /// C1 controls (U+009B CSI, U+0085 NEL), the line and paragraph separators,
    /// and the bidi controls are escaped like the C0 controls.
    #[test]
    fn c1_separator_and_bidi_characters_are_escaped() {
        for ch in [
            '\u{9b}', '\u{85}', '\u{2028}', '\u{2029}', '\u{61c}', '\u{200e}', '\u{200f}',
            '\u{202a}', '\u{202e}', '\u{2066}', '\u{2069}',
        ] {
            let escaped = format!("a\\u{{{:x}}}b", u32::from(ch));
            let text = format!("a{ch}b");
            assert_eq!(escape_key(&text), escaped, "{:x}", u32::from(ch));
            assert_eq!(escape_controls(&text), escaped, "{:x}", u32::from(ch));
        }
        assert_eq!(escape_key("a\u{202d}\u{2067}b"), "a\\u{202d}\\u{2067}b");
        assert_eq!(escape_key("añ€b"), "añ€b");
    }

    /// The stored key, the stored duplicate key, and the syntax text are capped,
    /// so Debug is bounded too.
    #[test]
    fn stored_names_and_syntax_text_are_capped() {
        let long = "k".repeat(500);
        let unknown = classify_data_message(&format!("unknown field `{long}`, expected `b`"));
        assert_eq!(unknown.unknown_key.as_deref(), Some("k".repeat(64).as_str()));
        assert!(format!("{unknown:?}").len() < 200, "{unknown:?}");

        let duplicate = classify_data_message(&format!("duplicate key `{long}` in table"));
        assert_eq!(duplicate.kind, ParseKind::DuplicateKey("k".repeat(64)));

        let syntax = classify_document_message(&format!("broken {long}"), None, None);
        let ParseKind::Syntax(text) = &syntax.kind else { panic!("{syntax:?}") };
        assert_eq!(text.chars().count(), 256, "{text}");
        assert!(format!("{syntax:?}").len() < 400, "{syntax:?}");

        let escaped = escape_controls(&"\n".repeat(300));
        assert_eq!(escaped, "\\n".repeat(128));
    }

    #[test]
    fn serde_messages_lose_the_value_and_keep_the_expected_text() {
        for (message, expected) in [
            (
                "invalid type: string \"SECRET\", expected a boolean",
                "invalid type: expected a boolean",
            ),
            (
                "invalid type: string \"SECRET, expected x\", expected u64",
                "invalid type: expected u64",
            ),
            ("invalid value: integer `73567`, expected u8", "invalid value: expected u8"),
            ("unknown variant `SECRET`, expected `basic`", "unknown variant: expected `basic`"),
            ("invalid type: SECRET", UNRECOGNIZED_PARSE),
            ("invalid length 73567, expected SECRET", "invalid length"),
            ("missing field `url`", "missing field `url`"),
            ("duplicate key `url` in document root", "duplicate key `url`"),
        ] {
            assert_eq!(classify_data_message(message).to_string(), expected, "{message}");
            let document = classify_document_message(message, None, None).to_string();
            assert_eq!(document, expected, "{message}");
        }
    }

    /// An unknown key is escaped, and cut after 64 characters.
    #[test]
    fn unknown_key_is_escaped_and_cut() {
        let classified = classify_document_message(
            &format!("unknown field `a\n{}`, expected `b`", "k".repeat(100)),
            Some(3..4),
            Some("x\n\ny = 1"),
        );
        assert_eq!((classified.line, classified.column), (Some(3), Some(1)));
        assert_eq!(classified.to_string(), format!("unknown key `a\\n{}`", "k".repeat(61)));

        let classified = classify_data_message("unknown field `\r\tk`, expected `b`");
        assert_eq!(classified.to_string(), "unknown key `\\r\\tk`");
    }

    /// An `unknown field` message without a serde tail is fixed text. No key is taken from it.
    #[test]
    fn unknown_field_without_a_serde_tail_is_other() {
        for message in [
            "unknown field `a`b`",
            "unknown field `foo` for value `https://alice:SECRET@host`",
            "unknown field `foo`, expectedSECRET`",
        ] {
            for classified in
                [classify_data_message(message), classify_document_message(message, None, None)]
            {
                assert_eq!(classified.unknown_key, None, "{message}");
                assert_eq!(classified.kind, ParseKind::Other, "{message}");
                assert!(!classified.to_string().contains("SECRET"), "{message}");
            }
        }
    }

    /// A backtick in the key does not end it. The serde tail after the key is dropped.
    #[test]
    fn unknown_key_keeps_a_backtick_in_the_name() {
        for (message, key) in [
            ("unknown field `a`b`, expected `x`", "a`b"),
            ("unknown field `a`, expected `b``, expected one of `x`, `y`", "a`, expected `b`"),
            ("unknown field `a`b`, there are no fields", "a`b"),
            ("unknown field `a`, expected `b`, there are no fields", "a`, expected `b"),
        ] {
            assert_eq!(
                classify_data_message(message).unknown_key.as_deref(),
                Some(key),
                "{message}"
            );
        }
    }
}
