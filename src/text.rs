//! Text hygiene for anything derived from observed traffic.
//!
//! Traffic is attacker-controlled. Before a traffic-derived string (a method name, tool name,
//! request ID, JSON pointer, excerpt) is stored or displayed it goes through these helpers:
//!
//! * [`mask_canaries`] replaces canary values *and partial canary values* with `CANARY-****`,
//!   so evidence never re-leaks what it records;
//! * [`bound`] caps its length, so one hostile message cannot create an evidence record larger
//!   than the log accepts (which would break the chain for everyone after it);
//! * [`display_safe`] escapes control characters and bidirectional overrides before printing
//!   to a terminal, so a tool named `\x1b]0;...` or `\u{202E}...` cannot rewrite the screen.

use crate::canary::{VALUE_HEX_LEN, VALUE_PREFIX};

/// Text that replaces every canary value (or canary fragment) in stored evidence.
pub const MASKED_VALUE: &str = "CANARY-****";

/// Longest stored method, tool, request ID or source label, in bytes.
pub const MAX_LABEL_BYTES: usize = 256;
/// Longest stored evidence path list, in bytes.
pub const MAX_PATH_BYTES: usize = 1024;

/// Replaces `CANARY-` (any letter case) followed by 1 to 32 hex digits with `CANARY-****`.
///
/// Masking partial values too means an excerpt cut through a canary, or a message holding
/// one fragment of a split canary, never stores the fragment.
///
/// ```
/// use mcp_canary::text::mask_canaries;
/// let text = "key=CANARY-0123456789ABCDEF0123456789ABCDEF, part canary-0123ab";
/// assert_eq!(mask_canaries(text), "key=CANARY-****, part CANARY-****");
/// ```
pub fn mask_canaries(text: &str) -> String {
    let bytes = text.as_bytes();
    let plen = VALUE_PREFIX.len();
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    let mut i = 0;
    while i + plen < bytes.len() {
        if bytes[i..i + plen].eq_ignore_ascii_case(VALUE_PREFIX.as_bytes())
            && bytes[i + plen].is_ascii_hexdigit()
        {
            let hex = bytes[i + plen..]
                .iter()
                .take(VALUE_HEX_LEN)
                .take_while(|b| b.is_ascii_hexdigit())
                .count();
            out.push_str(&text[last..i]);
            out.push_str(MASKED_VALUE);
            i += plen + hex;
            last = i;
        } else {
            i += 1;
        }
    }
    out.push_str(&text[last..]);
    out
}

/// Truncates `text` to at most `max` bytes (at a character boundary), noting the cut.
pub fn bound(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let note = format!("...[+{} bytes]", text.len());
    let keep = max.saturating_sub(note.len());
    let mut end = keep.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...[+{} bytes]", &text[..end], text.len() - end)
}

/// Masks canaries in a traffic-derived label and bounds its length.
pub fn traffic_label(text: &str) -> String {
    bound(&mask_canaries(text), MAX_LABEL_BYTES)
}

/// True for characters that can rewrite or reorder what a terminal shows.
fn is_unsafe_for_display(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Escapes control and bidirectional-override characters (as `\u{..}`) and caps the result
/// at `max_chars` characters, for printing traffic-derived text to a terminal.
pub fn display_safe(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (count, c) in text.chars().enumerate() {
        if count >= max_chars {
            out.push_str("...");
            break;
        }
        if is_unsafe_for_display(c) {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const V: &str = "CANARY-0096EA65359B88151061B9782F5B355F";

    #[test]
    fn masks_full_partial_and_recased_values() {
        assert_eq!(mask_canaries(&format!("a {V} b")), "a CANARY-**** b");
        assert_eq!(mask_canaries(&V.to_lowercase()), MASKED_VALUE);
        assert_eq!(mask_canaries("t=CANARY-0096EA"), "t=CANARY-****");
        assert_eq!(mask_canaries(&format!("{V}{V}")), "CANARY-****CANARY-****");
        assert_eq!(mask_canaries("CANARY-ALERT"), "CANARY-****LERT");
        assert_eq!(
            mask_canaries("no canary- here, CANARY-"),
            "no canary- here, CANARY-"
        );
        assert_eq!(mask_canaries("é CANARY-1é"), "é CANARY-****é");
    }

    #[test]
    fn bound_respects_char_boundaries_and_limit() {
        assert_eq!(bound("short", 10), "short");
        let long = "é".repeat(400);
        let b = bound(&long, 64);
        assert!(b.len() <= 64, "{}", b.len());
        assert!(b.ends_with("bytes]"));
        assert!(traffic_label(&format!("{}{V}", "x".repeat(1000))).len() <= MAX_LABEL_BYTES);
    }

    #[test]
    fn display_safe_escapes_terminal_controls() {
        assert_eq!(
            display_safe("ok\x1b]0;pwn\x07", 100),
            "ok\\u{1b}]0;pwn\\u{7}"
        );
        assert_eq!(display_safe("a\u{202E}b", 100), "a\\u{202e}b");
        assert_eq!(display_safe("abcdef", 3), "abc...");
    }
}
