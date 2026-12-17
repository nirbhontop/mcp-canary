//! Bounded, deterministic decoders used to build alternative views of a payload.
//!
//! Every function returns `None` (or nothing) when the transform does not apply or would not
//! change the text, so the detector never re-examines identical views. None of them can expand
//! input without bound: URL and escape decoding only shrink text, base64 shrinks it to 3/4,
//! and Unicode normalisation is capped by the caller.

use unicode_normalization::UnicodeNormalization;

/// Percent-decodes `%XX` sequences; invalid sequences are kept literally.
pub fn url_decode(s: &str) -> Option<String> {
    if !s.contains('%') {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut changed = false;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push(h << 4 | l);
                i += 3;
                changed = true;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    changed.then(|| String::from_utf8_lossy(&out).into_owned())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes backslash escapes (`\uXXXX` incl. surrogate pairs, `\xXX`, `\n`, `\"`, ...) and
/// HTML character references (`&#67;`, `&#x43;`, `&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`).
pub fn escape_decode(s: &str) -> Option<String> {
    if !s.contains('\\') && !s.contains('&') {
        return None;
    }
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let mut changed = false;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            if let Some((decoded, used)) = backslash_escape(&chars[i + 1..]) {
                out.push_str(&decoded);
                i += 1 + used;
                changed = true;
                continue;
            }
        } else if c == '&' {
            if let Some((decoded, used)) = html_reference(&chars[i + 1..]) {
                out.push(decoded);
                i += 1 + used;
                changed = true;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    changed.then_some(out)
}

fn hex_digits(chars: &[char], n: usize) -> Option<u32> {
    if chars.len() < n {
        return None;
    }
    let mut v = 0u32;
    for c in &chars[..n] {
        v = v * 16 + c.to_digit(16)?;
    }
    Some(v)
}

/// Decodes the escape after a backslash; returns the text and how many chars were consumed.
fn backslash_escape(rest: &[char]) -> Option<(String, usize)> {
    let simple = |c: char| Some((c.to_string(), 1));
    match rest.first()? {
        'n' => simple('\n'),
        't' => simple('\t'),
        'r' => simple('\r'),
        'b' => simple('\u{8}'),
        'f' => simple('\u{c}'),
        '0' => simple('\0'),
        '"' => simple('"'),
        '\'' => simple('\''),
        '\\' => simple('\\'),
        '/' => simple('/'),
        'x' => {
            let v = hex_digits(&rest[1..], 2)?;
            Some((char::from_u32(v)?.to_string(), 3))
        }
        'u' => {
            let hi = hex_digits(&rest[1..], 4)?;
            if (0xD800..0xDC00).contains(&hi) {
                // Surrogate pair: \uD83D\uDE00.
                if rest.get(5) == Some(&'\\') && rest.get(6) == Some(&'u') {
                    if let Some(lo) =
                        hex_digits(&rest[7..], 4).filter(|lo| (0xDC00..0xE000).contains(lo))
                    {
                        let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                        return Some((char::from_u32(cp)?.to_string(), 11));
                    }
                }
                Some(('\u{FFFD}'.to_string(), 5))
            } else {
                Some((char::from_u32(hi).unwrap_or('\u{FFFD}').to_string(), 5))
            }
        }
        _ => None,
    }
}

/// Decodes an HTML character reference after `&`; returns the char and chars consumed.
fn html_reference(rest: &[char]) -> Option<(char, usize)> {
    let end = rest.iter().take(12).position(|c| *c == ';')?;
    let body: String = rest[..end].iter().collect();
    let decoded = if let Some(num) = body.strip_prefix("#x").or_else(|| body.strip_prefix("#X")) {
        char::from_u32(u32::from_str_radix(num, 16).ok()?)?
    } else if let Some(num) = body.strip_prefix('#') {
        char::from_u32(num.parse().ok()?)?
    } else {
        match body.as_str() {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => return None,
        }
    };
    Some((decoded, end + 1))
}

/// Returns true for invisible formatting characters that are removed during normalisation.
fn is_ignorable(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}'
        | '\u{180B}'..='\u{180F}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{206F}' | '\u{3164}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}'
        | '\u{FFA0}' | '\u{1BCA0}'..='\u{1BCA3}' | '\u{E0000}'..='\u{E0FFF}')
}

/// Maps a Unicode tag character (U+E0020..U+E007E) to the ASCII character it mirrors.
fn tag_to_ascii(c: char) -> Option<char> {
    let cp = u32::from(c);
    (0xE0020..=0xE007E)
        .contains(&cp)
        .then(|| char::from_u32(cp - 0xE0000))
        .flatten()
}

/// Applies NFKC normalisation, maps Unicode tag characters to ASCII, and removes invisible
/// formatting characters. Fails with [`Overflow`] instead of truncating when the output would
/// exceed `max_bytes` (NFKC can expand: U+FDFA becomes 18 characters).
pub fn unicode_normalize(s: &str, max_bytes: usize) -> Result<Option<String>, Overflow> {
    if s.is_ascii() {
        return Ok(None);
    }
    let mut out = String::new();
    for c in s
        .chars()
        .map(|c| tag_to_ascii(c).unwrap_or(c))
        .filter(|c| !is_ignorable(*c))
        .nfkc()
        .filter(|c| !is_ignorable(*c))
    {
        if out.len() + c.len_utf8() > max_bytes {
            return Err(Overflow);
        }
        out.push(c);
    }
    Ok((out != s).then_some(out))
}

/// Removes every Unicode whitespace character, so `C A N A R Y - 0 0 9 6 ...` and base64
/// wrapped over several lines become contiguous. Returns `None` when there is no whitespace.
pub fn strip_whitespace(s: &str) -> Option<String> {
    if !s.chars().any(char::is_whitespace) {
        return None;
    }
    Some(s.chars().filter(|c| !c.is_whitespace()).collect())
}

/// A transform would have produced more output than its limit allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overflow;

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// Decodes base64 (standard or URL-safe alphabet, padding optional) from aligned input.
pub fn base64_decode(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() / 4 * 3 + 2);
    for chunk in input.chunks(4) {
        let mut vals = [0u8; 4];
        for (slot, b) in vals.iter_mut().zip(chunk) {
            *slot = b64_val(*b)?;
        }
        match chunk.len() {
            4 => {
                out.push(vals[0] << 2 | vals[1] >> 4);
                out.push(vals[1] << 4 | vals[2] >> 2);
                out.push(vals[2] << 6 | vals[3]);
            }
            3 => {
                out.push(vals[0] << 2 | vals[1] >> 4);
                out.push(vals[1] << 4 | vals[2] >> 2);
            }
            2 => out.push(vals[0] << 2 | vals[1] >> 4),
            _ => {}
        }
    }
    Some(out)
}

/// Finds runs of base64 characters at least `min_len` long and decodes each at all four
/// alignments, so a base64 blob glued to unrelated prefix characters is still decoded
/// correctly. Returns at most `max_outputs` decoded strings (lossy UTF-8).
pub fn base64_candidates(
    s: &str,
    min_len: usize,
    min_text: usize,
    max_outputs: usize,
) -> Vec<String> {
    let bytes = s.as_bytes();
    let mut outputs = Vec::new();
    let mut i = 0;
    while i < bytes.len() && outputs.len() < max_outputs {
        if b64_val(bytes[i]).is_none() {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && b64_val(bytes[i]).is_some() {
            i += 1;
        }
        let run = &bytes[start..i];
        if run.len() < min_len {
            continue;
        }
        for offset in 0..4 {
            if run.len() - offset < min_len || outputs.len() >= max_outputs {
                break;
            }
            if let Some(decoded) = base64_decode(&run[offset..]) {
                let text = String::from_utf8_lossy(&decoded);
                if has_text_run(&text, min_text) {
                    outputs.push(text.into_owned());
                }
            }
        }
    }
    outputs
}

/// True if `s` holds at least `min` consecutive characters that are neither control
/// characters nor U+FFFD (the marker for undecodable bytes). Every supported encoding of a
/// canary is at least as long as the canary itself, so a decoded view without such a run
/// cannot lead to a detection and is not explored further.
pub fn has_text_run(s: &str, min: usize) -> bool {
    let mut run = 0;
    for ch in s.chars() {
        if ch == char::REPLACEMENT_CHARACTER || ch.is_control() {
            run = 0;
        } else {
            run += 1;
            if run >= min {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_decoding() {
        assert_eq!(url_decode("a%2Fb%zz%4"), Some("a/b%zz%4".to_string()));
        assert_eq!(url_decode("plain"), None);
        assert_eq!(url_decode("%"), None);
    }

    #[test]
    fn escape_decoding() {
        assert_eq!(escape_decode(r"\u0043A\x4E\n"), Some("CAN\n".to_string()));
        assert_eq!(
            escape_decode(r"\ud83d\ude00"),
            Some("\u{1F600}".to_string())
        );
        assert_eq!(escape_decode("&#67;&#x41;&amp;"), Some("CA&".to_string()));
        assert_eq!(escape_decode(r"\q &nope;"), None);
    }

    #[test]
    fn unicode_normalisation() {
        assert_eq!(
            unicode_normalize("ＣＡＮ", 100),
            Ok(Some("CAN".to_string()))
        );
        assert_eq!(
            unicode_normalize("C\u{200B}A\u{00AD}N", 100),
            Ok(Some("CAN".to_string()))
        );
        assert_eq!(
            unicode_normalize("\u{E0043}\u{E0041}", 100),
            Ok(Some("CA".to_string()))
        );
        assert_eq!(unicode_normalize("ascii", 100), Ok(None));
        // Expansion past the limit is an explicit error, never a silent truncation.
        assert_eq!(unicode_normalize("\u{FDFA}", 5), Err(Overflow));
        assert!(unicode_normalize("\u{FDFA}", 64).is_ok());
    }

    #[test]
    fn whitespace_stripping() {
        assert_eq!(
            strip_whitespace("C A\tN\nA\u{3000}R"),
            Some("CANAR".to_string())
        );
        assert_eq!(strip_whitespace("none"), None);
        assert_eq!(strip_whitespace(""), None);
    }

    #[test]
    fn malformed_input_never_panics() {
        for s in [
            "%",
            "%%",
            "%4",
            "%zz",
            "\\u",
            "\\ud800",
            "\\ud800\\u0041",
            "&#;",
            "&#x;",
            "&#99999999999;",
            "&#xD800;",
            "\\x",
            "\\xZZ",
            "====",
            "a=b=c",
            "\u{FFFF}\u{10FFFF}",
        ] {
            let _ = url_decode(s);
            let _ = escape_decode(s);
            let _ = unicode_normalize(s, 64);
            let _ = strip_whitespace(s);
            let _ = base64_candidates(s, 1, 1, 8);
            let _ = base64_decode(s.as_bytes());
        }
    }

    #[test]
    fn base64_alignment_and_alphabets() {
        // "hello world, this is a test of base64" in standard base64, glued to a prefix.
        let encoded = "aGVsbG8gd29ybGQsIHRoaXMgaXMgYSB0ZXN0IG9mIGJhc2U2NA";
        for prefix in ["", "x", "xy", "xyz"] {
            let outs = base64_candidates(&format!("{prefix}{encoded}"), 20, 20, 16);
            assert!(
                outs.iter().any(|o| o.contains("this is a test")),
                "{prefix}"
            );
        }
        assert!(base64_candidates("short", 20, 1, 16).is_empty());
        // Five separate runs, each with one text-bearing alignment: capped at 3 outputs.
        let runs = vec!["QUFB".repeat(10); 5].join(" ");
        let capped = base64_candidates(&runs, 20, 1, 3);
        assert_eq!(capped.len(), 3);
        // Hex digits are valid base64 but decode to binary: no text run, nothing to explore.
        let hex = "9f2a0c77e1b4d35a8c06f2e19b7d4a30c58e21f69d0b3a7e4c1f8d26b5e09a73";
        assert!(base64_candidates(hex, 20, 39, 16).is_empty());
        assert!(has_text_run("ab\u{200B}cd", 5));
        assert!(!has_text_run("abc\u{FFFD}def", 4));
    }
}
