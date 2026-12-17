//! The canonicalization stages: individually testable, bounded transforms that turn one view
//! of a string into others.
//!
//! A *view* is a string together with its provenance: the ordered list of stages that produced
//! it from the original JSON string (or raw line). The original text is never modified; every
//! stage creates a new view, and a finding names the full chain, e.g.
//! `json-string>url-decode>base64`.
//!
//! Every stage has
//! * a maximum input size: larger inputs are not transformed and the inspection is marked
//!   incomplete ([`StageError::InputTooLarge`]);
//! * a maximum output size: a stage that would produce more fails explicitly
//!   ([`StageError::OutputTooLarge`]) instead of truncating;
//! * no recursion of its own: chaining is done by the detector's breadth-first search, whose
//!   depth, number of views and total bytes are capped by [`super::Limits`].

use std::fmt;

use super::transforms;
use crate::events::Confidence;

/// One canonicalization stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// `%XX` percent-decoding.
    UrlDecode,
    /// Backslash escapes (`\uXXXX`, `\xNN`, `\n`...) and HTML character references.
    EscapeDecode,
    /// Standard and URL-safe base64, with or without padding, at any alignment.
    Base64,
    /// NFKC, Unicode tag characters to ASCII, invisible formatting characters removed.
    UnicodeNormalize,
    /// All Unicode whitespace removed.
    WhitespaceStrip,
}

impl Stage {
    /// Every stage, in the order the detector applies them to a view.
    pub const ALL: [Stage; 5] = [
        Stage::UrlDecode,
        Stage::EscapeDecode,
        Stage::Base64,
        Stage::UnicodeNormalize,
        Stage::WhitespaceStrip,
    ];

    /// The name used in detection chains.
    pub fn name(self) -> &'static str {
        match self {
            Stage::UrlDecode => "url-decode",
            Stage::EscapeDecode => "escape-decode",
            Stage::Base64 => "base64",
            Stage::UnicodeNormalize => "unicode-normalize",
            Stage::WhitespaceStrip => "whitespace-strip",
        }
    }

    /// Lossless stages keep high confidence; stages that discard information lower it.
    pub fn confidence(self) -> Confidence {
        match self {
            Stage::UrlDecode | Stage::EscapeDecode | Stage::Base64 => Confidence::High,
            Stage::UnicodeNormalize | Stage::WhitespaceStrip => Confidence::Medium,
        }
    }
}

impl fmt::Display for Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Size limits shared by every stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StageLimits {
    /// Views longer than this are not transformed.
    pub max_input_bytes: usize,
    /// No stage may produce a view longer than this.
    pub max_output_bytes: usize,
    /// Base64 runs shorter than this are not decoded.
    pub min_base64_len: usize,
    /// Decoded base64 without a run of this many printable characters is discarded: no
    /// supported chain can turn it into a canary, which is this long.
    pub min_text_run: usize,
}

/// Why a stage did not produce its output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageError {
    /// The input view exceeded `max_input_bytes`.
    InputTooLarge(Stage),
    /// The output would have exceeded `max_output_bytes`.
    OutputTooLarge(Stage),
}

impl fmt::Display for StageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StageError::InputTooLarge(s) => write!(f, "{s}: input too large to transform"),
            StageError::OutputTooLarge(s) => write!(f, "{s}: output would exceed the limit"),
        }
    }
}

impl Stage {
    /// Applies the stage to `text`, returning the new views (none if it does not apply).
    ///
    /// `max_outputs` caps how many views a single application may produce (only base64 can
    /// produce more than one).
    pub fn apply(
        self,
        text: &str,
        limits: &StageLimits,
        max_outputs: usize,
    ) -> Result<Vec<String>, StageError> {
        if text.len() > limits.max_input_bytes {
            return Err(StageError::InputTooLarge(self));
        }
        let out: Vec<String> = match self {
            Stage::UrlDecode => transforms::url_decode(text).into_iter().collect(),
            Stage::EscapeDecode => transforms::escape_decode(text).into_iter().collect(),
            Stage::Base64 => transforms::base64_candidates(
                text,
                limits.min_base64_len,
                limits.min_text_run,
                max_outputs,
            ),
            Stage::UnicodeNormalize => transforms::unicode_normalize(text, limits.max_output_bytes)
                .map_err(|_| StageError::OutputTooLarge(self))?
                .into_iter()
                .collect(),
            Stage::WhitespaceStrip => transforms::strip_whitespace(text)
                .filter(|t| t.len() >= limits.min_text_run)
                .into_iter()
                .collect(),
        };
        if out.iter().any(|o| o.len() > limits.max_output_bytes) {
            return Err(StageError::OutputTooLarge(self));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> StageLimits {
        StageLimits {
            max_input_bytes: 1024,
            max_output_bytes: 1024,
            min_base64_len: 8,
            min_text_run: 4,
        }
    }

    #[test]
    fn each_stage_transforms_independently() {
        let l = limits();
        assert_eq!(
            Stage::UrlDecode.apply("a%41", &l, 1),
            Ok(vec!["aA".to_string()])
        );
        assert_eq!(
            Stage::EscapeDecode.apply(r"\u0041bc", &l, 1),
            Ok(vec!["Abc".to_string()])
        );
        let decoded = Stage::Base64
            .apply("aGVsbG8gd29ybGQ=", &l, 4)
            .expect("base64");
        assert!(decoded.contains(&"hello world".to_string()), "{decoded:?}");
        assert_eq!(
            Stage::UnicodeNormalize.apply("ＡＢ", &l, 1),
            Ok(vec!["AB".to_string()])
        );
        assert_eq!(
            Stage::WhitespaceStrip.apply("a b c d", &l, 1),
            Ok(vec!["abcd".to_string()])
        );
    }

    #[test]
    fn stages_that_do_not_apply_produce_nothing() {
        let l = limits();
        for stage in Stage::ALL {
            assert_eq!(stage.apply("", &l, 4), Ok(vec![]), "{stage}");
        }
        assert_eq!(Stage::UrlDecode.apply("plain", &l, 1), Ok(vec![]));
        assert_eq!(
            Stage::WhitespaceStrip.apply("a b", &l, 1),
            Ok(vec![]),
            "below min_text_run"
        );
    }

    #[test]
    fn limits_fail_explicitly() {
        let l = StageLimits {
            max_input_bytes: 8,
            max_output_bytes: 8,
            ..limits()
        };
        assert_eq!(
            Stage::UrlDecode.apply("%41%41%41%41", &l, 1),
            Err(StageError::InputTooLarge(Stage::UrlDecode))
        );
        assert_eq!(
            Stage::UnicodeNormalize.apply("\u{FDFA}", &l, 1),
            Err(StageError::OutputTooLarge(Stage::UnicodeNormalize))
        );
    }

    #[test]
    fn confidence_reflects_information_loss() {
        assert_eq!(Stage::Base64.confidence(), Confidence::High);
        assert_eq!(Stage::WhitespaceStrip.confidence(), Confidence::Medium);
    }
}
