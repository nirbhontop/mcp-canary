//! The layered, deterministic canary detection engine.
//!
//! For one message the detector builds *views* of the payload and searches each for every
//! canary value with plain substring matching:
//!
//! 1. `exact`: the raw message bytes.
//! 2. `json-string`: every JSON string value and object key after JSON unescaping, so
//!    `\u0043ANARY-…` is found. Findings carry the JSON pointer of the string.
//! 3. Decoded views, breadth-first, up to `max_depth` decodings deep:
//!    `url-decode`, `escape-decode` (backslash escapes and HTML character references),
//!    `base64` (standard and URL-safe, any alignment) and `unicode-normalize`
//!    (NFKC, Unicode tag characters mapped to ASCII, invisible formatting removed).
//! 4. `fragment-join`: all JSON string values of the message concatenated in order (arrays in
//!    order, object members by key), so a canary split across adjacent fields or content
//!    blocks *within one message* is found; decoded views of the join are searched too.
//! 5. Optional `case-fold`: ASCII case-insensitive matching on every view.
//!
//! Each canary yields at most one finding per message: the first (simplest) view that
//! contains it. Work per message is capped by [`Limits`]; when a cap is hit the inspection
//! is reported as incomplete instead of silently passing.
//!
//! The engine does not detect paraphrases, semantic rewrites, encryption, compression,
//! hashing, or encodings it does not implement (hex, base32, ROT13, reversed text, ...).

pub mod stream;
pub mod transforms;

use std::collections::VecDeque;
use std::fmt;

use serde_json::Value;

use crate::canary::{VALUE_HEX_LEN, VALUE_PREFIX};
use crate::events::Confidence;
use crate::jsonrpc::{classify, MessageInfo, MessageKind};
use crate::manifest::CanaryEntry;

/// Maximum length of an excerpt, in characters.
pub const MAX_EXCERPT_CHARS: usize = 80;
/// Text that replaces every canary value in excerpts.
pub const MASKED_VALUE: &str = "CANARY-****";
const ELLIPSIS: &str = "...";

/// Hard limits on the work done for one message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Messages longer than this get exact matching only (no JSON parsing or decoding).
    pub max_inspect_bytes: usize,
    /// Maximum number of views examined per message.
    pub max_views: usize,
    /// Maximum total bytes searched across all views of one message.
    pub max_work_bytes: usize,
    /// Maximum number of chained decodings (e.g. base64 inside URL encoding is depth 2).
    pub max_depth: usize,
    /// Maximum number of base64 decodings per message.
    pub max_base64_outputs: usize,
    /// Minimum base64 run length considered (52 characters encode one 39-byte canary).
    pub min_base64_len: usize,
    /// Maximum size of the fragment-join view.
    pub max_join_bytes: usize,
    /// Maximum number of JSON strings collected from one message.
    pub max_leaves: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_inspect_bytes: 4 * 1024 * 1024,
            max_views: 4096,
            max_work_bytes: 64 * 1024 * 1024,
            max_depth: 3,
            max_base64_outputs: 256,
            min_base64_len: 52,
            max_join_bytes: 1024 * 1024,
            max_leaves: 100_000,
        }
    }
}

/// Detector configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DetectOptions {
    /// Also match canaries regardless of ASCII letter case.
    pub case_insensitive: bool,
    /// Only search the raw bytes (layer 1); for baselines and benchmarks.
    pub exact_only: bool,
    /// Work limits.
    pub limits: Limits,
}

/// A canary found in one message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Index of the canary in the manifest.
    pub canary: usize,
    /// Detection method, e.g. `exact`, `json-string>base64`, `fragment-join`.
    pub detection: String,
    /// Confidence of the detection.
    pub confidence: Confidence,
    /// Occurrences of the canary in the view where it was found.
    pub occurrences: u64,
    /// JSON pointer(s) of the evidence, if the message was JSON.
    pub evidence_path: Option<String>,
    /// Masked excerpt of at most 80 characters from the matching view.
    pub excerpt: String,
}

/// Something that limited or complicated the inspection of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Note {
    /// The message is not valid JSON; it was searched as plain text.
    NotJson,
    /// The message is JSON but not a JSON-RPC 2.0 message.
    NotJsonRpc,
    /// The message is a JSON-RPC batch, which MCP 2025-06-18 does not allow.
    Batch,
    /// The message contained invalid UTF-8, replaced with U+FFFD before inspection.
    InvalidUtf8,
    /// The message exceeded `max_inspect_bytes`; only exact matching was applied.
    TooLarge(usize),
    /// A work limit was reached before every view was examined.
    BudgetExhausted,
    /// More than `max_leaves` JSON strings; the rest were not examined individually.
    LeafLimit,
}

impl Note {
    /// Returns true when the note means some layer did not run completely.
    pub fn is_incomplete(&self) -> bool {
        !matches!(self, Note::NotJsonRpc | Note::Batch)
    }
}

impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Note::NotJson => f.write_str("message is not valid JSON; searched as plain text only"),
            Note::NotJsonRpc => f.write_str("message is JSON but not a JSON-RPC 2.0 message"),
            Note::Batch => f.write_str("message is a JSON-RPC batch, which MCP does not allow"),
            Note::InvalidUtf8 => f.write_str("message contained invalid UTF-8 (replaced before inspection)"),
            Note::TooLarge(n) => write!(f, "message of {n} bytes exceeds the inspection limit; only exact matching was applied"),
            Note::BudgetExhausted => f.write_str("decoding budget exhausted; not every decoded view was examined"),
            Note::LeafLimit => f.write_str("too many JSON strings; not every string was examined individually"),
        }
    }
}

/// The result of inspecting one message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inspection {
    /// What could be learned about the message.
    pub info: MessageInfo,
    /// At most one finding per canary.
    pub findings: Vec<Finding>,
    /// Limits hit and parsing problems.
    pub notes: Vec<Note>,
}

/// Searches messages for a fixed set of canary values.
#[derive(Debug, Clone)]
pub struct Detector {
    values: Vec<String>,
    lower: Vec<String>,
    options: DetectOptions,
}

impl Detector {
    /// Creates a detector for the canaries of a manifest.
    pub fn new(entries: &[CanaryEntry], options: DetectOptions) -> Self {
        let values: Vec<String> = entries.iter().map(|e| e.value.clone()).collect();
        let lower = values.iter().map(|v| v.to_ascii_lowercase()).collect();
        Self {
            values,
            lower,
            options,
        }
    }

    /// Returns the canary values, in manifest order.
    pub fn values(&self) -> &[String] {
        &self.values
    }

    /// Returns the detector's options.
    pub fn options(&self) -> &DetectOptions {
        &self.options
    }

    /// Inspects a message given as bytes (invalid UTF-8 is replaced and noted).
    pub fn inspect_bytes(&self, bytes: &[u8]) -> Inspection {
        match std::str::from_utf8(bytes) {
            Ok(text) => self.inspect(text),
            Err(_) => {
                let text = String::from_utf8_lossy(bytes);
                let mut inspection = self.inspect(&text);
                inspection.notes.insert(0, Note::InvalidUtf8);
                inspection
            }
        }
    }

    /// Inspects one message.
    pub fn inspect(&self, line: &str) -> Inspection {
        let limits = &self.options.limits;
        let mut run = Run::new(self);
        let mut notes = Vec::new();

        // Layer 1: the raw bytes.
        for (i, value) in self.values.iter().enumerate() {
            if let Some(pos) = line.find(value.as_str()) {
                let occurrences = line.matches(value.as_str()).count() as u64;
                run.record(
                    i,
                    "exact".to_string(),
                    None,
                    occurrences,
                    line,
                    pos,
                    value.len(),
                );
            }
        }

        if line.len() > limits.max_inspect_bytes {
            notes.push(Note::TooLarge(line.len()));
            return run.finish(MessageInfo::unparsed(), notes);
        }

        // A leading byte-order mark (Windows PowerShell 5.1 adds one when piping) is not
        // part of the JSON text; the raw line, BOM included, is still searched above.
        let parsed: Option<Value> = serde_json::from_str(line.trim_start_matches('\u{FEFF}')).ok();
        let info = match &parsed {
            Some(value) => classify(value),
            None => {
                notes.push(Note::NotJson);
                MessageInfo::unparsed()
            }
        };
        match info.kind {
            MessageKind::NotJsonRpc => notes.push(Note::NotJsonRpc),
            MessageKind::Batch => notes.push(Note::Batch),
            _ => {}
        }

        let mut leaves = Vec::new();
        if let Some(value) = &parsed {
            if collect_leaves(value, &mut String::new(), &mut leaves, limits.max_leaves) {
                notes.push(Note::LeafLimit);
            }
        }
        run.attribute_paths(&leaves);

        if self.options.case_insensitive {
            run.check_view(line, &[], None);
        }
        if self.options.exact_only {
            return run.finish(info, notes);
        }

        // Layers 2 and 3: JSON strings and their decoded views, or the raw text if not JSON.
        if parsed.is_some() {
            for leaf in &leaves {
                if run.all_found() {
                    break;
                }
                run.explore(&leaf.text, &["json-string"], Some(&leaf.path));
            }
        } else {
            run.explore(line, &[], None);
        }

        // Layer 4: fragments re-assembled across the strings of this message only. Two kinds
        // of join: all string values in order, and strings that share a schema path (e.g.
        // every /result/content/*/text), which is how content blocks split text.
        if !run.all_found() {
            let pieces: Vec<&Leaf> = leaves.iter().filter(|l| !l.is_key).collect();
            let mut joins: Vec<Vec<&Leaf>> = Vec::new();
            if pieces.len() >= 2 {
                joins.push(pieces.clone());
            }
            let mut groups: Vec<(String, Vec<&Leaf>)> = Vec::new();
            for piece in &pieces {
                let schema = schema_path(&piece.path);
                match groups.iter_mut().find(|(s, _)| *s == schema) {
                    Some((_, members)) => members.push(piece),
                    None => groups.push((schema, vec![piece])),
                }
            }
            joins.extend(
                groups
                    .into_iter()
                    .map(|(_, members)| members)
                    .filter(|m| m.len() >= 2 && m.len() < pieces.len()),
            );
            for group in joins {
                if run.all_found() {
                    break;
                }
                let mut join = String::new();
                let mut spans = Vec::new();
                for piece in group {
                    if join.len() + piece.text.len() > limits.max_join_bytes {
                        run.exhausted = true;
                        break;
                    }
                    let start = join.len();
                    join.push_str(&piece.text);
                    spans.push((start, join.len(), piece.path.as_str()));
                }
                let before: Vec<bool> = run.best.iter().map(Option::is_some).collect();
                run.explore(&join, &["fragment-join"], None);
                run.attribute_fragments(&before, &join, &spans);
            }
        }

        if run.exhausted {
            notes.push(Note::BudgetExhausted);
        }
        run.finish(info, notes)
    }
}

/// Replaces array indices in a JSON pointer with `*`, so `/content/0/text` and
/// `/content/1/text` share the schema path `/content/*/text`.
fn schema_path(path: &str) -> String {
    path.split('/')
        .map(|seg| {
            if !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()) {
                "*"
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// One JSON string (value or object key) with its JSON pointer.
#[derive(Debug)]
struct Leaf {
    path: String,
    text: String,
    is_key: bool,
}

/// Collects strings depth-first; returns true if `max` was reached.
fn collect_leaves(value: &Value, path: &mut String, out: &mut Vec<Leaf>, max: usize) -> bool {
    if out.len() >= max {
        return true;
    }
    match value {
        Value::String(s) => out.push(Leaf {
            path: if path.is_empty() {
                "/".to_string()
            } else {
                path.clone()
            },
            text: s.clone(),
            is_key: false,
        }),
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                let len = path.len();
                path.push('/');
                path.push_str(&i.to_string());
                let full = collect_leaves(item, path, out, max);
                path.truncate(len);
                if full {
                    return true;
                }
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                let len = path.len();
                path.push('/');
                path.push_str(&key.replace('~', "~0").replace('/', "~1"));
                if out.len() >= max {
                    path.truncate(len);
                    return true;
                }
                out.push(Leaf {
                    path: format!("{path} (key)"),
                    text: key.clone(),
                    is_key: true,
                });
                let full = collect_leaves(item, path, out, max);
                path.truncate(len);
                if full {
                    return true;
                }
            }
        }
        _ => {}
    }
    out.len() >= max
}

/// State of one inspection.
struct Run<'d> {
    det: &'d Detector,
    best: Vec<Option<Finding>>,
    views: usize,
    work: usize,
    base64_outputs: usize,
    exhausted: bool,
}

impl<'d> Run<'d> {
    fn new(det: &'d Detector) -> Self {
        Self {
            det,
            best: vec![None; det.values.len()],
            views: 0,
            work: 0,
            base64_outputs: 0,
            exhausted: false,
        }
    }

    fn all_found(&self) -> bool {
        self.best.iter().all(Option::is_some)
    }

    #[allow(clippy::too_many_arguments)]
    fn record(
        &mut self,
        canary: usize,
        detection: String,
        path: Option<&str>,
        occurrences: u64,
        view: &str,
        pos: usize,
        len: usize,
    ) {
        if self.best[canary].is_some() {
            return;
        }
        let confidence = if ["unicode-normalize", "fragment-join", "case-fold"]
            .iter()
            .any(|step| detection.split('>').any(|d| d == *step))
        {
            Confidence::Medium
        } else {
            Confidence::High
        };
        self.best[canary] = Some(Finding {
            canary,
            detection,
            confidence,
            occurrences,
            evidence_path: path.map(str::to_owned),
            excerpt: excerpt_at(view, pos, len),
        });
    }

    /// Searches one view for every canary not found yet.
    fn check_view(&mut self, text: &str, chain: &[&'static str], path: Option<&str>) {
        let det = self.det;
        let mut lower: Option<String> = None;
        for i in 0..det.values.len() {
            if self.best[i].is_some() {
                continue;
            }
            let value = det.values[i].as_str();
            if let Some(pos) = text.find(value) {
                let occurrences = text.matches(value).count() as u64;
                self.record(
                    i,
                    chain_name(chain, None),
                    path,
                    occurrences,
                    text,
                    pos,
                    value.len(),
                );
            } else if det.options.case_insensitive {
                let l = lower.get_or_insert_with(|| text.to_ascii_lowercase());
                let needle = det.lower[i].as_str();
                if let Some(pos) = l.find(needle) {
                    let occurrences = l.matches(needle).count() as u64;
                    self.record(
                        i,
                        chain_name(chain, Some("case-fold")),
                        path,
                        occurrences,
                        text,
                        pos,
                        needle.len(),
                    );
                }
            }
        }
    }

    /// Examines `base` and, breadth-first, the views produced by decoding it.
    fn explore(&mut self, base: &str, base_chain: &[&'static str], path: Option<&str>) {
        let limits = &self.det.options.limits;
        let mut queue: VecDeque<(String, Vec<&'static str>)> = VecDeque::new();
        if !self.admit(base.len()) {
            return;
        }
        self.check_view(base, base_chain, path);
        self.enqueue_decodings(base, base_chain, &mut queue);
        while let Some((text, chain)) = queue.pop_front() {
            if self.all_found() {
                return;
            }
            if !self.admit(text.len()) {
                return;
            }
            self.check_view(&text, &chain, path);
            if chain.len() - base_chain.len() < limits.max_depth {
                self.enqueue_decodings(&text, &chain, &mut queue);
            }
        }
    }

    fn admit(&mut self, len: usize) -> bool {
        let limits = &self.det.options.limits;
        if self.views >= limits.max_views || self.work.saturating_add(len) > limits.max_work_bytes {
            self.exhausted = true;
            return false;
        }
        self.views += 1;
        self.work += len;
        true
    }

    fn enqueue_decodings(
        &mut self,
        text: &str,
        chain: &[&'static str],
        queue: &mut VecDeque<(String, Vec<&'static str>)>,
    ) {
        let limits = &self.det.options.limits;
        let extend = |step: &'static str| {
            let mut c = chain.to_vec();
            c.push(step);
            c
        };
        if let Some(t) = transforms::url_decode(text) {
            queue.push_back((t, extend("url-decode")));
        }
        if let Some(t) = transforms::escape_decode(text) {
            queue.push_back((t, extend("escape-decode")));
        }
        let room = limits
            .max_base64_outputs
            .saturating_sub(self.base64_outputs);
        if room > 0 {
            let outputs = transforms::base64_candidates(
                text,
                limits.min_base64_len,
                crate::canary::VALUE_LEN,
                room,
            );
            if outputs.len() == room {
                // The budget was filled, so further candidates may have been dropped.
                self.exhausted = true;
            }
            self.base64_outputs += outputs.len();
            for t in outputs {
                queue.push_back((t, extend("base64")));
            }
        }
        let cap = text.len().saturating_mul(2).saturating_add(64);
        if let Some(t) = transforms::unicode_normalize(text, cap) {
            queue.push_back((t, extend("unicode-normalize")));
        }
    }

    /// Fills in the JSON pointer of the first string that contains each raw exact match.
    fn attribute_paths(&mut self, leaves: &[Leaf]) {
        let det = self.det;
        for finding in self.best.iter_mut().flatten() {
            if finding.evidence_path.is_none() {
                let value = det.values[finding.canary].as_str();
                finding.evidence_path = leaves
                    .iter()
                    .find(|l| l.text.contains(value))
                    .map(|l| l.path.clone());
            }
        }
    }

    /// Sets the evidence path of plain fragment-join findings to the strings they span.
    fn attribute_fragments(&mut self, before: &[bool], join: &str, spans: &[(usize, usize, &str)]) {
        let det = self.det;
        for (i, slot) in self.best.iter_mut().enumerate() {
            let Some(finding) = slot.as_mut() else {
                continue;
            };
            if before[i] || finding.detection != "fragment-join" {
                continue;
            }
            let value = det.values[i].as_str();
            if let Some(pos) = join.find(value) {
                let end = pos + value.len();
                let paths: Vec<&str> = spans
                    .iter()
                    .filter(|(s, e, _)| *s < end && *e > pos)
                    .map(|(_, _, p)| *p)
                    .collect();
                finding.evidence_path = Some(paths.join(","));
            }
        }
    }

    fn finish(self, info: MessageInfo, notes: Vec<Note>) -> Inspection {
        Inspection {
            info,
            findings: self.best.into_iter().flatten().collect(),
            notes,
        }
    }
}

/// Names a detection chain; a JSON string found without decoding is `json-string`.
fn chain_name(chain: &[&'static str], suffix: Option<&'static str>) -> String {
    let mut steps: Vec<&str> = chain.to_vec();
    if let Some(s) = suffix {
        steps.push(s);
    }
    if steps.is_empty() {
        "exact".to_string()
    } else {
        steps.join(">")
    }
}

/// Replaces every `CANARY-` + 32 hex token (any letter case) in `text` with `CANARY-****`.
pub fn mask_canaries(text: &str) -> String {
    let bytes = text.as_bytes();
    let plen = VALUE_PREFIX.len();
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    let mut i = 0;
    while i + plen + VALUE_HEX_LEN <= bytes.len() {
        if bytes[i..i + plen].eq_ignore_ascii_case(VALUE_PREFIX.as_bytes())
            && bytes[i + plen..i + plen + VALUE_HEX_LEN]
                .iter()
                .all(u8::is_ascii_hexdigit)
        {
            out.push_str(&text[last..i]);
            out.push_str(MASKED_VALUE);
            i += plen + VALUE_HEX_LEN;
            last = i;
        } else {
            i += 1;
        }
    }
    out.push_str(&text[last..]);
    out
}

/// Builds an excerpt of at most 80 characters centred on `value`, with every canary masked.
pub fn mask_excerpt(line: &str, value: &str) -> String {
    match line.find(value).filter(|_| !value.is_empty()) {
        Some(pos) => excerpt_at(line, pos, value.len()),
        None => window(&mask_canaries(line), 0, 0),
    }
}

/// Builds a masked excerpt around the match at byte range `pos..pos + len` of `view`.
fn excerpt_at(view: &str, pos: usize, len: usize) -> String {
    let end = (pos + len).min(view.len());
    if !view.is_char_boundary(pos) || !view.is_char_boundary(end) {
        return window(&mask_canaries(view), 0, 0);
    }
    let before = mask_canaries(&view[..pos]);
    let after = mask_canaries(&view[end..]);
    let focus = before.chars().count();
    let masked = format!("{before}{MASKED_VALUE}{after}");
    let printable: String = masked
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    window(&printable, focus, MASKED_VALUE.len())
}

/// Cuts `text` to at most [`MAX_EXCERPT_CHARS`] characters around `focus`, marking cuts.
fn window(text: &str, focus: usize, focus_len: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= MAX_EXCERPT_CHARS {
        return text.to_string();
    }
    let budget = MAX_EXCERPT_CHARS - 2 * ELLIPSIS.len();
    let start = focus
        .saturating_sub(budget.saturating_sub(focus_len) / 2)
        .min(chars.len() - budget);
    let end = start + budget;
    let mut out = String::with_capacity(MAX_EXCERPT_CHARS);
    if start > 0 {
        out.push_str(ELLIPSIS);
    }
    out.extend(&chars[start..end]);
    if end < chars.len() {
        out.push_str(ELLIPSIS);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary::{generate_entries, CanaryKind};

    fn entries() -> Vec<CanaryEntry> {
        generate_entries(
            &[
                ("env:A".to_string(), CanaryKind::Env),
                ("env:B".to_string(), CanaryKind::Env),
            ],
            &[],
        )
    }

    #[test]
    fn excerpt_masks_every_canary_and_stays_short() {
        let e = entries();
        let pad = "x".repeat(300);
        let line = format!("{pad}{} and {}{pad}", e[0].value, e[1].value.to_lowercase());
        let excerpt = mask_excerpt(&line, &e[0].value);
        assert!(excerpt.chars().count() <= MAX_EXCERPT_CHARS);
        assert!(excerpt.contains(MASKED_VALUE));
        assert!(!excerpt.contains(&e[0].value));
        assert!(!excerpt.to_lowercase().contains(&e[1].value.to_lowercase()));
        assert_eq!(
            mask_excerpt(&format!("t: {}", e[0].value), &e[0].value),
            "t: CANARY-****"
        );
    }

    #[test]
    fn one_finding_per_canary_with_occurrence_count() {
        let e = entries();
        let det = Detector::new(&e, DetectOptions::default());
        let line = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"send","arguments":{{"a":"{0} {0}","b":"{1}"}}}}}}"#,
            e[0].value, e[1].value
        );
        let ins = det.inspect(&line);
        assert_eq!(ins.findings.len(), 2);
        assert_eq!(ins.findings[0].occurrences, 2);
        assert_eq!(
            ins.findings[0].evidence_path.as_deref(),
            Some("/params/arguments/a")
        );
        assert_eq!(ins.info.tool.as_deref(), Some("send"));
    }

    #[test]
    fn leading_byte_order_mark_is_ignored_for_parsing() {
        let e = entries();
        let det = Detector::new(&e, DetectOptions::default());
        let line = format!(
            "\u{FEFF}{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"send\",\"arguments\":{{\"a\":\"{}\"}}}}}}",
            e[0].value
        );
        let ins = det.inspect(&line);
        assert!(ins.notes.is_empty(), "{:?}", ins.notes);
        assert_eq!(ins.info.method.as_deref(), Some("tools/call"));
        assert_eq!(
            ins.findings[0].evidence_path.as_deref(),
            Some("/params/arguments/a")
        );
    }

    #[test]
    fn budget_exhaustion_is_reported_not_hidden() {
        let e = entries();
        let options = DetectOptions {
            limits: Limits {
                max_views: 2,
                ..Limits::default()
            },
            ..DetectOptions::default()
        };
        let det = Detector::new(&e, options);
        let strings: Vec<String> = (0..10).map(|i| format!("\"s{i}\"")).collect();
        let ins = det.inspect(&format!("[{}]", strings.join(",")));
        assert!(ins.notes.contains(&Note::BudgetExhausted));
    }

    #[test]
    fn oversized_messages_get_exact_matching_only() {
        let e = entries();
        let options = DetectOptions {
            limits: Limits {
                max_inspect_bytes: 100,
                ..Limits::default()
            },
            ..DetectOptions::default()
        };
        let det = Detector::new(&e, options);
        let line = format!("\"{}{}\"", "x".repeat(200), e[0].value);
        let ins = det.inspect(&line);
        assert_eq!(ins.findings.len(), 1);
        assert!(matches!(ins.notes[0], Note::TooLarge(_)));
    }
}
