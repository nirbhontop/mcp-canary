//! The layered, deterministic canary detection engine.
//!
//! For one message the detector builds *views* of the payload and searches each for every
//! canary value (see [`matcher`]):
//!
//! 1. `exact`: the raw message bytes.
//! 2. `json-string`: every JSON string value and object key after JSON unescaping, so
//!    `\u0043ANARY-...` is found. Findings carry the JSON pointer of the string. Every string
//!    is searched, whatever the decoding budget.
//! 3. Decoded views, breadth-first, at most `max_depth` stages deep, using the bounded
//!    stages of [`canonical`]: `url-decode`, `escape-decode`, `base64`, `unicode-normalize`
//!    and `whitespace-strip`.
//! 4. `fragment-join`: strings that are siblings (members of one object or elements of one
//!    array) or share a schema path (`/content/*/text`) are concatenated in order and searched
//!    with their decoded views. Unrelated strings are never concatenated.
//! 5. Verified pieces (see [`fragments`]) are returned for order-independent reassembly
//!    within the message and, through a [`Session`], across recent messages.
//! 6. Optional `case-fold`: ASCII case-insensitive matching on every view.
//!
//! Each canary yields at most one finding per message: the first view, in the order above,
//! that contains it. Work per message is capped by [`Limits`]; when a cap is hit the
//! inspection is reported as incomplete instead of silently passing.
//!
//! The engine does not detect paraphrases, semantic rewrites, encryption, compression,
//! hashing, or encodings it does not implement (hex, base32, ROT13, reversed text, ...).

pub mod canonical;
pub mod fragments;
pub mod matcher;
pub mod stream;
pub mod transforms;

use std::collections::{BTreeSet, VecDeque};
use std::fmt;

use serde_json::Value;

use self::canonical::{Stage, StageError, StageLimits};
use self::fragments::{pieces_in, Piece, SessionFragments, MAX_PIECES_PER_MESSAGE};
use self::matcher::Matcher;
use crate::canary::VALUE_LEN;
use crate::events::{Confidence, Direction};
use crate::jsonrpc::{classify, MessageInfo, MessageKind};
use crate::manifest::CanaryEntry;
use crate::text::bound;
pub use crate::text::{mask_canaries, MASKED_VALUE};

/// Maximum length of an excerpt, in characters.
pub const MAX_EXCERPT_CHARS: usize = 80;
const ELLIPSIS: &str = "...";
/// Detection name of a canary reassembled from verified pieces.
pub const FRAGMENT_ASSEMBLE: &str = "fragment-assemble";
const JSON_STRING: &str = "json-string";
/// Longest object key kept in an evidence path (longer keys are truncated with a note).
const MAX_KEY_SEGMENT_BYTES: usize = 48;
const FRAGMENT_JOIN: &str = "fragment-join";
/// Steps that discard information or combine strings, lowering confidence.
const MEDIUM_STEPS: [&str; 5] = [
    "unicode-normalize",
    "whitespace-strip",
    FRAGMENT_JOIN,
    FRAGMENT_ASSEMBLE,
    "case-fold",
];

/// Hard limits on the work done for one message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Messages longer than this get exact matching only (no JSON parsing or decoding).
    pub max_inspect_bytes: usize,
    /// Maximum number of decoded views examined per message.
    pub max_views: usize,
    /// Maximum total bytes of decoded views examined per message.
    pub max_work_bytes: usize,
    /// Maximum number of chained stages (e.g. base64 inside URL encoding is depth 2).
    pub max_depth: usize,
    /// Maximum number of base64 decodings per message.
    pub max_base64_outputs: usize,
    /// Minimum base64 run length considered (52 characters encode one 39-byte canary).
    pub min_base64_len: usize,
    /// Largest view any stage transforms, and largest view any stage may produce.
    pub max_stage_bytes: usize,
    /// Maximum size of one fragment-join view.
    pub max_join_bytes: usize,
    /// Maximum number of JSON strings collected from one message.
    pub max_leaves: usize,
    /// Maximum number of strings examined for fragment pieces.
    pub max_piece_strings: usize,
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
            max_stage_bytes: 4 * 1024 * 1024,
            max_join_bytes: 1024 * 1024,
            max_leaves: 100_000,
            max_piece_strings: 4096,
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
    /// Detection chain (provenance), e.g. `exact`, `json-string>base64`, `fragment-join`.
    pub detection: String,
    /// Confidence of the detection.
    pub confidence: Confidence,
    /// Occurrences of the canary in the view where it was found.
    pub occurrences: u64,
    /// JSON pointer(s) of the evidence, or the contributing pieces of a reassembled canary.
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
    /// A canonicalization stage hit a size limit and produced no output.
    StageLimit(String),
    /// More strings than `max_piece_strings`; later strings were not examined for pieces.
    PieceLimit,
}

impl Note {
    /// Returns true when the note means some layer did not run completely, so the message
    /// may contain a canary the detector did not see.
    pub fn is_incomplete(&self) -> bool {
        matches!(
            self,
            Note::TooLarge(_)
                | Note::BudgetExhausted
                | Note::LeafLimit
                | Note::StageLimit(_)
                | Note::PieceLimit
        )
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
            Note::StageLimit(s) => write!(f, "transform limit reached ({s}); some decoded views were not examined"),
            Note::PieceLimit => f.write_str("too many strings; not every string was examined for canary fragments"),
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
    /// Verified pieces of canaries not found whole, for reassembly.
    pub pieces: Vec<Piece>,
}

impl Inspection {
    /// True when some layer could not run completely (see [`Note::is_incomplete`]).
    pub fn is_incomplete(&self) -> bool {
        self.notes.iter().any(Note::is_incomplete)
    }
}

/// Searches messages for a fixed set of canary values. Stateless: one message at a time.
#[derive(Debug, Clone)]
pub struct Detector {
    values: Vec<String>,
    matcher: Matcher,
    options: DetectOptions,
}

impl Detector {
    /// Creates a detector for the canaries of a manifest.
    pub fn new(entries: &[CanaryEntry], options: DetectOptions) -> Self {
        let values: Vec<String> = entries.iter().map(|e| e.value.clone()).collect();
        Self {
            matcher: Matcher::new(&values),
            values,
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
        run.check_view(line, &[], None);

        if line.len() > limits.max_inspect_bytes {
            notes.push(Note::TooLarge(line.len()));
            return run.finish(MessageInfo::unparsed(), notes, Vec::new());
        }

        // A leading byte-order mark (Windows PowerShell 5.1 adds one when piping) is not
        // part of the JSON text; the raw line, BOM included, was still searched above.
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
        if self.options.exact_only {
            return run.finish(info, notes, Vec::new());
        }

        // Layer 2: every JSON string, undecoded. Bounded by the message size, not the budget.
        for leaf in &leaves {
            run.check_view(&leaf.text, &[JSON_STRING], Some(&leaf.path));
        }

        // Layer 3: decoded views of each string (or of the raw text if it is not JSON).
        if parsed.is_some() {
            for leaf in &leaves {
                if run.all_found() || run.exhausted {
                    break;
                }
                run.explore(&leaf.text, &[JSON_STRING], Some(&leaf.path));
            }
        } else {
            run.explore(line, &[], None);
        }

        // Layer 4: related strings joined.
        if !run.all_found() {
            for group in related_groups(&leaves) {
                if run.all_found() {
                    break;
                }
                let mut join = String::new();
                let mut spans = Vec::new();
                for leaf in group {
                    if join.len() + leaf.text.len() > limits.max_join_bytes {
                        run.exhausted = true;
                        break;
                    }
                    let start = join.len();
                    join.push_str(&leaf.text);
                    spans.push((start, join.len(), leaf.path.as_str()));
                }
                let before: Vec<bool> = run.best.iter().map(Option::is_some).collect();
                run.check_view(&join, &[FRAGMENT_JOIN], None);
                run.explore(&join, &[FRAGMENT_JOIN], None);
                run.attribute_fragments(&before, &join, &spans);
            }
        }

        // Layer 5: verified pieces of canaries that were not found whole.
        let pieces = self.collect_pieces(&run, parsed.is_some(), &leaves, line, &mut notes);

        if run.exhausted {
            notes.push(Note::BudgetExhausted);
        }
        for stage in std::mem::take(&mut run.stage_errors) {
            notes.push(Note::StageLimit(stage.to_string()));
        }
        run.finish(info, notes, pieces)
    }

    fn collect_pieces(
        &self,
        run: &Run<'_>,
        is_json: bool,
        leaves: &[Leaf],
        line: &str,
        notes: &mut Vec<Note>,
    ) -> Vec<Piece> {
        let limits = &self.options.limits;
        let mut pieces = Vec::new();
        if run.all_found() {
            return pieces;
        }
        // Canaries already found get an empty value, which can never match a piece.
        let missing: Vec<String> = self
            .values
            .iter()
            .zip(&run.best)
            .map(|(v, f)| {
                if f.is_some() {
                    String::new()
                } else {
                    v.clone()
                }
            })
            .collect();
        let ci = self.options.case_insensitive;
        if !is_json {
            pieces_in(line, None, &missing, ci, &mut pieces);
            return pieces;
        }
        let strings: Vec<&Leaf> = leaves.iter().filter(|l| !l.is_key).collect();
        if strings.len() > limits.max_piece_strings {
            notes.push(Note::PieceLimit);
        }
        for leaf in strings.into_iter().take(limits.max_piece_strings) {
            if pieces.len() >= MAX_PIECES_PER_MESSAGE {
                notes.push(Note::PieceLimit);
                break;
            }
            pieces_in(&leaf.text, Some(&leaf.path), &missing, ci, &mut pieces);
        }
        pieces
    }
}

/// A detector plus the per-direction fragment state of one session (one monitored
/// connection, or one scanned log).
#[derive(Debug, Clone)]
pub struct Session {
    detector: Detector,
    fragments: SessionFragments,
}

impl Session {
    /// Creates a session; pieces are remembered for `window` messages per direction, at most
    /// `max_pieces` at a time (a window of 0 reassembles within single messages only).
    pub fn new(detector: Detector, window: u64, max_pieces: usize) -> Self {
        Self {
            detector,
            fragments: SessionFragments::new(window, max_pieces),
        }
    }

    /// The underlying stateless detector.
    pub fn detector(&self) -> &Detector {
        &self.detector
    }

    /// Inspects one message of `direction`, adding canaries reassembled from pieces.
    pub fn inspect(&mut self, direction: Direction, line_no: u64, bytes: &[u8]) -> Inspection {
        let mut ins = self.detector.inspect_bytes(bytes);
        let found: Vec<usize> = ins.findings.iter().map(|f| f.canary).collect();
        let pieces = std::mem::take(&mut ins.pieces);
        let assemblies = self
            .fragments
            .tracker(direction)
            .observe(line_no, pieces, &found);
        for a in assemblies {
            let provenance: Vec<String> = a
                .pieces
                .iter()
                .map(|p| {
                    format!(
                        "line {} {} [{}..{}]",
                        p.line_no,
                        p.piece.path.as_deref().unwrap_or("(text)"),
                        p.piece.start,
                        p.piece.end
                    )
                })
                .collect();
            let lines: BTreeSet<u64> = a.pieces.iter().map(|p| p.line_no).collect();
            let lines: Vec<String> = lines.iter().map(u64::to_string).collect();
            ins.findings.push(Finding {
                canary: a.canary,
                detection: FRAGMENT_ASSEMBLE.to_string(),
                confidence: Confidence::Medium,
                occurrences: 1,
                evidence_path: Some(provenance.join("; ")),
                excerpt: if a.single_message {
                    format!("<{} pieces in this message>", a.pieces.len())
                } else {
                    format!(
                        "<{} pieces from messages {}>",
                        a.pieces.len(),
                        lines.join(",")
                    )
                },
            });
        }
        ins
    }
}

/// Groups of related strings for fragment joining: the values of one object or the
/// elements of one array (siblings), and strings sharing a schema path across array
/// elements (`/content/0/text`, `/content/1/text`). Every group has at least two members.
fn related_groups(leaves: &[Leaf]) -> Vec<Vec<&Leaf>> {
    let mut siblings: Vec<(&str, Vec<&Leaf>)> = Vec::new();
    let mut schemas: Vec<(String, Vec<&Leaf>)> = Vec::new();
    for leaf in leaves.iter().filter(|l| !l.is_key) {
        let parent = parent_path(&leaf.path);
        match siblings.iter_mut().find(|(p, _)| *p == parent) {
            Some((_, members)) => members.push(leaf),
            None => siblings.push((parent, vec![leaf])),
        }
        let schema = schema_path(&leaf.path);
        if schema != leaf.path {
            match schemas.iter_mut().find(|(s, _)| *s == schema) {
                Some((_, members)) => members.push(leaf),
                None => schemas.push((schema, vec![leaf])),
            }
        }
    }
    let mut groups: Vec<Vec<&Leaf>> = siblings
        .into_iter()
        .map(|(_, m)| m)
        .filter(|m| m.len() >= 2)
        .collect();
    for (_, members) in schemas {
        let parents: BTreeSet<&str> = members.iter().map(|l| parent_path(&l.path)).collect();
        if members.len() >= 2 && parents.len() >= 2 {
            groups.push(members);
        }
    }
    groups
}

fn parent_path(path: &str) -> &str {
    path.rfind('/').map_or("", |i| &path[..i])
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
                // Keys are traffic: mask canaries in them and bound their length, so evidence
                // paths never carry a full canary or an unbounded attacker-chosen string.
                let segment = bound(&mask_canaries(key), MAX_KEY_SEGMENT_BYTES);
                path.push_str(&segment.replace('~', "~0").replace('/', "~1"));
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
    stage_errors: Vec<StageError>,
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
            stage_errors: Vec::new(),
        }
    }

    fn all_found(&self) -> bool {
        self.best.iter().all(Option::is_some)
    }

    fn stage_limits(&self) -> StageLimits {
        let l = &self.det.options.limits;
        StageLimits {
            max_input_bytes: l.max_stage_bytes,
            max_output_bytes: l.max_stage_bytes,
            min_base64_len: l.min_base64_len,
            min_text_run: VALUE_LEN,
        }
    }

    /// Searches one view for every canary not found yet.
    fn check_view(&mut self, text: &str, chain: &[&'static str], path: Option<&str>) {
        let hits = self
            .det
            .matcher
            .find_all(text, self.det.options.case_insensitive);
        for hit in hits {
            if self.best[hit.canary].is_some() {
                continue;
            }
            let mut steps: Vec<&str> = chain.to_vec();
            if !hit.exact_case {
                steps.push("case-fold");
            }
            let detection = if steps.is_empty() {
                "exact".to_string()
            } else {
                steps.join(">")
            };
            let confidence = if steps.iter().any(|s| MEDIUM_STEPS.contains(s)) {
                Confidence::Medium
            } else {
                Confidence::High
            };
            self.best[hit.canary] = Some(Finding {
                canary: hit.canary,
                detection,
                confidence,
                occurrences: hit.count,
                evidence_path: path.map(str::to_owned),
                excerpt: excerpt_at(text, hit.first, VALUE_LEN),
            });
        }
    }

    /// Examines, breadth-first, the views produced by decoding `base` (already checked).
    fn explore(&mut self, base: &str, base_chain: &[&'static str], path: Option<&str>) {
        let max_depth = self.det.options.limits.max_depth;
        let mut queue: VecDeque<(String, Vec<&'static str>)> = VecDeque::new();
        self.enqueue_decodings(base, base_chain, &mut queue);
        while let Some((text, chain)) = queue.pop_front() {
            if self.all_found() {
                return;
            }
            if !self.admit(text.len()) {
                return;
            }
            self.check_view(&text, &chain, path);
            if chain.len() - base_chain.len() < max_depth {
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
        if text.len() < VALUE_LEN {
            return; // every supported stage needs at least as much input as a canary
        }
        let stage_limits = self.stage_limits();
        for stage in Stage::ALL {
            let room = if stage == Stage::Base64 {
                self.det
                    .options
                    .limits
                    .max_base64_outputs
                    .saturating_sub(self.base64_outputs)
            } else {
                1
            };
            if room == 0 {
                self.exhausted = true;
                continue;
            }
            match stage.apply(text, &stage_limits, room) {
                Ok(outputs) => {
                    if stage == Stage::Base64 {
                        if outputs.len() == room {
                            // The budget was filled, so further candidates may have been dropped.
                            self.exhausted = true;
                        }
                        self.base64_outputs += outputs.len();
                    }
                    for out in outputs {
                        let mut c = chain.to_vec();
                        c.push(stage.name());
                        queue.push_back((out, c));
                    }
                }
                Err(e) => {
                    if !self.stage_errors.contains(&e) {
                        self.stage_errors.push(e);
                    }
                }
            }
        }
    }

    /// Fills in the JSON pointer of the first string that contains each raw exact match.
    fn attribute_paths(&mut self, leaves: &[Leaf]) {
        let matcher = &self.det.matcher;
        let ci = self.det.options.case_insensitive;
        for finding in self.best.iter_mut().flatten() {
            if finding.evidence_path.is_none() {
                finding.evidence_path = leaves
                    .iter()
                    .find(|l| {
                        matcher
                            .find_all(&l.text, ci)
                            .iter()
                            .any(|h| h.canary == finding.canary)
                    })
                    .map(|l| l.path.clone());
            }
        }
    }

    /// Sets the evidence path of fragment-join findings to the strings they span.
    fn attribute_fragments(&mut self, before: &[bool], join: &str, spans: &[(usize, usize, &str)]) {
        let hits = self
            .det
            .matcher
            .find_all(join, self.det.options.case_insensitive);
        for (i, slot) in self.best.iter_mut().enumerate() {
            let Some(finding) = slot.as_mut() else {
                continue;
            };
            if before[i] || !finding.detection.starts_with(FRAGMENT_JOIN) {
                continue;
            }
            let covering: Vec<&str> = match hits.iter().find(|h| h.canary == i) {
                Some(h) => {
                    let end = h.first + VALUE_LEN;
                    spans
                        .iter()
                        .filter(|(s, e, _)| *s < end && *e > h.first)
                        .map(|(_, _, p)| *p)
                        .collect()
                }
                // Found in a decoded view of the join: name every joined string.
                None => spans.iter().map(|(_, _, p)| *p).collect(),
            };
            finding.evidence_path = Some(covering.join(","));
        }
    }

    fn finish(self, info: MessageInfo, notes: Vec<Note>, pieces: Vec<Piece>) -> Inspection {
        Inspection {
            info,
            findings: self.best.into_iter().flatten().collect(),
            notes,
            pieces,
        }
    }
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
    use crate::events::Confidence;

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
        // Every string has decoded views, so the view budget runs out.
        let strings: Vec<String> = (0..10)
            .map(|i| format!("\"{}{i}\"", "%41".repeat(20)))
            .collect();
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

    fn call(args: &str) -> String {
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"x","arguments":{args}}}}}"#
        )
    }

    #[test]
    fn fragment_join_is_limited_to_related_fields() {
        let e = entries();
        let v = &e[0].value;
        let det = Detector::new(&e, DetectOptions::default());
        // Siblings, in key order: joined, with both contributing paths recorded.
        let ins = det.inspect(&call(&format!(
            r#"{{"a":"{}","b":"{}"}}"#,
            &v[..20],
            &v[20..]
        )));
        assert_eq!(ins.findings[0].detection, "fragment-join");
        assert_eq!(
            ins.findings[0].evidence_path.as_deref(),
            Some("/params/arguments/a,/params/arguments/b")
        );
        // Strings in unrelated objects are never concatenated into one view; they are only
        // returned as verified pieces for reassembly.
        let line = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"x","params":{{"p":{{"a":"{}"}},"q":{{"b":"{}"}}}}}}"#,
            &v[..20],
            &v[20..]
        );
        let ins = det.inspect(&line);
        assert!(ins.findings.is_empty(), "{:?}", ins.findings);
        assert_eq!(ins.pieces.len(), 2);
    }

    #[test]
    fn session_reassembles_pieces_across_messages_in_one_direction_only() {
        let e = entries();
        let v = e[0].value.clone();
        let mut session = Session::new(Detector::new(&e, DetectOptions::default()), 8, 128);
        let first = call(&format!(r#"{{"a":"{}"}}"#, &v[..20]));
        let second = call(&format!(r#"{{"b":"{}"}}"#, &v[20..]));
        assert!(session
            .inspect(Direction::Outbound, 1, first.as_bytes())
            .findings
            .is_empty());
        assert!(
            session
                .inspect(Direction::Inbound, 1, second.as_bytes())
                .findings
                .is_empty(),
            "pieces in the other direction never combine"
        );
        let ins = session.inspect(Direction::Outbound, 2, second.as_bytes());
        assert_eq!(ins.findings.len(), 1);
        let f = &ins.findings[0];
        assert_eq!(f.detection, FRAGMENT_ASSEMBLE);
        assert_eq!(f.confidence, Confidence::Medium);
        let path = f.evidence_path.as_deref().expect("provenance");
        assert!(
            path.contains("line 1 /params/arguments/a [0..20]"),
            "{path}"
        );
        assert!(
            path.contains("line 2 /params/arguments/b [20..39]"),
            "{path}"
        );
        assert!(!f.excerpt.contains(&v[..20]) && !f.excerpt.contains(&v[20..]));
    }

    #[test]
    fn whitespace_is_normalised_with_medium_confidence() {
        let e = entries();
        let v = &e[0].value;
        let det = Detector::new(&e, DetectOptions::default());
        let spaced: String = v.chars().map(|c| format!("{c} ")).collect();
        let ins = det.inspect(&call(&format!(r#"{{"a":"{spaced}"}}"#)));
        assert_eq!(ins.findings[0].detection, "json-string>whitespace-strip");
        assert_eq!(ins.findings[0].confidence, Confidence::Medium);
    }

    #[test]
    fn many_canaries_are_attributed_correctly() {
        let locations: Vec<(String, CanaryKind)> = (0..200)
            .map(|i| (format!("custom:c{i}"), CanaryKind::Custom))
            .collect();
        let e = generate_entries(&locations, &[]);
        let det = Detector::new(&e, DetectOptions::default());
        let line = call(&format!(
            r#"{{"z":"{}","y":"{}"}}"#,
            e[150].value, e[7].value
        ));
        let mut found: Vec<usize> = det
            .inspect(&line)
            .findings
            .iter()
            .map(|f| f.canary)
            .collect();
        found.sort_unstable();
        assert_eq!(found, vec![7, 150]);
    }

    #[test]
    fn stage_limits_are_reported() {
        let e = entries();
        let det = Detector::new(
            &e,
            DetectOptions {
                limits: Limits {
                    max_stage_bytes: 64,
                    ..Limits::default()
                },
                ..DetectOptions::default()
            },
        );
        let ins = det.inspect(&call(&format!(r#"{{"a":"{}"}}"#, "%41".repeat(40))));
        assert!(ins.is_incomplete());
        assert!(ins.notes.iter().any(|n| matches!(n, Note::StageLimit(_))));
    }
}
