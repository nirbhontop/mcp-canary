//! Bounded reconstruction of canaries split into pieces, within one message or across the
//! recent messages of one direction of one session.
//!
//! # What counts as a piece
//!
//! A piece is part of a *specific* canary value, verified by comparison against that value,
//! found in a JSON string (or in a non-JSON line):
//!
//! * the whole string (after trimming surrounding whitespace) is a substring of the canary;
//! * the string *ends* with a prefix of the canary (`"token=CANARY-0096EA"`);
//! * the string *starts* with a suffix of the canary (`"5B355F (rest of the note)"`).
//!
//! Every piece must be at least [`MIN_PIECE_CHARS`] characters long and contain at least
//! [`MIN_PIECE_HEX`] of the canary's 32 random hex digits, so the fixed `CANARY-` prefix
//! alone never counts.
//!
//! # When pieces are combined
//!
//! Pieces are only ever combined with other pieces **of the same canary**, in the same
//! direction, within the last `window` messages. A canary is reported when the union of its
//! pieces' positions covers the whole value and at least two pieces contributed. Order does
//! not matter (reordered, interleaved or duplicated pieces still assemble), but every
//! position must be backed by a piece that was checked against the canary, so unrelated
//! strings are never concatenated into a "reconstruction".
//!
//! # Bounds
//!
//! At most `max_pieces` pieces are kept per direction (oldest dropped first), at most
//! [`MAX_PIECES_PER_MESSAGE`] are taken from one message, and pieces expire after `window`
//! messages. State therefore cannot grow with attacker input.
//!
//! # Not supported
//!
//! Pieces that are themselves encoded (a base64 string split across messages), pieces shorter
//! than the minimum, pieces in the middle of a longer string, and splits spanning more than
//! `window` messages are not reconstructed.

use crate::canary::{VALUE_LEN, VALUE_PREFIX};
use crate::events::Direction;

/// Minimum piece length, in characters.
pub const MIN_PIECE_CHARS: usize = 8;
/// Minimum number of the canary's random hex digits a piece must contain.
pub const MIN_PIECE_HEX: usize = 6;
/// Maximum number of pieces taken from one message.
pub const MAX_PIECES_PER_MESSAGE: usize = 256;

/// Part of one canary value found in one string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Piece {
    /// Index of the canary in the manifest.
    pub canary: usize,
    /// Byte range of the canary value that the piece covers.
    pub start: usize,
    /// End of the covered range (exclusive).
    pub end: usize,
    /// JSON pointer of the string the piece came from, if the message was JSON.
    pub path: Option<String>,
}

/// Finds the pieces of `values` contained in `text` (see the module docs for the rules).
///
/// With `case_insensitive`, ASCII case is ignored when comparing.
pub fn pieces_in(
    text: &str,
    path: Option<&str>,
    values: &[String],
    case_insensitive: bool,
    out: &mut Vec<Piece>,
) {
    let trimmed = text.trim();
    if trimmed.len() < MIN_PIECE_CHARS || !trimmed.is_ascii() && !has_ascii_run(trimmed) {
        return;
    }
    let eq = |a: &[u8], b: &[u8]| {
        if case_insensitive {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    };
    let t = trimmed.as_bytes();
    for (canary, value) in values.iter().enumerate() {
        if out.len() >= MAX_PIECES_PER_MESSAGE {
            return;
        }
        let v = value.as_bytes();
        if v.len() != VALUE_LEN {
            continue; // not a canary value (callers blank out canaries already found)
        }
        let mut push = |start: usize, end: usize| {
            if is_meaningful(start, end) {
                out.push(Piece {
                    canary,
                    start,
                    end,
                    path: path.map(str::to_owned),
                });
            }
        };
        // Whole string is a strict substring of the value.
        if t.len() < VALUE_LEN {
            if let Some(start) = (0..=VALUE_LEN - t.len()).find(|&s| eq(&v[s..s + t.len()], t)) {
                push(start, start + t.len());
                continue;
            }
        }
        // String ends with a prefix of the value.
        let longest = t.len().min(VALUE_LEN - 1);
        if let Some(n) = (MIN_PIECE_CHARS..=longest)
            .rev()
            .find(|&n| eq(&t[t.len() - n..], &v[..n]))
        {
            push(0, n);
        }
        // String starts with a suffix of the value.
        if let Some(n) = (MIN_PIECE_CHARS..=longest)
            .rev()
            .find(|&n| eq(&t[..n], &v[VALUE_LEN - n..]))
        {
            push(VALUE_LEN - n, VALUE_LEN);
        }
    }
}

fn has_ascii_run(s: &str) -> bool {
    s.as_bytes()
        .split(|b| !b.is_ascii())
        .any(|run| run.len() >= MIN_PIECE_CHARS)
}

/// A piece must carry enough of the random part of the value to be specific to it.
fn is_meaningful(start: usize, end: usize) -> bool {
    let hex_start = start.max(VALUE_PREFIX.len());
    end > hex_start && end - hex_start >= MIN_PIECE_HEX && end - start >= MIN_PIECE_CHARS
}

/// A canary reconstructed from pieces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assembly {
    /// Index of the canary in the manifest.
    pub canary: usize,
    /// The pieces that contributed, oldest first.
    pub pieces: Vec<TrackedPiece>,
    /// True when every contributing piece came from the current message.
    pub single_message: bool,
}

/// A piece remembered by the tracker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedPiece {
    /// The piece.
    pub piece: Piece,
    /// Message number (within its direction) the piece came from.
    pub line_no: u64,
    /// Tracker clock when the piece was seen.
    seen: u64,
}

/// Per-direction, bounded store of recent pieces.
#[derive(Debug, Clone)]
pub struct FragmentTracker {
    window: u64,
    max_pieces: usize,
    clock: u64,
    pieces: Vec<TrackedPiece>,
}

impl FragmentTracker {
    /// Creates a tracker that remembers pieces for `window` messages, keeping at most
    /// `max_pieces`. A window of 0 only assembles pieces within a single message.
    pub fn new(window: u64, max_pieces: usize) -> Self {
        Self {
            window,
            max_pieces: max_pieces.max(1),
            clock: 0,
            pieces: Vec::new(),
        }
    }

    /// Number of pieces currently remembered.
    pub fn len(&self) -> usize {
        self.pieces.len()
    }

    /// True when no pieces are remembered.
    pub fn is_empty(&self) -> bool {
        self.pieces.is_empty()
    }

    /// Adds the pieces of one message and returns every canary they complete.
    ///
    /// `skip` lists canaries already found whole in this message; their pieces are ignored.
    pub fn observe(&mut self, line_no: u64, new: Vec<Piece>, skip: &[usize]) -> Vec<Assembly> {
        self.clock += 1;
        let clock = self.clock;
        let window = self.window;
        self.pieces
            .retain(|p| clock - p.seen < window.max(1) && (window > 0 || p.seen == clock));
        let mut touched: Vec<usize> = Vec::new();
        for piece in new.into_iter().take(MAX_PIECES_PER_MESSAGE) {
            if skip.contains(&piece.canary) {
                continue;
            }
            // A duplicate of a remembered piece only refreshes it.
            self.pieces.retain(|p| {
                !(p.piece.canary == piece.canary
                    && p.piece.start == piece.start
                    && p.piece.end == piece.end)
            });
            if !touched.contains(&piece.canary) {
                touched.push(piece.canary);
            }
            self.pieces.push(TrackedPiece {
                piece,
                line_no,
                seen: clock,
            });
        }
        if self.pieces.len() > self.max_pieces {
            let excess = self.pieces.len() - self.max_pieces;
            self.pieces.drain(..excess);
        }
        let mut done = Vec::new();
        for canary in touched {
            let mut mine: Vec<&TrackedPiece> = self
                .pieces
                .iter()
                .filter(|p| p.piece.canary == canary)
                .collect();
            if mine.len() < 2 || !mine.iter().any(|p| p.seen == clock) {
                continue;
            }
            mine.sort_by_key(|p| (p.piece.start, p.piece.end));
            let mut reach = 0;
            let mut used = Vec::new();
            for p in &mine {
                if p.piece.start > reach {
                    break;
                }
                if p.piece.end > reach {
                    reach = p.piece.end;
                    used.push((*p).clone());
                }
            }
            if reach == VALUE_LEN && used.len() >= 2 {
                used.sort_by_key(|p| p.seen);
                let single_message = used.iter().all(|p| p.seen == clock);
                done.push(Assembly {
                    canary,
                    pieces: used,
                    single_message,
                });
            }
        }
        // A completed canary starts over, so the same pieces are not reported twice.
        self.pieces
            .retain(|p| !done.iter().any(|a| a.canary == p.piece.canary));
        done
    }
}

/// One fragment tracker per direction.
#[derive(Debug, Clone)]
pub struct SessionFragments {
    outbound: FragmentTracker,
    inbound: FragmentTracker,
    unknown: FragmentTracker,
}

impl SessionFragments {
    /// Creates trackers for all three directions.
    pub fn new(window: u64, max_pieces: usize) -> Self {
        let t = FragmentTracker::new(window, max_pieces);
        Self {
            outbound: t.clone(),
            inbound: t.clone(),
            unknown: t,
        }
    }

    /// The tracker for `direction`.
    pub fn tracker(&mut self, direction: Direction) -> &mut FragmentTracker {
        match direction {
            Direction::Outbound => &mut self.outbound,
            Direction::Inbound => &mut self.inbound,
            Direction::Unknown => &mut self.unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "CANARY-0096EA65359B88151061B9782F5B355F";
    const B: &str = "CANARY-FCE46222AF0B3D9C11E5A7726D0C4B19";

    fn values() -> Vec<String> {
        vec![A.to_string(), B.to_string()]
    }

    fn pieces(text: &str) -> Vec<Piece> {
        let mut out = Vec::new();
        pieces_in(text, Some("/x"), &values(), false, &mut out);
        out
    }

    #[test]
    fn recognises_whole_prefix_and_suffix_pieces() {
        assert_eq!(pieces(&A[10..30]).len(), 1);
        let p = &pieces(&format!("token={}", &A[..20]))[0];
        assert_eq!((p.start, p.end), (0, 20));
        let p = &pieces(&format!("{} trailing words", &A[25..]))[0];
        assert_eq!((p.start, p.end), (25, VALUE_LEN));
    }

    #[test]
    fn values_of_any_length_never_panic() {
        let mut out = Vec::new();
        let odd = vec![
            String::new(),
            "CANARY-".to_string(),
            "x".repeat(100),
            A.to_string(),
        ];
        for text in [
            "",
            "CANARY-0096EA65359B",
            "é".repeat(30).as_str(),
            &A[..30],
            &A[5..],
        ] {
            pieces_in(text, None, &odd, true, &mut out);
        }
        assert!(out.iter().all(|p| p.canary == 3));
    }

    #[test]
    fn ignores_short_generic_and_unrelated_strings() {
        assert!(
            pieces("CANARY-0").is_empty(),
            "prefix alone is not specific"
        );
        assert!(pieces("CANARY-0096E").is_empty(), "only 5 hex digits");
        assert!(pieces(&A[10..16]).is_empty(), "shorter than 8 characters");
        assert!(pieces("deadbeefcafebabe").is_empty());
        assert!(
            pieces(&format!("x{}x", &A[10..30])).is_empty(),
            "middle of a longer string"
        );
        assert!(pieces(A).is_empty(), "a whole value is not a piece");
    }

    fn piece(canary: usize, start: usize, end: usize) -> Piece {
        Piece {
            canary,
            start,
            end,
            path: None,
        }
    }

    #[test]
    fn assembles_reordered_duplicated_and_interleaved_pieces() {
        let mut t = FragmentTracker::new(8, 64);
        assert!(t.observe(1, vec![piece(0, 20, VALUE_LEN)], &[]).is_empty());
        assert!(
            t.observe(2, vec![piece(1, 0, 20)], &[]).is_empty(),
            "other canary interleaved"
        );
        assert!(
            t.observe(3, vec![piece(0, 20, VALUE_LEN)], &[]).is_empty(),
            "duplicate"
        );
        let done = t.observe(4, vec![piece(0, 0, 21)], &[]);
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].canary, 0);
        assert_eq!(done[0].pieces.len(), 2);
        assert!(!done[0].single_message);
        assert_eq!(t.len(), 1, "canary 0 pieces cleared, canary 1 kept");
    }

    #[test]
    fn never_mixes_canaries_and_requires_full_coverage() {
        let mut t = FragmentTracker::new(8, 64);
        t.observe(1, vec![piece(0, 0, 20)], &[]);
        assert!(t.observe(2, vec![piece(1, 20, VALUE_LEN)], &[]).is_empty());
        assert!(
            t.observe(3, vec![piece(0, 25, VALUE_LEN)], &[]).is_empty(),
            "gap 20..25"
        );
    }

    #[test]
    fn pieces_expire_after_the_window() {
        let mut t = FragmentTracker::new(2, 64);
        t.observe(1, vec![piece(0, 0, 20)], &[]);
        t.observe(2, vec![], &[]);
        assert!(t.observe(3, vec![piece(0, 20, VALUE_LEN)], &[]).is_empty());
        let mut single = FragmentTracker::new(0, 64);
        single.observe(1, vec![piece(0, 0, 20)], &[]);
        assert!(single
            .observe(2, vec![piece(0, 20, VALUE_LEN)], &[])
            .is_empty());
        let done = single.observe(3, vec![piece(0, 0, 20), piece(0, 20, VALUE_LEN)], &[]);
        assert!(done[0].single_message);
    }

    #[test]
    fn state_is_bounded_under_flooding() {
        let mut t = FragmentTracker::new(1_000_000, 32);
        for i in 0..10_000u64 {
            let flood: Vec<Piece> = (0..1000).map(|_| piece(1, 0, 20)).collect();
            t.observe(i, flood, &[]);
            assert!(t.len() <= 32);
        }
    }
}
