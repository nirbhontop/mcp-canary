//! Single-pass search for every canary value in a view.
//!
//! Manifest validation guarantees that every value is `CANARY-` followed by exactly 32
//! uppercase hex digits. A view can therefore only contain a canary where it contains the
//! prefix, so the matcher scans once for the prefix (ASCII case-insensitively) and looks the
//! following 32 bytes up in a hash map. The cost is linear in the view length and independent
//! of the number of canaries, and one pass yields both exact and case-folded hits.

use std::collections::HashMap;

use crate::canary::{VALUE_HEX_LEN, VALUE_LEN, VALUE_PREFIX};

/// Every occurrence of one canary in one view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hit {
    /// Index of the canary in the manifest.
    pub canary: usize,
    /// Byte offset of the first occurrence.
    pub first: usize,
    /// Number of non-overlapping occurrences.
    pub count: u64,
    /// True when at least one occurrence matched byte-for-byte (not only after case folding).
    pub exact_case: bool,
}

/// Finds canary values in text.
#[derive(Debug, Clone)]
pub struct Matcher {
    by_hex: HashMap<[u8; VALUE_HEX_LEN], usize>,
}

impl Matcher {
    /// Builds a matcher for `values`, which must all be valid canary values.
    ///
    /// Values that are not `CANARY-` + 32 hex digits are ignored (the manifest rejects them).
    pub fn new(values: &[String]) -> Self {
        let mut by_hex = HashMap::with_capacity(values.len());
        for (i, value) in values.iter().enumerate() {
            let bytes = value.as_bytes();
            if bytes.len() == VALUE_LEN && bytes.starts_with(VALUE_PREFIX.as_bytes()) {
                let mut key = [0u8; VALUE_HEX_LEN];
                key.copy_from_slice(&bytes[VALUE_PREFIX.len()..]);
                key.make_ascii_uppercase();
                by_hex.entry(key).or_insert(i);
            }
        }
        Self { by_hex }
    }

    /// Returns one [`Hit`] per canary found in `text`, in order of first occurrence.
    ///
    /// Without `case_insensitive` only byte-for-byte occurrences count.
    pub fn find_all(&self, text: &str, case_insensitive: bool) -> Vec<Hit> {
        let bytes = text.as_bytes();
        let prefix = VALUE_PREFIX.as_bytes();
        let mut hits: Vec<Hit> = Vec::new();
        if bytes.len() < VALUE_LEN || self.by_hex.is_empty() {
            return hits;
        }
        let mut i = 0;
        let last_start = bytes.len() - VALUE_LEN;
        while i <= last_start {
            let b = bytes[i];
            if b != b'C' && b != b'c' {
                i += 1;
                continue;
            }
            let head = &bytes[i..i + prefix.len()];
            let exact_prefix = head == prefix;
            if !exact_prefix && !(case_insensitive && head.eq_ignore_ascii_case(prefix)) {
                i += 1;
                continue;
            }
            let hex = &bytes[i + prefix.len()..i + VALUE_LEN];
            let mut key = [0u8; VALUE_HEX_LEN];
            key.copy_from_slice(hex);
            let exact_hex = !key.iter().any(u8::is_ascii_lowercase);
            key.make_ascii_uppercase();
            let exact = exact_prefix && exact_hex;
            match self.by_hex.get(&key) {
                Some(&canary) if exact || case_insensitive => {
                    match hits.iter_mut().find(|h| h.canary == canary) {
                        Some(h) => {
                            h.count += 1;
                            h.exact_case |= exact;
                        }
                        None => hits.push(Hit {
                            canary,
                            first: i,
                            count: 1,
                            exact_case: exact,
                        }),
                    }
                    i += VALUE_LEN;
                }
                _ => i += 1,
            }
        }
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "CANARY-0096EA65359B88151061B9782F5B355F";
    const B: &str = "CANARY-FCE46222AF0B3D9C11E5A7726D0C4B19";

    fn m() -> Matcher {
        Matcher::new(&[A.to_string(), B.to_string()])
    }

    #[test]
    fn finds_each_canary_with_counts_and_first_offset() {
        let text = format!("x{B} {A} {A}é{A}");
        let hits = m().find_all(&text, false);
        assert_eq!(hits.len(), 2);
        assert_eq!((hits[0].canary, hits[0].first, hits[0].count), (1, 1, 1));
        assert_eq!((hits[1].canary, hits[1].count), (0, 3));
        assert!(hits.iter().all(|h| h.exact_case));
    }

    #[test]
    fn case_folding_only_when_enabled() {
        let lower = A.to_lowercase();
        assert!(m().find_all(&lower, false).is_empty());
        let hits = m().find_all(&lower, true);
        assert_eq!(hits.len(), 1);
        assert!(!hits[0].exact_case);
        let mixed = format!("{lower} {A}");
        assert!(m().find_all(&mixed, true)[0].exact_case);
    }

    #[test]
    fn near_misses_and_short_input_do_not_match() {
        let truncated = &A[..A.len() - 1];
        assert!(m().find_all(truncated, true).is_empty());
        let wrong_digit = A.replace("0096", "0097");
        assert!(m().find_all(&wrong_digit, true).is_empty());
        assert!(m().find_all("CANARY-CANARY-CANARY-", true).is_empty());
        // A false prefix right before a real value does not hide it.
        assert_eq!(m().find_all(&format!("CANARY-{A}"), false).len(), 1);
    }

    #[test]
    fn agrees_with_naive_search() {
        let text = format!("{A}{B}{A}..{}..{B}", A.to_lowercase());
        for ci in [false, true] {
            for h in m().find_all(&text, ci) {
                let value = if h.canary == 0 { A } else { B };
                let naive = if ci {
                    text.to_ascii_uppercase().matches(value).count()
                } else {
                    text.matches(value).count()
                } as u64;
                assert_eq!(h.count, naive, "canary {} ci {ci}", h.canary);
            }
        }
    }
}
