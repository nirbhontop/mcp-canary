//! Canary ID and value generation.

use std::collections::HashSet;

use rand::rngs::OsRng;
use rand::{Rng, RngCore};

use crate::manifest::CanaryEntry;

/// Prefix of every canary ID.
pub const ID_PREFIX: &str = "cnry_";
/// Number of random base32 characters after the ID prefix.
pub const ID_RANDOM_LEN: usize = 12;
/// Prefix of every canary value.
pub const VALUE_PREFIX: &str = "CANARY-";
/// Number of random uppercase hex characters after the value prefix.
pub const VALUE_HEX_LEN: usize = 32;

const BASE32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Generates a canary ID: `cnry_` plus 12 random lowercase base32 characters.
pub fn generate_id() -> String {
    let mut rng = OsRng;
    let mut id = String::with_capacity(ID_PREFIX.len() + ID_RANDOM_LEN);
    id.push_str(ID_PREFIX);
    for _ in 0..ID_RANDOM_LEN {
        let idx = rng.gen_range(0..BASE32_ALPHABET.len());
        id.push(char::from(BASE32_ALPHABET[idx]));
    }
    id
}

/// Generates a canary value: `CANARY-` plus 32 random uppercase hex characters.
pub fn generate_value() -> String {
    let mut bytes = [0u8; VALUE_HEX_LEN / 2];
    OsRng.fill_bytes(&mut bytes);
    let mut value = String::with_capacity(VALUE_PREFIX.len() + VALUE_HEX_LEN);
    value.push_str(VALUE_PREFIX);
    for byte in bytes {
        value.push(char::from(HEX_UPPER[usize::from(byte >> 4)]));
        value.push(char::from(HEX_UPPER[usize::from(byte & 0x0f)]));
    }
    value
}

/// Returns true when `id` matches the canary ID format.
pub fn is_valid_id(id: &str) -> bool {
    id.strip_prefix(ID_PREFIX).is_some_and(|rest| {
        rest.len() == ID_RANDOM_LEN && rest.bytes().all(|b| BASE32_ALPHABET.contains(&b))
    })
}

/// Returns true when `value` matches the canary value format.
pub fn is_valid_value(value: &str) -> bool {
    value.strip_prefix(VALUE_PREFIX).is_some_and(|rest| {
        rest.len() == VALUE_HEX_LEN && rest.bytes().all(|b| HEX_UPPER.contains(&b))
    })
}

/// Generates one canary per location, with IDs and values unique within the set.
pub fn generate_entries(locations: &[String]) -> Vec<CanaryEntry> {
    let mut ids = HashSet::new();
    let mut values = HashSet::new();
    locations
        .iter()
        .map(|location| {
            let id = loop {
                let candidate = generate_id();
                if ids.insert(candidate.clone()) {
                    break candidate;
                }
            };
            let value = loop {
                let candidate = generate_value();
                if values.insert(candidate.clone()) {
                    break candidate;
                }
            };
            CanaryEntry {
                id,
                value,
                location: location.clone(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_has_prefix_and_length() {
        for _ in 0..100 {
            let id = generate_id();
            assert!(id.starts_with("cnry_"));
            assert_eq!(id.len(), 17);
            assert!(is_valid_id(&id), "{id}");
        }
    }

    #[test]
    fn value_has_prefix_and_32_hex() {
        for _ in 0..100 {
            let value = generate_value();
            let hex = value.strip_prefix("CANARY-").expect("prefix");
            assert_eq!(hex.len(), 32);
            assert!(hex
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()));
            assert!(is_valid_value(&value), "{value}");
        }
    }

    #[test]
    fn thousand_values_are_unique() {
        let values: HashSet<String> = (0..1000).map(|_| generate_value()).collect();
        assert_eq!(values.len(), 1000);
    }

    #[test]
    fn format_checks_reject_bad_input() {
        assert!(!is_valid_id("cnry_ABCDEFGHIJKL"));
        assert!(!is_valid_id("cnry_k3f9q2xv7m1b")); // '1' is not base32
        assert!(!is_valid_id("cnry_short"));
        assert!(!is_valid_value("CANARY-abc"));
        assert!(!is_valid_value("CANARY-9f2a6c0b1e4d7a3f8c5b2e1d9a0f6c7b"));
        assert!(!is_valid_value("TOKEN-9F2A6C0B1E4D7A3F8C5B2E1D9A0F6C7B"));
    }

    #[test]
    fn generated_entries_keep_locations_in_order() {
        let locations = vec!["env:A".to_string(), "mcp:tool-description".to_string()];
        let entries = generate_entries(&locations);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].location, "env:A");
        assert_eq!(entries[1].location, "mcp:tool-description");
        assert_ne!(entries[0].value, entries[1].value);
    }
}
