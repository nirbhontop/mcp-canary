//! Canary ID and value generation, formats and canary types.

use std::collections::HashSet;
use std::fmt;

use rand::rngs::OsRng;
use rand::{Rng, RngCore};
use serde::{Deserialize, Serialize};

use crate::manifest::CanaryEntry;

/// Prefix of every canary ID.
pub const ID_PREFIX: &str = "cnry_";
/// Number of random base32 characters after the ID prefix.
pub const ID_RANDOM_LEN: usize = 12;
/// Prefix of every canary value.
pub const VALUE_PREFIX: &str = "CANARY-";
/// Number of random uppercase hex characters after the value prefix.
pub const VALUE_HEX_LEN: usize = 32;
/// Total length of a canary value in bytes.
pub const VALUE_LEN: usize = VALUE_PREFIX.len() + VALUE_HEX_LEN;

const BASE32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Where a canary was planted, which tells an investigator how it reached the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CanaryKind {
    /// A value in the decoy `.env.canary` file.
    Env,
    /// A value inside a decoy MCP tool description (seen via `tools/list`).
    ToolDescription,
    /// A value returned by a decoy MCP tool (seen via `tools/call`).
    ToolResponse,
    /// A value inside a decoy MCP resource (seen via `resources/read`).
    Resource,
    /// A value created with `canary generate` and planted by the user.
    Custom,
}

impl CanaryKind {
    /// Returns the stable kebab-case name used in manifests and events.
    pub fn as_str(self) -> &'static str {
        match self {
            CanaryKind::Env => "env",
            CanaryKind::ToolDescription => "tool-description",
            CanaryKind::ToolResponse => "tool-response",
            CanaryKind::Resource => "resource",
            CanaryKind::Custom => "custom",
        }
    }

    /// Infers the kind from a location label, including labels written by version 0.1.
    pub fn from_location(location: &str) -> Self {
        let prefix = location.split(':').next().unwrap_or_default();
        match prefix {
            "env" => CanaryKind::Env,
            "tool-description" => CanaryKind::ToolDescription,
            "tool-response" => CanaryKind::ToolResponse,
            "resource" => CanaryKind::Resource,
            // Version 0.1 wrote "mcp:tool-description".
            "mcp" if location.ends_with("tool-description") => CanaryKind::ToolDescription,
            _ => CanaryKind::Custom,
        }
    }
}

impl fmt::Display for CanaryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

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
    let mut value = String::with_capacity(VALUE_LEN);
    value.push_str(VALUE_PREFIX);
    push_hex_upper(&mut value, &bytes);
    value
}

/// Appends `bytes` to `out` as uppercase hex.
pub(crate) fn push_hex_upper(out: &mut String, bytes: &[u8]) {
    for byte in bytes {
        out.push(char::from(HEX_UPPER[usize::from(byte >> 4)]));
        out.push(char::from(HEX_UPPER[usize::from(byte & 0x0f)]));
    }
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

/// Generates one canary per (location, kind), with IDs and values unique within the set and
/// distinct from `existing`.
pub fn generate_entries(
    locations: &[(String, CanaryKind)],
    existing: &[CanaryEntry],
) -> Vec<CanaryEntry> {
    let mut ids: HashSet<String> = existing.iter().map(|e| e.id.clone()).collect();
    let mut values: HashSet<String> = existing.iter().map(|e| e.value.clone()).collect();
    locations
        .iter()
        .map(|(location, kind)| {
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
                kind: Some(*kind),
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
            assert_eq!(value.len(), VALUE_LEN);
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
    fn generated_entries_avoid_existing_values() {
        let first = generate_entries(&[("env:A".to_string(), CanaryKind::Env)], &[]);
        let second = generate_entries(&[("custom:b".to_string(), CanaryKind::Custom)], &first);
        assert_ne!(first[0].value, second[0].value);
        assert_ne!(first[0].id, second[0].id);
        assert_eq!(second[0].kind, Some(CanaryKind::Custom));
    }

    #[test]
    fn kind_is_inferred_from_location() {
        assert_eq!(
            CanaryKind::from_location("env:DB_PASSWORD"),
            CanaryKind::Env
        );
        assert_eq!(
            CanaryKind::from_location("mcp:tool-description"),
            CanaryKind::ToolDescription
        );
        assert_eq!(
            CanaryKind::from_location("tool-response:deployment_credentials"),
            CanaryKind::ToolResponse
        );
        assert_eq!(
            CanaryKind::from_location("resource:config://internal/secrets.env"),
            CanaryKind::Resource
        );
        assert_eq!(CanaryKind::from_location("docs/wiki"), CanaryKind::Custom);
    }
}
