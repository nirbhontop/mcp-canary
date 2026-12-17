//! Checkpoints: trusted reference points for the evidence chain, optionally Ed25519-signed.
//!
//! A checkpoint records "after record `seq` the chain head was `head`". Kept somewhere an
//! attacker cannot write (another machine, a ticket, a WORM bucket), checkpoints make
//! truncation, deletion and wholesale rewriting of the log detectable: verification
//! anchors the chain at every checkpoint ([`crate::events::Anchor`]).
//!
//! # What signing adds, and what it does not
//!
//! The hash chain alone gives *integrity relative to a trusted head*: it says nothing about
//! who wrote the log. A signed checkpoint adds *authenticity of the checkpoint*: whoever
//! holds the private key vouched for that head at that time. It does not prove that the
//! events themselves are true, and it does not protect records written after the last
//! checkpoint. If the private key is readable by the attacker (for example, stored next to
//! the log), signatures prove nothing; `canary checkpoint` warns when the key sits in the
//! same directory as the log.
//!
//! # Formats
//!
//! Private key file (created by `canary keygen`, never overwritten, mode 0600 on Unix):
//! `mcp-canary-ed25519-private-v1 <64 hex chars of the 32-byte seed>\n`.
//! Public key file: `mcp-canary-ed25519-public-v1 <64 hex chars>\n`.
//! The key ID is the first 16 hex characters of SHA-256 over the 32 public-key bytes.
//!
//! Checkpoint file: JSON Lines, one canonical object per line:
//! `{"head":..,"key_id":..,"kind":"checkpoint","log":..,"seq":..,"sig":..,"ts_utc":..,"v":1}`.
//! `key_id` and `sig` are absent for unsigned checkpoints. The signature is Ed25519 over
//! `mcp-canary checkpoint v1\n` followed by the canonical JSON of the object without `sig`.
//! Keys are never generated or replaced during verification.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Value};
use thiserror::Error;

use crate::events::{canonical_json, hex_lower, now_utc, sha256_hex, verify_log, Anchor};
use crate::fsutil::{create_new_file, ensure_private_dir, parent_dir, reject_symlink};

const PRIVATE_TAG: &str = "mcp-canary-ed25519-private-v1";
const PUBLIC_TAG: &str = "mcp-canary-ed25519-public-v1";
const SIGNING_DOMAIN: &[u8] = b"mcp-canary checkpoint v1\n";
const CHECKPOINT_VERSION: u64 = 1;
const MAX_KEY_FILE_BYTES: u64 = 512;
const MAX_CHECKPOINT_LINE: u64 = 4096;
/// Most checkpoints read from one file.
pub const MAX_CHECKPOINTS: usize = 1_000_000;

/// Default checkpoint file for an events log: `<stem>.checkpoints.jsonl` next to it.
pub fn default_checkpoint_path(events: &Path) -> PathBuf {
    let stem = events
        .file_stem()
        .map_or_else(|| "events".into(), |s| s.to_string_lossy().into_owned());
    events.with_file_name(format!("{stem}.checkpoints.jsonl"))
}

/// Creates a new key pair: the private key at `private`, the public key at `private` + `.pub`.
/// Refuses to overwrite either file. Returns the public key path and key ID.
pub fn keygen(private: &Path) -> Result<(PathBuf, String)> {
    let public = PathBuf::from(format!("{}.pub", private.display()));
    for path in [private, public.as_path()] {
        reject_symlink(path)?;
        if fs::symlink_metadata(path).is_ok() {
            bail!(
                "{} already exists; refusing to replace a key",
                path.display()
            );
        }
    }
    ensure_private_dir(parent_dir(private))?;
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let key = SigningKey::from_bytes(&seed);
    seed.fill(0);
    let verifying = key.verifying_key();
    let mut file = create_new_file(private, true)
        .with_context(|| format!("cannot create private key {}", private.display()))?;
    file.write_all(format!("{PRIVATE_TAG} {}\n", hex_lower(&key.to_bytes())).as_bytes())
        .and_then(|()| file.sync_all())
        .with_context(|| format!("cannot write private key {}", private.display()))?;
    let mut file = create_new_file(&public, false)
        .with_context(|| format!("cannot create public key {}", public.display()))?;
    file.write_all(format!("{PUBLIC_TAG} {}\n", hex_lower(verifying.as_bytes())).as_bytes())
        .and_then(|()| file.sync_all())
        .with_context(|| format!("cannot write public key {}", public.display()))?;
    Ok((public, key_id(&verifying)))
}

/// The key ID of a public key.
pub fn key_id(key: &VerifyingKey) -> String {
    sha256_hex(key.as_bytes())[..16].to_string()
}

fn read_key_file(path: &Path, tag: &str) -> Result<[u8; 32]> {
    reject_symlink(path)?;
    let mut text = String::new();
    fs::File::open(path)
        .and_then(|f| f.take(MAX_KEY_FILE_BYTES).read_to_string(&mut text))
        .with_context(|| format!("cannot read key file {}", path.display()))?;
    let Some(hex) = text
        .trim_end()
        .strip_prefix(tag)
        .and_then(|r| r.strip_prefix(' '))
    else {
        bail!("{} is not a {tag} key file", path.display());
    };
    let bytes = decode_hex(hex)
        .filter(|b| b.len() == 32)
        .with_context(|| format!("{} does not hold a 32-byte key", path.display()))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Loads a private key written by [`keygen`].
pub fn load_signing_key(path: &Path) -> Result<SigningKey> {
    let mut seed = read_key_file(path, PRIVATE_TAG)?;
    let key = SigningKey::from_bytes(&seed);
    seed.fill(0);
    Ok(key)
}

/// Loads a public key written by [`keygen`].
pub fn load_verifying_key(path: &Path) -> Result<VerifyingKey> {
    let bytes = read_key_file(path, PUBLIC_TAG)?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|_| anyhow::anyhow!("{} holds an invalid Ed25519 public key", path.display()))
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// A checkpoint that was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// Sequence number of the checkpointed head.
    pub seq: u64,
    /// The head hash.
    pub head: String,
    /// Key ID, when signed.
    pub key_id: Option<String>,
}

/// Verifies the whole chain of `events`, then appends a checkpoint of its head to
/// `checkpoints`, signed when `key` is given. Refuses to checkpoint a broken or empty chain.
pub fn write_checkpoint(
    events: &Path,
    checkpoints: &Path,
    key: Option<&SigningKey>,
) -> Result<Written> {
    let report = verify_log(events, None)?;
    if let Some(failure) = &report.failure {
        bail!("refusing to checkpoint a chain that fails verification: {failure}");
    }
    let Some(head) = report.head.clone() else {
        bail!("refusing to checkpoint an empty events log");
    };
    let log = events
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let mut record = json!({
        "v": CHECKPOINT_VERSION,
        "kind": "checkpoint",
        "ts_utc": now_utc(),
        "log": log,
        "seq": report.head_seq,
        "head": head,
    });
    let id = key.map(|k| key_id(&k.verifying_key()));
    if let (Some(k), Some(id)) = (key, &id) {
        record["key_id"] = Value::String(id.clone());
        let sig = k.sign(&signing_bytes(&record));
        record["sig"] = Value::String(hex_lower(&sig.to_bytes()));
    }
    reject_symlink(checkpoints)?;
    ensure_private_dir(parent_dir(checkpoints))?;
    let mut options = OpenOptions::new();
    // Read access too: Windows cannot lock a handle opened for appending only.
    options.read(true).append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(checkpoints)
        .with_context(|| format!("cannot open {}", checkpoints.display()))?;
    file.lock()
        .with_context(|| format!("cannot lock {}", checkpoints.display()))?;
    file.write_all(format!("{}\n", canonical_json(&record)).as_bytes())
        .and_then(|()| file.sync_data())
        .with_context(|| format!("cannot write {}", checkpoints.display()))?;
    Ok(Written {
        seq: report.head_seq,
        head,
        key_id: id,
    })
}

fn signing_bytes(record: &Value) -> Vec<u8> {
    let mut unsigned = record.clone();
    if let Some(obj) = unsigned.as_object_mut() {
        obj.remove("sig");
    }
    let mut bytes = SIGNING_DOMAIN.to_vec();
    bytes.extend_from_slice(canonical_json(&unsigned).as_bytes());
    bytes
}

/// Why a checkpoint file cannot be trusted.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CheckpointError {
    /// A line is not a valid checkpoint.
    #[error("checkpoint line {line}: malformed ({reason})")]
    Malformed {
        /// 1-based line number.
        line: u64,
        /// What is wrong.
        reason: String,
    },
    /// A checkpoint has no signature but signatures are required.
    #[error("checkpoint line {line}: not signed, but --require-signed was given")]
    Unsigned {
        /// 1-based line number.
        line: u64,
    },
    /// A checkpoint is signed by a key other than the trusted public key.
    #[error("checkpoint line {line}: signed by key {found}, not the trusted key {expected}")]
    UnknownKey {
        /// 1-based line number.
        line: u64,
        /// Trusted key ID.
        expected: String,
        /// Key ID in the checkpoint.
        found: String,
    },
    /// The signature does not verify.
    #[error("checkpoint line {line}: invalid signature (checkpoint altered or forged)")]
    BadSignature {
        /// 1-based line number.
        line: u64,
    },
    /// A signed checkpoint was found but no public key was given to check it.
    #[error("checkpoint line {line}: signed, but no --public-key was given to verify it")]
    NoKey {
        /// 1-based line number.
        line: u64,
    },
}

/// The checkpoints of a file, as anchors, with how many were signature-verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoints {
    /// One anchor per checkpoint, in file order.
    pub anchors: Vec<Anchor>,
    /// Checkpoints whose signature verified against the trusted key.
    pub signed: usize,
}

/// Reads and authenticates a checkpoint file.
///
/// With `key`, every signed checkpoint must verify against it; with `require_signed`, every
/// checkpoint must be signed. Signed checkpoints without a `key` are an error rather than
/// being silently trusted as unsigned.
pub fn read_checkpoints(
    path: &Path,
    key: Option<&VerifyingKey>,
    require_signed: bool,
) -> Result<Result<Checkpoints, CheckpointError>> {
    reject_symlink(path)?;
    let file = fs::File::open(path)
        .with_context(|| format!("cannot open checkpoint file {}", path.display()))?;
    let mut reader = BufReader::new(file);
    let trusted_id = key.map(key_id);
    let mut out = Checkpoints {
        anchors: Vec::new(),
        signed: 0,
    };
    let mut line = 0u64;
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = (&mut reader)
            .take(MAX_CHECKPOINT_LINE + 1)
            .read_until(b'\n', &mut buf)
            .with_context(|| format!("cannot read {}", path.display()))?;
        if n == 0 {
            return Ok(Ok(out));
        }
        line += 1;
        let malformed = |reason: &str| CheckpointError::Malformed {
            line,
            reason: reason.to_string(),
        };
        if out.anchors.len() >= MAX_CHECKPOINTS {
            return Ok(Err(malformed("too many checkpoints")));
        }
        let Some(body) = buf.strip_suffix(b"\n") else {
            return Ok(Err(malformed("unterminated or overlong line")));
        };
        let Ok(record) = serde_json::from_slice::<Value>(body) else {
            return Ok(Err(malformed("not valid JSON")));
        };
        if canonical_json(&record).as_bytes() != body {
            return Ok(Err(malformed("not in canonical form")));
        }
        let field = |name: &str| record.get(name);
        if field("v").and_then(Value::as_u64) != Some(CHECKPOINT_VERSION)
            || field("kind").and_then(Value::as_str) != Some("checkpoint")
        {
            return Ok(Err(malformed("not a version-1 checkpoint")));
        }
        let (Some(seq), Some(head)) = (
            field("seq").and_then(Value::as_u64),
            field("head").and_then(Value::as_str),
        ) else {
            return Ok(Err(malformed("missing seq or head")));
        };
        if head.len() != 64 || !head.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(Err(malformed("head is not a SHA-256 hex digest")));
        }
        match (field("sig").and_then(Value::as_str), &trusted_id, key) {
            (None, _, _) if require_signed => return Ok(Err(CheckpointError::Unsigned { line })),
            (None, _, _) => {}
            (Some(_), None, _) | (Some(_), _, None) => {
                return Ok(Err(CheckpointError::NoKey { line }))
            }
            (Some(sig_hex), Some(trusted), Some(vk)) => {
                let found = field("key_id").and_then(Value::as_str).unwrap_or("");
                if found != trusted {
                    return Ok(Err(CheckpointError::UnknownKey {
                        line,
                        expected: trusted.clone(),
                        found: found.to_string(),
                    }));
                }
                let Some(sig) = decode_hex(sig_hex).and_then(|b| <[u8; 64]>::try_from(b).ok())
                else {
                    return Ok(Err(CheckpointError::BadSignature { line }));
                };
                let sig = Signature::from_bytes(&sig);
                if vk.verify_strict(&signing_bytes(&record), &sig).is_err() {
                    return Ok(Err(CheckpointError::BadSignature { line }));
                }
                out.signed += 1;
            }
        }
        out.anchors.push(Anchor {
            seq,
            hash: head.to_ascii_lowercase(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{
        segment_paths, verify_chain, Direction, Event, EventKind, EventLog, IntegrityError,
    };

    fn log_with(n: u64) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("events.jsonl");
        let log = EventLog::open(&path).expect("open");
        for i in 0..n {
            log.append(&mut [Event::new(EventKind::Detection, Direction::Outbound, i)])
                .expect("append");
        }
        (dir, path)
    }

    #[test]
    fn keygen_refuses_to_overwrite_and_round_trips() {
        let dir = tempfile::tempdir().expect("tempdir");
        let private = dir.path().join("keys").join("canary.key");
        let (public, id) = keygen(&private).expect("keygen");
        assert!(keygen(&private).is_err(), "never replaces an existing key");
        let sk = load_signing_key(&private).expect("private");
        let vk = load_verifying_key(&public).expect("public");
        assert_eq!(sk.verifying_key(), vk);
        assert_eq!(key_id(&vk), id);
        assert!(load_verifying_key(&private).is_err(), "tags are checked");
        assert!(load_signing_key(&public).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&private).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn signed_checkpoints_verify_and_tampering_is_detected() {
        let (dir, events) = log_with(3);
        let private = dir.path().join("k").join("signing.key");
        let (public, _) = keygen(&private).expect("keygen");
        let sk = load_signing_key(&private).expect("sk");
        let vk = load_verifying_key(&public).expect("vk");
        let cps = default_checkpoint_path(&events);
        let w = write_checkpoint(&events, &cps, Some(&sk)).expect("checkpoint");
        assert_eq!(w.seq, 3);
        let read = read_checkpoints(&cps, Some(&vk), true)
            .expect("io")
            .expect("valid");
        assert_eq!((read.anchors.len(), read.signed), (1, 1));
        let files = segment_paths(&events).expect("segments");
        assert_eq!(
            verify_chain(&files, None, &read.anchors)
                .expect("v")
                .failure,
            None
        );

        // Altering the checkpoint (moving it to a different head) breaks the signature.
        let text = fs::read_to_string(&cps).expect("read");
        let forged = text.replace(&w.head, &"a".repeat(64));
        fs::write(&cps, &forged).expect("write");
        assert_eq!(
            read_checkpoints(&cps, Some(&vk), true).expect("io"),
            Err(CheckpointError::BadSignature { line: 1 })
        );
        // Signed checkpoints are not accepted without a key to check them.
        fs::write(&cps, &text).expect("restore");
        assert_eq!(
            read_checkpoints(&cps, None, false).expect("io"),
            Err(CheckpointError::NoKey { line: 1 })
        );
        // A different key is rejected by key ID.
        let other = dir.path().join("k").join("other.key");
        let (other_pub, _) = keygen(&other).expect("keygen");
        let other_vk = load_verifying_key(&other_pub).expect("vk");
        assert!(matches!(
            read_checkpoints(&cps, Some(&other_vk), true).expect("io"),
            Err(CheckpointError::UnknownKey { line: 1, .. })
        ));
    }

    #[test]
    fn unsigned_checkpoints_anchor_truncation_but_fail_require_signed() {
        let (_dir, events) = log_with(4);
        let cps = default_checkpoint_path(&events);
        write_checkpoint(&events, &cps, None).expect("checkpoint");
        assert_eq!(
            read_checkpoints(&cps, None, true).expect("io"),
            Err(CheckpointError::Unsigned { line: 1 })
        );
        let read = read_checkpoints(&cps, None, false)
            .expect("io")
            .expect("ok");
        // Drop the last record: the chain is still internally consistent...
        let text = fs::read_to_string(&events).expect("read");
        let kept: Vec<&str> = text.lines().take(3).collect();
        fs::write(&events, format!("{}\n", kept.join("\n"))).expect("truncate");
        assert_eq!(verify_log(&events, None).expect("v").failure, None);
        // ...but not with the checkpoint.
        let files = segment_paths(&events).expect("segments");
        assert_eq!(
            verify_chain(&files, None, &read.anchors)
                .expect("v")
                .failure,
            Some(IntegrityError::AnchorBeyondEnd { seq: 4, last: 3 })
        );
    }

    #[test]
    fn broken_or_empty_chains_are_not_checkpointed() {
        let (_dir, events) = log_with(2);
        let cps = default_checkpoint_path(&events);
        let text = fs::read_to_string(&events).expect("read");
        fs::write(&events, text.replace("\"line_no\":1", "\"line_no\":5")).expect("tamper");
        assert!(write_checkpoint(&events, &cps, None).is_err());
        assert!(fs::symlink_metadata(&cps).is_err());
    }

    #[test]
    fn malformed_checkpoint_files_are_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cps = dir.path().join("c.jsonl");
        for bad in [
            "not json\n",
            "{\"head\":\"x\",\"kind\":\"checkpoint\",\"seq\":1,\"v\":1}\n",
            "{ \"v\":1}\n",
            "{\"head\":\"00\",\"kind\":\"checkpoint\",\"seq\":1,\"v\":1}",
        ] {
            fs::write(&cps, bad).expect("write");
            assert!(
                matches!(
                    read_checkpoints(&cps, None, false).expect("io"),
                    Err(CheckpointError::Malformed { line: 1, .. })
                ),
                "{bad}"
            );
        }
    }
}
