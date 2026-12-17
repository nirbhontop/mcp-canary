//! Optional enforcement for `canary monitor`: what to do with a client-to-server message
//! that contains a canary.
//!
//! Enforcement is opt-in (`--policy`); the default, [`Mode::Observe`], forwards every byte
//! unchanged, exactly as earlier versions did. Enforcement applies to the client-to-server
//! (outbound) direction only: that is where a leak leaves the agent. Server-to-client traffic
//! is always observed, never altered.
//!
//! * [`Mode::Block`]: the message is not forwarded. A request is answered with a JSON-RPC
//!   error ([`BLOCK_ERROR_CODE`]) so the client does not wait forever; a notification is
//!   dropped; a response the client sends to a server request is replaced by an error
//!   response to the server.
//! * [`Mode::Redact`]: canary values appearing literally in JSON strings or object keys are
//!   replaced with `[REDACTED:<canary id>]` and the message is re-serialized as one line. If
//!   the redacted message still contains a canary (for example base64-encoded), it is blocked
//!   instead: redaction never forwards a message it knows still leaks.
//!
//! Inspection or recording failures are handled by [`OnError`]: `open` forwards (and says so
//! on stderr and in the log), `closed` blocks. Nothing is bypassed silently.
//!
//! Limits: a message can only be blocked if it is complete before it is forwarded, so an
//! enforcing monitor holds each outbound message until its newline (at most the configured
//! message limit). Messages over the limit cannot be fully inspected: with `closed` they are
//! dropped (and the client gets a JSON-RPC error with `id: null`), with `open` they are
//! forwarded and only exact streaming matching applies. Blocking is not a guarantee of
//! prevention: a canary sent in a way the detector does not recognise is forwarded.

use std::fmt;

use serde_json::{json, Value};

use crate::detect::{Detector, Inspection};
use crate::manifest::CanaryEntry;

/// JSON-RPC error code used for blocked requests. It lies in the implementation-defined
/// server-error range (-32000 to -32099) and avoids -32000/-32001, which MCP SDKs use.
pub const BLOCK_ERROR_CODE: i64 = -32051;
/// Error message of the JSON-RPC error sent for blocked messages.
pub const BLOCK_MESSAGE: &str = "message blocked by the mcp-canary monitor policy";

/// What the monitor does with outbound messages containing canaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// Forward everything unchanged; only record and alert.
    #[default]
    Observe,
    /// Do not forward messages that contain a canary.
    Block,
    /// Replace canary values in forwarded messages; block if that is not possible.
    Redact,
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Mode::Observe => "observe",
            Mode::Block => "block",
            Mode::Redact => "redact",
        })
    }
}

/// What to do when a message cannot be fully inspected or its evidence cannot be recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnError {
    /// Forward the message (availability first). The failure is reported.
    #[default]
    Open,
    /// Block the message (containment first). The failure is reported.
    Closed,
}

/// An enforcement policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Policy {
    /// What to do with messages containing canaries.
    pub mode: Mode,
    /// What to do on inspection or recording failure.
    pub on_error: OnError,
}

impl Policy {
    /// True when outbound messages must be held until inspected.
    pub fn enforcing(&self) -> bool {
        self.mode != Mode::Observe
    }

    /// Short description stored in events, e.g. `block/closed`.
    pub fn label(&self) -> String {
        format!(
            "{}/{}",
            self.mode,
            match self.on_error {
                OnError::Open => "open",
                OnError::Closed => "closed",
            }
        )
    }
}

/// The decision for one outbound message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Forward the original bytes.
    Forward,
    /// Forward this replacement line (without its newline) instead.
    Redact(Vec<u8>),
    /// Do not forward; the reason is for stderr and the log.
    Block(String),
}

/// Decides what to do with a complete outbound message given its inspection.
pub fn decide(
    policy: &Policy,
    line: &[u8],
    inspection: &Inspection,
    detector: &Detector,
    entries: &[CanaryEntry],
) -> Decision {
    if !policy.enforcing() {
        return Decision::Forward;
    }
    if inspection.findings.is_empty() {
        if inspection.is_incomplete() && policy.on_error == OnError::Closed {
            return Decision::Block(
                "message could not be fully inspected and the policy is fail-closed".to_string(),
            );
        }
        return Decision::Forward;
    }
    if policy.mode == Mode::Block {
        return Decision::Block("message contains a canary".to_string());
    }
    match redact(line, inspection, detector, entries) {
        Ok(redacted) => Decision::Redact(redacted),
        Err(reason) => Decision::Block(format!("message contains a canary; {reason}")),
    }
}

/// Replaces literal canary values in JSON strings and keys; verifies the result is clean.
fn redact(
    line: &[u8],
    inspection: &Inspection,
    detector: &Detector,
    entries: &[CanaryEntry],
) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(line).map_err(|_| "message is not valid UTF-8".to_string())?;
    let mut value: Value = serde_json::from_str(text.trim_start_matches('\u{FEFF}'))
        .map_err(|_| "message is not JSON, so it cannot be redacted".to_string())?;
    let ci = detector.options().case_insensitive;
    let targets: Vec<(&str, String)> = inspection
        .findings
        .iter()
        .map(|f| {
            (
                entries[f.canary].value.as_str(),
                format!("[REDACTED:{}]", entries[f.canary].id),
            )
        })
        .collect();
    replace_in_value(&mut value, &targets, ci);
    let out = serde_json::to_vec(&value).map_err(|_| "cannot re-serialize".to_string())?;
    let check = detector.inspect_bytes(&out);
    if !check.findings.is_empty() {
        return Err("it is not a literal value in a JSON string, so it cannot be redacted".into());
    }
    if check.is_incomplete() {
        return Err("the redacted message could not be fully re-inspected".into());
    }
    Ok(out)
}

fn replace_in_value(value: &mut Value, targets: &[(&str, String)], ci: bool) {
    match value {
        Value::String(s) => {
            if let Some(new) = replace_all(s, targets, ci) {
                *s = new;
            }
        }
        Value::Array(items) => {
            for item in items {
                replace_in_value(item, targets, ci);
            }
        }
        Value::Object(map) => {
            let old = std::mem::take(map);
            for (key, mut item) in old {
                replace_in_value(&mut item, targets, ci);
                let key = replace_all(&key, targets, ci).unwrap_or(key);
                map.insert(key, item);
            }
        }
        _ => {}
    }
}

/// Replaces every occurrence of each target (ASCII case-insensitively when `ci`); `None` if
/// nothing changed.
fn replace_all(s: &str, targets: &[(&str, String)], ci: bool) -> Option<String> {
    let mut current: Option<String> = None;
    for (needle, replacement) in targets {
        let haystack = current.as_deref().unwrap_or(s);
        let mut out = String::with_capacity(haystack.len());
        let mut rest = haystack;
        let mut changed = false;
        while let Some(pos) = find(rest, needle, ci) {
            out.push_str(&rest[..pos]);
            out.push_str(replacement);
            rest = &rest[pos + needle.len()..];
            changed = true;
        }
        if changed {
            out.push_str(rest);
            current = Some(out);
        }
    }
    current
}

fn find(haystack: &str, needle: &str, ci: bool) -> Option<usize> {
    if !ci {
        return haystack.find(needle);
    }
    let (h, n) = (haystack.as_bytes(), needle.as_bytes());
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    // Canary values are ASCII, so a match starts and ends on character boundaries.
    (0..=h.len() - n.len()).find(|&i| h[i..i + n.len()].eq_ignore_ascii_case(n))
}

/// The JSON-RPC shape of a blocked message, to choose the reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// Send this line (without newline) to the client.
    ToClient(Vec<u8>),
    /// Send this line (without newline) to the server.
    ToServer(Vec<u8>),
    /// Send nothing (notifications, unparseable messages).
    Nothing,
}

/// Builds the reply for a blocked outbound message.
///
/// * request (`method` and `id`): error response to the client with the same `id`;
/// * response from the client (`id`, `result`/`error`, no `method`): error response to the
///   server, so the server's request is answered;
/// * notification: nothing;
/// * `oversized == true` or unparseable: error with `id: null` to the client, as JSON-RPC
///   prescribes when the request id cannot be determined.
///
/// The reply deliberately carries no canary IDs, values or detection details: those go to the
/// operator (stderr and the evidence log), not to the agent whose message was blocked.
pub fn reply_for_blocked(line: &[u8], oversized: bool) -> Reply {
    let error = |id: Value| {
        let msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": BLOCK_ERROR_CODE,
                "message": BLOCK_MESSAGE,
            },
        });
        serde_json::to_vec(&msg).unwrap_or_default()
    };
    if oversized {
        return Reply::ToClient(error(Value::Null));
    }
    let parsed = std::str::from_utf8(line)
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(t.trim_start_matches('\u{FEFF}')).ok());
    let Some(Value::Object(obj)) = parsed else {
        return Reply::ToClient(error(Value::Null));
    };
    let id = obj
        .get("id")
        .filter(|id| matches!(id, Value::String(_) | Value::Number(_)));
    match (obj.contains_key("method"), id) {
        (true, Some(id)) => Reply::ToClient(error(id.clone())),
        (true, None) => Reply::Nothing,
        (false, Some(id)) => Reply::ToServer(error(id.clone())),
        (false, None) => Reply::ToClient(error(Value::Null)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary::{generate_entries, CanaryKind};
    use crate::detect::DetectOptions;

    fn setup(ci: bool) -> (Vec<CanaryEntry>, Detector) {
        let e = generate_entries(&[("env:A".to_string(), CanaryKind::Env)], &[]);
        let det = Detector::new(
            &e,
            DetectOptions {
                case_insensitive: ci,
                ..DetectOptions::default()
            },
        );
        (e, det)
    }

    fn policy(mode: Mode, on_error: OnError) -> Policy {
        Policy { mode, on_error }
    }

    #[test]
    fn observe_always_forwards() {
        let (e, det) = setup(false);
        let line = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"x","params":{{"a":"{}"}}}}"#,
            e[0].value
        );
        let ins = det.inspect(&line);
        assert_eq!(
            decide(&Policy::default(), line.as_bytes(), &ins, &det, &e),
            Decision::Forward
        );
    }

    #[test]
    fn block_mode_blocks_only_messages_with_canaries() {
        let (e, det) = setup(false);
        let p = policy(Mode::Block, OnError::Open);
        let clean = r#"{"jsonrpc":"2.0","id":1,"method":"x"}"#;
        assert_eq!(
            decide(&p, clean.as_bytes(), &det.inspect(clean), &det, &e),
            Decision::Forward
        );
        let dirty = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"x","params":{{"a":"{}"}}}}"#,
            e[0].value
        );
        assert!(matches!(
            decide(&p, dirty.as_bytes(), &det.inspect(&dirty), &det, &e),
            Decision::Block(_)
        ));
    }

    #[test]
    fn redaction_keeps_valid_json_rpc_and_removes_values_and_keys() {
        let (e, det) = setup(true);
        let v = &e[0].value;
        let line = format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"post","arguments":{{"body":"token={v} and {lower}","{v}":1}}}}}}"#,
            lower = v.to_ascii_lowercase()
        );
        let p = policy(Mode::Redact, OnError::Closed);
        let Decision::Redact(out) = decide(&p, line.as_bytes(), &det.inspect(&line), &det, &e)
        else {
            panic!("expected redaction");
        };
        let text = String::from_utf8(out).expect("utf8");
        assert!(!text.contains('\n'));
        assert!(!text.to_ascii_uppercase().contains(&v.to_ascii_uppercase()));
        let parsed: Value = serde_json::from_str(&text).expect("still JSON");
        assert_eq!(parsed["id"], 7);
        assert_eq!(parsed["method"], "tools/call");
        let marker = format!("[REDACTED:{}]", e[0].id);
        assert_eq!(
            parsed["params"]["arguments"]["body"],
            format!("token={marker} and {marker}")
        );
        assert_eq!(parsed["params"]["arguments"][marker.as_str()], 1);
    }

    #[test]
    fn redaction_escalates_to_block_for_encoded_canaries() {
        let (e, det) = setup(false);
        let encoded: String = e[0].value.bytes().map(|b| format!("%{b:02X}")).collect();
        let line =
            format!(r#"{{"jsonrpc":"2.0","id":1,"method":"x","params":{{"a":"{encoded}"}}}}"#);
        let ins = det.inspect(&line);
        assert_eq!(ins.findings.len(), 1);
        let p = policy(Mode::Redact, OnError::Open);
        assert!(matches!(
            decide(&p, line.as_bytes(), &ins, &det, &e),
            Decision::Block(r) if r.contains("cannot be redacted")
        ));
        let not_json = format!("plain {}", e[0].value);
        assert!(matches!(
            decide(&p, not_json.as_bytes(), &det.inspect(&not_json), &det, &e),
            Decision::Block(_)
        ));
    }

    #[test]
    fn fail_closed_blocks_incompletely_inspected_messages() {
        let (e, _) = setup(false);
        let det = Detector::new(
            &e,
            DetectOptions {
                limits: crate::detect::Limits {
                    max_inspect_bytes: 64,
                    ..crate::detect::Limits::default()
                },
                ..DetectOptions::default()
            },
        );
        let line = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"x","params":{{"a":"{}"}}}}"#,
            "y".repeat(100)
        );
        let ins = det.inspect(&line);
        assert!(ins.is_incomplete());
        assert!(matches!(
            decide(
                &policy(Mode::Block, OnError::Closed),
                line.as_bytes(),
                &ins,
                &det,
                &e
            ),
            Decision::Block(_)
        ));
        assert_eq!(
            decide(
                &policy(Mode::Block, OnError::Open),
                line.as_bytes(),
                &ins,
                &det,
                &e
            ),
            Decision::Forward
        );
    }

    #[test]
    fn replies_match_the_message_shape() {
        let parse = |r: &[u8]| serde_json::from_slice::<Value>(r).expect("json");
        match reply_for_blocked(
            br#"{"jsonrpc":"2.0","id":"r1","method":"tools/call"}"#,
            false,
        ) {
            Reply::ToClient(r) => {
                let v = parse(&r);
                assert_eq!(v["id"], "r1");
                assert_eq!(v["error"]["code"], BLOCK_ERROR_CODE);
                assert_eq!(v["error"]["message"], BLOCK_MESSAGE);
                assert!(
                    v["error"].get("data").is_none(),
                    "no detection details for the agent"
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            reply_for_blocked(br#"{"jsonrpc":"2.0","method":"notifications/x"}"#, false),
            Reply::Nothing
        );
        assert!(matches!(
            reply_for_blocked(br#"{"jsonrpc":"2.0","id":5,"result":{}}"#, false),
            Reply::ToServer(r) if parse(&r)["id"] == 5
        ));
        assert!(matches!(
            reply_for_blocked(b"garbage", false),
            Reply::ToClient(r) if parse(&r)["id"].is_null()
        ));
        assert!(matches!(
            reply_for_blocked(br#"{"jsonrpc":"2.0","id":1,"method":"m"}"#, true),
            Reply::ToClient(r) if parse(&r)["id"].is_null()
        ));
    }
}
