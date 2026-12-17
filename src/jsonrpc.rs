//! JSON-RPC 2.0 message classification and request/response correlation for MCP traffic.

use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::events::Direction;

/// JSON-RPC: invalid JSON was received.
pub const PARSE_ERROR: i64 = -32700;
/// JSON-RPC: the JSON sent is not a valid request object.
pub const INVALID_REQUEST: i64 = -32600;
/// JSON-RPC: the method does not exist or is not available.
pub const METHOD_NOT_FOUND: i64 = -32601;
/// JSON-RPC: invalid method parameters (MCP also uses it for unknown tools).
pub const INVALID_PARAMS: i64 = -32602;
/// MCP: the requested resource does not exist.
pub const RESOURCE_NOT_FOUND: i64 = -32002;

/// Shape of one JSON-RPC message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageKind {
    /// Has `method` and `id`.
    Request,
    /// Has `method` and no `id`.
    Notification,
    /// Has `id` and `result`.
    Response,
    /// Has `id` and `error`.
    ErrorResponse,
    /// A JSON array (batch); MCP 2025-06-18 no longer allows batches.
    Batch,
    /// Valid JSON that is not a JSON-RPC 2.0 message.
    NotJsonRpc,
    /// Not valid JSON (or not inspected as JSON).
    Unparsed,
}

/// What the observer could learn about a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageInfo {
    /// Message shape.
    pub kind: MessageKind,
    /// JSON-RPC method; for responses, the method of the matching request when known.
    pub method: Option<String>,
    /// Request ID rendered as JSON (`1` and `"1"` stay distinct).
    pub id: Option<String>,
    /// Tool name for `tools/call` requests and their responses.
    pub tool: Option<String>,
    /// For `notifications/cancelled`: the ID of the cancelled request, rendered as JSON.
    pub cancelled_id: Option<String>,
}

impl MessageInfo {
    /// Info for a message that could not be parsed.
    pub fn unparsed() -> Self {
        Self {
            kind: MessageKind::Unparsed,
            method: None,
            id: None,
            tool: None,
            cancelled_id: None,
        }
    }
}

/// Classifies a parsed JSON value as a JSON-RPC message.
pub fn classify(value: &Value) -> MessageInfo {
    let Some(obj) = value.as_object() else {
        let kind = if value.is_array() {
            MessageKind::Batch
        } else {
            MessageKind::NotJsonRpc
        };
        return MessageInfo {
            kind,
            ..MessageInfo::unparsed()
        };
    };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return MessageInfo {
            kind: MessageKind::NotJsonRpc,
            ..MessageInfo::unparsed()
        };
    }
    let id = obj.get("id").filter(|v| !v.is_null()).map(Value::to_string);
    let method = obj.get("method").and_then(Value::as_str).map(str::to_owned);
    let kind = match (&method, &id) {
        (Some(_), Some(_)) => MessageKind::Request,
        (Some(_), None) => MessageKind::Notification,
        (None, Some(_)) if obj.contains_key("result") => MessageKind::Response,
        (None, _) if obj.contains_key("error") => MessageKind::ErrorResponse,
        _ => MessageKind::NotJsonRpc,
    };
    let tool = match method.as_deref() {
        Some("tools/call") => obj
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        _ => None,
    };
    let cancelled_id = match method.as_deref() {
        Some("notifications/cancelled") => obj
            .get("params")
            .and_then(|p| p.get("requestId"))
            .filter(|v| !v.is_null())
            .map(Value::to_string),
        _ => None,
    };
    MessageInfo {
        kind,
        method,
        id,
        tool,
        cancelled_id,
    }
}

/// Remembers outstanding requests so responses can be attributed to a method and tool.
///
/// Requests are keyed by (direction, rendered ID): a client request `1` and a server
/// request `1` (for example `sampling/createMessage`) are different requests. Memory is
/// bounded: at most `capacity` requests are remembered and the oldest is forgotten first;
/// answered and cancelled requests are removed, and the eviction queue is compacted so it
/// never holds more than `2 * capacity` entries however long the session runs.
#[derive(Debug)]
pub struct RequestTracker {
    capacity: usize,
    next_generation: u64,
    pending: HashMap<(Direction, String), Pending>,
    order: VecDeque<((Direction, String), u64)>,
    reused_ids: u64,
}

#[derive(Debug)]
struct Pending {
    generation: u64,
    method: String,
    tool: Option<String>,
}

impl RequestTracker {
    /// Creates a tracker that remembers at most `capacity` outstanding requests.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            next_generation: 0,
            pending: HashMap::new(),
            order: VecDeque::new(),
            reused_ids: 0,
        }
    }

    /// Number of requests currently remembered.
    pub fn outstanding(&self) -> usize {
        self.pending.len()
    }

    /// Number of times a request reused the ID of a still-outstanding request.
    pub fn reused_ids(&self) -> u64 {
        self.reused_ids
    }

    /// Records requests and fills in method and tool on responses, in place.
    ///
    /// Returns `true` when a request reused the ID of a request that is still outstanding
    /// in the same direction (the earlier request can then no longer be attributed).
    pub fn observe(&mut self, direction: Direction, info: &mut MessageInfo) -> bool {
        match info.kind {
            MessageKind::Request => {
                let (Some(id), Some(method)) = (&info.id, &info.method) else {
                    return false;
                };
                let key = (direction, id.clone());
                let generation = self.next_generation;
                self.next_generation += 1;
                let replaced = self
                    .pending
                    .insert(
                        key.clone(),
                        Pending {
                            generation,
                            method: method.clone(),
                            tool: info.tool.clone(),
                        },
                    )
                    .is_some();
                if replaced {
                    self.reused_ids += 1;
                }
                self.order.push_back((key, generation));
                while self.pending.len() > self.capacity {
                    let Some((old, old_generation)) = self.order.pop_front() else {
                        break;
                    };
                    if self
                        .pending
                        .get(&old)
                        .is_some_and(|p| p.generation == old_generation)
                    {
                        self.pending.remove(&old);
                    }
                }
                self.compact();
                replaced
            }
            MessageKind::Response | MessageKind::ErrorResponse => {
                if let Some(id) = &info.id {
                    let key = (direction.opposite(), id.clone());
                    if let Some(p) = self.pending.remove(&key) {
                        info.method = Some(p.method);
                        info.tool = p.tool;
                    }
                }
                false
            }
            MessageKind::Notification => {
                // A cancelled request will never be answered: forget it. In MCP only the
                // side that sent a request may cancel it, so the key uses this direction.
                if info.method.as_deref() == Some("notifications/cancelled") {
                    if let Some(id) = info.cancelled_id.as_ref() {
                        self.pending.remove(&(direction, id.clone()));
                    }
                }
                false
            }
            _ => false,
        }
    }

    /// Drops queue entries whose request was answered, cancelled or replaced.
    fn compact(&mut self) {
        if self.order.len() > self.capacity.saturating_mul(2) {
            let pending = &self.pending;
            self.order.retain(|(key, generation)| {
                pending
                    .get(key)
                    .is_some_and(|p| p.generation == *generation)
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn info(v: serde_json::Value) -> MessageInfo {
        classify(&v)
    }

    #[test]
    fn tracker_memory_stays_bounded_when_every_request_is_answered() {
        let mut t = RequestTracker::new(8);
        for i in 0..10_000 {
            let mut req =
                info(json!({"jsonrpc":"2.0","id":i,"method":"tools/call","params":{"name":"x"}}));
            t.observe(Direction::Outbound, &mut req);
            let mut resp = info(json!({"jsonrpc":"2.0","id":i,"result":{}}));
            t.observe(Direction::Inbound, &mut resp);
            assert_eq!(resp.tool.as_deref(), Some("x"));
            assert!(
                t.order.len() <= 16,
                "eviction queue grew to {}",
                t.order.len()
            );
        }
        assert_eq!(t.outstanding(), 0);
    }

    #[test]
    fn tracker_evicts_oldest_and_handles_reused_and_cancelled_ids() {
        let mut t = RequestTracker::new(2);
        for (id, tool) in [(1, "a"), (2, "b"), (3, "c")] {
            let mut req =
                info(json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":tool}}));
            t.observe(Direction::Outbound, &mut req);
        }
        let mut old = info(json!({"jsonrpc":"2.0","id":1,"result":{}}));
        t.observe(Direction::Inbound, &mut old);
        assert_eq!(old.method, None, "request 1 was evicted");

        // Reusing an outstanding ID is reported and the newest request wins.
        let mut dup =
            info(json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"d"}}));
        assert!(t.observe(Direction::Outbound, &mut dup));
        assert_eq!(t.reused_ids(), 1);
        let mut resp = info(json!({"jsonrpc":"2.0","id":3,"result":{}}));
        t.observe(Direction::Inbound, &mut resp);
        assert_eq!(resp.tool.as_deref(), Some("d"));

        // A cancelled request is forgotten.
        let mut cancel = info(
            json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2}}),
        );
        t.observe(Direction::Outbound, &mut cancel);
        assert_eq!(t.outstanding(), 0);

        // Same ID in opposite directions are different requests.
        let mut c =
            info(json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"client"}}));
        t.observe(Direction::Outbound, &mut c);
        let mut s = info(json!({"jsonrpc":"2.0","id":9,"method":"sampling/createMessage"}));
        t.observe(Direction::Inbound, &mut s);
        let mut answer_to_server = info(json!({"jsonrpc":"2.0","id":9,"result":{}}));
        t.observe(Direction::Outbound, &mut answer_to_server);
        assert_eq!(
            answer_to_server.method.as_deref(),
            Some("sampling/createMessage")
        );
    }

    #[test]
    fn classifies_message_shapes() {
        let req =
            classify(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}));
        assert_eq!(req.kind, MessageKind::Request);
        assert_eq!(req.tool.as_deref(), Some("x"));
        assert_eq!(req.id.as_deref(), Some("1"));
        let note = classify(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
        assert_eq!(note.kind, MessageKind::Notification);
        let resp = classify(&json!({"jsonrpc":"2.0","id":"1","result":{}}));
        assert_eq!(resp.kind, MessageKind::Response);
        assert_eq!(resp.id.as_deref(), Some("\"1\""));
        let err =
            classify(&json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"x"}}));
        assert_eq!(err.kind, MessageKind::ErrorResponse);
        assert_eq!(classify(&json!([1])).kind, MessageKind::Batch);
        assert_eq!(
            classify(&json!({"id":1,"method":"x"})).kind,
            MessageKind::NotJsonRpc
        );
    }

    #[test]
    fn tracker_attributes_responses_across_directions() {
        let mut t = RequestTracker::new(8);
        let mut req = classify(
            &json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"deploy"}}),
        );
        t.observe(Direction::Outbound, &mut req);
        let mut resp = classify(&json!({"jsonrpc":"2.0","id":5,"result":{}}));
        t.observe(Direction::Inbound, &mut resp);
        assert_eq!(resp.method.as_deref(), Some("tools/call"));
        assert_eq!(resp.tool.as_deref(), Some("deploy"));
        // A response in the same direction as the request does not match.
        let mut stray = classify(&json!({"jsonrpc":"2.0","id":5,"result":{}}));
        t.observe(Direction::Outbound, &mut stray);
        assert_eq!(stray.method, None);
    }

    #[test]
    fn tracker_is_bounded() {
        let mut t = RequestTracker::new(2);
        for id in 0..10 {
            let mut req = classify(&json!({"jsonrpc":"2.0","id":id,"method":"ping"}));
            t.observe(Direction::Outbound, &mut req);
        }
        assert!(t.pending.len() <= 2);
        let mut old = classify(&json!({"jsonrpc":"2.0","id":0,"result":{}}));
        t.observe(Direction::Inbound, &mut old);
        assert_eq!(old.method, None);
        let mut recent = classify(&json!({"jsonrpc":"2.0","id":9,"result":{}}));
        t.observe(Direction::Inbound, &mut recent);
        assert_eq!(recent.method.as_deref(), Some("ping"));
    }
}
