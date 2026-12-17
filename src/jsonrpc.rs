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
}

impl MessageInfo {
    /// Info for a message that could not be parsed.
    pub fn unparsed() -> Self {
        Self {
            kind: MessageKind::Unparsed,
            method: None,
            id: None,
            tool: None,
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
    MessageInfo {
        kind,
        method,
        id,
        tool,
    }
}

/// Remembers recent requests so responses can be attributed to a method and tool.
///
/// Bounded: when more than `capacity` requests are outstanding, the oldest is forgotten.
#[derive(Debug)]
pub struct RequestTracker {
    capacity: usize,
    pending: HashMap<(Direction, String), (String, Option<String>)>,
    order: VecDeque<(Direction, String)>,
}

impl RequestTracker {
    /// Creates a tracker that remembers at most `capacity` outstanding requests.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            pending: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Records requests and fills in method and tool on responses, in place.
    pub fn observe(&mut self, direction: Direction, info: &mut MessageInfo) {
        match info.kind {
            MessageKind::Request => {
                if let (Some(id), Some(method)) = (&info.id, &info.method) {
                    let key = (direction, id.clone());
                    if self.pending.len() >= self.capacity && !self.pending.contains_key(&key) {
                        while let Some(old) = self.order.pop_front() {
                            if self.pending.remove(&old).is_some() {
                                break;
                            }
                        }
                    }
                    self.order.push_back(key.clone());
                    self.pending
                        .insert(key, (method.clone(), info.tool.clone()));
                }
            }
            MessageKind::Response | MessageKind::ErrorResponse => {
                if let Some(id) = &info.id {
                    let key = (direction.opposite(), id.clone());
                    if let Some((method, tool)) = self.pending.remove(&key) {
                        info.method = Some(method);
                        info.tool = tool;
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
