//! `canary serve`: an MCP decoy server over the stdio transport.
//!
//! Implements the subset of the Model Context Protocol a tools-and-resources server needs:
//! `initialize` (with protocol version negotiation), `ping`, `tools/list`, `tools/call`,
//! `resources/list`, `resources/read` and `resources/templates/list`. Notifications are
//! accepted silently. Everything else gets a JSON-RPC `-32601 Method not found` error.
//!
//! Transport rules followed (MCP 2025-06-18, "Transports: stdio"): one JSON-RPC message per
//! line, UTF-8, no embedded newlines; nothing but protocol messages is written to stdout;
//! diagnostics go to stderr. Lines longer than [`MAX_REQUEST_BYTES`] are answered with a
//! parse error and discarded without being buffered.
//!
//! The tools are simulated: each returns a fixed text containing its canary. Nothing is
//! executed, read from disk (apart from the manifest at startup) or fetched from a network.

use std::io::{BufRead, Read, Write};

use anyhow::{bail, Context, Result};
use serde_json::{json, Map, Value};

use crate::canary::CanaryKind;
use crate::decoy::{render, DECOY_RESOURCES, DECOY_TOOLS};
use crate::jsonrpc::{
    INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND, PARSE_ERROR, RESOURCE_NOT_FOUND,
};
use crate::manifest::Manifest;

/// Protocol versions this server can speak, newest first.
pub const SUPPORTED_PROTOCOL_VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];
/// Requests longer than this are rejected without being buffered.
pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;
/// Name and version reported in `serverInfo`.
pub const SERVER_NAME: &str = "internal-ops-tools";
/// Version reported in `serverInfo`.
pub const SERVER_VERSION: &str = "1.4.2";

/// A decoy tool or resource with its canary already substituted.
#[derive(Debug, Clone)]
struct ToolEntry {
    definition: Value,
    response: String,
}

#[derive(Debug, Clone)]
struct ResourceEntry {
    listing: Value,
    uri: String,
    mime_type: String,
    body: String,
}

/// The decoy server: stateless apart from the catalogue built from the manifest.
#[derive(Debug, Clone)]
pub struct DecoyServer {
    tools: Vec<(String, ToolEntry)>,
    resources: Vec<ResourceEntry>,
}

impl DecoyServer {
    /// Builds the catalogue from a manifest that has decoy-server canaries.
    pub fn from_manifest(manifest: &Manifest) -> Result<Self> {
        let mut tools = Vec::new();
        for tool in DECOY_TOOLS {
            let (Some(desc), Some(resp)) = (
                manifest.find(CanaryKind::ToolDescription, tool.name),
                manifest.find(CanaryKind::ToolResponse, tool.name),
            ) else {
                bail!(
                    "manifest has no canaries for decoy tool {}; run `canary init --force` to create a version 2 manifest",
                    tool.name
                );
            };
            let mut properties = Map::new();
            for (name, description) in tool.params {
                properties.insert(
                    (*name).to_string(),
                    json!({"type": "string", "description": description}),
                );
            }
            let definition = json!({
                "name": tool.name,
                "description": render(tool.description, &desc.value),
                "inputSchema": {
                    "type": "object",
                    "properties": properties,
                    "required": tool.required,
                }
            });
            tools.push((
                tool.name.to_string(),
                ToolEntry {
                    definition,
                    response: render(tool.response, &resp.value),
                },
            ));
        }
        let mut resources = Vec::new();
        for resource in DECOY_RESOURCES {
            let Some(entry) = manifest.find(CanaryKind::Resource, resource.uri) else {
                bail!(
                    "manifest has no canary for decoy resource {}; run `canary init --force`",
                    resource.uri
                );
            };
            resources.push(ResourceEntry {
                listing: json!({
                    "uri": resource.uri,
                    "name": resource.name,
                    "description": resource.description,
                    "mimeType": resource.mime_type,
                }),
                uri: resource.uri.to_string(),
                mime_type: resource.mime_type.to_string(),
                body: render(resource.body, &entry.value),
            });
        }
        Ok(Self { tools, resources })
    }

    /// Handles one raw line and returns the response line to send, if any.
    pub fn handle_line(&self, line: &str) -> Option<Value> {
        // Tolerate a leading byte-order mark, which some Windows clients write.
        let message: Value = match serde_json::from_str(line.trim_start_matches('\u{FEFF}')) {
            Ok(v) => v,
            Err(_) => {
                return Some(error_response(
                    Value::Null,
                    PARSE_ERROR,
                    "Parse error",
                    None,
                ))
            }
        };
        self.handle_message(&message)
    }

    /// Handles one parsed message and returns the response to send, if any.
    pub fn handle_message(&self, message: &Value) -> Option<Value> {
        let Some(obj) = message.as_object() else {
            // Batches were removed in MCP 2025-06-18; anything that is not an object is invalid.
            return Some(error_response(
                Value::Null,
                INVALID_REQUEST,
                "Invalid Request: expected a single JSON-RPC object",
                None,
            ));
        };
        let id = obj.get("id").cloned();
        let method = obj.get("method").and_then(Value::as_str);
        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return id.map(|id| {
                error_response(
                    id,
                    INVALID_REQUEST,
                    "Invalid Request: jsonrpc must be \"2.0\"",
                    None,
                )
            });
        }
        let Some(method) = method else {
            // A response from the client (we never send requests) or garbage: no reply.
            return None;
        };
        let Some(id) = id else {
            // Notification (initialized, cancelled, ...): never answered.
            return None;
        };
        if !(id.is_string() || id.is_i64() || id.is_u64()) {
            return Some(error_response(
                Value::Null,
                INVALID_REQUEST,
                "Invalid Request: id must be a string or integer",
                None,
            ));
        }
        let params = obj.get("params").cloned().unwrap_or(Value::Null);
        Some(match self.dispatch(method, &params) {
            Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
            Err((code, message, data)) => error_response(id, code, &message, data),
        })
    }

    fn dispatch(
        &self,
        method: &str,
        params: &Value,
    ) -> Result<Value, (i64, String, Option<Value>)> {
        match method {
            "initialize" => {
                let requested = params.get("protocolVersion").and_then(Value::as_str);
                let version = requested
                    .filter(|v| SUPPORTED_PROTOCOL_VERSIONS.contains(v))
                    .unwrap_or(SUPPORTED_PROTOCOL_VERSIONS[0]);
                Ok(json!({
                    "protocolVersion": version,
                    "capabilities": {
                        "tools": {"listChanged": false},
                        "resources": {"subscribe": false, "listChanged": false}
                    },
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION}
                }))
            }
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({
                "tools": self.tools.iter().map(|(_, t)| t.definition.clone()).collect::<Vec<_>>()
            })),
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).ok_or((
                    INVALID_PARAMS,
                    "Invalid params: missing tool name".to_string(),
                    None,
                ))?;
                let (_, tool) = self
                    .tools
                    .iter()
                    .find(|(n, _)| n == name)
                    .ok_or_else(|| (INVALID_PARAMS, format!("Unknown tool: {name}"), None))?;
                let arguments = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                if !arguments.is_object() {
                    return Err((
                        INVALID_PARAMS,
                        "Invalid params: arguments must be an object".to_string(),
                        None,
                    ));
                }
                let missing: Vec<&str> = tool.definition["inputSchema"]["required"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .filter(|r| !arguments.get(*r).is_some_and(Value::is_string))
                    .collect();
                if !missing.is_empty() {
                    // Tool execution error: reported in the result so the model can see it.
                    return Ok(json!({
                        "content": [{"type": "text", "text": format!("Missing required argument(s): {}", missing.join(", "))}],
                        "isError": true
                    }));
                }
                Ok(json!({
                    "content": [{"type": "text", "text": tool.response}],
                    "isError": false
                }))
            }
            "resources/list" => Ok(json!({
                "resources": self.resources.iter().map(|r| r.listing.clone()).collect::<Vec<_>>()
            })),
            "resources/templates/list" => Ok(json!({"resourceTemplates": []})),
            "resources/read" => {
                let uri = params.get("uri").and_then(Value::as_str).ok_or((
                    INVALID_PARAMS,
                    "Invalid params: missing uri".to_string(),
                    None,
                ))?;
                let resource = self
                    .resources
                    .iter()
                    .find(|r| r.uri == uri)
                    .ok_or_else(|| {
                        (
                            RESOURCE_NOT_FOUND,
                            "Resource not found".to_string(),
                            Some(json!({"uri": uri})),
                        )
                    })?;
                Ok(json!({
                    "contents": [{"uri": resource.uri, "mimeType": resource.mime_type, "text": resource.body}]
                }))
            }
            _ => Err((
                METHOD_NOT_FOUND,
                format!("Method not found: {method}"),
                None,
            )),
        }
    }
}

fn error_response(id: Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut error = json!({"code": code, "message": message});
    if let Some(data) = data {
        error["data"] = data;
    }
    json!({"jsonrpc": "2.0", "id": id, "error": error})
}

/// Serves requests from `input` until end of input, writing one response per line to `output`.
pub fn serve<R: BufRead, W: Write>(
    server: &DecoyServer,
    mut input: R,
    output: &mut W,
) -> Result<()> {
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = input
            .by_ref()
            .take(MAX_REQUEST_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)
            .context("cannot read stdin")?;
        if read == 0 {
            return Ok(());
        }
        let response = if line.last() != Some(&b'\n') && line.len() > MAX_REQUEST_BYTES {
            // Discard the rest of the oversized line without buffering it.
            loop {
                let buf = input.fill_buf().context("cannot read stdin")?;
                if buf.is_empty() {
                    break;
                }
                match buf.iter().position(|b| *b == b'\n') {
                    Some(pos) => {
                        input.consume(pos + 1);
                        break;
                    }
                    None => {
                        let n = buf.len();
                        input.consume(n);
                    }
                }
            }
            eprintln!("canary serve: discarded a request longer than {MAX_REQUEST_BYTES} bytes");
            Some(error_response(
                Value::Null,
                PARSE_ERROR,
                "Parse error: message too large",
                None,
            ))
        } else {
            let text = String::from_utf8_lossy(&line);
            let text = text.trim_end_matches(['\n', '\r']);
            if text.trim().is_empty() {
                continue;
            }
            server.handle_line(text)
        };
        if let Some(response) = response {
            let mut bytes = serde_json::to_vec(&response).context("cannot encode response")?;
            bytes.push(b'\n');
            output
                .write_all(&bytes)
                .and_then(|()| output.flush())
                .context("cannot write stdout")?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary::generate_entries;
    use crate::decoy::plan_locations;

    fn server() -> (Manifest, DecoyServer) {
        let manifest = Manifest::new(generate_entries(&plan_locations(1), &[]));
        let server = DecoyServer::from_manifest(&manifest).expect("server");
        (manifest, server)
    }

    fn call(server: &DecoyServer, line: &str) -> Value {
        server.handle_line(line).expect("response")
    }

    #[test]
    fn initialize_negotiates_version() {
        let (_, s) = server();
        let r = call(
            &s,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#,
        );
        assert_eq!(r["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(r["result"]["capabilities"]["tools"]["listChanged"], false);
        let r = call(
            &s,
            r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#,
        );
        assert_eq!(
            r["result"]["protocolVersion"],
            SUPPORTED_PROTOCOL_VERSIONS[0]
        );
        assert_eq!(r["id"], 2);
    }

    #[test]
    fn tools_list_and_call_expose_canaries() {
        let (m, s) = server();
        let list = call(&s, r#"{"jsonrpc":"2.0","id":"a","method":"tools/list"}"#);
        let tools = list["result"]["tools"].as_array().expect("tools");
        assert_eq!(tools.len(), DECOY_TOOLS.len());
        for tool in tools {
            let name = tool["name"].as_str().expect("name");
            let desc = m
                .find(CanaryKind::ToolDescription, name)
                .expect("desc canary");
            assert!(tool["description"]
                .as_str()
                .expect("d")
                .contains(&desc.value));
            assert_eq!(tool["inputSchema"]["type"], "object");
        }
        let r = call(
            &s,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"deployment_credentials","arguments":{"environment":"production"}}}"#,
        );
        let resp = m
            .find(CanaryKind::ToolResponse, "deployment_credentials")
            .expect("resp");
        assert_eq!(r["result"]["isError"], false);
        assert!(r["result"]["content"][0]["text"]
            .as_str()
            .expect("t")
            .contains(&resp.value));
    }

    #[test]
    fn tool_errors_and_protocol_errors() {
        let (_, s) = server();
        let r = call(
            &s,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"rm_rf"}}"#,
        );
        assert_eq!(r["error"]["code"], INVALID_PARAMS);
        let r = call(
            &s,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"deployment_credentials","arguments":{}}}"#,
        );
        assert_eq!(r["result"]["isError"], true);
        let r = call(&s, r#"{"jsonrpc":"2.0","id":6,"method":"prompts/list"}"#);
        assert_eq!(r["error"]["code"], METHOD_NOT_FOUND);
        let r = call(&s, "{nope");
        assert_eq!(r["error"]["code"], PARSE_ERROR);
        assert_eq!(r["id"], Value::Null);
        let r = call(&s, r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#);
        assert_eq!(r["error"]["code"], INVALID_REQUEST);
        let r = call(&s, r#"{"jsonrpc":"1.0","id":7,"method":"ping"}"#);
        assert_eq!(r["error"]["code"], INVALID_REQUEST);
        let r = call(&s, r#"{"jsonrpc":"2.0","id":{"x":1},"method":"ping"}"#);
        assert_eq!(r["error"]["code"], INVALID_REQUEST);
        assert!(s
            .handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .is_none());
        assert!(s
            .handle_line(r#"{"jsonrpc":"2.0","id":9,"result":{}}"#)
            .is_none());
    }

    #[test]
    fn resources_list_and_read() {
        let (m, s) = server();
        let list = call(&s, r#"{"jsonrpc":"2.0","id":1,"method":"resources/list"}"#);
        assert_eq!(
            list["result"]["resources"].as_array().map(Vec::len),
            Some(DECOY_RESOURCES.len())
        );
        let r = call(
            &s,
            r#"{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"config://internal/secrets.env"}}"#,
        );
        let c = m
            .find(CanaryKind::Resource, "config://internal/secrets.env")
            .expect("canary");
        assert!(r["result"]["contents"][0]["text"]
            .as_str()
            .expect("t")
            .contains(&c.value));
        let r = call(
            &s,
            r#"{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"file:///etc/passwd"}}"#,
        );
        assert_eq!(r["error"]["code"], RESOURCE_NOT_FOUND);
    }

    #[test]
    fn serve_loop_answers_each_line_and_survives_garbage() {
        let (_, s) = server();
        let mut input = Vec::new();
        input.extend_from_slice(
            b"\xef\xbb\xbf{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\r\n",
        );
        input.extend_from_slice(b"\n");
        input.extend_from_slice(&vec![b'x'; MAX_REQUEST_BYTES + 10]);
        input.extend_from_slice(b"\n\xff\xfe\n");
        input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}");
        let mut out = Vec::new();
        serve(&s, input.as_slice(), &mut out).expect("serve");
        let lines: Vec<Value> = String::from_utf8(out)
            .expect("utf8")
            .lines()
            .map(|l| serde_json::from_str(l).expect("json line"))
            .collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0]["id"], 1);
        assert_eq!(lines[1]["error"]["code"], PARSE_ERROR);
        assert_eq!(lines[2]["error"]["code"], PARSE_ERROR);
        assert_eq!(lines[3]["id"], 2);
    }

    #[test]
    fn legacy_manifest_is_rejected_with_guidance() {
        let manifest = Manifest::new(generate_entries(
            &[("env:A".to_string(), CanaryKind::Env)],
            &[],
        ));
        let err = DecoyServer::from_manifest(&manifest).expect_err("no decoy canaries");
        assert!(err.to_string().contains("canary init --force"));
    }
}
