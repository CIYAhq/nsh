//! Built-in Model Context Protocol (MCP) JSON-RPC 2.0 server (`nsh mcp <host>`).
//!
//! Exposes 6 first-class remote agent tools over newline-delimited JSON-RPC 2.0 stdio:
//! - `nsh_exec`
//! - `nsh_read_file`
//! - `nsh_write_file`
//! - `nsh_list_dir`
//! - `nsh_session_snapshot`
//! - `nsh_doctor`
//!
//! Every single `tools/call` invocation is gated by [`AgentPolicy`] (and audited via
//! [`PolicyEnforcer`]) BEFORE touching [`AgentBackend`].

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use super::exec_rpc::{
    AgentBackend, DoctorReq, ExecRequest, FileReadReq, FileWriteReq, ListDirReq,
    SessionSnapshotReq,
};
use super::policy::{AgentPolicy, PolicyEnforcer};

/// Supported MCP protocol version (2024-11-05).
pub const MCP_PROTOCOL_VERSION_2024: &str = "2024-11-05";
/// Supported MCP protocol version (2025-03-26).
pub const MCP_PROTOCOL_VERSION_2025: &str = "2025-03-26";

const JSONRPC_PARSE_ERROR: i32 = -32700;
const JSONRPC_INVALID_REQUEST: i32 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i32 = -32601;
const JSONRPC_INVALID_PARAMS: i32 = -32602;

static AUTO_EXEC_ID: AtomicU64 = AtomicU64::new(1);

/// Incoming JSON-RPC 2.0 request or notification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

/// Outgoing JSON-RPC 2.0 response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl JsonRpcResponse {
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Value, code: i32, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }
}

/// MCP tool metadata advertised by `tools/list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

/// Returns the 6 first-class NSH MCP tool definitions with strict JSON Schemas.
pub fn mcp_tool_definitions() -> Vec<McpToolDefinition> {
    vec![
        McpToolDefinition {
            name: "nsh_exec".to_string(),
            description: "Execute a command cleanly without PTY scraping; returns split stdout/stderr, exit code, truncation flags, and duration.".to_string(),
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["argv"],
                "properties": {
                    "id": { "type": "string", "description": "Optional caller-supplied correlation ID." },
                    "argv": {
                        "type": "array",
                        "minItems": 1,
                        "items": { "type": "string" },
                        "description": "Program and argument vector (executed directly without shell interpolation)."
                    },
                    "cwd": { "type": "string", "description": "Working directory for command execution." },
                    "env": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Additional environment variables."
                    },
                    "stdin": { "type": "string", "description": "Optional UTF-8 standard input payload." },
                    "timeout_ms": { "type": "integer", "minimum": 1, "description": "Execution timeout in milliseconds." },
                    "max_output_bytes": { "type": "integer", "minimum": 0, "description": "Maximum bytes captured per stdout/stderr stream." }
                }
            }),
        },
        McpToolDefinition {
            name: "nsh_read_file".to_string(),
            description: "Read a bounded slice of a file and return its full-file BLAKE3 hash for safe CAS edits.".to_string(),
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {
                    "path": { "type": "string", "description": "Path to the file to read." },
                    "offset": { "type": "integer", "minimum": 0, "description": "Byte offset to start reading from." },
                    "max_bytes": { "type": "integer", "minimum": 0, "description": "Maximum bytes to return." }
                }
            }),
        },
        McpToolDefinition {
            name: "nsh_write_file".to_string(),
            description: "Atomically write a file with optional BLAKE3 expected_hash compare-and-swap lock.".to_string(),
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["path", "content"],
                "properties": {
                    "path": { "type": "string", "description": "Target file path." },
                    "content": { "type": "string", "description": "UTF-8 file content to write atomically." },
                    "expected_hash": {
                        "type": "string",
                        "description": "Optional BLAKE3 hex hash precondition (empty string enforces create-if-absent)."
                    },
                    "create_parents": { "type": "boolean", "description": "Create missing parent directories." },
                    "mode": { "type": "integer", "minimum": 0, "maximum": 4095, "description": "Optional Unix file permission mode." }
                }
            }),
        },
        McpToolDefinition {
            name: "nsh_list_dir".to_string(),
            description: "List directory entries with deterministic sorting, entry kinds, sizes, and modification timestamps.".to_string(),
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {
                    "path": { "type": "string", "description": "Directory path to list." },
                    "include_hidden": { "type": "boolean", "description": "Include dotfiles (default false)." },
                    "max_entries": { "type": "integer", "minimum": 1, "description": "Maximum entries to return." }
                }
            }),
        },
        McpToolDefinition {
            name: "nsh_session_snapshot".to_string(),
            description: "Capture a clean plain-text viewport, CWD, OSC 133 zone, and foreground status of a live PTY session without ANSI escape codes.".to_string(),
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "session_id": { "type": "string", "description": "Optional target PTY session identifier." },
                    "max_lines": { "type": "integer", "minimum": 1, "description": "Maximum trailing viewport lines to return." }
                }
            }),
        },
        McpToolDefinition {
            name: "nsh_doctor".to_string(),
            description: "Inspect live transport health, post-quantum cipher suite, RTT, and active agent policy constraints.".to_string(),
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "probe_rtt": { "type": "boolean", "description": "Actively probe transport round-trip time." }
                }
            }),
        },
    ]
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InitializeParams {
    #[serde(default)]
    protocol_version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ToolCallParams {
    name: String,
    #[serde(default)]
    arguments: Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpExecArgs {
    #[serde(default)]
    id: Option<String>,
    argv: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    stdin: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    max_output_bytes: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpReadFileArgs {
    path: String,
    #[serde(default)]
    offset: Option<u64>,
    #[serde(default)]
    max_bytes: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpWriteFileArgs {
    path: String,
    content: String,
    #[serde(default)]
    expected_hash: Option<String>,
    #[serde(default)]
    create_parents: bool,
    #[serde(default)]
    mode: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpListDirArgs {
    path: String,
    #[serde(default)]
    include_hidden: bool,
    #[serde(default)]
    max_entries: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpSnapshotArgs {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    max_lines: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpDoctorArgs {
    #[serde(default)]
    probe_rtt: bool,
}

fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    match requested {
        Some(MCP_PROTOCOL_VERSION_2024) => MCP_PROTOCOL_VERSION_2024,
        Some(MCP_PROTOCOL_VERSION_2025) => MCP_PROTOCOL_VERSION_2025,
        _ => MCP_PROTOCOL_VERSION_2025,
    }
}

fn tool_result_ok(payload: Value) -> Value {
    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": payload,
        "isError": false
    })
}

fn tool_result_error(kind: &str, message: impl Into<String>) -> Value {
    let msg = message.into();
    let payload = json!({ "error": kind, "message": msg });
    let text = serde_json::to_string(&payload).unwrap_or(msg);
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": payload,
        "isError": true
    })
}

async fn dispatch_tool_call(
    params: ToolCallParams,
    backend: &dyn AgentBackend,
    enforcer: &PolicyEnforcer,
) -> Result<Value, (i32, String)> {
    let args_value = if params.arguments.is_null() {
        json!({})
    } else {
        params.arguments
    };

    match params.name.as_str() {
        "nsh_exec" => {
            let args: McpExecArgs = serde_json::from_value(args_value)
                .map_err(|e| (JSONRPC_INVALID_PARAMS, format!("invalid nsh_exec arguments: {e}")))?;
            let id = args.id.unwrap_or_else(|| {
                let seq = AUTO_EXEC_ID.fetch_add(1, Ordering::Relaxed);
                format!("mcp-exec-{seq}")
            });
            let mut req = ExecRequest {
                id,
                argv: args.argv,
                cwd: args.cwd,
                env: args.env,
                stdin: args.stdin.map(String::into_bytes),
                timeout_ms: args.timeout_ms,
                max_output_bytes: args.max_output_bytes,
            };

            if let Err(denial) = enforcer.enforce_exec(&req) {
                return Ok(tool_result_error("policy_denied", denial.reason));
            }
            if req.timeout_ms.is_none() && enforcer.policy().max_timeout_ms > 0 {
                req.timeout_ms = Some(enforcer.policy().max_timeout_ms);
            }

            match backend.exec(req).await {
                Ok(res) => Ok(tool_result_ok(serde_json::to_value(res).unwrap_or_default())),
                Err(err) => Ok(tool_result_error("exec_error", err.to_string())),
            }
        }
        "nsh_read_file" => {
            let args: McpReadFileArgs = serde_json::from_value(args_value).map_err(|e| {
                (
                    JSONRPC_INVALID_PARAMS,
                    format!("invalid nsh_read_file arguments: {e}"),
                )
            })?;

            if let Err(denial) = enforcer.enforce_path("nsh_read_file", &args.path, false) {
                return Ok(tool_result_error("policy_denied", denial.reason));
            }

            let req = FileReadReq {
                path: args.path,
                offset: args.offset,
                max_bytes: args.max_bytes,
            };
            match backend.read_file(req).await {
                Ok(res) => Ok(tool_result_ok(serde_json::to_value(res).unwrap_or_default())),
                Err(err) => Ok(tool_result_error("read_file_error", err.to_string())),
            }
        }
        "nsh_write_file" => {
            let args: McpWriteFileArgs = serde_json::from_value(args_value).map_err(|e| {
                (
                    JSONRPC_INVALID_PARAMS,
                    format!("invalid nsh_write_file arguments: {e}"),
                )
            })?;

            if let Err(denial) = enforcer.enforce_path("nsh_write_file", &args.path, true) {
                return Ok(tool_result_error("policy_denied", denial.reason));
            }

            let req = FileWriteReq {
                path: args.path,
                content: args.content,
                expected_hash: args.expected_hash,
                create_parents: args.create_parents,
                mode: args.mode,
            };
            match backend.write_file(req).await {
                Ok(res) => Ok(tool_result_ok(serde_json::to_value(res).unwrap_or_default())),
                Err(err) => Ok(tool_result_error("write_file_error", err.to_string())),
            }
        }
        "nsh_list_dir" => {
            let args: McpListDirArgs = serde_json::from_value(args_value).map_err(|e| {
                (
                    JSONRPC_INVALID_PARAMS,
                    format!("invalid nsh_list_dir arguments: {e}"),
                )
            })?;

            if let Err(denial) = enforcer.enforce_path("nsh_list_dir", &args.path, false) {
                return Ok(tool_result_error("policy_denied", denial.reason));
            }

            let req = ListDirReq {
                path: args.path,
                include_hidden: args.include_hidden,
                max_entries: args.max_entries,
            };
            match backend.list_dir(req).await {
                Ok(res) => Ok(tool_result_ok(serde_json::to_value(res).unwrap_or_default())),
                Err(err) => Ok(tool_result_error("list_dir_error", err.to_string())),
            }
        }
        "nsh_session_snapshot" => {
            let args: McpSnapshotArgs = serde_json::from_value(args_value).map_err(|e| {
                (
                    JSONRPC_INVALID_PARAMS,
                    format!("invalid nsh_session_snapshot arguments: {e}"),
                )
            })?;

            let target = args.session_id.as_deref().unwrap_or("default");
            if let Err(denial) = enforcer.enforce_read_only_tool("nsh_session_snapshot", target) {
                return Ok(tool_result_error("policy_denied", denial.reason));
            }

            let req = SessionSnapshotReq {
                session_id: args.session_id,
                max_lines: args.max_lines,
            };
            match backend.session_snapshot(req).await {
                Ok(res) => Ok(tool_result_ok(serde_json::to_value(res).unwrap_or_default())),
                Err(err) => Ok(tool_result_error("session_snapshot_error", err.to_string())),
            }
        }
        "nsh_doctor" => {
            let args: McpDoctorArgs = serde_json::from_value(args_value).map_err(|e| {
                (
                    JSONRPC_INVALID_PARAMS,
                    format!("invalid nsh_doctor arguments: {e}"),
                )
            })?;

            if let Err(denial) = enforcer.enforce_read_only_tool("nsh_doctor", "session") {
                return Ok(tool_result_error("policy_denied", denial.reason));
            }

            let req = DoctorReq {
                probe_rtt: args.probe_rtt,
            };
            match backend.doctor(req).await {
                Ok(mut res) => {
                    let pol = enforcer.policy();
                    res.policy_agent_id = Some(pol.agent_id.clone());
                    res.policy_expires_at_unix = Some(pol.expires_at_unix);
                    res.policy_allow_writes = Some(pol.allow_writes);
                    res.policy_allow_port_forward = Some(pol.allow_port_forward);
                    Ok(tool_result_ok(serde_json::to_value(res).unwrap_or_default()))
                }
                Err(err) => Ok(tool_result_error("doctor_error", err.to_string())),
            }
        }
        unknown => Err((
            JSONRPC_INVALID_PARAMS,
            format!("unknown MCP tool '{unknown}'"),
        )),
    }
}

/// Processes a single JSON-RPC 2.0 line against `backend` and `policy`.
///
/// Returns `Ok` response JSON as `Some(line)` for requests, or `None` for notifications
/// (such as `notifications/initialized`) and blank lines.
pub async fn handle_jsonrpc_line(
    line: &str,
    backend: &dyn AgentBackend,
    policy: &AgentPolicy,
) -> Option<String> {
    let enforcer = PolicyEnforcer::new(policy.clone());
    handle_jsonrpc_line_with_enforcer(line, backend, &enforcer).await
}

/// Same as [`handle_jsonrpc_line`], using a caller-owned [`PolicyEnforcer`] so every
/// tool call emits an audit record to the configured sink.
pub async fn handle_jsonrpc_line_with_enforcer(
    line: &str,
    backend: &dyn AgentBackend,
    enforcer: &PolicyEnforcer,
) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
        Ok(r) => r,
        Err(err) => {
            let resp = JsonRpcResponse::err(
                Value::Null,
                JSONRPC_PARSE_ERROR,
                format!("parse error: {err}"),
                None,
            );
            return serde_json::to_string(&resp).ok();
        }
    };

    if req.jsonrpc != "2.0" {
        let resp = JsonRpcResponse::err(
            req.id.unwrap_or(Value::Null),
            JSONRPC_INVALID_REQUEST,
            "jsonrpc version must be \"2.0\"",
            None,
        );
        return serde_json::to_string(&resp).ok();
    }

    // Notifications (no `id`) never receive a JSON-RPC response.
    if req.id.is_none() || req.method == "notifications/initialized" {
        return None;
    }

    let id = req.id.unwrap_or(Value::Null);

    let resp = match req.method.as_str() {
        "initialize" => {
            let init_params: InitializeParams = req
                .params
                .map(serde_json::from_value)
                .transpose()
                .ok()
                .flatten()
                .unwrap_or(InitializeParams {
                    protocol_version: None,
                });
            let negotiated = negotiate_protocol_version(init_params.protocol_version.as_deref());
            JsonRpcResponse::ok(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "nsh-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            )
        }
        "ping" => JsonRpcResponse::ok(id, json!({})),
        "tools/list" => {
            let tools = mcp_tool_definitions();
            JsonRpcResponse::ok(id, json!({ "tools": tools }))
        }
        "tools/call" => {
            let Some(raw_params) = req.params else {
                let err_resp = JsonRpcResponse::err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "tools/call requires params",
                    None,
                );
                return serde_json::to_string(&err_resp).ok();
            };
            match serde_json::from_value::<ToolCallParams>(raw_params) {
                Ok(params) => match dispatch_tool_call(params, backend, enforcer).await {
                    Ok(result) => JsonRpcResponse::ok(id, result),
                    Err((code, msg)) => JsonRpcResponse::err(id, code, msg, None),
                },
                Err(err) => JsonRpcResponse::err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    format!("invalid tools/call params: {err}"),
                    None,
                ),
            }
        }
        method => JsonRpcResponse::err(
            id,
            JSONRPC_METHOD_NOT_FOUND,
            format!("method not found: {method}"),
            None,
        ),
    };

    serde_json::to_string(&resp).ok()
}

/// Runs the MCP JSON-RPC 2.0 server over process `stdin`/`stdout`.
pub async fn run_mcp_stdio(
    backend: &dyn AgentBackend,
    policy: &AgentPolicy,
) -> anyhow::Result<()> {
    let enforcer = PolicyEnforcer::new(policy.clone());
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    run_mcp_io(stdin, stdout, backend, &enforcer).await
}

/// Runs the MCP JSON-RPC 2.0 server over arbitrary async reader/writer streams.
pub async fn run_mcp_io<R, W>(
    reader: R,
    mut writer: W,
    backend: &dyn AgentBackend,
    enforcer: &PolicyEnforcer,
) -> anyhow::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut lines = reader.lines();
    while let Some(line) = lines.next_line().await? {
        if let Some(response) = handle_jsonrpc_line_with_enforcer(&line, backend, enforcer).await {
            writer.write_all(response.as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::agent::exec_rpc::{LocalProcessBackend, Osc133Zone, SessionSnapshotResp};
    use crate::agent::policy::{AuditDecision, MemoryAuditSink};

    static MCP_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> PathBuf {
        let seq = MCP_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nsh-agent-mcp-{tag}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn parse_resp(raw: Option<String>) -> JsonRpcResponse {
        serde_json::from_str(&raw.expect("expected JSON-RPC response")).expect("valid JSON-RPC")
    }

    #[tokio::test]
    async fn mcp_lifecycle_initialize_ping_and_tools_list() {
        let backend = LocalProcessBackend::new();
        let policy = AgentPolicy::read_only("mcp-init", vec![], vec![], u64::MAX);

        // Initialize 2024-11-05
        let init_2024 = parse_resp(
            handle_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
                &backend,
                &policy,
            )
            .await,
        );
        assert_eq!(
            init_2024.result.as_ref().unwrap()["protocolVersion"],
            "2024-11-05"
        );

        // Initialize 2025-03-26
        let init_2025 = parse_resp(
            handle_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
                &backend,
                &policy,
            )
            .await,
        );
        assert_eq!(
            init_2025.result.as_ref().unwrap()["protocolVersion"],
            "2025-03-26"
        );

        // Notification produces no output
        let notif = handle_jsonrpc_line(
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            &backend,
            &policy,
        )
        .await;
        assert!(notif.is_none());

        // Ping
        let ping = parse_resp(
            handle_jsonrpc_line(r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#, &backend, &policy)
                .await,
        );
        assert_eq!(ping.result, Some(json!({})));

        // tools/list returns all 6 tools
        let list = parse_resp(
            handle_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#,
                &backend,
                &policy,
            )
            .await,
        );
        let tools = list.result.unwrap()["tools"].as_array().unwrap().clone();
        let names: Vec<&str> = tools
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            vec![
                "nsh_exec",
                "nsh_read_file",
                "nsh_write_file",
                "nsh_list_dir",
                "nsh_session_snapshot",
                "nsh_doctor"
            ]
        );
    }

    #[tokio::test]
    async fn mcp_all_six_tools_and_policy_enforcement_end_to_end() {
        let dir = temp_dir("e2e");
        let file = dir.join("hello.txt");
        let backend = LocalProcessBackend::new().with_transport_info(
            "quic-0rtt",
            "X25519MLKEM768",
            "prod-01.internal",
        );
        backend
            .set_session_snapshot(Some(SessionSnapshotResp {
                session_id: "pty-9".into(),
                viewport: "\x1b[36mready$\x1b[0m ".into(),
                rows: 24,
                cols: 80,
                cursor_row: 0,
                cursor_col: 7,
                cwd: Some(dir.to_string_lossy().into_owned()),
                osc133_zone: Osc133Zone::Prompt,
                foreground_process: None,
                foreground_running: false,
                last_exit_code: Some(0),
                captured_at_unix: 1_700_000_000,
            }))
            .await;

        let policy = AgentPolicy {
            agent_id: "agent-e2e".into(),
            expires_at_unix: u64::MAX,
            allow_exec_prefixes: vec!["/bin/echo".into()],
            deny_exec_patterns: vec!["*secret*".into()],
            allowed_paths: vec![dir.to_string_lossy().into_owned()],
            allow_writes: true,
            allow_port_forward: false,
            max_timeout_ms: 5000,
        };
        let sink = Arc::new(MemoryAuditSink::new());
        let enforcer = PolicyEnforcer::with_sink(policy, sink.clone());

        // 1. nsh_write_file (create)
        let write_req = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "nsh_write_file",
                "arguments": {
                    "path": file.to_string_lossy(),
                    "content": "hello mcp\n",
                    "expected_hash": ""
                }
            }
        });
        let w_resp = parse_resp(
            handle_jsonrpc_line_with_enforcer(&write_req.to_string(), &backend, &enforcer).await,
        );
        let w_res = w_resp.result.unwrap();
        assert_eq!(w_res["isError"], false);
        let hash = w_res["structuredContent"]["blake3_hash"]
            .as_str()
            .unwrap()
            .to_string();

        // 2. nsh_read_file
        let read_req = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "nsh_read_file",
                "arguments": { "path": file.to_string_lossy() }
            }
        });
        let r_resp = parse_resp(
            handle_jsonrpc_line_with_enforcer(&read_req.to_string(), &backend, &enforcer).await,
        );
        let r_res = r_resp.result.unwrap();
        assert_eq!(r_res["isError"], false);
        assert_eq!(r_res["structuredContent"]["content"], "hello mcp\n");
        assert_eq!(r_res["structuredContent"]["blake3_hash"], hash);

        // 3. nsh_list_dir
        let list_req = json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "nsh_list_dir",
                "arguments": { "path": dir.to_string_lossy() }
            }
        });
        let l_resp = parse_resp(
            handle_jsonrpc_line_with_enforcer(&list_req.to_string(), &backend, &enforcer).await,
        );
        assert_eq!(
            l_resp.result.unwrap()["structuredContent"]["entries"][0]["name"],
            "hello.txt"
        );

        // 4. nsh_exec (allowed)
        let exec_ok = json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "nsh_exec",
                "arguments": { "argv": ["/bin/echo", "hi-nsh"] }
            }
        });
        let e_resp = parse_resp(
            handle_jsonrpc_line_with_enforcer(&exec_ok.to_string(), &backend, &enforcer).await,
        );
        assert_eq!(
            e_resp.result.unwrap()["structuredContent"]["stdout"],
            "hi-nsh\n"
        );

        // 5. nsh_exec (denied by policy BEFORE backend runs)
        let exec_denied = json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": {
                "name": "nsh_exec",
                "arguments": { "argv": ["/bin/echo", "secret-token"] }
            }
        });
        let d_resp = parse_resp(
            handle_jsonrpc_line_with_enforcer(&exec_denied.to_string(), &backend, &enforcer).await,
        );
        let d_res = d_resp.result.unwrap();
        assert_eq!(d_res["isError"], true);
        assert_eq!(d_res["structuredContent"]["error"], "policy_denied");

        // 6. nsh_session_snapshot
        let snap_req = json!({
            "jsonrpc": "2.0",
            "id": 15,
            "method": "tools/call",
            "params": { "name": "nsh_session_snapshot", "arguments": {} }
        });
        let s_resp = parse_resp(
            handle_jsonrpc_line_with_enforcer(&snap_req.to_string(), &backend, &enforcer).await,
        );
        assert_eq!(
            s_resp.result.unwrap()["structuredContent"]["viewport"],
            "ready$ "
        );

        // 7. nsh_doctor
        let doc_req = json!({
            "jsonrpc": "2.0",
            "id": 16,
            "method": "tools/call",
            "params": { "name": "nsh_doctor", "arguments": { "probe_rtt": true } }
        });
        let doc_resp = parse_resp(
            handle_jsonrpc_line_with_enforcer(&doc_req.to_string(), &backend, &enforcer).await,
        );
        let doc_sc = &doc_resp.result.unwrap()["structuredContent"];
        assert_eq!(doc_sc["healthy"], true);
        assert_eq!(doc_sc["pq_suite"], "X25519MLKEM768");
        assert_eq!(doc_sc["policy_agent_id"], "agent-e2e");

        // Verify audit trail recorded all 7 calls (6 allowed + 1 denied)
        let entries = sink.entries();
        assert_eq!(entries.len(), 7);
        assert_eq!(
            entries
                .iter()
                .filter(|e| e.decision == AuditDecision::Denied)
                .count(),
            1
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mcp_io_loop_processes_multi_message_session() {
        let backend = LocalProcessBackend::new();
        let policy = AgentPolicy::read_only("io-bot", vec![], vec![], u64::MAX);
        let enforcer = PolicyEnforcer::new(policy);

        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-03-26\"}}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n"
        );
        let reader = BufReader::new(input.as_bytes());
        let mut out = Vec::new();
        run_mcp_io(reader, &mut out, &backend, &enforcer)
            .await
            .expect("mcp io loop");

        let out_str = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = out_str.lines().collect();
        assert_eq!(lines.len(), 2);
        let r1: JsonRpcResponse = serde_json::from_str(lines[0]).unwrap();
        let r2: JsonRpcResponse = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(r1.id, json!(1));
        assert_eq!(r2.id, json!(2));
    }

    #[tokio::test]
    async fn mcp_rejects_malformed_jsonrpc_readonly_writes_and_expired_policy() {
        let dir = temp_dir("errors");
        let file = dir.join("blocked.txt");
        let backend = LocalProcessBackend::new();

        let readonly_policy = AgentPolicy::read_only(
            "ro-agent",
            vec![dir.to_string_lossy().into_owned()],
            vec![],
            u64::MAX,
        );

        // Parse error (-32700)
        let parse_err = parse_resp(handle_jsonrpc_line("{not-json", &backend, &readonly_policy).await);
        assert_eq!(parse_err.error.unwrap().code, JSONRPC_PARSE_ERROR);

        // Wrong jsonrpc version (-32600)
        let ver_err = parse_resp(
            handle_jsonrpc_line(
                r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#,
                &backend,
                &readonly_policy,
            )
            .await,
        );
        assert_eq!(ver_err.error.unwrap().code, JSONRPC_INVALID_REQUEST);

        // Method not found (-32601)
        let meth_err = parse_resp(
            handle_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":2,"method":"resources/list"}"#,
                &backend,
                &readonly_policy,
            )
            .await,
        );
        assert_eq!(meth_err.error.unwrap().code, JSONRPC_METHOD_NOT_FOUND);

        // Unknown tool (-32602)
        let tool_err = parse_resp(
            handle_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nsh_bogus","arguments":{}}}"#,
                &backend,
                &readonly_policy,
            )
            .await,
        );
        assert_eq!(tool_err.error.unwrap().code, JSONRPC_INVALID_PARAMS);

        // Unknown extra field rejected by strict schema (-32602)
        let extra_err = parse_resp(
            handle_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"nsh_doctor","arguments":{"evil":true}}}"#,
                &backend,
                &readonly_policy,
            )
            .await,
        );
        assert_eq!(extra_err.error.unwrap().code, JSONRPC_INVALID_PARAMS);

        // Read-only policy blocks nsh_write_file
        let write_denied = json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "nsh_write_file",
                "arguments": { "path": file.to_string_lossy(), "content": "nope" }
            }
        });
        let w_resp =
            parse_resp(handle_jsonrpc_line(&write_denied.to_string(), &backend, &readonly_policy).await);
        assert_eq!(w_resp.result.as_ref().unwrap()["isError"], true);
        assert_eq!(
            w_resp.result.as_ref().unwrap()["structuredContent"]["error"],
            "policy_denied"
        );
        assert!(!file.exists(), "backend must never write when policy denies");

        // Expired policy blocks nsh_doctor and nsh_session_snapshot
        let expired_policy = AgentPolicy::read_only("expired-agent", vec![], vec![], 1);
        for tool in ["nsh_doctor", "nsh_session_snapshot"] {
            let req = json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": { "name": tool, "arguments": {} }
            });
            let resp = parse_resp(handle_jsonrpc_line(&req.to_string(), &backend, &expired_policy).await);
            let res = resp.result.unwrap();
            assert_eq!(res["isError"], true);
            assert_eq!(res["structuredContent"]["error"], "policy_denied");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
