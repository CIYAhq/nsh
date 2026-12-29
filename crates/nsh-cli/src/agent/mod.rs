//! Agentic Era subsystem for NSH: typed ExecRPC, NDJSON streaming, least-privilege
//! policy enforcement with audit logging, and built-in MCP (Model Context Protocol)
//! JSON-RPC 2.0 server.
//!
//! This module is intentionally decoupled from live transport/crypto/PTY crates via the
//! [`exec_rpc::AgentBackend`] trait so the exact same MCP server, policy enforcer, and
//! NDJSON runner operate identically over both [`exec_rpc::LocalProcessBackend`] and
//! remote NSH QUIC/H2 sessions.

#![forbid(unsafe_code)]

pub mod exec_rpc;
pub mod mcp;
pub mod ndjson;
pub mod policy;

pub use exec_rpc::{
    AgentBackend, AgentError, BoxFuture, DirEntryInfo, DoctorReq, DoctorResp, EntryKind,
    ExecRequest, ExecResult, FileReadReq, FileReadResp, FileWriteReq, FileWriteResp, ListDirReq,
    ListDirResp, LocalProcessBackend, Osc133Zone, SessionSnapshotReq, SessionSnapshotResp,
    strip_ansi_escapes,
};
pub use mcp::{
    JsonRpcError, JsonRpcRequest, JsonRpcResponse, MCP_PROTOCOL_VERSION_2024,
    MCP_PROTOCOL_VERSION_2025, McpToolDefinition, handle_jsonrpc_line,
    handle_jsonrpc_line_with_enforcer, mcp_tool_definitions, run_mcp_io, run_mcp_stdio,
};
pub use ndjson::{
    NdjsonError, NdjsonSyncWriter, NdjsonWriter, StreamEvent, events_from_exec_result,
    exec_to_ndjson, format_event, format_event_line, parse_event, parse_ndjson_stream,
};
pub use policy::{
    AgentAuditEntry, AgentPolicy, AuditDecision, AuditSink, MemoryAuditSink, PolicyDenial,
    PolicyEnforcer, StderrJsonAuditSink, glob_match,
};
