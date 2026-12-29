//! NDJSON streaming event format & runner for LLM harnesses (`nsh exec --json`).
//!
//! Emits strictly single-line JSON events (Newline-Delimited JSON) so streaming
//! agent harnesses can parse incremental execution lifecycle events without
//! scraping terminal control codes.

#![forbid(unsafe_code)]

use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncWrite, AsyncWriteExt};

use super::exec_rpc::{AgentBackend, AgentError, ExecRequest, ExecResult};
use super::policy::{AgentPolicy, PolicyEnforcer};

/// Default chunk size (bytes) when splitting buffered output into NDJSON chunks.
pub const DEFAULT_NDJSON_CHUNK_BYTES: usize = 16 * 1024;

/// Single NDJSON stream event emitted during `nsh exec --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum StreamEvent {
    Started {
        id: String,
        argv: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        ts_unix_ms: u64,
    },
    Stdout {
        chunk: String,
    },
    Stderr {
        chunk: String,
    },
    Exit {
        code: i32,
        duration_ms: u64,
        timed_out: bool,
    },
    PolicyDenied {
        reason: String,
    },
}

/// Errors encountered while parsing or writing NDJSON streams.
#[derive(Debug, Error)]
pub enum NdjsonError {
    #[error("NDJSON parse error on line {line}: {source}")]
    ParseLine {
        line: usize,
        #[source]
        source: serde_json::Error,
    },

    #[error("NDJSON serialization error: {0}")]
    Serialize(#[from] serde_json::Error),

    #[error("NDJSON I/O error: {0}")]
    Io(#[from] std::io::Error),
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

/// Serializes a single [`StreamEvent`] into a compact, single-line JSON string (no trailing `\n`).
pub fn format_event(event: &StreamEvent) -> Result<String, serde_json::Error> {
    serde_json::to_string(event)
}

/// Serializes a single [`StreamEvent`] into a single-line JSON string terminated by `\n`.
pub fn format_event_line(event: &StreamEvent) -> Result<String, serde_json::Error> {
    let mut s = serde_json::to_string(event)?;
    s.push('\n');
    Ok(s)
}

/// Parses a single NDJSON line into a [`StreamEvent`].
pub fn parse_event(line: &str) -> Result<StreamEvent, serde_json::Error> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    serde_json::from_str(trimmed)
}

/// Parses a multi-line NDJSON stream, ignoring empty/whitespace-only lines.
pub fn parse_ndjson_stream(input: &str) -> Result<Vec<StreamEvent>, NdjsonError> {
    let mut events = Vec::new();
    for (idx, line) in input.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let event = serde_json::from_str(trimmed).map_err(|source| NdjsonError::ParseLine {
            line: idx + 1,
            source,
        })?;
        events.push(event);
    }
    Ok(events)
}

/// Splits a UTF-8 string into slices each at most `max_bytes` bytes on valid UTF-8 boundaries.
fn split_utf8_chunks(s: &str, max_bytes: usize) -> Vec<&str> {
    if s.is_empty() {
        return Vec::new();
    }
    let limit = max_bytes.max(4); // Always fits at least one UTF-8 scalar value.
    let mut chunks = Vec::new();
    let mut start = 0;

    while start < s.len() {
        let remaining = s.len() - start;
        if remaining <= limit {
            chunks.push(&s[start..]);
            break;
        }
        let mut end = start + limit;
        while end > start && !s.is_char_boundary(end) {
            end -= 1;
        }
        if end == start {
            // Fallback: advance by one full char.
            let ch_len = s[start..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            end = start + ch_len;
        }
        chunks.push(&s[start..end]);
        start = end;
    }

    chunks
}

/// Converts a completed [`ExecRequest`] + [`ExecResult`] into an ordered sequence of
/// [`StreamEvent`]s (`Started`, chunked `Stdout`, chunked `Stderr`, `Exit`).
pub fn events_from_exec_result(
    req: &ExecRequest,
    result: &ExecResult,
    chunk_bytes: usize,
) -> Vec<StreamEvent> {
    let mut events = Vec::new();
    events.push(StreamEvent::Started {
        id: req.id.clone(),
        argv: req.argv.clone(),
        cwd: req.cwd.clone(),
        ts_unix_ms: now_unix_ms(),
    });
    for chunk in split_utf8_chunks(&result.stdout, chunk_bytes) {
        events.push(StreamEvent::Stdout {
            chunk: chunk.to_string(),
        });
    }
    for chunk in split_utf8_chunks(&result.stderr, chunk_bytes) {
        events.push(StreamEvent::Stderr {
            chunk: chunk.to_string(),
        });
    }
    events.push(StreamEvent::Exit {
        code: result.exit_code,
        duration_ms: result.duration_ms,
        timed_out: result.timed_out,
    });
    events
}

/// Async NDJSON event writer.
pub struct NdjsonWriter<W> {
    inner: W,
}

impl<W: AsyncWrite + Unpin> NdjsonWriter<W> {
    pub fn new(inner: W) -> Self {
        Self { inner }
    }

    pub async fn write_event(&mut self, event: &StreamEvent) -> Result<(), NdjsonError> {
        let line = format_event_line(event)?;
        self.inner.write_all(line.as_bytes()).await?;
        self.inner.flush().await?;
        Ok(())
    }

    pub fn into_inner(self) -> W {
        self.inner
    }
}

/// Synchronous NDJSON event writer.
pub struct NdjsonSyncWriter<W> {
    inner: W,
}

impl<W: Write> NdjsonSyncWriter<W> {
    pub fn new(inner: W) -> Self {
        Self { inner }
    }

    pub fn write_event(&mut self, event: &StreamEvent) -> Result<(), NdjsonError> {
        let line = format_event_line(event)?;
        self.inner.write_all(line.as_bytes())?;
        self.inner.flush()?;
        Ok(())
    }

    pub fn into_inner(self) -> W {
        self.inner
    }
}

/// Executes a command under [`AgentPolicy`] and streams NDJSON events to `writer`.
///
/// If policy denies the command, writes a single [`StreamEvent::PolicyDenied`] event
/// and returns `Ok(None)`. Otherwise emits `Started`, `Stdout`/`Stderr`, and `Exit`
/// and returns `Ok(Some(result))`.
pub async fn exec_to_ndjson<W: AsyncWrite + Unpin>(
    backend: &dyn AgentBackend,
    policy: &AgentPolicy,
    req: ExecRequest,
    writer: &mut W,
) -> Result<Option<ExecResult>, AgentError> {
    let enforcer = PolicyEnforcer::new(policy.clone());
    exec_to_ndjson_with_enforcer(backend, &enforcer, req, writer).await
}

/// Same as [`exec_to_ndjson`], using an existing [`PolicyEnforcer`] so audit entries
/// are captured by the caller's audit sink.
pub async fn exec_to_ndjson_with_enforcer<W: AsyncWrite + Unpin>(
    backend: &dyn AgentBackend,
    enforcer: &PolicyEnforcer,
    mut req: ExecRequest,
    writer: &mut W,
) -> Result<Option<ExecResult>, AgentError> {
    let mut ndjson = NdjsonWriter::new(writer);

    if let Err(denial) = enforcer.enforce_exec(&req) {
        ndjson
            .write_event(&StreamEvent::PolicyDenied {
                reason: denial.reason,
            })
            .await
            .map_err(|e| AgentError::Backend(e.to_string()))?;
        return Ok(None);
    }

    if req.timeout_ms.is_none() && enforcer.policy().max_timeout_ms > 0 {
        req.timeout_ms = Some(enforcer.policy().max_timeout_ms);
    }

    ndjson
        .write_event(&StreamEvent::Started {
            id: req.id.clone(),
            argv: req.argv.clone(),
            cwd: req.cwd.clone(),
            ts_unix_ms: now_unix_ms(),
        })
        .await
        .map_err(|e| AgentError::Backend(e.to_string()))?;

    let result = backend.exec(req).await?;

    for chunk in split_utf8_chunks(&result.stdout, DEFAULT_NDJSON_CHUNK_BYTES) {
        ndjson
            .write_event(&StreamEvent::Stdout {
                chunk: chunk.to_string(),
            })
            .await
            .map_err(|e| AgentError::Backend(e.to_string()))?;
    }
    for chunk in split_utf8_chunks(&result.stderr, DEFAULT_NDJSON_CHUNK_BYTES) {
        ndjson
            .write_event(&StreamEvent::Stderr {
                chunk: chunk.to_string(),
            })
            .await
            .map_err(|e| AgentError::Backend(e.to_string()))?;
    }
    ndjson
        .write_event(&StreamEvent::Exit {
            code: result.exit_code,
            duration_ms: result.duration_ms,
            timed_out: result.timed_out,
        })
        .await
        .map_err(|e| AgentError::Backend(e.to_string()))?;

    Ok(Some(result))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::agent::exec_rpc::LocalProcessBackend;

    #[test]
    fn round_trip_single_line_and_multiline_events() {
        let events = vec![
            StreamEvent::Started {
                id: "exec-1".into(),
                argv: vec!["echo".into(), "hi\nthere".into()],
                cwd: Some("/tmp".into()),
                ts_unix_ms: 1_700_000_000_000,
            },
            StreamEvent::Stdout {
                chunk: "line1\nline2\n".into(),
            },
            StreamEvent::Stderr {
                chunk: "warn: minor".into(),
            },
            StreamEvent::Exit {
                code: 0,
                duration_ms: 42,
                timed_out: false,
            },
            StreamEvent::PolicyDenied {
                reason: "blocked by policy".into(),
            },
        ];

        let mut buf = Vec::new();
        {
            let mut w = NdjsonSyncWriter::new(&mut buf);
            for ev in &events {
                let single = format_event(ev).expect("format");
                assert!(!single.contains('\n'), "NDJSON line must not contain raw LF");
                assert_eq!(parse_event(&single).expect("parse"), *ev);
                w.write_event(ev).expect("write");
            }
        }

        let stream_str = String::from_utf8(buf).expect("utf8");
        let parsed = parse_ndjson_stream(&stream_str).expect("parse stream");
        assert_eq!(parsed, events);
    }

    #[test]
    fn utf8_chunk_splitting_preserves_multibyte_chars() {
        let text = "hello 🚀 world 日本語 test";
        let chunks = split_utf8_chunks(text, 5);
        assert!(chunks.len() > 1);
        assert_eq!(chunks.concat(), text);
    }

    #[tokio::test]
    async fn exec_to_ndjson_streams_allowed_and_denied_runs() {
        let backend = LocalProcessBackend::new();
        let policy = AgentPolicy {
            agent_id: "ndjson-tester".into(),
            expires_at_unix: u64::MAX,
            allow_exec_prefixes: vec!["/bin/echo".into()],
            deny_exec_patterns: vec!["*forbidden*".into()],
            allowed_paths: vec![],
            allow_writes: false,
            allow_port_forward: false,
            max_timeout_ms: 5000,
        };

        // Allowed run
        let mut out = Vec::new();
        let res = exec_to_ndjson(
            &backend,
            &policy,
            ExecRequest {
                id: "ok-1".into(),
                argv: vec!["/bin/echo".into(), "structured-ok".into()],
                cwd: None,
                env: BTreeMap::new(),
                stdin: None,
                timeout_ms: Some(2000),
                max_output_bytes: None,
            },
            &mut out,
        )
        .await
        .expect("ndjson exec");
        assert!(res.is_some());
        let events = parse_ndjson_stream(&String::from_utf8(out).unwrap()).unwrap();
        assert_eq!(events.len(), 3);
        assert!(matches!(events[0], StreamEvent::Started { .. }));
        assert_eq!(
            events[1],
            StreamEvent::Stdout {
                chunk: "structured-ok\n".into()
            }
        );
        assert!(matches!(
            events[2],
            StreamEvent::Exit {
                code: 0,
                timed_out: false,
                ..
            }
        ));

        // Denied run
        let mut denied_out = Vec::new();
        let denied_res = exec_to_ndjson(
            &backend,
            &policy,
            ExecRequest {
                id: "deny-1".into(),
                argv: vec!["/bin/echo".into(), "forbidden-arg".into()],
                cwd: None,
                env: BTreeMap::new(),
                stdin: None,
                timeout_ms: None,
                max_output_bytes: None,
            },
            &mut denied_out,
        )
        .await
        .expect("policy denial is cleanly reported");
        assert!(denied_res.is_none());
        let denied_events =
            parse_ndjson_stream(&String::from_utf8(denied_out).unwrap()).unwrap();
        assert_eq!(denied_events.len(), 1);
        assert!(matches!(
            denied_events[0],
            StreamEvent::PolicyDenied { .. }
        ));
    }
}
