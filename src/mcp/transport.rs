//! Stateless Streamable HTTP/1.1 transport for the MCP server.
//!
//! Enforces strict preflight validation (`Host`, `Origin`, `MCP-Protocol-Version`,
//! `Content-Type`, body size limit, and rejection of `Mcp-Session-Id`).

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;

use serde_json::json;

/// Supported `MCP-Protocol-Version` header values.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26"];

/// Maximum header section size in bytes (64 KiB).
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Maximum number of HTTP headers accepted per request.
const MAX_HEADERS: usize = 128;

/// Headers that must not appear more than once on a request.
const SINGLE_VALUE_HEADERS: &[&str] = &[
    "host",
    "origin",
    "authorization",
    "content-type",
    "content-length",
    "mcp-session-id",
    "mcp-protocol-version",
];

/// Parsed HTTP/1.1 request passed to the MCP dispatcher.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    /// Look up a header value by lowercase name.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

/// Serialized HTTP/1.1 response returned to the client.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: &'static str,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Build a JSON HTTP response with `Content-Type: application/json`.
    #[must_use]
    pub fn json(status: u16, reason: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            reason,
            headers: vec![("Content-Type", "application/json".to_owned())],
            body,
        }
    }

    /// Build a JSON-RPC 2.0 error response.
    #[must_use]
    pub fn jsonrpc_error(
        status: u16,
        reason: &'static str,
        id: serde_json::Value,
        code: i64,
        message: impl Into<String>,
    ) -> Self {
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": code,
                "message": message.into(),
            }
        });
        let body = serde_json::to_vec(&payload).unwrap_or_default();
        Self::json(status, reason, body)
    }

    /// Attach an additional response header.
    #[must_use]
    pub fn with_header(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }

    /// Write the HTTP/1.1 response to `stream` and flush.
    pub fn write_to<W: Write>(&self, stream: &mut W) -> std::io::Result<()> {
        write!(
            stream,
            "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.status,
            self.reason,
            self.body.len()
        )?;
        for (name, value) in &self.headers {
            write!(stream, "{name}: {value}\r\n")?;
        }
        stream.write_all(b"\r\n")?;
        stream.write_all(&self.body)?;
        stream.flush()
    }
}

/// Normalize a `Host` header value for allowlist comparison (lowercase, trimmed).
#[must_use]
pub fn normalize_host(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

/// Normalize an `Origin` header value for allowlist comparison (lowercase, strip trailing `/`).
#[must_use]
pub fn normalize_origin(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_ascii_lowercase()
}

/// Return `true` if `content_type` has media type `application/json` (ignoring parameters).
#[must_use]
pub fn is_json_content_type(content_type: &str) -> bool {
    let media_type = content_type.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case("application/json")
}

/// Validate that a `MCP-Protocol-Version` value is supported.
#[must_use]
pub fn is_supported_protocol_version(version: &str) -> bool {
    let trimmed = version.trim();
    SUPPORTED_PROTOCOL_VERSIONS.contains(&trimmed)
}

/// Read and parse a single HTTP/1.1 request from `stream`, enforcing `max_body_bytes`.
///
/// Returns `Err(HttpResponse)` when the request is malformed or exceeds size limits.
pub fn read_http_request(
    stream: TcpStream,
    max_body_bytes: usize,
) -> std::result::Result<HttpRequest, HttpResponse> {
    let mut reader = BufReader::new(stream);
    let mut header_bytes = 0usize;

    let mut request_line = String::new();
    let read_n = reader.read_line(&mut request_line).map_err(|_| {
        HttpResponse::jsonrpc_error(
            400,
            "Bad Request",
            serde_json::Value::Null,
            -32600,
            "failed to read request line",
        )
    })?;
    if read_n == 0 {
        return Err(HttpResponse::jsonrpc_error(
            400,
            "Bad Request",
            serde_json::Value::Null,
            -32600,
            "empty HTTP request",
        ));
    }
    header_bytes += read_n;
    if header_bytes > MAX_HEADER_BYTES {
        return Err(HttpResponse::jsonrpc_error(
            431,
            "Request Header Fields Too Large",
            serde_json::Value::Null,
            -32600,
            "request line too large",
        ));
    }

    let mut parts = request_line
        .trim_end_matches(['\r', '\n'])
        .split_ascii_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| {
            HttpResponse::jsonrpc_error(
                400,
                "Bad Request",
                serde_json::Value::Null,
                -32600,
                "missing HTTP method",
            )
        })?
        .to_owned();
    let target = parts.next().ok_or_else(|| {
        HttpResponse::jsonrpc_error(
            400,
            "Bad Request",
            serde_json::Value::Null,
            -32600,
            "missing HTTP request target",
        )
    })?;
    let version = parts.next().ok_or_else(|| {
        HttpResponse::jsonrpc_error(
            400,
            "Bad Request",
            serde_json::Value::Null,
            -32600,
            "missing HTTP version",
        )
    })?;
    if parts.next().is_some()
        || (!version.eq_ignore_ascii_case("HTTP/1.1") && !version.eq_ignore_ascii_case("HTTP/1.0"))
    {
        return Err(HttpResponse::jsonrpc_error(
            400,
            "Bad Request",
            serde_json::Value::Null,
            -32600,
            "unsupported HTTP request line",
        ));
    }

    let path = target.split('?').next().unwrap_or(target).to_owned();

    let mut headers = BTreeMap::new();
    let mut header_count = 0usize;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).map_err(|_| {
            HttpResponse::jsonrpc_error(
                400,
                "Bad Request",
                serde_json::Value::Null,
                -32600,
                "failed to read headers",
            )
        })?;
        if n == 0 {
            return Err(HttpResponse::jsonrpc_error(
                400,
                "Bad Request",
                serde_json::Value::Null,
                -32600,
                "unexpected EOF in headers",
            ));
        }
        header_bytes += n;
        if header_bytes > MAX_HEADER_BYTES {
            return Err(HttpResponse::jsonrpc_error(
                431,
                "Request Header Fields Too Large",
                serde_json::Value::Null,
                -32600,
                "request headers too large",
            ));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            return Err(HttpResponse::jsonrpc_error(
                431,
                "Request Header Fields Too Large",
                serde_json::Value::Null,
                -32600,
                "too many HTTP headers",
            ));
        }
        let (name, value) = trimmed.split_once(':').ok_or_else(|| {
            HttpResponse::jsonrpc_error(
                400,
                "Bad Request",
                serde_json::Value::Null,
                -32600,
                "malformed HTTP header",
            )
        })?;
        let key = name.trim().to_ascii_lowercase();
        let val = value.trim().to_owned();
        if headers.contains_key(&key) && SINGLE_VALUE_HEADERS.contains(&key.as_str()) {
            return Err(HttpResponse::jsonrpc_error(
                400,
                "Bad Request",
                serde_json::Value::Null,
                -32600,
                format!("duplicate header '{key}' is not allowed"),
            ));
        }
        headers
            .entry(key)
            .and_modify(|existing: &mut String| {
                existing.push_str(", ");
                existing.push_str(&val);
            })
            .or_insert(val);
    }

    let body = read_body(&mut reader, &headers, max_body_bytes)?;

    Ok(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn read_body<R: BufRead>(
    reader: &mut R,
    headers: &BTreeMap<String, String>,
    max_body_bytes: usize,
) -> std::result::Result<Vec<u8>, HttpResponse> {
    let has_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let content_length = headers.get("content-length");

    if has_chunked && content_length.is_some() {
        return Err(HttpResponse::jsonrpc_error(
            400,
            "Bad Request",
            serde_json::Value::Null,
            -32600,
            "request must not include both Transfer-Encoding and Content-Length",
        ));
    }

    if has_chunked {
        return read_chunked_body(reader, max_body_bytes);
    }

    if let Some(len_str) = content_length {
        let len = len_str.parse::<usize>().map_err(|_| {
            HttpResponse::jsonrpc_error(
                400,
                "Bad Request",
                serde_json::Value::Null,
                -32600,
                "invalid Content-Length header",
            )
        })?;
        if len > max_body_bytes {
            return Err(HttpResponse::jsonrpc_error(
                413,
                "Payload Too Large",
                serde_json::Value::Null,
                -32600,
                format!("request body exceeds max_body_bytes ({max_body_bytes})"),
            ));
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).map_err(|_| {
            HttpResponse::jsonrpc_error(
                400,
                "Bad Request",
                serde_json::Value::Null,
                -32600,
                "incomplete HTTP request body",
            )
        })?;
        return Ok(buf);
    }

    Ok(Vec::new())
}

fn read_chunked_body<R: BufRead>(
    reader: &mut R,
    max_body_bytes: usize,
) -> std::result::Result<Vec<u8>, HttpResponse> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader.read_line(&mut size_line).map_err(|_| {
            HttpResponse::jsonrpc_error(
                400,
                "Bad Request",
                serde_json::Value::Null,
                -32600,
                "failed to read chunk size",
            )
        })?;
        if n == 0 {
            return Err(HttpResponse::jsonrpc_error(
                400,
                "Bad Request",
                serde_json::Value::Null,
                -32600,
                "unexpected EOF in chunked body",
            ));
        }
        let hex = size_line
            .trim_end_matches(['\r', '\n'])
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_size = usize::from_str_radix(hex, 16).map_err(|_| {
            HttpResponse::jsonrpc_error(
                400,
                "Bad Request",
                serde_json::Value::Null,
                -32600,
                "invalid chunk size",
            )
        })?;
        if chunk_size == 0 {
            // Drain trailing CRLF.
            let mut end_line = String::new();
            let _ = reader.read_line(&mut end_line);
            break;
        }
        if out.len().saturating_add(chunk_size) > max_body_bytes {
            return Err(HttpResponse::jsonrpc_error(
                413,
                "Payload Too Large",
                serde_json::Value::Null,
                -32600,
                format!("chunked request body exceeds max_body_bytes ({max_body_bytes})"),
            ));
        }
        let mut chunk = vec![0u8; chunk_size];
        reader.read_exact(&mut chunk).map_err(|_| {
            HttpResponse::jsonrpc_error(
                400,
                "Bad Request",
                serde_json::Value::Null,
                -32600,
                "incomplete chunk data",
            )
        })?;
        out.extend_from_slice(&chunk);
        let mut crlf = String::new();
        let _ = reader.read_line(&mut crlf);
    }
    Ok(out)
}
