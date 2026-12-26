//! Stateless Streamable HTTP/1.1 transport for the MCP server.
//!
//! Enforces strict bounded line reading, absolute per-request deadlines, strict header/body
//! framing (`Content-Length`, `Transfer-Encoding`), host/authority validation, and preflight
//! header normalization.

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use serde_json::json;

/// Default and sole supported MCP protocol version (`2025-06-18`).
pub const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";

/// Supported `MCP-Protocol-Version` header values.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &[DEFAULT_PROTOCOL_VERSION];

/// Maximum single HTTP request line size in bytes (8 KiB).
const MAX_REQUEST_LINE_BYTES: usize = 8 * 1024;

/// Maximum single HTTP header line size in bytes (8 KiB).
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;

/// Maximum header section size in bytes (64 KiB).
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Maximum number of HTTP headers accepted per request.
const MAX_HEADERS: usize = 128;

/// Maximum chunk-size or chunk-trailer line size in bytes (1 KiB).
const MAX_CHUNK_LINE_BYTES: usize = 1024;

/// Maximum total trailer section bytes in a chunked body (8 KiB).
const MAX_TRAILER_BYTES: usize = 8 * 1024;

/// Maximum number of trailer lines in a chunked body.
const MAX_TRAILER_LINES: usize = 32;

/// Headers that must not appear more than once on a request.
const SINGLE_VALUE_HEADERS: &[&str] = &[
    "host",
    ":authority",
    "origin",
    "authorization",
    "content-type",
    "content-length",
    "transfer-encoding",
    "mcp-session-id",
    "mcp-protocol-version",
];

/// Strictly parsed `Host` or `:authority` value (`host[:port]` or `[ipv6][:port]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHost {
    pub host: String,
    pub port: Option<u16>,
}

/// Strictly parse a Host or `:authority` value (`hostname[:port]` or `[ipv6][:port]`).
///
/// Rejects trailing junk after `]`, empty hosts, whitespace, userinfo (`@`), `/`,
/// non-ASCII-digit ports, and invalid `u16` ports.
#[must_use]
pub fn parse_host_authority(raw: &str) -> Option<ParsedHost> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed != raw
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b == b'@' || b == b'/' || b.is_ascii_control())
    {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix('[') {
        let (addr, after) = rest.split_once(']')?;
        if addr.is_empty()
            || addr.contains('[')
            || addr.contains(']')
            || addr.parse::<std::net::Ipv6Addr>().is_err()
        {
            return None;
        }
        let port = if after.is_empty() {
            None
        } else {
            let port_str = after.strip_prefix(':')?;
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(port_str.parse::<u16>().ok()?)
        };
        return Some(ParsedHost {
            host: format!("[{addr}]"),
            port,
        });
    }

    if lower.contains('[') || lower.contains(']') {
        return None;
    }

    match lower.rsplit_once(':') {
        Some((host, port_str)) => {
            if host.is_empty()
                || host.contains(':')
                || port_str.is_empty()
                || !port_str.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let port = port_str.parse::<u16>().ok()?;
            Some(ParsedHost {
                host: host.to_owned(),
                port: Some(port),
            })
        }
        None => Some(ParsedHost {
            host: lower,
            port: None,
        }),
    }
}

/// Validate a request's `Host` header and/or `:authority` (header or absolute-form URI) against
/// `allowed_hosts`.
///
/// If both `Host` and `:authority` are present, they must agree after parsing.
/// A portless entry in `allowed_hosts` allows any port on that host; an entry with an explicit
/// port enforces an exact port match.
#[must_use]
pub fn validate_request_host(req: &HttpRequest, allowed: &[ParsedHost]) -> bool {
    let header_host = match req.header("host") {
        Some(raw) => match parse_host_authority(raw) {
            Some(parsed) => Some(parsed),
            None => return false,
        },
        None => None,
    };

    let authority_header = match req.header(":authority") {
        Some(raw) => match parse_host_authority(raw) {
            Some(parsed) => Some(parsed),
            None => return false,
        },
        None => None,
    };

    let uri_authority = match req.authority.as_deref() {
        Some(raw) => match parse_host_authority(raw) {
            Some(parsed) => Some(parsed),
            None => return false,
        },
        None => None,
    };

    let effective_authority = match (authority_header, uri_authority) {
        (Some(a), Some(u)) => {
            if a != u {
                return false;
            }
            Some(a)
        }
        (Some(a), None) => Some(a),
        (None, Some(u)) => Some(u),
        (None, None) => None,
    };

    let candidate = match (header_host, effective_authority) {
        (Some(h), Some(a)) => {
            if h != a {
                return false;
            }
            h
        }
        (Some(h), None) => h,
        (None, Some(a)) => a,
        (None, None) => return false,
    };

    allowed.iter().any(|rule| {
        rule.host == candidate.host && (rule.port.is_none() || rule.port == candidate.port)
    })
}

/// Parsed HTTP/1.1 request passed to the MCP dispatcher.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub authority: Option<String>,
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
    pub fn write_to<W: Write>(&self, stream: &mut W) -> io::Result<()> {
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

/// Transport-layer parsing or framing error paired with its audit decision label.
#[derive(Debug, Clone)]
pub struct TransportError {
    pub decision: &'static str,
    pub response: HttpResponse,
}

impl TransportError {
    fn new(decision: &'static str, response: HttpResponse) -> Self {
        Self { decision, response }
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

/// `Read` wrapper enforcing a single absolute deadline across the entire HTTP request.
struct DeadlineReader {
    stream: TcpStream,
    deadline: Instant,
}

impl DeadlineReader {
    fn new(stream: TcpStream, deadline: Instant) -> Self {
        Self { stream, deadline }
    }
}

impl Read for DeadlineReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(remaining) = self.deadline.checked_duration_since(Instant::now()) else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "request deadline exceeded",
            ));
        };
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "request deadline exceeded",
            ));
        }
        let _ = self.stream.set_read_timeout(Some(remaining));
        match self.stream.read(buf) {
            Ok(n) => Ok(n),
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::TimedOut =>
            {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "request deadline exceeded",
                ))
            }
            Err(err) => Err(err),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineReadError {
    Eof,
    TooLong,
    Timeout,
    Io,
    InvalidUtf8,
}

/// Read a single `\n`-terminated line strictly bounded to `limit` bytes without over-allocating.
fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    limit: usize,
) -> std::result::Result<String, LineReadError> {
    let mut buf = Vec::new();
    loop {
        let chunk = match reader.fill_buf() {
            Ok(c) => c,
            Err(err)
                if err.kind() == io::ErrorKind::TimedOut
                    || err.kind() == io::ErrorKind::WouldBlock =>
            {
                return Err(LineReadError::Timeout);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(LineReadError::Io),
        };
        if chunk.is_empty() {
            return if buf.is_empty() {
                Err(LineReadError::Eof)
            } else {
                Err(LineReadError::Io)
            };
        }
        if let Some(nl_pos) = chunk.iter().position(|&b| b == b'\n') {
            let take_len = nl_pos + 1;
            if buf.len().saturating_add(take_len) > limit {
                reader.consume(take_len);
                return Err(LineReadError::TooLong);
            }
            buf.extend_from_slice(&chunk[..take_len]);
            reader.consume(take_len);
            break;
        }
        let remaining = limit.saturating_sub(buf.len());
        if chunk.len() > remaining {
            reader.consume(remaining);
            return Err(LineReadError::TooLong);
        }
        buf.extend_from_slice(chunk);
        let consumed = chunk.len();
        reader.consume(consumed);
    }
    String::from_utf8(buf).map_err(|_| LineReadError::InvalidUtf8)
}

fn read_exact_bounded<R: Read>(
    reader: &mut R,
    len: usize,
    out: &mut Vec<u8>,
) -> std::result::Result<(), TransportError> {
    let mut remaining = len;
    let mut tmp = [0u8; 8192];
    out.reserve(len.min(64 * 1024));

    while remaining > 0 {
        let want = remaining.min(tmp.len());
        match reader.read(&mut tmp[..want]) {
            Ok(0) => {
                return Err(TransportError::new(
                    "incomplete_body",
                    HttpResponse::jsonrpc_error(
                        400,
                        "Bad Request",
                        serde_json::Value::Null,
                        -32600,
                        "incomplete HTTP request body",
                    ),
                ));
            }
            Ok(n) => {
                out.extend_from_slice(&tmp[..n]);
                remaining -= n;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err)
                if err.kind() == io::ErrorKind::TimedOut
                    || err.kind() == io::ErrorKind::WouldBlock =>
            {
                return Err(TransportError::new(
                    "request_timeout",
                    HttpResponse::jsonrpc_error(
                        408,
                        "Request Timeout",
                        serde_json::Value::Null,
                        -32600,
                        "request deadline exceeded while reading body",
                    ),
                ));
            }
            Err(_) => {
                return Err(TransportError::new(
                    "body_read_error",
                    HttpResponse::jsonrpc_error(
                        400,
                        "Bad Request",
                        serde_json::Value::Null,
                        -32600,
                        "failed to read HTTP request body",
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Return `true` if `b` is a valid RFC 9110 HTTP token character (`tchar`).
#[must_use]
fn is_http_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn parse_request_target(target: &str) -> (Option<String>, String) {
    let lower = target.to_ascii_lowercase();
    let rest = if lower.starts_with("http://") {
        Some(&target[7..])
    } else if lower.starts_with("https://") {
        Some(&target[8..])
    } else {
        None
    };

    if let Some(after_scheme) = rest {
        let (auth, path_and_query) = match after_scheme.find('/') {
            Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
            None => (after_scheme, "/"),
        };
        let path = path_and_query
            .split('?')
            .next()
            .unwrap_or(path_and_query)
            .to_owned();
        return (Some(auth.to_owned()), path);
    }

    let path = target.split('?').next().unwrap_or(target).to_owned();
    (None, path)
}

/// Read and parse a single HTTP/1.1 request from `stream`, enforcing `max_body_bytes` and an
/// absolute `request_timeout` deadline across the entire request.
pub fn read_http_request(
    stream: TcpStream,
    max_body_bytes: usize,
    request_timeout: Duration,
) -> std::result::Result<HttpRequest, TransportError> {
    let deadline = Instant::now() + request_timeout;
    let mut reader = BufReader::new(DeadlineReader::new(stream, deadline));
    read_http_request_from_reader(&mut reader, max_body_bytes)
}

/// Parse a single HTTP/1.1 request from any [`BufRead`] source (used by [`read_http_request`] and
/// unit tests).
pub(crate) fn read_http_request_from_reader<R: BufRead>(
    reader: &mut R,
    max_body_bytes: usize,
) -> std::result::Result<HttpRequest, TransportError> {
    let mut header_bytes = 0usize;

    let request_line = read_bounded_line(reader, MAX_REQUEST_LINE_BYTES).map_err(|err| {
        map_line_error(err, "request line", 431, "Request Header Fields Too Large")
    })?;
    header_bytes = header_bytes.saturating_add(request_line.len());
    if header_bytes > MAX_HEADER_BYTES {
        return Err(TransportError::new(
            "header_too_large",
            HttpResponse::jsonrpc_error(
                431,
                "Request Header Fields Too Large",
                serde_json::Value::Null,
                -32600,
                "request line too large",
            ),
        ));
    }

    let mut parts = request_line
        .trim_end_matches(['\r', '\n'])
        .split_ascii_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| {
            TransportError::new(
                "malformed_request",
                HttpResponse::jsonrpc_error(
                    400,
                    "Bad Request",
                    serde_json::Value::Null,
                    -32600,
                    "missing HTTP method",
                ),
            )
        })?
        .to_owned();
    let target = parts.next().ok_or_else(|| {
        TransportError::new(
            "malformed_request",
            HttpResponse::jsonrpc_error(
                400,
                "Bad Request",
                serde_json::Value::Null,
                -32600,
                "missing HTTP request target",
            ),
        )
    })?;
    let version = parts.next().ok_or_else(|| {
        TransportError::new(
            "malformed_request",
            HttpResponse::jsonrpc_error(
                400,
                "Bad Request",
                serde_json::Value::Null,
                -32600,
                "missing HTTP version",
            ),
        )
    })?;
    if parts.next().is_some()
        || (!version.eq_ignore_ascii_case("HTTP/1.1") && !version.eq_ignore_ascii_case("HTTP/1.0"))
    {
        return Err(TransportError::new(
            "malformed_request",
            HttpResponse::jsonrpc_error(
                400,
                "Bad Request",
                serde_json::Value::Null,
                -32600,
                "unsupported HTTP request line",
            ),
        ));
    }

    let (authority, path) = parse_request_target(target);

    let mut headers = BTreeMap::new();
    let mut header_count = 0usize;
    loop {
        let line = read_bounded_line(reader, MAX_HEADER_LINE_BYTES).map_err(|err| match err {
            LineReadError::Eof => TransportError::new(
                "malformed_request",
                HttpResponse::jsonrpc_error(
                    400,
                    "Bad Request",
                    serde_json::Value::Null,
                    -32600,
                    "unexpected EOF in headers",
                ),
            ),
            other => map_line_error(other, "header line", 431, "Request Header Fields Too Large"),
        })?;
        header_bytes = header_bytes.saturating_add(line.len());
        if header_bytes > MAX_HEADER_BYTES {
            return Err(TransportError::new(
                "header_too_large",
                HttpResponse::jsonrpc_error(
                    431,
                    "Request Header Fields Too Large",
                    serde_json::Value::Null,
                    -32600,
                    "request headers too large",
                ),
            ));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            return Err(TransportError::new(
                "header_too_large",
                HttpResponse::jsonrpc_error(
                    431,
                    "Request Header Fields Too Large",
                    serde_json::Value::Null,
                    -32600,
                    "too many HTTP headers",
                ),
            ));
        }

        // Explicitly support `:authority` pseudo-header; all other header names must be strict
        // RFC 9110 tokens (no whitespace before `:`).
        let (key, raw_val) = if let Some(rest) = trimmed.strip_prefix(':') {
            let Some((pseudo_name, val)) = rest.split_once(':') else {
                return Err(TransportError::new(
                    "malformed_header",
                    HttpResponse::jsonrpc_error(
                        400,
                        "Bad Request",
                        serde_json::Value::Null,
                        -32600,
                        "malformed HTTP header",
                    ),
                ));
            };
            if !pseudo_name.eq_ignore_ascii_case("authority") {
                return Err(TransportError::new(
                    "malformed_header",
                    HttpResponse::jsonrpc_error(
                        400,
                        "Bad Request",
                        serde_json::Value::Null,
                        -32600,
                        "unsupported HTTP pseudo-header",
                    ),
                ));
            }
            (":authority".to_owned(), val)
        } else {
            let (name, value) = trimmed.split_once(':').ok_or_else(|| {
                TransportError::new(
                    "malformed_header",
                    HttpResponse::jsonrpc_error(
                        400,
                        "Bad Request",
                        serde_json::Value::Null,
                        -32600,
                        "malformed HTTP header",
                    ),
                )
            })?;
            if name.is_empty() || !name.bytes().all(is_http_token_char) {
                return Err(TransportError::new(
                    "malformed_header",
                    HttpResponse::jsonrpc_error(
                        400,
                        "Bad Request",
                        serde_json::Value::Null,
                        -32600,
                        "invalid HTTP header name",
                    ),
                ));
            }
            (name.to_ascii_lowercase(), value)
        };

        let val = raw_val.trim().to_owned();
        if headers.contains_key(&key) && SINGLE_VALUE_HEADERS.contains(&key.as_str()) {
            return Err(TransportError::new(
                "duplicate_header",
                HttpResponse::jsonrpc_error(
                    400,
                    "Bad Request",
                    serde_json::Value::Null,
                    -32600,
                    format!("duplicate header '{key}' is not allowed"),
                ),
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

    let body = read_body(reader, &headers, max_body_bytes)?;

    Ok(HttpRequest {
        method,
        path,
        authority,
        headers,
        body,
    })
}

fn map_line_error(
    err: LineReadError,
    label: &str,
    too_long_status: u16,
    too_long_reason: &'static str,
) -> TransportError {
    match err {
        LineReadError::TooLong => TransportError::new(
            "header_too_large",
            HttpResponse::jsonrpc_error(
                too_long_status,
                too_long_reason,
                serde_json::Value::Null,
                -32600,
                format!("{label} exceeds maximum allowed length"),
            ),
        ),
        LineReadError::Timeout => TransportError::new(
            "request_timeout",
            HttpResponse::jsonrpc_error(
                408,
                "Request Timeout",
                serde_json::Value::Null,
                -32600,
                "request deadline exceeded",
            ),
        ),
        LineReadError::Eof => TransportError::new(
            "empty_request",
            HttpResponse::jsonrpc_error(
                400,
                "Bad Request",
                serde_json::Value::Null,
                -32600,
                "empty HTTP request",
            ),
        ),
        LineReadError::InvalidUtf8 | LineReadError::Io => TransportError::new(
            "malformed_request",
            HttpResponse::jsonrpc_error(
                400,
                "Bad Request",
                serde_json::Value::Null,
                -32600,
                format!("failed to read {label}"),
            ),
        ),
    }
}

fn read_body<R: BufRead>(
    reader: &mut R,
    headers: &BTreeMap<String, String>,
    max_body_bytes: usize,
) -> std::result::Result<Vec<u8>, TransportError> {
    let transfer_encoding = headers.get("transfer-encoding");
    let content_length = headers.get("content-length");

    if transfer_encoding.is_some() && content_length.is_some() {
        return Err(TransportError::new(
            "conflicting_framing",
            HttpResponse::jsonrpc_error(
                400,
                "Bad Request",
                serde_json::Value::Null,
                -32600,
                "request must not include both Transfer-Encoding and Content-Length",
            ),
        ));
    }

    if let Some(te) = transfer_encoding {
        let tokens: Vec<&str> = te.split(',').map(str::trim).collect();
        if tokens.len() != 1 || !tokens[0].eq_ignore_ascii_case("chunked") {
            return Err(TransportError::new(
                "invalid_transfer_encoding",
                HttpResponse::jsonrpc_error(
                    400,
                    "Bad Request",
                    serde_json::Value::Null,
                    -32600,
                    "unsupported Transfer-Encoding header (only 'chunked' is supported)",
                ),
            ));
        }
        return read_chunked_body(reader, max_body_bytes);
    }

    if let Some(len_str) = content_length {
        if len_str.is_empty() || !len_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(TransportError::new(
                "invalid_content_length",
                HttpResponse::jsonrpc_error(
                    400,
                    "Bad Request",
                    serde_json::Value::Null,
                    -32600,
                    "invalid Content-Length header",
                ),
            ));
        }
        let len = len_str.parse::<usize>().map_err(|_| {
            TransportError::new(
                "invalid_content_length",
                HttpResponse::jsonrpc_error(
                    400,
                    "Bad Request",
                    serde_json::Value::Null,
                    -32600,
                    "invalid Content-Length header",
                ),
            )
        })?;
        if len > max_body_bytes {
            return Err(TransportError::new(
                "payload_too_large",
                HttpResponse::jsonrpc_error(
                    413,
                    "Payload Too Large",
                    serde_json::Value::Null,
                    -32600,
                    format!("request body exceeds max_body_bytes ({max_body_bytes})"),
                ),
            ));
        }
        let mut buf = Vec::new();
        read_exact_bounded(reader, len, &mut buf)?;
        return Ok(buf);
    }

    Ok(Vec::new())
}

fn read_chunked_body<R: BufRead>(
    reader: &mut R,
    max_body_bytes: usize,
) -> std::result::Result<Vec<u8>, TransportError> {
    let mut out = Vec::new();
    loop {
        let size_line = read_bounded_line(reader, MAX_CHUNK_LINE_BYTES)
            .map_err(|err| map_line_error(err, "chunk size line", 400, "Bad Request"))?;
        let hex = size_line
            .trim_end_matches(['\r', '\n'])
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(TransportError::new(
                "invalid_chunk_size",
                HttpResponse::jsonrpc_error(
                    400,
                    "Bad Request",
                    serde_json::Value::Null,
                    -32600,
                    "invalid chunk size",
                ),
            ));
        }
        let chunk_size = usize::from_str_radix(hex, 16).map_err(|_| {
            TransportError::new(
                "invalid_chunk_size",
                HttpResponse::jsonrpc_error(
                    400,
                    "Bad Request",
                    serde_json::Value::Null,
                    -32600,
                    "invalid chunk size",
                ),
            )
        })?;
        if chunk_size == 0 {
            // Drain bounded optional trailers until terminating empty CRLF line.
            let mut trailer_bytes = 0usize;
            let mut trailer_lines = 0usize;
            loop {
                let trailer_line = read_bounded_line(reader, MAX_CHUNK_LINE_BYTES)
                    .map_err(|err| map_line_error(err, "chunk trailer", 400, "Bad Request"))?;
                trailer_bytes = trailer_bytes.saturating_add(trailer_line.len());
                trailer_lines += 1;
                if trailer_bytes > MAX_TRAILER_BYTES || trailer_lines > MAX_TRAILER_LINES {
                    return Err(TransportError::new(
                        "header_too_large",
                        HttpResponse::jsonrpc_error(
                            431,
                            "Request Header Fields Too Large",
                            serde_json::Value::Null,
                            -32600,
                            "chunked trailers too large",
                        ),
                    ));
                }
                if trailer_line.trim_end_matches(['\r', '\n']).is_empty() {
                    break;
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_size) > max_body_bytes {
            return Err(TransportError::new(
                "payload_too_large",
                HttpResponse::jsonrpc_error(
                    413,
                    "Payload Too Large",
                    serde_json::Value::Null,
                    -32600,
                    format!("chunked request body exceeds max_body_bytes ({max_body_bytes})"),
                ),
            ));
        }
        read_exact_bounded(reader, chunk_size, &mut out)?;
        let crlf = read_bounded_line(reader, MAX_CHUNK_LINE_BYTES)
            .map_err(|err| map_line_error(err, "chunk terminator", 400, "Bad Request"))?;
        if !crlf.trim_end_matches(['\r', '\n']).is_empty() {
            return Err(TransportError::new(
                "malformed_chunk",
                HttpResponse::jsonrpc_error(
                    400,
                    "Bad Request",
                    serde_json::Value::Null,
                    -32600,
                    "malformed chunk terminator",
                ),
            ));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn parse_host_authority_handles_ipv6_ports_and_rejects_malformed() {
        assert_eq!(
            parse_host_authority("[::1]:8080"),
            Some(ParsedHost {
                host: "[::1]".to_owned(),
                port: Some(8080),
            })
        );
        assert_eq!(
            parse_host_authority("[::1]"),
            Some(ParsedHost {
                host: "[::1]".to_owned(),
                port: None,
            })
        );
        assert_eq!(
            parse_host_authority("Gateway.Local"),
            Some(ParsedHost {
                host: "gateway.local".to_owned(),
                port: None,
            })
        );
        assert_eq!(
            parse_host_authority("127.0.0.1:9090"),
            Some(ParsedHost {
                host: "127.0.0.1".to_owned(),
                port: Some(9090),
            })
        );

        assert_eq!(parse_host_authority(""), None);
        assert_eq!(parse_host_authority(" 127.0.0.1"), None);
        assert_eq!(parse_host_authority("user@127.0.0.1"), None);
        assert_eq!(parse_host_authority("127.0.0.1/path"), None);
        assert_eq!(parse_host_authority("[::1]junk"), None);
        assert_eq!(parse_host_authority("[::1]:+8080"), None);
        assert_eq!(parse_host_authority("127.0.0.1:99999"), None);
        assert_eq!(parse_host_authority("::1"), None);
    }

    #[test]
    fn bounded_line_reader_rejects_oversized_request_line_without_newline() {
        let huge = vec![b'A'; MAX_REQUEST_LINE_BYTES + 1024];
        let mut cursor = Cursor::new(huge);
        let Err(err) = read_http_request_from_reader(&mut cursor, 1024) else {
            panic!("expected 431 error for oversized request line");
        };
        assert_eq!(err.response.status, 431);
        assert_eq!(err.decision, "header_too_large");
    }

    #[test]
    fn rejects_plus_content_length_and_space_before_colon_and_bad_te() {
        let plus_cl =
            b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: +4\r\n\r\ntest";
        let Err(err) = read_http_request_from_reader(&mut Cursor::new(&plus_cl[..]), 1024) else {
            panic!("expected 400 for +Content-Length");
        };
        assert_eq!(err.response.status, 400);

        let space_colon =
            b"POST /mcp HTTP/1.1\r\nHost : 127.0.0.1:8080\r\nContent-Length: 0\r\n\r\n";
        let Err(err) = read_http_request_from_reader(&mut Cursor::new(&space_colon[..]), 1024)
        else {
            panic!("expected 400 for space before colon");
        };
        assert_eq!(err.response.status, 400);

        let bad_te =
            b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nTransfer-Encoding: gzip, chunked\r\n\r\n";
        let Err(err) = read_http_request_from_reader(&mut Cursor::new(&bad_te[..]), 1024) else {
            panic!("expected 400 for multi-token TE");
        };
        assert_eq!(err.response.status, 400);

        let substr_te =
            b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nTransfer-Encoding: xchunked\r\n\r\n";
        let Err(err) = read_http_request_from_reader(&mut Cursor::new(&substr_te[..]), 1024) else {
            panic!("expected 400 for xchunked TE");
        };
        assert_eq!(err.response.status, 400);
    }
}
