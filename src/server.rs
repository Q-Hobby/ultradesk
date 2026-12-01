use crate::input::InputEvent;
use crate::session::ControlSession;
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use std::thread;
use std::time::Duration;

pub const DEFAULT_VIEWER_HTML: &str = include_str!("../viewer.html");
pub const DEFAULT_APP_ICON_PNG: &[u8] = include_bytes!("../ultradesk-rust.png");

pub use crate::gui::GuiLaunchOutcome;

pub fn materialize_embedded_gui_assets(target_dir: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(target_dir)
        .map_err(|e| format!("failed to create runtime GUI dir: {}", e))?;
    let viewer_path = target_dir.join("viewer.html");
    let icon_path = target_dir.join("ultradesk-rust.png");
    fs::write(&viewer_path, DEFAULT_VIEWER_HTML.as_bytes())
        .map_err(|e| format!("failed to write embedded viewer.html: {}", e))?;
    fs::write(&icon_path, DEFAULT_APP_ICON_PNG)
        .map_err(|e| format!("failed to write embedded icon: {}", e))?;
    Ok(viewer_path)
}

pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err(format!("Invalid base64 character: {}", b as char)),
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

pub fn encode_base64(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = if chunk.len() > 1 {
            chunk[1] as usize
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            chunk[2] as usize
        } else {
            0
        };
        out.push(TABLE[b0 >> 2] as char);
        out.push(TABLE[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((b1 & 0x0F) << 2) | (b2 >> 6)] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[b2 & 0x3F] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[derive(Deserialize, Default)]
struct ConnectRequest {
    #[serde(default)]
    id: String,
    #[serde(default)]
    pass: String,
    #[serde(default)]
    partner_id: String,
    #[serde(default)]
    password: String,
    #[serde(default = "default_true")]
    remember: bool,
}

#[derive(Deserialize, Default)]
struct AudioToggleRequest {
    #[serde(default = "default_true")]
    enable: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize, Default)]
struct ClipboardUpdateRequest {
    #[serde(default)]
    text: String,
    #[serde(default)]
    sync_from_system: bool,
}

#[derive(Deserialize, Default)]
struct FileSendRequest {
    #[serde(default)]
    file_name: String,
    #[serde(default)]
    data_base64: String,
    #[serde(default)]
    file_path: String,
}

#[derive(Deserialize, Default)]
struct FileActionRequest {
    #[serde(default)]
    file_id: String,
}

#[derive(Deserialize, Default)]
struct FileReceiveRequest {
    #[serde(default, alias = "file_path", alias = "path")]
    remote_path: String,
}

#[derive(Deserialize, Default)]
struct ChatSendRequest {
    #[serde(default)]
    text: String,
}

#[derive(Deserialize, Default)]
struct MonitorSelectRequest {
    #[serde(default, alias = "monitor")]
    index: Option<usize>,
    #[serde(default, alias = "monitors")]
    indices: Option<Vec<usize>>,
}

#[derive(Deserialize, Default)]
struct TextSendRequest {
    #[serde(default)]
    text: String,
    #[serde(default)]
    caps_lock: bool,
}

#[derive(Deserialize, Default)]
struct HostControlRequest {
    #[serde(default = "default_true")]
    allow_control: bool,
}

#[derive(Deserialize, Default)]
struct MasterPasswordRequest {
    #[serde(default)]
    password: Option<String>,
}

#[derive(Deserialize)]
struct MacPermissionRequest {
    kind: crate::host::MacOsPermissionKind,
}

#[derive(Debug, Default, Deserialize)]
struct PreferencesRequest {
    #[serde(default)]
    theme: Option<String>,
    #[serde(default)]
    language: Option<String>,
    #[serde(default)]
    toolbar_collapsed: Option<bool>,
    #[serde(default)]
    minimize_to_tray: Option<bool>,
}

pub const MAX_HTTP_LINE_BYTES: usize = 8 * 1024;
pub const MAX_HTTP_HEADERS: usize = 64;
pub const MAX_HTTP_HEADER_BLOCK_BYTES: usize = 16 * 1024;

pub const MAX_PORTAL_CLIENTS: usize = 32;

struct ClientPermit(Arc<AtomicUsize>);

impl Drop for ClientPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, Default)]
pub struct PortalHttpOptions {
    pub bootstrap_token: Option<String>,
    pub mcp_enabled: bool,
    pub mcp_token: Option<String>,
}

pub struct PortalServer {
    pub bind_addr: String,
    pub port: u16,
    pub session: ControlSession,
    pub shutdown: Arc<AtomicBool>,
    pub viewer_token: String,
    pub bootstrap_token: Option<String>,
    pub mcp_enabled: bool,
    pub mcp_token: Option<String>,
    viewer_path: Option<PathBuf>,
}

impl PortalServer {
    pub fn bind(
        host: &str,
        port: u16,
        session: ControlSession,
        viewer_path: Option<PathBuf>,
    ) -> Result<(Self, TcpListener), String> {
        let listener = TcpListener::bind(format!("{}:{}", host, port))
            .map_err(|e| format!("Failed to bind HTTP portal on {}:{}: {}", host, port, e))?;
        let local_addr = listener
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| format!("{}:{}", host, port));
        let bound_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
        let viewer_token = crate::profile::generate_ephemeral_device_id().to_ascii_lowercase();
        Ok((
            Self {
                bind_addr: local_addr,
                port: bound_port,
                session,
                shutdown: Arc::new(AtomicBool::new(false)),
                viewer_token,
                bootstrap_token: None,
                mcp_enabled: false,
                mcp_token: None,
                viewer_path,
            },
            listener,
        ))
    }

    pub fn enable_gui_bootstrap(&mut self) -> String {
        let tok = crate::profile::generate_ephemeral_device_id().to_ascii_lowercase();
        self.bootstrap_token = Some(tok.clone());
        tok
    }

    pub fn set_mcp_config(&mut self, enabled: bool, token: Option<String>) {
        self.mcp_enabled = enabled;
        self.mcp_token = token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
    }

    pub fn spawn(self, listener: TcpListener) -> thread::JoinHandle<()> {
        let active_clients = Arc::new(AtomicUsize::new(0));
        let _ = listener.set_nonblocking(true);
        thread::spawn(move || {
            while !self.shutdown.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        if active_clients.load(Ordering::SeqCst) >= MAX_PORTAL_CLIENTS {
                            let _ = write_http_response(
                                &mut stream,
                                503,
                                "application/json; charset=utf-8",
                                &[],
                                b"{\"ok\":false,\"error\":\"Service Unavailable\"}",
                                false,
                            );
                            continue;
                        }
                        active_clients.fetch_add(1, Ordering::SeqCst);
                        let permit = ClientPermit(active_clients.clone());
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_nodelay(true);
                        let session = self.session.clone();
                        let viewer_path = self.viewer_path.clone();
                        let viewer_token = self.viewer_token.clone();
                        let bind_addr = self.bind_addr.clone();
                        let opts = PortalHttpOptions {
                            bootstrap_token: self.bootstrap_token.clone(),
                            mcp_enabled: self.mcp_enabled,
                            mcp_token: self.mcp_token.clone(),
                        };
                        thread::spawn(move || {
                            let _permit = permit;
                            let _ = handle_http_client_with_options(
                                stream,
                                session,
                                viewer_path,
                                &viewer_token,
                                &bind_addr,
                                &opts,
                            );
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => {
                        if self.shutdown.load(Ordering::SeqCst) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                }
            }
        })
    }
}

fn parse_query_params(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let mut iter = pair.splitn(2, '=');
        let k = iter.next().unwrap_or_default().to_string();
        let v = iter.next().unwrap_or_default().to_string();
        map.insert(k, v);
    }
    map
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    keep_alive: bool,
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "OK",
    };
    let conn_val = if keep_alive { "keep-alive" } else { "close" };
    let mut header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: frame-ancestors 'none'\r\nConnection: {}\r\n",
        status,
        reason,
        content_type,
        body.len(),
        conn_val
    );
    for (k, v) in extra_headers {
        header.push_str(&format!("{}: {}\r\n", k, v));
    }
    header.push_str("\r\n");
    stream.write_all(header.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()
}

fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    value: &serde_json::Value,
    keep_alive: bool,
) -> std::io::Result<()> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    write_http_response(
        stream,
        status,
        "application/json; charset=utf-8",
        &[],
        &body,
        keep_alive,
    )
}

#[derive(Debug)]
pub(crate) enum BoundedLineRead {
    Line(String),
    Eof,
    TooLarge,
    IoError,
}

pub(crate) fn read_bounded_line<R: BufRead>(reader: &mut R, max_len: usize) -> BoundedLineRead {
    let mut buf = Vec::new();
    match reader
        .take((max_len + 1) as u64)
        .read_until(b'\n', &mut buf)
    {
        Ok(0) => BoundedLineRead::Eof,
        Ok(_) => {
            if buf.len() > max_len && !buf.ends_with(b"\n") {
                BoundedLineRead::TooLarge
            } else {
                BoundedLineRead::Line(String::from_utf8_lossy(&buf).into_owned())
            }
        }
        Err(_) => BoundedLineRead::IoError,
    }
}

fn close_after_error_response<R: BufRead>(stream: &mut TcpStream, reader: &mut R) {
    let _ = stream.set_nonblocking(true);
    loop {
        match reader.fill_buf() {
            Ok(buf) if !buf.is_empty() => {
                let len = buf.len();
                reader.consume(len);
            }
            _ => break,
        }
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

pub(crate) fn is_allowed_origin(origin: &str, bind_addr: &str) -> bool {
    let trimmed = origin.trim();
    if trimmed.is_empty() {
        return true;
    }
    let rest = match trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
    {
        Some(r) => r,
        None => return false,
    };
    let host_port = rest.split('/').next().unwrap_or("");
    if host_port.eq_ignore_ascii_case(bind_addr) {
        return true;
    }
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") || host == "::1"
}

fn extract_cookie_token(cookie_header: &str) -> Option<&str> {
    for part in cookie_header.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == "ultradesk_token" {
                return Some(v.trim());
            }
        }
    }
    None
}

fn extract_host_from_address(addr: &str) -> &str {
    let trimmed = addr.trim();
    if trimmed.starts_with('[') {
        if let Some(end) = trimmed.find(']') {
            return &trimmed[..=end];
        }
    }
    if trimmed == "::1" {
        return "::1";
    }
    trimmed.split(':').next().unwrap_or(trimmed)
}

pub(crate) fn is_allowed_host_header(host_header: Option<&str>, bind_addr: &str) -> bool {
    let Some(raw) = host_header else {
        return false;
    };
    let host = extract_host_from_address(raw);
    if host.is_empty() {
        return false;
    }
    if host.eq_ignore_ascii_case("127.0.0.1")
        || host.eq_ignore_ascii_case("localhost")
        || host == "::1"
        || host == "[::1]"
    {
        return true;
    }
    let bind_host = extract_host_from_address(bind_addr);
    !bind_host.is_empty()
        && bind_host != "0.0.0.0"
        && bind_host != "::"
        && bind_host != "[::]"
        && (host.eq_ignore_ascii_case(bind_host)
            || (host == "::1" && bind_host == "[::1]")
            || (host == "[::1]" && bind_host == "::1"))
}

pub fn handle_http_client(
    stream: TcpStream,
    session: ControlSession,
    viewer_path: Option<PathBuf>,
    viewer_token: &str,
    bind_addr: &str,
) -> std::io::Result<()> {
    handle_http_client_with_options(
        stream,
        session,
        viewer_path,
        viewer_token,
        bind_addr,
        &PortalHttpOptions::default(),
    )
}

pub(crate) fn handle_http_client_with_options(
    mut stream: TcpStream,
    session: ControlSession,
    viewer_path: Option<PathBuf>,
    viewer_token: &str,
    bind_addr: &str,
    opts: &PortalHttpOptions,
) -> std::io::Result<()> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut reader = BufReader::new(stream.try_clone()?);
    loop {
        let request_line = match read_bounded_line(&mut reader, MAX_HTTP_LINE_BYTES) {
            BoundedLineRead::Line(line) => {
                if line == "\r\n" || line == "\n" {
                    continue;
                }
                line
            }
            BoundedLineRead::Eof | BoundedLineRead::IoError => break,
            BoundedLineRead::TooLarge => {
                let _ = write_json_response(
                    &mut stream,
                    431,
                    &json!({ "ok": false, "error": "Request line too large" }),
                    false,
                );
                close_after_error_response(&mut stream, &mut reader);
                break;
            }
        };
        let parts: Vec<&str> = request_line.split_whitespace().collect();
        if parts.len() < 2 {
            break;
        }
        let method = parts[0];
        let raw_target = parts[1];
        let http_version = if parts.len() >= 3 {
            parts[2]
        } else {
            "HTTP/1.1"
        };
        let (path, query_str) = match raw_target.split_once('?') {
            Some((p, q)) => (p, q),
            None => (raw_target, ""),
        };
        let query = parse_query_params(query_str);

        let mut content_length = 0usize;
        let mut connection_header: Option<String> = None;
        let mut content_type: Option<String> = None;
        let mut origin_header: Option<String> = None;
        let mut sec_fetch_site: Option<String> = None;
        let mut x_viewer_token: Option<String> = None;
        let mut cookie_token: Option<String> = None;
        let mut host_header: Option<String> = None;
        let mut authorization_header: Option<String> = None;
        let mut x_mcp_token: Option<String> = None;
        let mut header_read_err = false;
        let mut header_too_large = false;
        let mut header_count = 0usize;
        let mut total_header_bytes = request_line.len();
        loop {
            match read_bounded_line(&mut reader, MAX_HTTP_LINE_BYTES) {
                BoundedLineRead::Eof | BoundedLineRead::IoError => {
                    header_read_err = true;
                    break;
                }
                BoundedLineRead::TooLarge => {
                    header_too_large = true;
                    break;
                }
                BoundedLineRead::Line(line) => {
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    header_count += 1;
                    total_header_bytes = total_header_bytes.saturating_add(line.len());
                    if header_count > MAX_HTTP_HEADERS
                        || total_header_bytes > MAX_HTTP_HEADER_BLOCK_BYTES
                    {
                        header_too_large = true;
                        break;
                    }
                    if let Some((name, val)) = line.split_once(':') {
                        let name_trim = name.trim();
                        let val_trim = val.trim();
                        if name_trim.eq_ignore_ascii_case("content-length") {
                            content_length = val_trim.parse::<usize>().unwrap_or(0);
                        } else if name_trim.eq_ignore_ascii_case("connection") {
                            connection_header = Some(val_trim.to_lowercase());
                        } else if name_trim.eq_ignore_ascii_case("content-type") {
                            content_type = Some(val_trim.to_lowercase());
                        } else if name_trim.eq_ignore_ascii_case("origin") {
                            origin_header = Some(val_trim.to_string());
                        } else if name_trim.eq_ignore_ascii_case("sec-fetch-site") {
                            sec_fetch_site = Some(val_trim.to_lowercase());
                        } else if name_trim.eq_ignore_ascii_case("x-viewer-token") {
                            x_viewer_token = Some(val_trim.to_string());
                        } else if name_trim.eq_ignore_ascii_case("cookie") {
                            if let Some(tok) = extract_cookie_token(val_trim) {
                                cookie_token = Some(tok.to_string());
                            }
                        } else if name_trim.eq_ignore_ascii_case("host") {
                            host_header = Some(val_trim.to_string());
                        } else if name_trim.eq_ignore_ascii_case("authorization") {
                            authorization_header = Some(val_trim.to_string());
                        } else if name_trim.eq_ignore_ascii_case("x-mcp-token") {
                            x_mcp_token = Some(val_trim.to_string());
                        }
                    }
                }
            }
        }
        if header_too_large {
            let _ = write_json_response(
                &mut stream,
                431,
                &json!({ "ok": false, "error": "Request header fields too large" }),
                false,
            );
            close_after_error_response(&mut stream, &mut reader);
            break;
        }
        if header_read_err {
            break;
        }

        let is_http_10 = http_version.starts_with("HTTP/1.0");
        let keep_alive = match connection_header.as_deref() {
            Some("close") => false,
            Some("keep-alive") => true,
            _ => !is_http_10,
        };

        if !is_allowed_host_header(host_header.as_deref(), bind_addr) {
            let _ = write_json_response(
                &mut stream,
                403,
                &json!({ "ok": false, "error": "Invalid or missing Host header" }),
                false,
            );
            close_after_error_response(&mut stream, &mut reader);
            break;
        }

        let is_public_asset = matches!(
            (method, path),
            (
                "GET",
                "/" | "/index.html"
                    | "/viewer.html"
                    | "/favicon.ico"
                    | "/ultradesk-rust.png"
                    | "/ultraviewer-linux.png"
            )
        );

        if let Some(ref sfs) = sec_fetch_site {
            if !is_public_asset && sfs != "same-origin" && sfs != "none" {
                let _ = write_json_response(
                    &mut stream,
                    403,
                    &json!({ "ok": false, "error": "Cross-site request blocked" }),
                    false,
                );
                close_after_error_response(&mut stream, &mut reader);
                break;
            }
        }

        if let Some(ref orig) = origin_header {
            if !is_allowed_origin(orig, bind_addr) {
                let _ = write_json_response(
                    &mut stream,
                    403,
                    &json!({ "ok": false, "error": "Origin not allowed" }),
                    false,
                );
                close_after_error_response(&mut stream, &mut reader);
                break;
            }
        }

        if matches!(
            (method, path),
            ("GET", "/" | "/index.html" | "/viewer.html")
        ) {
            if let Some(ref expected_boot) = opts.bootstrap_token {
                let already_authed = x_viewer_token
                    .as_deref()
                    .is_some_and(|t| crate::host::ct_eq(t, viewer_token))
                    || cookie_token
                        .as_deref()
                        .is_some_and(|t| crate::host::ct_eq(t, viewer_token));
                let boot_matches = query
                    .get("bootstrap")
                    .is_some_and(|b| crate::host::ct_eq(b, expected_boot));
                if boot_matches {
                    let mut remaining_pairs = Vec::new();
                    for (k, v) in &query {
                        if k != "bootstrap" {
                            remaining_pairs.push(format!("{}={}", k, v));
                        }
                    }
                    let loc = if remaining_pairs.is_empty() {
                        "/".to_string()
                    } else {
                        format!("/?{}", remaining_pairs.join("&"))
                    };
                    let cookie_hdr = format!(
                        "ultradesk_token={}; HttpOnly; SameSite=Strict; Path=/",
                        viewer_token
                    );
                    let _ = write_http_response(
                        &mut stream,
                        302,
                        "text/html; charset=utf-8",
                        &[("Location", &loc), ("Set-Cookie", &cookie_hdr)],
                        &[],
                        keep_alive,
                    );
                    if !keep_alive {
                        close_after_error_response(&mut stream, &mut reader);
                        break;
                    }
                    continue;
                } else if !already_authed {
                    let _ = write_json_response(
                        &mut stream,
                        403,
                        &json!({ "ok": false, "error": "Portal bootstrap required" }),
                        false,
                    );
                    close_after_error_response(&mut stream, &mut reader);
                    break;
                }
            }
        }

        if (path == "/mcp" || path == "/mcp/tools") && !opts.mcp_enabled {
            let _ = write_json_response(
                &mut stream,
                404,
                &json!({ "ok": false, "error": "MCP endpoint is disabled" }),
                false,
            );
            close_after_error_response(&mut stream, &mut reader);
            break;
        }

        if !is_public_asset {
            let mut auth_ok = x_viewer_token
                .as_deref()
                .is_some_and(|t| crate::host::ct_eq(t, viewer_token))
                || cookie_token
                    .as_deref()
                    .is_some_and(|t| crate::host::ct_eq(t, viewer_token));
            if !auth_ok && (path == "/mcp" || path == "/mcp/tools") && opts.mcp_enabled {
                if let Some(ref mcp_tok) = opts.mcp_token {
                    let bearer_match = authorization_header
                        .as_deref()
                        .and_then(|h| {
                            h.strip_prefix("Bearer ")
                                .or_else(|| h.strip_prefix("bearer "))
                        })
                        .map(str::trim)
                        .is_some_and(|t| crate::host::ct_eq(t, mcp_tok));
                    let x_mcp_match = x_mcp_token
                        .as_deref()
                        .map(str::trim)
                        .is_some_and(|t| crate::host::ct_eq(t, mcp_tok));
                    if bearer_match || x_mcp_match {
                        auth_ok = true;
                    }
                }
            }
            if !auth_ok {
                let _ = write_json_response(
                    &mut stream,
                    401,
                    &json!({ "ok": false, "error": "Unauthorized viewer token" }),
                    false,
                );
                close_after_error_response(&mut stream, &mut reader);
                break;
            }
        }

        if method == "POST" {
            let is_json = content_type
                .as_deref()
                .is_some_and(|ct| ct.starts_with("application/json"));
            if !is_json {
                let _ = write_json_response(
                    &mut stream,
                    415,
                    &json!({ "ok": false, "error": "Content-Type must be application/json" }),
                    false,
                );
                close_after_error_response(&mut stream, &mut reader);
                break;
            }
        }

        let max_body_bytes = match method {
            "GET" => 0usize,
            "POST" => match path {
                "/files/send" => 32 * 1024 * 1024,
                "/mcp" => 2 * 1024 * 1024,
                _ => 64 * 1024,
            },
            _ => 0usize,
        };
        if content_length > max_body_bytes {
            let _ = write_json_response(
                &mut stream,
                413,
                &json!({ "ok": false, "error": "Payload too large" }),
                false,
            );
            close_after_error_response(&mut stream, &mut reader);
            break;
        }

        let mut body = vec![0u8; content_length];
        if !body.is_empty() && reader.read_exact(&mut body).is_err() {
            break;
        }

        let res = match (method, path) {
            ("GET", "/" | "/index.html" | "/viewer.html") => {
                let raw_html = viewer_path
                    .as_ref()
                    .and_then(|p| fs::read_to_string(p).ok())
                    .unwrap_or_else(|| DEFAULT_VIEWER_HTML.to_string());
                let html = raw_html.replace("__TOKEN__", viewer_token).into_bytes();
                let cookie_hdr = format!(
                    "ultradesk_token={}; HttpOnly; SameSite=Strict; Path=/",
                    viewer_token
                );
                write_http_response(
                    &mut stream,
                    200,
                    "text/html; charset=utf-8",
                    &[("Set-Cookie", &cookie_hdr)],
                    &html,
                    keep_alive,
                )
            }
            ("GET", "/favicon.ico" | "/ultradesk-rust.png" | "/ultraviewer-linux.png") => {
                write_http_response(
                    &mut stream,
                    200,
                    "image/png",
                    &[],
                    DEFAULT_APP_ICON_PNG,
                    keep_alive,
                )
            }
            ("GET", "/status" | "/state") => {
                let state = session.snapshot();
                let val = serde_json::to_value(state).unwrap_or_else(|_| json!({}));
                write_json_response(&mut stream, 200, &val, keep_alive)
            }
            ("GET", "/frame.png") => {
                let not_modified = query
                    .get("v")
                    .and_then(|s| s.parse::<u64>().ok())
                    .map(|v| v == session.frame_version())
                    .unwrap_or(false);
                if not_modified {
                    let v_str = session.frame_version().to_string();
                    write_http_response(
                        &mut stream,
                        304,
                        "image/png",
                        &[("X-Frame-Version", &v_str)],
                        &[],
                        keep_alive,
                    )
                } else {
                    match session.png_frame_versioned() {
                        Ok((ver, png)) => {
                            let v_str = ver.to_string();
                            write_http_response(
                                &mut stream,
                                200,
                                "image/png",
                                &[("X-Frame-Version", &v_str)],
                                &png,
                                keep_alive,
                            )
                        }
                        Err(e) => write_json_response(
                            &mut stream,
                            500,
                            &json!({ "ok": false, "error": e }),
                            keep_alive,
                        ),
                    }
                }
            }
            ("GET", "/frame.jpg") => {
                let quality = query
                    .get("q")
                    .and_then(|s| s.parse::<u8>().ok())
                    .unwrap_or(80);
                let not_modified = query
                    .get("v")
                    .and_then(|s| s.parse::<u64>().ok())
                    .map(|v| v == session.frame_version())
                    .unwrap_or(false);
                if not_modified {
                    let v_str = session.frame_version().to_string();
                    write_http_response(
                        &mut stream,
                        304,
                        "image/jpeg",
                        &[("X-Frame-Version", &v_str)],
                        &[],
                        keep_alive,
                    )
                } else {
                    match session.jpeg_frame_versioned(quality) {
                        Ok((ver, jpg)) => {
                            let v_str = ver.to_string();
                            write_http_response(
                                &mut stream,
                                200,
                                "image/jpeg",
                                &[("X-Frame-Version", &v_str)],
                                &jpg,
                                keep_alive,
                            )
                        }
                        Err(e) => write_json_response(
                            &mut stream,
                            500,
                            &json!({ "ok": false, "error": e }),
                            keep_alive,
                        ),
                    }
                }
            }
            ("GET", "/frame.bmp") => {
                let not_modified = query
                    .get("v")
                    .and_then(|s| s.parse::<u64>().ok())
                    .map(|v| v == session.frame_version())
                    .unwrap_or(false);
                if not_modified {
                    let v_str = session.frame_version().to_string();
                    write_http_response(
                        &mut stream,
                        304,
                        "image/bmp",
                        &[("X-Frame-Version", &v_str)],
                        &[],
                        keep_alive,
                    )
                } else {
                    let (ver, bmp) = session.bmp_frame_versioned();
                    let v_str = ver.to_string();
                    write_http_response(
                        &mut stream,
                        200,
                        "image/bmp",
                        &[("X-Frame-Version", &v_str)],
                        &bmp,
                        keep_alive,
                    )
                }
            }
            ("GET", "/frame.raw") => {
                let after_v = query
                    .get("v")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let wait_ms = query
                    .get("wait")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0)
                    .min(500);
                let allow_h264 = query
                    .get("codecs")
                    .is_some_and(|c| c.split(',').any(|t| t.trim().eq_ignore_ascii_case("h264")));
                if allow_h264 {
                    session.set_viewer_video_capabilities(true);
                }
                match session.wait_raw_frame_since_with_codecs(
                    after_v,
                    Duration::from_millis(wait_ms),
                    allow_h264,
                ) {
                    crate::session::RawFrameStatus::Idle => {
                        let v_str = session.frame_version().to_string();
                        write_http_response(
                            &mut stream,
                            204,
                            "application/octet-stream",
                            &[("X-Frame-Version", &v_str)],
                            &[],
                            keep_alive,
                        )
                    }
                    crate::session::RawFrameStatus::NotModified(ver) => {
                        let v_str = ver.to_string();
                        write_http_response(
                            &mut stream,
                            304,
                            "application/octet-stream",
                            &[("X-Frame-Version", &v_str)],
                            &[],
                            keep_alive,
                        )
                    }
                    crate::session::RawFrameStatus::Frame { version, payload } => {
                        let v_str = version.to_string();
                        write_http_response(
                            &mut stream,
                            200,
                            "application/octet-stream",
                            &[("X-Frame-Version", &v_str)],
                            &payload,
                            keep_alive,
                        )
                    }
                }
            }
            ("GET", "/audio.wav" | "/audio/stream.wav") => {
                let after_seq = query
                    .get("after")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                let (latest_seq, wav) = session.audio_wav_since(after_seq);
                let seq_str = latest_seq.to_string();
                write_http_response(
                    &mut stream,
                    200,
                    "audio/wav",
                    &[("X-Audio-Seq", &seq_str)],
                    &wav,
                    keep_alive,
                )
            }
            ("GET", "/clipboard") => {
                let snap = session.snapshot();
                write_json_response(
                    &mut stream,
                    200,
                    &json!({
                        "ok": true,
                        "local_text": snap.clipboard_local,
                        "remote_text": snap.clipboard_remote,
                        "updates_sent": snap.clipboard_updates_sent,
                        "updates_received": snap.clipboard_updates_received
                    }),
                    keep_alive,
                )
            }
            ("GET", "/files") => {
                let snap = session.snapshot();
                write_json_response(
                    &mut stream,
                    200,
                    &json!({
                        "ok": true,
                        "transfers": snap.file_transfers,
                        "chat_messages": snap.chat_messages
                    }),
                    keep_alive,
                )
            }
            ("GET", "/files/download") => {
                let file_id = query.get("file_id").cloned().unwrap_or_default();
                if let Some((name, bytes)) = session.downloaded_file_bytes(&file_id) {
                    let sanitized = crate::file_transfer::sanitize_file_name(&name);
                    let clean_name: String = sanitized
                        .chars()
                        .filter(|c| !c.is_control() && *c != '"' && *c != '\\' && *c != ';')
                        .collect();
                    let final_name = if clean_name.trim().is_empty() {
                        "download.bin".to_string()
                    } else {
                        clean_name
                    };
                    let disp = format!("attachment; filename=\"{}\"", final_name);
                    write_http_response(
                        &mut stream,
                        200,
                        "application/octet-stream",
                        &[("Content-Disposition", &disp)],
                        &bytes,
                        keep_alive,
                    )
                } else {
                    write_json_response(
                        &mut stream,
                        404,
                        &json!({ "ok": false, "error": "File transfer not found" }),
                        keep_alive,
                    )
                }
            }
            ("POST", "/connect") => {
                let req: ConnectRequest = serde_json::from_slice(&body).unwrap_or_default();
                let pid = if !req.id.trim().is_empty() {
                    &req.id
                } else {
                    &req.partner_id
                };
                let pwd = if !req.pass.trim().is_empty() {
                    &req.pass
                } else {
                    &req.password
                };
                match session.start_connect_with_remember(pid, pwd, req.remember) {
                    Ok(state) => write_json_response(
                        &mut stream,
                        200,
                        &json!({ "ok": true, "state": state }),
                        keep_alive,
                    ),
                    Err(e) => write_json_response(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": e }),
                        keep_alive,
                    ),
                }
            }
            ("GET", "/credentials") => {
                let snap = session.snapshot();
                write_json_response(
                    &mut stream,
                    200,
                    &json!({
                        "ok": true,
                        "partner_id": snap.saved_partner_id,
                        "password": snap.saved_password,
                        "remember": snap.remember_credentials,
                        "saved_remotes": snap.saved_remotes,
                        "theme": snap.saved_theme,
                        "language": snap.saved_language,
                        "toolbar_collapsed": snap.saved_toolbar_collapsed,
                        "minimize_to_tray": snap.saved_minimize_to_tray,
                    }),
                    keep_alive,
                )
            }
            ("POST", "/credentials") => {
                let req: ConnectRequest = serde_json::from_slice(&body).unwrap_or_default();
                let pid = if !req.id.trim().is_empty() {
                    &req.id
                } else {
                    &req.partner_id
                };
                let pwd = if !req.pass.trim().is_empty() {
                    &req.pass
                } else {
                    &req.password
                };
                let _ = session.update_saved_credentials(pid, pwd, req.remember);
                write_json_response(
                    &mut stream,
                    200,
                    &json!({ "ok": true, "state": session.snapshot() }),
                    keep_alive,
                )
            }
            ("POST", "/preferences") => {
                let req: PreferencesRequest = match serde_json::from_slice(&body) {
                    Ok(v) => v,
                    Err(e) => {
                        write_json_response(
                            &mut stream,
                            400,
                            &json!({ "ok": false, "error": format!("Invalid preferences JSON: {}", e) }),
                            keep_alive,
                        )?;
                        if !keep_alive {
                            break;
                        }
                        continue;
                    }
                };
                match session.update_ui_preferences(
                    req.theme.as_deref(),
                    req.language.as_deref(),
                    req.toolbar_collapsed,
                    req.minimize_to_tray,
                ) {
                    Ok(()) => write_json_response(
                        &mut stream,
                        200,
                        &json!({ "ok": true, "state": session.snapshot() }),
                        keep_alive,
                    ),
                    Err(e) => write_json_response(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": e }),
                        keep_alive,
                    ),
                }
            }
            ("POST", "/disconnect") => {
                session.disconnect();
                write_json_response(
                    &mut stream,
                    200,
                    &json!({ "ok": true, "state": session.snapshot() }),
                    keep_alive,
                )
            }
            ("POST", "/event" | "/input") => {
                let evt: InputEvent = match serde_json::from_slice(&body) {
                    Ok(v) => v,
                    Err(e) => {
                        write_json_response(
                            &mut stream,
                            400,
                            &json!({ "ok": false, "error": format!("Invalid input JSON: {}", e) }),
                            keep_alive,
                        )?;
                        if !keep_alive {
                            break;
                        }
                        continue;
                    }
                };
                match session.send_input(evt) {
                    Ok(wire) => write_json_response(
                        &mut stream,
                        200,
                        &json!({ "ok": true, "bytes_sent": wire.len() }),
                        keep_alive,
                    ),
                    Err(e) => write_json_response(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": e }),
                        keep_alive,
                    ),
                }
            }
            ("POST", "/audio/toggle") => {
                let req: AudioToggleRequest = serde_json::from_slice(&body).unwrap_or_default();
                match session.toggle_remote_sound(req.enable) {
                    Ok(wire) => write_json_response(
                        &mut stream,
                        200,
                        &json!({
                            "ok": true,
                            "audio_enabled": req.enable,
                            "bytes_sent": wire.len(),
                            "state": session.snapshot()
                        }),
                        keep_alive,
                    ),
                    Err(e) => write_json_response(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": e }),
                        keep_alive,
                    ),
                }
            }
            ("POST", "/video/keyframe") => {
                session.request_video_keyframe();
                write_json_response(&mut stream, 200, &json!({ "ok": true }), keep_alive)
            }
            ("POST", "/clipboard") => {
                let req: ClipboardUpdateRequest = serde_json::from_slice(&body).unwrap_or_default();
                let res = if req.sync_from_system {
                    session.sync_from_system_clipboard().map(|t| (t, true))
                } else {
                    session
                        .send_clipboard(&req.text, true)
                        .map(|_| (req.text.clone(), false))
                };
                match res {
                    Ok((text, from_sys)) => write_json_response(
                        &mut stream,
                        200,
                        &json!({
                            "ok": true,
                            "text": text,
                            "synced_from_system": from_sys,
                            "state": session.snapshot()
                        }),
                        keep_alive,
                    ),
                    Err(e) => write_json_response(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": e }),
                        keep_alive,
                    ),
                }
            }
            ("POST", "/files/send") => {
                let req: FileSendRequest = serde_json::from_slice(&body).unwrap_or_default();
                let result = if !req.file_path.trim().is_empty() {
                    Err(
                        "Direct filesystem paths are not allowed over HTTP; use data_base64"
                            .to_string(),
                    )
                } else {
                    match decode_base64(&req.data_base64) {
                        Ok(bytes) => {
                            let name = if req.file_name.trim().is_empty() {
                                "upload.bin"
                            } else {
                                req.file_name.trim()
                            };
                            session.offer_file_bytes(name, bytes)
                        }
                        Err(e) => Err(e),
                    }
                };
                match result {
                    Ok(file_id) => write_json_response(
                        &mut stream,
                        200,
                        &json!({
                            "ok": true,
                            "file_id": file_id,
                            "state": session.snapshot()
                        }),
                        keep_alive,
                    ),
                    Err(e) => write_json_response(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": e }),
                        keep_alive,
                    ),
                }
            }
            ("POST", "/files/accept") => {
                let req: FileActionRequest = serde_json::from_slice(&body).unwrap_or_default();
                match session.accept_file(&req.file_id) {
                    Ok(_) => write_json_response(
                        &mut stream,
                        200,
                        &json!({ "ok": true, "state": session.snapshot() }),
                        keep_alive,
                    ),
                    Err(e) => write_json_response(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": e }),
                        keep_alive,
                    ),
                }
            }
            ("POST", "/files/cancel") => {
                let req: FileActionRequest = serde_json::from_slice(&body).unwrap_or_default();
                match session.cancel_file(&req.file_id) {
                    Ok(_) => write_json_response(
                        &mut stream,
                        200,
                        &json!({ "ok": true, "state": session.snapshot() }),
                        keep_alive,
                    ),
                    Err(e) => write_json_response(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": e }),
                        keep_alive,
                    ),
                }
            }
            ("POST", "/files/receive") => {
                let req: FileReceiveRequest = serde_json::from_slice(&body).unwrap_or_default();
                match session.request_remote_file(&req.remote_path) {
                    Ok(wire) => write_json_response(
                        &mut stream,
                        200,
                        &json!({
                            "ok": true,
                            "remote_path": req.remote_path.trim(),
                            "bytes_sent": wire.len(),
                            "state": session.snapshot()
                        }),
                        keep_alive,
                    ),
                    Err(e) => write_json_response(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": e }),
                        keep_alive,
                    ),
                }
            }
            ("POST", "/chat") => {
                let req: ChatSendRequest = serde_json::from_slice(&body).unwrap_or_default();
                match session.send_chat(&req.text) {
                    Ok(_) => write_json_response(
                        &mut stream,
                        200,
                        &json!({ "ok": true, "state": session.snapshot() }),
                        keep_alive,
                    ),
                    Err(e) => write_json_response(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": e }),
                        keep_alive,
                    ),
                }
            }
            ("POST", "/monitor") => {
                let req: MonitorSelectRequest = serde_json::from_slice(&body).unwrap_or_default();
                let state = if let Some(ref indices) = req.indices {
                    session.select_monitors(Some(indices.as_slice()))
                } else {
                    session.select_monitor(req.index)
                };
                write_json_response(
                    &mut stream,
                    200,
                    &json!({ "ok": true, "state": state }),
                    keep_alive,
                )
            }
            ("POST", "/host/monitor") => {
                let req: MonitorSelectRequest = serde_json::from_slice(&body).unwrap_or_default();
                let host = session.host_select_monitors(req.index, req.indices.as_deref());
                write_json_response(
                    &mut stream,
                    200,
                    &json!({ "ok": true, "host": host, "state": session.snapshot() }),
                    keep_alive,
                )
            }
            ("POST", "/text") => {
                let req: TextSendRequest = serde_json::from_slice(&body).unwrap_or_default();
                match session.send_text(&req.text, req.caps_lock) {
                    Ok(packets_sent) => write_json_response(
                        &mut stream,
                        200,
                        &json!({
                            "ok": true,
                            "packets_sent": packets_sent,
                            "state": session.snapshot()
                        }),
                        keep_alive,
                    ),
                    Err(e) => write_json_response(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": e }),
                        keep_alive,
                    ),
                }
            }
            ("GET", "/host/status") => {
                let host = session.host_status();
                write_json_response(
                    &mut stream,
                    200,
                    &json!({ "ok": true, "host": host }),
                    keep_alive,
                )
            }
            ("POST", "/host/start") => {
                let host = session.host_start();
                write_json_response(
                    &mut stream,
                    200,
                    &json!({ "ok": true, "host": host }),
                    keep_alive,
                )
            }
            ("POST", "/host/stop") => {
                let host = session.host_stop();
                write_json_response(
                    &mut stream,
                    200,
                    &json!({ "ok": true, "host": host }),
                    keep_alive,
                )
            }
            ("POST", "/host/approve") => {
                let req: HostControlRequest = serde_json::from_slice(&body).unwrap_or_default();
                match session.host_approve(req.allow_control) {
                    Ok(host) => write_json_response(
                        &mut stream,
                        200,
                        &json!({ "ok": true, "host": host }),
                        keep_alive,
                    ),
                    Err(e) => write_json_response(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": e }),
                        keep_alive,
                    ),
                }
            }
            ("POST", "/host/decline") => match session.host_decline() {
                Ok(host) => write_json_response(
                    &mut stream,
                    200,
                    &json!({ "ok": true, "host": host }),
                    keep_alive,
                ),
                Err(e) => write_json_response(
                    &mut stream,
                    400,
                    &json!({ "ok": false, "error": e }),
                    keep_alive,
                ),
            },
            ("POST", "/host/control") => {
                let req: HostControlRequest = serde_json::from_slice(&body).unwrap_or_default();
                match session.host_set_control(req.allow_control) {
                    Ok(host) => write_json_response(
                        &mut stream,
                        200,
                        &json!({ "ok": true, "host": host }),
                        keep_alive,
                    ),
                    Err(e) => write_json_response(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": e }),
                        keep_alive,
                    ),
                }
            }
            ("POST", "/host/master-password") => {
                let req: MasterPasswordRequest = serde_json::from_slice(&body).unwrap_or_default();
                match session.host_set_master_password(req.password.as_deref()) {
                    Ok(host) => write_json_response(
                        &mut stream,
                        200,
                        &json!({ "ok": true, "host": host }),
                        keep_alive,
                    ),
                    Err(e) => write_json_response(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": e }),
                        keep_alive,
                    ),
                }
            }
            ("POST", "/host/permissions/request") => {
                let req: MacPermissionRequest = match serde_json::from_slice(&body) {
                    Ok(v) => v,
                    Err(e) => {
                        write_json_response(
                            &mut stream,
                            400,
                            &json!({ "ok": false, "error": format!("Invalid permission request JSON: {}", e) }),
                            keep_alive,
                        )?;
                        if !keep_alive {
                            break;
                        }
                        continue;
                    }
                };
                let host = session.host_request_macos_permission(req.kind);
                write_json_response(
                    &mut stream,
                    200,
                    &json!({ "ok": true, "host": host, "state": session.snapshot() }),
                    keep_alive,
                )
            }
            ("POST", "/host/permissions/settings") => {
                let req: MacPermissionRequest = match serde_json::from_slice(&body) {
                    Ok(v) => v,
                    Err(e) => {
                        write_json_response(
                            &mut stream,
                            400,
                            &json!({ "ok": false, "error": format!("Invalid permission settings JSON: {}", e) }),
                            keep_alive,
                        )?;
                        if !keep_alive {
                            break;
                        }
                        continue;
                    }
                };
                match session.host_open_macos_permission_settings(req.kind) {
                    Ok((pane, host)) => write_json_response(
                        &mut stream,
                        200,
                        &json!({ "ok": true, "pane": pane, "host": host, "state": session.snapshot() }),
                        keep_alive,
                    ),
                    Err(e) => write_json_response(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": e }),
                        keep_alive,
                    ),
                }
            }
            ("POST", "/update/check") => {
                if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body) {
                    if let Some(api_url) = val.get("api_url").and_then(serde_json::Value::as_str) {
                        let trimmed = api_url.trim();
                        if !trimmed.is_empty() {
                            let allow_override = (cfg!(test)
                                || std::env::var("ULTRADESK_ALLOW_LOOPBACK_UPDATE_URL")
                                    .ok()
                                    .as_deref()
                                    == Some("1"))
                                && crate::updater::is_loopback_update_url(trimmed);
                            if allow_override {
                                session.set_update_api_url(trimmed.to_string());
                            } else {
                                let _ = write_json_response(
                                    &mut stream,
                                    403,
                                    &json!({ "ok": false, "error": "Update API URL override is disabled" }),
                                    keep_alive,
                                );
                                if !keep_alive {
                                    close_after_error_response(&mut stream, &mut reader);
                                    break;
                                }
                                continue;
                            }
                        }
                    }
                }
                match session.check_for_updates() {
                    Ok(snap) => write_json_response(
                        &mut stream,
                        200,
                        &json!({ "ok": true, "update_status": snap }),
                        keep_alive,
                    ),
                    Err(e) => write_json_response(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": e, "update_status": session.update_snapshot() }),
                        keep_alive,
                    ),
                }
            }
            ("POST", "/update/confirm" | "/update/apply") => {
                let ver = serde_json::from_slice::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|v| {
                        v.get("version")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_string)
                    });
                let Some(ver) = ver.filter(|v| !v.trim().is_empty()) else {
                    let _ = write_json_response(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": "Version is required for update confirmation" }),
                        keep_alive,
                    );
                    if !keep_alive {
                        close_after_error_response(&mut stream, &mut reader);
                        break;
                    }
                    continue;
                };
                match session.confirm_update_for_version(Some(&ver)) {
                    Ok(msg) => write_json_response(
                        &mut stream,
                        200,
                        &json!({ "ok": true, "message": msg, "update_status": session.update_snapshot() }),
                        keep_alive,
                    ),
                    Err(e) => write_json_response(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": e, "update_status": session.update_snapshot() }),
                        keep_alive,
                    ),
                }
            }
            ("POST", "/update/later" | "/update/dismiss") => {
                let ver = if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body) {
                    val.get("version")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string)
                } else {
                    None
                };
                session.dismiss_update(ver.as_deref());
                write_json_response(
                    &mut stream,
                    200,
                    &json!({ "ok": true, "update_status": session.update_snapshot() }),
                    keep_alive,
                )
            }
            ("GET", "/mcp" | "/mcp/tools") => {
                let tools = crate::mcp::list_mcp_tools();
                write_json_response(
                    &mut stream,
                    200,
                    &json!({
                        "ok": true,
                        "server": "ultradesk-mcp",
                        "version": env!("CARGO_PKG_VERSION"),
                        "protocolVersion": crate::mcp::MCP_PROTOCOL_VERSION,
                        "tools": tools
                    }),
                    keep_alive,
                )
            }
            ("POST", "/mcp") => match crate::mcp::handle_mcp_raw_json(
                &session,
                &body,
                crate::mcp::McpTransportOrigin::Network,
            ) {
                Some(resp) => write_json_response(&mut stream, 200, &resp, keep_alive),
                None => write_http_response(
                    &mut stream,
                    202,
                    "application/json; charset=utf-8",
                    &[],
                    &[],
                    keep_alive,
                ),
            },
            _ => write_json_response(
                &mut stream,
                404,
                &json!({ "error": "Not found" }),
                keep_alive,
            ),
        };

        if res.is_err() || !keep_alive {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::ControlSession;
    use std::io::{Read, Write};
    use std::net::TcpStream;

    #[test]
    fn test_host_and_origin_gates() {
        assert!(is_allowed_host_header(
            Some("127.0.0.1:8080"),
            "127.0.0.1:8080"
        ));
        assert!(is_allowed_host_header(
            Some("localhost:9000"),
            "127.0.0.1:9000"
        ));
        assert!(is_allowed_host_header(Some("[::1]:9333"), "127.0.0.1:9333"));
        assert!(!is_allowed_host_header(Some("evil.com"), "127.0.0.1:8080"));
        assert!(!is_allowed_host_header(
            Some("attacker.internal:8080"),
            "127.0.0.1:8080"
        ));
        assert!(!is_allowed_host_header(None, "127.0.0.1:8080"));

        assert!(is_allowed_origin("http://127.0.0.1:8080", "127.0.0.1:8080"));
        assert!(is_allowed_origin("http://localhost:3000", "127.0.0.1:8080"));
        assert!(is_allowed_origin("http://[::1]:9000", "127.0.0.1:8080"));
        assert!(!is_allowed_origin("http://evil.com", "127.0.0.1:8080"));
        assert!(is_allowed_origin("", "127.0.0.1:8080"));
    }

    #[test]
    fn test_portal_bootstrap_and_mcp_gates() {
        let session = ControlSession::new();
        let (mut portal, listener) = PortalServer::bind("127.0.0.1", 0, session, None).unwrap();
        let port = portal.port;
        let boot = portal.enable_gui_bootstrap();
        let shutdown = portal.shutdown.clone();
        let handle = portal.spawn(listener);

        let mut s1 = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s1.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut r1 = String::new();
        let _ = s1.read_to_string(&mut r1);
        assert!(r1.starts_with("HTTP/1.1 403 Forbidden"));

        let mut s2 = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let req2 = format!("GET /?bootstrap={}&theme=dark HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", boot);
        s2.write_all(req2.as_bytes()).unwrap();
        let mut r2 = String::new();
        let _ = s2.read_to_string(&mut r2);
        assert!(r2.starts_with("HTTP/1.1 302 Found"));
        assert!(r2.contains("Location: /?theme=dark\r\n"));
        assert!(r2.contains("Set-Cookie: ultradesk_token="));
        assert!(r2.contains("SameSite=Strict"));

        let mut s3 = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s3.write_all(b"GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut r3 = String::new();
        let _ = s3.read_to_string(&mut r3);
        assert!(r3.starts_with("HTTP/1.1 404 Not Found"));

        let token = r2
            .split("Set-Cookie: ultradesk_token=")
            .nth(1)
            .unwrap()
            .split(';')
            .next()
            .unwrap();

        let mut s4 = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let req4 = format!(
            "POST /api/test HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Viewer-Token: {}\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntest",
            token
        );
        s4.write_all(req4.as_bytes()).unwrap();
        let mut r4 = String::new();
        let _ = s4.read_to_string(&mut r4);
        assert!(r4.starts_with("HTTP/1.1 415 Unsupported Media Type"));

        shutdown.store(true, Ordering::SeqCst);
        let _ = handle.join();
    }

    fn raw_http_get(port: u16, path: &str, token: Option<&str>) -> (String, String, Vec<u8>) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let auth_hdr = match token {
            Some(t) => format!("X-Viewer-Token: {}\r\n", t),
            None => String::new(),
        };
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{}Connection: close\r\n\r\n",
            path, port, auth_hdr
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf);
        let sep = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&buf[..sep]).to_string();
        let status_line = head.lines().next().unwrap_or_default().to_string();
        (status_line, head, buf[sep + 4..].to_vec())
    }

    fn make_rgb555_packet(x: u16, y: u16, w: u16, h: u16, color: (u8, u8, u8)) -> Vec<u8> {
        let px = crate::screen::rgb888_to_rgb555(color.0, color.1, color.2).to_le_bytes();
        let mut raw = Vec::with_capacity((w as usize) * (h as usize) * 2);
        for _ in 0..(w as usize) * (h as usize) {
            raw.extend_from_slice(&px);
        }
        let compressed = crate::screen::compress_rgb555_with_dict(&raw, 1).unwrap();
        let mut rect = Vec::with_capacity(8);
        rect.extend_from_slice(&x.to_le_bytes());
        rect.extend_from_slice(&y.to_le_bytes());
        rect.extend_from_slice(&w.to_le_bytes());
        rect.extend_from_slice(&h.to_le_bytes());
        crate::protocol::encode_byte_array_fields(&[
            &[1u8][..],
            &rect[..],
            &compressed[..],
            &[][..],
            &[][..],
            &[][..],
            &[][..],
            &[][..],
            &[][..],
            &[][..],
            &[][..],
        ])
        .unwrap()
    }

    #[test]
    fn test_frame_raw_auth_idle_incremental_timeout_and_wakeup() {
        let session = ControlSession::new();
        let (portal, listener) = PortalServer::bind("127.0.0.1", 0, session.clone(), None).unwrap();
        let port = portal.port;
        let token = portal.viewer_token.clone();
        let shutdown = portal.shutdown.clone();
        let handle = portal.spawn(listener);

        let (st_unauth, _, _) = raw_http_get(port, "/frame.raw", None);
        assert!(st_unauth.starts_with("HTTP/1.1 401 Unauthorized"));

        let t0 = std::time::Instant::now();
        let (st_idle, hdr_idle, body_idle) =
            raw_http_get(port, "/frame.raw?v=0&wait=500", Some(&token));
        assert!(st_idle.starts_with("HTTP/1.1 204 No Content"));
        assert!(hdr_idle.contains("X-Frame-Version: 1"));
        assert!(body_idle.is_empty());
        assert!(t0.elapsed() < Duration::from_millis(150));

        let init_pkt = crate::protocol::encode_byte_array_fields(&[
            &[0u8][..],
            &64i32.to_le_bytes()[..],
            &48i32.to_le_bytes()[..],
            &[][..],
        ])
        .unwrap();
        session.handle_session_payload(&init_pkt);
        session.handle_session_payload(&make_rgb555_packet(0, 0, 64, 48, (255, 0, 0)));

        let (st_full, hdr_full, body_full) = raw_http_get(port, "/frame.raw?v=0", Some(&token));
        assert!(st_full.starts_with("HTTP/1.1 200 OK"));
        assert!(hdr_full.contains("Content-Type: application/octet-stream"));
        assert_eq!(&body_full[0..4], b"UDFR");
        let ver1 = u64::from_le_bytes(body_full[4..12].try_into().unwrap());
        assert!(hdr_full.contains(&format!("X-Frame-Version: {}", ver1)));
        assert_eq!(
            u32::from_le_bytes(body_full[12..16].try_into().unwrap()),
            64
        );
        assert_eq!(
            u32::from_le_bytes(body_full[16..20].try_into().unwrap()),
            48
        );
        assert_eq!(
            u32::from_le_bytes(body_full[28..32].try_into().unwrap()),
            64
        );
        assert_eq!(
            u32::from_le_bytes(body_full[32..36].try_into().unwrap()),
            48
        );
        assert_eq!(body_full.len(), 36 + 64 * 48 * 4);
        assert_eq!(&body_full[36..40], &[255, 0, 0, 255]);

        let (st_304, hdr_304, body_304) = raw_http_get(
            port,
            &format!("/frame.raw?v={}&wait=50", ver1),
            Some(&token),
        );
        assert!(st_304.starts_with("HTTP/1.1 304 Not Modified"));
        assert!(hdr_304.contains(&format!("X-Frame-Version: {}", ver1)));
        assert!(body_304.is_empty());

        let bg_session = session.clone();
        let bg_thread = thread::spawn(move || {
            thread::sleep(Duration::from_millis(15));
            bg_session.handle_session_payload(&make_rgb555_packet(8, 10, 12, 6, (0, 255, 0)));
        });

        let wait_start = std::time::Instant::now();
        let (st_wake, _, body_wake) = raw_http_get(
            port,
            &format!("/frame.raw?v={}&wait=500", ver1),
            Some(&token),
        );
        let wake_elapsed = wait_start.elapsed();
        bg_thread.join().unwrap();

        assert!(st_wake.starts_with("HTTP/1.1 200 OK"));
        assert!(
            wake_elapsed < Duration::from_millis(200),
            "long-poll wakeup took {:?}, expected <200ms",
            wake_elapsed
        );
        assert_eq!(&body_wake[0..4], b"UDFR");
        let ver2 = u64::from_le_bytes(body_wake[4..12].try_into().unwrap());
        assert_eq!(ver2, ver1 + 1);
        assert_eq!(u32::from_le_bytes(body_wake[20..24].try_into().unwrap()), 8);
        assert_eq!(
            u32::from_le_bytes(body_wake[24..28].try_into().unwrap()),
            10
        );
        assert_eq!(
            u32::from_le_bytes(body_wake[28..32].try_into().unwrap()),
            12
        );
        assert_eq!(u32::from_le_bytes(body_wake[32..36].try_into().unwrap()), 6);
        assert_eq!(body_wake.len(), 36 + 12 * 6 * 4);
        assert_eq!(&body_wake[36..40], &[0, 255, 0, 255]);

        let disc_session = session.clone();
        let disc_thread = thread::spawn(move || {
            thread::sleep(Duration::from_millis(15));
            disc_session.disconnect();
        });
        let disc_start = std::time::Instant::now();
        let status = session.wait_raw_frame_since(ver2, Duration::from_millis(500));
        let disc_elapsed = disc_start.elapsed();
        disc_thread.join().unwrap();
        assert_eq!(status, crate::session::RawFrameStatus::NotModified(ver2));
        assert!(disc_elapsed < Duration::from_millis(150));

        shutdown.store(true, Ordering::SeqCst);
        let _ = handle.join();
    }

    fn raw_http_post_json(
        port: u16,
        path: &str,
        token: Option<&str>,
        json_body: &str,
    ) -> (String, String, Vec<u8>) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let auth_hdr = match token {
            Some(t) => format!("X-Viewer-Token: {}\r\n", t),
            None => String::new(),
        };
        let req = format!(
            "POST {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            path,
            port,
            auth_hdr,
            json_body.len(),
            json_body
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf);
        let sep = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&buf[..sep]).to_string();
        let status_line = head.lines().next().unwrap_or_default().to_string();
        (status_line, head, buf[sep + 4..].to_vec())
    }

    #[test]
    fn test_frame_raw_h264_udhv_udfr_fallback_and_keyframe_endpoint() {
        let Some(mut encoder) = crate::video::H264Encoder::new() else {
            return;
        };
        let session = ControlSession::new();
        let (portal, listener) = PortalServer::bind("127.0.0.1", 0, session.clone(), None).unwrap();
        let port = portal.port;
        let token = portal.viewer_token.clone();
        let shutdown = portal.shutdown.clone();
        let handle = portal.spawn(listener);

        let nonce = "12345678";
        let pass = "secret";
        let (offer_wire, offer_state) =
            crate::e2e::create_viewer_offer_for_password(nonce, pass, "");
        let derived = crate::e2e::derive_e2e_temp_secret(nonce, pass);
        let (answer_bytes, mut host_cipher) =
            crate::e2e::accept_viewer_offer_on_host(&offer_wire, nonce, &derived).unwrap();
        {
            let mut guard = session.inner.lock().unwrap();
            guard.e2e_policy = crate::e2e::E2eChannelPolicy::MandatoryLan;
            guard.e2e = offer_state;
        }
        let init_pkt = crate::protocol::encode_byte_array_fields(&[
            &[0u8][..],
            &320i32.to_le_bytes()[..],
            &240i32.to_le_bytes()[..],
            &answer_bytes[..],
        ])
        .unwrap();
        session.handle_session_payload(&init_pkt);

        let (st_unauth, _, _) = raw_http_post_json(port, "/video/keyframe", None, "{}");
        assert!(st_unauth.starts_with("HTTP/1.1 401 Unauthorized"));

        let green_rgb555: Vec<u8> = std::iter::repeat_n(0x03E0u16.to_le_bytes(), 320 * 240)
            .flatten()
            .collect();
        let kf = encoder
            .encode_rgb555(&green_rgb555, 320, 240, 1800)
            .unwrap();
        assert!(kf.is_keyframe);
        let kf_pkt = crate::video::encode_video_h264_packet(&kf).unwrap();
        session.handle_session_payload(&host_cipher.seal(&kf_pkt, false));

        let (st_udhv1, hdr_udhv1, body_udhv1) =
            raw_http_get(port, "/frame.raw?v=0&codecs=h264", Some(&token));
        assert!(st_udhv1.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(&body_udhv1[0..4], crate::video::UDHV_MAGIC);
        let ver1 = u64::from_le_bytes(body_udhv1[4..12].try_into().unwrap());
        assert!(hdr_udhv1.contains(&format!("X-Frame-Version: {}", ver1)));
        assert_eq!(
            u32::from_le_bytes(body_udhv1[12..16].try_into().unwrap()),
            320
        );
        assert_eq!(
            u32::from_le_bytes(body_udhv1[16..20].try_into().unwrap()),
            240
        );
        assert_eq!(
            u32::from_le_bytes(body_udhv1[24..28].try_into().unwrap()),
            1
        );
        let avcc_len = u32::from_le_bytes(body_udhv1[28..32].try_into().unwrap()) as usize;
        let sample_len = u32::from_le_bytes(body_udhv1[32..36].try_into().unwrap()) as usize;
        assert!(avcc_len > 0 && sample_len > 0);
        assert_eq!(
            body_udhv1.len(),
            crate::video::UDHV_HEADER_BYTES + avcc_len + sample_len
        );

        let (st_status, _, body_status) = raw_http_get(port, "/status", Some(&token));
        assert!(st_status.starts_with("HTTP/1.1 200 OK"));
        let status_json: serde_json::Value = serde_json::from_slice(&body_status).unwrap();
        assert_eq!(status_json["video_codec"], "h264");

        let blue_rgb555: Vec<u8> = std::iter::repeat_n(0x001Fu16.to_le_bytes(), 320 * 240)
            .flatten()
            .collect();
        let pf = encoder.encode_rgb555(&blue_rgb555, 320, 240, 1800).unwrap();
        assert!(!pf.is_keyframe);
        let pf_pkt = crate::video::encode_video_h264_packet(&pf).unwrap();
        session.handle_session_payload(&host_cipher.seal(&pf_pkt, false));

        let (st_udhv2, _, body_udhv2) = raw_http_get(
            port,
            &format!("/frame.raw?v={}&codecs=h264", ver1),
            Some(&token),
        );
        assert!(st_udhv2.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(&body_udhv2[0..4], crate::video::UDHV_MAGIC);
        let ver2 = u64::from_le_bytes(body_udhv2[4..12].try_into().unwrap());
        assert_eq!(ver2, ver1 + 1);
        assert_eq!(
            u32::from_le_bytes(body_udhv2[24..28].try_into().unwrap()),
            0
        );

        let (st_udfr, _, body_udfr) = raw_http_get(port, "/frame.raw?v=0", Some(&token));
        assert!(st_udfr.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(&body_udfr[0..4], b"UDFR");
        assert_eq!(
            u64::from_le_bytes(body_udfr[4..12].try_into().unwrap()),
            ver2
        );
        assert_eq!(body_udfr.len(), 36 + 320 * 240 * 4);
        let px_off = 36 + (120 * 320 + 160) * 4;
        assert!(
            body_udfr[px_off] < 40,
            "expected low R, got {}",
            body_udfr[px_off]
        );
        assert!(
            body_udfr[px_off + 1] < 40,
            "expected low G, got {}",
            body_udfr[px_off + 1]
        );
        assert!(
            body_udfr[px_off + 2] > 200,
            "expected high B, got {}",
            body_udfr[px_off + 2]
        );
        assert_eq!(body_udfr[px_off + 3], 255);

        let (st_png, _, body_png) = raw_http_get(port, "/frame.png", Some(&token));
        assert!(st_png.starts_with("HTTP/1.1 200 OK"));
        assert!(body_png.starts_with(b"\x89PNG\r\n\x1a\n"));

        {
            session.inner.lock().unwrap().outbound_queue.clear();
        }
        let (st_kf_post, _, body_kf_post) =
            raw_http_post_json(port, "/video/keyframe", Some(&token), "{}");
        assert!(st_kf_post.starts_with("HTTP/1.1 200 OK"));
        let kf_json: serde_json::Value = serde_json::from_slice(&body_kf_post).unwrap();
        assert_eq!(kf_json["ok"], true);
        {
            let guard = session.inner.lock().unwrap();
            assert!(guard.outbound_queue.iter().any(|(pkt, _, _)| {
                crate::protocol::decode_byte_array_fields(pkt)
                    .ok()
                    .and_then(|f| crate::video::decode_video_cap_packet(&f))
                    == Some((true, true))
            }));
        }

        shutdown.store(true, Ordering::SeqCst);
        let _ = handle.join();
    }
}
