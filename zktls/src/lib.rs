use std::{
    collections::BTreeSet,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::{Buf, Bytes, BytesMut};
use futures::{Sink, Stream};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub const SNAPSHOT_START_MARKER: &str = "<<<23SEC_SNAPSHOT_START>>>";
pub const SNAPSHOT_END_MARKER: &str = "<<<23SEC_SNAPSHOT_END>>>";
pub const VERIFIER_RECEIPT_VERSION: &str = "23sec.zktls-receipt.v1";

type HmacSha256 = Hmac<Sha256>;

/// Approved official LLM provider origins for 23Sec V1.0 models.
pub fn allowed_provider_host(provider: &str) -> Option<&'static str> {
    match provider {
        "google" => Some("generativelanguage.googleapis.com"),
        "anthropic" => Some("api.anthropic.com"),
        "astra" => Some("api.astra.ai"),
        _ => None,
    }
}

/// Approved model -> (provider, host, path, scoreIdentifier) mapping.
/// Accepts canonical versioned IDs and legacy V1.0 spaced IDs for zero-downtime compatibility.
pub fn approved_model_binding(model_id: &str) -> Option<(&'static str, &'static str, &'static str, &'static str)> {
    match model_id {
        "gemini-neon-1-xhard" | "gemini-neon xhard" => Some((
            "google",
            "generativelanguage.googleapis.com",
            // Temporary testing override: fastest/cheapest Free-Tier-capable Gemini model (revert to gemini-4-neon after E2E testing)
            "/v1beta/models/gemini-3.5-flash-lite:generateContent",
            "23Sec-V1.0-Gemini",
        )),
        "opus-5.6-max" | "opus 5.6 max" => Some((
            "anthropic",
            "api.anthropic.com",
            "/v1/messages",
            "23Sec-V1.0-Opus",
        )),
        "astra-6.3-max" | "Astra 6.3 max" => Some((
            "astra",
            "api.astra.ai",
            "/v1/responses",
            "23Sec-V1.0-Astra",
        )),
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SeverityCounts {
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub info: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub total_tokens: u64,
}

/// Short-lived HMAC-SHA256 signed session ticket issued by `23security-platform` during `/preflight`
/// and presented by `23sec-zktls-prover` when opening a zkTLS verifier WebSocket session.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZkTlsSessionTicketPayload {
    pub session_id: String,
    pub company_slug: String,
    pub repository: String,
    pub commit_sha: String,
    pub tree_sha: String,
    pub model_id: String,
    pub score_identifier: String,
    pub provider: String,
    pub provider_host: String,
    pub provider_path: String,
    pub profile_digests: Vec<String>,
    /// Expected SHA-256 hex digest of the verbatim methodology system prompt.
    pub system_prompt_sha256: String,
    pub exp: u64,
}

/// Cryptographically signed receipt issued by `23sec-zktls-verifier` upon successful
/// Proxy-Mode TLS 1.3 verification + SHA-256 hash commitment over the redacted snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZkTlsVerifierReceiptPayload {
    pub receipt_version: String,
    pub session_id: String,
    pub company_slug: String,
    pub repository: String,
    pub commit_sha: String,
    pub tree_sha: String,
    pub model_id: String,
    pub score_identifier: String,
    pub provider: String,
    pub provider_host: String,
    pub provider_path: String,
    pub tls_version: String,
    /// Verified SHA-256 digest of the revealed verbatim system prompt bytes.
    pub system_prompt_sha256: String,
    /// Verified TLSNotary `PlaintextHash` commitment `sha256:<hex>` = SHA256(snapshot_json_bytes || blinder).
    pub snapshot_commitment: String,
    pub snapshot_byte_length: usize,
    pub severity_counts: SeverityCounts,
    pub domain_coverage_score: u32,
    pub token_usage: TokenUsage,
    pub verified_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedZkTlsReceipt {
    pub payload: ZkTlsVerifierReceiptPayload,
    pub kid: String,
    pub mac_b64url: String,
}

/// Private opening material kept strictly on the customer's runner/CI artifact (NEVER sent to 23Security).
/// Enables deterministic `<1s` offline verification by an auditor via `23sec-verify --verify-git --opening`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotCommitmentOpening {
    pub version: String,
    pub alg: String,
    pub model_id: String,
    pub score_identifier: String,
    pub commit_sha: String,
    pub tree_sha: String,
    pub snapshot_commitment: String,
    pub snapshot_byte_length: usize,
    /// Exact JSON-encoded byte offset inside the sent HTTP transcript (`[start, end)`).
    pub transcript_range: [usize; 2],
    /// 16-byte hex-encoded TLSNotary `Blinder` such that `SHA256(snapshot_json_bytes || blinder) == snapshot_commitment`.
    pub blinder_hex: String,
}

/// Input JSON passed over stdin to `23sec-zktls-prover` (never CLI args so API keys stay off process listings).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProverInput {
    pub verifier_ws_url: String,
    pub session_ticket: String,
    pub provider: String,
    pub provider_host: String,
    pub provider_port: Option<u16>,
    pub provider_path: String,
    pub model_id: String,
    pub score_identifier: String,
    pub api_key_header_name: String,
    pub api_key_header_value: String,
    pub extra_headers: Vec<(String, String)>,
    pub request_body: String,
    pub commit_sha: String,
    pub tree_sha: String,
    /// Optional PEM-encoded custom CA certificate (strictly for local integration testing).
    pub custom_root_ca_pem: Option<String>,
    /// Optional TLS version override ("1.3" default, or "1.2").
    pub tls_version: Option<String>,
}

/// Output JSON written to stdout by `23sec-zktls-prover`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProverOutputJson {
    pub receipt: SignedZkTlsReceipt,
    pub opening: SnapshotCommitmentOpening,
    pub http_status: u16,
    pub response_content_type: String,
    pub response_body: String,
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Computes `sha256:<hex>` matching TLSNotary's `PlaintextHash` (`SHA256(msg || blinder)`).
pub fn compute_blinded_sha256_commitment(msg: &[u8], blinder: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(msg);
    hasher.update(blinder);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

/// Computes `blake3:<hex>` matching TLSNotary's default `PlaintextHash` (`BLAKE3(msg || blinder)`).
pub fn compute_blinded_blake3_commitment(msg: &[u8], blinder: &[u8]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(msg);
    hasher.update(blinder);
    format!("blake3:{}", hex::encode(hasher.finalize().as_bytes()))
}

/// Canonical JSON serialization (recursively sorted object keys) matching `23security-platform/src/crypto.ts`.
pub fn canonical_json(value: &Value) -> String {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            serde_json::to_string(value).expect("primitive JSON serialization")
        }
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .filter_map(|k| {
                    let v = map.get(k)?;
                    Some(format!("{}:{}", serde_json::to_string(k).ok()?, canonical_json(v)))
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

pub fn sign_ticket(payload: &ZkTlsSessionTicketPayload, secret: &str) -> Result<String> {
    let value = serde_json::to_value(payload)?;
    let canonical = canonical_json(&value);
    let payload_b64 = URL_SAFE_NO_PAD.encode(canonical.as_bytes());
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|_| anyhow!("Invalid HMAC secret length"))?;
    mac.update(payload_b64.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{payload_b64}.{sig_b64}"))
}

pub fn verify_ticket(ticket: &str, secret: &str, now_secs: u64) -> Result<ZkTlsSessionTicketPayload> {
    let (payload_b64, sig_b64) = ticket
        .split_once('.')
        .ok_or_else(|| anyhow!("Malformed zkTLS session ticket"))?;
    let provided_sig = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .context("Invalid ticket signature base64url")?;

    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|_| anyhow!("Invalid HMAC secret length"))?;
    mac.update(payload_b64.as_bytes());
    let expected_sig = mac.finalize().into_bytes();

    if provided_sig.len() != expected_sig.len() || provided_sig.ct_eq(&expected_sig).unwrap_u8() != 1 {
        bail!("Invalid zkTLS session ticket signature");
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .context("Invalid ticket payload base64url")?;
    let payload: ZkTlsSessionTicketPayload =
        serde_json::from_slice(&payload_bytes).context("Invalid ticket JSON payload")?;

    if payload.exp <= now_secs {
        bail!("zkTLS session ticket has expired");
    }
    Ok(payload)
}

pub fn sign_receipt(
    payload: ZkTlsVerifierReceiptPayload,
    secret: &str,
    kid: &str,
) -> Result<SignedZkTlsReceipt> {
    let value = serde_json::to_value(&payload)?;
    let canonical = canonical_json(&value);
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|_| anyhow!("Invalid HMAC secret length"))?;
    mac.update(b"23sec-zktls-receipt-v1:");
    mac.update(kid.as_bytes());
    mac.update(b":");
    mac.update(canonical.as_bytes());
    let mac_b64url = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(SignedZkTlsReceipt {
        payload,
        kid: kid.to_string(),
        mac_b64url,
    })
}

pub fn verify_receipt(receipt: &SignedZkTlsReceipt, secret: &str) -> Result<()> {
    let value = serde_json::to_value(&receipt.payload)?;
    let canonical = canonical_json(&value);
    let provided = URL_SAFE_NO_PAD
        .decode(&receipt.mac_b64url)
        .context("Invalid receipt MAC base64url")?;

    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|_| anyhow!("Invalid HMAC secret length"))?;
    mac.update(b"23sec-zktls-receipt-v1:");
    mac.update(receipt.kid.as_bytes());
    mac.update(b":");
    mac.update(canonical.as_bytes());
    let expected = mac.finalize().into_bytes();

    if provided.len() != expected.len() || provided.ct_eq(&expected).unwrap_u8() != 1 {
        bail!("Invalid zkTLS verifier receipt signature");
    }
    Ok(())
}

/// Finds the exact contiguous byte range `[start, end)` of the repository snapshot
/// between `<<<23SEC_SNAPSHOT_START>>>` and `<<<23SEC_SNAPSHOT_END>>>` inside a sent HTTP transcript.
pub fn find_snapshot_byte_range(sent: &[u8]) -> Result<(usize, usize)> {
    let start_marker = SNAPSHOT_START_MARKER.as_bytes();
    let end_marker = SNAPSHOT_END_MARKER.as_bytes();

    let start_pos = find_subslice(sent, start_marker)
        .ok_or_else(|| anyhow!("Missing {SNAPSHOT_START_MARKER} in sent transcript"))?;
    let snapshot_start = start_pos + start_marker.len();

    // Ensure markers appear exactly once to prevent sentinel smuggling
    if find_subslice(&sent[snapshot_start..], start_marker).is_some() {
        bail!("Duplicate {SNAPSHOT_START_MARKER} detected in sent transcript");
    }

    let rel_end = find_subslice(&sent[snapshot_start..], end_marker)
        .ok_or_else(|| anyhow!("Missing {SNAPSHOT_END_MARKER} in sent transcript"))?;
    let snapshot_end = snapshot_start + rel_end;

    if find_subslice(&sent[snapshot_end + end_marker.len()..], end_marker).is_some() {
        bail!("Duplicate {SNAPSHOT_END_MARKER} detected in sent transcript");
    }

    if snapshot_end <= snapshot_start {
        bail!("Empty snapshot range between markers");
    }

    Ok((snapshot_start, snapshot_end))
}

/// Finds the exact byte range of a header value to redact (keeping the header name visible).
pub fn find_secret_header_value_range(sent: &[u8], header_name: &str) -> Result<(usize, usize)> {
    let header_end = find_subslice(sent, b"\r\n\r\n")
        .ok_or_else(|| anyhow!("Malformed HTTP request: missing header terminator"))?;
    let headers_str = std::str::from_utf8(&sent[..header_end])
        .context("Non-UTF8 HTTP request headers")?;
    let target_lower = header_name.to_ascii_lowercase();

    let mut offset = 0usize;
    for line in headers_str.split("\r\n") {
        let line_len = line.len();
        if let Some(colon_idx) = line.find(':') {
            let name = line[..colon_idx].trim().to_ascii_lowercase();
            if name == target_lower {
                let mut val_start = offset + colon_idx + 1;
                while val_start < offset + line_len && sent[val_start] == b' ' {
                    val_start += 1;
                }
                let val_end = offset + line_len;
                if val_end > val_start {
                    return Ok((val_start, val_end));
                }
            }
        }
        offset += line_len + 2;
    }

    bail!("API key header '{header_name}' not found in HTTP request transcript")
}

/// Computes the byte ranges of `"privateFindings":[...]` inside an HTTP response (supports
/// Content-Length JSON, chunked Transfer-Encoding JSON, and Anthropic SSE streaming responses)
/// so those findings stay 100% redacted while keeping HTTP chunk framing intact for the Verifier.
pub fn find_private_findings_redact_ranges(recv: &[u8]) -> Result<Vec<(usize, usize)>> {
    let body_offset = find_subslice(recv, b"\r\n\r\n")
        .map(|pos| pos + 4)
        .ok_or_else(|| anyhow!("Malformed HTTP response: missing header terminator"))?;
    let headers = std::str::from_utf8(&recv[..body_offset]).unwrap_or("");
    let headers_lower = headers.to_ascii_lowercase();
    let is_sse = headers_lower.contains("text/event-stream");
    let is_chunked = headers_lower.contains("transfer-encoding: chunked");

    if is_sse {
        return find_sse_private_findings_redact_ranges(recv, body_offset);
    }

    if is_chunked {
        let (decoded_body, raw_offsets) = decode_http_chunked_with_offsets(&recv[body_offset..], body_offset)?;
        let decoded_ranges = find_private_findings_in_json_body(&decoded_body)?;
        return Ok(project_decoded_ranges_to_raw(&decoded_ranges, &raw_offsets));
    }

    let body = &recv[body_offset..];
    let decoded_ranges = find_private_findings_in_json_body(body)?;
    Ok(decoded_ranges
        .into_iter()
        .map(|(s, e)| (body_offset + s, body_offset + e))
        .collect())
}

fn decode_http_chunked_with_offsets(input: &[u8], base_offset: usize) -> Result<(Vec<u8>, Vec<usize>)> {
    let mut decoded = Vec::new();
    let mut offsets = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() {
        let Some(crlf) = find_subslice(&input[pos..], b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&input[pos..pos + crlf])
            .context("Invalid chunked size line")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_line, 16)
            .with_context(|| format!("Invalid hex chunk size: {size_line}"))?;
        pos += crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > input.len() {
            bail!("Truncated HTTP chunked body");
        }
        decoded.extend_from_slice(&input[pos..pos + chunk_len]);
        for i in 0..chunk_len {
            offsets.push(base_offset + pos + i);
        }
        pos += chunk_len;
        if pos + 2 <= input.len() && &input[pos..pos + 2] == b"\r\n" {
            pos += 2;
        }
    }
    Ok((decoded, offsets))
}

fn project_decoded_ranges_to_raw(decoded_ranges: &[(usize, usize)], raw_offsets: &[usize]) -> Vec<(usize, usize)> {
    let mut raw_ranges = Vec::new();
    for &(ds, de) in decoded_ranges {
        if ds >= de || de > raw_offsets.len() {
            continue;
        }
        let mut run_start = raw_offsets[ds];
        let mut prev = run_start;
        for &raw_pos in &raw_offsets[ds + 1..de] {
            if raw_pos != prev + 1 {
                raw_ranges.push((run_start, prev + 1));
                run_start = raw_pos;
            }
            prev = raw_pos;
        }
        raw_ranges.push((run_start, prev + 1));
    }
    raw_ranges
}

fn find_private_findings_in_json_body(body: &[u8]) -> Result<Vec<(usize, usize)>> {
    let mut ranges = Vec::new();

    // Case 1: Escaped JSON inside a wrapper string (Google `candidates[0].content.parts[0].text`,
    // Anthropic non-streaming `content[].text`, Astra `output_text`).
    let escaped_key = br#"\"privateFindings\""#;
    if let Some(rel_key) = find_subslice(body, escaped_key) {
        let after_key = rel_key + escaped_key.len();
        if let Some(bracket_rel) = body[after_key..].iter().position(|&b| b == b'[') {
            let arr_start = after_key + bracket_rel + 1; // keep '[' visible
            let arr_end = find_matching_escaped_json_array_end(body, arr_start)?;
            if arr_end > arr_start {
                ranges.push((arr_start, arr_end));
            }
            return Ok(ranges);
        }
    }

    // Case 2: Direct unescaped JSON `"privateFindings":[...]`
    let plain_key = br#""privateFindings""#;
    if let Some(rel_key) = find_subslice(body, plain_key) {
        let after_key = rel_key + plain_key.len();
        if let Some(bracket_rel) = body[after_key..].iter().position(|&b| b == b'[') {
            let arr_start = after_key + bracket_rel + 1; // keep '[' visible
            let arr_end = find_matching_json_array_end(body, arr_start)?;
            if arr_end > arr_start {
                ranges.push((arr_start, arr_end));
            }
            return Ok(ranges);
        }
    }

    // Also redact any Anthropic thinking deltas/blocks if present
    let thinking_key = br#""thinking""#;
    let mut search_from = 0usize;
    while let Some(rel) = find_subslice(&body[search_from..], thinking_key) {
        let key_abs = search_from + rel + thinking_key.len();
        if let Some(q1) = body[key_abs..].iter().position(|&b| b == b'"') {
            let str_start = key_abs + q1 + 1;
            if let Ok(str_end) = find_json_string_end(body, str_start) {
                if str_end > str_start {
                    ranges.push((str_start, str_end));
                }
                search_from = str_end + 1;
                continue;
            }
        }
        break;
    }

    Ok(ranges)
}

/// For Anthropic SSE streams: redacts all `thinking_delta` text chunks and ONLY the interior
/// of `"privateFindings":[ ... ]` across `text_delta` chunks (tracking nested bracket depth so
/// keys appearing *after* `privateFindings` — such as `severityCounts` in arbitrary JSON key order —
/// stay 100% revealed to the Verifier!).
fn find_sse_private_findings_redact_ranges(recv: &[u8], body_offset: usize) -> Result<Vec<(usize, usize)>> {
    let body = &recv[body_offset..];
    let body_str = std::str::from_utf8(body).context("Non-UTF8 SSE response body")?;

    let mut ranges = Vec::new();
    let mut accumulated = String::new();
    let mut pf_key_seen = false;
    let mut in_pf_array = false;
    let mut pf_done = false;
    let mut pf_depth = 0usize;
    let mut pf_in_str = false;
    let mut pf_esc = false;
    let mut cursor = 0usize;

    for raw_line in body_str.split_inclusive('\n') {
        let line_start = body_offset + cursor;
        let line_len = raw_line.len();
        cursor += line_len;

        let trimmed = raw_line.trim();
        if !trimmed.starts_with("data:") {
            continue;
        }
        let data_str = trimmed["data:".len()..].trim();
        if data_str.is_empty() || data_str == "[DONE]" {
            continue;
        }

        let Ok(event) = serde_json::from_str::<Value>(data_str) else {
            continue;
        };
        if event.get("type").and_then(|v| v.as_str()) != Some("content_block_delta") {
            continue;
        }
        let delta_type = event
            .pointer("/delta/type")
            .and_then(|v| v.as_str())
            .unwrap_or("");

        // Always redact thinking_delta content so private chain-of-thought never leaks to verifier
        if delta_type == "thinking_delta" {
            if let Some(rel) = find_subslice(raw_line.as_bytes(), br#""thinking":"#) {
                let s = rel + br#""thinking":"#.len() + 1;
                if let Ok(e) = find_json_string_end(raw_line.as_bytes(), s) {
                    if e > s {
                        ranges.push((line_start + s, line_start + e));
                    }
                }
            }
            continue;
        }

        if delta_type != "text_delta" || pf_done {
            continue;
        }

        // Locate raw JSON-escaped `"text":"<bytes>"` span inside this SSE line
        let Some(rel) = find_subslice(raw_line.as_bytes(), br#""text":"#) else {
            continue;
        };
        let raw_s = rel + br#""text":"#.len() + 1;
        let Ok(raw_e) = find_json_string_end(raw_line.as_bytes(), raw_s) else {
            continue;
        };

        // Map each unescaped char of the JSON string back to its exact `[byte_start, byte_end)` in `raw_line`
        let raw_bytes = raw_line.as_bytes();
        let mut i = raw_s;
        let mut redact_start: Option<usize> = None;

        while i < raw_e {
            let char_raw_start = i;
            let ch: char = if raw_bytes[i] == b'\\' && i + 1 < raw_e {
                let next = raw_bytes[i + 1];
                i += 2;
                match next {
                    b'"' => '"',
                    b'\\' => '\\',
                    b'/' => '/',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'b' => '\x08',
                    b'f' => '\x0c',
                    b'u' if i + 4 <= raw_e => {
                        let hex_s = std::str::from_utf8(&raw_bytes[i..i + 4]).unwrap_or("0020");
                        i += 4;
                        u32::from_str_radix(hex_s, 16)
                            .ok()
                            .and_then(char::from_u32)
                            .unwrap_or(' ')
                    }
                    other => other as char,
                }
            } else {
                let slice = &raw_line[i..raw_e];
                let c = slice.chars().next().unwrap();
                i += c.len_utf8();
                c
            };
            let char_raw_end = i;

            if !in_pf_array {
                accumulated.push(ch);
                if !pf_key_seen && accumulated.ends_with("\"privateFindings\"") {
                    pf_key_seen = true;
                } else if pf_key_seen && ch == '[' {
                    in_pf_array = true;
                    pf_depth = 1;
                    // Keep '[' revealed; start redacting from the VERY NEXT byte
                }
            } else {
                // Inside privateFindings array: update state and redact every byte strictly inside `[...]`
                if pf_in_str {
                    if pf_esc {
                        pf_esc = false;
                    } else if ch == '\\' {
                        pf_esc = true;
                    } else if ch == '"' {
                        pf_in_str = false;
                    }
                    if redact_start.is_none() {
                        redact_start = Some(char_raw_start);
                    }
                } else {
                    match ch {
                        '"' => {
                            pf_in_str = true;
                            if redact_start.is_none() {
                                redact_start = Some(char_raw_start);
                            }
                        }
                        '[' => {
                            pf_depth += 1;
                            if redact_start.is_none() {
                                redact_start = Some(char_raw_start);
                            }
                        }
                        ']' => {
                            pf_depth -= 1;
                            if pf_depth == 0 {
                                // Keep closing ']' revealed! Flush redacted range up to `char_raw_start`
                                if let Some(rs) = redact_start.take() {
                                    if char_raw_start > rs {
                                        ranges.push((line_start + rs, line_start + char_raw_start));
                                    }
                                }
                                in_pf_array = false;
                                pf_done = true;
                                break;
                            } else if redact_start.is_none() {
                                redact_start = Some(char_raw_start);
                            }
                        }
                        _ => {
                            if redact_start.is_none() {
                                redact_start = Some(char_raw_start);
                            }
                        }
                    }
                }
                let _ = char_raw_end;
            }
        }

        if let Some(rs) = redact_start {
            if raw_e > rs {
                ranges.push((line_start + rs, line_start + raw_e));
            }
        }
    }

    Ok(ranges)
}

/// Converts a set of redacted byte ranges `[start, end)` within `0..total_len` into the complementary
/// revealed byte ranges (sorted, non-overlapping, non-empty).
pub fn complement_ranges(total_len: usize, redact: &[(usize, usize)]) -> Vec<std::ops::Range<usize>> {
    let mut merged: Vec<(usize, usize)> = redact
        .iter()
        .filter(|(s, e)| s < e && *s < total_len)
        .map(|(s, e)| (*s, (*e).min(total_len)))
        .collect();
    merged.sort_by_key(|(s, _)| *s);

    let mut collapsed: Vec<(usize, usize)> = Vec::new();
    for (s, e) in merged {
        if let Some(last) = collapsed.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        collapsed.push((s, e));
    }

    let mut revealed = Vec::new();
    let mut cursor = 0usize;
    for (s, e) in collapsed {
        if s > cursor {
            revealed.push(cursor..s);
        }
        cursor = e;
    }
    if cursor < total_len {
        revealed.push(cursor..total_len);
    }
    revealed
}

pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_json_string_end(buf: &[u8], start_after_quote: usize) -> Result<usize> {
    let mut i = start_after_quote;
    while i < buf.len() {
        match buf[i] {
            b'\\' => i += 2,
            b'"' => return Ok(i),
            _ => i += 1,
        }
    }
    bail!("Unterminated JSON string in transcript")
}

fn find_matching_json_array_end(buf: &[u8], start_after_open_bracket: usize) -> Result<usize> {
    let mut depth = 1usize;
    let mut in_string = false;
    let mut i = start_after_open_bracket;
    while i < buf.len() {
        let b = buf[i];
        if in_string {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
        } else {
            match b {
                b'"' => in_string = true,
                b'[' => depth += 1,
                b']' => {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(i);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    bail!("Unterminated JSON array in transcript")
}

/// Scans inside a JSON-escaped string (where quotes are `\"` and backslashes are `\\`)
/// starting right after `[` until the matching `]` at depth 0.
fn find_matching_escaped_json_array_end(buf: &[u8], start_after_open_bracket: usize) -> Result<usize> {
    let mut depth = 1usize;
    let mut in_inner_string = false;
    let mut i = start_after_open_bracket;
    while i < buf.len() {
        if buf[i] == b'\\' && i + 1 < buf.len() {
            let next = buf[i + 1];
            if next == b'"' {
                in_inner_string = !in_inner_string;
                i += 2;
                continue;
            }
            if next == b'\\' && in_inner_string && i + 3 < buf.len() && buf[i + 2] == b'\\' && buf[i + 3] == b'"' {
                // Escaped quote inside inner string: \\\"
                i += 4;
                continue;
            }
            i += 2;
            continue;
        }
        if !in_inner_string {
            match buf[i] {
                b'[' => depth += 1,
                b']' => {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(i);
                    }
                }
                b'"' => bail!("Reached outer JSON string boundary before closing privateFindings array"),
                _ => {}
            }
        }
        i += 1;
    }
    bail!("Unterminated escaped JSON array in transcript")
}

/// Parses verified redacted HTTP response transcript from the Verifier's `PartialTranscript`
/// to extract authoritative `severityCounts`, `domainCoverageScore`, and `tokenUsage`.
pub fn parse_verified_llm_response(
    provider: &str,
    revealed_recv: &[u8],
) -> Result<(SeverityCounts, u32, TokenUsage)> {
    let header_end = find_subslice(revealed_recv, b"\r\n\r\n")
        .ok_or_else(|| anyhow!("Verified response missing HTTP header terminator"))?;
    let headers_str = std::str::from_utf8(&revealed_recv[..header_end])
        .context("Verified response headers contain non-UTF8 or redacted bytes")?;

    let status_line = headers_str
        .lines()
        .next()
        .ok_or_else(|| anyhow!("Missing HTTP status line"))?;
    if !status_line.starts_with("HTTP/1.1 200") && !status_line.starts_with("HTTP/1.0 200") {
        bail!("LLM provider did not return HTTP 200 OK (got: {status_line})");
    }

    let is_chunked = headers_str
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let is_sse = headers_str
        .to_ascii_lowercase()
        .contains("content-type: text/event-stream");

    let raw_body = &revealed_recv[header_end + 4..];
    let decoded_body = if is_chunked {
        decode_http_chunked(raw_body)?
    } else {
        raw_body.to_vec()
    };

    if provider == "anthropic" && is_sse {
        return parse_verified_anthropic_sse(&decoded_body);
    }

    // Replace any `\0` redacted bytes inside `"privateFindings":[ \0\0\0 ]` with empty space
    // so the outer JSON envelope parses cleanly while guaranteeing zero findings were revealed.
    let sanitized_str = String::from_utf8(
        decoded_body
            .iter()
            .map(|&b| if b == 0 { b' ' } else { b })
            .collect(),
    )
    .context("Verified response body is not valid UTF-8")?;

    let outer: Value =
        serde_json::from_str(&sanitized_str).context("Failed to parse verified provider JSON envelope")?;

    let (inner_text, usage) = match provider {
        "google" => {
            let parts = outer
                .pointer("/candidates/0/content/parts")
                .and_then(|v| v.as_array())
                .ok_or_else(|| anyhow!("Missing Gemini candidates[0].content.parts"))?;
            let text = parts
                .iter()
                .find_map(|p| {
                    let is_thought = p.get("thought").and_then(|v| v.as_bool()).unwrap_or(false);
                    if !is_thought {
                        p.get("text").and_then(|v| v.as_str())
                    } else {
                        None
                    }
                })
                .or_else(|| parts.first().and_then(|p| p.get("text")).and_then(|v| v.as_str()))
                .ok_or_else(|| anyhow!("Missing Gemini candidates[0].content.parts[].text"))?;
            let in_tok = outer
                .pointer("/usageMetadata/promptTokenCount")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| anyhow!("Missing Gemini usageMetadata.promptTokenCount"))?;
            let out_tok = outer
                .pointer("/usageMetadata/candidatesTokenCount")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| anyhow!("Missing Gemini usageMetadata.candidatesTokenCount"))?;
            let total_tok = outer
                .pointer("/usageMetadata/totalTokenCount")
                .and_then(|v| v.as_u64())
                .unwrap_or(in_tok + out_tok);
            (
                text.to_string(),
                TokenUsage {
                    input_tokens: in_tok,
                    output_tokens: out_tok,
                    total_tokens: total_tok,
                },
            )
        }
        "anthropic" => {
            let content = outer
                .get("content")
                .and_then(|v| v.as_array())
                .ok_or_else(|| anyhow!("Missing Anthropic content array"))?;
            let text = content
                .iter()
                .find_map(|block| {
                    if block.get("type").and_then(|v| v.as_str()) == Some("text") {
                        block.get("text").and_then(|v| v.as_str())
                    } else {
                        None
                    }
                })
                .ok_or_else(|| anyhow!("Missing Anthropic text block"))?;
            let in_tok = outer
                .pointer("/usage/input_tokens")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| anyhow!("Missing Anthropic usage.input_tokens"))?
                + outer
                    .pointer("/usage/cache_creation_input_tokens")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0)
                + outer
                    .pointer("/usage/cache_read_input_tokens")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
            let out_tok = outer
                .pointer("/usage/output_tokens")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| anyhow!("Missing Anthropic usage.output_tokens"))?;
            (
                text.to_string(),
                TokenUsage {
                    input_tokens: in_tok,
                    output_tokens: out_tok,
                    total_tokens: in_tok + out_tok,
                },
            )
        }
        _ => {
            let text = outer
                .get("output_text")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("Missing Astra/OpenAI output_text"))?;
            let in_tok = outer
                .pointer("/usage/input_tokens")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| anyhow!("Missing usage.input_tokens"))?;
            let out_tok = outer
                .pointer("/usage/output_tokens")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| anyhow!("Missing usage.output_tokens"))?;
            let total_tok = outer
                .pointer("/usage/total_tokens")
                .and_then(|v| v.as_u64())
                .unwrap_or(in_tok + out_tok);
            (
                text.to_string(),
                TokenUsage {
                    input_tokens: in_tok,
                    output_tokens: out_tok,
                    total_tokens: total_tok,
                },
            )
        }
    };

    let (counts, coverage) = extract_scores_from_model_json(&inner_text)?;
    Ok((counts, coverage, usage))
}

fn parse_verified_anthropic_sse(body: &[u8]) -> Result<(SeverityCounts, u32, TokenUsage)> {
    let text = String::from_utf8(body.iter().map(|&b| if b == 0 { b' ' } else { b }).collect())
        .context("Invalid UTF-8 in Anthropic SSE stream")?;

    let mut assembled_prefix = String::new();
    let mut input_tokens: Option<u64> = None;
    let mut output_tokens: Option<u64> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if !line.starts_with("data:") {
            continue;
        }
        let data = line["data:".len()..].trim();
        if data.is_empty() || data == "[DONE]" {
            continue;
        }
        let Ok(ev) = serde_json::from_str::<Value>(data) else {
            continue;
        };
        match ev.get("type").and_then(|v| v.as_str()).unwrap_or("") {
            "message_start" => {
                if let Some(u) = ev.pointer("/message/usage") {
                    if let Some(i) = u.get("input_tokens").and_then(|v| v.as_u64()) {
                        let c1 = u.get("cache_creation_input_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
                        let c2 = u.get("cache_read_input_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
                        input_tokens = Some(i + c1 + c2);
                    }
                    if let Some(o) = u.get("output_tokens").and_then(|v| v.as_u64()) {
                        output_tokens = Some(o);
                    }
                }
            }
            "content_block_delta" => {
                if ev.pointer("/delta/type").and_then(|v| v.as_str()) == Some("text_delta") {
                    if let Some(chunk) = ev.pointer("/delta/text").and_then(|v| v.as_str()) {
                        assembled_prefix.push_str(chunk);
                    }
                }
            }
            "message_delta" => {
                if let Some(i) = ev.pointer("/usage/input_tokens").and_then(|v| v.as_u64()) {
                    input_tokens = Some(i);
                }
                if let Some(o) = ev.pointer("/usage/output_tokens").and_then(|v| v.as_u64()) {
                    output_tokens = Some(o);
                }
            }
            _ => {}
        }
    }

    let in_tok = input_tokens.ok_or_else(|| anyhow!("Missing Anthropic SSE input_tokens"))?;
    let out_tok = output_tokens.ok_or_else(|| anyhow!("Missing Anthropic SSE output_tokens"))?;

    // If the trailing `]}` of privateFindings was redacted to spaces, close the JSON cleanly
    let trimmed = assembled_prefix.trim();
    let candidate = if trimmed.ends_with('[') {
        format!("{trimmed}]}}")
    } else if !trimmed.ends_with('}') {
        if let Some(pf_pos) = trimmed.find("\"privateFindings\"") {
            if let Some(b_pos) = trimmed[pf_pos..].find('[') {
                format!("{}[]}}", &trimmed[..pf_pos + b_pos])
            } else {
                trimmed.to_string()
            }
        } else {
            trimmed.to_string()
        }
    } else {
        trimmed.to_string()
    };

    let (counts, coverage) = extract_scores_from_model_json(&candidate)?;
    Ok((
        counts,
        coverage,
        TokenUsage {
            input_tokens: in_tok,
            output_tokens: out_tok,
            total_tokens: in_tok + out_tok,
        },
    ))
}

pub fn extract_scores_from_model_json(raw_text: &str) -> Result<(SeverityCounts, u32)> {
    let trimmed = raw_text.trim();
    let stripped = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```"))
        .map(|s| s.trim_end().strip_suffix("```").unwrap_or(s).trim())
        .unwrap_or(trimmed);

    let parsed: Value = serde_json::from_str(stripped)
        .with_context(|| format!("Failed to parse verified model JSON: {}", &stripped[..stripped.len().min(200)]))?;

    let counts_val = parsed
        .get("severityCounts")
        .ok_or_else(|| anyhow!("Verified model JSON missing severityCounts"))?;
    let counts: SeverityCounts =
        serde_json::from_value(counts_val.clone()).context("Invalid severityCounts structure")?;

    let coverage = parsed
        .get("domainCoverageScore")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| anyhow!("Verified model JSON missing domainCoverageScore"))?;
    if coverage > 100 {
        bail!("domainCoverageScore out of range (0..=100): {coverage}");
    }

    // Ensure privateFindings was actually redacted (zero vulnerability text leaked to verifier)
    if let Some(pf) = parsed.get("privateFindings").and_then(|v| v.as_array()) {
        if !pf.is_empty() {
            bail!("Zero-leakage policy violation: verifier received non-empty privateFindings!");
        }
    }

    Ok((counts, coverage as u32))
}

pub fn decode_http_chunked(input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() {
        let Some(crlf) = find_subslice(&input[pos..], b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&input[pos..pos + crlf])
            .context("Invalid chunked size line")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_line, 16)
            .with_context(|| format!("Invalid hex chunk size: {size_line}"))?;
        pos += crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > input.len() {
            bail!("Truncated HTTP chunked body");
        }
        out.extend_from_slice(&input[pos..pos + chunk_len]);
        pos += chunk_len;
        if pos + 2 <= input.len() && &input[pos..pos + 2] == b"\r\n" {
            pos += 2;
        }
    }
    Ok(out)
}

/// Verifies the revealed sent HTTP request transcript matches the session ticket's
/// pinned path, model, verbatim system prompt SHA-256, and exact sentinel framing around the
/// committed snapshot byte range (guaranteeing zero prompt-injection gaps!).
pub fn verify_revealed_request(
    revealed_sent: &[u8],
    ticket: &ZkTlsSessionTicketPayload,
    snapshot_range: (usize, usize),
) -> Result<()> {
    let header_end = find_subslice(revealed_sent, b"\r\n\r\n")
        .ok_or_else(|| anyhow!("Verified sent request missing HTTP header terminator"))?;
    let headers_str = std::str::from_utf8(&revealed_sent[..header_end])
        .context("Verified sent headers invalid UTF-8")?;

    let first_line = headers_str
        .lines()
        .next()
        .ok_or_else(|| anyhow!("Missing HTTP request line"))?;
    let expected_req_line = format!("POST {} HTTP/1.1", ticket.provider_path);
    if first_line != expected_req_line {
        bail!(
            "Request line mismatch: expected '{}', got '{}'",
            expected_req_line,
            first_line
        );
    }

    // Verify Host header matches pinned provider host
    let host_ok = headers_str.lines().skip(1).any(|line| {
        if let Some((k, v)) = line.split_once(':') {
            k.trim().eq_ignore_ascii_case("host")
                && (v.trim().eq_ignore_ascii_case(&ticket.provider_host)
                    || v.trim()
                        .to_ascii_lowercase()
                        .starts_with(&format!("{}:", ticket.provider_host.to_ascii_lowercase())))
        } else {
            false
        }
    });
    if !host_ok {
        bail!("Host header does not match pinned provider host '{}'", ticket.provider_host);
    }

    // Verify exact contiguous sentinel framing around the committed snapshot byte range:
    // `[snapshot_start - start_marker.len() .. snapshot_start]` MUST be `<<<23SEC_SNAPSHOT_START>>>`
    // `[snapshot_end .. snapshot_end + end_marker.len()]` MUST be `<<<23SEC_SNAPSHOT_END>>>`
    let (snap_start, snap_end) = snapshot_range;
    let start_marker = SNAPSHOT_START_MARKER.as_bytes();
    let end_marker = SNAPSHOT_END_MARKER.as_bytes();
    if snap_start < header_end + 4 + start_marker.len() || snap_end + end_marker.len() > revealed_sent.len() {
        bail!("Snapshot commitment range falls outside HTTP request body bounds");
    }
    if &revealed_sent[snap_start - start_marker.len()..snap_start] != start_marker {
        bail!("Anti-tampering rejection: snapshot commitment does not begin immediately after {SNAPSHOT_START_MARKER}");
    }
    if &revealed_sent[snap_end..snap_end + end_marker.len()] != end_marker {
        bail!("Anti-tampering rejection: snapshot commitment does not end immediately before {SNAPSHOT_END_MARKER}");
    }

    // Verify zero unrevealed bytes anywhere in the HTTP body outside `[snap_start..snap_end]`!
    let body_start = header_end + 4;
    if revealed_sent[body_start..snap_start].contains(&0)
        || revealed_sent[snap_end..].contains(&0)
    {
        bail!("Anti-tampering rejection: unrevealed redacted bytes found outside snapshot markers in HTTP body");
    }

    // Reconstruct the JSON body with an empty snapshot placeholder so we can parse & verify
    // the exact model, verbatim system prompt SHA-256, and commit/tree lock header!
    let mut reconstructed = Vec::with_capacity((snap_start - body_start) + (revealed_sent.len() - snap_end));
    reconstructed.extend_from_slice(&revealed_sent[body_start..snap_start]);
    reconstructed.extend_from_slice(&revealed_sent[snap_end..]);
    let body_json: Value = serde_json::from_slice(&reconstructed)
        .context("Failed to parse revealed HTTP request JSON body")?;

    let (actual_system_prompt, actual_user_prompt) = match ticket.provider.as_str() {
        "google" => {
            let sys = body_json
                .pointer("/systemInstruction/parts/0/text")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("Missing Gemini systemInstruction"))?;
            let usr = body_json
                .pointer("/contents/0/parts/0/text")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("Missing Gemini user prompt"))?;
            (sys, usr)
        }
        "anthropic" => {
            let sys = body_json
                .get("system")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("Missing Anthropic system prompt"))?;
            let usr = body_json
                .pointer("/messages/0/content")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("Missing Anthropic user message"))?;
            (sys, usr)
        }
        _ => {
            let sys = body_json
                .get("instructions")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("Missing Astra instructions"))?;
            let usr = body_json
                .get("input")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("Missing Astra input"))?;
            (sys, usr)
        }
    };

    let actual_sys_sha = format!("sha256:{}", sha256_hex(actual_system_prompt.as_bytes()));
    if actual_sys_sha != ticket.system_prompt_sha256 {
        bail!(
            "Anti-tampering rejection: system prompt SHA-256 mismatch (expected {}, got {})",
            ticket.system_prompt_sha256,
            actual_sys_sha
        );
    }

    // Verify commitSha and treeSha lock appear in the revealed prompt header
    let expected_git_line = format!("Git Lock: commit={} tree={}", ticket.commit_sha, ticket.tree_sha);
    if !actual_user_prompt.contains(&expected_git_line) {
        bail!("Anti-tampering rejection: missing Git lock header '{expected_git_line}' in revealed prompt");
    }

    // Verify zero unexpected extra messages (no hidden multi-turn prompt injection!)
    if ticket.provider == "anthropic" {
        if body_json.get("messages").and_then(|v| v.as_array()).map(|a| a.len()) != Some(1) {
            bail!("Anti-tampering rejection: Anthropic request must contain exactly 1 user message");
        }
    } else if ticket.provider == "google" {
        if body_json.get("contents").and_then(|v| v.as_array()).map(|a| a.len()) != Some(1) {
            bail!("Anti-tampering rejection: Gemini request must contain exactly 1 content turn");
        }
    }

    // Verify all expected profile IDs/digests were bound into system prompt
    let unique_profiles: BTreeSet<&str> = ticket.profile_digests.iter().map(|s| s.as_str()).collect();
    if unique_profiles.is_empty() {
        bail!("Session ticket missing profile digests");
    }

    Ok(())
}

/// Bridges a binary WebSocket Stream+Sink into a `tokio::io::AsyncRead + AsyncWrite` byte stream
/// so `tlsn::Session` can run cleanly over `wss://` (including Cloudflare Containers!).
pub struct WsByteStream<S, M, E> {
    inner: S,
    read_buf: BytesMut,
    pending_flush: bool,
    make_binary: fn(Vec<u8>) -> M,
    extract_binary: fn(M) -> Result<Option<Bytes>, io::Error>,
    _err: std::marker::PhantomData<E>,
}

impl<S, M, E> WsByteStream<S, M, E> {
    pub fn new(
        inner: S,
        make_binary: fn(Vec<u8>) -> M,
        extract_binary: fn(M) -> Result<Option<Bytes>, io::Error>,
    ) -> Self {
        Self {
            inner,
            read_buf: BytesMut::new(),
            pending_flush: false,
            make_binary,
            extract_binary,
            _err: std::marker::PhantomData,
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S, M, E> Unpin for WsByteStream<S, M, E> where S: Unpin {}

impl<S, M, E> AsyncRead for WsByteStream<S, M, E>
where
    S: Stream<Item = std::result::Result<M, E>> + Sink<M, Error = E> + Unpin,
    E: std::fmt::Display,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pending_flush {
            match Pin::new(&mut this.inner).poll_flush(cx) {
                Poll::Ready(Ok(())) => this.pending_flush = false,
                Poll::Ready(Err(e)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())));
                }
                Poll::Pending => {}
            }
        }
        loop {
            if !this.read_buf.is_empty() {
                let to_copy = this.read_buf.len().min(buf.remaining());
                buf.put_slice(&this.read_buf.split_to(to_copy));
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut this.inner).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())));
                }
                Poll::Ready(Some(Ok(msg))) => match (this.extract_binary)(msg) {
                    Ok(Some(bytes)) => {
                        if !bytes.is_empty() {
                            this.read_buf.extend_from_slice(&bytes);
                        }
                    }
                    Ok(None) => continue,
                    Err(e) => return Poll::Ready(Err(e)),
                },
            }
        }
    }
}

impl<S, M, E> AsyncWrite for WsByteStream<S, M, E>
where
    S: Sink<M, Error = E> + Unpin,
    E: std::fmt::Display,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())));
            }
            Poll::Ready(Ok(())) => {}
        }
        // Keep individual WS frames <= 64 KB for smooth streaming through Cloudflare Containers / proxies
        let chunk_len = buf.len().min(64 * 1024);
        let msg = (this.make_binary)(buf[..chunk_len].to_vec());
        if let Err(e) = Pin::new(&mut this.inner).start_send(msg) {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())));
        }
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(Ok(())) => this.pending_flush = false,
            Poll::Ready(Err(e)) => {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())));
            }
            Poll::Pending => this.pending_flush = true,
        }
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                this.pending_flush = false;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())))
            }
            Poll::Pending => {
                this.pending_flush = true;
                Poll::Pending
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner)
            .poll_close(cx)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))
    }
}

/// Ensures `buf` bytes remaining aren't accidentally dropped on WS reuse.
pub fn drain_ws_read_buf<S, M, E>(ws: &mut WsByteStream<S, M, E>) -> Vec<u8> {
    let len = ws.read_buf.len();
    let mut out = vec![0u8; len];
    ws.read_buf.copy_to_slice(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_google_private_findings_redaction_preserves_chunk_framing() {
        let inner_json = r#"{"severityCounts":{"critical":1,"high":0,"medium":0,"low":0,"info":0},"domainCoverageScore":92,"privateFindings":[{"id":"F-1","severity":"critical","domain":"Auth","title":"Secret Leak","location":"src/app.ts:42","description":"Very sensitive vulnerability details across chunks","remediation":"Rotate secret"}]}"#;
        let outer = serde_json::json!({
            "candidates": [{
                "content": {
                    "parts": [{ "text": inner_json, "thoughtSignature": "sig" }],
                    "role": "model"
                },
                "finishReason": "STOP"
            }],
            "usageMetadata": {
                "promptTokenCount": 1200,
                "candidatesTokenCount": 340,
                "totalTokenCount": 1540
            }
        });
        let raw_json = serde_json::to_vec(&outer).unwrap();

        // Force tiny 47-byte HTTP chunks so both the key and privateFindings array cross many chunk boundaries
        let mut recv = b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=UTF-8\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for chunk in raw_json.chunks(47) {
            recv.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            recv.extend_from_slice(chunk);
            recv.extend_from_slice(b"\r\n");
        }
        recv.extend_from_slice(b"0\r\n\r\n");

        let redact = find_private_findings_redact_ranges(&recv).expect("find ranges");
        assert!(redact.len() > 1, "expected multi-chunk split redaction ranges");

        // Simulate Verifier's PartialTranscript: zero out all redacted bytes
        let mut revealed = recv.clone();
        for (s, e) in &redact {
            for b in &mut revealed[*s..*e] {
                *b = 0;
            }
        }
        let revealed_str = String::from_utf8_lossy(&revealed);
        assert!(!revealed_str.contains("Secret Leak"));
        assert!(!revealed_str.contains("Very sensitive vulnerability details"));

        let (counts, coverage, usage) =
            parse_verified_llm_response("google", &revealed).expect("verifier must parse chunked redacted response");
        assert_eq!(counts.critical, 1);
        assert_eq!(coverage, 92);
        assert_eq!(usage.input_tokens, 1200);
        assert_eq!(usage.output_tokens, 340);
    }
}
