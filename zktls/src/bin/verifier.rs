use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result, anyhow, bail};
use axum::{
    Json, Router,
    body::Body,
    extract::{
        State,
        ws::{Message as ServerWsMessage, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, HeaderValue, Request, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use bytes::Bytes;
use clap::Parser;
use futures::io::AsyncWriteExt as _;
use sec23_zktls::{
    VERIFIER_RECEIPT_VERSION, WsByteStream, ZkTlsSessionTicketPayload, ZkTlsVerifierReceiptPayload,
    allowed_provider_host, now_unix_secs, parse_verified_llm_response, sign_receipt,
    verify_revealed_request, verify_ticket,
};
use tlsn::{
    Session, SessionConfig,
    config::verifier::VerifierConfig,
    connection::{ServerName, TlsVersion},
    hash::HashAlgId,
    transcript::{Direction, TranscriptCommitment},
    verifier::{VerifierCommitStart, VerifierOutput},
    webpki::{CertificateDer, RootCertStore},
};
use tokio::{net::TcpStream, sync::Semaphore, task::JoinHandle, time::timeout};
use tokio_util::compat::TokioAsyncReadCompatExt;
use tracing::{error, info, warn};

const DEFAULT_MAX_REPLAY_ENTRIES: usize = 65_536;
const DEFAULT_MAX_CONCURRENT_SESSIONS: usize = 32;
const DEFAULT_UPSTREAM_CONNECT_TIMEOUT_SECS: u64 = 15;
const DEFAULT_TLS_PROXY_TIMEOUT_SECS: u64 = 480;
const DEFAULT_SESSION_TIMEOUT_SECS: u64 = 600;
const MIN_REPLAY_TTL_SECS: u64 = 60;
const MAX_REPLAY_TTL_SECS: u64 = 3_600;

#[derive(Parser, Debug)]
#[command(name = "23sec-zktls-verifier", about = "23Security Proxy-Mode TLS 1.3 zkTLS Verifier")]
struct Args {
    #[arg(long, env = "PORT", default_value_t = 8788)]
    port: u16,

    #[arg(long, env = "BIND_ADDR", default_value = "0.0.0.0")]
    bind_addr: String,

    #[arg(long, env = "VERIFIER_SHARED_SECRET")]
    shared_secret: String,

    #[arg(long, env = "VERIFIER_KEY_ID", default_value = "23sec-zktls-v1")]
    key_id: String,

    #[arg(long, env = "VERIFIER_MAX_CONCURRENT_SESSIONS", default_value_t = DEFAULT_MAX_CONCURRENT_SESSIONS)]
    max_concurrent_sessions: usize,

    #[arg(long, env = "VERIFIER_MAX_REPLAY_ENTRIES", default_value_t = DEFAULT_MAX_REPLAY_ENTRIES)]
    max_replay_entries: usize,

    #[arg(long, env = "VERIFIER_UPSTREAM_CONNECT_TIMEOUT_SECS", default_value_t = DEFAULT_UPSTREAM_CONNECT_TIMEOUT_SECS)]
    upstream_connect_timeout_secs: u64,

    #[arg(long, env = "VERIFIER_TLS_PROXY_TIMEOUT_SECS", default_value_t = DEFAULT_TLS_PROXY_TIMEOUT_SECS)]
    tls_proxy_timeout_secs: u64,

    #[arg(long, env = "VERIFIER_SESSION_TIMEOUT_SECS", default_value_t = DEFAULT_SESSION_TIMEOUT_SECS)]
    session_timeout_secs: u64,

    /// Optional target host:port override STRICTLY for local integration tests (never set in production).
    #[arg(long, env = "TEST_UPSTREAM_OVERRIDE")]
    test_upstream_override: Option<String>,

    /// Optional PEM root CA file path STRICTLY for local integration tests.
    #[arg(long, env = "TEST_ROOT_CA_PEM_PATH")]
    test_root_ca_pem_path: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
enum ReplayInsertError {
    Replayed,
    CapacityExceeded,
    LockPoisoned,
}

struct ReplayCache {
    entries: Mutex<HashMap<String, Instant>>,
    max_entries: usize,
}

impl ReplayCache {
    fn new(max_entries: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            max_entries: max_entries.max(1),
        }
    }

    fn check_and_insert(
        &self,
        session_id: String,
        now: Instant,
        ttl: Duration,
    ) -> std::result::Result<(), ReplayInsertError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| ReplayInsertError::LockPoisoned)?;
        guard.retain(|_, expires_at| *expires_at > now);
        if guard.contains_key(&session_id) {
            return Err(ReplayInsertError::Replayed);
        }
        if guard.len() >= self.max_entries {
            return Err(ReplayInsertError::CapacityExceeded);
        }
        guard.insert(session_id, now + ttl);
        Ok(())
    }
}

struct AbortOnDrop<T>(Option<JoinHandle<T>>);

impl<T> AbortOnDrop<T> {
    fn new(handle: JoinHandle<T>) -> Self {
        Self(Some(handle))
    }

    fn take(mut self) -> JoinHandle<T> {
        self.0.take().expect("AbortOnDrop handle already taken")
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

struct AppState {
    shared_secret: String,
    key_id: String,
    replay_cache: ReplayCache,
    session_semaphore: Arc<Semaphore>,
    upstream_connect_timeout: Duration,
    tls_proxy_timeout: Duration,
    session_timeout: Duration,
    test_upstream_override: Option<String>,
    test_root_ca_der: Option<Vec<CertificateDer>>,
}

fn extract_bearer_ticket(headers: &HeaderMap) -> Option<&str> {
    let raw_auth = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let rest = raw_auth
        .strip_prefix("Bearer ")
        .or_else(|| raw_auth.strip_prefix("bearer "))?;
    let token = rest.trim();
    if token.is_empty() { None } else { Some(token) }
}

fn parse_pem_certs(pem_str: &str) -> Result<Vec<CertificateDer>> {
    let mut certs = Vec::new();
    let mut current = String::new();
    let mut in_block = false;
    for line in pem_str.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            in_block = true;
            current.clear();
            continue;
        }
        if trimmed == "-----END CERTIFICATE-----" {
            in_block = false;
            let der = base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                current.as_bytes(),
            )?;
            certs.push(CertificateDer(der));
            continue;
        }
        if in_block {
            current.push_str(trimmed);
        }
    }
    Ok(certs)
}

async fn security_headers_middleware(req: Request<Body>, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "ok",
        "service": "23sec-zktls-verifier",
        "protocol": "tlsn-proxy-tls13",
        "receiptVersion": VERIFIER_RECEIPT_VERSION
    }))
}

async fn ws_session_handler(
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let Some(raw_ticket) = extract_bearer_ticket(&headers) else {
        warn!("Rejected zkTLS session upgrade missing Authorization Bearer ticket");
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    };

    let now_secs = now_unix_secs();
    let ticket = match verify_ticket(raw_ticket, &state.shared_secret, now_secs) {
        Ok(t) => t,
        Err(err) => {
            warn!(error = %err, "Rejected invalid zkTLS session ticket");
            return (StatusCode::FORBIDDEN, "Forbidden").into_response();
        }
    };

    // Enforce pinned official LLM provider host unless running in explicit local test override mode
    if state.test_upstream_override.is_none() {
        match allowed_provider_host(&ticket.provider) {
            Some(expected) if expected.eq_ignore_ascii_case(&ticket.provider_host) => {}
            _ => {
                warn!(
                    provider = %ticket.provider,
                    host = %ticket.provider_host,
                    "Rejected unapproved LLM host"
                );
                return (StatusCode::FORBIDDEN, "Forbidden").into_response();
            }
        }
    }

    // Enforce concurrent WebSocket session cap before allocating TLSNotary mux buffers
    let permit = match state.session_semaphore.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            warn!(session_id = %ticket.session_id, "Rejected zkTLS session: concurrency limit reached");
            return (StatusCode::SERVICE_UNAVAILABLE, "Service temporarily unavailable").into_response();
        }
    };

    // Bounded TTL-evicting single-use session ticket anti-replay guard (graceful on lock poison)
    let ttl_secs = ticket
        .exp
        .saturating_sub(now_secs)
        .clamp(MIN_REPLAY_TTL_SECS, MAX_REPLAY_TTL_SECS);
    match state
        .replay_cache
        .check_and_insert(ticket.session_id.clone(), Instant::now(), Duration::from_secs(ttl_secs))
    {
        Ok(()) => {}
        Err(ReplayInsertError::Replayed) => {
            warn!(session_id = %ticket.session_id, "Rejected replayed zkTLS session ticket");
            return (StatusCode::CONFLICT, "Session ticket already consumed").into_response();
        }
        Err(ReplayInsertError::CapacityExceeded) => {
            error!(session_id = %ticket.session_id, "Rejected zkTLS session: replay cache at capacity");
            return (StatusCode::SERVICE_UNAVAILABLE, "Service temporarily unavailable").into_response();
        }
        Err(ReplayInsertError::LockPoisoned) => {
            error!("Rejected zkTLS session: replay cache lock poisoned");
            return (StatusCode::SERVICE_UNAVAILABLE, "Service temporarily unavailable").into_response();
        }
    }

    let session_timeout = state.session_timeout;
    let session_id = ticket.session_id.clone();
    ws.on_upgrade(move |socket| async move {
        let _permit = permit;
        match timeout(session_timeout, handle_verifier_session(socket, ticket, state)).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                error!(session_id = %session_id, error = %err, "zkTLS verifier session failed");
            }
            Err(_) => {
                error!(
                    session_id = %session_id,
                    timeout_secs = session_timeout.as_secs(),
                    "zkTLS verifier session timed out"
                );
            }
        }
    })
}

async fn handle_verifier_session(
    socket: WebSocket,
    ticket: ZkTlsSessionTicketPayload,
    state: Arc<AppState>,
) -> Result<()> {
    let ws_io = WsByteStream::new(
        socket,
        |data| ServerWsMessage::Binary(Bytes::from(data)),
        |msg| match msg {
            ServerWsMessage::Binary(b) => Ok(Some(b)),
            ServerWsMessage::Close(_) => Ok(None),
            ServerWsMessage::Ping(_) | ServerWsMessage::Pong(_) => Ok(None),
            ServerWsMessage::Text(t) => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Unexpected text frame from prover: {t}"),
            )),
        },
    );

    let session_cfg = SessionConfig::builder()
        .max_mux_memory(128 * 1024 * 1024)
        .build()?;
    let session = Session::new_with_config(ws_io.compat(), session_cfg);
    let (driver, mut handle) = session.split();
    let driver_guard = AbortOnDrop::new(tokio::spawn(driver));

    let verifier_config = if let Some(ref roots) = state.test_root_ca_der {
        VerifierConfig::builder()
            .root_store(RootCertStore {
                roots: roots.clone(),
            })
            .build()?
    } else {
        VerifierConfig::builder()
            .root_store(RootCertStore::mozilla())
            .build()?
    };

    let verifier = handle.new_verifier(verifier_config)?;

    let verifier = match verifier.commit().await? {
        VerifierCommitStart::Proxy(verifier) => {
            let requested_host = verifier.config().server_name().as_str().to_string();
            if !requested_host.eq_ignore_ascii_case(&ticket.provider_host) {
                let _ = verifier
                    .reject(Some("server_name does not match session ticket"))
                    .await;
                bail!(
                    "Prover requested host '{requested_host}', ticket pinned '{}'",
                    ticket.provider_host
                );
            }

            let upstream_addr = state
                .test_upstream_override
                .clone()
                .unwrap_or_else(|| format!("{}:443", ticket.provider_host));

            let upstream_socket = timeout(
                state.upstream_connect_timeout,
                TcpStream::connect(&upstream_addr),
            )
            .await
            .map_err(|_| {
                anyhow!(
                    "Timed out connecting to pinned upstream {upstream_addr} after {}s",
                    state.upstream_connect_timeout.as_secs()
                )
            })?
            .with_context(|| format!("Failed to connect to pinned upstream {upstream_addr}"))?;
            upstream_socket.set_nodelay(true)?;

            timeout(
                state.tls_proxy_timeout,
                async {
                    verifier
                        .accept()
                        .await?
                        .run(upstream_socket.compat())
                        .await
                },
            )
            .await
            .map_err(|_| {
                anyhow!(
                    "Timed out during TLS proxy session with {upstream_addr} after {}s",
                    state.tls_proxy_timeout.as_secs()
                )
            })??
        }
        VerifierCommitStart::Mpc(verifier) => {
            let _ = verifier.reject(Some("Proxy-Mode TLS is required")).await;
            bail!("Rejected non-proxy MPC mode request");
        }
    };

    let verifier = verifier.verify().await?;
    if !verifier.request().server_identity() {
        let v = verifier.reject(Some("server identity must be revealed")).await?;
        v.close().await?;
        bail!("Prover did not reveal server identity");
    }

    let (
        VerifierOutput {
            server_name,
            transcript,
            transcript_commitments,
            ..
        },
        verifier,
    ) = verifier.accept().await?;

    let tls_version_str = match verifier.tls_version() {
        TlsVersion::V1_3 => "TLSv1.3".to_string(),
        TlsVersion::V1_2 => "TLSv1.2".to_string(),
    };

    verifier.close().await?;
    handle.close();
    let mut reclaimed_socket = driver_guard.take().await??;

    // 1. Verify server DNS name matches pinned LLM host
    let ServerName::Dns(verified_dns) =
        server_name.ok_or_else(|| anyhow!("Missing verified server_name"))?;
    if !verified_dns.as_str().eq_ignore_ascii_case(&ticket.provider_host) {
        bail!(
            "Verified TLS server name '{}' does not match ticket host '{}'",
            verified_dns.as_str(),
            ticket.provider_host
        );
    }

    // 2. Verify BLAKE3 or SHA-256 PlaintextHash commitment over a single contiguous sent range
    let (snapshot_range, snapshot_commitment) = transcript_commitments
        .iter()
        .find_map(|c| match c {
            TranscriptCommitment::Hash(h)
                if h.direction == Direction::Sent
                    && (h.hash.alg == HashAlgId::BLAKE3 || h.hash.alg == HashAlgId::SHA256) =>
            {
                let mut iter = h.idx.iter();
                let first = iter.next()?;
                if iter.next().is_some() {
                    return None; // Must be a single contiguous range!
                }
                let raw: Vec<u8> = h.hash.value.into();
                let prefix = if h.hash.alg == HashAlgId::BLAKE3 {
                    "blake3"
                } else {
                    "sha256"
                };
                Some(((first.start, first.end), format!("{prefix}:{}", hex::encode(raw))))
            }
            _ => None,
        })
        .ok_or_else(|| anyhow!("Missing contiguous BLAKE3/SHA-256 PlaintextHash commitment over sent snapshot"))?;

    let partial = transcript.ok_or_else(|| anyhow!("Missing revealed PartialTranscript"))?;
    let revealed_sent = partial
        .sent_unsafe(partial.len_sent())
        .map_err(|e| anyhow!("Invalid sent partial transcript: {e}"))?;
    let revealed_recv = partial
        .received_unsafe(partial.len_received())
        .map_err(|e| anyhow!("Invalid received partial transcript: {e}"))?;

    // 3. Verify revealed sent HTTP request (method/path/host, system prompt SHA-256, Git lock,
    //    zero redacted bytes outside snapshot markers, exact sentinel framing around snapshot_range)
    verify_revealed_request(&revealed_sent, &ticket, snapshot_range)?;

    // 4. Verify revealed HTTP 200 response + extract scores & provider-reported token usage
    let (severity_counts, domain_coverage_score, token_usage) =
        parse_verified_llm_response(&ticket.provider, &revealed_recv)?;

    let verified_at = iso8601_now();
    let receipt_payload = ZkTlsVerifierReceiptPayload {
        receipt_version: VERIFIER_RECEIPT_VERSION.to_string(),
        session_id: ticket.session_id.clone(),
        company_slug: ticket.company_slug.clone(),
        repository: ticket.repository.clone(),
        commit_sha: ticket.commit_sha.clone(),
        tree_sha: ticket.tree_sha.clone(),
        model_id: ticket.model_id.clone(),
        score_identifier: ticket.score_identifier.clone(),
        provider: ticket.provider.clone(),
        provider_host: verified_dns.as_str().to_string(),
        provider_path: ticket.provider_path.clone(),
        tls_version: tls_version_str,
        system_prompt_sha256: ticket.system_prompt_sha256.clone(),
        snapshot_commitment,
        snapshot_byte_length: snapshot_range.1 - snapshot_range.0,
        severity_counts,
        domain_coverage_score,
        token_usage,
        verified_at,
    };

    let signed_receipt = sign_receipt(receipt_payload, &state.shared_secret, &state.key_id)?;
    let receipt_bytes = serde_json::to_vec(&signed_receipt)?;

    // Write 4-byte big-endian length prefix + signed receipt JSON back to prover
    let len_prefix = (receipt_bytes.len() as u32).to_be_bytes();
    reclaimed_socket.write_all(&len_prefix).await?;
    reclaimed_socket.write_all(&receipt_bytes).await?;
    reclaimed_socket.flush().await?;
    reclaimed_socket.close().await?;

    info!(
        session_id = %ticket.session_id,
        company_slug = %ticket.company_slug,
        model_id = %ticket.model_id,
        snapshot_bytes = snapshot_range.1 - snapshot_range.0,
        "Verified zkTLS session and issued signed receipt"
    );

    Ok(())
}

fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/session", get(ws_session_handler))
        .route("/api/v1/zktls/session", get(ws_session_handler))
        .layer(middleware::from_fn(security_headers_middleware))
        .with_state(state)
}

fn iso8601_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // Format UTC timestamp cleanly without pulling extra chrono deps
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;
    let (y, mo, d) = civil_from_days(days);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

/// Howard Hinnant's civil-from-days algorithm (UTC Gregorian calendar).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = Args::parse();
    let test_root_ca_der = if let Some(ref path) = args.test_root_ca_pem_path {
        let pem = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read TEST_ROOT_CA_PEM_PATH: {path}"))?;
        Some(parse_pem_certs(&pem)?)
    } else {
        None
    };

    let max_concurrent = args.max_concurrent_sessions.max(1);
    let state = Arc::new(AppState {
        shared_secret: args.shared_secret,
        key_id: args.key_id,
        replay_cache: ReplayCache::new(args.max_replay_entries),
        session_semaphore: Arc::new(Semaphore::new(max_concurrent)),
        upstream_connect_timeout: Duration::from_secs(args.upstream_connect_timeout_secs.max(1)),
        tls_proxy_timeout: Duration::from_secs(args.tls_proxy_timeout_secs.max(5)),
        session_timeout: Duration::from_secs(args.session_timeout_secs.max(5)),
        test_upstream_override: args.test_upstream_override,
        test_root_ca_der,
    });

    let app = build_router(state);

    let addr: SocketAddr = format!("{}:{}", args.bind_addr, args.port).parse()?;
    info!(
        %addr,
        max_concurrent_sessions = max_concurrent,
        max_replay_entries = args.max_replay_entries.max(1),
        "Starting 23Security Proxy-Mode TLS 1.3 zkTLS Verifier"
    );

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt as _;
    use sec23_zktls::sign_ticket;
    use tokio::io::AsyncWriteExt as _;

    #[test]
    fn replay_cache_evicts_expired_and_bounds_capacity() {
        let cache = ReplayCache::new(2);
        let t0 = Instant::now();
        assert_eq!(cache.check_and_insert("s1".into(), t0, Duration::from_secs(60)), Ok(()));
        assert_eq!(
            cache.check_and_insert("s1".into(), t0, Duration::from_secs(60)),
            Err(ReplayInsertError::Replayed)
        );
        assert_eq!(cache.check_and_insert("s2".into(), t0, Duration::from_secs(60)), Ok(()));
        assert_eq!(
            cache.check_and_insert("s3".into(), t0, Duration::from_secs(60)),
            Err(ReplayInsertError::CapacityExceeded)
        );

        let t1 = t0 + Duration::from_secs(61);
        assert_eq!(cache.check_and_insert("s3".into(), t1, Duration::from_secs(60)), Ok(()));
    }

    #[test]
    fn extract_bearer_ticket_requires_authorization_header() {
        let mut headers = HeaderMap::new();
        assert_eq!(extract_bearer_ticket(&headers), None);
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic abc"));
        assert_eq!(extract_bearer_ticket(&headers), None);
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer my.ticket"));
        assert_eq!(extract_bearer_ticket(&headers), Some("my.ticket"));
    }

    #[tokio::test]
    async fn verifier_sets_security_headers_rejects_query_ticket_and_returns_generic_403() {
        let secret = "test_secret_at_least_32_bytes_long!!";
        let state = Arc::new(AppState {
            shared_secret: secret.to_string(),
            key_id: "23sec-zktls-test".to_string(),
            replay_cache: ReplayCache::new(16),
            session_semaphore: Arc::new(Semaphore::new(4)),
            upstream_connect_timeout: Duration::from_secs(5),
            tls_proxy_timeout: Duration::from_secs(30),
            session_timeout: Duration::from_secs(60),
            test_upstream_override: None,
            test_root_ca_der: None,
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(state)).await;
        });

        // 1. Check /health security headers
        let stream = TcpStream::connect(addr).await.unwrap();
        let io = hyper_util::rt::TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
        tokio::spawn(conn);
        let req = hyper::Request::builder()
            .method("GET")
            .uri("/health")
            .header("Host", "127.0.0.1")
            .body(http_body_util::Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let _ = resp.into_body().collect().await;

        // 2. Valid ticket passed ONLY in query string must be rejected with generic 403
        let valid_ticket = sign_ticket(
            &ZkTlsSessionTicketPayload {
                session_id: "ses_query_rejected".into(),
                company_slug: "acme".into(),
                repository: "acme/app".into(),
                commit_sha: "a".repeat(40),
                tree_sha: "b".repeat(40),
                model_id: "gemini-neon-1-xhard".into(),
                score_identifier: "23Sec-V1.0-Gemini".into(),
                provider: "google".into(),
                provider_host: "generativelanguage.googleapis.com".into(),
                provider_path: "/v1beta/models/gemini-4-neon:generateContent".into(),
                profile_digests: vec!["sha256:1111".into()],
                system_prompt_sha256: format!("sha256:{}", "c".repeat(64)),
                exp: now_unix_secs() + 300,
            },
            secret,
        )
        .unwrap();

        let mut raw_stream = TcpStream::connect(addr).await.unwrap();
        let ws_query_only = format!(
            "GET /api/v1/zktls/session?ticket={valid_ticket} HTTP/1.1\r\n\
             Host: 127.0.0.1\r\n\
             Connection: Upgrade\r\n\
             Upgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             \r\n"
        );
        raw_stream.write_all(ws_query_only.as_bytes()).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = tokio::io::AsyncReadExt::read(&mut raw_stream, &mut buf).await.unwrap();
        let raw_resp = String::from_utf8_lossy(&buf[..n]);
        assert!(raw_resp.starts_with("HTTP/1.1 403 Forbidden"), "got: {raw_resp}");
        assert!(raw_resp.to_ascii_lowercase().contains("x-content-type-options: nosniff"));
        assert!(raw_resp.to_ascii_lowercase().contains("cache-control: no-store"));

        // 3. Malformed Bearer ticket returns generic 403 with zero internal verification detail
        let mut raw_stream2 = TcpStream::connect(addr).await.unwrap();
        let ws_bad_bearer = concat!(
            "GET /api/v1/zktls/session HTTP/1.1\r\n",
            "Host: 127.0.0.1\r\n",
            "Connection: Upgrade\r\n",
            "Upgrade: websocket\r\n",
            "Sec-WebSocket-Version: 13\r\n",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
            "Authorization: Bearer malformed.ticket\r\n",
            "\r\n"
        );
        raw_stream2.write_all(ws_bad_bearer.as_bytes()).await.unwrap();
        let n2 = tokio::io::AsyncReadExt::read(&mut raw_stream2, &mut buf).await.unwrap();
        let raw_resp2 = String::from_utf8_lossy(&buf[..n2]);
        assert!(raw_resp2.starts_with("HTTP/1.1 403 Forbidden"), "got: {raw_resp2}");
        assert!(!raw_resp2.contains("Invalid ticket signature"));
        assert!(!raw_resp2.contains("base64url"));

        server.abort();
    }
}
