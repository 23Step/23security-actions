use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result, anyhow, bail};
use axum::{
    Json, Router,
    extract::{
        Query, State,
        ws::{Message as ServerWsMessage, WebSocket, WebSocketUpgrade},
    },
    http::StatusCode,
    response::IntoResponse,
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
use serde::Deserialize;
use tlsn::{
    Session, SessionConfig,
    config::verifier::VerifierConfig,
    connection::{ServerName, TlsVersion},
    hash::HashAlgId,
    transcript::{Direction, TranscriptCommitment},
    verifier::{VerifierCommitStart, VerifierOutput},
    webpki::{CertificateDer, RootCertStore},
};
use tokio::net::TcpStream;
use tokio_util::compat::TokioAsyncReadCompatExt;
use tracing::{error, info, warn};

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

    /// Optional target host:port override STRICTLY for local integration tests (never set in production).
    #[arg(long, env = "TEST_UPSTREAM_OVERRIDE")]
    test_upstream_override: Option<String>,

    /// Optional PEM root CA file path STRICTLY for local integration tests.
    #[arg(long, env = "TEST_ROOT_CA_PEM_PATH")]
    test_root_ca_pem_path: Option<String>,
}

struct AppState {
    shared_secret: String,
    key_id: String,
    used_sessions: Mutex<HashSet<String>>,
    test_upstream_override: Option<String>,
    test_root_ca_der: Option<Vec<CertificateDer>>,
}

#[derive(Deserialize)]
struct SessionQuery {
    ticket: String,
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
    Query(query): Query<SessionQuery>,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let ticket = match verify_ticket(&query.ticket, &state.shared_secret, now_unix_secs()) {
        Ok(t) => t,
        Err(err) => {
            warn!(error = %err, "Rejected invalid zkTLS session ticket");
            return (StatusCode::FORBIDDEN, format!("Invalid session ticket: {err}")).into_response();
        }
    };

    // Enforce pinned official LLM provider host unless running in explicit local test override mode
    if state.test_upstream_override.is_none() {
        match allowed_provider_host(&ticket.provider) {
            Some(expected) if expected.eq_ignore_ascii_case(&ticket.provider_host) => {}
            _ => {
                warn!(provider = %ticket.provider, host = %ticket.provider_host, "Rejected unapproved LLM host");
                return (StatusCode::FORBIDDEN, "Unapproved LLM provider host").into_response();
            }
        }
    }

    // Single-use session ticket anti-replay / anti-grinding guard
    {
        let mut used = state.used_sessions.lock().unwrap();
        if !used.insert(ticket.session_id.clone()) {
            warn!(session_id = %ticket.session_id, "Rejected replayed zkTLS session ticket");
            return (StatusCode::CONFLICT, "Session ticket already consumed").into_response();
        }
    }

    ws.on_upgrade(move |socket| async move {
        if let Err(err) = handle_verifier_session(socket, ticket, state).await {
            error!(error = %err, "zkTLS verifier session failed");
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
    let driver_task = tokio::spawn(driver);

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

            let upstream_socket = TcpStream::connect(&upstream_addr)
                .await
                .with_context(|| format!("Failed to connect to pinned upstream {upstream_addr}"))?;
            upstream_socket.set_nodelay(true)?;

            verifier.accept().await?.run(upstream_socket.compat()).await?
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
    let mut reclaimed_socket = driver_task.await??;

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

    let state = Arc::new(AppState {
        shared_secret: args.shared_secret,
        key_id: args.key_id,
        used_sessions: Mutex::new(HashSet::new()),
        test_upstream_override: args.test_upstream_override,
        test_root_ca_der,
    });

    let app = Router::new()
        .route("/health", get(health))
        .route("/session", get(ws_session_handler))
        .route("/api/v1/zktls/session", get(ws_session_handler))
        .with_state(state);

    let addr: SocketAddr = format!("{}:{}", args.bind_addr, args.port).parse()?;
    info!(%addr, "Starting 23Security Proxy-Mode TLS 1.3 zkTLS Verifier");

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
