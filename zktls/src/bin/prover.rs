use std::future::IntoFuture;

use anyhow::{Context as _, Result, anyhow, bail};
use bytes::Bytes;
use futures::io::{AsyncReadExt as _, AsyncWriteExt as _};
use http_body_util::{BodyExt as _, Full};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use sec23_zktls::{
    ProverInput, ProverOutputJson, SignedZkTlsReceipt, SnapshotCommitmentOpening, WsByteStream,
    complement_ranges, compute_blinded_blake3_commitment, find_private_findings_redact_ranges,
    find_secret_header_value_range, find_snapshot_byte_range,
};
use tlsn::{
    Session, SessionConfig,
    config::{
        prove::ProveConfig,
        prover::ProverConfig,
        tls::TlsClientConfig,
        tls_commit::proxy::ProxyTlsConfig,
    },
    connection::{DnsName, ServerName, TlsVersion},
    hash::HashAlgId,
    prover::ProverOutput,
    transcript::{Direction, TranscriptCommitConfig, TranscriptCommitmentKind, TranscriptSecret},
    webpki::{CertificateDer, RootCertStore},
};
use tokio::io::AsyncReadExt as _;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{
        Message as ClientWsMessage,
        client::IntoClientRequest as _,
        http::{HeaderValue, header::AUTHORIZATION},
    },
};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use url::Url;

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
            )
            .context("Failed to base64-decode custom root CA PEM")?;
            certs.push(CertificateDer(der));
            continue;
        }
        if in_block {
            current.push_str(trimmed);
        }
    }
    if certs.is_empty() {
        bail!("No PEM certificates found in custom_root_ca_pem");
    }
    Ok(certs)
}

pub async fn run_prover(input: ProverInput) -> Result<ProverOutputJson> {
    let ws_url = Url::parse(&input.verifier_ws_url).context("Invalid verifier_ws_url")?;
    let mut ws_req = ws_url
        .as_str()
        .into_client_request()
        .context("Failed to construct WebSocket upgrade request")?;
    ws_req.headers_mut().insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", input.session_ticket))
            .context("Invalid characters in zkTLS session ticket")?,
    );

    let (ws_stream, _resp) = connect_async(ws_req)
        .await
        .with_context(|| format!("Failed to connect WebSocket to zkTLS verifier at {}", input.verifier_ws_url))?;

    let ws_io = WsByteStream::new(
        ws_stream,
        |data| ClientWsMessage::Binary(Bytes::from(data)),
        |msg| match msg {
            ClientWsMessage::Binary(b) => Ok(Some(b)),
            ClientWsMessage::Close(_) => Ok(None),
            ClientWsMessage::Ping(_) | ClientWsMessage::Pong(_) => Ok(None),
            ClientWsMessage::Text(t) => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Unexpected text frame from verifier: {t}"),
            )),
            _ => Ok(None),
        },
    );

    let tls_version = match input.tls_version.as_deref() {
        Some("1.2") => TlsVersion::V1_2,
        _ => TlsVersion::V1_3,
    };

    // Allow generous mux memory for up to 1.5 MB repo prompts + responses
    let session_cfg = SessionConfig::builder()
        .max_mux_memory(128 * 1024 * 1024)
        .build()?;
    let session = Session::new_with_config(ws_io.compat(), session_cfg);
    let (driver, mut handle) = session.split();
    let driver_task = tokio::spawn(driver);

    let server_dns = DnsName::try_from(input.provider_host.as_str())
        .with_context(|| format!("Invalid provider_host DNS name: {}", input.provider_host))?;

    let prover = handle
        .new_prover(ProverConfig::builder().build()?)?
        .commit(
            ProxyTlsConfig::builder()
                .server_name(server_dns.clone())
                .tls_version(tls_version)
                .build()?,
        )
        .await
        .context("Proxy-TLS commitment handshake with verifier failed")?;

    let mut tls_builder = TlsClientConfig::builder().server_name(ServerName::Dns(server_dns));
    if let Some(ref pem) = input.custom_root_ca_pem {
        tls_builder = tls_builder.root_store(RootCertStore {
            roots: parse_pem_certs(pem)?,
        });
    } else {
        tls_builder = tls_builder.root_store(RootCertStore::mozilla());
    }

    let (tls_connection, prover) = prover.connect(tls_builder.build()?)?;
    let tls_connection = TokioIo::new(tls_connection.compat());

    let prover_task = tokio::spawn(prover.into_future());

    let (mut request_sender, connection) =
        hyper::client::conn::http1::handshake(tls_connection).await?;
    let http_conn_task = tokio::spawn(connection);

    let host_header = match input.provider_port {
        Some(p) if p != 443 => format!("{}:{p}", input.provider_host),
        _ => input.provider_host.clone(),
    };

    let mut req_builder = Request::builder()
        .method("POST")
        .uri(&input.provider_path)
        .header("Host", &host_header)
        .header("Content-Type", "application/json")
        .header("Accept-Encoding", "identity")
        .header("Connection", "close")
        .header(&input.api_key_header_name, &input.api_key_header_value);

    for (k, v) in &input.extra_headers {
        req_builder = req_builder.header(k.as_str(), v.as_str());
    }

    let req = req_builder.body(Full::new(Bytes::from(input.request_body.clone())))?;
    let response = request_sender.send_request(req).await?;
    let http_status = response.status().as_u16();
    let response_content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_string();

    let resp_bytes = response.into_body().collect().await?.to_bytes();
    let response_body = String::from_utf8(resp_bytes.to_vec())
        .context("LLM provider response body was not valid UTF-8")?;

    // Wait for HTTP connection + TLS prover task to finalize cleanly
    let _ = http_conn_task.await;
    let mut prover = prover_task.await??;

    if http_status != StatusCode::OK.as_u16() {
        let _ = prover.close().await;
        handle.close();
        let _ = driver_task.await;
        bail!(
            "Provider '{}' returned HTTP {http_status} during zkTLS session: {}",
            input.provider,
            response_body.chars().take(300).collect::<String>()
        );
    }

    let sent = prover.transcript().sent();
    let recv = prover.transcript().received();

    // 1. Locate exact secret ranges in sent transcript:
    //    - BYOK API key header value (redacted only)
    //    - Source snapshot bytes between <<<23SEC_SNAPSHOT_START>>> and <<<23SEC_SNAPSHOT_END>>> (redacted + SHA-256 hash-committed!)
    let api_key_range = find_secret_header_value_range(sent, &input.api_key_header_name)?;
    let snapshot_range = find_snapshot_byte_range(sent)?;
    let snapshot_bytes = sent[snapshot_range.0..snapshot_range.1].to_vec();

    // 2. Locate privateFindings ranges in received transcript (strictly redacted — zero vulnerability leakage!)
    let findings_redact_ranges = find_private_findings_redact_ranges(recv)?;
    let sent_len = sent.len();
    let recv_len = recv.len();

    // 3. Build BLAKE3 PlaintextHash commitment over the exact redacted snapshot bytes
    //    (TLSNotary's native fast hash — ~3-5x faster than SHA-256 in VOLE-IZK over large repos!)
    let mut commit_builder = TranscriptCommitConfig::builder(prover.transcript());
    commit_builder.commit_with_kind(
        snapshot_range.0..snapshot_range.1,
        Direction::Sent,
        TranscriptCommitmentKind::Hash {
            alg: HashAlgId::BLAKE3,
        },
    )?;
    let transcript_commit = commit_builder.build()?;

    // 4. Build ProveConfig: reveal server identity, non-secret sent ranges, non-finding recv ranges, and snapshot SHA-256 commitment
    let mut prove_builder = ProveConfig::builder(prover.transcript());
    prove_builder.server_identity();

    for range in complement_ranges(sent_len, &[api_key_range, snapshot_range]) {
        prove_builder.reveal_sent(&range)?;
    }
    for range in complement_ranges(recv_len, &findings_redact_ranges) {
        prove_builder.reveal_recv(&range)?;
    }
    prove_builder.transcript_commit(transcript_commit);

    let prove_config = prove_builder.build()?;
    let ProverOutput {
        transcript_commitments,
        transcript_secrets,
        ..
    } = prover.prove(&prove_config).await?;

    // Extract the TLSNotary PlaintextHash commitment and its 16-byte random Blinder
    let blinder_bytes = transcript_secrets
        .iter()
        .find_map(|s| match s {
            TranscriptSecret::Hash(h) if h.direction == Direction::Sent => {
                Some(h.blinder.as_bytes().to_vec())
            }
            _ => None,
        })
        .ok_or_else(|| anyhow!("Missing PlaintextHash blinder in ProverOutput"))?;

    let computed_commitment = compute_blinded_blake3_commitment(&snapshot_bytes, &blinder_bytes);

    // Cross-check against the commitment emitted by TLSNotary itself
    let tlsn_commitment = transcript_commitments
        .iter()
        .find_map(|c| match c {
            tlsn::transcript::TranscriptCommitment::Hash(h) if h.direction == Direction::Sent => {
                let raw: Vec<u8> = h.hash.value.into();
                let prefix = if h.hash.alg == HashAlgId::BLAKE3 {
                    "blake3"
                } else {
                    "sha256"
                };
                Some(format!("{prefix}:{}", hex::encode(raw)))
            }
            _ => None,
        })
        .ok_or_else(|| anyhow!("Missing PlaintextHash commitment in ProverOutput"))?;

    if computed_commitment != tlsn_commitment {
        bail!(
            "Internal commitment mismatch: computed {computed_commitment}, tlsn emitted {tlsn_commitment}"
        );
    }

    prover.close().await?;
    handle.close();
    let mut socket = driver_task.await??;

    // Read length-prefixed signed receipt JSON from verifier on the reclaimed WebSocket stream
    let mut len_buf = [0u8; 4];
    socket
        .read_exact(&mut len_buf)
        .await
        .context("Failed to read receipt length prefix from zkTLS verifier")?;
    let receipt_len = u32::from_be_bytes(len_buf) as usize;
    if receipt_len == 0 || receipt_len > 256 * 1024 {
        bail!("Invalid receipt payload length from verifier: {receipt_len}");
    }
    let mut receipt_buf = vec![0u8; receipt_len];
    socket
        .read_exact(&mut receipt_buf)
        .await
        .context("Failed to read signed receipt JSON from zkTLS verifier")?;
    let _ = socket.close().await;

    let receipt: SignedZkTlsReceipt =
        serde_json::from_slice(&receipt_buf).context("Verifier returned invalid receipt JSON")?;

    if receipt.payload.snapshot_commitment != computed_commitment {
        bail!(
            "Verifier receipt snapshotCommitment ({}) does not match prover commitment ({})",
            receipt.payload.snapshot_commitment,
            computed_commitment
        );
    }

    let opening = SnapshotCommitmentOpening {
        version: "23sec.snapshot-opening.v1".to_string(),
        alg: "blake3".to_string(),
        model_id: input.model_id,
        score_identifier: input.score_identifier,
        commit_sha: input.commit_sha,
        tree_sha: input.tree_sha,
        snapshot_commitment: computed_commitment,
        snapshot_byte_length: snapshot_bytes.len(),
        transcript_range: [snapshot_range.0, snapshot_range.1],
        blinder_hex: hex::encode(&blinder_bytes),
    };

    Ok(ProverOutputJson {
        receipt,
        opening,
        http_status,
        response_content_type,
        response_body,
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .init();

    let mut raw_stdin = String::new();
    tokio::io::stdin()
        .read_to_string(&mut raw_stdin)
        .await
        .context("Failed to read ProverInput JSON from stdin")?;

    let input: ProverInput =
        serde_json::from_str(&raw_stdin).context("Invalid ProverInput JSON on stdin")?;

    let output = run_prover(input).await?;
    println!("{}", serde_json::to_string(&output)?);
    Ok(())
}
