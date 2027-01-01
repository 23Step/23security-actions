use std::{sync::Arc, time::Instant};

use anyhow::Result;
use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer as RustlsCertDer, PrivateKeyDer as RustlsKeyDer};
use sec23_zktls::{
    ProverInput, SNAPSHOT_END_MARKER, SNAPSHOT_START_MARKER, SeverityCounts,
    ZkTlsSessionTicketPayload, compute_blinded_blake3_commitment, now_unix_secs, sha256_hex,
    sign_ticket, verify_receipt,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::TlsAcceptor;

/// Spawns a local TLS 1.3 HTTPS mock Anthropic SSE/JSON LLM server and returns
/// `(port, ca_cert_pem)`.
async fn start_mock_llm_tls_server(
    hostname: &str,
    response_http: Vec<u8>,
) -> Result<(u16, String)> {
    let cert = generate_simple_self_signed(vec![hostname.to_string()])?;
    let cert_pem = cert.cert.pem();
    let cert_der = RustlsCertDer::from(cert.cert.der().to_vec());
    let key_der = RustlsKeyDer::try_from(cert.key_pair.serialize_der())
        .map_err(|e| anyhow::anyhow!("key_der error: {e}"))?;

    let server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)?;
    let acceptor = TlsAcceptor::from(Arc::new(server_config));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();

    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let _ = stream.set_nodelay(true);
            if let Ok(mut tls_stream) = acceptor.accept(stream).await {
                // Drain HTTP/1.1 request headers + Content-Length body
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 16384];
                let mut expected_total: Option<usize> = None;
                loop {
                    let n = match tls_stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    req_buf.extend_from_slice(&tmp[..n]);
                    if expected_total.is_none() {
                        if let Some(hdr_end) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let hdrs = String::from_utf8_lossy(&req_buf[..hdr_end]);
                            let content_len = hdrs
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        v.trim().parse::<usize>().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            expected_total = Some(hdr_end + 4 + content_len);
                        }
                    }
                    if let Some(tot) = expected_total {
                        if req_buf.len() >= tot {
                            break;
                        }
                    }
                }
                let _ = tls_stream.write_all(&response_http).await;
                let _ = tls_stream.shutdown().await;
            }
        }
    });

    Ok((port, cert_pem))
}

#[tokio::test]
async fn e2e_proxy_tls13_zktls_with_sha256_snapshot_commitment_and_benchmark() -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let test_secret = "test_verifier_shared_secret_32_bytes_minimum!";
    let provider_host = "api.anthropic.com";
    let provider_path = "/v1/messages";
    let commit_sha = "a".repeat(40);
    let tree_sha = "b".repeat(40);
    let system_prompt = "[crest@1.0.0] Evaluate strictly from read-only repository snapshot.";
    let system_prompt_sha = format!("sha256:{}", sha256_hex(system_prompt.as_bytes()));

    // Fast CI E2E loop (16 KB & 128 KB); full 512 KB / 900 KB benchmark runs via `--ignored`
    for size_kb in [16usize, 128usize] {
        let secret_finding_text = "CONFIDENTIAL_EXPLOIT_SQLI_IN_PAYMENTS_LINE_42_NEVER_LEAK";
        let secret_api_key = "sk-ant-secret-byok-key-never-leak-999999";

        let model_json = serde_json::json!({
            "severityCounts": { "critical": 0, "high": 1, "medium": 2, "low": 1, "info": 0 },
            "domainCoverageScore": 94,
            "privateFindings": [{
                "id": "F-001",
                "severity": "high",
                "domain": "Injection",
                "title": secret_finding_text,
                "location": "src/payments.ts:42",
                "description": secret_finding_text,
                "remediation": "Use parameterized queries"
            }]
        })
        .to_string();

        let anthropic_body = serde_json::json!({
            "id": "msg_test_123",
            "type": "message",
            "role": "assistant",
            "model": "claude-haiku-5-5",
            "content": [{ "type": "text", "text": model_json }],
            "usage": { "input_tokens": size_kb * 250, "output_tokens": 420 }
        })
        .to_string();

        let http_response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            anthropic_body.len(),
            anthropic_body
        )
        .into_bytes();

        let (mock_port, ca_pem) = start_mock_llm_tls_server(provider_host, http_response).await?;

        // Write temp CA PEM for the verifier process
        let ca_path = std::env::temp_dir().join(format!("23sec-test-ca-{size_kb}-{mock_port}.pem"));
        std::fs::write(&ca_path, &ca_pem)?;

        // Spawn real `23sec-zktls-verifier` binary on an ephemeral port
        let v_probe = TcpListener::bind("127.0.0.1:0").await?;
        let verifier_port = v_probe.local_addr()?.port();
        drop(v_probe);

        let verifier_bin = env!("CARGO_BIN_EXE_23sec-zktls-verifier");
        let prover_bin = env!("CARGO_BIN_EXE_23sec-zktls-prover");

        let mut verifier_child = tokio::process::Command::new(verifier_bin)
            .env("PORT", verifier_port.to_string())
            .env("BIND_ADDR", "127.0.0.1")
            .env("VERIFIER_SHARED_SECRET", test_secret)
            .env("VERIFIER_KEY_ID", "23sec-zktls-test-v1")
            .env("TEST_UPSTREAM_OVERRIDE", format!("127.0.0.1:{mock_port}"))
            .env("TEST_ROOT_CA_PEM_PATH", &ca_path)
            .spawn()?;

        // Wait for verifier /health
        let mut ready = false;
        for _ in 0..40 {
            if tokio::net::TcpStream::connect(("127.0.0.1", verifier_port))
                .await
                .is_ok()
            {
                ready = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(ready, "Verifier failed to start on port {verifier_port}");

        // Build deterministic repository snapshot of `size_kb` KB
        let mut repo_code = String::with_capacity(size_kb * 1024);
        let chunk = "--- FILE: src/service.ts ---\nexport function verifySession(id: string) { return id.length > 0; }\n";
        while repo_code.len() < size_kb * 1024 {
            repo_code.push_str(chunk);
        }

        let user_prompt = format!(
            "Execute an independent security evaluation.\nGit Lock: commit={commit_sha} tree={tree_sha}\n{SNAPSHOT_START_MARKER}{repo_code}{SNAPSHOT_END_MARKER}\nReturn ONLY valid JSON."
        );

        let req_body = serde_json::json!({
            "model": "claude-haiku-5-5",
            "max_tokens": 4096,
            "system": system_prompt,
            "messages": [{ "role": "user", "content": user_prompt }]
        })
        .to_string();

        let ticket = sign_ticket(
            &ZkTlsSessionTicketPayload {
                session_id: format!("ses_bench_{size_kb}_{mock_port}"),
                company_slug: "acme-gitlab".to_string(),
                repository: "gitlab.com/acme/group/sub/app".to_string(),
                commit_sha: commit_sha.clone(),
                tree_sha: tree_sha.clone(),
                model_id: "opus-5.6-max".to_string(),
                score_identifier: "23Sec-V1.0-Opus".to_string(),
                provider: "anthropic".to_string(),
                provider_host: provider_host.to_string(),
                provider_path: provider_path.to_string(),
                profile_digests: vec!["sha256:1111".to_string()],
                system_prompt_sha256: system_prompt_sha.clone(),
                exp: now_unix_secs() + 600,
            },
            test_secret,
        )?;

        let prover_input = ProverInput {
            verifier_ws_url: format!("ws://127.0.0.1:{verifier_port}/api/v1/zktls/session"),
            session_ticket: ticket,
            provider: "anthropic".to_string(),
            provider_host: provider_host.to_string(),
            provider_port: Some(mock_port),
            provider_path: provider_path.to_string(),
            model_id: "opus-5.6-max".to_string(),
            score_identifier: "23Sec-V1.0-Opus".to_string(),
            api_key_header_name: "x-api-key".to_string(),
            api_key_header_value: secret_api_key.to_string(),
            extra_headers: vec![("anthropic-version".to_string(), "2026-10-21".to_string())],
            request_body: req_body.clone(),
            commit_sha: commit_sha.clone(),
            tree_sha: tree_sha.clone(),
            custom_root_ca_pem: Some(ca_pem),
            tls_version: Some("1.3".to_string()),
        };

        let t0 = Instant::now();
        let mut prover_child = tokio::process::Command::new(prover_bin)
            .env("RUST_LOG", std::env::var("RUST_LOG").unwrap_or_else(|_| "info,tlsn=debug".to_string()))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .spawn()?;

        {
            let mut stdin = prover_child.stdin.take().unwrap();
            stdin
                .write_all(serde_json::to_string(&prover_input)?.as_bytes())
                .await?;
            stdin.shutdown().await?;
        }

        let output = prover_child.wait_with_output().await?;
        let elapsed_ms = t0.elapsed().as_millis();

        let _ = verifier_child.kill().await;
        let _ = std::fs::remove_file(&ca_path);

        assert!(
            output.status.success(),
            "Prover failed for {size_kb} KB:\nstderr={}",
            String::from_utf8_lossy(&output.stderr)
        );

        let parsed: sec23_zktls::ProverOutputJson = serde_json::from_slice(&output.stdout)?;
        verify_receipt(&parsed.receipt, test_secret)?;

        assert_eq!(parsed.receipt.payload.tls_version, "TLSv1.3");
        assert_eq!(parsed.receipt.payload.provider_host, "api.anthropic.com");
        assert_eq!(
            parsed.receipt.payload.severity_counts,
            SeverityCounts {
                critical: 0,
                high: 1,
                medium: 2,
                low: 1,
                info: 0
            }
        );
        assert_eq!(parsed.receipt.payload.domain_coverage_score, 94);
        assert_eq!(parsed.receipt.payload.token_usage.input_tokens, (size_kb * 250) as u64);

        // Verify offline auditor opening matches the exact JSON-escaped snapshot bytes + 16-byte blinder!
        let json_escaped_snapshot = serde_json::to_string(&repo_code)?;
        let inner_escaped = &json_escaped_snapshot[1..json_escaped_snapshot.len() - 1];
        let blinder = hex::decode(&parsed.opening.blinder_hex)?;
        let recomputed = compute_blinded_blake3_commitment(inner_escaped.as_bytes(), &blinder);
        assert_eq!(
            recomputed, parsed.receipt.payload.snapshot_commitment,
            "Auditor offline BLAKE3(json_escaped_snapshot || blinder) MUST match TLSNotary PlaintextHash!"
        );

        // Confirm zero private finding leakage in the receipt JSON
        let receipt_json = serde_json::to_string(&parsed.receipt)?;
        assert!(!receipt_json.contains(secret_finding_text));
        assert!(!receipt_json.contains(secret_api_key));

        eprintln!(
            "[BENCHMARK] Proxy-TLS 1.3 + BLAKE3 PlaintextHash over {size_kb} KB snapshot ({} JSON bytes): {elapsed_ms} ms",
            parsed.receipt.payload.snapshot_byte_length
        );
    }

    Ok(())
}

#[tokio::test]
async fn e2e_proxy_tls13_zktls_anthropic_sse_streaming_redacts_thinking_and_findings() -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let test_secret = "test_verifier_shared_secret_32_bytes_minimum!";
    let provider_host = "api.anthropic.com";
    let provider_path = "/v1/messages";
    let commit_sha = "c".repeat(40);
    let tree_sha = "d".repeat(40);
    let system_prompt = "[soc2-type2@1.0.0] Evaluate strictly from read-only repository snapshot.";
    let system_prompt_sha = format!("sha256:{}", sha256_hex(system_prompt.as_bytes()));

    let secret_thinking = "CONFIDENTIAL_INTERNAL_REASONING_ABOUT_TENANT_BYPASS";
    let secret_finding = "CONFIDENTIAL_FINDING_ZERO_DAY_IN_BILLING_WEBHOOK";
    let secret_api_key = "sk-ant-secret-sse-key-888888";

    let eval_json = serde_json::json!({
        "severityCounts": { "critical": 0, "high": 0, "medium": 1, "low": 2, "info": 1 },
        "domainCoverageScore": 96,
        "privateFindings": [{
            "id": "SOC2-001",
            "severity": "medium",
            "domain": "CC6",
            "title": secret_finding,
            "location": "src/webhook.ts:88",
            "description": secret_finding,
            "remediation": "Verify HMAC signature in constant time"
        }]
    })
    .to_string();

    // Split SSE text across multiple realistic deltas right through privateFindings
    let split1 = eval_json.find("\"privateFindings\"").unwrap() + 19;
    let split2 = split1 + 25;
    let sse_body = format!(
        "event: message_start\ndata: {}\n\n\
         event: content_block_delta\ndata: {}\n\n\
         event: content_block_delta\ndata: {}\n\n\
         event: content_block_delta\ndata: {}\n\n\
         event: content_block_delta\ndata: {}\n\n\
         event: message_delta\ndata: {}\n\n\
         event: message_stop\ndata: {}\n\n",
        serde_json::json!({"type":"message_start","message":{"usage":{"input_tokens":52400,"output_tokens":12}}}),
        serde_json::json!({"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":secret_thinking}}),
        serde_json::json!({"type":"content_block_delta","delta":{"type":"text_delta","text":&eval_json[..split1]}}),
        serde_json::json!({"type":"content_block_delta","delta":{"type":"text_delta","text":&eval_json[split1..split2]}}),
        serde_json::json!({"type":"content_block_delta","delta":{"type":"text_delta","text":&eval_json[split2..]}}),
        serde_json::json!({"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1920}}),
        serde_json::json!({"type":"message_stop"}),
    );

    let http_response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        sse_body.len(),
        sse_body
    )
    .into_bytes();

    let (mock_port, ca_pem) = start_mock_llm_tls_server(provider_host, http_response).await?;
    let ca_path = std::env::temp_dir().join(format!("23sec-sse-ca-{mock_port}.pem"));
    std::fs::write(&ca_path, &ca_pem)?;

    let v_probe = TcpListener::bind("127.0.0.1:0").await?;
    let verifier_port = v_probe.local_addr()?.port();
    drop(v_probe);

    let verifier_bin = env!("CARGO_BIN_EXE_23sec-zktls-verifier");
    let prover_bin = env!("CARGO_BIN_EXE_23sec-zktls-prover");

    let mut verifier_child = tokio::process::Command::new(verifier_bin)
        .env("PORT", verifier_port.to_string())
        .env("BIND_ADDR", "127.0.0.1")
        .env("VERIFIER_SHARED_SECRET", test_secret)
        .env("VERIFIER_KEY_ID", "23sec-zktls-test-v1")
        .env("TEST_UPSTREAM_OVERRIDE", format!("127.0.0.1:{mock_port}"))
        .env("TEST_ROOT_CA_PEM_PATH", &ca_path)
        .spawn()?;

    for _ in 0..40 {
        if tokio::net::TcpStream::connect(("127.0.0.1", verifier_port)).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    let repo_code = "--- FILE: src/webhook.ts ---\nexport const verify = () => true;\n".repeat(64);
    let user_prompt = format!(
        "Audit repo.\nGit Lock: commit={commit_sha} tree={tree_sha}\n{SNAPSHOT_START_MARKER}{repo_code}{SNAPSHOT_END_MARKER}\nReturn JSON."
    );
    let req_body = serde_json::json!({
        "model": "claude-haiku-5-5",
        "max_tokens": 128000,
        "stream": true,
        "system": system_prompt,
        "messages": [{ "role": "user", "content": user_prompt }]
    })
    .to_string();

    let ticket = sign_ticket(
        &ZkTlsSessionTicketPayload {
            session_id: format!("ses_sse_{mock_port}"),
            company_slug: "acme-sse".to_string(),
            repository: "bitbucket.org/acme/payments".to_string(),
            commit_sha: commit_sha.clone(),
            tree_sha: tree_sha.clone(),
            model_id: "opus-5.6-max".to_string(),
            score_identifier: "23Sec-V1.0-Opus".to_string(),
            provider: "anthropic".to_string(),
            provider_host: provider_host.to_string(),
            provider_path: provider_path.to_string(),
            profile_digests: vec!["sha256:2222".to_string()],
            system_prompt_sha256: system_prompt_sha,
            exp: now_unix_secs() + 600,
        },
        test_secret,
    )?;

    let prover_input = ProverInput {
        verifier_ws_url: format!("ws://127.0.0.1:{verifier_port}/api/v1/zktls/session"),
        session_ticket: ticket,
        provider: "anthropic".to_string(),
        provider_host: provider_host.to_string(),
        provider_port: Some(mock_port),
        provider_path: provider_path.to_string(),
        model_id: "opus-5.6-max".to_string(),
        score_identifier: "23Sec-V1.0-Opus".to_string(),
        api_key_header_name: "x-api-key".to_string(),
        api_key_header_value: secret_api_key.to_string(),
        extra_headers: vec![("anthropic-version".to_string(), "2026-10-21".to_string())],
        request_body: req_body,
        commit_sha,
        tree_sha,
        custom_root_ca_pem: Some(ca_pem),
        tls_version: Some("1.3".to_string()),
    };

    let mut prover_child = tokio::process::Command::new(prover_bin)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    {
        let mut stdin = prover_child.stdin.take().unwrap();
        stdin.write_all(serde_json::to_string(&prover_input)?.as_bytes()).await?;
        stdin.shutdown().await?;
    }
    let output = prover_child.wait_with_output().await?;
    let _ = verifier_child.kill().await;
    let _ = std::fs::remove_file(&ca_path);

    assert!(
        output.status.success(),
        "SSE Prover failed:\nstderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    let parsed: sec23_zktls::ProverOutputJson = serde_json::from_slice(&output.stdout)?;
    verify_receipt(&parsed.receipt, test_secret)?;
    assert_eq!(parsed.receipt.payload.domain_coverage_score, 96);
    assert_eq!(parsed.receipt.payload.token_usage.input_tokens, 52400);
    assert_eq!(parsed.receipt.payload.token_usage.output_tokens, 1920);

    // Ensure full private findings are still returned locally to the customer runner
    assert!(parsed.response_body.contains(secret_finding));
    // And NEVER appear in the verifier-signed receipt
    let receipt_str = serde_json::to_string(&parsed.receipt)?;
    assert!(!receipt_str.contains(secret_finding));
    assert!(!receipt_str.contains(secret_thinking));
    assert!(!receipt_str.contains(secret_api_key));

    Ok(())
}
