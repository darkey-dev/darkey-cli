//! End to end: the real darkey-api router over TLS 1.3 in-process, the `darkey` binary against it.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum_server::tls_rustls::RustlsConfig;
use darkey_api::{AppState, open_db, router, tls};
use darkey_cli::client::DarkeyClient;
use darkey_cli::proxy::{self, Proxy, RouteConfig, RouteTable, SecretSource};
use darkey_core::KdfParams;
use reqwest::Method;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use zeroize::Zeroizing;

const OPENAI: &str = "sk-proj-e2e-0123456789ABCDEFGHIJ";
const OTHER: &str = "other-secret-value-42";

struct Env {
    url: String,
    fingerprint: String,
    project: String,
    agent_token: String,
    config: PathBuf,
    _dir: tempfile::TempDir,
}

async fn start() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let tls = tls::load_or_generate(
        &dir.path().join("cert.pem"),
        &dir.path().join("key.pem"),
        true,
    )
    .unwrap();
    let db = open_db(&dir.path().join("darkey.db")).await.unwrap();
    let app = router(AppState::new(db, KdfParams::INSECURE_FOR_TESTS));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = axum_server::from_tcp_rustls(listener, RustlsConfig::from_config(tls.config))
        .unwrap()
        .serve(app.into_make_service());
    tokio::spawn(async move {
        let _ = server.await;
    });
    let url = format!("https://127.0.0.1:{}", addr.port());

    let c = DarkeyClient::new(&url, Some(&tls.fingerprint)).unwrap();
    let init = c
        .call(
            Method::POST,
            "/v1/vault/init",
            None,
            Some(json!({ "password": "correct horse battery" })),
        )
        .await
        .unwrap();
    let owner = init["token"].as_str().unwrap().to_owned();
    let p = c
        .call(
            Method::POST,
            "/v1/projects",
            Some(&owner),
            Some(json!({ "name": "e2e" })),
        )
        .await
        .unwrap();
    let project = p["id"].as_str().unwrap().to_owned();
    for (name, value) in [("OPENAI_API_KEY", OPENAI), ("OTHER", OTHER)] {
        c.call(
            Method::PUT,
            &format!("/v1/projects/{project}/secrets/{name}"),
            Some(&owner),
            Some(json!({ "value": value })),
        )
        .await
        .unwrap();
    }
    let agent = c
        .call(
            Method::POST,
            "/v1/agents",
            Some(&owner),
            Some(json!({ "name": "ci", "projects": [project] })),
        )
        .await
        .unwrap();
    let config = dir.path().join("cfg").join("config.toml");
    Env {
        url,
        fingerprint: tls.fingerprint,
        project,
        agent_token: agent["token"].as_str().unwrap().to_owned(),
        config,
        _dir: dir,
    }
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

async fn darkey(config: &Path, args: &[&str], stdin: Option<&str>) -> Out {
    let mut child = Command::new(env!("CARGO_BIN_EXE_darkey"))
        .args(args)
        .env("DARKEY_CONFIG", config)
        .env_remove("DARKEY_TOKEN")
        .env_remove("DARKEY_SERVER")
        .env_remove("DARKEY_FINGERPRINT")
        .env_remove("DARKEY_PROJECT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    if let Some(s) = stdin {
        input.write_all(s.as_bytes()).await.unwrap();
    }
    drop(input);
    let out = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output())
        .await
        .expect("darkey timed out")
        .unwrap();
    Out {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

async fn login(env: &Env) {
    let out = darkey(
        &env.config,
        &[
            "login",
            "--server",
            &env.url,
            "--fingerprint",
            &env.fingerprint,
            "--project",
            &env.project,
            "--token-stdin",
        ],
        Some(&format!("{}\n", env.agent_token)),
    )
    .await;
    assert_eq!(out.code, 0, "login failed: {}", out.stderr);
}

fn assert_no_secret(s: &str) {
    for v in [OPENAI, OTHER] {
        assert!(!s.contains(v), "secret leaked in: {s}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn login_run_masks_output_and_propagates_exit_code() {
    let env = start().await;
    login(&env).await;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&env.config).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let status = darkey(&env.config, &["status"], None).await;
    assert_eq!(status.code, 0, "{}", status.stderr);
    assert!(status.stdout.contains("pinned sha256"), "{}", status.stdout);
    assert!(status.stdout.contains("unlocked"), "{}", status.stdout);
    assert!(!status.stdout.contains(&env.agent_token));

    let script = r#"
        echo "key=$OPENAI_API_KEY"
        printf %s "$OPENAI_API_KEY" | base64
        printf 'Authorization: Basic %s\n' "$(printf 'user:%s' "$OTHER" | base64)"
        printf 'x' ; printf '%s' "$OPENAI_API_KEY" | cut -c1-10 | tr -d '\n'; printf '%s\n' "$OPENAI_API_KEY" | cut -c11-
        echo "err:$OTHER" >&2
        [ -z "$DARKEY_CONFIG" ] && echo "no-darkey-env"
        exit 7
    "#;
    let out = darkey(&env.config, &["run", "--", "sh", "-c", script], None).await;
    assert_eq!(out.code, 7, "stderr: {}", out.stderr);
    assert_no_secret(&out.stdout);
    assert_no_secret(&out.stderr);
    assert!(
        out.stdout.contains("key=[darkey:OPENAI_API_KEY]"),
        "{}",
        out.stdout
    );
    assert_eq!(
        out.stdout.matches("[darkey:OPENAI_API_KEY]").count(),
        3,
        "{}",
        out.stdout
    );
    assert!(out.stdout.contains("Basic "), "{}", out.stdout);
    assert!(out.stdout.contains("[darkey:OTHER]"), "{}", out.stdout);
    assert!(out.stdout.contains("no-darkey-env"), "{}", out.stdout);
    assert_eq!(out.stderr, "err:[darkey:OTHER]\n");

    let only = darkey(
        &env.config,
        &[
            "run",
            "--only",
            "OTHER",
            "--",
            "sh",
            "-c",
            "echo \"[${OPENAI_API_KEY:-absent}]\"",
        ],
        None,
    )
    .await;
    assert_eq!(only.code, 0, "{}", only.stderr);
    assert_eq!(only.stdout, "[absent]\n");

    let missing = darkey(&env.config, &["run", "--only", "NOPE", "--", "true"], None).await;
    assert_eq!(missing.code, 1);
    assert!(missing.stderr.contains("NOPE"), "{}", missing.stderr);

    #[cfg(unix)]
    {
        let killed = darkey(
            &env.config,
            &["run", "--", "sh", "-c", "kill -TERM $$"],
            None,
        )
        .await;
        assert_eq!(killed.code, 128 + 15);
    }

    let not_found = darkey(&env.config, &["run", "--", "darkey-no-such-command"], None).await;
    assert_eq!(not_found.code, 127);
}

#[tokio::test(flavor = "multi_thread")]
async fn pinning_rejects_other_certificates() {
    let env = start().await;
    let wrong = "00".repeat(32);
    let out = darkey(
        &env.config,
        &[
            "login",
            "--server",
            &env.url,
            "--fingerprint",
            &wrong,
            "--token-stdin",
        ],
        Some(&env.agent_token),
    )
    .await;
    assert_eq!(out.code, 1);
    assert!(
        out.stderr.contains("fingerprint mismatch"),
        "{}",
        out.stderr
    );
    assert!(!env.config.exists());

    let out = darkey(
        &env.config,
        &["login", "--server", &env.url, "--token-stdin"],
        Some(&env.agent_token),
    )
    .await;
    assert_eq!(
        out.code, 1,
        "a self-signed certificate must not pass CA validation"
    );
    assert!(out.stderr.contains("--fingerprint"), "{}", out.stderr);

    let bad_token = darkey(
        &env.config,
        &[
            "login",
            "--server",
            &env.url,
            "--fingerprint",
            &env.fingerprint,
            "--token-stdin",
        ],
        Some("dk_agent_forged"),
    )
    .await;
    assert_eq!(bad_token.code, 0);
    let run = darkey(
        &env.config,
        &["run", "--project", &env.project, "--", "true"],
        None,
    )
    .await;
    assert_eq!(run.code, 1);
    assert!(run.stderr.contains("401"), "{}", run.stderr);
}

/// Upstream that records the headers it receives and echoes them back.
async fn echo_upstream() -> (SocketAddr, Arc<Mutex<Vec<BTreeMap<String, String>>>>) {
    let seen: Arc<Mutex<Vec<BTreeMap<String, String>>>> = Arc::default();
    let s = seen.clone();
    let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
        let s = s.clone();
        async move {
            let headers: BTreeMap<String, String> = req
                .headers()
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_owned()))
                .collect();
            s.lock().unwrap().push(headers.clone());
            let body = format!(
                "path={} auth={}",
                req.uri(),
                headers.get("authorization").cloned().unwrap_or_default()
            );
            ([("x-echo", body.clone())], body)
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (addr, seen)
}

#[tokio::test(flavor = "multi_thread")]
async fn proxy_injects_key_for_allowlisted_host_and_masks_response() {
    let env = start().await;
    let (upstream, seen) = echo_upstream().await;
    let table = RouteTable::new(
        Some(&[][..]),
        &[RouteConfig {
            prefix: "/echo".into(),
            upstream: format!("http://127.0.0.1:{}", upstream.port()),
            headers: BTreeMap::from([("Authorization".into(), "Bearer {{OPENAI_API_KEY}}".into())]),
        }],
    )
    .unwrap();
    let source = SecretSource::Remote {
        client: DarkeyClient::new(&env.url, Some(&env.fingerprint)).unwrap(),
        token: Zeroizing::new(env.agent_token.clone()),
        project: env.project.clone(),
    };
    let p = Arc::new(Proxy::new(table, source).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, proxy::router(p)).await.unwrap() });

    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let res = http
        .get(format!("http://{addr}/echo/v1/models?limit=2"))
        .header("Authorization", "Bearer agent-supplied")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let echoed = res.headers()["x-echo"].to_str().unwrap().to_owned();
    let body = res.text().await.unwrap();
    assert_eq!(
        body,
        "path=/v1/models?limit=2 auth=Bearer [darkey:OPENAI_API_KEY]"
    );
    assert_eq!(echoed, body);
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0]["authorization"], format!("Bearer {OPENAI}"));
    }

    let res = http
        .get(format!("http://{addr}/elsewhere/x"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 404);
    let res = http
        .get(format!("http://{addr}/echo/x"))
        .header("Host", "attacker.example:7777")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 403);
    assert_eq!(
        seen.lock().unwrap().len(),
        1,
        "refused requests must not be forwarded"
    );
}

async fn mcp_call(
    lines: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    stdin: &mut tokio::process::ChildStdin,
    id: u64,
    method: &str,
    params: Value,
) -> Value {
    let msg = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
    stdin
        .write_all(format!("{msg}\n").as_bytes())
        .await
        .unwrap();
    loop {
        let line = tokio::time::timeout(Duration::from_secs(30), lines.next_line())
            .await
            .expect("mcp timed out")
            .unwrap()
            .expect("mcp closed stdout");
        assert_no_secret(&line);
        let v: Value = serde_json::from_str(&line).unwrap();
        if v["id"] == json!(id) {
            return v;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_tools_never_return_values() {
    let env = start().await;
    login(&env).await;
    let mut child = Command::new(env!("CARGO_BIN_EXE_darkey"))
        .arg("mcp")
        .env("DARKEY_CONFIG", &env.config)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();

    let init = mcp_call(
        &mut lines,
        &mut stdin,
        1,
        "initialize",
        json!({
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "e2e", "version": "0" }
        }),
    )
    .await;
    assert_eq!(init["result"]["serverInfo"]["name"], "darkey", "{init}");
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await
        .unwrap();

    let tools = mcp_call(&mut lines, &mut stdin, 2, "tools/list", json!({})).await;
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    for t in [
        "list_secrets",
        "run_with_secrets",
        "http_request_with_secret",
    ] {
        assert!(names.contains(&t), "{names:?}");
    }

    let list = mcp_call(
        &mut lines,
        &mut stdin,
        3,
        "tools/call",
        json!({ "name": "list_secrets", "arguments": {} }),
    )
    .await;
    let text = list["result"]["content"][0]["text"].as_str().unwrap();
    let v: Value = serde_json::from_str(text).unwrap();
    assert_eq!(v["secrets"], json!(["OPENAI_API_KEY", "OTHER"]));

    let run = mcp_call(
        &mut lines,
        &mut stdin,
        4,
        "tools/call",
        json!({ "name": "run_with_secrets", "arguments": {
            "command": "env | grep -E 'OPENAI|OTHER' | sort; printf %s \"$OTHER\" | base64; exit 3"
        } }),
    )
    .await;
    let text = run["result"]["content"][0]["text"].as_str().unwrap();
    let v: Value = serde_json::from_str(text).unwrap();
    assert_eq!(v["exit_code"], 3);
    assert_eq!(
        v["stdout"],
        "OPENAI_API_KEY=[darkey:OPENAI_API_KEY]\nOTHER=[darkey:OTHER]\n[darkey:OTHER]\n"
    );

    let http = mcp_call(
        &mut lines,
        &mut stdin,
        5,
        "tools/call",
        json!({ "name": "http_request_with_secret", "arguments": { "path": "/nowhere/x" } }),
    )
    .await;
    assert_eq!(http["result"]["isError"], true, "{http}");
}
