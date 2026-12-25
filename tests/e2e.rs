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
    owner: String,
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
            Some(json!({ "name": "ci", "projects": [project], "permissions": ["keys.list"] })),
        )
        .await
        .unwrap();
    let config = dir.path().join("cfg").join("config.toml");
    Env {
        url,
        fingerprint: tls.fingerprint,
        project,
        agent_token: agent["token"].as_str().unwrap().to_owned(),
        owner,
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
        "list_keys",
        "request_access",
        "access_status",
        "whoami",
        "ssh_hosts",
        "ssh_exec",
        "ssh_result",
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
    assert_eq!(
        v["secrets"],
        json!([
            { "name": "OPENAI_API_KEY", "kind": "text" },
            { "name": "OTHER", "kind": "text" },
        ])
    );

    let keys = mcp_call(
        &mut lines,
        &mut stdin,
        30,
        "tools/call",
        json!({ "name": "list_keys", "arguments": {} }),
    )
    .await;
    let text = keys["result"]["content"][0]["text"].as_str().unwrap();
    let v: Value = serde_json::from_str(text).unwrap();
    assert_eq!(
        v,
        json!({ "projects": [{ "id": env.project, "name": "e2e", "access": "full", "expires_at": null, "secrets": [
            { "name": "OPENAI_API_KEY", "kind": "text", "access": true, "expires_at": null },
            { "name": "OTHER", "kind": "text", "access": true, "expires_at": null },
        ] }] })
    );
    let none = mcp_call(
        &mut lines,
        &mut stdin,
        31,
        "tools/call",
        json!({ "name": "list_keys", "arguments": { "project": "nope" } }),
    )
    .await;
    assert_eq!(none["result"]["isError"], true, "{none}");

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

    let who = mcp_call(
        &mut lines,
        &mut stdin,
        6,
        "tools/call",
        json!({ "name": "whoami", "arguments": {} }),
    )
    .await;
    let text = who["result"]["content"][0]["text"].as_str().unwrap();
    let v: Value = serde_json::from_str(text).unwrap();
    assert_eq!(v["name"], "ci");
    assert_eq!(v["projects"][0]["id"], json!(env.project));

    let other = create_project(&env, "mcp-other", &[("K", "mcp-other-value-123")]).await;
    let refused = mcp_call(
        &mut lines,
        &mut stdin,
        7,
        "tools/call",
        json!({ "name": "run_with_secrets", "arguments": { "command": "true", "project": other } }),
    )
    .await;
    assert_eq!(refused["result"]["isError"], true, "{refused}");
    let text = refused["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("request_access"), "{text}");

    let req = mcp_call(
        &mut lines,
        &mut stdin,
        8,
        "tools/call",
        json!({ "name": "request_access", "arguments": {
            "project": "mcp-other", "secret": "K", "reason": "Run the e2e suite the user asked for.", "ttl_secs": 600
        } }),
    )
    .await;
    let text = req["result"]["content"][0]["text"].as_str().unwrap();
    let v: Value = serde_json::from_str(text).unwrap();
    assert_eq!(v["status"], "pending", "{v}");
    let id = v["id"].as_str().unwrap().to_owned();
    owner_decide(&env, &id, "deny").await;
    let st = mcp_call(
        &mut lines,
        &mut stdin,
        9,
        "tools/call",
        json!({ "name": "access_status", "arguments": { "id": id } }),
    )
    .await;
    let text = st["result"]["content"][0]["text"].as_str().unwrap();
    let v: Value = serde_json::from_str(text).unwrap();
    assert_eq!(v["status"], "denied", "{v}");
    assert_eq!(v["secret"], "K", "{v}");
    assert_eq!(v["granted_until"], Value::Null);

    // Without secret: the whole project; the owner's duration wins over the suggestion.
    let req = mcp_call(
        &mut lines,
        &mut stdin,
        10,
        "tools/call",
        json!({ "name": "request_access", "arguments": {
            "project": "mcp-other", "reason": "Deploy the app the user asked for: it reads all its keys.", "ttl_secs": 600
        } }),
    )
    .await;
    let text = req["result"]["content"][0]["text"].as_str().unwrap();
    let v: Value = serde_json::from_str(text).unwrap();
    assert_eq!(v["status"], "pending", "{v}");
    let id = v["id"].as_str().unwrap().to_owned();
    owner_approve(&env, &id, Some(28_800)).await;
    let st = mcp_call(
        &mut lines,
        &mut stdin,
        11,
        "tools/call",
        json!({ "name": "access_status", "arguments": { "id": id } }),
    )
    .await;
    let text = st["result"]["content"][0]["text"].as_str().unwrap();
    let v: Value = serde_json::from_str(text).unwrap();
    assert_eq!(v["status"], "approved", "{v}");
    assert_eq!(v["secret"], Value::Null, "{v}");
    let left = v["granted_until"].as_i64().unwrap() - unix_now();
    assert!((28_790..=28_800).contains(&left), "{v}");
    let ran = mcp_call(
        &mut lines,
        &mut stdin,
        12,
        "tools/call",
        json!({ "name": "run_with_secrets", "arguments": { "command": "echo $K", "project": other } }),
    )
    .await;
    assert_eq!(ran["result"]["isError"], false, "{ran}");
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Approves with the duration the owner picked, or the agent's suggestion.
async fn owner_approve(env: &Env, id: &str, ttl_secs: Option<i64>) {
    owner_client(env)
        .call(
            Method::POST,
            &format!("/v1/access-requests/{id}/approve"),
            Some(&env.owner),
            ttl_secs.map(|t| json!({ "ttl_secs": t })),
        )
        .await
        .unwrap();
}

fn owner_client(env: &Env) -> DarkeyClient {
    DarkeyClient::new(&env.url, Some(&env.fingerprint)).unwrap()
}

async fn create_project(env: &Env, name: &str, secrets: &[(&str, &str)]) -> String {
    let c = owner_client(env);
    let p = c
        .call(
            Method::POST,
            "/v1/projects",
            Some(&env.owner),
            Some(json!({ "name": name })),
        )
        .await
        .unwrap();
    let id = p["id"].as_str().unwrap().to_owned();
    for (k, v) in secrets {
        c.call(
            Method::PUT,
            &format!("/v1/projects/{id}/secrets/{k}"),
            Some(&env.owner),
            Some(json!({ "value": v })),
        )
        .await
        .unwrap();
    }
    id
}

/// Waits for the agent's pending request on `project_id` to reach the owner; returns its id.
async fn pending_request(env: &Env, project_id: &str) -> String {
    let c = owner_client(env);
    for _ in 0..100 {
        let list = c
            .call(
                Method::GET,
                "/v1/access-requests?status=pending",
                Some(&env.owner),
                None,
            )
            .await
            .unwrap();
        if let Some(r) = list
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["project_id"] == json!(project_id))
        {
            return r["id"].as_str().unwrap().to_owned();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no pending request for {project_id}");
}

async fn owner_decide(env: &Env, id: &str, decision: &str) {
    owner_client(env)
        .call(
            Method::POST,
            &format!("/v1/access-requests/{id}/{decision}"),
            Some(&env.owner),
            None,
        )
        .await
        .unwrap();
}

fn spawn_darkey(config: &Path, args: &[&str]) -> tokio::task::JoinHandle<Out> {
    let config = config.to_owned();
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    tokio::spawn(async move {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        darkey(&config, &args, None).await
    })
}

fn line_value<'a>(out: &'a str, prefix: &str) -> &'a str {
    out.lines()
        .find_map(|l| l.strip_prefix(prefix))
        .unwrap_or_else(|| panic!("no {prefix} line in {out}"))
}

const PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQgZTJlLWZha2U\nZTJlLWZha2Uta2V5LW1hdGVyaWFsLTAxMjM0NTY3ODlhYmNkZWY\n-----END PRIVATE KEY-----\n";

#[tokio::test(flavor = "multi_thread")]
async fn file_secrets_are_uploaded_and_run_as_paths() {
    let env = start().await;
    login(&env).await;
    // Owner commands read the owner session from the same configuration.
    let mut cfg = darkey_cli::config::Config::load(&env.config).unwrap();
    cfg.owner_token = Some(Zeroizing::new(env.owner.clone()));
    cfg.save(&env.config).unwrap();

    let dir = env.config.parent().unwrap();
    let key = dir.join("AuthKey_E2E.p8");
    std::fs::write(&key, PEM).unwrap();
    let set = darkey(
        &env.config,
        &[
            "secrets",
            "set",
            "APPLE_KEY",
            "--file",
            key.to_str().unwrap(),
        ],
        None,
    )
    .await;
    assert_eq!(set.code, 0, "{}", set.stderr);
    let p12 = dir.join("whatever.bin");
    std::fs::write(&p12, [0u8, 1, 2, 255, 254]).unwrap();
    let set = darkey(
        &env.config,
        &[
            "secrets",
            "set",
            "SIGNING_P12",
            "--file",
            p12.to_str().unwrap(),
            "--filename",
            "cert.p12",
        ],
        None,
    )
    .await;
    assert_eq!(set.code, 0, "{}", set.stderr);

    let list = darkey(&env.config, &["secrets", "list"], None).await;
    assert_eq!(list.code, 0, "{}", list.stderr);
    assert!(
        list.stdout.contains(&format!(
            "APPLE_KEY\tfile\tAuthKey_E2E.p8\t{} B\t",
            PEM.len()
        )),
        "{}",
        list.stdout
    );
    assert!(
        list.stdout.contains("SIGNING_P12\tfile\tcert.p12\t5 B\t"),
        "{}",
        list.stdout
    );
    assert!(
        list.stdout.contains("OTHER\ttext\t-\t-\t"),
        "{}",
        list.stdout
    );

    let script = r#"
        echo "path=$APPLE_KEY"
        echo "p12=$SIGNING_P12"
        od -An -tu1 "$SIGNING_P12" | tr -s ' ' | sed 's/^ //'
        cat "$APPLE_KEY"
        echo "key=$OPENAI_API_KEY"
    "#;
    let out = darkey(&env.config, &["run", "--", "sh", "-c", script], None).await;
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert_no_secret(&out.stdout);
    for line in PEM.lines().filter(|l| !l.starts_with("-----")) {
        assert!(!out.stdout.contains(line), "{}", out.stdout);
    }
    assert!(out.stdout.contains("[darkey:APPLE_KEY]"), "{}", out.stdout);
    assert!(out.stdout.contains("0 1 2 255 254"), "{}", out.stdout);
    assert!(
        out.stdout.contains("key=[darkey:OPENAI_API_KEY]"),
        "{}",
        out.stdout
    );
    let path = line_value(&out.stdout, "path=");
    assert!(path.ends_with("/AuthKey_E2E.p8"), "{path}");
    assert!(line_value(&out.stdout, "p12=").ends_with("/cert.p12"));
    let tmp = Path::new(path).parent().unwrap();
    assert!(!tmp.exists(), "{} was not removed", tmp.display());

    // Also removed when the child is killed by a signal.
    let killed = darkey(
        &env.config,
        &[
            "run",
            "--",
            "sh",
            "-c",
            "echo \"path=$APPLE_KEY\"; kill -TERM $$",
        ],
        None,
    )
    .await;
    assert_eq!(killed.code, 128 + 15);
    assert!(!Path::new(line_value(&killed.stdout, "path=")).exists());

    // --only applies to file secrets too.
    let only = darkey(
        &env.config,
        &[
            "run",
            "--only",
            "APPLE_KEY",
            "--",
            "sh",
            "-c",
            "echo \"[${SIGNING_P12:-absent}] [${OTHER:-absent}] [${APPLE_KEY:+set}]\"",
        ],
        None,
    )
    .await;
    assert_eq!(only.code, 0, "{}", only.stderr);
    assert_eq!(only.stdout, "[absent] [absent] [set]\n");
}

#[tokio::test(flavor = "multi_thread")]
async fn request_approved_then_run_works() {
    let env = start().await;
    login(&env).await;
    const BILLING: &str = "billing-secret-value-0987654321";
    const BILLING_OTHER: &str = "billing-other-value-1234567890";
    let billing = create_project(
        &env,
        "billing",
        &[("STRIPE_KEY", BILLING), ("STRIPE_OTHER", BILLING_OTHER)],
    )
    .await;

    let refused = darkey(
        &env.config,
        &["run", "--project", &billing, "--", "true"],
        None,
    )
    .await;
    assert_eq!(refused.code, 1);
    assert!(
        refused.stderr.contains("no access to project")
            && refused.stderr.contains(&format!(
                "darkey request --project {billing} --secret <NAME>"
            ))
            && refused.stderr.contains("--wait"),
        "{}",
        refused.stderr
    );
    let refused = darkey(
        &env.config,
        &[
            "run",
            "--project",
            &billing,
            "--only",
            "STRIPE_KEY",
            "--",
            "true",
        ],
        None,
    )
    .await;
    assert_eq!(refused.code, 1);
    assert!(
        refused.stderr.contains(&format!(
            "darkey request --project {billing} --secret STRIPE_KEY "
        )),
        "{}",
        refused.stderr
    );

    let keys = darkey(&env.config, &["keys"], None).await;
    assert_eq!(keys.code, 0, "{}", keys.stderr);
    assert!(
        keys.stdout
            .contains(&format!("billing  ({billing})  no access"))
            && keys.stdout.contains("• STRIPE_KEY")
            && keys.stdout.contains("• STRIPE_OTHER")
            && !keys.stdout.contains(BILLING)
            && !keys.stdout.contains(BILLING_OTHER),
        "{}",
        keys.stdout
    );
    let only = darkey(&env.config, &["keys", "--project", "billing"], None).await;
    assert_eq!(only.code, 0, "{}", only.stderr);
    assert!(!only.stdout.contains(&env.project), "{}", only.stdout);

    let me = darkey(&env.config, &["me"], None).await;
    assert_eq!(me.code, 0, "{}", me.stderr);
    assert!(me.stdout.contains("agent:    ci"), "{}", me.stdout);
    assert!(me.stdout.contains(&env.project), "{}", me.stdout);
    assert!(me.stdout.contains("permanent"), "{}", me.stdout);
    assert!(me.stdout.contains("secrets:  none"), "{}", me.stdout);
    assert!(!me.stdout.contains(&billing), "{}", me.stdout);

    let bad_ttl = darkey(
        &env.config,
        &[
            "request",
            "--project",
            "billing",
            "--secret",
            "STRIPE_KEY",
            "--reason",
            "x",
            "--ttl",
            "91d",
        ],
        None,
    )
    .await;
    assert_eq!(bad_ttl.code, 2, "{}", bad_ttl.stderr);
    assert!(bad_ttl.stderr.contains("90d"), "{}", bad_ttl.stderr);
    for (project, secret) in [("nope", "STRIPE_KEY"), ("billing", "NOPE")] {
        let unknown = darkey(
            &env.config,
            &[
                "request",
                "--project",
                project,
                "--secret",
                secret,
                "--reason",
                "x",
            ],
            None,
        )
        .await;
        assert_eq!(unknown.code, 1);
        assert!(
            unknown.stderr.contains("not found") && unknown.stderr.contains("`darkey keys`"),
            "{}",
            unknown.stderr
        );
    }
    let empty = darkey(
        &env.config,
        &[
            "request",
            "--project",
            "billing",
            "--secret",
            " ",
            "--reason",
            "x",
        ],
        None,
    )
    .await;
    assert_eq!(empty.code, 1);
    assert!(empty.stderr.contains("`darkey keys`"), "{}", empty.stderr);
    let has = darkey(
        &env.config,
        &[
            "request",
            "--project",
            "e2e",
            "--secret",
            "OTHER",
            "--reason",
            "x",
        ],
        None,
    )
    .await;
    assert_eq!(has.code, 1);
    assert!(has.stderr.contains("already has access"), "{}", has.stderr);

    let waiting = spawn_darkey(
        &env.config,
        &[
            "request",
            "--project",
            "billing",
            "--secret",
            "STRIPE_KEY",
            "--reason",
            "Sync Stripe prices as the user asked.",
            "--ttl",
            "30m",
            "--wait",
        ],
    );
    let id = pending_request(&env, &billing).await;
    let again = darkey(
        &env.config,
        &[
            "request",
            "--project",
            "billing",
            "--secret",
            "STRIPE_KEY",
            "--reason",
            "again",
        ],
        None,
    )
    .await;
    assert_eq!(again.code, 1);
    assert!(again.stderr.contains("already pending"), "{}", again.stderr);

    owner_decide(&env, &id, "approve").await;
    let out = waiting.await.unwrap();
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(out.stdout.starts_with("approved\tuntil "), "{}", out.stdout);
    assert!(out.stderr.contains(&id), "{}", out.stderr);
    assert!(
        out.stderr
            .contains(&format!("darkey run --project {billing} --only STRIPE_KEY")),
        "{}",
        out.stderr
    );

    let st = darkey(&env.config, &["request", "--id", &id], None).await;
    assert_eq!(st.code, 0, "{}", st.stderr);
    assert!(
        st.stdout.starts_with(&format!("{id}\tapproved")),
        "{}",
        st.stdout
    );

    // Only the granted secret: STRIPE_OTHER is not injected.
    let run = darkey(
        &env.config,
        &[
            "run",
            "--project",
            &billing,
            "--",
            "sh",
            "-c",
            "echo $STRIPE_KEY [${STRIPE_OTHER:-absent}]",
        ],
        None,
    )
    .await;
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(run.stdout, "[darkey:STRIPE_KEY] [absent]\n");
    let run = darkey(
        &env.config,
        &[
            "run",
            "--project",
            &billing,
            "--only",
            "STRIPE_KEY",
            "--",
            "sh",
            "-c",
            "echo $STRIPE_KEY",
        ],
        None,
    )
    .await;
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(run.stdout, "[darkey:STRIPE_KEY]\n");
    let other = darkey(
        &env.config,
        &[
            "run",
            "--project",
            &billing,
            "--only",
            "STRIPE_OTHER",
            "--",
            "true",
        ],
        None,
    )
    .await;
    assert_eq!(other.code, 1);
    assert!(
        other.stderr.contains("cannot read STRIPE_OTHER")
            && other.stderr.contains("--secret STRIPE_OTHER "),
        "{}",
        other.stderr
    );
    assert!(!other.stderr.contains(BILLING_OTHER) && !run.stdout.contains(BILLING));

    let me = darkey(&env.config, &["me"], None).await;
    assert!(me.stdout.contains("billing/STRIPE_KEY"), "{}", me.stdout);
    assert!(!me.stdout.contains("STRIPE_OTHER"), "{}", me.stdout);
    assert!(
        me.stdout.contains("(in 29m") || me.stdout.contains("(in 30m"),
        "{}",
        me.stdout
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn request_denied_exits_3_and_limits_apply() {
    let env = start().await;
    login(&env).await;
    let p1 = create_project(&env, "p1", &[("K", "p1-value-1234567890")]).await;
    let waiting = spawn_darkey(
        &env.config,
        &[
            "request",
            "--project",
            &p1,
            "--secret",
            "K",
            "--reason",
            "Run the tests.",
            "--wait",
        ],
    );
    let id = pending_request(&env, &p1).await;
    owner_decide(&env, &id, "deny").await;
    let out = waiting.await.unwrap();
    assert_eq!(out.code, 3, "{}", out.stderr);
    assert_eq!(out.stdout, "denied\n");
    assert!(out.stderr.contains("final"), "{}", out.stderr);
    let run = darkey(&env.config, &["run", "--project", &p1, "--", "true"], None).await;
    assert_eq!(run.code, 1);

    // Without --wait: id and status. At most 3 pending requests per agent.
    for name in ["p2", "p3", "p4"] {
        create_project(&env, name, &[("K", "value-1234567890")]).await;
        let out = darkey(
            &env.config,
            &[
                "request",
                "--project",
                name,
                "--secret",
                "K",
                "--reason",
                "Run the tests.",
            ],
            None,
        )
        .await;
        assert_eq!(out.code, 0, "{}", out.stderr);
        assert!(
            out.stdout.trim_end().ends_with("\tpending"),
            "{}",
            out.stdout
        );
    }
    create_project(&env, "p5", &[("K", "value-1234567890")]).await;
    let out = darkey(
        &env.config,
        &[
            "request",
            "--project",
            "p5",
            "--secret",
            "K",
            "--reason",
            "Run the tests.",
        ],
        None,
    )
    .await;
    assert_eq!(out.code, 1);
    assert!(out.stderr.contains("3 pending"), "{}", out.stderr);
}

#[tokio::test(flavor = "multi_thread")]
async fn whole_project_request_owner_picks_the_duration() {
    let env = start().await;
    login(&env).await;
    const A: &str = "deploy-a-value-1234567890";
    const B: &str = "deploy-b-value-0987654321";
    let deploy = create_project(&env, "deploy", &[("A_KEY", A), ("B_KEY", B)]).await;

    let refused = darkey(
        &env.config,
        &["run", "--project", &deploy, "--", "true"],
        None,
    )
    .await;
    assert!(
        refused
            .stderr
            .contains("ask for the whole project (omit --secret)"),
        "{}",
        refused.stderr
    );

    let waiting = spawn_darkey(
        &env.config,
        &[
            "request",
            "--project",
            "deploy",
            "--reason",
            "Deploy the app the user asked for: it reads its whole configuration.",
            "--ttl",
            "2w",
            "--wait",
        ],
    );
    let id = pending_request(&env, &deploy).await;
    let again = darkey(
        &env.config,
        &["request", "--project", "deploy", "--reason", "again"],
        None,
    )
    .await;
    assert_eq!(again.code, 1);
    assert!(
        again
            .stderr
            .contains("request for the whole project deploy is already pending"),
        "{}",
        again.stderr
    );
    owner_approve(&env, &id, Some(28_800)).await;
    let out = waiting.await.unwrap();
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(
        out.stderr
            .contains("the whole project deploy (every secret in it), suggesting 14d"),
        "{}",
        out.stderr
    );
    // The owner's 8 h, not the suggested two weeks.
    assert!(out.stdout.starts_with("approved\tuntil "), "{}", out.stdout);
    assert!(
        out.stdout.contains("(in 8h)") || out.stdout.contains("(in 7h59m"),
        "{}",
        out.stdout
    );
    assert!(
        out.stderr
            .contains(&format!("darkey run --project {deploy} -- <command>")),
        "{}",
        out.stderr
    );

    let run = darkey(
        &env.config,
        &[
            "run",
            "--project",
            &deploy,
            "--",
            "sh",
            "-c",
            "echo $A_KEY $B_KEY",
        ],
        None,
    )
    .await;
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(run.stdout, "[darkey:A_KEY] [darkey:B_KEY]\n");

    let me = darkey(&env.config, &["me"], None).await;
    assert!(me.stdout.contains(&deploy), "{}", me.stdout);
    assert!(
        me.stdout.contains("(in 7h59m") || me.stdout.contains("(in 8h)"),
        "{}",
        me.stdout
    );

    let has = darkey(
        &env.config,
        &["request", "--project", "deploy", "--reason", "more"],
        None,
    )
    .await;
    assert_eq!(has.code, 1);
    assert!(
        has.stderr
            .contains("already has access to the whole project deploy"),
        "{}",
        has.stderr
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn keys_lists_every_project_and_what_the_agent_may_use() {
    let env = start().await;
    login(&env).await;
    let global = create_project(
        &env,
        "GLOBAL",
        &[
            ("DOKPLOY_API_KEY", "dokploy-value-0123456789"),
            ("CLOUDFLARE_API_TOKEN", "cloudflare-value-0123456789"),
        ],
    )
    .await;
    owner_client(&env)
        .call(
            Method::PUT,
            &format!("/v1/projects/{global}/secrets/APPLE_KEY"),
            Some(&env.owner),
            Some(json!({ "kind": "file", "filename": "AuthKey_HIDDEN.p8", "content_b64": "aGVsbG8=" })),
        )
        .await
        .unwrap();

    // e2e: in scope (full, permanent); GLOBAL: nothing yet.
    let out = darkey(&env.config, &["keys"], None).await;
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert_eq!(
        out.stdout,
        format!(
            "GLOBAL  ({global})  no access\n\
             \x20 • APPLE_KEY             file\n\
             \x20 • CLOUDFLARE_API_TOKEN\n\
             \x20 • DOKPLOY_API_KEY\n\
             e2e  ({})  full access · permanent\n\
             \x20 • OPENAI_API_KEY              ✓\n\
             \x20 • OTHER                       ✓\n",
            env.project
        )
    );
    assert!(
        out.stderr
            .trim_end()
            .ends_with("darkey request --project <PROJECT> --secret <NAME> --reason \"…\" --wait"),
        "{}",
        out.stderr
    );
    for leak in [
        "dokploy-value",
        "cloudflare-value",
        "AuthKey_HIDDEN",
        "aGVsbG8=",
    ] {
        assert!(!out.stdout.contains(leak) && !out.stderr.contains(leak));
    }

    // One key granted: partial, that key only, with its end.
    let waiting = spawn_darkey(
        &env.config,
        &[
            "request",
            "--project",
            "GLOBAL",
            "--secret",
            "DOKPLOY_API_KEY",
            "--reason",
            "Deploy the website the user asked for.",
            "--wait",
        ],
    );
    let id = pending_request(&env, &global).await;
    owner_approve(&env, &id, Some(7200)).await;
    assert_eq!(waiting.await.unwrap().code, 0);
    let out = darkey(&env.config, &["keys", "--project", "global"], None).await;
    assert_eq!(out.code, 0, "{}", out.stderr);
    let lines: Vec<&str> = out.stdout.lines().collect();
    assert_eq!(lines.len(), 4, "{}", out.stdout);
    assert_eq!(lines[0], format!("GLOBAL  ({global})  some keys"));
    assert_eq!(lines[1], "  • APPLE_KEY             file");
    assert_eq!(lines[2], "  • CLOUDFLARE_API_TOKEN");
    let words = |l: &str| l.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
    assert_eq!(words(lines[3])[..4], ["•", "DOKPLOY_API_KEY", "✓", "until"]);
    assert!(
        lines[3].ends_with("(in 2h)") || lines[3].contains("(in 1h59m"),
        "{}",
        lines[3]
    );

    // The whole project: full, every key, until the owner's end.
    let waiting = spawn_darkey(
        &env.config,
        &[
            "request",
            "--project",
            &global,
            "--reason",
            "Deploy: the compose file reads every key of GLOBAL.",
            "--wait",
        ],
    );
    let id = pending_request(&env, &global).await;
    owner_approve(&env, &id, Some(28_800)).await;
    assert_eq!(waiting.await.unwrap().code, 0);
    let out = darkey(&env.config, &["keys", "--project", &global], None).await;
    let lines: Vec<&str> = out.stdout.lines().collect();
    assert!(
        lines[0].starts_with(&format!("GLOBAL  ({global})  full access · until ")),
        "{}",
        out.stdout
    );
    assert_eq!(words(lines[1]), ["•", "APPLE_KEY", "file", "✓"]);
    assert_eq!(words(lines[2]), ["•", "CLOUDFLARE_API_TOKEN", "✓"]);
    // Its own grant ends before the project's: the project's end applies, shown once above.
    assert_eq!(
        words(lines[3]),
        ["•", "DOKPLOY_API_KEY", "✓"],
        "{}",
        out.stdout
    );

    let unknown = darkey(&env.config, &["keys", "--project", "nope"], None).await;
    assert_eq!(unknown.code, 1);
    assert!(
        unknown
            .stderr
            .contains("no project nope; projects: GLOBAL, e2e"),
        "{}",
        unknown.stderr
    );
}

/// A real OpenSSH server for the current user, on a free port, with a fresh key that may log in.
/// `None` where sshd is not installed.
#[cfg(unix)]
struct Sshd {
    port: u16,
    user: String,
    client_key: String,
    _child: tokio::process::Child,
    _dir: tempfile::TempDir,
}

#[cfg(unix)]
async fn sshd() -> Option<Sshd> {
    const SSHD: &str = "/usr/sbin/sshd";
    if !Path::new(SSHD).exists() {
        eprintln!("{SSHD} not found, skipping");
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
    for name in ["host", "client"] {
        let ok = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f", &path(name)])
            .status()
            .unwrap();
        assert!(ok.success());
    }
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    std::fs::write(
        path("config"),
        format!(
            "Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nAuthorizedKeysFile {}\nPidFile none\nStrictModes no\nUsePAM no\nPasswordAuthentication no\nPermitRootLogin yes\n",
            path("host"),
            path("client.pub"),
        ),
    )
    .unwrap();
    // Root's sshd wants its privilege separation directory.
    let _ = std::fs::create_dir_all("/run/sshd");
    let child = Command::new(SSHD)
        .args(["-D", "-e", "-f", &path("config")])
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let user = std::process::Command::new("id")
        .arg("-un")
        .output()
        .unwrap();
    Some(Sshd {
        port,
        user: String::from_utf8(user.stdout).unwrap().trim().to_owned(),
        client_key: std::fs::read_to_string(path("client")).unwrap(),
        _child: child,
        _dir: dir,
    })
}

/// Waits for a command to reach the owner, and answers.
async fn owner_answers_ssh(env: &Env, decision: &str) -> Value {
    let c = owner_client(env);
    for _ in 0..100 {
        let list = c
            .call(Method::GET, "/v1/ssh/requests", Some(&env.owner), None)
            .await
            .unwrap();
        if let Some(r) = list.as_array().unwrap().first() {
            let id = r["id"].as_str().unwrap();
            c.call(
                Method::POST,
                &format!("/v1/ssh/requests/{id}/{decision}"),
                Some(&env.owner),
                None,
            )
            .await
            .unwrap();
            return r.clone();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no SSH request");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn ssh_commands_run_on_a_real_server_once_approved() {
    let Some(sshd) = sshd().await else { return };
    let env = start().await;
    login(&env).await;

    let out = darkey(&env.config, &["ssh", "hosts"], None).await;
    assert_eq!(out.code, 1, "needs the permission");
    assert!(out.stderr.contains("ssh.exec"), "{}", out.stderr);

    let c = owner_client(&env);
    let owner = Some(env.owner.as_str());
    let post = |path: &'static str, body: Value| c.call(Method::POST, path, owner, Some(body));
    let agent = post(
        "/v1/agents",
        json!({ "name": "ops", "projects": [], "permissions": ["ssh.exec"] }),
    )
    .await
    .unwrap();
    let mut cfg = darkey_cli::config::Config::load(&env.config).unwrap();
    cfg.token = Some(Zeroizing::new(agent["token"].as_str().unwrap().to_owned()));
    cfg.save(&env.config).unwrap();
    c.call(
        Method::PUT,
        &format!("/v1/projects/{}/secrets/SSH_KEY", env.project),
        owner,
        Some(json!({ "value": sshd.client_key })),
    )
    .await
    .unwrap();
    let probe = post(
        "/v1/ssh/probe",
        json!({ "address": "127.0.0.1", "port": sshd.port }),
    )
    .await
    .unwrap();
    post(
        "/v1/ssh/hosts",
        json!({
            "project_id": env.project, "name": "web", "address": "127.0.0.1", "port": sshd.port,
            "username": sshd.user, "secret_name": "SSH_KEY", "host_key": probe["host_key"],
        }),
    )
    .await
    .unwrap();

    let out = darkey(&env.config, &["ssh", "hosts"], None).await;
    assert_eq!(out.stdout, format!("web\t{}\n", sshd.user));

    // A secret of the vault, found in a file of the server.
    let dotenv = sshd._dir.path().join("env");
    std::fs::write(&dotenv, format!("key={OPENAI}\n")).unwrap();
    let command = format!("cat {}; echo warn >&2; exit 7", dotenv.display());
    let exec = |command: &str| {
        spawn_darkey(
            &env.config,
            &["ssh", "exec", "web", "--reason", "e2e", "--", command],
        )
    };
    let run = exec(&command);
    let asked = owner_answers_ssh(&env, "approve").await;
    assert_eq!(asked["command"], json!(command));
    assert_eq!(asked["reason"], "e2e");
    let out = run.await.unwrap();
    assert_eq!(out.code, 7, "{}", out.stderr);
    assert_eq!(out.stdout, "key=[darkey:OPENAI_API_KEY]\n");
    assert!(out.stderr.ends_with("warn\n"), "{}", out.stderr);

    let run = exec("uptime");
    owner_answers_ssh(&env, "deny").await;
    let out = run.await.unwrap();
    assert_eq!((out.code, out.stdout.as_str()), (3, ""));

    let out = exec("sudo reboot").await.unwrap();
    assert_eq!(out.code, 1);
    assert!(out.stderr.contains("filters"), "{}", out.stderr);

    let out = darkey(
        &env.config,
        &["ssh", "exec", "nope", "--reason", "e2e", "--", "ls"],
        None,
    )
    .await;
    assert!(out.stderr.contains("darkey ssh hosts"), "{}", out.stderr);

    // The same through MCP.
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
    mcp_call(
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
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await
        .unwrap();
    let content = |v: Value| -> Value {
        assert_eq!(v["result"]["isError"], false, "{v}");
        serde_json::from_str(v["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    };
    let asked = content(
        mcp_call(
            &mut lines,
            &mut stdin,
            2,
            "tools/call",
            json!({ "name": "ssh_exec", "arguments": { "host": "web", "command": command, "reason": "e2e" } }),
        )
        .await,
    );
    assert_eq!(asked["status"], "pending");
    owner_answers_ssh(&env, "approve").await;
    let done = content(
        mcp_call(
            &mut lines,
            &mut stdin,
            3,
            "tools/call",
            json!({ "name": "ssh_result", "arguments": { "id": asked["id"] } }),
        )
        .await,
    );
    assert_eq!(
        (&done["status"], &done["exit_code"]),
        (&json!("done"), &json!(7))
    );
    assert_eq!(done["stdout"], "key=[darkey:OPENAI_API_KEY]\n");
}
