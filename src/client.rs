//! HTTPS client for darkey-api.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use reqwest::header::{AUTHORIZATION, HeaderValue};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;
use zeroize::Zeroizing;

use crate::secrets::{Resolved, SecretFile, Secrets};
use crate::tls;

#[derive(Clone)]
pub struct DarkeyClient {
    http: reqwest::Client,
    base: Url,
}

#[derive(Debug, Deserialize)]
pub struct VaultStatus {
    pub initialized: bool,
    pub unlocked: bool,
}

#[derive(Deserialize)]
struct ResolveResponse {
    secrets: BTreeMap<String, Zeroizing<String>>,
    /// Absent from servers that predate file secrets.
    #[serde(default)]
    files: BTreeMap<String, ResolvedFile>,
}

#[derive(Deserialize)]
struct ResolvedFile {
    filename: String,
    content_b64: Zeroizing<String>,
}

/// `GET /v1/agent/me`: the agent, the projects it may use now, and the single secrets granted
/// to it by approved access requests.
#[derive(Debug, Serialize, Deserialize)]
pub struct Me {
    pub id: String,
    pub name: String,
    pub projects: Vec<MeProject>,
    /// Absent from servers that predate per-secret grants.
    #[serde(default)]
    pub secrets: Vec<MeSecret>,
}

/// One secret of a project outside the agent's scope, granted until `expires_at`.
#[derive(Debug, Serialize, Deserialize)]
pub struct MeSecret {
    pub project_id: String,
    pub project_name: String,
    pub name: String,
    pub expires_at: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MeProject {
    pub id: String,
    pub name: String,
    /// Unix time the grant ends; `None` for permanent access.
    pub expires_at: Option<i64>,
}

/// `GET /v1/agent/catalog`: every project and the names of its secrets, with what the agent may
/// use now. Never a value.
#[derive(Debug, Serialize, Deserialize)]
pub struct Catalog {
    pub projects: Vec<CatalogProject>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CatalogProject {
    pub id: String,
    pub name: String,
    /// `full` (the whole project), `partial` (some keys granted one by one) or `none`.
    #[serde(deserialize_with = "catalog_access")]
    pub access: String,
    /// When whole-project access ends; `None` when permanent or not `full`.
    pub expires_at: Option<i64>,
    pub secrets: Vec<CatalogSecret>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CatalogSecret {
    pub name: String,
    /// `text` or `file`.
    pub kind: String,
    /// Whether the agent may use it now.
    pub access: bool,
    /// When that access ends; `None` when permanent or without access.
    pub expires_at: Option<i64>,
}

/// darkey-api 3190142 said `project` and `keys` for what the contract calls `full` and
/// `partial`; an app that embeds it may still serve them.
fn catalog_access<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let s = String::deserialize(d)?;
    Ok(match s.as_str() {
        "project" => "full".to_owned(),
        "keys" => "partial".to_owned(),
        _ => s,
    })
}

/// An access request just created: `status` is `pending`, `expires_at` is when the owner's
/// window to answer closes.
#[derive(Debug, Serialize, Deserialize)]
pub struct CreatedRequest {
    pub id: String,
    pub status: String,
    pub expires_at: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AccessStatus {
    pub id: String,
    /// `pending`, `approved`, `denied` or `expired`.
    pub status: String,
    pub project_id: String,
    /// The secret asked for; `None` for a whole-project request.
    #[serde(default)]
    pub secret: Option<String>,
    /// When the granted access ends (the owner chose the duration); `None` while not approved,
    /// or when the agent has permanent access to the project anyway.
    pub granted_until: Option<i64>,
}

/// A server the agent may ask to run commands on.
#[derive(Debug, Serialize, Deserialize)]
pub struct SshHost {
    pub name: String,
    pub username: String,
    pub project_id: String,
}

/// A command asked for on a server, then its result. Secrets are already masked by the server.
#[derive(Debug, Serialize, Deserialize)]
pub struct SshExec {
    pub id: String,
    /// `pending`, `denied`, `expired`, `running`, `done` or `failed`.
    pub status: String,
    pub host: String,
    pub command: String,
    pub expires_at: i64,
    #[serde(default)]
    pub exit_code: Option<i64>,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub timed_out: bool,
    /// Why Darkey could not run it, when `failed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl SshExec {
    pub fn is_over(&self) -> bool {
        !matches!(self.status.as_str(), "pending" | "running")
    }
}

/// The agent token may not read what was asked: the project is not in its scope and no secret
/// of it is granted, or (with `secrets`) those secrets are not granted or do not exist.
/// Callers add how to ask for access (`darkey request --secret`, or the MCP tool).
#[derive(Debug)]
pub struct NoAccess {
    pub project: String,
    /// The secrets asked for that were not returned; empty when nothing was named.
    pub secrets: Vec<String>,
}

impl std::fmt::Display for NoAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.secrets.is_empty() {
            write!(
                f,
                "this agent token has no access to project {} (never granted, or the grant expired)",
                self.project
            )
        } else {
            write!(
                f,
                "this agent token cannot read {} in project {} (not in the project, or never granted, or the grant expired)",
                self.secrets.join(", "),
                self.project
            )
        }
    }
}

impl std::error::Error for NoAccess {}

impl DarkeyClient {
    pub fn new(server: &str, fingerprint: Option<&str>) -> Result<Self> {
        let base = Url::parse(server).with_context(|| format!("invalid server URL {server}"))?;
        if base.scheme() != "https" {
            bail!("the server URL must start with https:// (darkey-api only speaks TLS)");
        }
        let host = base.host_str().context("the server URL has no host")?;
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("darkey-cli/", env!("CARGO_PKG_VERSION")));
        if is_loopback(host) {
            builder = builder.no_proxy();
        }
        builder = match fingerprint {
            Some(fp) => {
                builder.tls_backend_preconfigured(tls::pinned_config(tls::parse_fingerprint(fp)?)?)
            }
            None => builder.tls_version_min(reqwest::tls::Version::TLS_1_3),
        };
        Ok(Self {
            http: builder.build()?,
            base,
        })
    }

    fn url(&self, path: &str) -> Result<Url> {
        Ok(self.base.join(path)?)
    }

    pub async fn health(&self) -> Result<()> {
        let res = self
            .http
            .get(self.url("/v1/health")?)
            .send()
            .await
            .map_err(describe_send_error)?;
        check(res).await.map(|_| ())
    }

    pub async fn vault_status(&self) -> Result<VaultStatus> {
        let res = self
            .http
            .get(self.url("/v1/vault")?)
            .send()
            .await
            .map_err(describe_send_error)?;
        Ok(check(res).await?.json().await?)
    }

    /// `names` empty means every secret of the project the agent may read, text and files.
    pub async fn resolve(&self, token: &str, project: &str, names: &[String]) -> Result<Resolved> {
        let res = self
            .http
            .post(self.url("/v1/agent/resolve")?)
            .header(AUTHORIZATION, bearer(token)?)
            .json(&serde_json::json!({ "project": project, "names": names }))
            .send()
            .await
            .map_err(describe_send_error)?;
        let res = check(res)
            .await
            .map_err(|e| match e.downcast_ref::<ApiError>() {
                Some(ApiError {
                    status: StatusCode::FORBIDDEN,
                    ..
                }) => NoAccess {
                    project: project.to_owned(),
                    secrets: names.to_vec(),
                }
                .into(),
                Some(ApiError {
                    status: StatusCode::NOT_FOUND,
                    ..
                }) => anyhow!("project {project} not found"),
                _ => e,
            })?;
        let body = Zeroizing::new(res.bytes().await?.to_vec());
        let parsed: ResolveResponse =
            serde_json::from_slice(&body).context("unexpected response from /v1/agent/resolve")?;
        // With only some secrets of the project granted, the others are left out, not refused.
        let missing: Vec<String> = names
            .iter()
            .filter(|n| !parsed.secrets.contains_key(*n) && !parsed.files.contains_key(*n))
            .cloned()
            .collect();
        if !missing.is_empty() {
            return Err(NoAccess {
                project: project.to_owned(),
                secrets: missing,
            }
            .into());
        }
        let mut files = BTreeMap::new();
        for (name, f) in parsed.files {
            let content =
                Zeroizing::new(STANDARD.decode(f.content_b64.as_bytes()).with_context(|| {
                    format!("file secret {name}: invalid base64 from the server")
                })?);
            files.insert(
                name,
                SecretFile {
                    filename: f.filename,
                    content,
                },
            );
        }
        Ok(Resolved {
            secrets: Secrets::from_map(parsed.secrets),
            files,
        })
    }

    pub async fn catalog(&self, token: &str) -> Result<Catalog> {
        let v = self
            .call(Method::GET, "/v1/agent/catalog", Some(token), None)
            .await
            .map_err(|e| match e.downcast_ref::<ApiError>() {
                Some(ApiError {
                    status: StatusCode::NOT_FOUND,
                    ..
                }) => anyhow!(
                    "this Darkey server has no key catalog yet (/v1/agent/catalog): update the Darkey app or darkey-api"
                ),
                Some(ApiError {
                    status: StatusCode::FORBIDDEN,
                    ..
                }) => anyhow!(
                    "this agent may not list keys: the owner can create an agent with the « Lister les clés » permission (keys.list), or tell you the key name"
                ),
                _ => agent_error(e),
            })?;
        serde_json::from_value(v).context("unexpected response from /v1/agent/catalog")
    }

    pub async fn me(&self, token: &str) -> Result<Me> {
        let v = self
            .call(Method::GET, "/v1/agent/me", Some(token), None)
            .await
            .map_err(agent_error)?;
        serde_json::from_value(v).context("unexpected response from /v1/agent/me")
    }

    /// Asks the owner for access to one `secret` of `project` (id or name), for `ttl_secs` once
    /// approved. An approval opens that secret only, never the rest of the project.
    pub async fn request_access(
        &self,
        token: &str,
        project: &str,
        secret: Option<&str>,
        reason: &str,
        ttl_secs: u64,
    ) -> Result<CreatedRequest> {
        let mut body = json!({ "project": project, "reason": reason, "ttl_secs": ttl_secs });
        if let Some(secret) = secret {
            body["secret"] = json!(secret);
        }
        let v = self
            .call(
                Method::POST,
                "/v1/agent/access-requests",
                Some(token),
                Some(body),
            )
            .await
            .map_err(|e| {
                let what = match secret {
                    Some(secret) => format!("{secret} in project {project}"),
                    None => format!("the whole project {project}"),
                };
                match e.downcast_ref::<ApiError>() {
                Some(ApiError {
                    status: StatusCode::NOT_FOUND,
                    ..
                }) => match secret {
                    Some(secret) => anyhow!(
                        "project {project} or its secret {secret} not found: list the exact project and key names with `darkey keys`"
                    ),
                    None => anyhow!(
                        "project {project} not found: list the exact project names with `darkey keys`"
                    ),
                },
                Some(ApiError {
                    status: StatusCode::BAD_REQUEST,
                    message,
                    ..
                }) if message.starts_with("secret") => anyhow!(
                    "{message}: list the exact key names with `darkey keys`"
                ),
                Some(ApiError {
                    status: StatusCode::CONFLICT,
                    message,
                    ..
                }) if message.contains("pending") => anyhow!(
                    "a request for {what} is already pending: wait for the owner's answer"
                ),
                Some(ApiError {
                    status: StatusCode::CONFLICT,
                    ..
                }) => anyhow!(
                    "this agent already has access to {what} (see `darkey me`); no request needed"
                ),
                Some(ApiError {
                    status: StatusCode::TOO_MANY_REQUESTS,
                    retry_after,
                    ..
                }) => anyhow!(
                    "this agent already has 3 pending access requests; wait for the owner to answer them{}",
                    retry_after
                        .map(|s| format!(" (the oldest expires in {s} s)"))
                        .unwrap_or_default()
                ),
                _ => agent_error(e),
                }
            })?;
        serde_json::from_value(v).context("unexpected response from /v1/agent/access-requests")
    }

    pub async fn access_status(&self, token: &str, id: &str) -> Result<AccessStatus> {
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            bail!("invalid request id {id:?}");
        }
        let v = self
            .call(
                Method::GET,
                &format!("/v1/agent/access-requests/{id}"),
                Some(token),
                None,
            )
            .await
            .map_err(|e| match e.downcast_ref::<ApiError>() {
                Some(ApiError {
                    status: StatusCode::NOT_FOUND,
                    ..
                }) => anyhow!("access request {id} not found (it belongs to another agent, or the id is wrong)"),
                _ => agent_error(e),
            })?;
        serde_json::from_value(v).context("unexpected response from /v1/agent/access-requests")
    }

    pub async fn ssh_hosts(&self, token: &str) -> Result<Vec<SshHost>> {
        let v = self
            .call(Method::GET, "/v1/agent/ssh/hosts", Some(token), None)
            .await
            .map_err(ssh_error)?;
        serde_json::from_value(v).context("unexpected response from /v1/agent/ssh/hosts")
    }

    /// Asks the owner to run `command` on the server `host`. Darkey runs it once approved.
    pub async fn ssh_exec(
        &self,
        token: &str,
        host: &str,
        command: &str,
        reason: &str,
        timeout_secs: u64,
    ) -> Result<SshExec> {
        let body = json!({
            "host": host, "command": command, "reason": reason, "timeout_secs": timeout_secs,
        });
        let v = self
            .call(Method::POST, "/v1/agent/ssh/exec", Some(token), Some(body))
            .await
            .map_err(|e| match e.downcast_ref::<ApiError>() {
                Some(ApiError {
                    status: StatusCode::NOT_FOUND,
                    message,
                    ..
                }) if !message.is_empty() => {
                    anyhow!("no server named {host}: list them with `darkey ssh hosts`")
                }
                Some(ApiError {
                    status: StatusCode::TOO_MANY_REQUESTS,
                    ..
                }) => {
                    anyhow!("this agent already has 3 commands waiting or running; wait for them")
                }
                _ => ssh_error(e),
            })?;
        serde_json::from_value(v).context("unexpected response from /v1/agent/ssh/exec")
    }

    pub async fn ssh_result(&self, token: &str, id: &str) -> Result<SshExec> {
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            bail!("invalid request id {id:?}");
        }
        let v = self
            .call(
                Method::GET,
                &format!("/v1/agent/ssh/exec/{id}"),
                Some(token),
                None,
            )
            .await
            .map_err(|e| match e.downcast_ref::<ApiError>() {
                Some(ApiError {
                    status: StatusCode::NOT_FOUND,
                    ..
                }) => anyhow!(
                    "command {id} not found: results are kept 15 minutes, and only for the agent that asked"
                ),
                _ => ssh_error(e),
            })?;
        serde_json::from_value(v).context("unexpected response from /v1/agent/ssh/exec")
    }

    /// Polls a command until it is over, or until `limit`. Rides out brief network failures.
    pub async fn ssh_wait(&self, token: &str, id: &str, limit: Duration) -> Result<SshExec> {
        let deadline = std::time::Instant::now() + limit;
        let mut failures = 0;
        loop {
            match self.ssh_result(token, id).await {
                Ok(r) if r.is_over() || std::time::Instant::now() >= deadline => return Ok(r),
                Ok(_) => failures = 0,
                Err(e) if e.to_string().starts_with(UNREACHABLE) && failures < 3 => failures += 1,
                Err(e) => return Err(e),
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    /// Generic JSON call, for owner commands. Responses may contain secrets (`secrets get`).
    pub async fn call(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> Result<Value> {
        let mut req = self.http.request(method, self.url(path)?);
        if let Some(t) = token {
            req = req.header(AUTHORIZATION, bearer(t)?);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        let res = check(req.send().await.map_err(describe_send_error)?).await?;
        let bytes = res.bytes().await?;
        if bytes.is_empty() {
            return Ok(Value::Null);
        }
        Ok(serde_json::from_slice(&bytes)?)
    }
}

/// A dead agent token is a setup problem, not something an access request can fix.
fn agent_error(e: anyhow::Error) -> anyhow::Error {
    match e.downcast_ref::<ApiError>() {
        Some(ApiError {
            status: StatusCode::UNAUTHORIZED,
            ..
        }) => anyhow!(
            "darkey-api: 401: this agent token is missing, expired or revoked; ask the owner for a new one and run `darkey login`"
        ),
        _ => e,
    }
}

fn ssh_error(e: anyhow::Error) -> anyhow::Error {
    match e.downcast_ref::<ApiError>() {
        // An unknown route has no JSON message.
        Some(ApiError {
            status: StatusCode::NOT_FOUND,
            message,
            ..
        }) if message.is_empty() => {
            anyhow!(
                "this Darkey server has no SSH support yet: update the Darkey app or darkey-api"
            )
        }
        _ => agent_error(e),
    }
}

fn bearer(token: &str) -> Result<HeaderValue> {
    let mut v = HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| anyhow!("the token contains invalid characters"))?;
    v.set_sensitive(true);
    Ok(v)
}

pub fn is_loopback(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
    /// Seconds to wait, from a `429`'s body.
    pub retry_after: Option<u64>,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let hint = match self.status {
            StatusCode::UNAUTHORIZED => " (token missing, expired or revoked)",
            StatusCode::LOCKED => {
                " (unlock the vault in the desktop app or with `darkey owner unlock`)"
            }
            _ => "",
        };
        write!(f, "darkey-api: {} {}{hint}", self.status, self.message)
    }
}

impl std::error::Error for ApiError {}

async fn check(res: reqwest::Response) -> Result<reqwest::Response> {
    let status = res.status();
    if status.is_success() {
        return Ok(res);
    }
    let body = res.json::<Value>().await.ok();
    let message = body
        .as_ref()
        .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_default();
    let retry_after = body
        .as_ref()
        .and_then(|v| v.get("retry_after").and_then(Value::as_u64));
    Err(ApiError {
        status,
        message,
        retry_after,
    }
    .into())
}

const UNREACHABLE: &str = "cannot reach darkey-api";

fn describe_send_error(e: reqwest::Error) -> anyhow::Error {
    let mut msg = e.to_string();
    let mut source = std::error::Error::source(&e);
    while let Some(s) = source {
        msg.push_str(": ");
        msg.push_str(&s.to_string());
        source = s.source();
    }
    anyhow!("{UNREACHABLE}: {msg}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_plain_http() {
        assert!(DarkeyClient::new("http://127.0.0.1:7700", None).is_err());
    }

    #[test]
    fn loopback_hosts() {
        assert!(is_loopback("localhost"));
        assert!(is_loopback("127.0.0.1"));
        assert!(is_loopback("[::1]"));
        assert!(!is_loopback("example.com"));
        assert!(!is_loopback("10.0.0.1"));
    }

    #[test]
    fn catalog_access_reads_the_older_names() {
        for (wire, want) in [
            ("project", "full"),
            ("keys", "partial"),
            ("full", "full"),
            ("none", "none"),
        ] {
            let p: CatalogProject = serde_json::from_value(json!({
                "id": "x", "name": "x", "access": wire, "expires_at": null, "secrets": []
            }))
            .unwrap();
            assert_eq!(p.access, want);
        }
    }
}
