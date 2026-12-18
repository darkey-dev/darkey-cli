//! HTTPS client for darkey-api.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use reqwest::header::{AUTHORIZATION, HeaderValue};
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use serde_json::Value;
use url::Url;
use zeroize::Zeroizing;

use crate::secrets::Secrets;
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
}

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

    /// `names` empty means every secret of the project the agent may read.
    pub async fn resolve(&self, token: &str, project: &str, names: &[String]) -> Result<Secrets> {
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
                }) => anyhow!("this agent token has no access to project {project}"),
                Some(ApiError {
                    status: StatusCode::NOT_FOUND,
                    ..
                }) => anyhow!("project {project} not found"),
                _ => e,
            })?;
        let body = Zeroizing::new(res.bytes().await?.to_vec());
        let parsed: ResolveResponse =
            serde_json::from_slice(&body).context("unexpected response from /v1/agent/resolve")?;
        if let Some(missing) = names.iter().find(|n| !parsed.secrets.contains_key(*n)) {
            bail!("secret {missing} not found in project {project}");
        }
        Ok(Secrets::from_map(parsed.secrets))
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
    let message = res
        .json::<Value>()
        .await
        .ok()
        .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_default();
    Err(ApiError { status, message }.into())
}

fn describe_send_error(e: reqwest::Error) -> anyhow::Error {
    let mut msg = e.to_string();
    let mut source = std::error::Error::source(&e);
    while let Some(s) = source {
        msg.push_str(": ");
        msg.push_str(&s.to_string());
        source = s.source();
    }
    anyhow!("cannot reach darkey-api: {msg}")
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
}
