//! `darkey proxy`: a local HTTP proxy that adds credentials to requests bound for an allowlisted
//! upstream. The agent only ever talks to `127.0.0.1` and never holds the key.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use crate::client::{DarkeyClient, is_loopback};
use crate::mask::{MaskStream, Masker};
use crate::secrets::Secrets;

pub const MAX_REQUEST_BODY: usize = 32 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    /// Path prefix on the proxy, e.g. `/openai`.
    pub prefix: String,
    /// Base URL of the upstream, e.g. `https://api.openai.com`. The only host this route
    /// ever forwards to.
    pub upstream: String,
    /// Headers to add; `{{NAME}}` is replaced by the secret `NAME`.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

fn preset(prefix: &str, upstream: &str, header: &str, template: &str) -> RouteConfig {
    RouteConfig {
        prefix: prefix.into(),
        upstream: upstream.into(),
        headers: BTreeMap::from([(header.into(), template.into())]),
    }
}

pub fn presets() -> Vec<(&'static str, RouteConfig)> {
    vec![
        (
            "openai",
            preset(
                "/openai",
                "https://api.openai.com",
                "Authorization",
                "Bearer {{OPENAI_API_KEY}}",
            ),
        ),
        (
            "anthropic",
            preset(
                "/anthropic",
                "https://api.anthropic.com",
                "x-api-key",
                "{{ANTHROPIC_API_KEY}}",
            ),
        ),
        (
            "github",
            preset(
                "/github",
                "https://api.github.com",
                "Authorization",
                "Bearer {{GITHUB_TOKEN}}",
            ),
        ),
        (
            "stripe",
            preset(
                "/stripe",
                "https://api.stripe.com",
                "Authorization",
                "Bearer {{STRIPE_SECRET_KEY}}",
            ),
        ),
    ]
}

#[derive(Debug)]
pub struct Route {
    pub prefix: String,
    upstream: Url,
    headers: Vec<(HeaderName, String)>,
    names: Vec<String>,
}

impl Route {
    pub fn new(c: &RouteConfig) -> Result<Self> {
        let prefix = c.prefix.trim_end_matches('/').to_owned();
        if !prefix.starts_with('/')
            || prefix.len() < 2
            || prefix.contains(['?', '#', '%'])
            || prefix.split('/').any(|s| s == "..")
        {
            bail!("route prefix {:?} must look like /name", c.prefix);
        }
        let upstream = Url::parse(&c.upstream)
            .with_context(|| format!("route {prefix}: invalid upstream {}", c.upstream))?;
        let host = upstream
            .host_str()
            .with_context(|| format!("route {prefix}: upstream has no host"))?;
        match upstream.scheme() {
            "https" => {}
            "http" if is_loopback(host) => {}
            _ => bail!("route {prefix}: upstream must be https:// (http:// only for localhost)"),
        }
        if !upstream.username().is_empty()
            || upstream.password().is_some()
            || upstream.query().is_some()
            || upstream.fragment().is_some()
        {
            bail!("route {prefix}: upstream must not contain credentials, query or fragment");
        }
        let mut headers = Vec::new();
        let mut names = Vec::new();
        for (name, template) in &c.headers {
            let header = HeaderName::from_bytes(name.as_bytes())
                .with_context(|| format!("route {prefix}: invalid header name {name}"))?;
            for n in template_names(template)? {
                if !names.contains(&n) {
                    names.push(n);
                }
            }
            headers.push((header, template.clone()));
        }
        Ok(Self {
            prefix,
            upstream,
            headers,
            names,
        })
    }

    pub fn upstream(&self) -> &Url {
        &self.upstream
    }

    pub fn secret_names(&self) -> &[String] {
        &self.names
    }

    /// Builds the upstream URL for `rest` (the path after the prefix, plus query), refusing
    /// anything that would land on another host or outside the upstream base path.
    fn target(&self, rest: &str) -> Result<Url, ProxyError> {
        let (path, query) = match rest.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (rest, None),
        };
        let lowered = path.to_ascii_lowercase();
        if path.split('/').any(|s| s == ".." || s == ".")
            || lowered.contains("%2e")
            || lowered.contains("%2f")
            || lowered.contains("%5c")
            || path.contains('\\')
        {
            return Err(ProxyError::new(StatusCode::BAD_REQUEST, "path not allowed"));
        }
        let base = self.upstream.as_str().trim_end_matches('/');
        let mut s = format!("{base}{path}");
        if let Some(q) = query {
            s.push('?');
            s.push_str(q);
        }
        let url = Url::parse(&s)
            .map_err(|_| ProxyError::new(StatusCode::BAD_REQUEST, "invalid request path"))?;
        let base_path = self.upstream.path().trim_end_matches('/');
        if url.scheme() != self.upstream.scheme()
            || url.host() != self.upstream.host()
            || url.port_or_known_default() != self.upstream.port_or_known_default()
            || !url.username().is_empty()
            || url.password().is_some()
            || !url.path().starts_with(base_path)
        {
            return Err(ProxyError::new(StatusCode::FORBIDDEN, "host not allowed"));
        }
        Ok(url)
    }
}

/// Secret names referenced as `{{NAME}}` in a header template.
fn template_names(template: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let end = after
            .find("}}")
            .with_context(|| format!("unclosed {{{{ in header template {template:?}"))?;
        let name = after[..end].trim();
        let valid = name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_uppercase() || c == '_')
            && name
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
        if !valid {
            bail!("invalid secret name {name:?} in header template");
        }
        out.push(name.to_owned());
        rest = &after[end + 2..];
    }
    Ok(out)
}

fn render(template: &str, secrets: &Secrets) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::new());
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after
            .find("}}")
            .expect("validated when the route was built");
        out.push_str(secrets.get(after[..end].trim()).unwrap_or_default());
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}

#[derive(Debug)]
pub struct RouteTable(Vec<Route>);

impl RouteTable {
    /// `enabled_presets`: `None` enables every preset. Custom routes replace a preset with the
    /// same prefix.
    pub fn new(enabled_presets: Option<&[String]>, custom: &[RouteConfig]) -> Result<Self> {
        let mut routes: Vec<Route> = Vec::new();
        for c in custom {
            let r = Route::new(c)?;
            if routes.iter().any(|x| x.prefix == r.prefix) {
                bail!("two routes use the prefix {}", r.prefix);
            }
            routes.push(r);
        }
        let all = presets();
        if let Some(enabled) = enabled_presets {
            for name in enabled {
                if !all.iter().any(|(n, _)| n == name) {
                    bail!(
                        "unknown preset {name} (available: {})",
                        all.iter().map(|(n, _)| *n).collect::<Vec<_>>().join(", ")
                    );
                }
            }
        }
        for (name, c) in all {
            let on = enabled_presets.is_none_or(|e| e.iter().any(|n| n == name));
            if on && !routes.iter().any(|r| r.prefix == c.prefix) {
                routes.push(Route::new(&c)?);
            }
        }
        routes.sort_by_key(|r| std::cmp::Reverse(r.prefix.len()));
        Ok(Self(routes))
    }

    pub fn routes(&self) -> &[Route] {
        &self.0
    }

    /// Longest prefix that matches on a path segment boundary.
    pub fn find<'a>(&self, path_and_query: &'a str) -> Option<(&Route, &'a str)> {
        self.0.iter().find_map(|r| {
            let rest = path_and_query.strip_prefix(r.prefix.as_str())?;
            (rest.is_empty() || rest.starts_with('/') || rest.starts_with('?')).then_some((r, rest))
        })
    }

    pub fn resolve_target(&self, path_and_query: &str) -> Result<(&Route, Url), ProxyError> {
        let (route, rest) = self.find(path_and_query).ok_or_else(|| {
            ProxyError::new(
                StatusCode::NOT_FOUND,
                format!(
                    "no route for this path; routes: {}",
                    self.0
                        .iter()
                        .map(|r| r.prefix.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )
        })?;
        let rest = if rest.starts_with('?') {
            format!("/{rest}")
        } else {
            rest.to_owned()
        };
        Ok((route, route.target(&rest)?))
    }
}

pub enum SecretSource {
    Remote {
        client: DarkeyClient,
        token: Zeroizing<String>,
        project: String,
    },
    Static(Secrets),
}

impl SecretSource {
    async fn get(&self, names: &[String]) -> Result<Secrets> {
        match self {
            SecretSource::Remote {
                client,
                token,
                project,
            } => {
                if names.is_empty() {
                    return Ok(Secrets::default());
                }
                let resolved = client.resolve(token, project, names).await?;
                // File secrets are paths for `darkey run`, not header values.
                if let Some(file) = names.iter().find(|n| resolved.files.contains_key(*n)) {
                    bail!("secret {file} is a file secret; the proxy only injects text secrets");
                }
                Ok(resolved.secrets)
            }
            SecretSource::Static(s) => {
                if let Some(missing) = names.iter().find(|n| s.get(n).is_none()) {
                    bail!("secret {missing} not found");
                }
                Ok(Secrets::from_pairs(names.iter().map(|n| {
                    (n.clone(), s.get(n).unwrap_or_default().to_owned())
                })))
            }
        }
    }
}

#[derive(Debug)]
pub struct ProxyError {
    pub status: StatusCode,
    pub message: String,
}

impl ProxyError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ProxyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.status, self.message)
    }
}

impl IntoResponse for ProxyError {
    fn into_response(self) -> Response {
        let body = serde_json::json!({ "error": format!("darkey proxy: {}", self.message) });
        (self.status, axum::Json(body)).into_response()
    }
}

pub type BodyStream = Pin<Box<dyn Stream<Item = std::io::Result<Bytes>> + Send>>;

pub struct ProxyResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: BodyStream,
}

pub struct Proxy {
    table: RouteTable,
    http: reqwest::Client,
    source: SecretSource,
}

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

impl Proxy {
    pub fn new(table: RouteTable, source: SecretSource) -> Result<Self> {
        let http = reqwest::Client::builder()
            // A redirect could carry the injected header to another host.
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(15))
            .read_timeout(Duration::from_secs(300))
            .user_agent(concat!("darkey-proxy/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            table,
            http,
            source,
        })
    }

    pub fn table(&self) -> &RouteTable {
        &self.table
    }

    pub async fn forward(
        &self,
        method: Method,
        path_and_query: &str,
        incoming: &HeaderMap,
        body: Bytes,
    ) -> Result<ProxyResponse, ProxyError> {
        self.forward_with(&self.source, method, path_and_query, incoming, body)
            .await
    }

    /// Like [`Proxy::forward`], with secrets from another source (MCP calls pick a project).
    pub async fn forward_with(
        &self,
        source: &SecretSource,
        method: Method,
        path_and_query: &str,
        incoming: &HeaderMap,
        body: Bytes,
    ) -> Result<ProxyResponse, ProxyError> {
        if method == Method::CONNECT {
            return Err(ProxyError::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "CONNECT is not supported",
            ));
        }
        let (route, url) = self.table.resolve_target(path_and_query)?;
        let secrets = source
            .get(&route.names)
            .await
            .map_err(|e| ProxyError::new(StatusCode::BAD_GATEWAY, e.to_string()))?;

        let mut headers = HeaderMap::new();
        for (name, value) in incoming {
            let n = name.as_str();
            if HOP_BY_HOP.contains(&n)
                || n.starts_with("x-darkey-")
                || name == header::HOST
                || name == header::AUTHORIZATION
                || name == header::CONTENT_LENGTH
                || name == header::ACCEPT_ENCODING
                || name == header::ORIGIN
                || route.headers.iter().any(|(h, _)| h == name)
            {
                continue;
            }
            headers.append(name.clone(), value.clone());
        }
        for (name, template) in &route.headers {
            let rendered = render(template, &secrets);
            let mut value = HeaderValue::from_str(&rendered).map_err(|_| {
                ProxyError::new(
                    StatusCode::BAD_GATEWAY,
                    format!("secret for header {name} is not a valid header value"),
                )
            })?;
            value.set_sensitive(true);
            headers.insert(name.clone(), value);
        }

        let res = self
            .http
            .request(method, url)
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(|e| {
                ProxyError::new(
                    StatusCode::BAD_GATEWAY,
                    format!("upstream request failed: {}", without_url(e)),
                )
            })?;

        if res.headers().contains_key(header::CONTENT_ENCODING) {
            return Err(ProxyError::new(
                StatusCode::BAD_GATEWAY,
                "upstream used a content encoding darkey cannot decode, so it cannot mask the response",
            ));
        }
        let masker = Masker::new(&secrets);
        let status = res.status();
        let mut out_headers = HeaderMap::new();
        for (name, value) in res.headers() {
            if HOP_BY_HOP.contains(&name.as_str()) || name == header::CONTENT_LENGTH {
                continue;
            }
            if let Ok(v) = HeaderValue::from_bytes(&masker.mask(value.as_bytes())) {
                out_headers.append(name.clone(), v);
            }
        }
        Ok(ProxyResponse {
            status,
            headers: out_headers,
            body: mask_body(res.bytes_stream(), masker),
        })
    }
}

fn without_url(e: reqwest::Error) -> String {
    let e = e.without_url();
    let mut msg = e.to_string();
    let mut source = std::error::Error::source(&e);
    while let Some(s) = source {
        msg.push_str(": ");
        msg.push_str(&s.to_string());
        source = s.source();
    }
    msg
}

fn mask_body<S>(upstream: S, masker: Arc<Masker>) -> BodyStream
where
    S: Stream<Item = reqwest::Result<Bytes>> + Send + Unpin + 'static,
{
    Box::pin(futures_util::stream::unfold(
        (upstream, Some(MaskStream::new(masker))),
        |(mut up, ms)| async move {
            let mut ms = ms?;
            match up.next().await {
                Some(Ok(chunk)) => {
                    let out = Bytes::from(ms.push(&chunk));
                    Some((Ok(out), (up, Some(ms))))
                }
                Some(Err(e)) => Some((Err(std::io::Error::other(without_url(e))), (up, None))),
                None => Some((Ok(Bytes::from(ms.finish())), (up, None))),
            }
        },
    ))
}

/// Only requests addressed to a loopback name are served, which defeats DNS rebinding from a
/// web page; browsers' cross-origin requests are refused too.
fn local_request(headers: &HeaderMap) -> Result<(), ProxyError> {
    let host_ok = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| Url::parse(&format!("http://{h}")).ok())
        .and_then(|u| u.host_str().map(is_loopback))
        .unwrap_or(false);
    if !host_ok {
        return Err(ProxyError::new(
            StatusCode::FORBIDDEN,
            "Host must be localhost or 127.0.0.1",
        ));
    }
    if let Some(origin) = headers.get(header::ORIGIN) {
        let local = origin
            .to_str()
            .ok()
            .and_then(|o| Url::parse(o).ok())
            .and_then(|u| u.host_str().map(is_loopback))
            .unwrap_or(false);
        if !local {
            return Err(ProxyError::new(
                StatusCode::FORBIDDEN,
                "cross-origin browser requests are refused",
            ));
        }
    }
    Ok(())
}

async fn handle(State(proxy): State<Arc<Proxy>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    if let Err(e) = local_request(&parts.headers) {
        return e.into_response();
    }
    let body = match axum::body::to_bytes(body, MAX_REQUEST_BODY).await {
        Ok(b) => b,
        Err(_) => {
            return ProxyError::new(StatusCode::PAYLOAD_TOO_LARGE, "request body too large")
                .into_response();
        }
    };
    let pq = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    match proxy.forward(parts.method, pq, &parts.headers, body).await {
        Ok(r) => {
            let mut res = Response::new(Body::from_stream(r.body));
            *res.status_mut() = r.status;
            *res.headers_mut() = r.headers;
            res
        }
        Err(e) => e.into_response(),
    }
}

pub fn router(proxy: Arc<Proxy>) -> Router {
    Router::new().fallback(handle).with_state(proxy)
}

pub async fn serve(proxy: Arc<Proxy>, listen: SocketAddr) -> Result<()> {
    if !listen.ip().is_loopback() {
        bail!("the proxy only listens on a loopback address (127.0.0.1 or ::1)");
    }
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding {listen}"))?;
    eprintln!("darkey proxy listening on http://{listen}");
    for r in proxy.table().routes() {
        eprintln!(
            "  {}/*  ->  {}  ({})",
            r.prefix,
            r.upstream(),
            r.secret_names().join(", ")
        );
    }
    axum::serve(listener, router(proxy))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> RouteTable {
        RouteTable::new(
            None,
            &[RouteConfig {
                prefix: "/internal".into(),
                upstream: "https://api.example.com/v2/".into(),
                headers: BTreeMap::from([("X-Key".into(), "k={{INTERNAL_KEY}}".into())]),
            }],
        )
        .unwrap()
    }

    fn target(t: &RouteTable, p: &str) -> Result<String, StatusCode> {
        t.resolve_target(p)
            .map(|(_, u)| u.to_string())
            .map_err(|e| e.status)
    }

    #[test]
    fn presets_map_to_their_hosts() {
        let t = table();
        assert_eq!(
            target(&t, "/openai/v1/chat/completions?x=1").unwrap(),
            "https://api.openai.com/v1/chat/completions?x=1"
        );
        assert_eq!(
            target(&t, "/anthropic/v1/messages").unwrap(),
            "https://api.anthropic.com/v1/messages"
        );
        assert_eq!(
            target(&t, "/github/user").unwrap(),
            "https://api.github.com/user"
        );
        assert_eq!(
            target(&t, "/internal/items").unwrap(),
            "https://api.example.com/v2/items"
        );
    }

    #[test]
    fn unknown_prefixes_are_refused() {
        let t = table();
        assert_eq!(target(&t, "/evil/x"), Err(StatusCode::NOT_FOUND));
        assert_eq!(target(&t, "/openaiX/v1"), Err(StatusCode::NOT_FOUND));
        assert_eq!(target(&t, "/"), Err(StatusCode::NOT_FOUND));
    }

    #[test]
    fn host_cannot_be_escaped() {
        let t = table();
        for p in [
            "/openai//evil.com/x",
            "/openai/@evil.com/x",
            "/openai/../x",
            "/openai/%2e%2e/x",
            "/openai/%2fevil.com",
            "/openai/\\evil.com",
            "/internal/../admin",
        ] {
            match t.resolve_target(p) {
                Ok((_, u)) => {
                    let host = u.host_str().unwrap();
                    assert!(
                        host == "api.openai.com" || host == "api.example.com",
                        "{p} -> {u}"
                    );
                    assert!(
                        host != "api.example.com" || u.path().starts_with("/v2/"),
                        "{p} -> {u}"
                    );
                }
                Err(e) => assert!(e.status.is_client_error(), "{p}"),
            }
        }
    }

    #[test]
    fn upstream_must_be_https_unless_local() {
        let bad = RouteConfig {
            prefix: "/x".into(),
            upstream: "http://api.example.com".into(),
            headers: BTreeMap::new(),
        };
        assert!(Route::new(&bad).is_err());
        let local = RouteConfig {
            upstream: "http://127.0.0.1:9999".into(),
            ..bad.clone()
        };
        assert!(Route::new(&local).is_ok());
        let creds = RouteConfig {
            upstream: "https://user:pw@api.example.com".into(),
            ..bad.clone()
        };
        assert!(Route::new(&creds).is_err());
        let prefix = RouteConfig {
            prefix: "x".into(),
            upstream: "https://api.example.com".into(),
            ..bad
        };
        assert!(Route::new(&prefix).is_err());
    }

    #[test]
    fn templates() {
        assert_eq!(
            template_names("Bearer {{A_KEY}} and {{ B2 }}").unwrap(),
            vec!["A_KEY", "B2"]
        );
        assert!(template_names("{{lower}}").is_err());
        assert!(template_names("{{OPEN").is_err());
        let s = Secrets::from_pairs([("A_KEY".into(), "v1".into())]);
        assert_eq!(&*render("Bearer {{A_KEY}}!", &s), "Bearer v1!");
    }

    #[test]
    fn preset_selection() {
        let t = RouteTable::new(Some(&["github".into()]), &[]).unwrap();
        assert_eq!(t.routes().len(), 1);
        assert!(RouteTable::new(Some(&["nope".into()]), &[]).is_err());
    }

    #[test]
    fn dns_rebinding_and_browsers_are_refused() {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_static("127.0.0.1:7777"));
        assert!(local_request(&h).is_ok());
        h.insert(header::HOST, HeaderValue::from_static("localhost"));
        assert!(local_request(&h).is_ok());
        h.insert(header::ORIGIN, HeaderValue::from_static("https://evil.com"));
        assert!(local_request(&h).is_err());
        h.remove(header::ORIGIN);
        h.insert(header::HOST, HeaderValue::from_static("evil.com:7777"));
        assert!(local_request(&h).is_err());
    }
}
