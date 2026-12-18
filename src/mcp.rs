//! `darkey mcp`: MCP server over stdio. No tool ever returns a secret value in clear.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method};
use bytes::Bytes;
use futures_util::StreamExt;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig};
use rmcp::{ErrorData, ServerHandler, ServiceExt, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

use crate::client::DarkeyClient;
use crate::proxy::{Proxy, SecretSource};
use crate::run::run_captured;

const MAX_OUTPUT: usize = 256 * 1024;
const DEFAULT_TIMEOUT_SECS: u64 = 120;
const MAX_TIMEOUT_SECS: u64 = 1800;

struct Ctx {
    client: DarkeyClient,
    token: Zeroizing<String>,
    default_project: Option<String>,
    proxy: Proxy,
}

#[derive(Clone)]
pub struct DarkeyMcp {
    ctx: Arc<Ctx>,
    tool_router: ToolRouter<Self>,
}

#[derive(Deserialize, JsonSchema)]
pub struct ListSecretsArgs {
    /// Project id. Defaults to the project configured for this server.
    project: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct RunArgs {
    /// Shell command to run (`sh -c` on Unix). Secrets are available as environment variables
    /// named after them, e.g. `$OPENAI_API_KEY`.
    command: String,
    /// Project id. Defaults to the project configured for this server.
    project: Option<String>,
    /// Only inject these secrets. Default: every secret of the project.
    only: Option<Vec<String>>,
    /// Working directory.
    cwd: Option<String>,
    /// Kill the command after this many seconds (default 120, max 1800).
    timeout_secs: Option<u64>,
}

#[derive(Deserialize, JsonSchema)]
pub struct HttpArgs {
    /// Proxy path: a route prefix followed by the upstream path, e.g.
    /// `/openai/v1/models` or `/github/user`. Call list_secrets to see the routes.
    path: String,
    /// HTTP method, default GET.
    method: Option<String>,
    /// Extra request headers. Authentication headers are added by Darkey.
    headers: Option<BTreeMap<String, String>>,
    /// Request body (sent as is).
    body: Option<String>,
    /// Project id. Defaults to the project configured for this server.
    project: Option<String>,
}

fn text(s: impl Into<String>) -> CallToolResult {
    CallToolResult::success(vec![ContentBlock::text(s)])
}

fn failure(s: impl Into<String>) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(s)])
}

impl DarkeyMcp {
    pub fn new(
        client: DarkeyClient,
        token: Zeroizing<String>,
        default_project: Option<String>,
        proxy: Proxy,
    ) -> Self {
        Self {
            ctx: Arc::new(Ctx {
                client,
                token,
                default_project,
                proxy,
            }),
            tool_router: Self::tool_router(),
        }
    }

    fn project(&self, p: Option<String>) -> Result<String, CallToolResult> {
        p.or_else(|| self.ctx.default_project.clone())
            .ok_or_else(|| {
                failure("no project given and no default project configured (pass `project`)")
            })
    }
}

#[tool_router]
impl DarkeyMcp {
    #[tool(
        description = "List the names of the secrets available in a project, and the HTTP proxy routes. Never returns values."
    )]
    async fn list_secrets(
        &self,
        Parameters(args): Parameters<ListSecretsArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let project = match self.project(args.project) {
            Ok(p) => p,
            Err(e) => return Ok(e),
        };
        let secrets = match self
            .ctx
            .client
            .resolve(&self.ctx.token, &project, &[])
            .await
        {
            Ok(s) => s,
            Err(e) => return Ok(failure(e.to_string())),
        };
        let routes: Vec<_> = self
            .ctx
            .proxy
            .table()
            .routes()
            .iter()
            .map(|r| {
                json!({
                    "prefix": r.prefix,
                    "upstream": r.upstream().as_str(),
                    "secrets": r.secret_names(),
                })
            })
            .collect();
        let out = json!({ "project": project, "secrets": secrets.names(), "http_routes": routes });
        Ok(text(serde_json::to_string_pretty(&out).unwrap_or_default()))
    }

    #[tool(
        description = "Run a shell command with the project's secrets in its environment. Returns exit code and output; any secret value in the output (also base64 or URL-encoded) is replaced by [darkey:NAME]."
    )]
    async fn run_with_secrets(
        &self,
        Parameters(args): Parameters<RunArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let project = match self.project(args.project) {
            Ok(p) => p,
            Err(e) => return Ok(e),
        };
        let only = args.only.unwrap_or_default();
        let secrets = match self
            .ctx
            .client
            .resolve(&self.ctx.token, &project, &only)
            .await
        {
            Ok(s) => s,
            Err(e) => return Ok(failure(e.to_string())),
        };
        let timeout = args
            .timeout_secs
            .unwrap_or(DEFAULT_TIMEOUT_SECS)
            .clamp(1, MAX_TIMEOUT_SECS);
        match run_captured(
            &secrets,
            &args.command,
            args.cwd.as_deref(),
            Duration::from_secs(timeout),
            MAX_OUTPUT,
        )
        .await
        {
            Ok(c) => {
                let out = json!({
                    "exit_code": c.exit_code,
                    "timed_out": c.timed_out,
                    "stdout": c.stdout,
                    "stderr": c.stderr,
                });
                Ok(text(serde_json::to_string_pretty(&out).unwrap_or_default()))
            }
            Err(e) => Ok(failure(e.to_string())),
        }
    }

    #[tool(
        description = "Send an HTTP request through Darkey's proxy: the path starts with a route prefix (e.g. /openai/v1/models), Darkey adds the credentials and only contacts that route's host. The response is masked."
    )]
    async fn http_request_with_secret(
        &self,
        Parameters(args): Parameters<HttpArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let project = match self.project(args.project) {
            Ok(p) => p,
            Err(e) => return Ok(e),
        };
        let method = match Method::from_bytes(args.method.as_deref().unwrap_or("GET").as_bytes()) {
            Ok(m) => m,
            Err(_) => return Ok(failure("invalid HTTP method")),
        };
        let mut headers = HeaderMap::new();
        for (k, v) in args.headers.unwrap_or_default() {
            match (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(&v),
            ) {
                (Ok(k), Ok(v)) => {
                    headers.append(k, v);
                }
                _ => return Ok(failure(format!("invalid header {k}"))),
            }
        }
        let source = SecretSource::Remote {
            client: self.ctx.client.clone(),
            token: self.ctx.token.clone(),
            project,
        };
        let path = if args.path.starts_with('/') {
            args.path
        } else {
            format!("/{}", args.path)
        };
        let res = match self
            .ctx
            .proxy
            .forward_with(
                &source,
                method,
                &path,
                &headers,
                Bytes::from(args.body.unwrap_or_default()),
            )
            .await
        {
            Ok(r) => r,
            Err(e) => return Ok(failure(e.to_string())),
        };
        let mut body = Vec::new();
        let mut truncated = false;
        let mut stream = res.body;
        while let Some(chunk) = stream.next().await {
            match chunk {
                Ok(c) if body.len() < MAX_OUTPUT => body.extend_from_slice(&c),
                Ok(_) => truncated = true,
                Err(e) => return Ok(failure(format!("reading the response: {e}"))),
            }
        }
        if body.len() > MAX_OUTPUT {
            body.truncate(MAX_OUTPUT);
            truncated = true;
        }
        let headers: BTreeMap<_, _> = res
            .headers
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_owned(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        let out = json!({
            "status": res.status.as_u16(),
            "headers": headers,
            "body": String::from_utf8_lossy(&body),
            "truncated": truncated,
        });
        Ok(text(serde_json::to_string_pretty(&out).unwrap_or_default()))
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for DarkeyMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("darkey", env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "Darkey lets you use secrets (API keys) without seeing them. Prefer \
                 http_request_with_secret for HTTP APIs; use run_with_secrets for commands that \
                 read keys from the environment. Values are never returned: they appear as \
                 [darkey:NAME].",
            )
    }
}

pub async fn serve(server: DarkeyMcp) -> Result<()> {
    let running = server.serve(rmcp::transport::stdio()).await?;
    running.waiting().await?;
    Ok(())
}
