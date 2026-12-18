//! `darkey` CLI: `run`, local injection proxy, MCP server, and a few owner commands.

use std::io::{IsTerminal, Read};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use darkey_cli::client::DarkeyClient;
use darkey_cli::config::{self, Config};
use darkey_cli::proxy::{Proxy, RouteTable, SecretSource};
use darkey_cli::{mcp, proxy, run};
use reqwest::Method;
use serde_json::{Value, json};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "darkey",
    version,
    about = "Secrets for AI agents, never shown in clear"
)]
struct Cli {
    /// Configuration file [default: ~/.config/darkey/config.toml, or $DARKEY_CONFIG]
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Save the server, its certificate fingerprint and an agent token
    Login {
        /// darkey-api URL, e.g. https://127.0.0.1:7700
        #[arg(long)]
        server: String,
        /// SHA-256 fingerprint of the server certificate, printed by darkey-api at startup.
        /// Without it, the certificate must be signed by a trusted authority.
        #[arg(long)]
        fingerprint: Option<String>,
        /// Agent token (dk_agent_...). Prompted for when omitted, which keeps it out of the
        /// shell history.
        #[arg(long)]
        token: Option<String>,
        /// Read the agent token from standard input
        #[arg(long, conflicts_with = "token")]
        token_stdin: bool,
        /// Default project id for run, proxy and mcp
        #[arg(long)]
        project: Option<String>,
    },
    /// Forget the saved tokens
    Logout,
    /// Show the configuration and check the connection to the server
    Status,
    /// Run a command with a project's secrets in its environment only, masking its output
    Run {
        /// Project id [default: from the configuration]
        #[arg(long)]
        project: Option<String>,
        /// Only inject this secret (repeatable)
        #[arg(long = "only", value_name = "NAME")]
        only: Vec<String>,
        #[arg(last = true, required = true, value_name = "CMD")]
        cmd: Vec<String>,
    },
    /// Local HTTP proxy that adds credentials to requests for allowlisted hosts
    Proxy {
        #[arg(long, default_value = "127.0.0.1:7777")]
        listen: SocketAddr,
        /// Project id [default: from the configuration]
        #[arg(long)]
        project: Option<String>,
    },
    /// MCP server over stdio (list_secrets, run_with_secrets, http_request_with_secret)
    Mcp {
        /// Default project id for the tools [default: from the configuration]
        #[arg(long)]
        project: Option<String>,
    },
    /// Vault owner session
    #[command(subcommand)]
    Owner(OwnerCmd),
    /// Manage projects (owner)
    #[command(subcommand)]
    Projects(ProjectsCmd),
    /// Manage secrets (owner). Values are never printed.
    #[command(subcommand)]
    Secrets(SecretsCmd),
    /// Manage agent tokens (owner)
    #[command(subcommand)]
    Agents(AgentsCmd),
}

#[derive(Subcommand)]
enum OwnerCmd {
    /// Create the vault; prints the recovery phrase once
    Init,
    /// Unlock the vault with the master password and save an owner session
    Unlock,
    /// Lock the vault on the server and forget the owner session
    Lock,
}

#[derive(Subcommand)]
enum ProjectsCmd {
    List,
    Create { name: String },
    Delete { id: String },
}

#[derive(Subcommand)]
enum SecretsCmd {
    List {
        #[arg(long)]
        project: Option<String>,
    },
    /// Set a secret. The value is read from standard input or a hidden prompt, never from
    /// the command line.
    Set {
        #[arg(long)]
        project: Option<String>,
        name: String,
    },
    Rm {
        #[arg(long)]
        project: Option<String>,
        name: String,
    },
}

#[derive(Subcommand)]
enum AgentsCmd {
    List,
    /// Create an agent token; it is printed once
    Create {
        #[arg(long)]
        name: String,
        /// Project id the agent may use (repeatable)
        #[arg(long = "project", required = true)]
        projects: Vec<String>,
        /// Lifetime in seconds
        #[arg(long)]
        ttl_secs: Option<i64>,
    },
    Revoke {
        id: String,
    },
}

struct Settings {
    path: PathBuf,
    config: Config,
}

impl Settings {
    fn load(path: Option<PathBuf>) -> Result<Self> {
        let path = match path {
            Some(p) => p,
            None => config::default_path()?,
        };
        let config = Config::load(&path)?;
        Ok(Self { path, config })
    }

    fn server(&self) -> Result<String> {
        std::env::var("DARKEY_SERVER")
            .ok()
            .or_else(|| self.config.server.clone())
            .context("no server configured: run `darkey login --server URL ...`")
    }

    fn fingerprint(&self) -> Option<String> {
        std::env::var("DARKEY_FINGERPRINT")
            .ok()
            .or_else(|| self.config.fingerprint.clone())
    }

    fn client(&self) -> Result<DarkeyClient> {
        DarkeyClient::new(&self.server()?, self.fingerprint().as_deref())
    }

    fn agent_token(&self) -> Result<Zeroizing<String>> {
        if let Ok(t) = std::env::var("DARKEY_TOKEN") {
            return Ok(Zeroizing::new(t));
        }
        self.config
            .token
            .clone()
            .context("no agent token configured: run `darkey login`")
    }

    fn owner_token(&self) -> Result<Zeroizing<String>> {
        self.config
            .owner_token
            .clone()
            .context("no owner session: run `darkey owner unlock`")
    }

    fn project(&self, flag: Option<String>) -> Result<String> {
        flag.or_else(|| std::env::var("DARKEY_PROJECT").ok())
            .or_else(|| self.config.project.clone())
            .context("no project: pass --project ID or set `project` in the configuration")
    }

    fn save(&self) -> Result<()> {
        self.config.save(&self.path)
    }
}

fn read_token(token: Option<String>, from_stdin: bool) -> Result<Zeroizing<String>> {
    let t = match token {
        Some(t) => Zeroizing::new(t),
        None if from_stdin || !std::io::stdin().is_terminal() => {
            let mut s = Zeroizing::new(String::new());
            std::io::stdin().read_to_string(&mut s)?;
            Zeroizing::new(s.trim().to_owned())
        }
        None => Zeroizing::new(
            rpassword::prompt_password("Agent token: ")?
                .trim()
                .to_owned(),
        ),
    };
    if !t.starts_with("dk_agent_") {
        bail!("an agent token starts with dk_agent_");
    }
    Ok(t)
}

/// Reads a secret value from a pipe, or from a hidden prompt on a terminal.
fn read_value(prompt: &str) -> Result<Zeroizing<String>> {
    if std::io::stdin().is_terminal() {
        return Ok(Zeroizing::new(rpassword::prompt_password(prompt)?));
    }
    let mut s = Zeroizing::new(String::new());
    std::io::stdin().read_to_string(&mut s)?;
    let trimmed = s.strip_suffix('\n').unwrap_or(&s);
    let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
    Ok(Zeroizing::new(trimmed.to_owned()))
}

fn print_rows(v: &Value, cols: &[&str]) {
    for row in v.as_array().into_iter().flatten() {
        let cells: Vec<String> = cols
            .iter()
            .map(|c| match &row[*c] {
                Value::String(s) => s.clone(),
                Value::Null => "-".into(),
                other => other.to_string(),
            })
            .collect();
        println!("{}", cells.join("\t"));
    }
}

async fn login(
    s: &mut Settings,
    server: String,
    fingerprint: Option<String>,
    token: Option<String>,
    token_stdin: bool,
    project: Option<String>,
) -> Result<()> {
    if let Some(fp) = &fingerprint {
        darkey_cli::tls::parse_fingerprint(fp)?;
    }
    let client = DarkeyClient::new(&server, fingerprint.as_deref())?;
    client.health().await.map_err(|e| {
        if fingerprint.is_none() {
            e.context("for a local server with a self-signed certificate, pass --fingerprint (darkey-api prints it at startup)")
        } else {
            e
        }
    })?;
    let token = read_token(token, token_stdin)?;
    s.config.server = Some(server.clone());
    s.config.fingerprint = fingerprint
        .map(|f| {
            darkey_cli::tls::parse_fingerprint(&f).map(|b| darkey_cli::tls::fingerprint_hex(&b))
        })
        .transpose()?;
    s.config.token = Some(token);
    if project.is_some() {
        s.config.project = project;
    }
    s.save()?;
    eprintln!(
        "Logged in to {server} ({}). Configuration saved to {}",
        if s.config.fingerprint.is_some() {
            "certificate pinned"
        } else {
            "certificate checked against trusted authorities"
        },
        s.path.display()
    );
    Ok(())
}

async fn status(s: &Settings) -> Result<()> {
    println!("config:      {}", s.path.display());
    println!(
        "server:      {}",
        s.server().unwrap_or_else(|_| "(not set)".into())
    );
    println!(
        "certificate: {}",
        match s.fingerprint() {
            Some(fp) => format!("pinned sha256 {fp}"),
            None => "trusted authorities".into(),
        }
    );
    println!(
        "agent token: {}",
        if s.agent_token().is_ok() {
            "set"
        } else {
            "not set"
        }
    );
    println!(
        "owner:       {}",
        if s.config.owner_token.is_some() {
            "session saved"
        } else {
            "no session"
        }
    );
    println!(
        "project:     {}",
        s.project(None).unwrap_or_else(|_| "(not set)".into())
    );
    let client = s.client()?;
    client.health().await?;
    let v = client.vault_status().await?;
    println!(
        "vault:       reachable, {}, {}",
        if v.initialized {
            "initialized"
        } else {
            "not initialized"
        },
        if v.unlocked { "unlocked" } else { "locked" }
    );
    Ok(())
}

async fn owner(s: &mut Settings, cmd: OwnerCmd) -> Result<()> {
    let client = s.client()?;
    match cmd {
        OwnerCmd::Init => {
            let pw = Zeroizing::new(rpassword::prompt_password("New master password: ")?);
            let again = Zeroizing::new(rpassword::prompt_password("Repeat: ")?);
            if pw != again {
                bail!("the passwords differ");
            }
            let v = client
                .call(
                    Method::POST,
                    "/v1/vault/init",
                    None,
                    Some(json!({ "password": pw.as_str() })),
                )
                .await?;
            s.config.owner_token = v["token"].as_str().map(|t| Zeroizing::new(t.to_owned()));
            s.save()?;
            eprintln!("Recovery phrase (shown once, write it down):");
            println!("{}", v["recovery_phrase"].as_str().unwrap_or_default());
        }
        OwnerCmd::Unlock => {
            let pw = Zeroizing::new(rpassword::prompt_password("Master password: ")?);
            let v = client
                .call(
                    Method::POST,
                    "/v1/vault/unlock",
                    None,
                    Some(json!({ "password": pw.as_str() })),
                )
                .await?;
            s.config.owner_token = Some(Zeroizing::new(
                v["token"]
                    .as_str()
                    .context("no token in the response")?
                    .to_owned(),
            ));
            s.save()?;
            eprintln!("Vault unlocked; owner session saved (valid 12 h).");
        }
        OwnerCmd::Lock => {
            let token = s.owner_token()?;
            client
                .call(Method::POST, "/v1/vault/lock", Some(&token), None)
                .await?;
            s.config.owner_token = None;
            s.save()?;
            eprintln!("Vault locked.");
        }
    }
    Ok(())
}

async fn owner_resources(s: &Settings, cmd: Command) -> Result<()> {
    let client = s.client()?;
    let token = s.owner_token()?;
    let t = Some(token.as_str());
    match cmd {
        Command::Projects(ProjectsCmd::List) => {
            let v = client.call(Method::GET, "/v1/projects", t, None).await?;
            print_rows(&v, &["id", "name"]);
        }
        Command::Projects(ProjectsCmd::Create { name }) => {
            let v = client
                .call(
                    Method::POST,
                    "/v1/projects",
                    t,
                    Some(json!({ "name": name })),
                )
                .await?;
            println!("{}", v["id"].as_str().unwrap_or_default());
        }
        Command::Projects(ProjectsCmd::Delete { id }) => {
            client
                .call(Method::DELETE, &format!("/v1/projects/{id}"), t, None)
                .await?;
        }
        Command::Secrets(SecretsCmd::List { project }) => {
            let p = s.project(project)?;
            let v = client
                .call(Method::GET, &format!("/v1/projects/{p}/secrets"), t, None)
                .await?;
            print_rows(&v, &["name", "updated_at"]);
        }
        Command::Secrets(SecretsCmd::Set { project, name }) => {
            let p = s.project(project)?;
            let value = read_value(&format!("Value for {name}: "))?;
            client
                .call(
                    Method::PUT,
                    &format!("/v1/projects/{p}/secrets/{name}"),
                    t,
                    Some(json!({ "value": value.as_str() })),
                )
                .await?;
            eprintln!("{name} saved.");
        }
        Command::Secrets(SecretsCmd::Rm { project, name }) => {
            let p = s.project(project)?;
            client
                .call(
                    Method::DELETE,
                    &format!("/v1/projects/{p}/secrets/{name}"),
                    t,
                    None,
                )
                .await?;
        }
        Command::Agents(AgentsCmd::List) => {
            let v = client.call(Method::GET, "/v1/agents", t, None).await?;
            print_rows(&v, &["id", "name", "projects", "expires_at", "revoked_at"]);
        }
        Command::Agents(AgentsCmd::Create {
            name,
            projects,
            ttl_secs,
        }) => {
            let v = client
                .call(
                    Method::POST,
                    "/v1/agents",
                    t,
                    Some(json!({ "name": name, "projects": projects, "ttl_secs": ttl_secs })),
                )
                .await?;
            eprintln!(
                "Agent {} created. Its token is shown once:",
                v["id"].as_str().unwrap_or_default()
            );
            println!("{}", v["token"].as_str().unwrap_or_default());
        }
        Command::Agents(AgentsCmd::Revoke { id }) => {
            client
                .call(Method::DELETE, &format!("/v1/agents/{id}"), t, None)
                .await?;
        }
        _ => unreachable!("not an owner resource command"),
    }
    Ok(())
}

fn route_table(s: &Settings) -> Result<RouteTable> {
    RouteTable::new(s.config.proxy.presets.as_deref(), &s.config.proxy.routes)
}

async fn real_main(cli: Cli) -> Result<i32> {
    let mut s = Settings::load(cli.config)?;
    match cli.command {
        Command::Login {
            server,
            fingerprint,
            token,
            token_stdin,
            project,
        } => login(&mut s, server, fingerprint, token, token_stdin, project).await?,
        Command::Logout => {
            s.config.token = None;
            s.config.owner_token = None;
            s.save()?;
            eprintln!("Tokens removed from {}", s.path.display());
        }
        Command::Status => status(&s).await?,
        Command::Run { project, only, cmd } => {
            let project = s.project(project)?;
            let secrets = s
                .client()?
                .resolve(&s.agent_token()?, &project, &only)
                .await?;
            return run::run_streaming(&secrets, &cmd).await;
        }
        Command::Proxy { listen, project } => {
            let source = SecretSource::Remote {
                client: s.client()?,
                token: s.agent_token()?,
                project: s.project(project)?,
            };
            let p = Proxy::new(route_table(&s)?, source)?;
            proxy::serve(Arc::new(p), listen).await?;
        }
        Command::Mcp { project } => {
            let client = s.client()?;
            let token = s.agent_token()?;
            let project = project
                .or_else(|| std::env::var("DARKEY_PROJECT").ok())
                .or_else(|| s.config.project.clone());
            // The proxy's own source is unused here: each tool call names its project.
            let p = Proxy::new(route_table(&s)?, SecretSource::Static(Default::default()))?;
            mcp::serve(mcp::DarkeyMcp::new(client, token, project, p)).await?;
        }
        Command::Owner(cmd) => owner(&mut s, cmd).await?,
        cmd @ (Command::Projects(_) | Command::Secrets(_) | Command::Agents(_)) => {
            owner_resources(&s, cmd).await?
        }
    }
    Ok(0)
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match real_main(cli).await {
        Ok(code) => ExitCode::from((code & 0xff) as u8),
        Err(e) => {
            eprintln!("darkey: {e:#}");
            ExitCode::from(1)
        }
    }
}
