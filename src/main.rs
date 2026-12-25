//! `darkey` CLI: `run`, local injection proxy, MCP server, access requests, and a few owner
//! commands.

use std::io::{IsTerminal, Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use clap::{Parser, Subcommand};
use darkey_cli::client::{AccessStatus, ApiError, DarkeyClient, NoAccess};
use darkey_cli::config::{self, Config};
use darkey_cli::duration::{format_duration, parse_ttl};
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
    /// Show this agent, the projects it may use now and the single secrets granted to it, with
    /// when temporary grants end
    Me,
    /// List every project and the names of its keys (never values), marking the ones this agent
    /// may already use, to find the exact names to pass to `darkey request`
    Keys {
        /// Only this project (name or id)
        #[arg(long)]
        project: Option<String>,
    },
    /// Ask the owner for access to one secret (key) of a project, or to the whole project; they
    /// answer Yes/No in the Darkey desktop app and choose how long access lasts. A yes for a
    /// secret opens that secret only, never the rest of the project.
    ///
    /// With --wait, exits 0 when approved, 3 when denied, 4 when the request expired.
    Request {
        /// Project id or name (see `darkey keys`) [default: from the configuration]
        #[arg(long, conflicts_with = "id")]
        project: Option<String>,
        /// Exact name of the secret you need, e.g. STRIPE_KEY (see `darkey keys`). One request
        /// per secret. Prefer
        /// this: without --secret the request is for the whole project (every secret in it),
        /// only when the task truly needs many of its keys.
        #[arg(long, conflicts_with = "id")]
        secret: Option<String>,
        /// Why you need it: what you will do with this secret, for which task (1-500 chars).
        /// The owner reads it in the popup.
        #[arg(long, required_unless_present = "id", conflicts_with = "id")]
        reason: Option<String>,
        /// How long you suggest access should last: 30m, 1h, 2h30m, 1d, 2w, or seconds (1m to
        /// 90d). Only a suggestion: the owner chooses the duration when approving
        #[arg(long, default_value = "1h", value_parser = parse_ttl, conflicts_with = "id")]
        ttl: u64,
        /// Wait for the owner's answer (at most until the request expires, 10 minutes)
        #[arg(long)]
        wait: bool,
        /// Check (or, with --wait, wait for) an existing request instead of creating one
        #[arg(long, value_name = "REQUEST_ID")]
        id: Option<String>,
    },
    /// Run commands on the owner's servers through Darkey, which holds the keys. The owner
    /// approves each command in the desktop app
    #[command(subcommand)]
    Ssh(SshCmd),
    /// Local HTTP proxy that adds credentials to requests for allowlisted hosts (text secrets
    /// only)
    Proxy {
        #[arg(long, default_value = "127.0.0.1:7777")]
        listen: SocketAddr,
        /// Project id [default: from the configuration]
        #[arg(long)]
        project: Option<String>,
    },
    /// MCP server over stdio (list_secrets, run_with_secrets, http_request_with_secret,
    /// list_keys, request_access, access_status, whoami, ssh_hosts, ssh_exec, ssh_result)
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
enum SshCmd {
    /// List the servers this agent may ask to run commands on
    Hosts,
    /// Ask the owner to run a command on a server, wait for the answer, then print its output
    /// (secrets masked) and exit with its exit code.
    ///
    /// The command runs in the login shell of the server's user, without a terminal and with no
    /// input. Exits 3 when the owner denied it, 4 when they did not answer within 10 minutes.
    Exec {
        /// Server name (see `darkey ssh hosts`)
        host: String,
        /// What the command is for, in which task (1-500 chars). The owner reads it in the popup
        #[arg(long)]
        reason: String,
        /// Stop the command after this many seconds (1 to 600)
        #[arg(long, value_name = "SECONDS", default_value_t = 60)]
        timeout: u64,
        /// Print the request id and return at once; read the output with `darkey ssh result`
        #[arg(long)]
        no_wait: bool,
        /// One quoted argument is sent as is; several are joined with spaces, like ssh does
        #[arg(last = true, required = true, value_name = "CMD")]
        cmd: Vec<String>,
    },
    /// Wait for a command already asked for, then print its output like `exec`
    Result {
        /// Request id printed by `darkey ssh exec`
        id: String,
    },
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
    /// the command line; with --file, the secret is that file (.p8, .p12, .pem..., 1 MiB max).
    Set {
        #[arg(long)]
        project: Option<String>,
        name: String,
        /// Store this file as a file secret; `darkey run` gives it to commands as a path
        #[arg(long, value_name = "PATH")]
        file: Option<PathBuf>,
        /// File name the secret is written under [default: the name of --file]
        #[arg(long, requires = "file")]
        filename: Option<String>,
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
        /// Project id the agent may use (repeatable). None: the agent asks with `darkey request`
        #[arg(long = "project")]
        projects: Vec<String>,
        /// Lifetime in seconds
        #[arg(long)]
        ttl_secs: Option<i64>,
        /// Optional ability (repeatable). keys.list: list every project and its key names
        /// with `darkey keys`, never a value. ssh.exec: ask to run commands on the servers saved
        /// in the app, with `darkey ssh`
        #[arg(long = "permission", value_name = "PERMISSION")]
        permissions: Vec<String>,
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

/// Same limit as darkey-api.
const MAX_FILE_BYTES: usize = 1024 * 1024;

fn human_size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// `permanent`, or when a grant ends relative to now.
fn grant_end(expires_at: Option<i64>) -> String {
    match expires_at {
        None => "permanent".into(),
        Some(t) => {
            let left = t - unix_now();
            if left > 0 {
                format!("until {t} (in {})", format_duration(left as u64))
            } else {
                format!("ended at {t}")
            }
        }
    }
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
            for row in v.as_array().into_iter().flatten() {
                let kind = row["kind"].as_str().unwrap_or("text");
                let size = row["size"].as_u64().map(human_size);
                println!(
                    "{}\t{kind}\t{}\t{}\t{}",
                    row["name"].as_str().unwrap_or_default(),
                    row["filename"].as_str().unwrap_or("-"),
                    size.as_deref().unwrap_or("-"),
                    row["updated_at"],
                );
            }
        }
        Command::Secrets(SecretsCmd::Set {
            project,
            name,
            file: Some(path),
            filename,
        }) => {
            let p = s.project(project)?;
            let filename = match filename {
                Some(f) => f,
                None => path
                    .file_name()
                    .and_then(|f| f.to_str())
                    .context("cannot take a file name from the path: pass --filename")?
                    .to_owned(),
            };
            let len = std::fs::metadata(&path)
                .with_context(|| format!("reading {}", path.display()))?
                .len();
            if len > MAX_FILE_BYTES as u64 {
                bail!("{} is larger than 1 MiB", path.display());
            }
            let content = Zeroizing::new(
                std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?,
            );
            let b64 = Zeroizing::new(STANDARD.encode(&*content));
            client
                .call(
                    Method::PUT,
                    &format!("/v1/projects/{p}/secrets/{name}"),
                    t,
                    Some(json!({ "kind": "file", "filename": filename, "content_b64": b64.as_str() })),
                )
                .await?;
            eprintln!(
                "{name} saved as file {filename} ({}).",
                human_size(content.len() as u64)
            );
        }
        Command::Secrets(SecretsCmd::Set {
            project,
            name,
            file: None,
            ..
        }) => {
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
            for row in v.as_array().into_iter().flatten() {
                // `grants` lists valid grants with their end; older servers only send `projects`.
                let projects: Vec<String> = match row["grants"].as_array() {
                    Some(grants) => grants
                        .iter()
                        .map(|g| {
                            let id = g["project_id"].as_str().unwrap_or_default();
                            match g["expires_at"].as_i64() {
                                Some(t) => format!("{id} (until {t})"),
                                None => id.to_owned(),
                            }
                        })
                        .collect(),
                    None => row["projects"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|p| p.as_str().map(str::to_owned))
                        .collect(),
                };
                let cell = |c: &str| match &row[c] {
                    Value::Null => "-".to_owned(),
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                println!(
                    "{}\t{}\t{}\t{}\t{}",
                    cell("id"),
                    cell("name"),
                    if projects.is_empty() {
                        "-".to_owned()
                    } else {
                        projects.join(",")
                    },
                    cell("expires_at"),
                    cell("revoked_at"),
                );
            }
        }
        Command::Agents(AgentsCmd::Create {
            name,
            projects,
            ttl_secs,
            permissions,
        }) => {
            let v = client
                .call(
                    Method::POST,
                    "/v1/agents",
                    t,
                    Some(json!({ "name": name, "projects": projects, "ttl_secs": ttl_secs, "permissions": permissions })),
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

async fn me(s: &Settings) -> Result<()> {
    let me = s.client()?.me(&s.agent_token()?).await?;
    println!("agent:    {} ({})", me.name, me.id);
    if me.projects.is_empty() {
        println!("projects: none");
    } else {
        println!("projects:");
        let width = me.projects.iter().map(|p| p.name.len()).max().unwrap_or(0);
        for p in &me.projects {
            println!("  {:width$}  {}  {}", p.name, p.id, grant_end(p.expires_at));
        }
    }
    if me.secrets.is_empty() {
        println!("secrets:  none granted one by one (ask with `darkey request --secret NAME`)");
    } else {
        println!("secrets (granted one by one, the rest of their project stays closed):");
        let labels: Vec<String> = me
            .secrets
            .iter()
            .map(|g| format!("{}/{}", g.project_name, g.name))
            .collect();
        let width = labels.iter().map(String::len).max().unwrap_or(0);
        for (g, label) in me.secrets.iter().zip(&labels) {
            println!(
                "  {label:width$}  {}  {}",
                g.project_id,
                grant_end(Some(g.expires_at))
            );
        }
    }
    Ok(())
}

/// `darkey keys`: every project (or one) and its key names, with what this agent may use now.
async fn keys(s: &Settings, project: Option<String>) -> Result<()> {
    let catalog = s.client()?.catalog(&s.agent_token()?).await?;
    let projects: Vec<_> = match &project {
        None => catalog.projects.iter().collect(),
        Some(wanted) => {
            let exact: Vec<_> = catalog
                .projects
                .iter()
                .filter(|p| p.id == *wanted || p.name == *wanted)
                .collect();
            let found = if exact.is_empty() {
                catalog
                    .projects
                    .iter()
                    .filter(|p| p.name.eq_ignore_ascii_case(wanted))
                    .collect()
            } else {
                exact
            };
            if found.is_empty() {
                let names: Vec<&str> = catalog.projects.iter().map(|p| p.name.as_str()).collect();
                bail!(
                    "no project {wanted}; projects: {}",
                    if names.is_empty() {
                        "none".to_owned()
                    } else {
                        names.join(", ")
                    }
                );
            }
            found
        }
    };
    if projects.is_empty() {
        println!("No projects in this vault yet.");
        return Ok(());
    }
    let width = projects
        .iter()
        .flat_map(|p| p.secrets.iter().map(|k| k.name.len()))
        .max()
        .unwrap_or(0);
    for p in &projects {
        let access = match p.access.as_str() {
            "full" => format!("full access · {}", grant_end(p.expires_at)),
            "partial" => "some keys".to_owned(),
            _ => "no access".to_owned(),
        };
        println!("{}  ({})  {access}", p.name, p.id);
        if p.secrets.is_empty() {
            println!("  (no keys)");
        }
        for k in &p.secrets {
            let kind = if k.kind == "file" { "file" } else { "" };
            // Under full access every key is usable until the project's end: no need to repeat it.
            let mark = match (k.access, p.access.as_str()) {
                (false, _) => String::new(),
                (true, "full") if k.expires_at == p.expires_at => "✓".to_owned(),
                (true, _) => format!("✓ {}", grant_end(k.expires_at)),
            };
            let line = format!("  • {:width$}  {kind:4}  {mark}", k.name);
            println!("{}", line.trim_end());
        }
    }
    eprintln!(
        "Ask for a key with: darkey request --project <PROJECT> --secret <NAME> --reason \"…\" --wait"
    );
    Ok(())
}

/// Exit codes of `darkey request --wait`.
const EXIT_DENIED: i32 = 3;
const EXIT_EXPIRED: i32 = 4;
const POLL_EVERY: Duration = Duration::from_secs(2);
/// A pending request expires after 10 minutes on the server; never wait longer than that.
const MAX_WAIT_SECS: i64 = 600;

async fn request(
    s: &Settings,
    project: Option<String>,
    secret: Option<String>,
    reason: Option<String>,
    ttl: u64,
    wait: bool,
    id: Option<String>,
) -> Result<i32> {
    let client = s.client()?;
    let token = s.agent_token()?;
    let (id, deadline) = match id {
        Some(id) => (id, unix_now() + MAX_WAIT_SECS),
        None => {
            let project = s.project(project)?;
            let reason = reason.context("--reason is required")?;
            let created = client
                .request_access(&token, &project, secret.as_deref(), &reason, ttl)
                .await?;
            let what = match &secret {
                Some(secret) => format!("{secret} in project {project} (that secret only)"),
                None => format!("the whole project {project} (every secret in it)"),
            };
            eprintln!(
                "Access request sent for {what}, suggesting {}. The owner answers in the Darkey desktop app and chooses the duration.",
                format_duration(ttl)
            );
            if !wait {
                println!("{}\t{}", created.id, created.status);
                eprintln!(
                    "Check it with `darkey request --id {} [--wait]`.",
                    created.id
                );
                return Ok(0);
            }
            eprintln!("Request id: {}", created.id);
            (
                created.id,
                created.expires_at.min(unix_now() + MAX_WAIT_SECS),
            )
        }
    };
    if !wait {
        let st = client.access_status(&token, &id).await?;
        println!("{}\t{}", st.id, st.status);
        if st.status == "approved" {
            println!("access: {}", grant_end(st.granted_until));
            print_use_hint(&st);
        }
        return Ok(0);
    }
    let tty = std::io::stderr().is_terminal();
    let frames = ['|', '/', '-', '\\'];
    let mut tick = 0usize;
    let mut failures = 0;
    let clear = |tty: bool| {
        if tty {
            eprint!("\r\x1b[2K");
        }
    };
    loop {
        let st = match client.access_status(&token, &id).await {
            Ok(st) => {
                failures = 0;
                st
            }
            // Keep waiting through a brief network or server hiccup.
            Err(e) if e.downcast_ref::<ApiError>().is_none() && failures < 3 => {
                failures += 1;
                tokio::time::sleep(POLL_EVERY).await;
                continue;
            }
            Err(e) => {
                clear(tty);
                return Err(e);
            }
        };
        match st.status.as_str() {
            "approved" => {
                clear(tty);
                println!("approved\t{}", grant_end(st.granted_until));
                print_use_hint(&st);
                return Ok(0);
            }
            "denied" => {
                clear(tty);
                println!("denied");
                eprintln!(
                    "The owner denied access. This is final for this task: do not ask again unless the user tells you to."
                );
                return Ok(EXIT_DENIED);
            }
            "expired" => {
                clear(tty);
                println!("expired");
                eprintln!("The owner did not answer in time.");
                return Ok(EXIT_EXPIRED);
            }
            _ => {}
        }
        let left = deadline - unix_now();
        if left <= 0 {
            clear(tty);
            println!("expired");
            eprintln!("No answer before the request expired.");
            return Ok(EXIT_EXPIRED);
        }
        if tty {
            eprint!(
                "\r\x1b[2K{} Waiting for the owner's answer in the Darkey app ({} left)",
                frames[tick % frames.len()],
                format_duration(left as u64)
            );
            tick += 1;
        }
        tokio::time::sleep(POLL_EVERY).await;
    }
}

async fn ssh(s: &Settings, cmd: SshCmd) -> Result<i32> {
    let client = s.client()?;
    let token = s.agent_token()?;
    let (id, wait_secs) = match cmd {
        SshCmd::Hosts => {
            let hosts = client.ssh_hosts(&token).await?;
            if hosts.is_empty() {
                eprintln!("No servers yet: the owner adds them in the Darkey app, under Serveurs.");
            }
            for h in hosts {
                println!("{}\t{}", h.name, h.username);
            }
            return Ok(0);
        }
        SshCmd::Exec {
            host,
            reason,
            timeout,
            no_wait,
            cmd,
        } => {
            let asked = client
                .ssh_exec(&token, &host, &cmd.join(" "), &reason, timeout)
                .await?;
            if no_wait {
                println!("{}\t{}", asked.id, asked.status);
                eprintln!("Read the result with `darkey ssh result {}`.", asked.id);
                return Ok(0);
            }
            if asked.status == "pending" {
                eprintln!(
                    "Waiting for the owner's answer in the Darkey app (if interrupted: darkey ssh result {}).",
                    asked.id
                );
            }
            (asked.id, timeout)
        }
        SshCmd::Result { id } => (id, 600),
    };
    // The answer, then the connection (at most 30 s) and the command.
    let limit = Duration::from_secs(MAX_WAIT_SECS as u64 + 60 + wait_secs);
    let r = client.ssh_wait(&token, &id, limit).await?;
    match r.status.as_str() {
        "done" => {
            print!("{}", r.stdout);
            eprint!("{}", r.stderr);
            std::io::stdout().flush()?;
            if r.truncated {
                eprintln!("darkey: output cut at 256 KiB");
            }
            if r.timed_out {
                eprintln!("darkey: stopped after its timeout");
                return Ok(124);
            }
            Ok(r.exit_code.map_or(255, |c| c as i32))
        }
        "denied" => {
            eprintln!(
                "darkey: the owner refused this command. This is final for this task: do not ask again or look for another way."
            );
            Ok(EXIT_DENIED)
        }
        "expired" => {
            eprintln!("darkey: the owner did not answer in time, the command was not run.");
            Ok(EXIT_EXPIRED)
        }
        "failed" => bail!(
            "the command could not run on {}: {}",
            r.host,
            r.error.unwrap_or_default()
        ),
        other => bail!("the command is still {other}: try `darkey ssh result {id}` again"),
    }
}

/// How to use what was just granted: `run` takes the project id; for a secret, only that secret
/// resolves.
fn print_use_hint(st: &AccessStatus) {
    match &st.secret {
        Some(secret) => eprintln!(
            "Use it with: darkey run --project {} --only {secret} -- <command>",
            st.project_id
        ),
        None => eprintln!(
            "Use it with: darkey run --project {} -- <command>",
            st.project_id
        ),
    }
}

/// `darkey run` refused: one `darkey request` per secret it needs.
fn no_access_hint(project: &str, e: &NoAccess) -> String {
    let reason = "<what you will do with it, for which task>";
    if e.secrets.is_empty() {
        format!(
            "hint: find the exact key names with `darkey keys --project {project}`, then ask the owner for the one secret you need (repeat per secret) with\n  darkey request --project {project} --secret <NAME> --reason \"{reason}\" --wait\nonly if the task truly needs many of its secrets, ask for the whole project (omit --secret)"
        )
    } else {
        let lines: Vec<String> = e
            .secrets
            .iter()
            .map(|name| {
                format!(
                    "  darkey request --project {project} --secret {name} --reason \"{reason}\" --wait"
                )
            })
            .collect();
        format!(
            "hint: if the task needs them, ask the owner, one request per secret:\n{}",
            lines.join("\n")
        )
    }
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
            let resolved = match s
                .client()?
                .resolve(&s.agent_token()?, &project, &only)
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    let Some(na) = e.downcast_ref::<NoAccess>() else {
                        return Err(e);
                    };
                    eprintln!("darkey: {na}");
                    eprintln!("{}", no_access_hint(&project, na));
                    return Ok(1);
                }
            };
            return run::run_streaming(&resolved, &cmd).await;
        }
        Command::Me => me(&s).await?,
        Command::Keys { project } => keys(&s, project).await?,
        Command::Request {
            project,
            secret,
            reason,
            ttl,
            wait,
            id,
        } => return request(&s, project, secret, reason, ttl, wait, id).await,
        Command::Ssh(cmd) => return ssh(&s, cmd).await,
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
