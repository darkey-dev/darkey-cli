//! `darkey` CLI: manage secrets, `darkey run`, local injection proxy and MCP server.

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "darkey", version, about = "Secrets for AI agents, never shown in clear")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a command with a project's secrets injected into its environment only
    Run {
        #[arg(long)]
        project: String,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Start the local proxy that adds credentials to outgoing requests
    Proxy,
    /// Start the MCP server
    Mcp,
}

fn main() {
    match Cli::parse().command {
        Command::Run { .. } | Command::Proxy | Command::Mcp => {
            eprintln!("not implemented yet");
            std::process::exit(1);
        }
    }
}
