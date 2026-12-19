//! `darkey run`: secrets go into the child's environment only, and its output is masked. File
//! secrets are written to a private temporary directory and passed as paths.

use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::Command;

use crate::files::TempFiles;
use crate::mask::{MaskStream, Masker};
use crate::secrets::Resolved;

/// Removes Darkey's own settings (token, config path...) from the child's environment.
fn prepare(cmd: &mut Command, resolved: &Resolved, files: &TempFiles) {
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("DARKEY_") {
            cmd.env_remove(key);
        }
    }
    for (name, value) in resolved.secrets.iter() {
        cmd.env(name, value);
    }
    for (name, path) in files.env() {
        cmd.env(name, path);
    }
    cmd.kill_on_drop(true);
}

/// Runs `argv` with the terminal's stdin, streaming masked stdout/stderr. Returns the exit
/// code to propagate: the child's own, or 128 + signal number as shells do. File secrets are
/// removed once the child has exited.
pub async fn run_streaming(resolved: &Resolved, argv: &[String]) -> Result<i32> {
    let (program, args) = argv.split_first().context("no command given")?;
    let masker = Masker::for_resolved(resolved);
    let files = TempFiles::create(&resolved.files)?;
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    prepare(&mut cmd, resolved, &files);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("darkey: {program}: command not found");
            return Ok(127);
        }
        Err(e) => return Err(e).with_context(|| format!("starting {program}")),
    };
    let signals = forward_signals(child.id());
    let out = tokio::spawn(pump(
        child.stdout.take().expect("piped"),
        tokio::io::stdout(),
        masker.clone(),
    ));
    let err = tokio::spawn(pump(
        child.stderr.take().expect("piped"),
        tokio::io::stderr(),
        masker,
    ));
    let status = child.wait().await?;
    for task in signals {
        task.abort();
    }
    // Ignore broken pipes on our side: the exit code matters more.
    let _ = out.await;
    let _ = err.await;
    drop(files);
    Ok(exit_code(status))
}

pub struct Captured {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

/// Runs a shell command with no stdin and returns its masked, size-capped output.
pub async fn run_captured(
    resolved: &Resolved,
    command: &str,
    cwd: Option<&str>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<Captured> {
    if command.trim().is_empty() {
        bail!("empty command");
    }
    let masker = Masker::for_resolved(resolved);
    let files = TempFiles::create(&resolved.files)?;
    let mut cmd = shell(command);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    // Its own process group, so a timeout also kills whatever the shell started.
    #[cfg(unix)]
    cmd.process_group(0);
    prepare(&mut cmd, resolved, &files);
    let mut child = cmd.spawn().context("starting the shell")?;
    let pid = child.id();
    let out = tokio::spawn(capture(
        child.stdout.take().expect("piped"),
        masker.clone(),
        max_bytes,
    ));
    let err = tokio::spawn(capture(
        child.stderr.take().expect("piped"),
        masker,
        max_bytes,
    ));
    let (status, timed_out) = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(status) => (Some(status?), false),
        Err(_) => {
            kill_group(pid);
            let _ = child.kill().await;
            (None, true)
        }
    };
    let grace = Duration::from_secs(5);
    let collect = |task: tokio::task::JoinHandle<std::io::Result<String>>| async move {
        match tokio::time::timeout(grace, task).await {
            Ok(joined) => Ok::<_, anyhow::Error>(joined??),
            Err(_) => Ok("[darkey: output unavailable, a background process kept it open]".into()),
        }
    };
    let captured = Captured {
        exit_code: status.map(exit_code),
        stdout: collect(out).await?,
        stderr: collect(err).await?,
        timed_out,
    };
    drop(files);
    Ok(captured)
}

#[cfg(unix)]
fn kill_group(pid: Option<u32>) {
    use nix::sys::signal::{Signal, killpg};
    use nix::unistd::Pid;
    if let Some(pid) = pid {
        let _ = killpg(Pid::from_raw(pid as i32), Signal::SIGKILL);
    }
}

#[cfg(not(unix))]
fn kill_group(_pid: Option<u32>) {}

#[cfg(unix)]
fn shell(command: &str) -> Command {
    let mut c = Command::new("sh");
    c.arg("-c").arg(command);
    c
}

#[cfg(windows)]
fn shell(command: &str) -> Command {
    let mut c = Command::new("cmd");
    c.arg("/C").arg(command);
    c
}

async fn pump<R, W>(mut from: R, mut to: W, masker: Arc<Masker>) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut stream = MaskStream::new(masker);
    let mut buf = zeroize::Zeroizing::new(vec![0u8; 16 * 1024]);
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        to.write_all(&stream.push(&buf[..n])).await?;
        to.flush().await?;
    }
    to.write_all(&stream.finish()).await?;
    to.flush().await
}

async fn capture<R: AsyncRead + Unpin>(
    mut from: R,
    masker: Arc<Masker>,
    max_bytes: usize,
) -> std::io::Result<String> {
    let mut stream = MaskStream::new(masker);
    let mut out = Vec::new();
    let mut buf = zeroize::Zeroizing::new(vec![0u8; 16 * 1024]);
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        // Keep draining past the cap so the child never blocks on a full pipe.
        if out.len() < max_bytes {
            out.extend(stream.push(&buf[..n]));
        }
    }
    if out.len() < max_bytes {
        out.extend(stream.finish());
    }
    let truncated = out.len() > max_bytes;
    out.truncate(max_bytes);
    let mut s = String::from_utf8_lossy(&out).into_owned();
    if truncated {
        s.push_str("\n[darkey: output truncated]");
    }
    Ok(s)
}

#[cfg(unix)]
fn exit_code(status: ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .or_else(|| status.signal().map(|s| 128 + s))
        .unwrap_or(1)
}

#[cfg(not(unix))]
fn exit_code(status: ExitStatus) -> i32 {
    status.code().unwrap_or(1)
}

/// Relays termination signals to the child. Interactive Ctrl-C / Ctrl-\ already reach the
/// child through the terminal's process group, so those are only absorbed, not resent.
#[cfg(unix)]
fn forward_signals(pid: Option<u32>) -> Vec<tokio::task::JoinHandle<()>> {
    use std::io::IsTerminal;

    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;
    use tokio::signal::unix::{SignalKind, signal};

    let Some(pid) = pid else { return Vec::new() };
    let pid = Pid::from_raw(pid as i32);
    let tty = std::io::stdin().is_terminal();
    let table = [
        (SignalKind::terminate(), Signal::SIGTERM, true),
        (SignalKind::hangup(), Signal::SIGHUP, true),
        (SignalKind::user_defined1(), Signal::SIGUSR1, true),
        (SignalKind::user_defined2(), Signal::SIGUSR2, true),
        (SignalKind::interrupt(), Signal::SIGINT, !tty),
        (SignalKind::quit(), Signal::SIGQUIT, !tty),
    ];
    table
        .into_iter()
        .filter_map(|(kind, sig, forward)| {
            let mut stream = signal(kind).ok()?;
            Some(tokio::spawn(async move {
                while stream.recv().await.is_some() {
                    if forward {
                        let _ = kill(pid, sig);
                    }
                }
            }))
        })
        .collect()
}

#[cfg(not(unix))]
fn forward_signals(_pid: Option<u32>) -> Vec<tokio::task::JoinHandle<()>> {
    // Ctrl-C reaches the child through the console; keep darkey alive to report its status.
    vec![tokio::spawn(async {
        while tokio::signal::ctrl_c().await.is_ok() {}
    })]
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::secrets::{SecretFile, Secrets};

    fn secrets() -> Resolved {
        Secrets::from_pairs([("API_KEY".to_string(), "s3cr3t-value-123456".to_string())]).into()
    }

    const PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQg\nc29tZS1mYWtlLWtleS1tYXRlcmlhbC0xMjM0NTY3ODkw\n-----END PRIVATE KEY-----\n";

    fn with_file() -> Resolved {
        let mut r = secrets();
        r.files.insert(
            "APPLE_KEY".into(),
            SecretFile {
                filename: "AuthKey_TEST.p8".into(),
                content: zeroize::Zeroizing::new(PEM.as_bytes().to_vec()),
            },
        );
        r
    }

    #[tokio::test]
    async fn file_secrets_are_paths_masked_and_removed() {
        let c = run_captured(
            &with_file(),
            "test -f \"$APPLE_KEY\" && echo \"path=$APPLE_KEY\"; \
             cat \"$APPLE_KEY\"; head -n 2 \"$APPLE_KEY\" | tail -n 1; \
             base64 \"$APPLE_KEY\"; base64 -w0 \"$APPLE_KEY\"; echo",
            None,
            Duration::from_secs(10),
            1 << 20,
        )
        .await
        .unwrap();
        assert_eq!(c.exit_code, Some(0), "{}", c.stderr);
        let path = c
            .stdout
            .lines()
            .find_map(|l| l.strip_prefix("path="))
            .expect("path line")
            .to_owned();
        assert!(path.ends_with("/AuthKey_TEST.p8"), "{path}");
        for line in PEM.lines().filter(|l| !l.starts_with("-----")) {
            assert!(!c.stdout.contains(line), "{}", c.stdout);
        }
        let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, PEM);
        assert!(!c.stdout.contains(&b64[10..60]), "{}", c.stdout);
        assert!(c.stdout.contains("[darkey:APPLE_KEY]"), "{}", c.stdout);
        let dir = std::path::Path::new(&path).parent().unwrap();
        assert!(!dir.exists(), "{} still exists", dir.display());
    }

    #[tokio::test]
    async fn captured_output_is_masked() {
        let c = run_captured(
            &secrets(),
            "echo $API_KEY; printf %s \"$API_KEY\" | base64; echo oops >&2; exit 3",
            None,
            Duration::from_secs(10),
            1 << 20,
        )
        .await
        .unwrap();
        assert_eq!(c.exit_code, Some(3));
        assert!(!c.stdout.contains("s3cr3t"), "{}", c.stdout);
        assert_eq!(
            c.stdout.matches("[darkey:API_KEY]").count(),
            2,
            "{}",
            c.stdout
        );
        assert_eq!(c.stderr, "oops\n");
    }

    #[tokio::test]
    async fn darkey_variables_are_not_inherited() {
        // SAFETY: tests in this module do not read DARKEY_TEST_LEAK concurrently.
        unsafe { std::env::set_var("DARKEY_TEST_LEAK", "x") };
        let c = run_captured(
            &secrets(),
            "echo \"[${DARKEY_TEST_LEAK:-unset}]\"",
            None,
            Duration::from_secs(10),
            1024,
        )
        .await
        .unwrap();
        assert_eq!(c.stdout, "[unset]\n");
    }

    #[tokio::test]
    async fn timeout_kills_the_child() {
        let c = run_captured(
            &secrets(),
            "sleep 30",
            None,
            Duration::from_millis(200),
            1024,
        )
        .await
        .unwrap();
        assert!(c.timed_out);
        assert_eq!(c.exit_code, None);
    }

    #[tokio::test]
    async fn output_is_capped() {
        let c = run_captured(
            &secrets(),
            "yes | head -c 100000",
            None,
            Duration::from_secs(10),
            1000,
        )
        .await
        .unwrap();
        assert!(c.stdout.ends_with("[darkey: output truncated]"));
    }
}
