//! `~/.config/darkey/config.toml` (or `$DARKEY_CONFIG`), readable by its owner only.

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::proxy::RouteConfig;

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Base URL of darkey-api, e.g. `https://127.0.0.1:7700`.
    pub server: Option<String>,
    /// SHA-256 of the server's leaf certificate (hex). When set, the certificate is pinned and
    /// no certificate authority is consulted.
    pub fingerprint: Option<String>,
    /// Agent token (`dk_agent_...`), used by `run`, `proxy` and `mcp`.
    pub token: Option<Zeroizing<String>>,
    /// Owner session token (`dk_owner_...`) from `darkey owner unlock`.
    pub owner_token: Option<Zeroizing<String>>,
    /// Project used when `--project` is not given.
    pub project: Option<String>,
    #[serde(default, skip_serializing_if = "ProxySection::is_empty")]
    pub proxy: ProxySection,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxySection {
    /// Built-in routes to enable. `None` enables all of them.
    pub presets: Option<Vec<String>>,
    #[serde(default)]
    pub routes: Vec<RouteConfig>,
}

impl ProxySection {
    fn is_empty(&self) -> bool {
        self.presets.is_none() && self.routes.is_empty()
    }
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("server", &self.server)
            .field("fingerprint", &self.fingerprint)
            .field("token", &self.token.as_ref().map(|_| "<set>"))
            .field("owner_token", &self.owner_token.as_ref().map(|_| "<set>"))
            .field("project", &self.project)
            .finish()
    }
}

pub fn default_path() -> Result<PathBuf> {
    if let Some(p) = std::env::var_os("DARKEY_CONFIG") {
        return Ok(PathBuf::from(p));
    }
    let base = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ if cfg!(windows) => {
            PathBuf::from(std::env::var_os("APPDATA").context("APPDATA is not set")?)
        }
        _ => PathBuf::from(std::env::var_os("HOME").context("HOME is not set")?).join(".config"),
    };
    Ok(base.join("darkey").join("config.toml"))
}

impl Config {
    /// A missing file is an empty configuration.
    pub fn load(path: &Path) -> Result<Self> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => Zeroizing::new(t),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        check_permissions(path)?;
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let text = Zeroizing::new(toml::to_string_pretty(self)?);
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            create_private_dir(dir)?;
        }
        let tmp = path.with_extension("toml.tmp");
        let _ = std::fs::remove_file(&tmp);
        let mut file = create_private_file(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))?;
        Ok(())
    }
}

#[cfg(unix)]
fn check_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)?.permissions().mode();
    if mode & 0o077 != 0 {
        bail!(
            "{} is readable by other users (mode {:o}); it holds tokens. Run: chmod 600 {}",
            path.display(),
            mode & 0o777,
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_permissions(_: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn create_private_file(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    Ok(std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?)
}

#[cfg(not(unix))]
fn create_private_file(path: &Path) -> Result<std::fs::File> {
    Ok(std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?)
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if !dir.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_is_empty_config() {
        let dir = tempfile::tempdir().unwrap();
        let c = Config::load(&dir.path().join("nope.toml")).unwrap();
        assert!(c.server.is_none() && c.token.is_none());
    }

    #[test]
    fn round_trip_with_private_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("config.toml");
        let c = Config {
            server: Some("https://127.0.0.1:7700".into()),
            fingerprint: Some("ab".repeat(32)),
            token: Some(Zeroizing::new("dk_agent_xyz".into())),
            project: Some("p1".into()),
            ..Default::default()
        };
        c.save(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            let dmode = std::fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(dmode & 0o777, 0o700);
        }
        let back = Config::load(&path).unwrap();
        assert_eq!(back.server, c.server);
        assert_eq!(
            back.token.as_deref().map(|s| s.as_str()),
            Some("dk_agent_xyz")
        );
        assert_eq!(back.project.as_deref(), Some("p1"));
    }

    #[test]
    fn debug_hides_tokens() {
        let c = Config {
            token: Some(Zeroizing::new("dk_agent_secret".into())),
            ..Default::default()
        };
        assert!(!format!("{c:?}").contains("dk_agent_secret"));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_world_readable_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "server = \"https://x\"\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = Config::load(&path).unwrap_err().to_string();
        assert!(err.contains("chmod 600"), "{err}");
    }

    #[test]
    fn parses_custom_routes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        Config::default().save(&path).unwrap();
        std::fs::write(
            &path,
            r#"
server = "https://darkey.example.com"

[proxy]
presets = ["openai"]

[[proxy.routes]]
prefix = "/mistral"
upstream = "https://api.mistral.ai"
headers = { Authorization = "Bearer {{MISTRAL_API_KEY}}" }
"#,
        )
        .unwrap();
        let c = Config::load(&path).unwrap();
        assert_eq!(
            c.proxy.presets.as_deref(),
            Some(&["openai".to_string()][..])
        );
        assert_eq!(c.proxy.routes.len(), 1);
        assert_eq!(c.proxy.routes[0].prefix, "/mistral");
    }
}
