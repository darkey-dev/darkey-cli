//! File secrets for `darkey run`: written to a private temporary directory for the lifetime of
//! one child process, and passed to it as paths.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::secrets::SecretFile;

/// The directory holding one command's file secrets. Dropping it overwrites the files with zeros
/// and removes the directory, also when unwinding from a panic.
pub struct TempFiles {
    dir: Option<tempfile::TempDir>,
    paths: BTreeMap<String, PathBuf>,
}

impl TempFiles {
    /// Writes each file as `<dir>/<filename>`, or `<dir>/<NAME>/<filename>` when several secrets
    /// share a file name. The directories are 0700, the files 0600. Prefers
    /// `$XDG_RUNTIME_DIR` (usually a per-user tmpfs) over the system temporary directory.
    pub fn create(files: &BTreeMap<String, SecretFile>) -> Result<Self> {
        if files.is_empty() {
            return Ok(Self {
                dir: None,
                paths: BTreeMap::new(),
            });
        }
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let dir = private_dir_builder()
            .prefix("darkey-run-")
            .tempdir_in(&base)
            .with_context(|| format!("creating a private directory in {}", base.display()))?;
        let mut this = Self {
            dir: Some(dir),
            paths: BTreeMap::new(),
        };
        let root = this.path().expect("just created").to_path_buf();
        for (name, file) in files {
            check_filename(&file.filename)
                .with_context(|| format!("file secret {name} has an unsafe file name"))?;
            let shared = files
                .iter()
                .any(|(other, f)| other != name && f.filename == file.filename);
            let parent = if shared {
                check_filename(name)?;
                let sub = root.join(name);
                create_private_dir(&sub)?;
                sub
            } else {
                root.clone()
            };
            let path = parent.join(&file.filename);
            write_private(&path, &file.content)
                .with_context(|| format!("writing file secret {name}"))?;
            this.paths.insert(name.clone(), path);
        }
        Ok(this)
    }

    /// The directory, if any file was written.
    pub fn path(&self) -> Option<&Path> {
        self.dir.as_ref().map(|d| d.path())
    }

    /// `(secret name, absolute path)` pairs, to put in the child's environment.
    pub fn env(&self) -> impl Iterator<Item = (&str, &Path)> {
        self.paths.iter().map(|(k, v)| (k.as_str(), v.as_path()))
    }
}

impl Drop for TempFiles {
    fn drop(&mut self) {
        // Best effort: the child may have deleted or replaced a file. TempDir removes the rest.
        for path in self.paths.values() {
            if let Ok(meta) = std::fs::symlink_metadata(path)
                && meta.is_file()
                && let Ok(mut f) = OpenOptions::new().write(true).open(path)
            {
                let _ = f.write_all(&vec![0u8; meta.len() as usize]);
                let _ = f.sync_all();
            }
        }
        if let Some(dir) = self.dir.take() {
            let _ = dir.close();
        }
    }
}

/// A plain file name: no separators, NUL or control characters, not `.` or `..`.
fn check_filename(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || name
            .chars()
            .any(|c| c == '/' || c == '\\' || c.is_control())
    {
        bail!("invalid file name {name:?}");
    }
    Ok(())
}

#[cfg(unix)]
fn private_dir_builder() -> tempfile::Builder<'static, 'static> {
    use std::os::unix::fs::PermissionsExt;
    let mut b = tempfile::Builder::new();
    b.permissions(std::fs::Permissions::from_mode(0o700));
    b
}

#[cfg(not(unix))]
fn private_dir_builder() -> tempfile::Builder<'static, 'static> {
    tempfile::Builder::new()
}

fn create_private_dir(path: &Path) -> Result<()> {
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(path)
        .with_context(|| format!("creating {}", path.display()))
}

fn write_private(path: &Path, content: &[u8]) -> Result<()> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    f.write_all(content)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    fn file(name: &str, content: &[u8]) -> SecretFile {
        SecretFile {
            filename: name.into(),
            content: Zeroizing::new(content.to_vec()),
        }
    }

    #[test]
    fn writes_private_files_and_removes_them() {
        let files = BTreeMap::from([
            ("APPLE_KEY".to_string(), file("AuthKey_X.p8", b"key-one")),
            ("CERT".to_string(), file("cert.p12", &[0, 159, 146, 150])),
        ]);
        let t = TempFiles::create(&files).unwrap();
        let dir = t.path().unwrap().to_path_buf();
        let env: BTreeMap<_, _> = t.env().map(|(k, v)| (k.to_owned(), v.to_owned())).collect();
        assert_eq!(env["APPLE_KEY"], dir.join("AuthKey_X.p8"));
        assert!(env["APPLE_KEY"].is_absolute());
        assert_eq!(std::fs::read(&env["APPLE_KEY"]).unwrap(), b"key-one");
        assert_eq!(std::fs::read(&env["CERT"]).unwrap(), [0, 159, 146, 150]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&dir), 0o700);
            assert_eq!(mode(&env["APPLE_KEY"]), 0o600);
            assert_eq!(mode(&env["CERT"]), 0o600);
        }
        drop(t);
        assert!(!dir.exists());
    }

    #[test]
    fn same_file_name_goes_to_subdirectories() {
        let files = BTreeMap::from([
            ("A".to_string(), file("key.pem", b"a")),
            ("B".to_string(), file("key.pem", b"b")),
            ("C".to_string(), file("other.pem", b"c")),
        ]);
        let t = TempFiles::create(&files).unwrap();
        let dir = t.path().unwrap().to_path_buf();
        let env: BTreeMap<_, _> = t.env().map(|(k, v)| (k.to_owned(), v.to_owned())).collect();
        assert_eq!(env["A"], dir.join("A").join("key.pem"));
        assert_eq!(env["B"], dir.join("B").join("key.pem"));
        assert_eq!(env["C"], dir.join("other.pem"));
        assert_eq!(std::fs::read(&env["B"]).unwrap(), b"b");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("A"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700);
        }
    }

    #[test]
    fn removed_on_panic() {
        let files = BTreeMap::from([("K".to_string(), file("k.pem", b"x"))]);
        let dir = std::sync::Mutex::new(None);
        let r = std::panic::catch_unwind(|| {
            let t = TempFiles::create(&files).unwrap();
            *dir.lock().unwrap() = Some(t.path().unwrap().to_path_buf());
            panic!("boom");
        });
        assert!(r.is_err());
        let dir = dir.lock().unwrap().clone().unwrap();
        assert!(!dir.exists());
    }

    #[test]
    fn rejects_unsafe_file_names() {
        for bad in ["", ".", "..", "../x", "a/b", "a\\b", "a\0b", "a\nb"] {
            let files = BTreeMap::from([("K".to_string(), file(bad, b"x"))]);
            assert!(TempFiles::create(&files).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn no_files_no_directory() {
        let t = TempFiles::create(&BTreeMap::new()).unwrap();
        assert!(t.path().is_none());
        assert_eq!(t.env().count(), 0);
    }
}
