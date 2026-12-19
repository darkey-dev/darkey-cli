use std::collections::BTreeMap;

use zeroize::Zeroizing;

/// Secret values resolved for one command or request. Never printed: `Debug` shows names only.
#[derive(Default, Clone)]
pub struct Secrets(BTreeMap<String, Zeroizing<String>>);

impl Secrets {
    pub fn from_map(map: BTreeMap<String, Zeroizing<String>>) -> Self {
        Self(map)
    }

    pub fn from_pairs(pairs: impl IntoIterator<Item = (String, String)>) -> Self {
        Self(
            pairs
                .into_iter()
                .map(|(k, v)| (k, Zeroizing::new(v)))
                .collect(),
        )
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    pub fn names(&self) -> Vec<String> {
        self.0.keys().cloned().collect()
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(|v| v.as_str())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.0.keys()).finish()
    }
}

/// A file secret (.p8, .p12, PEM...): its original file name and decoded bytes.
#[derive(Clone)]
pub struct SecretFile {
    pub filename: String,
    pub content: Zeroizing<Vec<u8>>,
}

/// Everything resolved for one command: text secrets (injected as values) and file secrets
/// (written to a private directory, injected as paths). `Debug` shows names only.
#[derive(Default, Clone)]
pub struct Resolved {
    pub secrets: Secrets,
    pub files: BTreeMap<String, SecretFile>,
}

impl Resolved {
    pub fn names(&self) -> Vec<String> {
        let mut names = self.secrets.names();
        names.extend(self.files.keys().cloned());
        names.sort();
        names
    }
}

impl From<Secrets> for Resolved {
    fn from(secrets: Secrets) -> Self {
        Self {
            secrets,
            files: BTreeMap::new(),
        }
    }
}

impl std::fmt::Debug for Resolved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolved")
            .field("secrets", &self.secrets)
            .field("files", &self.files.keys().collect::<Vec<_>>())
            .finish()
    }
}
