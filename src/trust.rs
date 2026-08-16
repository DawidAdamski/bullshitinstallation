//! Trust-on-first-use pinning.
//!
//! The first time you approve a script from a URL, its digest is recorded.
//! Every later run compares against that pin, so the interesting question
//! stops being "is this script safe?" (which you cannot fully answer) and
//! becomes "has it changed since I last read it?" (which you can).
//!
//! Approved scripts are kept on disk so a change can be shown as a diff
//! instead of just a different hash.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TrustStore {
    #[serde(default, rename = "entry")]
    pub entries: Vec<TrustEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustEntry {
    pub url: String,
    pub sha256: String,
    #[serde(default)]
    pub final_url: String,
    #[serde(default)]
    pub interpreter: String,
    pub first_seen: String,
    pub last_approved: String,
    #[serde(default)]
    pub approvals: u32,
    /// Basename of the stored copy under `scripts/`, when we kept one.
    #[serde(default)]
    pub script_file: Option<String>,
}

pub fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "unknown".into())
}

pub fn data_dir() -> Result<PathBuf> {
    if let Some(custom) = std::env::var_os("BSI_HOME") {
        return Ok(PathBuf::from(custom));
    }
    let base = dirs::data_dir()
        .or_else(dirs::home_dir)
        .context("could not determine a data directory for bsi")?;
    Ok(base.join("bsi"))
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path).with_context(|| format!("could not create {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    fs::write(path, bytes).with_context(|| format!("could not write {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

impl TrustStore {
    pub fn path() -> Result<PathBuf> {
        Ok(data_dir()?.join("trust.toml"))
    }

    pub fn load() -> Result<Self> {
        let p = Self::path()?;
        if !p.exists() {
            return Ok(Self::default());
        }
        let text =
            fs::read_to_string(&p).with_context(|| format!("could not read {}", p.display()))?;
        // A corrupt store must not stop you from installing anything, but it
        // must not silently be treated as "nothing was ever pinned" either.
        toml::from_str(&text).with_context(|| {
            format!(
                "{} is corrupt. Fix or delete it; until then bsi cannot tell you whether \
                 a script has changed since you approved it.",
                p.display()
            )
        })
    }

    pub fn save(&self) -> Result<()> {
        let p = Self::path()?;
        let text = toml::to_string_pretty(self).context("could not serialise the trust store")?;
        write_private(&p, text.as_bytes())
    }

    pub fn lookup(&self, url: &str) -> Option<&TrustEntry> {
        self.entries.iter().find(|e| e.url == url)
    }

    pub fn forget(&mut self, url: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.url != url);
        before != self.entries.len()
    }

    /// Record (or refresh) an approval for `url` at digest `sha`.
    pub fn approve(
        &mut self,
        url: &str,
        sha: &str,
        final_url: &str,
        interpreter: &str,
        script_file: Option<String>,
    ) {
        let now = now_rfc3339();
        if let Some(e) = self.entries.iter_mut().find(|e| e.url == url) {
            e.sha256 = sha.to_string();
            e.final_url = final_url.to_string();
            e.interpreter = interpreter.to_string();
            e.last_approved = now;
            e.approvals += 1;
            if script_file.is_some() {
                e.script_file = script_file;
            }
        } else {
            self.entries.push(TrustEntry {
                url: url.to_string(),
                sha256: sha.to_string(),
                final_url: final_url.to_string(),
                interpreter: interpreter.to_string(),
                first_seen: now.clone(),
                last_approved: now,
                approvals: 1,
                script_file,
            });
        }
        self.entries.sort_by(|a, b| a.url.cmp(&b.url));
    }
}

pub fn scripts_dir() -> Result<PathBuf> {
    let d = data_dir()?.join("scripts");
    ensure_private_dir(&d)?;
    Ok(d)
}

/// Keep a copy of an approved script, named by its digest.
pub fn store_script(sha: &str, ext: &str, bytes: &[u8]) -> Result<String> {
    let name = format!("{sha}.{ext}");
    let path = scripts_dir()?.join(&name);
    if !path.exists() {
        write_private(&path, bytes)?;
    }
    Ok(name)
}

pub fn read_stored(name: &str) -> Option<Vec<u8>> {
    let p = scripts_dir().ok()?.join(name);
    fs::read(p).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approve_then_lookup_roundtrips() {
        let mut s = TrustStore::default();
        s.approve("https://a/i.sh", "abc", "https://a/i.sh", "sh", None);
        assert_eq!(s.lookup("https://a/i.sh").unwrap().sha256, "abc");
        assert_eq!(s.lookup("https://a/i.sh").unwrap().approvals, 1);

        s.approve("https://a/i.sh", "def", "https://a/i.sh", "sh", None);
        let e = s.lookup("https://a/i.sh").unwrap();
        assert_eq!(e.sha256, "def");
        assert_eq!(e.approvals, 2, "re-approval should update, not duplicate");
        assert_eq!(s.entries.len(), 1);

        assert!(s.forget("https://a/i.sh"));
        assert!(s.lookup("https://a/i.sh").is_none());
    }

    #[test]
    fn store_serialises_to_toml_and_back() {
        let mut s = TrustStore::default();
        s.approve(
            "https://a/i.sh",
            "abc",
            "https://a/i.sh",
            "sh",
            Some("abc.sh".into()),
        );
        let text = toml::to_string_pretty(&s).unwrap();
        let back: TrustStore = toml::from_str(&text).unwrap();
        assert_eq!(back.entries.len(), 1);
        assert_eq!(back.entries[0].script_file.as_deref(), Some("abc.sh"));
    }
}
