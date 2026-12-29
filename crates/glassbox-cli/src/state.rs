//! Local persistent sandbox metadata store (`~/.glassbox/sandboxes/<id>/metadata.json`).

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use chrono::Utc;
use glassbox_egress::NetworkPolicy;
use glassbox_policy::FilePolicy;
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::config::Paths;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxStatus {
    Starting,
    Running,
    Paused,
    Stopped,
    Failed,
    Removed,
}

impl std::fmt::Display for SandboxStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            SandboxStatus::Starting => "starting",
            SandboxStatus::Running => "running",
            SandboxStatus::Paused => "paused",
            SandboxStatus::Stopped => "stopped",
            SandboxStatus::Failed => "failed",
            SandboxStatus::Removed => "removed",
        };
        write!(f, "{s}")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub id: String,
    pub msb_name: String,
    pub image: String,
    pub status: SandboxStatus,
    pub created_at_unix_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<FilePolicy>,

    pub cpus: u8,
    pub memory_mib: u32,
    pub capture: bool,
    /// The host capture dir is bind-mounted into the guest (capture on and toolkit present).
    #[serde(default)]
    pub capture_mounted: bool,
    #[serde(default)]
    pub run_as_root: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Family this sandbox belongs to (`~/.glassbox/families/<id>`): a sandbox and its
    /// forks share one egress proxy and one capture mount, which outlive any one member.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub family_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub proxy_addr: String,
    #[serde(default)]
    pub proxy_pid: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub control_sock: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub capture_dir: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub blocked_path: String,
}

pub struct Store {
    paths: Paths,
}

impl SandboxStatus {
    /// The VM may still be running and using its egress proxy.
    pub fn is_live(self) -> bool {
        matches!(self, Self::Starting | Self::Running | Self::Paused)
    }
}

impl Store {
    pub fn new(paths: Paths) -> Self {
        Self { paths }
    }

    pub fn new_id() -> String {
        let mut bytes = [0u8; 6];
        rand::thread_rng().fill_bytes(&mut bytes);
        format!("sbx_{}", hex::encode(bytes))
    }

    pub fn now_unix_ms() -> i64 {
        Utc::now().timestamp_millis()
    }

    pub fn sandbox_dir(&self, id: &str) -> PathBuf {
        self.paths.sandboxes_dir().join(id)
    }

    pub fn family_dir(&self, family_id: &str) -> PathBuf {
        self.paths.families_dir().join(family_id)
    }

    /// The family's boot dir on the host, mounted read-only at the guest's `/.msb-boot`:
    /// the toolkit and the read-only path list its boot hook reads.
    pub fn family_boot_dir(&self, family_id: &str) -> PathBuf {
        self.family_dir(family_id).join("boot")
    }

    /// The family's capture mount on the host; each member writes to `<it>/<sandbox id>`.
    pub fn family_capture_root(&self, family_id: &str) -> PathBuf {
        self.family_dir(family_id).join("capture")
    }

    /// Creates a fresh, private family dir and returns its id and path.
    pub fn init_family_dir(&self) -> Result<(String, PathBuf)> {
        let id = Self::new_id().replacen("sbx_", "fam_", 1);
        let dir = self.family_dir(&id);
        std::fs::create_dir_all(dir.join("capture"))?;
        for d in [dir.clone(), dir.join("capture")] {
            let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
        }
        Ok((id, dir))
    }

    /// Other members of `rec`'s family (they share its egress proxy).
    pub fn family_members(&self, rec: &Record) -> Result<Vec<Record>> {
        if rec.family_id.is_empty() {
            return Ok(Vec::new());
        }
        Ok(self
            .list()?
            .into_iter()
            .filter(|r| r.id != rec.id && r.family_id == rec.family_id)
            .collect())
    }

    /// Creates a sandbox's record dir and its capture dir inside its family's mount.
    pub fn init_sandbox_dirs(&self, id: &str, family_id: &str) -> Result<(PathBuf, PathBuf)> {
        let sbx_dir = self.sandbox_dir(id);
        std::fs::create_dir_all(&sbx_dir)?;
        let capture_dir = self.family_capture_root(family_id).join(id);
        std::fs::create_dir_all(&capture_dir)?;
        for d in [&sbx_dir, &capture_dir] {
            let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700));
        }
        Ok((sbx_dir, capture_dir))
    }

    pub fn save(&self, rec: &Record) -> Result<()> {
        let dir = self.sandbox_dir(&rec.id);
        std::fs::create_dir_all(&dir)?;
        let meta = dir.join("metadata.json");
        let tmp = dir.join("metadata.json.tmp");
        let mut json = serde_json::to_string_pretty(rec)?;
        json.push('\n');
        std::fs::write(&tmp, json)?;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        std::fs::rename(&tmp, &meta)?;
        Ok(())
    }

    pub fn set_last(&self, id: &str) -> Result<()> {
        std::fs::create_dir_all(&self.paths.home)?;
        std::fs::write(self.paths.last_file(), format!("{id}\n"))?;
        Ok(())
    }

    pub fn get_last(&self) -> Result<String> {
        let s = std::fs::read_to_string(self.paths.last_file())?;
        let id = s.trim().to_string();
        if id.is_empty() {
            bail!("last sandbox pointer is empty");
        }
        Ok(id)
    }

    pub fn load(&self, id: &str) -> Result<Record> {
        let data = std::fs::read_to_string(self.sandbox_dir(id).join("metadata.json"))
            .with_context(|| format!("sandbox {id:?} not found"))?;
        Ok(serde_json::from_str(&data)?)
    }

    pub fn list(&self) -> Result<Vec<Record>> {
        let dir = self.paths.sandboxes_dir();
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                continue;
            }
            if let Some(id) = entry.file_name().to_str() {
                if let Ok(rec) = self.load(id) {
                    out.push(rec);
                }
            }
        }
        out.sort_by_key(|r| std::cmp::Reverse(r.created_at_unix_ms));
        Ok(out)
    }

    pub fn resolve(&self, reference: &str) -> Result<Record> {
        let r = reference.trim();
        if r.is_empty() {
            bail!("sandbox reference is empty");
        }
        if r == "last" {
            if let Ok(last_id) = self.get_last() {
                if let Ok(rec) = self.load(&last_id) {
                    return Ok(rec);
                }
            }
            let list = self.list()?;
            return list
                .into_iter()
                .next()
                .ok_or_else(|| anyhow::anyhow!("no sandboxes found"));
        }

        if let Ok(rec) = self.load(r) {
            return Ok(rec);
        }

        let list = self.list()?;
        if let Some(exact_name) = list.iter().find(|rec| rec.msb_name == r) {
            return Ok(exact_name.clone());
        }
        let matches: Vec<Record> = list
            .into_iter()
            .filter(|rec| rec.id.starts_with(r))
            .collect();
        match matches.len() {
            1 => Ok(matches.into_iter().next().unwrap()),
            0 => bail!("sandbox {r:?} not found"),
            n => bail!("ambiguous sandbox prefix {r:?} ({n} matches)"),
        }
    }

    /// Deletes a sandbox's record and its capture dir.
    pub fn delete(&self, rec: &Record) -> Result<()> {
        if !rec.capture_dir.is_empty() {
            let _ = std::fs::remove_dir_all(&rec.capture_dir);
        }
        let dir = self.sandbox_dir(&rec.id);
        if dir.exists() {
            std::fs::remove_dir_all(dir)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: &str, family_id: &str, status: SandboxStatus) -> Record {
        Record {
            id: id.into(),
            msb_name: id.into(),
            image: "alpine".into(),
            status,
            created_at_unix_ms: Store::now_unix_ms(),
            last_error: None,
            parent_id: None,
            network: None,
            files: None,
            cpus: 1,
            memory_mib: 512,
            capture: true,
            capture_mounted: true,
            run_as_root: false,
            env: BTreeMap::new(),
            family_id: family_id.into(),
            proxy_addr: String::new(),
            proxy_pid: 0,
            control_sock: String::new(),
            capture_dir: String::new(),
            blocked_path: String::new(),
        }
    }

    #[test]
    fn family_members_are_the_family_only() {
        let home = std::env::temp_dir().join(format!("glassbox-state-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let store = Store::new(Paths { home: home.clone() });

        let src = record("sbx_src", "fam_a", SandboxStatus::Running);
        let fork = record("sbx_fork", "fam_a", SandboxStatus::Paused);
        let gone = record("sbx_gone", "fam_a", SandboxStatus::Removed);
        let other = record("sbx_other", "fam_b", SandboxStatus::Running);
        for r in [&src, &fork, &gone, &other] {
            store.save(r).unwrap();
        }

        let mut users: Vec<String> = store
            .family_members(&src)
            .unwrap()
            .into_iter()
            .map(|r| r.id)
            .collect();
        users.sort();
        assert_eq!(users, vec!["sbx_fork", "sbx_gone"]);
        let live: Vec<String> = store
            .family_members(&src)
            .unwrap()
            .into_iter()
            .filter(|r| r.status.is_live())
            .map(|r| r.id)
            .collect();
        assert_eq!(live, vec!["sbx_fork"]);
        // A record without a proxy shares it with nobody.
        assert!(store
            .family_members(&record("sbx_x", "", SandboxStatus::Running))
            .unwrap()
            .is_empty());

        let (id, dir) = store.init_family_dir().unwrap();
        assert!(id.starts_with("fam_") && dir.join("capture").is_dir());
        let (_, cap) = store.init_sandbox_dirs("sbx_new", &id).unwrap();
        assert_eq!(cap, dir.join("capture").join("sbx_new"));
        let _ = std::fs::remove_dir_all(&home);
    }
}
