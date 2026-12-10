use crate::config::{state_dir, write_json_atomic};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct FileLock {
    file: File,
}

impl FileLock {
    pub fn acquire(path: &Path, exclusive: bool, nonblocking: bool) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(path)?;
        let mut op = if exclusive { libc::LOCK_EX } else { libc::LOCK_SH };
        if nonblocking {
            op |= libc::LOCK_NB;
        }
        let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { file })
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn locks_dir() -> Result<PathBuf, String> {
    let dir = state_dir()?.join("locks");
    fs::create_dir_all(&dir).map_err(|e| format!("failed creating {}: {e}", dir.display()))?;
    Ok(dir)
}

fn leases_dir() -> Result<PathBuf, String> {
    let dir = state_dir()?.join("leases");
    fs::create_dir_all(&dir).map_err(|e| format!("failed creating {}: {e}", dir.display()))?;
    Ok(dir)
}

fn retained_dir() -> Result<PathBuf, String> {
    let base = state_dir()?;
    let dir = base.join("retained");
    fs::create_dir_all(&dir).map_err(|e| format!("failed creating {}: {e}", dir.display()))?;
    let parent_f = fs::File::open(&base)
        .map_err(|e| format!("failed opening {} for sync: {e}", base.display()))?;
    parent_f
        .sync_all()
        .map_err(|e| format!("failed syncing {}: {e}", base.display()))?;
    Ok(dir)
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn bake_lock() -> Result<FileLock, String> {
    let dir = locks_dir()?;
    FileLock::acquire(&dir.join("bake-image.lock"), true, true).map_err(|e| {
        if e.kind() == io::ErrorKind::WouldBlock {
            "another `cloud-fetch bake-image` is already running".to_string()
        } else {
            format!("failed acquiring bake lock: {e}")
        }
    })
}

pub fn try_acquire_bake_lock() -> Result<Option<FileLock>, String> {
    let dir = locks_dir()?;
    let path = dir.join("bake-image.lock");
    match FileLock::acquire(&path, true, true) {
        Ok(guard) => Ok(Some(guard)),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
        Err(e) => Err(format!("failed acquiring bake lock: {e}")),
    }
}

pub fn probe_bake_locked() -> Result<bool, String> {
    let dir = locks_dir()?;
    let path = dir.join("bake-image.lock");
    match fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("failed stating bake lock {}: {e}", path.display())),
    }
    match FileLock::acquire(&path, true, true) {
        Ok(_g) => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(true),
        Err(e) => Err(format!("failed probing bake lock: {e}")),
    }
}

pub fn budget_lock() -> Result<FileLock, String> {
    let dir = locks_dir()?;
    FileLock::acquire(&dir.join("budget.lock"), true, false)
        .map_err(|e| format!("failed acquiring budget lock: {e}"))
}

fn sanitize_id_for_lock(instance_id: &str) -> Result<String, String> {
    if instance_id.is_empty()
        || !instance_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!("invalid instance ID for lease: {instance_id:?}"));
    }
    Ok(instance_id.to_string())
}

pub fn acquire_instance_lease(instance_id: &str) -> Result<FileLock, String> {
    let safe = sanitize_id_for_lock(instance_id)?;
    let path = leases_dir()?.join(format!("{safe}.lock"));
    FileLock::acquire(&path, true, false)
        .map_err(|e| format!("failed acquiring instance lease for {safe}: {e}"))
}

pub fn try_acquire_instance_lease(lease_key: &str) -> Result<Option<FileLock>, String> {
    let safe = sanitize_id_for_lock(lease_key)?;
    let path = leases_dir()?.join(format!("{safe}.lock"));
    match FileLock::acquire(&path, true, true) {
        Ok(guard) => Ok(Some(guard)),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
        Err(e) => Err(format!("failed acquiring non-blocking lease for {safe}: {e}")),
    }
}

pub fn probe_instance_lease(instance_id: &str) -> Result<bool, String> {
    let safe = sanitize_id_for_lock(instance_id)?;
    let dir = leases_dir()?;
    let path = dir.join(format!("{safe}.lock"));
    match fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("failed stating lease {}: {e}", path.display())),
    }
    match FileLock::acquire(&path, true, true) {
        Ok(_guard) => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(true),
        Err(e) => Err(format!("failed probing lease for {safe}: {e}")),
    }
}

pub fn probe_instance_lease_any(name: &str, id: &str) -> Result<bool, String> {
    if probe_instance_lease(name)? {
        return Ok(true);
    }
    if !id.is_empty() && id != name {
        return probe_instance_lease(id);
    }
    Ok(false)
}

pub struct InstanceLeaseGuard {
    _guards: Vec<FileLock>,
}

pub fn try_lock_instance_for_reap(name: &str, id: &str) -> Result<Option<InstanceLeaseGuard>, String> {
    let mut guards = Vec::new();
    match try_acquire_instance_lease(name)? {
        Some(g) => guards.push(g),
        None => return Ok(None),
    }
    if !id.is_empty() && id != name {
        match try_acquire_instance_lease(id)? {
            Some(g) => guards.push(g),
            None => return Ok(None),
        }
    }
    Ok(Some(InstanceLeaseGuard { _guards: guards }))
}

pub fn remove_deleted_instance_lease(instance_id: &str) {
    if let Ok(safe) = sanitize_id_for_lock(instance_id) {
        if let Ok(dir) = leases_dir() {
            let _ = fs::remove_file(dir.join(format!("{safe}.lock")));
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RetentionRecord {
    pub instance_id: String,
    pub reason: String,
    pub retain_until_epoch: u64,
}

pub fn record_instance_retention(instance_id: &str, reason: &str, ttl_secs: u64) -> Result<(), String> {
    let safe = sanitize_id_for_lock(instance_id)?;
    let path = retained_dir()?.join(format!("{safe}.json"));
    let rec = RetentionRecord {
        instance_id: safe,
        reason: reason.to_string(),
        retain_until_epoch: now_epoch_secs().saturating_add(ttl_secs),
    };
    write_json_atomic(&path, &rec, 0o600)
}

pub fn probe_instance_retention(instance_id: &str) -> Result<Option<RetentionRecord>, String> {
    let safe = sanitize_id_for_lock(instance_id)?;
    let path = retained_dir()?.join(format!("{safe}.json"));
    match fs::read_to_string(&path) {
        Ok(raw) => {
            let rec: RetentionRecord = serde_json::from_str(&raw)
                .map_err(|e| format!("corrupt retention record {}: {e}", path.display()))?;
            if now_epoch_secs() < rec.retain_until_epoch {
                Ok(Some(rec))
            } else {
                let _ = fs::remove_file(&path);
                Ok(None)
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("failed reading retention record {}: {e}", path.display())),
    }
}

pub fn clear_instance_retention(instance_id: &str) {
    if let Ok(safe) = sanitize_id_for_lock(instance_id) {
        if let Ok(dir) = retained_dir() {
            let _ = fs::remove_file(dir.join(format!("{safe}.json")));
        }
    }
}

fn normalize_lock_key_path(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|d| d.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let mut tail = Vec::new();
    let mut cur = abs.as_path();
    loop {
        if let Ok(canon) = fs::canonicalize(cur) {
            let mut out = canon;
            for comp in tail.into_iter().rev() {
                out.push(comp);
            }
            return out;
        }
        match (cur.parent(), cur.file_name()) {
            (Some(p), Some(name)) => {
                tail.push(name.to_os_string());
                cur = p;
            }
            _ => return abs,
        }
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

pub fn ssh_key_lock(key_path: &Path) -> Result<FileLock, String> {
    let dir = locks_dir()?;
    let norm = normalize_lock_key_path(key_path);
    let hash = fnv1a_64(norm.as_os_str().as_encoded_bytes());
    FileLock::acquire(&dir.join(format!("ssh-key-{hash:016x}.lock")), true, false)
        .map_err(|e| format!("failed acquiring ssh key lock for {}: {e}", key_path.display()))
}
