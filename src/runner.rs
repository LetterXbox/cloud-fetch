use crate::budget::enforce_budget_gate_cancelable;
use crate::config::{resolve_region, Config, RegionConfig};
use crate::gcp::tail_str;
use crate::locks::{
    acquire_instance_lease, clear_instance_retention, record_instance_retention, remove_deleted_instance_lease,
};
use crate::proc_unix::{global_stop_signal, SignalGuard};
use crate::provider::{build_provider, CreatedVm, Provider, RunnerVmSpec};
use crate::ssh::{
    build_rsync_ssh_command, build_ssh_base_args, ensure_ssh_keypair, run_ssh_exec_streaming,
    run_subprocess_stdout_to_file, run_subprocess_with_timeout_cancelable, write_ephemeral_known_hosts,
};
use crate::{write_stderr_line, write_stdout_line};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use flate2::read::GzDecoder;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{FromRawFd, RawFd};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tar::{Archive, EntryType};

const MAX_TIMEOUT_SECONDS: u64 = 86_400 * 30;
const MAX_SECRET_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ENV_FILE_BYTES: u64 = 1024 * 1024;
const MAX_JOB_SPEC_BYTES: usize = 24 * 1024 * 1024;
const MAX_PULL_ARCHIVE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_EXTRACTED_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MIN_CHECKPOINT_SECONDS: u64 = 15;
const RETENTION_TTL_SECS: u64 = 86_400;

#[derive(Debug, Clone)]
pub struct SecretSpec {
    pub local_path: PathBuf,
    pub remote_rel: String,
    pub content_base64: String,
}

#[derive(Debug, Clone)]
pub struct WorkerTarget {
    pub shard: usize,
    pub shards: usize,
    pub region_alias: String,
    pub region_cfg: RegionConfig,
    pub zone_offset: usize,
}

#[derive(Debug, Clone)]
pub struct RunOptions {
    pub workers: Vec<WorkerTarget>,
    pub source_dir: PathBuf,
    pub dest_dir: PathBuf,
    pub workdir: Option<String>,
    pub pull_patterns: Vec<String>,
    pub per_worker_out: bool,
    pub extra_excludes: Vec<String>,
    pub extra_includes: Vec<String>,
    pub no_default_excludes: bool,
    pub sensitive_source_rel_excludes: Vec<String>,
    pub secret_files: Vec<SecretSpec>,
    pub env_vars: BTreeMap<String, String>,
    pub setup_cmd: Option<String>,
    pub auto_uv: bool,
    pub timeout_secs: Option<u64>,
    pub checkpoint_every_secs: Option<u64>,
    pub machine_type: String,
    pub disk_gb: u32,
    pub keep_vm: bool,
    pub require_merged: bool,
    pub as_json: bool,
    pub command: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkerSummary {
    pub shard: usize,
    pub shards: usize,
    pub region: String,
    pub zone: String,
    pub vm_name: String,
    pub instance_id: Option<String>,
    pub ip: Option<String>,
    pub exit_code: i32,
    pub preempted: bool,
    pub timed_out: bool,
    pub cancelled: bool,
    pub pulled_files: Vec<String>,
    pub last_checkpoint: Option<String>,
    pub checkpoint_errors: Vec<String>,
    pub cleaned_up: bool,
    pub retained_for_recovery: bool,
    pub error: Option<String>,
}

#[derive(Default)]
pub struct OwnershipTracker {
    claimed_files: HashSet<String>,
    claimed_dirs: HashSet<String>,
}

impl OwnershipTracker {
    fn key(rel: &str) -> String {
        #[cfg(target_os = "macos")]
        {
            rel.to_lowercase()
        }
        #[cfg(not(target_os = "macos"))]
        {
            rel.to_string()
        }
    }

    pub fn try_claim(&mut self, rel: &str) -> bool {
        let norm_key = Self::key(rel);
        if self.claimed_files.contains(&norm_key) || self.claimed_dirs.contains(&norm_key) {
            return false;
        }
        let mut prefix = String::new();
        let parts: Vec<&str> = norm_key.split('/').collect();
        for part in &parts[..parts.len().saturating_sub(1)] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            if self.claimed_files.contains(&prefix) {
                return false;
            }
        }
        self.claimed_files.insert(norm_key.clone());
        prefix.clear();
        for part in &parts[..parts.len().saturating_sub(1)] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            self.claimed_dirs.insert(prefix.clone());
        }
        true
    }
}

pub fn random_hex(bytes_len: usize) -> Result<String, String> {
    let mut f = File::open("/dev/urandom").map_err(|e| format!("failed opening /dev/urandom: {e}"))?;
    let mut buf = vec![0u8; bytes_len];
    f.read_exact(&mut buf).map_err(|e| format!("failed reading /dev/urandom: {e}"))?;
    let mut out = String::with_capacity(bytes_len * 2);
    for b in buf {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

pub fn validate_rel_path(raw: &str, allow_empty: bool) -> Result<String, String> {
    if raw.contains('\0') || raw.contains('\n') || raw.contains('\r') {
        return Err("path contains disallowed control characters".to_string());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." {
        if allow_empty {
            return Ok(String::new());
        }
        return Err("relative path cannot be empty".to_string());
    }
    validate_exact_rel_path(trimmed)
}

pub fn validate_exact_rel_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw == "." {
        return Err("relative path cannot be empty".to_string());
    }
    if raw.contains('\0') || raw.contains('\n') || raw.contains('\r') {
        return Err("path contains disallowed control characters".to_string());
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(format!("absolute path not allowed: {raw:?}"));
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains('\\') {
            return Err(format!("disallowed path component in {raw:?}"));
        }
        parts.push(seg);
    }
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(_) => {}
            _ => return Err(format!("disallowed path component in {raw:?}")),
        }
    }
    Ok(parts.join("/"))
}

pub fn validate_pull_pattern(raw: &str) -> Result<String, String> {
    if raw.contains('\0') || raw.contains('\n') || raw.contains('\r') {
        return Err("pull pattern contains disallowed control characters".to_string());
    }
    if raw.contains('[') || raw.contains(']') {
        return Err(format!("bracket expressions are not supported in --pull pattern: {raw:?}"));
    }
    if raw.is_empty() || raw.trim().is_empty() {
        return Err("pull pattern cannot be empty".to_string());
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(format!("absolute pull pattern not allowed: {raw:?}"));
    }
    for comp in Path::new(raw).components() {
        if matches!(comp, Component::ParentDir | Component::RootDir | Component::Prefix(_)) {
            return Err(format!("disallowed path component in pull pattern: {raw:?}"));
        }
    }
    Ok(raw.trim_end_matches('/').to_string())
}

pub fn escape_rsync_literal(rel: &str) -> String {
    if !rel.contains('*') && !rel.contains('?') && !rel.contains('[') {
        return rel.to_string();
    }
    let mut out = String::with_capacity(rel.len() + 8);
    for ch in rel.chars() {
        if matches!(ch, '\\' | '*' | '?' | '[' | ']') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn segment_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern.is_empty() {
        return text.is_empty();
    }
    if text.is_empty() {
        return pattern.split('/').all(|seg| seg == "**");
    }
    let p_segs: Vec<&str> = pattern.split('/').collect();
    let t_segs: Vec<&str> = text.split('/').collect();
    let n = t_segs.len();
    let mut dp = vec![false; n + 1];
    dp[0] = true;
    for p_seg in p_segs {
        if p_seg == "**" {
            for j in 1..=n {
                dp[j] = dp[j] || dp[j - 1];
            }
        } else {
            let mut next = vec![false; n + 1];
            for j in 1..=n {
                if dp[j - 1] && segment_match(p_seg, t_segs[j - 1]) {
                    next[j] = true;
                }
            }
            dp = next;
        }
    }
    dp[n]
}

pub fn pattern_matches_rel_path(rel_path: &str, patterns: &[String]) -> bool {
    for pat in patterns {
        let trimmed = pat.trim_end_matches('/');
        if trimmed.is_empty() {
            continue;
        }
        if glob_match(trimmed, rel_path) {
            return true;
        }
        if !trimmed.contains('*')
            && !trimmed.contains('?')
            && (rel_path == trimmed || rel_path.starts_with(&format!("{trimmed}/")))
        {
            return true;
        }
    }
    false
}

pub fn validate_env_key(key: &str) -> Result<(), String> {
    let blocked = [
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "BASH_ENV",
        "ENV",
        "PYTHONSTARTUP",
        "PYTHONPATH",
    ];
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return Err("environment variable name cannot be empty".to_string());
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return Err(format!("invalid environment variable name: {key:?}"));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(format!("invalid environment variable name: {key:?}"));
    }
    if blocked.contains(&key) {
        return Err(format!("disallowed environment variable: {key:?}"));
    }
    Ok(())
}

pub fn parse_env_file_contents(raw: &str) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed
            .strip_prefix("export ")
            .map(|s| s.trim_start())
            .unwrap_or(trimmed);
        let Some((k, v)) = body.split_once('=') else {
            return Err(format!("invalid env file line {}: expected KEY=VALUE", idx + 1));
        };
        let key = k.trim();
        validate_env_key(key)?;
        let mut val = v.trim().to_string();
        if val.len() >= 2
            && ((val.starts_with('"') && val.ends_with('"')) || (val.starts_with('\'') && val.ends_with('\'')))
        {
            val = val[1..val.len() - 1].to_string();
        }
        if val.contains('\0') {
            return Err(format!("NUL byte in env value for {key}"));
        }
        map.insert(key.to_string(), val);
    }
    Ok(map)
}

pub fn expand_placeholders(template: &str, target: &WorkerTarget) -> String {
    template
        .replace("{shard}", &target.shard.to_string())
        .replace("{shard0}", &(target.shard - 1).to_string())
        .replace("{shards}", &target.shards.to_string())
        .replace("{region}", &target.region_alias)
}

fn validate_machine_type(raw: &str) -> Result<String, (String, i32)> {
    if raw.is_empty()
        || raw.len() > 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err((format!("invalid --machine-type {raw:?}"), 2));
    }
    Ok(raw.to_string())
}

fn validate_timeout_secs(raw: &str) -> Result<u64, (String, i32)> {
    let parsed: u64 = raw
        .parse()
        .map_err(|_| ("--timeout must be a positive integer".to_string(), 2))?;
    if parsed == 0 || parsed > MAX_TIMEOUT_SECONDS {
        return Err((format!("--timeout must be between 1 and {MAX_TIMEOUT_SECONDS}"), 2));
    }
    Ok(parsed)
}

fn collect_in_tree_rel_paths(local_path: &Path, source_dir: &Path, out: &mut Vec<String>) -> Result<(), String> {
    let abs_source = if source_dir.is_absolute() {
        source_dir.to_path_buf()
    } else {
        env::current_dir()
            .map(|d| d.join(source_dir))
            .unwrap_or_else(|_| source_dir.to_path_buf())
    };
    let abs_local = if local_path.is_absolute() {
        local_path.to_path_buf()
    } else {
        env::current_dir()
            .map(|d| d.join(local_path))
            .unwrap_or_else(|_| local_path.to_path_buf())
    };
    if let Ok(rel) = abs_local.strip_prefix(&abs_source) {
        let s = rel.to_str().ok_or_else(|| {
            format!(
                "refusing in-tree sensitive file with non-UTF8 path that cannot be safely excluded: {}",
                local_path.display()
            )
        })?;
        let norm = validate_exact_rel_path(s).map_err(|e| {
            format!(
                "refusing in-tree sensitive file {} that cannot be safely excluded: {e}",
                local_path.display()
            )
        })?;
        out.push(norm);
    }
    let cs = fs::canonicalize(source_dir)
        .map_err(|e| format!("failed canonicalizing --source {}: {e}", source_dir.display()))?;
    let cl = fs::canonicalize(local_path)
        .map_err(|e| format!("failed canonicalizing sensitive file {}: {e}", local_path.display()))?;
    if let Ok(rel) = cl.strip_prefix(&cs) {
        let s = rel.to_str().ok_or_else(|| {
            format!(
                "refusing in-tree sensitive file with non-UTF8 canonical path: {}",
                local_path.display()
            )
        })?;
        let norm = validate_exact_rel_path(s).map_err(|e| {
            format!(
                "refusing in-tree sensitive file {} that cannot be safely excluded: {e}",
                local_path.display()
            )
        })?;
        out.push(norm);
    }
    Ok(())
}

fn load_secret_spec(raw: &str, source_dir: &Path) -> Result<SecretSpec, (String, i32)> {
    let (local_str, remote_override) = match raw.split_once(':') {
        Some((l, r)) => (l, Some(r)),
        None => (raw, None),
    };
    if local_str.trim().is_empty() {
        return Err(("--secret-file requires a local file path".to_string(), 2));
    }
    let local_path = PathBuf::from(local_str);
    let meta = fs::metadata(&local_path)
        .map_err(|e| (format!("cannot access secret file {}: {e}", local_path.display()), 2))?;
    if !meta.is_file() {
        return Err((
            format!("secret file {} is not a regular file", local_path.display()),
            2,
        ));
    }
    if meta.len() > MAX_SECRET_FILE_BYTES {
        return Err((
            format!("secret file {} exceeds 4 MiB limit", local_path.display()),
            2,
        ));
    }
    let remote_rel = if let Some(ov) = remote_override {
        validate_rel_path(ov, false).map_err(|e| (format!("invalid --secret-file target: {e}"), 2))?
    } else {
        let canon_src = fs::canonicalize(source_dir).unwrap_or_else(|_| source_dir.to_path_buf());
        let canon_local = fs::canonicalize(&local_path).unwrap_or_else(|_| local_path.clone());
        if let Ok(rel) = canon_local.strip_prefix(&canon_src) {
            validate_exact_rel_path(&rel.to_string_lossy()).map_err(|e| (e, 2))?
        } else {
            let base = local_path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| ("invalid secret file name".to_string(), 2))?;
            validate_exact_rel_path(base).map_err(|e| (e, 2))?
        }
    };
    let bytes = fs::read(&local_path)
        .map_err(|e| (format!("failed reading secret file {}: {e}", local_path.display()), 2))?;
    Ok(SecretSpec {
        local_path,
        remote_rel,
        content_base64: BASE64.encode(bytes),
    })
}

pub fn parse_run_args(cfg: &Config, args: &[String]) -> Result<RunOptions, (String, i32)> {
    let mut region_arg: Option<String> = None;
    let mut regions_arg: Option<String> = None;
    let mut workers_count: Option<usize> = None;
    let mut source_dir = PathBuf::from(".");
    let mut dest_dir: Option<PathBuf> = None;
    let mut workdir: Option<String> = None;
    let mut pull_patterns = Vec::new();
    let mut per_worker_out = false;
    let mut extra_excludes = Vec::new();
    let mut extra_includes = Vec::new();
    let mut no_default_excludes = false;
    let mut raw_secret_files = Vec::new();
    let mut env_files = Vec::new();
    let mut env_entries = Vec::new();
    let mut setup_cmd: Option<String> = None;
    let mut auto_uv = false;
    let mut timeout_secs: Option<u64> = None;
    let mut checkpoint_every_secs: Option<u64> = None;
    let mut machine_type = cfg.machine_type.clone();
    let mut disk_gb = cfg.disk_size_gb;
    let mut keep_vm = false;
    let mut require_merged = cfg.require_merged;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() && args[i] != "--" {
        match args[i].as_str() {
            "--region" | "-r" if i + 1 < args.len() => {
                region_arg = Some(args[i + 1].clone());
                i += 2;
            }
            "--regions" if i + 1 < args.len() => {
                regions_arg = Some(args[i + 1].clone());
                i += 2;
            }
            "--workers" | "-w" if i + 1 < args.len() => {
                let n: usize = args[i + 1]
                    .parse()
                    .map_err(|_| ("--workers must be a positive integer".to_string(), 2))?;
                workers_count = Some(n);
                i += 2;
            }
            "--source" | "-s" if i + 1 < args.len() => {
                source_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--dest" | "-d" if i + 1 < args.len() => {
                dest_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--workdir" if i + 1 < args.len() => {
                let rel = validate_rel_path(&args[i + 1], true).map_err(|e| (e, 2))?;
                workdir = if rel.is_empty() { None } else { Some(rel) };
                i += 2;
            }
            "--pull" | "-p" if i + 1 < args.len() => {
                let pat = validate_pull_pattern(&args[i + 1]).map_err(|e| (e, 2))?;
                pull_patterns.push(pat);
                i += 2;
            }
            "--per-worker-out" => {
                per_worker_out = true;
                i += 1;
            }
            "--exclude" if i + 1 < args.len() => {
                extra_excludes.push(args[i + 1].clone());
                i += 2;
            }
            "--include" if i + 1 < args.len() => {
                extra_includes.push(args[i + 1].clone());
                i += 2;
            }
            "--no-default-excludes" => {
                no_default_excludes = true;
                i += 1;
            }
            "--secret-file" if i + 1 < args.len() => {
                raw_secret_files.push(args[i + 1].clone());
                i += 2;
            }
            "--env-file" if i + 1 < args.len() => {
                env_files.push(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--env" | "-e" if i + 1 < args.len() => {
                env_entries.push(args[i + 1].clone());
                i += 2;
            }
            "--setup" if i + 1 < args.len() => {
                setup_cmd = Some(args[i + 1].clone());
                i += 2;
            }
            "--uv" => {
                auto_uv = true;
                i += 1;
            }
            "--timeout" if i + 1 < args.len() => {
                timeout_secs = Some(validate_timeout_secs(&args[i + 1])?);
                i += 2;
            }
            "--checkpoint-every" if i + 1 < args.len() => {
                let secs: u64 = args[i + 1]
                    .parse()
                    .map_err(|_| ("--checkpoint-every must be an integer >= 15".to_string(), 2))?;
                if secs < MIN_CHECKPOINT_SECONDS {
                    return Err((
                        format!("--checkpoint-every must be at least {MIN_CHECKPOINT_SECONDS}s"),
                        2,
                    ));
                }
                checkpoint_every_secs = Some(secs);
                i += 2;
            }
            "--machine-type" if i + 1 < args.len() => {
                machine_type = validate_machine_type(&args[i + 1])?;
                i += 2;
            }
            "--disk-gb" if i + 1 < args.len() => {
                let gb: u32 = args[i + 1]
                    .parse()
                    .map_err(|_| ("--disk-gb must be between 15 and 200".to_string(), 2))?;
                if !(15..=200).contains(&gb) {
                    return Err(("--disk-gb must be between 15 and 200".to_string(), 2));
                }
                disk_gb = gb;
                i += 2;
            }
            "--keep" => {
                keep_vm = true;
                i += 1;
            }
            "--require-merged" => {
                require_merged = true;
                i += 1;
            }
            "--allow-unmerged" => {
                require_merged = false;
                i += 1;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            other => {
                return Err((format!("unknown or incomplete run option: {other}"), 2));
            }
        }
    }
    if i >= args.len() || args[i] != "--" || i + 1 >= args.len() {
        return Err(("run requires `-- COMMAND [ARG ...]`".to_string(), 2));
    }
    let command = args[i + 1..].to_vec();

    if regions_arg.is_some() && (region_arg.is_some() || workers_count.is_some()) {
        return Err(("--regions cannot be combined with --region or --workers".to_string(), 2));
    }

    let workers = if let Some(list) = regions_arg {
        let items: Vec<&str> = list.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
        if items.is_empty() {
            return Err(("--regions must list at least one region".to_string(), 2));
        }
        if items.len() > cfg.max_workers {
            return Err((
                format!(
                    "requested {} workers exceeds maxWorkers ({})",
                    items.len(),
                    cfg.max_workers
                ),
                2,
            ));
        }
        let mut counts_per_region: BTreeMap<String, usize> = BTreeMap::new();
        let total = items.len();
        let mut targets = Vec::with_capacity(total);
        for (idx, raw) in items.iter().enumerate() {
            let (alias, rcfg) = resolve_region(cfg, Some(raw))?;
            let offset = counts_per_region.entry(alias.clone()).or_insert(0);
            let zone_offset = *offset;
            *offset += 1;
            targets.push(WorkerTarget {
                shard: idx + 1,
                shards: total,
                region_alias: alias,
                region_cfg: rcfg,
                zone_offset,
            });
        }
        targets
    } else {
        let count = workers_count.unwrap_or(1);
        if count == 0 || count > cfg.max_workers {
            return Err((
                format!("--workers must be between 1 and {}", cfg.max_workers),
                2,
            ));
        }
        let (alias, rcfg) = resolve_region(cfg, region_arg.as_deref())?;
        (0..count)
            .map(|idx| WorkerTarget {
                shard: idx + 1,
                shards: count,
                region_alias: alias.clone(),
                region_cfg: rcfg.clone(),
                zone_offset: idx,
            })
            .collect()
    };

    if !source_dir.is_dir() {
        return Err((format!("--source {} is not a directory", source_dir.display()), 2));
    }
    let dest = dest_dir.unwrap_or_else(|| source_dir.clone());
    if !dest.exists() {
        fs::create_dir_all(&dest)
            .map_err(|e| (format!("failed creating --dest {}: {e}", dest.display()), 2))?;
    } else if !dest.is_dir() {
        return Err((format!("--dest {} is not a directory", dest.display()), 2));
    }

    if let Some(wd) = &workdir {
        let local_wd = source_dir.join(wd);
        if !local_wd.is_dir() {
            return Err((
                format!("--workdir {} does not exist inside {}", wd, source_dir.display()),
                2,
            ));
        }
    }

    let mut sensitive_excludes = Vec::new();
    let mut env_vars = BTreeMap::new();
    for ef in &env_files {
        let meta = fs::metadata(ef)
            .map_err(|e| (format!("cannot access --env-file {}: {e}", ef.display()), 2))?;
        if !meta.is_file() {
            return Err((format!("--env-file {} is not a regular file", ef.display()), 2));
        }
        if meta.len() > MAX_ENV_FILE_BYTES {
            return Err((format!("--env-file {} exceeds 1 MiB limit", ef.display()), 2));
        }
        collect_in_tree_rel_paths(ef, &source_dir, &mut sensitive_excludes).map_err(|e| (e, 2))?;
        let raw = fs::read_to_string(ef)
            .map_err(|e| (format!("failed reading --env-file {}: {e}", ef.display()), 2))?;
        let parsed = parse_env_file_contents(&raw).map_err(|e| (format!("{}: {e}", ef.display()), 2))?;
        env_vars.extend(parsed);
    }
    for entry in &env_entries {
        if let Some((k, v)) = entry.split_once('=') {
            validate_env_key(k).map_err(|e| (e, 2))?;
            if v.contains('\0') {
                return Err((format!("NUL byte in --env value for {k}"), 2));
            }
            env_vars.insert(k.to_string(), v.to_string());
        } else {
            validate_env_key(entry).map_err(|e| (e, 2))?;
            let val = env::var(entry).map_err(|_| (format!("--env {entry} is not set in local environment"), 2))?;
            env_vars.insert(entry.clone(), val);
        }
    }

    let mut secret_files = Vec::with_capacity(raw_secret_files.len());
    for raw in &raw_secret_files {
        let spec = load_secret_spec(raw, &source_dir)?;
        collect_in_tree_rel_paths(&spec.local_path, &source_dir, &mut sensitive_excludes).map_err(|e| (e, 2))?;
        sensitive_excludes.push(spec.remote_rel.clone());
        secret_files.push(spec);
    }
    sensitive_excludes.sort();
    sensitive_excludes.dedup();

    let est_spec = json!({
        "workdir": workdir.as_deref().unwrap_or(""),
        "setup": setup_cmd,
        "command": command,
        "env": env_vars,
        "secrets": secret_files.iter().map(|s| json!({"relPath": s.remote_rel, "contentBase64": s.content_base64})).collect::<Vec<_>>(),
        "timeoutSecs": timeout_secs,
    });
    let est_size = serde_json::to_vec(&est_spec)
        .map_err(|e| (format!("failed serializing job spec: {e}"), 2))?
        .len();
    if est_size > MAX_JOB_SPEC_BYTES {
        return Err((
            format!("serialized job spec ({est_size} bytes) exceeds {MAX_JOB_SPEC_BYTES} byte limit"),
            2,
        ));
    }

    Ok(RunOptions {
        workers,
        source_dir,
        dest_dir: dest,
        workdir,
        pull_patterns,
        per_worker_out,
        extra_excludes,
        extra_includes,
        no_default_excludes,
        sensitive_source_rel_excludes: sensitive_excludes,
        secret_files,
        env_vars,
        setup_cmd,
        auto_uv,
        timeout_secs,
        checkpoint_every_secs,
        machine_type,
        disk_gb,
        keep_vm,
        require_merged,
        as_json,
        command,
    })
}

fn git_output_os<I, S>(dir: &Path, args: I) -> Result<std::process::Output, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let arg_vec: Vec<OsString> = args.into_iter().map(|s| s.as_ref().to_os_string()).collect();
    let mut cmd = Command::new("git");
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CEILING_DIRECTORIES",
        "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    ] {
        cmd.env_remove(var);
    }
    cmd.arg("-C")
        .arg(dir)
        .args(&arg_vec)
        .output()
        .map_err(|e| format!("failed running git: {e}"))
}

fn trim_single_trailing_lf(mut bytes: Vec<u8>) -> Vec<u8> {
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    bytes
}

fn git_toplevel_path(dir: &Path) -> Result<Option<PathBuf>, String> {
    let top = git_output_os(dir, ["rev-parse", "--show-toplevel"])?;
    if top.status.success() {
        let raw = trim_single_trailing_lf(top.stdout);
        if raw.is_empty() {
            return Err(format!(
                "git rev-parse --show-toplevel returned empty output for {}",
                dir.display()
            ));
        }
        return Ok(Some(PathBuf::from(OsString::from_vec(raw))));
    }
    let stderr = String::from_utf8_lossy(&top.stderr).trim().to_string();
    if top.status.code() == Some(128) && stderr.to_ascii_lowercase().contains("not a git repository (or any") {
        return Ok(None);
    }
    Err(format!(
        "git rev-parse --show-toplevel failed for {} (exit {:?}): {stderr}",
        dir.display(),
        top.status.code()
    ))
}

fn resolve_origin_default_commit(repo_root: &Path) -> Result<(String, String), String> {
    let head = git_output_os(repo_root, ["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"])?;
    if head.status.success() {
        let full_ref = String::from_utf8_lossy(&head.stdout).trim().to_string();
        if !full_ref.starts_with("refs/remotes/origin/") {
            return Err(format!(
                "refs/remotes/origin/HEAD points to unexpected ref '{full_ref}'; fix origin/HEAD or pass --allow-unmerged"
            ));
        }
        let rev = git_output_os(
            repo_root,
            ["rev-parse", "--verify", "--quiet", &format!("{full_ref}^{{commit}}")],
        )?;
        if rev.status.success() {
            let oid = String::from_utf8_lossy(&rev.stdout).trim().to_string();
            if !oid.is_empty() {
                let label = full_ref.trim_start_matches("refs/remotes/").to_string();
                return Ok((label, oid));
            }
        }
        let stderr = String::from_utf8_lossy(&rev.stderr).trim().to_string();
        return Err(format!(
            "origin/HEAD points to '{full_ref}' which cannot be resolved to a local commit ({stderr}); \
             fetch origin first or pass --allow-unmerged"
        ));
    } else if head.status.code() != Some(1) {
        let stderr = String::from_utf8_lossy(&head.stderr).trim().to_string();
        return Err(format!("git symbolic-ref refs/remotes/origin/HEAD failed: {stderr}"));
    }

    for branch in ["main", "master"] {
        let full_ref = format!("refs/remotes/origin/{branch}");
        let rev = git_output_os(
            repo_root,
            ["rev-parse", "--verify", "--quiet", &format!("{full_ref}^{{commit}}")],
        )?;
        if rev.status.success() {
            let oid = String::from_utf8_lossy(&rev.stdout).trim().to_string();
            if !oid.is_empty() {
                return Ok((format!("origin/{branch}"), oid));
            }
        } else if rev.status.code() != Some(1) && rev.status.code() != Some(128) {
            let stderr = String::from_utf8_lossy(&rev.stderr).trim().to_string();
            return Err(format!("git rev-parse {full_ref} failed: {stderr}"));
        }
    }

    Err(format!(
        "repository {} has remote 'origin' but no usable origin/HEAD, origin/main, or origin/master ref; \
         fetch origin first or pass --allow-unmerged",
        repo_root.display()
    ))
}

fn repo_remotes(repo_root: &Path) -> Result<Vec<String>, String> {
    let remotes_out = git_output_os(repo_root, ["remote"])?;
    if !remotes_out.status.success() {
        let stderr = String::from_utf8_lossy(&remotes_out.stderr).trim().to_string();
        return Err(format!(
            "git remote failed for {} (exit {:?}): {stderr}",
            repo_root.display(),
            remotes_out.status.code()
        ));
    }
    Ok(String::from_utf8_lossy(&remotes_out.stdout)
        .lines()
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty())
        .collect())
}

fn repo_has_remotes(repo_root: &Path) -> Result<bool, String> {
    Ok(!repo_remotes(repo_root)?.is_empty())
}

fn validate_workdir_path(source_dir: &Path, canon_source: &Path, rel: &str) -> Result<PathBuf, String> {
    let mut walk = source_dir.to_path_buf();
    for comp in Path::new(rel).components() {
        walk.push(comp);
        let meta = fs::symlink_metadata(&walk)
            .map_err(|e| format!("--workdir '{}' is not accessible under --source: {e}", rel))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlink in --workdir '{}'; use a real directory or pass --allow-unmerged",
                rel
            ));
        }
    }
    if !walk.is_dir() {
        return Err(format!("--workdir '{}' is not a directory under --source", rel));
    }
    let canon_joined = fs::canonicalize(&walk)
        .map_err(|e| format!("failed canonicalizing --workdir '{}': {e}", rel))?;
    if !canon_joined.starts_with(canon_source) {
        return Err(format!(
            "--workdir '{}' resolves outside --source {}",
            rel,
            source_dir.display()
        ));
    }
    Ok(canon_joined)
}

pub fn check_source_merged(source_dir: &Path, workdir: Option<&str>) -> Result<(), String> {
    let canon_source = fs::canonicalize(source_dir)
        .map_err(|e| format!("failed canonicalizing --source {}: {e}", source_dir.display()))?;
    let wd_dir = match workdir {
        Some(rel) if !rel.is_empty() => Some((rel, validate_workdir_path(source_dir, &canon_source, rel)?)),
        _ => None,
    };

    let source_top = git_toplevel_path(&canon_source)?;
    let (repo_root, check_dir) = match (source_top, wd_dir) {
        (Some(s_root), Some((rel, wd_canon))) => {
            let canon_s_root = fs::canonicalize(&s_root)
                .map_err(|e| format!("failed canonicalizing repo root {}: {e}", s_root.display()))?;
            let wd_top = git_toplevel_path(&wd_canon)?;
            let wd_root = wd_top.ok_or_else(|| {
                format!("--workdir '{}' is not inside repository {}", rel, s_root.display())
            })?;
            let canon_wd_root = fs::canonicalize(&wd_root)
                .map_err(|e| format!("failed canonicalizing workdir repo root {}: {e}", wd_root.display()))?;
            if canon_wd_root != canon_s_root {
                if repo_has_remotes(&canon_s_root)? {
                    return Err(format!(
                        "--workdir '{}' belongs to nested repository {} instead of {}; pass --allow-unmerged to override",
                        rel,
                        wd_root.display(),
                        s_root.display()
                    ));
                }
                (canon_wd_root, wd_canon)
            } else {
                (canon_s_root, wd_canon)
            }
        }
        (Some(s_root), None) => {
            let canon_s_root = fs::canonicalize(&s_root)
                .map_err(|e| format!("failed canonicalizing repo root {}: {e}", s_root.display()))?;
            (canon_s_root, canon_source)
        }
        (None, Some((_rel, wd_canon))) => match git_toplevel_path(&wd_canon)? {
            Some(wd_root) => {
                let canon_wd_root = fs::canonicalize(&wd_root)
                    .map_err(|e| format!("failed canonicalizing workdir repo root {}: {e}", wd_root.display()))?;
                (canon_wd_root, wd_canon)
            }
            None => return Ok(()),
        },
        (None, None) => return Ok(()),
    };

    if !check_dir.starts_with(&repo_root) {
        return Err(format!(
            "check directory {} is outside repository {}",
            check_dir.display(),
            repo_root.display()
        ));
    }

    let remotes = repo_remotes(&repo_root)?;
    if remotes.is_empty() {
        return Ok(());
    }
    if !remotes.iter().any(|r| r == "origin") {
        return Err(format!(
            "repository {} has remote(s) [{}] but no 'origin' remote for default-branch verification; \
             configure origin or pass --allow-unmerged",
            repo_root.display(),
            remotes.join(", ")
        ));
    }

    let (default_label, default_oid) = resolve_origin_default_commit(&repo_root)?;

    let scope_os: OsString = match check_dir.strip_prefix(&repo_root) {
        Ok(rel) if !rel.as_os_str().is_empty() => rel.as_os_str().to_os_string(),
        Ok(_) => OsString::from("."),
        Err(_) => {
            return Err(format!(
                "check directory {} is outside repository {}",
                check_dir.display(),
                repo_root.display()
            ));
        }
    };
    let scope_display = scope_os.to_string_lossy();

    let diff_runs: [Vec<OsString>; 2] = [
        vec![
            OsString::from("diff"),
            OsString::from("--quiet"),
            OsString::from(&default_oid),
            OsString::from("--"),
            scope_os.clone(),
        ],
        vec![
            OsString::from("diff"),
            OsString::from("--cached"),
            OsString::from("--quiet"),
            OsString::from(&default_oid),
            OsString::from("--"),
            scope_os.clone(),
        ],
    ];
    for diff_args in diff_runs {
        let mut cmd = Command::new("git");
        for var in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_COMMON_DIR",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_CEILING_DIRECTORIES",
            "GIT_DISCOVERY_ACROSS_FILESYSTEM",
        ] {
            cmd.env_remove(var);
        }
        let out = cmd
            .arg("--literal-pathspecs")
            .arg("-C")
            .arg(&repo_root)
            .args(&diff_args)
            .output()
            .map_err(|e| format!("failed running git diff: {e}"))?;
        match out.status.code() {
            Some(0) => {}
            Some(1) => {
                return Err(format!(
                    "refusing to run unmerged or uncommitted tracked changes in '{scope_display}' vs {default_label}; \
                     merge a reviewed PR first or pass --allow-unmerged"
                ));
            }
            code => {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(format!(
                    "git diff against {default_label} failed (exit {:?}): {stderr}",
                    code
                ));
            }
        }
    }
    Ok(())
}

pub fn build_rsync_upload_args(
    opts: &RunOptions,
    rsync_ssh: &str,
    user: &str,
    ip: &str,
) -> Vec<String> {
    let mut args = vec![
        "-az".to_string(),
        "--delete".to_string(),
        "-e".to_string(),
        rsync_ssh.to_string(),
    ];
    args.push("--exclude=.git/".to_string());
    for rel in &opts.sensitive_source_rel_excludes {
        args.push(format!("--exclude=/{}", escape_rsync_literal(rel)));
    }
    args.push("--include=config.example.json".to_string());
    args.push("--include=.env.example".to_string());
    args.push("--exclude=config.json".to_string());
    args.push("--exclude=config.*.json".to_string());
    args.push("--exclude=.env".to_string());
    args.push("--exclude=.env.*".to_string());
    args.push("--exclude=*.pem".to_string());
    args.push("--exclude=*.key".to_string());
    for inc in &opts.extra_includes {
        args.push("--include".to_string());
        args.push(inc.clone());
    }
    if !opts.no_default_excludes {
        for pat in [
            ".venv/",
            "venv/",
            "__pycache__/",
            ".pytest_cache/",
            ".mypy_cache/",
            ".ruff_cache/",
            "node_modules/",
            "target/",
            ".DS_Store",
        ] {
            args.push(format!("--exclude={pat}"));
        }
    }
    for exc in &opts.extra_excludes {
        args.push("--exclude".to_string());
        args.push(exc.clone());
    }
    let mut src = opts.source_dir.to_string_lossy().into_owned();
    if !src.ends_with('/') {
        src.push('/');
    }
    args.push(src);
    args.push(format!("{user}@{ip}:/home/{user}/work/"));
    args
}

fn warn_skipped_local_secrets(opts: &RunOptions) {
    let staged: HashSet<&str> = opts.secret_files.iter().map(|s| s.remote_rel.as_str()).collect();
    for candidate in ["config.json", ".env"] {
        let path = opts.source_dir.join(candidate);
        if path.is_file()
            && !staged.contains(candidate)
            && !opts.sensitive_source_rel_excludes.iter().any(|p| p == candidate)
        {
            write_stderr_line(&format!(
                "cloud-fetch: skipped local {candidate} from VM disk sync; pass `--secret-file {candidate}` (or `--env-file {candidate}`) to mount in RAM (tmpfs)"
            ));
        }
    }
}

pub fn extract_and_validate_pull_tar_file(
    tar_gz_path: &Path,
    stage_dir: &Path,
    allowed_patterns: &[String],
    excluded_rel_paths: &HashSet<String>,
) -> Result<Vec<String>, String> {
    let meta = fs::metadata(tar_gz_path).map_err(|e| format!("failed stating pull archive: {e}"))?;
    if meta.len() == 0 {
        return Err("empty pull archive stream".to_string());
    }
    if meta.len() > MAX_PULL_ARCHIVE_BYTES {
        return Err(format!("pull archive exceeds {MAX_PULL_ARCHIVE_BYTES} bytes"));
    }
    let file = File::open(tar_gz_path).map_err(|e| format!("failed opening pull archive: {e}"))?;
    let gz = GzDecoder::new(file);
    let mut archive = Archive::new(gz);
    let mut extracted = Vec::new();
    let mut seen = HashSet::new();
    let mut total_bytes: u64 = 0;

    let entries = archive
        .entries()
        .map_err(|e| format!("invalid pull tar.gz stream: {e}"))?;
    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| format!("corrupt tar entry: {e}"))?;
        let etype = entry.header().entry_type();
        if !matches!(etype, EntryType::Regular | EntryType::GNULongName) {
            return Err(format!("refusing non-regular tar entry type: {etype:?}"));
        }
        let raw_path = entry
            .path()
            .map_err(|e| format!("invalid tar entry path: {e}"))?
            .to_string_lossy()
            .into_owned();
        let norm = validate_exact_rel_path(&raw_path)?;
        if excluded_rel_paths.contains(&norm) {
            return Err(format!("refusing secret path in pull archive: {norm:?}"));
        }
        if !pattern_matches_rel_path(&norm, allowed_patterns) {
            return Err(format!(
                "refusing tar entry outside requested --pull patterns: {norm:?}"
            ));
        }
        if !seen.insert(norm.clone()) {
            return Err(format!("duplicate tar entry path: {norm:?}"));
        }
        let size = entry.header().size().map_err(|e| format!("invalid tar size: {e}"))?;
        total_bytes = total_bytes.saturating_add(size);
        if total_bytes > MAX_EXTRACTED_BYTES {
            return Err(format!("extracted pull exceeds {MAX_EXTRACTED_BYTES} bytes"));
        }
        let out_path = stage_dir.join(&norm);
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("failed creating stage dir: {e}"))?;
        }
        let mut out_f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&out_path)
            .map_err(|e| {
                if e.kind() == io::ErrorKind::AlreadyExists {
                    format!("filesystem path collision extracting {norm:?}")
                } else {
                    format!("failed creating stage file {norm:?}: {e}")
                }
            })?;
        let copied = io::copy(&mut entry, &mut out_f).map_err(|e| format!("failed extracting {norm}: {e}"))?;
        if copied != size {
            return Err(format!("size mismatch extracting {norm}"));
        }
        extracted.push(norm);
    }
    extracted.sort();
    Ok(extracted)
}

pub struct OwnedFd(RawFd);

impl OwnedFd {
    pub fn as_raw_fd(&self) -> RawFd {
        self.0
    }
}

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

pub fn open_dest_root_fd(root: &Path) -> Result<OwnedFd, String> {
    let root_c = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| "invalid NUL in destination root".to_string())?;
    let root_fd = unsafe { libc::open(root_c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if root_fd < 0 {
        return Err(format!(
            "failed opening destination root {}: {}",
            root.display(),
            io::Error::last_os_error()
        ));
    }
    Ok(OwnedFd(root_fd))
}

pub fn publish_under_open_root_fd(root_fd: RawFd, root_label: &Path, rel: &str, src: &Path) -> Result<(), String> {
    let norm = validate_exact_rel_path(rel)?;
    let parts: Vec<&str> = norm.split('/').collect();
    if parts.is_empty() {
        return Err("empty publish target".to_string());
    }
    let mut owned_sub: Option<OwnedFd> = None;
    let mut cur_fd: RawFd = root_fd;

    for seg in &parts[..parts.len() - 1] {
        let seg_c = CString::new(*seg).map_err(|_| format!("invalid NUL in segment {seg:?}"))?;
        let mut next = unsafe {
            libc::openat(
                cur_fd,
                seg_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                let mk = unsafe { libc::mkdirat(cur_fd, seg_c.as_ptr(), 0o755) };
                if mk < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
                    return Err(format!(
                        "failed creating destination subdir {seg:?}: {}",
                        io::Error::last_os_error()
                    ));
                }
                next = unsafe {
                    libc::openat(
                        cur_fd,
                        seg_c.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
            }
            if next < 0 {
                return Err(format!(
                    "refusing unsafe destination parent {seg:?} under {}: {}",
                    root_label.display(),
                    io::Error::last_os_error()
                ));
            }
        }
        owned_sub = Some(OwnedFd(next));
        cur_fd = next;
    }

    let leaf = parts[parts.len() - 1];
    let leaf_c = CString::new(leaf).map_err(|_| format!("invalid NUL in leaf {leaf:?}"))?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let stat_rc = unsafe { libc::fstatat(cur_fd, leaf_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if stat_rc == 0 {
        let ftype = st.st_mode & libc::S_IFMT;
        if ftype == libc::S_IFDIR || ftype == libc::S_IFLNK {
            return Err(format!(
                "refusing to overwrite existing directory or symlink at {norm:?}"
            ));
        }
    }

    let tmp_name = format!(".cf-pub-{}.tmp", random_hex(6)?);
    let tmp_c = CString::new(tmp_name.as_str()).map_err(|_| "invalid tmp name".to_string())?;
    let tmp_fd = unsafe {
        libc::openat(
            cur_fd,
            tmp_c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o644 as libc::c_uint,
        )
    };
    if tmp_fd < 0 {
        return Err(format!(
            "failed creating temp file in destination: {}",
            io::Error::last_os_error()
        ));
    }

    let copy_res = (|| -> io::Result<()> {
        let mut reader = File::open(src)?;
        let mut writer = unsafe { File::from_raw_fd(tmp_fd) };
        io::copy(&mut reader, &mut writer)?;
        writer.sync_all()?;
        Ok(())
    })();
    if let Err(e) = copy_res {
        unsafe {
            libc::unlinkat(cur_fd, tmp_c.as_ptr(), 0);
        }
        return Err(format!("failed writing staged output {norm:?}: {e}"));
    }

    let ren_rc = unsafe { libc::renameat(cur_fd, tmp_c.as_ptr(), cur_fd, leaf_c.as_ptr()) };
    if ren_rc != 0 {
        let err = io::Error::last_os_error();
        unsafe {
            libc::unlinkat(cur_fd, tmp_c.as_ptr(), 0);
        }
        return Err(format!("failed publishing {norm:?}: {err}"));
    }
    drop(owned_sub);
    Ok(())
}

pub fn publish_under_root_fd(root: &Path, rel: &str, src: &Path) -> Result<(), String> {
    let owned = open_dest_root_fd(root)?;
    publish_under_open_root_fd(owned.as_raw_fd(), root, rel, src)
}

fn open_subdir_nofollow(parent_fd: RawFd, name: &str) -> Option<OwnedFd> {
    let c = CString::new(name).ok()?;
    let fd = unsafe {
        libc::openat(
            parent_fd,
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 { None } else { Some(OwnedFd(fd)) }
}

fn unlink_regular_file_under_fd(shard_fd: RawFd, rel: &str) {
    let Ok(norm) = validate_exact_rel_path(rel) else {
        return;
    };
    let parts: Vec<&str> = norm.split('/').collect();
    if parts.is_empty() {
        return;
    }
    let mut owned_sub: Option<OwnedFd> = None;
    let mut cur_fd = shard_fd;
    for seg in &parts[..parts.len() - 1] {
        let Some(next) = open_subdir_nofollow(cur_fd, seg) else {
            return;
        };
        cur_fd = next.as_raw_fd();
        owned_sub = Some(next);
    }
    let Ok(leaf_c) = CString::new(parts[parts.len() - 1]) else {
        return;
    };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let stat_rc = unsafe { libc::fstatat(cur_fd, leaf_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if stat_rc == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFREG {
        unsafe {
            libc::unlinkat(cur_fd, leaf_c.as_ptr(), 0);
        }
    }
    drop(owned_sub);
}

fn remove_empty_dirs_under_fd(parent_fd: RawFd, name: &str) {
    let Some(dir_fd) = open_subdir_nofollow(parent_fd, name) else {
        return;
    };
    let dup_fd = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd >= 0 {
        let dirp = unsafe { libc::fdopendir(dup_fd) };
        if dirp.is_null() {
            unsafe {
                libc::close(dup_fd);
            }
        } else {
            let mut subdirs = Vec::new();
            loop {
                let ent = unsafe { libc::readdir(dirp) };
                if ent.is_null() {
                    break;
                }
                let cname = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
                let bytes = cname.to_bytes();
                if bytes == b"." || bytes == b".." {
                    continue;
                }
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                let rc = unsafe {
                    libc::fstatat(
                        dir_fd.as_raw_fd(),
                        cname.as_ptr(),
                        &mut st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                };
                if rc == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                    if let Ok(s) = cname.to_str() {
                        subdirs.push(s.to_string());
                    }
                }
            }
            unsafe {
                libc::closedir(dirp);
            }
            for sub in subdirs {
                remove_empty_dirs_under_fd(dir_fd.as_raw_fd(), &sub);
            }
        }
    }
    drop(dir_fd);
    if let Ok(name_c) = CString::new(name) {
        unsafe {
            libc::unlinkat(parent_fd, name_c.as_ptr(), libc::AT_REMOVEDIR);
        }
    }
}

pub fn cleanup_run_checkpoints_under_fd(
    root_fd: RawFd,
    run_id: &str,
    summaries: &[WorkerSummary],
    strip_shard_prefix: bool,
) {
    let Ok(norm_run_id) = validate_exact_rel_path(run_id) else {
        return;
    };
    if norm_run_id.contains('/') {
        return;
    }
    let Some(ckpt_root_fd) = open_subdir_nofollow(root_fd, ".cloud-fetch-checkpoints") else {
        return;
    };
    {
        let Some(run_dir_fd) = open_subdir_nofollow(ckpt_root_fd.as_raw_fd(), &norm_run_id) else {
            return;
        };
        for s in summaries {
            let shard_name = format!("shard-{}", s.shard);
            let Some(shard_fd) = open_subdir_nofollow(run_dir_fd.as_raw_fd(), &shard_name) else {
                continue;
            };
            let shard_prefix = format!("{shard_name}/");
            for pulled in &s.pulled_files {
                let rel = if strip_shard_prefix {
                    let Some(stripped) = pulled.strip_prefix(&shard_prefix) else {
                        continue;
                    };
                    stripped
                } else {
                    pulled.as_str()
                };
                unlink_regular_file_under_fd(shard_fd.as_raw_fd(), rel);
            }
        }
    }
    remove_empty_dirs_under_fd(ckpt_root_fd.as_raw_fd(), &norm_run_id);
    drop(ckpt_root_fd);
    if let Ok(root_name_c) = CString::new(".cloud-fetch-checkpoints") {
        unsafe {
            libc::unlinkat(root_fd, root_name_c.as_ptr(), libc::AT_REMOVEDIR);
        }
    }
}

pub fn cleanup_run_checkpoints(
    dest_dir: &Path,
    run_id: &str,
    summaries: &[WorkerSummary],
    strip_shard_prefix: bool,
) {
    if let Ok(dest_fd) = open_dest_root_fd(dest_dir) {
        cleanup_run_checkpoints_under_fd(dest_fd.as_raw_fd(), run_id, summaries, strip_shard_prefix);
    }
}

struct WorkerContext<'a> {
    cfg: &'a Config,
    opts: &'a RunOptions,
    run_id: &'a str,
    dest_root: &'a Arc<OwnedFd>,
    ownership: &'a Arc<Mutex<OwnershipTracker>>,
}

struct PullRequest<'a> {
    target: &'a WorkerTarget,
    known_hosts: &'a Path,
    vm_name: &'a str,
    ip: &'a str,
    is_checkpoint: bool,
    timeout: Duration,
}

fn pull_outputs_from_worker(
    ctx: &WorkerContext<'_>,
    req: &PullRequest<'_>,
) -> Result<(Vec<String>, Option<String>), String> {
    let cfg = ctx.cfg;
    let opts = ctx.opts;
    let target = req.target;
    let run_id = ctx.run_id;
    let known_hosts = req.known_hosts;
    let vm_name = req.vm_name;
    let ip = req.ip;
    let dest_root = ctx.dest_root;
    let ownership = ctx.ownership;
    let is_checkpoint = req.is_checkpoint;
    let timeout = req.timeout;
    if opts.pull_patterns.is_empty() {
        return Ok((Vec::new(), None));
    }
    let expanded_patterns: Vec<String> = opts
        .pull_patterns
        .iter()
        .map(|p| expand_placeholders(p, target))
        .collect();
    for pat in &expanded_patterns {
        validate_pull_pattern(pat)?;
    }
    let excluded_set: HashSet<String> = opts.secret_files.iter().map(|s| s.remote_rel.clone()).collect();
    let pull_spec = json!({
        "root": format!("/home/{}/work", cfg.ssh_user),
        "patterns": expanded_patterns,
        "excludeRelPaths": excluded_set.iter().cloned().collect::<Vec<_>>(),
    });
    let spec_bytes = serde_json::to_vec(&pull_spec).map_err(|e| format!("failed serializing pull spec: {e}"))?;

    let key_path = Path::new(&cfg.ssh_key);
    let mut ssh_args =
        build_ssh_base_args(known_hosts, vm_name, ip, &cfg.ssh_user, key_path).map_err(|(m, _)| m)?;
    ssh_args.push("/usr/local/bin/cloud-fetch-pull-tar".to_string());

    let stage_tmp = tempfile::Builder::new()
        .prefix("cf-pull-stage-")
        .tempdir()
        .map_err(|e| format!("failed creating pull stage dir: {e}"))?;
    let _ = fs::set_permissions(stage_tmp.path(), fs::Permissions::from_mode(0o700));
    let archive_path = stage_tmp.path().join("archive.tar.gz");
    let extract_dir = stage_tmp.path().join("files");
    fs::create_dir_all(&extract_dir).map_err(|e| format!("failed creating extract dir: {e}"))?;

    let (code, written, stderr) = run_subprocess_stdout_to_file(
        "ssh",
        &ssh_args,
        &spec_bytes,
        &archive_path,
        MAX_PULL_ARCHIVE_BYTES,
        timeout,
    )?;
    if code != 0 {
        return Err(format!("remote pull-tar failed (exit {code}): {}", tail_str(&stderr, 300)));
    }
    if written == 0 {
        return Err("remote pull-tar returned empty stream".to_string());
    }

    let staged_rels = extract_and_validate_pull_tar_file(
        &archive_path,
        &extract_dir,
        &expanded_patterns,
        &excluded_set,
    )?;
    if staged_rels.is_empty() {
        return Ok((Vec::new(), None));
    }

    let root_fd = dest_root.as_raw_fd();
    if is_checkpoint {
        let rel_prefix = format!(".cloud-fetch-checkpoints/{run_id}/shard-{}", target.shard);
        for rel in &staged_rels {
            publish_under_open_root_fd(
                root_fd,
                &opts.dest_dir,
                &format!("{rel_prefix}/{rel}"),
                &extract_dir.join(rel),
            )?;
        }
        return Ok((
            staged_rels,
            Some(opts.dest_dir.join(&rel_prefix).to_string_lossy().into_owned()),
        ));
    }

    let mut pulled = Vec::with_capacity(staged_rels.len());
    let mut collisions = Vec::new();
    let multi = opts.workers.len() > 1;

    for rel in staged_rels {
        if opts.per_worker_out && multi {
            let target_rel = format!("shard-{}/{rel}", target.shard);
            publish_under_open_root_fd(root_fd, &opts.dest_dir, &target_rel, &extract_dir.join(&rel))?;
            pulled.push(target_rel);
        } else {
            let can_publish_direct = if !multi {
                true
            } else {
                let mut guard = ownership.lock().unwrap_or_else(|e| e.into_inner());
                guard.try_claim(&rel)
            };
            if can_publish_direct {
                publish_under_open_root_fd(root_fd, &opts.dest_dir, &rel, &extract_dir.join(&rel))?;
                pulled.push(rel);
            } else {
                collisions.push(rel);
            }
        }
    }

    if !collisions.is_empty() {
        let col_prefix = format!(".cloud-fetch-collisions/shard-{}", target.shard);
        write_stderr_line(&format!(
            "cloud-fetch: shard {}/{} had {} colliding output path(s); saved under {}",
            target.shard,
            target.shards,
            collisions.len(),
            opts.dest_dir.join(&col_prefix).display()
        ));
        for rel in collisions {
            let target_rel = format!("{col_prefix}/{rel}");
            publish_under_open_root_fd(root_fd, &opts.dest_dir, &target_rel, &extract_dir.join(&rel))?;
            pulled.push(target_rel);
        }
    }
    Ok((pulled, None))
}

fn poll_spot_preemption(provider: &dyn Provider, instance_id: &str, zone: &str) -> bool {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if let Ok(info) = provider.describe_vm(instance_id, zone, &|| false) {
            if matches!(info.status.as_str(), "STOPPING" | "TERMINATED" | "STOPPED") {
                return true;
            }
            if info.status == "MISSING" {
                return false;
            }
        }
        thread::sleep(Duration::from_secs(3));
    }
    false
}

fn run_single_worker(
    ctx: &WorkerContext<'_>,
    provider: &dyn Provider,
    target: &WorkerTarget,
    temp_dir: &Path,
) -> WorkerSummary {
    let cfg = ctx.cfg;
    let opts = ctx.opts;
    let run_id = ctx.run_id;
    let dest_root = ctx.dest_root;
    let ownership = ctx.ownership;
    let vm_name = format!("cloud-fetch-run-{run_id}-{}", target.shard);
    let attempt_id = random_hex(8).unwrap_or_else(|_| format!("{run_id}{}", target.shard));
    let cancel_check = || global_stop_signal().is_some();
    let multi = opts.workers.len() > 1;
    let prefix = if multi {
        Some(format!("[shard {}/{} {}] ", target.shard, target.shards, target.region_alias))
    } else {
        None
    };

    let _lease = match acquire_instance_lease(&vm_name) {
        Ok(l) => l,
        Err(e) => {
            return WorkerSummary {
                shard: target.shard,
                shards: target.shards,
                region: target.region_alias.clone(),
                zone: String::new(),
                vm_name,
                instance_id: None,
                ip: None,
                exit_code: 1,
                preempted: false,
                timed_out: false,
                cancelled: false,
                pulled_files: Vec::new(),
                last_checkpoint: None,
                checkpoint_errors: Vec::new(),
                cleaned_up: true,
                retained_for_recovery: false,
                error: Some(format!("refusing to run without controller lease: {e}")),
            };
        }
    };

    let vm_spec = RunnerVmSpec {
        name: &vm_name,
        region_alias: &target.region_alias,
        region_cfg: &target.region_cfg,
        zone_offset: target.zone_offset,
        run_id,
        attempt_id: &attempt_id,
        shard: target.shard,
        image_name: &cfg.image_name,
        machine_type: &opts.machine_type,
        disk_gb: opts.disk_gb,
    };
    let created: CreatedVm = match provider.create_runner_vm(&vm_spec, &cancel_check) {
        Ok(vm) => vm,
        Err(fail) => {
            if fail.cleaned_up {
                remove_deleted_instance_lease(&vm_name);
            }
            return WorkerSummary {
                shard: target.shard,
                shards: target.shards,
                region: target.region_alias.clone(),
                zone: String::new(),
                vm_name,
                instance_id: None,
                ip: None,
                exit_code: fail.exit_code,
                preempted: false,
                timed_out: false,
                cancelled: fail.exit_code == 130,
                pulled_files: Vec::new(),
                last_checkpoint: None,
                checkpoint_errors: Vec::new(),
                cleaned_up: fail.cleaned_up,
                retained_for_recovery: false,
                error: Some(fail.message),
            };
        }
    };

    let mut summary = WorkerSummary {
        shard: target.shard,
        shards: target.shards,
        region: target.region_alias.clone(),
        zone: created.zone.clone(),
        vm_name: created.name.clone(),
        instance_id: Some(created.id.clone()),
        ip: Some(created.ip.clone()),
        exit_code: 1,
        preempted: false,
        timed_out: false,
        cancelled: false,
        pulled_files: Vec::new(),
        last_checkpoint: None,
        checkpoint_errors: Vec::new(),
        cleaned_up: false,
        retained_for_recovery: false,
        error: None,
    };

    let mut current_ip = created.ip.clone();
    let mut known_hosts = match write_ephemeral_known_hosts(temp_dir, &created.name, &created.host_key) {
        Ok(p) => p,
        Err(e) => {
            summary.error = Some(e);
            summary.exit_code = 4;
            cleanup_worker_vm(provider, opts.keep_vm, &created, &mut summary);
            return summary;
        }
    };

    write_stderr_line(&format!(
        "cloud-fetch: shard {}/{} ready on {} ({}, {})",
        target.shard, target.shards, created.name, created.zone, current_ip
    ));

    let key_path = Path::new(&cfg.ssh_key);
    let rsync_ssh = match build_rsync_ssh_command(&known_hosts, &created.name, key_path) {
        Ok(s) => s,
        Err(e) => {
            summary.error = Some(e);
            summary.exit_code = 4;
            cleanup_worker_vm(provider, opts.keep_vm, &created, &mut summary);
            return summary;
        }
    };
    let upload_args = build_rsync_upload_args(opts, &rsync_ssh, &cfg.ssh_user, &current_ip);
    match run_subprocess_with_timeout_cancelable(
        "rsync",
        &upload_args,
        None,
        Duration::from_secs(600),
        &cancel_check,
    ) {
        Ok((0, _, _)) => {}
        Ok((code, _, stderr)) => {
            summary.exit_code = if cancel_check() { 130 } else { 4 };
            summary.cancelled = cancel_check();
            summary.error = Some(format!("rsync upload failed (exit {code}): {}", tail_str(&stderr, 300)));
            cleanup_worker_vm(provider, opts.keep_vm, &created, &mut summary);
            return summary;
        }
        Err(e) => {
            summary.exit_code = 4;
            summary.error = Some(format!("rsync upload error: {e}"));
            cleanup_worker_vm(provider, opts.keep_vm, &created, &mut summary);
            return summary;
        }
    }

    if opts.require_merged {
        if let Err(e) = check_source_merged(&opts.source_dir, opts.workdir.as_deref()) {
            summary.exit_code = 2;
            summary.error = Some(format!("source tree changed during upload: {e}"));
            cleanup_worker_vm(provider, opts.keep_vm, &created, &mut summary);
            return summary;
        }
    }

    let expanded_cmd: Vec<String> = opts
        .command
        .iter()
        .map(|arg| expand_placeholders(arg, target))
        .collect();
    let mut job_env = opts.env_vars.clone();
    job_env.insert("CLOUD_FETCH_SHARD".into(), target.shard.to_string());
    job_env.insert("CLOUD_FETCH_SHARD0".into(), (target.shard - 1).to_string());
    job_env.insert("CLOUD_FETCH_SHARDS".into(), target.shards.to_string());
    job_env.insert("CLOUD_FETCH_REGION".into(), target.region_alias.clone());
    job_env.insert("CLOUD_FETCH_ZONE".into(), created.zone.clone());
    job_env.insert("CLOUD_FETCH_RUN_ID".into(), run_id.to_string());
    job_env.insert("CLOUD_FETCH_EXIT_IP".into(), current_ip.clone());

    let effective_setup = if let Some(s) = &opts.setup_cmd {
        Some(expand_placeholders(s, target))
    } else if opts.auto_uv {
        let check_dir = match &opts.workdir {
            Some(wd) => opts.source_dir.join(wd),
            None => opts.source_dir.clone(),
        };
        if check_dir.join("pyproject.toml").is_file() || opts.source_dir.join("pyproject.toml").is_file() {
            Some("uv sync --frozen || uv sync".to_string())
        } else {
            None
        }
    } else {
        None
    };

    let secrets_json: Vec<Value> = opts
        .secret_files
        .iter()
        .map(|s| json!({"relPath": s.remote_rel, "contentBase64": s.content_base64}))
        .collect();
    let spec = json!({
        "workdir": opts.workdir.as_deref().unwrap_or(""),
        "setup": effective_setup,
        "command": expanded_cmd,
        "env": job_env,
        "secrets": secrets_json,
        "timeoutSecs": opts.timeout_secs,
    });
    let spec_bytes = match serde_json::to_vec(&spec) {
        Ok(b) => b,
        Err(e) => {
            summary.exit_code = 1;
            summary.error = Some(format!("failed serializing job spec: {e}"));
            cleanup_worker_vm(provider, opts.keep_vm, &created, &mut summary);
            return summary;
        }
    };

    let ssh_args = match build_ssh_base_args(&known_hosts, &created.name, &current_ip, &cfg.ssh_user, key_path) {
        Ok(a) => a,
        Err((m, c)) => {
            summary.exit_code = c;
            summary.error = Some(m);
            cleanup_worker_vm(provider, opts.keep_vm, &created, &mut summary);
            return summary;
        }
    };

    let job_done = Arc::new(AtomicBool::new(false));
    let ckpt_state = Arc::new(Mutex::new((None::<String>, Vec::<String>::new())));
    let ckpt_handle = if let Some(interval_secs) = opts.checkpoint_every_secs {
        if !opts.pull_patterns.is_empty() {
            let done_flag = Arc::clone(&job_done);
            let cfg_c = cfg.clone();
            let opts_c = opts.clone();
            let target_c = target.clone();
            let rid_c = run_id.to_string();
            let kh_c = known_hosts.clone();
            let vm_c = created.name.clone();
            let ip_c = current_ip.clone();
            let dr_c = Arc::clone(dest_root);
            let own_c = Arc::clone(ownership);
            let st_c = Arc::clone(&ckpt_state);
            Some(thread::spawn(move || {
                let step = Duration::from_secs(interval_secs);
                let mut next_at = Instant::now() + step;
                while !done_flag.load(Ordering::Acquire) && global_stop_signal().is_none() {
                    if Instant::now() >= next_at {
                        let ckpt_ctx = WorkerContext {
                            cfg: &cfg_c,
                            opts: &opts_c,
                            run_id: &rid_c,
                            dest_root: &dr_c,
                            ownership: &own_c,
                        };
                        let ckpt_req = PullRequest {
                            target: &target_c,
                            known_hosts: &kh_c,
                            vm_name: &vm_c,
                            ip: &ip_c,
                            is_checkpoint: true,
                            timeout: Duration::from_secs(60),
                        };
                        match pull_outputs_from_worker(&ckpt_ctx, &ckpt_req) {
                            Ok((_, Some(dir))) => {
                                if let Ok(mut g) = st_c.lock() {
                                    g.0 = Some(dir);
                                }
                            }
                            Ok((_, None)) => {}
                            Err(e) => {
                                write_stderr_line(&format!(
                                    "cloud-fetch: shard {}/{} checkpoint pull failed: {e}",
                                    target_c.shard, target_c.shards
                                ));
                                if let Ok(mut g) = st_c.lock() {
                                    g.1.push(e);
                                }
                            }
                        }
                        next_at = Instant::now() + step;
                    }
                    thread::sleep(Duration::from_millis(250));
                }
            }))
        } else {
            None
        }
    } else {
        None
    };

    let outcome = run_ssh_exec_streaming(
        &ssh_args,
        &spec_bytes,
        prefix,
        opts.as_json,
        opts.timeout_secs.map(Duration::from_secs),
        &cancel_check,
    );
    job_done.store(true, Ordering::Release);
    if let Some(h) = ckpt_handle {
        let _ = h.join();
    }
    if let Ok(g) = ckpt_state.lock() {
        summary.last_checkpoint = g.0.clone();
        summary.checkpoint_errors = g.1.clone();
    }

    let mut recovery_restart_failed = false;
    match outcome {
        Ok(out) => {
            summary.exit_code = out.exit_code;
            summary.timed_out = out.timed_out;
            summary.cancelled = out.cancelled;
            if out.exit_code == 255
                && !out.cancelled
                && !out.timed_out
                && poll_spot_preemption(provider, &created.id, &created.zone)
            {
                summary.preempted = true;
                summary.exit_code = 4;
                summary.error = Some("Spot VM preempted during execution".to_string());
                if !opts.pull_patterns.is_empty() {
                    write_stderr_line(&format!(
                        "cloud-fetch: shard {}/{} was preempted by Spot; restarting briefly to recover outputs",
                        target.shard, target.shards
                    ));
                    match provider.start_vm_for_recovery(&created.id, &created.zone, &created.host_key) {
                        Ok((new_ip, fresh_key)) => {
                            current_ip = new_ip;
                            summary.ip = Some(current_ip.clone());
                            match write_ephemeral_known_hosts(temp_dir, &created.name, &fresh_key) {
                                Ok(kh) => known_hosts = kh,
                                Err(e) => {
                                    recovery_restart_failed = true;
                                    summary.error = Some(format!("Spot recovery host-key pin failed: {e}"));
                                }
                            }
                        }
                        Err((e, _)) => {
                            recovery_restart_failed = true;
                            write_stderr_line(&format!(
                                "cloud-fetch: Spot recovery start failed for {} ({}): {e}",
                                created.name, created.id
                            ));
                        }
                    }
                }
            }
        }
        Err(e) => {
            summary.exit_code = 4;
            summary.error = Some(e);
        }
    }

    let mut pull_failed = false;
    if !opts.pull_patterns.is_empty() && !recovery_restart_failed {
        let pull_timeout = if summary.cancelled || summary.timed_out {
            Duration::from_secs(30)
        } else {
            Duration::from_secs(600)
        };
        let final_req = PullRequest {
            target,
            known_hosts: &known_hosts,
            vm_name: &created.name,
            ip: &current_ip,
            is_checkpoint: false,
            timeout: pull_timeout,
        };
        match pull_outputs_from_worker(ctx, &final_req) {
            Ok((files, _)) => {
                summary.pulled_files = files;
            }
            Err(e) => {
                pull_failed = true;
                write_stderr_line(&format!(
                    "cloud-fetch: warning: output pull failed on shard {}/{}: {e}",
                    target.shard, target.shards
                ));
                if summary.exit_code == 0 {
                    summary.exit_code = 1;
                    summary.error = Some(format!("output pull failed: {e}"));
                }
            }
        }
    }

    if !opts.pull_patterns.is_empty() && (recovery_restart_failed || pull_failed) && !opts.keep_vm {
        match provider.stop_vm_by_id_checked(&created.id, &created.zone, "cloud-fetch-runner", true) {
            Ok(false) => {
                clear_instance_retention(&created.id);
                remove_deleted_instance_lease(&created.name);
                remove_deleted_instance_lease(&created.id);
                summary.retained_for_recovery = false;
                summary.cleaned_up = true;
                let detail = format!(
                    "VM {} (id={}, zone={}) is MISSING and unavailable for recovery",
                    created.name, created.id, created.zone
                );
                write_stderr_line(&format!("cloud-fetch: {detail}"));
                summary.error = Some(match summary.error.take() {
                    Some(prev) => format!("{prev}; {detail}"),
                    None => detail,
                });
                if summary.exit_code == 0 {
                    summary.exit_code = 4;
                }
                return summary;
            }
            Ok(true) => {
                let ret_ok = match record_instance_retention(&created.id, "recovery", RETENTION_TTL_SECS) {
                    Ok(()) => true,
                    Err(e) => {
                        write_stderr_line(&format!(
                            "cloud-fetch: warning: failed recording retention for {}: {e}",
                            created.id
                        ));
                        false
                    }
                };
                summary.retained_for_recovery = ret_ok;
                summary.cleaned_up = false;
                if !ret_ok {
                    let detail = format!(
                        "VM {} ({}) stopped, but retention record failed to persist",
                        created.name, created.id
                    );
                    summary.error = Some(match summary.error.take() {
                        Some(prev) => format!("{prev}; {detail}"),
                        None => detail,
                    });
                    if summary.exit_code == 0 {
                        summary.exit_code = 1;
                    }
                }
                write_stderr_line(&format!(
                    "cloud-fetch: VM {} (id={}, zone={}) stopped=true retained_24h={ret_ok}; last_checkpoint={}",
                    created.name,
                    created.id,
                    created.zone,
                    summary.last_checkpoint.as_deref().unwrap_or("none")
                ));
                return summary;
            }
            Err((e, _)) => {
                write_stderr_line(&format!(
                    "cloud-fetch: warning: failed stopping retained VM {} ({}): {e}",
                    created.name, created.id
                ));
                let ret_ok = record_instance_retention(&created.id, "recovery", RETENTION_TTL_SECS).is_ok();
                summary.retained_for_recovery = ret_ok;
                summary.cleaned_up = false;
                let detail = format!(
                    "recovery retention incomplete (stopped=false, retention_persisted={ret_ok}) for {} ({})",
                    created.name, created.id
                );
                summary.error = Some(match summary.error.take() {
                    Some(prev) => format!("{prev}; {detail}"),
                    None => detail,
                });
                if summary.exit_code == 0 {
                    summary.exit_code = 1;
                }
                return summary;
            }
        }
    }

    cleanup_worker_vm(provider, opts.keep_vm, &created, &mut summary);
    summary
}

fn cleanup_worker_vm(provider: &dyn Provider, keep_vm: bool, created: &CreatedVm, summary: &mut WorkerSummary) {
    if keep_vm {
        if let Err(e) = record_instance_retention(&created.id, "keep", RETENTION_TTL_SECS) {
            let detail = format!("failed persisting --keep retention for {}: {e}", created.id);
            write_stderr_line(&format!("cloud-fetch: error: {detail}"));
            summary.error = Some(match summary.error.take() {
                Some(prev) => format!("{prev}; {detail}"),
                None => detail,
            });
            if summary.exit_code == 0 {
                summary.exit_code = 1;
            }
        }
        summary.cleaned_up = false;
        return;
    }
    match provider.delete_vm_by_id_checked(&created.id, &created.zone, "cloud-fetch-runner", false) {
        Ok(_) => {
            clear_instance_retention(&created.id);
            remove_deleted_instance_lease(&created.name);
            remove_deleted_instance_lease(&created.id);
            summary.cleaned_up = true;
        }
        Err((e, _)) => {
            summary.cleaned_up = false;
            write_stderr_line(&format!(
                "cloud-fetch: warning: failed deleting ephemeral VM {} (id={}, zone={}): {e}",
                created.name, created.id, created.zone
            ));
        }
    }
}

pub fn execute_run(cfg: &Config, args: &[String]) -> Result<i32, (String, i32)> {
    let opts = parse_run_args(cfg, args)?;
    if opts.require_merged {
        check_source_merged(&opts.source_dir, opts.workdir.as_deref()).map_err(|e| (e, 2))?;
    }
    let provider = build_provider(cfg)?;
    let sig_guard = SignalGuard::install();
    let cancel_check = || sig_guard.received().is_some();

    enforce_budget_gate_cancelable(cfg, &cancel_check)?;
    if let Some(sig) = sig_guard.received() {
        return Ok(128 + sig);
    }

    let img = provider.describe_image(&cfg.image_name)?;
    match img {
        Some(v) if v.status == "READY" => {}
        Some(v) => {
            return Err((
                format!("runner image {} is not READY (status={})", cfg.image_name, v.status),
                4,
            ));
        }
        None => {
            return Err((
                format!(
                    "runner image {} does not exist; run `cloud-fetch bake-image` first",
                    cfg.image_name
                ),
                4,
            ));
        }
    }

    let key_path = Path::new(&cfg.ssh_key);
    ensure_ssh_keypair(key_path, "cloud-fetch-runner").map_err(|e| (e, 4))?;

    if let Ok(Some(q)) = provider.query_quotas() {
        let usage = q
            .get("quotas")
            .and_then(|m| m.get("IN_USE_ADDRESSES"))
            .and_then(|a| a.get("usage"))
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let limit = q
            .get("quotas")
            .and_then(|m| m.get("IN_USE_ADDRESSES"))
            .and_then(|a| a.get("limit"))
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        if limit > 0.0 && usage + (opts.workers.len() as f64) > limit {
            return Err((
                format!(
                    "IN_USE_ADDRESSES headroom insufficient: {usage:.0}/{limit:.0} in use, requested {} worker(s)",
                    opts.workers.len()
                ),
                4,
            ));
        }
    }

    let run_id = random_hex(8).map_err(|e| (e, 1))?;
    let mut regions_seen = Vec::new();
    for w in &opts.workers {
        if !regions_seen.contains(&w.region_alias) {
            regions_seen.push(w.region_alias.clone());
        }
    }
    write_stderr_line(&format!(
        "cloud-fetch: run_id={run_id} workers={} regions={}",
        opts.workers.len(),
        regions_seen.join(",")
    ));

    warn_skipped_local_secrets(&opts);

    let temp_dir = tempfile::Builder::new()
        .prefix(&format!("cloud-fetch-run-{run_id}-"))
        .tempdir()
        .map_err(|e| (format!("failed creating temp dir: {e}"), 1))?;
    let dest_root = Arc::new(open_dest_root_fd(&opts.dest_dir).map_err(|e| (e, 2))?);
    let ownership = Arc::new(Mutex::new(OwnershipTracker::default()));

    let ctx = WorkerContext {
        cfg,
        opts: &opts,
        run_id: &run_id,
        dest_root: &dest_root,
        ownership: &ownership,
    };
    let ctx_ref = &ctx;
    let provider_ref: &dyn Provider = provider.as_ref();
    let summaries: Vec<WorkerSummary> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(opts.workers.len());
        for target in &opts.workers {
            let td = temp_dir.path();
            handles.push(scope.spawn(move || run_single_worker(ctx_ref, provider_ref, target, td)));
        }
        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or_else(|_| WorkerSummary {
                    shard: 0,
                    shards: opts.workers.len(),
                    region: String::new(),
                    zone: String::new(),
                    vm_name: String::new(),
                    instance_id: None,
                    ip: None,
                    exit_code: 1,
                    preempted: false,
                    timed_out: false,
                    cancelled: false,
                    pulled_files: Vec::new(),
                    last_checkpoint: None,
                    checkpoint_errors: Vec::new(),
                    cleaned_up: false,
                    retained_for_recovery: false,
                    error: Some("worker thread panicked".to_string()),
                })
            })
            .collect()
    });

    let mut final_code = 0;
    let mut uncleaned = false;
    for s in &summaries {
        if s.exit_code != 0 && final_code == 0 {
            final_code = s.exit_code;
        }
        if !opts.keep_vm && !s.cleaned_up {
            uncleaned = true;
        }
    }
    if uncleaned && final_code == 0 {
        final_code = 1;
    }
    if let Some(sig) = sig_guard.received() {
        final_code = 128 + sig;
    }

    if final_code == 0 && !summaries.iter().any(|s| s.retained_for_recovery) {
        let strip_shard_prefix = opts.per_worker_out && opts.workers.len() > 1;
        cleanup_run_checkpoints_under_fd(dest_root.as_raw_fd(), &run_id, &summaries, strip_shard_prefix);
    }

    if opts.as_json {
        let _ = write_stdout_line(
            &json!({
                "runId": run_id,
                "exitCode": final_code,
                "workers": summaries,
            })
            .to_string(),
        );
    } else if summaries.len() > 1 || final_code != 0 || !opts.pull_patterns.is_empty() {
        for s in &summaries {
            write_stderr_line(&format!(
                "cloud-fetch: shard {}/{} [{}] exit={} pulled={} deleted={}{}{}",
                s.shard,
                s.shards,
                if s.zone.is_empty() { &s.region } else { &s.zone },
                s.exit_code,
                s.pulled_files.len(),
                s.cleaned_up,
                if s.retained_for_recovery { " retained_for_recovery=true" } else { "" },
                s.error.as_deref().map(|e| format!(" err={e}")).unwrap_or_default()
            ));
        }
    }

    Ok(final_code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_glob_match_single_segment_wildcards_and_doublestar() {
        assert!(glob_match("*.csv", "a.csv"));
        assert!(!glob_match("*.csv", "dir/a.csv"));
        assert!(glob_match("**/*.csv", "a.csv"));
        assert!(glob_match("**/*.csv", "dir/a.csv"));
        assert!(glob_match("**/*.csv", "a/b/c.csv"));
        assert!(glob_match("runs/**/out?.json", "runs/out1.json"));
        assert!(glob_match("runs/**/out?.json", "runs/x/y/out2.json"));
        assert!(!glob_match("runs/**/out?.json", "runs/x/y/out12.json"));
    }
}
