use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub const CURRENT_SCHEMA_VERSION: u32 = 3;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BudgetMode {
    #[default]
    None,
    GcpPubsub,
    Command,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BudgetConfig {
    #[serde(default)]
    pub mode: BudgetMode,
    #[serde(default)]
    pub subscription: String,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub config_path: String,
    #[serde(default)]
    pub state_path: String,
    #[serde(default = "default_stop_at_fraction")]
    pub stop_at_fraction: f64,
}

fn default_stop_at_fraction() -> f64 {
    0.9
}

impl Default for BudgetConfig {
    fn default() -> Self {
        Self {
            mode: BudgetMode::None,
            subscription: String::new(),
            command: String::new(),
            config_path: String::new(),
            state_path: String::new(),
            stop_at_fraction: default_stop_at_fraction(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegionConfig {
    pub region: String,
    pub zones: Vec<String>,
    #[serde(default)]
    pub location: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Config {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_provider")]
    pub provider: String,
    #[serde(default)]
    pub project: String,
    #[serde(default)]
    pub controller_id: String,
    #[serde(skip)]
    pub project_overridden_by_env: bool,
    #[serde(default)]
    pub budget: BudgetConfig,
    #[serde(default = "default_region")]
    pub default_region: String,
    #[serde(default = "default_ssh_user")]
    pub ssh_user: String,
    #[serde(default = "default_ssh_key")]
    pub ssh_key: String,
    #[serde(default = "default_admin_user")]
    pub admin_user: String,
    #[serde(default = "default_machine_type")]
    pub machine_type: String,
    #[serde(default = "default_disk_size_gb")]
    pub disk_size_gb: u32,
    #[serde(default = "default_disk_type")]
    pub disk_type: String,
    #[serde(default = "default_network_tier")]
    pub network_tier: String,
    #[serde(default = "default_image_name")]
    pub image_name: String,
    #[serde(default = "default_image_storage_location")]
    pub image_storage_location: String,
    #[serde(default = "default_base_image_project")]
    pub base_image_project: String,
    #[serde(default = "default_base_image_family")]
    pub base_image_family: String,
    #[serde(default = "default_idle_seconds")]
    pub idle_seconds: u32,
    #[serde(default = "default_max_workers")]
    pub max_workers: usize,
    #[serde(default)]
    pub require_merged: bool,
    #[serde(default = "default_cleanup_provisioning_grace_secs")]
    pub cleanup_provisioning_grace_secs: u64,
    #[serde(default = "default_reap_terminated_after_secs")]
    pub reap_terminated_after_secs: u64,
    #[serde(default = "default_reap_orphan_running_after_secs")]
    pub reap_orphan_running_after_secs: u64,
    #[serde(default = "default_reap_bake_after_secs")]
    pub reap_bake_after_secs: u64,
    #[serde(default = "default_regions")]
    pub regions: BTreeMap<String, RegionConfig>,
}

pub fn home_dir() -> PathBuf {
    env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/root"))
}

fn default_schema_version() -> u32 {
    CURRENT_SCHEMA_VERSION
}

fn default_provider() -> String {
    "gcp".to_string()
}

fn default_region() -> String {
    "us".to_string()
}

fn default_ssh_user() -> String {
    "runner".to_string()
}

fn default_ssh_key() -> String {
    home_dir()
        .join(".ssh/cloud_fetch_ed25519")
        .to_string_lossy()
        .into_owned()
}

fn default_admin_user() -> String {
    "fetchops".to_string()
}

fn default_machine_type() -> String {
    "e2-medium".to_string()
}

fn default_disk_size_gb() -> u32 {
    25
}

fn default_disk_type() -> String {
    "pd-standard".to_string()
}

fn default_network_tier() -> String {
    "STANDARD".to_string()
}

fn default_image_name() -> String {
    "cloud-fetch-runner-v1".to_string()
}

fn default_image_storage_location() -> String {
    "us".to_string()
}

fn default_base_image_project() -> String {
    "debian-cloud".to_string()
}

fn default_base_image_family() -> String {
    "debian-13".to_string()
}

fn default_idle_seconds() -> u32 {
    240
}

fn default_max_workers() -> usize {
    8
}

fn default_cleanup_provisioning_grace_secs() -> u64 {
    60
}

fn default_reap_terminated_after_secs() -> u64 {
    1800
}

fn default_reap_orphan_running_after_secs() -> u64 {
    600
}

fn default_reap_bake_after_secs() -> u64 {
    7200
}

pub fn default_storage_location_for_region(region_alias: &str) -> &'static str {
    match region_alias {
        "hk" | "sg" | "jp" => "asia",
        "eu" | "uk" => "eu",
        _ => "us",
    }
}

pub fn default_regions() -> BTreeMap<String, RegionConfig> {
    let mut map = BTreeMap::new();
    map.insert(
        "us".to_string(),
        RegionConfig {
            region: "us-east4".to_string(),
            zones: vec!["us-east4-a".into(), "us-east4-b".into(), "us-east4-c".into()],
            location: "Virginia, US".to_string(),
        },
    );
    map.insert(
        "usw".to_string(),
        RegionConfig {
            region: "us-west1".to_string(),
            zones: vec!["us-west1-a".into(), "us-west1-b".into(), "us-west1-c".into()],
            location: "Oregon, US".to_string(),
        },
    );
    map.insert(
        "eu".to_string(),
        RegionConfig {
            region: "europe-west3".to_string(),
            zones: vec![
                "europe-west3-a".into(),
                "europe-west3-b".into(),
                "europe-west3-c".into(),
            ],
            location: "Frankfurt, DE".to_string(),
        },
    );
    map.insert(
        "uk".to_string(),
        RegionConfig {
            region: "europe-west2".to_string(),
            zones: vec![
                "europe-west2-a".into(),
                "europe-west2-b".into(),
                "europe-west2-c".into(),
            ],
            location: "London, UK".to_string(),
        },
    );
    map.insert(
        "sg".to_string(),
        RegionConfig {
            region: "asia-southeast1".to_string(),
            zones: vec![
                "asia-southeast1-a".into(),
                "asia-southeast1-b".into(),
                "asia-southeast1-c".into(),
            ],
            location: "Singapore".to_string(),
        },
    );
    map.insert(
        "jp".to_string(),
        RegionConfig {
            region: "asia-northeast1".to_string(),
            zones: vec![
                "asia-northeast1-a".into(),
                "asia-northeast1-b".into(),
                "asia-northeast1-c".into(),
            ],
            location: "Tokyo, JP".to_string(),
        },
    );
    map.insert(
        "hk".to_string(),
        RegionConfig {
            region: "asia-east2".to_string(),
            zones: vec![
                "asia-east2-a".into(),
                "asia-east2-b".into(),
                "asia-east2-c".into(),
            ],
            location: "Hong Kong".to_string(),
        },
    );
    map
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema_version: default_schema_version(),
            provider: default_provider(),
            project: String::new(),
            controller_id: String::new(),
            project_overridden_by_env: false,
            budget: BudgetConfig::default(),
            default_region: default_region(),
            ssh_user: default_ssh_user(),
            ssh_key: default_ssh_key(),
            admin_user: default_admin_user(),
            machine_type: default_machine_type(),
            disk_size_gb: default_disk_size_gb(),
            disk_type: default_disk_type(),
            network_tier: default_network_tier(),
            image_name: default_image_name(),
            image_storage_location: default_image_storage_location(),
            base_image_project: default_base_image_project(),
            base_image_family: default_base_image_family(),
            idle_seconds: default_idle_seconds(),
            max_workers: default_max_workers(),
            require_merged: false,
            cleanup_provisioning_grace_secs: default_cleanup_provisioning_grace_secs(),
            reap_terminated_after_secs: default_reap_terminated_after_secs(),
            reap_orphan_running_after_secs: default_reap_orphan_running_after_secs(),
            reap_bake_after_secs: default_reap_bake_after_secs(),
            regions: default_regions(),
        }
    }
}

pub fn config_path() -> PathBuf {
    env::var_os("CLOUD_FETCH_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".config/cloud-fetch/config.json"))
}

pub fn state_dir() -> Result<PathBuf, String> {
    let path = env::var_os("CLOUD_FETCH_STATE")
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".local/state/cloud-fetch"));
    fs::create_dir_all(&path).map_err(|e| format!("failed creating state dir {}: {e}", path.display()))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("failed chmod on {}: {e}", path.display()))?;
    Ok(path)
}

pub fn generate_controller_id() -> Result<String, String> {
    let mut f = fs::File::open("/dev/urandom").map_err(|e| format!("failed opening /dev/urandom: {e}"))?;
    let mut buf = [0u8; 6];
    std::io::Read::read_exact(&mut f, &mut buf).map_err(|e| format!("failed reading /dev/urandom: {e}"))?;
    let mut out = String::with_capacity(12);
    for b in buf {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

pub fn is_valid_controller_id(id: &str) -> bool {
    (4..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn fnv1a_64_str(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in s.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

pub fn scoped_budget_state_path(cfg: &Config) -> Result<PathBuf, String> {
    let key = format!(
        "{}|{}|{}",
        cfg.provider.trim(),
        cfg.project.trim(),
        cfg.budget.subscription.trim()
    );
    let hash = fnv1a_64_str(&key);
    Ok(state_dir()?.join(format!("budget-{hash:016x}.json")))
}

pub fn parse_config_with_migration(raw: &str) -> Result<(Config, bool), String> {
    let mut val: Value = serde_json::from_str(raw).map_err(|e| format!("invalid config JSON: {e}"))?;
    let Some(obj) = val.as_object_mut() else {
        return Err("config must be a JSON object".to_string());
    };
    let mut migrated = false;
    let schema_ver = obj.get("schemaVersion").and_then(|v| v.as_u64()).unwrap_or(0);
    let was_proxy = obj.get("sshUser").and_then(|v| v.as_str()) == Some("fetcher")
        || obj.contains_key("knownHosts")
        || obj
            .get("regions")
            .and_then(|r| r.as_object())
            .is_some_and(|m| m.values().any(|rv| rv.get("zone").is_some() && rv.get("zones").is_none()));
    let has_legacy_budget_keys =
        obj.contains_key("budgetCommand") || obj.contains_key("budgetConfig") || obj.contains_key("budgetState");

    if schema_ver < CURRENT_SCHEMA_VERSION as u64 || was_proxy || has_legacy_budget_keys {
        migrated = true;
        obj.insert("schemaVersion".to_string(), json!(CURRENT_SCHEMA_VERSION));

        if was_proxy {
            obj.remove("knownHosts");
            if obj.get("sshUser").and_then(|v| v.as_str()) == Some("fetcher") {
                obj.insert("sshUser".to_string(), json!(default_ssh_user()));
            }
            if obj.get("machineType").and_then(|v| v.as_str()) == Some("e2-micro") {
                obj.insert("machineType".to_string(), json!(default_machine_type()));
            }
            if let Some(gb) = obj.get("diskSizeGb").and_then(|v| v.as_u64()) {
                if gb < 15 {
                    obj.insert("diskSizeGb".to_string(), json!(default_disk_size_gb()));
                }
            }
            if let Some(img_proj) = obj.remove("imageProject") {
                obj.entry("baseImageProject".to_string()).or_insert(img_proj);
            }
            if let Some(img_fam) = obj.remove("imageFamily") {
                obj.entry("baseImageFamily".to_string()).or_insert(img_fam);
            }
            let defaults = default_regions();
            if let Some(regions_obj) = obj.get_mut("regions").and_then(|r| r.as_object_mut()) {
                for (alias, rval) in regions_obj.iter_mut() {
                    if let Some(robj) = rval.as_object_mut() {
                        robj.remove("instance");
                        robj.remove("port");
                        if robj.get("zones").is_none() {
                            if let Some(zone_str) =
                                robj.remove("zone").and_then(|z| z.as_str().map(|s| s.to_string()))
                            {
                                if let Some(def_rc) = defaults.get(alias) {
                                    if def_rc.zones.contains(&zone_str) {
                                        let mut ordered = vec![zone_str.clone()];
                                        for z in &def_rc.zones {
                                            if z != &zone_str {
                                                ordered.push(z.clone());
                                            }
                                        }
                                        robj.insert("zones".to_string(), json!(ordered));
                                    } else {
                                        robj.insert("zones".to_string(), json!([zone_str]));
                                    }
                                } else {
                                    robj.insert("zones".to_string(), json!([zone_str]));
                                }
                            }
                        } else {
                            robj.remove("zone");
                        }
                    }
                }
                for (alias, def_rc) in defaults {
                    if !regions_obj.contains_key(&alias) {
                        if let Ok(v) = serde_json::to_value(def_rc) {
                            regions_obj.insert(alias, v);
                        }
                    }
                }
            }
        }

        let legacy_cmd = obj
            .remove("budgetCommand")
            .and_then(|v| v.as_str().map(|s| s.trim().to_string()))
            .unwrap_or_default();
        let legacy_cfg = obj
            .remove("budgetConfig")
            .and_then(|v| v.as_str().map(|s| s.trim().to_string()))
            .unwrap_or_default();
        let legacy_state = obj
            .remove("budgetState")
            .and_then(|v| v.as_str().map(|s| s.trim().to_string()))
            .unwrap_or_default();

        if !obj.contains_key("budget")
            && (has_legacy_budget_keys || schema_ver == 2 || was_proxy)
        {
            obj.insert(
                "budget".to_string(),
                json!({
                    "mode": "command",
                    "command": legacy_cmd,
                    "configPath": legacy_cfg,
                    "statePath": legacy_state,
                    "stopAtFraction": default_stop_at_fraction(),
                }),
            );
        }
    }

    let mut cfg: Config = serde_json::from_value(val).map_err(|e| format!("failed parsing config: {e}"))?;
    if cfg.max_workers == 0 {
        cfg.max_workers = default_max_workers();
    }
    if cfg.controller_id.trim().is_empty() {
        cfg.controller_id = generate_controller_id()?;
        migrated = true;
    } else if !is_valid_controller_id(&cfg.controller_id) {
        return Err(format!(
            "invalid controllerId {:?} (expected 4..32 lowercase ASCII letters, digits, or '-')",
            cfg.controller_id
        ));
    }
    Ok((cfg, migrated))
}

pub fn load_config() -> Result<Config, String> {
    let path = config_path();
    let mut cfg = if path.exists() {
        let raw = fs::read_to_string(&path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
        let (cfg, migrated) =
            parse_config_with_migration(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
        if migrated {
            save_config(&cfg).map_err(|e| {
                format!(
                    "config {} requires migration (schema update or controllerId) and could not be saved: {e}",
                    path.display()
                )
            })?;
        }
        cfg
    } else {
        Config::default()
    };
    if let Some(proj) = env::var_os("CLOUD_FETCH_PROJECT") {
        let trimmed = proj.to_string_lossy().trim().to_string();
        if !trimmed.is_empty() && trimmed != cfg.project {
            cfg.project = trimmed;
            cfg.project_overridden_by_env = true;
        }
    }
    Ok(cfg)
}

pub fn save_config(cfg: &Config) -> Result<(), String> {
    let path = config_path();
    if let Some(parent) = path.parent() {
        if !parent.exists() {
            fs::create_dir_all(parent).map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("failed chmod {}: {e}", parent.display()))?;
        }
    }
    write_json_atomic(&path, cfg, 0o600)
}

pub fn write_bytes_atomic(path: &Path, content: &[u8], mode: u32) -> Result<(), String> {
    let parent = path.parent().ok_or_else(|| format!("no parent for {}", path.display()))?;
    fs::create_dir_all(parent).map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
    let mut tmp = tempfile::Builder::new()
        .prefix(&format!(
            ".{}.",
            path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp")
        ))
        .suffix(".tmp")
        .tempfile_in(parent)
        .map_err(|e| format!("failed creating temp file in {}: {e}", parent.display()))?;
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(mode))
        .map_err(|e| format!("failed setting mode on temp file: {e}"))?;
    tmp.write_all(content)
        .map_err(|e| format!("failed writing {}: {e}", path.display()))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("failed syncing {}: {e}", path.display()))?;
    tmp.persist(path)
        .map_err(|e| format!("failed persisting {}: {e}", path.display()))?;
    let dir = fs::File::open(parent).map_err(|e| format!("failed opening {} for sync: {e}", parent.display()))?;
    dir.sync_all()
        .map_err(|e| format!("failed syncing dir {}: {e}", parent.display()))?;
    Ok(())
}

pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T, mode: u32) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|e| format!("json serialize error: {e}"))?;
    bytes.push(b'\n');
    write_bytes_atomic(path, &bytes, mode)
}

pub fn resolve_region(cfg: &Config, value: Option<&str>) -> Result<(String, RegionConfig), (String, i32)> {
    let valid_keys: Vec<&str> = region_order()
        .iter()
        .copied()
        .filter(|k| cfg.regions.contains_key(*k))
        .collect();
    let raw = match value.filter(|s| !s.trim().is_empty()) {
        Some(v) => v,
        None => cfg.default_region.as_str(),
    };
    let key = raw.trim().to_ascii_lowercase();
    if let Some(entry) = cfg.regions.get(&key) {
        return Ok((key, entry.clone()));
    }
    for (alias, entry) in &cfg.regions {
        if entry.region.eq_ignore_ascii_case(&key)
            || entry.zones.iter().any(|z| z.eq_ignore_ascii_case(&key))
        {
            return Ok((alias.clone(), entry.clone()));
        }
    }
    Err((
        format!(
            "unknown region {:?} (expected one of: {})",
            raw,
            valid_keys.join(", ")
        ),
        2,
    ))
}

pub fn region_order() -> &'static [&'static str] {
    &["us", "usw", "eu", "uk", "sg", "jp", "hk"]
}

pub fn ordered_regions(cfg: &Config) -> Vec<(String, RegionConfig)> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for key in region_order() {
        if let Some(rc) = cfg.regions.get(*key) {
            out.push(((*key).to_string(), rc.clone()));
            seen.insert((*key).to_string());
        }
    }
    for (k, v) in &cfg.regions {
        if !seen.contains(k) {
            out.push((k.clone(), v.clone()));
        }
    }
    out
}
