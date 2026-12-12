use crate::budget::{
    budget_enabled, budget_stop_fraction, enforce_budget_gate_cancelable, is_hard_budget_reached,
    is_over_budget, read_budget_state, spent_fraction,
};
use crate::config::{
    config_path, default_storage_location_for_region, generate_controller_id, is_valid_controller_id,
    resolve_region, save_config, BudgetMode, Config,
};
use crate::gcp::{detect_gcloud_default_project, instance_age_secs, instance_stopped_age_secs};
use crate::locks::{
    bake_lock, clear_instance_retention, probe_instance_lease_any, probe_instance_retention,
    remove_deleted_instance_lease, try_acquire_bake_lock, try_lock_instance_for_reap,
};
use crate::proc_unix::SignalGuard;
use crate::provider::{build_provider, BakeRequest, InstanceInfo};
use crate::runner::execute_run;
use crate::ssh::ensure_ssh_keypair;
use crate::{write_stderr_line, write_stdout_line};
use serde_json::{json, Value};
use std::path::Path;

pub const USAGE: &str = "Usage:
  cloud-fetch init [OPTIONS]
  cloud-fetch run [OPTIONS] -- COMMAND [ARG ...]
  cloud-fetch bake-image [--region REGION] [--zone ZONE] [--idle-seconds N] [--force] [--json]
  cloud-fetch status [--json]
  cloud-fetch quota [--json]
  cloud-fetch budget [--json]
  cloud-fetch cleanup (--all | --run-id ID) [--force] [--include-provisioning] [--json]
  cloud-fetch enforce [--json]

Run `cloud-fetch <subcommand> --help` for subcommand options.
Regions: us (us-east4, default), usw (us-west1), eu (europe-west3), uk (europe-west2), sg (asia-southeast1), jp (asia-northeast1), hk (asia-east2)
Exit codes: 0 ok, 2 usage, 3 monthly budget reached, 4 cloud quota/Spot/VM/image unavailable.";

const INIT_USAGE: &str = "Usage:
  cloud-fetch init [OPTIONS]

Initialize ~/.config/cloud-fetch/config.json and SSH keypair.

Options:
  --project ID                 GCP project ID (defaults to `gcloud config get-value project`)
  --region ALIAS               Default region alias: us, usw, eu, uk, sg, jp, hk (default: us)
  --machine-type TYPE          Default Spot VM machine type (default: e2-medium)
  --disk-gb N                  Default boot disk size in GB (15..200, default: 25)
  --max-workers N              Max parallel workers per run (default: 8)
  --budget-mode MODE           Budget guard mode: none (default), gcp-pubsub, command
  --budget-subscription SUB    GCP Pub/Sub subscription name (for gcp-pubsub mode)
  --budget-command PATH        External budget command path (for command mode)
  --budget-config PATH         Optional JSON config with stopAtFraction (for command mode)
  --budget-state PATH          Custom budget state JSON path
  --stop-at-fraction F         Soft budget stop threshold fraction (default: 0.9)
  --require-merged             Enable git origin/<default> merge gate by default
  --force                      Overwrite existing config file
  --json                       Print JSON summary to stdout";

const RUN_USAGE: &str = "Usage:
  cloud-fetch run [OPTIONS] -- COMMAND [ARG ...]

Run options:
  --region REGION           Target region alias (default from config)
  --regions R1,R2,...       Comma-separated regions (1 worker per entry; exclusive with --region/--workers)
  --workers N               Parallel sharded workers in --region (default: 1)
  --source DIR              Local folder to sync to /home/runner/work (default: .)
  --dest DIR                Local folder for pulled outputs (default: --source)
  --workdir SUBDIR          Relative working subdir inside --source
  --pull PATTERN            Relative file, dir, or glob (*, ?, **) to pull back (repeatable)
  --per-worker-out          Put multi-worker outputs under <dest>/shard-<k>/
  --exclude PATTERN         Extra rsync exclude (repeatable)
  --include PATTERN         Extra rsync include (repeatable)
  --no-default-excludes     Keep .venv/node_modules/etc. (still excludes .git and secrets)
  --secret-file LOCAL[:REL] Stage secret file in RAM (tmpfs) at REL and wipe on exit (repeatable)
  --env-file LOCAL          Load KEY=VALUE env vars into RAM for the run (repeatable)
  --env KEY[=VALUE]         Pass env var into remote job (repeatable)
  --setup CMD               Shell setup command run once before COMMAND
  --uv                      Auto-run `uv sync --frozen || uv sync` if pyproject.toml exists
  --timeout SECONDS         Max job duration per worker
  --checkpoint-every SECS   Periodically pull --pull outputs during long runs (>= 15)
  --machine-type TYPE       VM machine type (default from config)
  --disk-gb N               Ephemeral boot disk GB (default from config, range 15..200)
  --keep                    Keep VM after exit (retained 24h; auto-powers off after idle timeout)
  --require-merged          Refuse unmerged/uncommitted tracked changes vs origin/<default>
  --allow-unmerged          Bypass git origin/<default> merge gate when enabled in config
  --json                    Print JSON run summary to stdout (routes job output to stderr)

Placeholders in COMMAND and --pull: {shard} (1..N), {shard0} (0..N-1), {shards} (N), {region}";

const BAKE_USAGE: &str = "Usage:
  cloud-fetch bake-image [--region REGION] [--zone ZONE] [--idle-seconds N] [--force] [--json]

Build and smoke-test the hardened ephemeral Debian 13 runner image.";

const STATUS_USAGE: &str = "Usage:
  cloud-fetch status [--json]

Show configured runner image, active/retained ephemeral VMs, and budget state.";

const QUOTA_USAGE: &str = "Usage:
  cloud-fetch quota [--json]

Query cloud project CPU and external IP address quotas.";

const BUDGET_USAGE: &str = "Usage:
  cloud-fetch budget [--json]

Refresh and display budget status (exits 0 ok/disabled, 3 over stop threshold, 4 unavailable).";

const CLEANUP_USAGE: &str = "Usage:
  cloud-fetch cleanup (--all | --run-id ID) [--force] [--include-provisioning] [--json]

Delete leftover ephemeral runner or bake VMs.
Under --all, freshly provisioning VMs (younger than cleanupProvisioningGraceSecs) are skipped
even with --force unless --include-provisioning is also passed.";

const ENFORCE_USAGE: &str = "Usage:
  cloud-fetch enforce [--json]

Enforce configured budget limits and reap orphaned ephemeral VMs (for periodic timers).";

pub fn subcommand_usage(name: &str) -> Option<&'static str> {
    match name {
        "init" => Some(INIT_USAGE),
        "run" => Some(RUN_USAGE),
        "bake-image" => Some(BAKE_USAGE),
        "status" => Some(STATUS_USAGE),
        "quota" => Some(QUOTA_USAGE),
        "budget" => Some(BUDGET_USAGE),
        "cleanup" => Some(CLEANUP_USAGE),
        "enforce" => Some(ENFORCE_USAGE),
        _ => None,
    }
}

fn validate_project_id(raw: &str) -> Result<String, (String, i32)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b':' | b'.'))
    {
        return Err((format!("invalid GCP project ID: {raw:?}"), 2));
    }
    Ok(trimmed.to_string())
}

pub fn cmd_init(args: &[String]) -> Result<i32, (String, i32)> {
    let mut project_arg: Option<String> = None;
    let mut region_arg: Option<String> = None;
    let mut machine_type: Option<String> = None;
    let mut disk_gb: Option<u32> = None;
    let mut max_workers: Option<usize> = None;
    let mut budget_mode: Option<BudgetMode> = None;
    let mut budget_sub: Option<String> = None;
    let mut budget_cmd: Option<String> = None;
    let mut budget_cfg: Option<String> = None;
    let mut budget_state: Option<String> = None;
    let mut stop_at_fraction: Option<f64> = None;
    let mut require_merged = false;
    let mut force = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--project" if i + 1 < args.len() => {
                project_arg = Some(args[i + 1].clone());
                i += 2;
            }
            "--region" | "-r" if i + 1 < args.len() => {
                region_arg = Some(args[i + 1].clone());
                i += 2;
            }
            "--machine-type" if i + 1 < args.len() => {
                machine_type = Some(args[i + 1].clone());
                i += 2;
            }
            "--disk-gb" if i + 1 < args.len() => {
                let gb: u32 = args[i + 1]
                    .parse()
                    .map_err(|_| ("--disk-gb must be between 15 and 200".to_string(), 2))?;
                if !(15..=200).contains(&gb) {
                    return Err(("--disk-gb must be between 15 and 200".to_string(), 2));
                }
                disk_gb = Some(gb);
                i += 2;
            }
            "--max-workers" if i + 1 < args.len() => {
                let n: usize = args[i + 1]
                    .parse()
                    .map_err(|_| ("--max-workers must be a positive integer".to_string(), 2))?;
                if n == 0 {
                    return Err(("--max-workers must be >= 1".to_string(), 2));
                }
                max_workers = Some(n);
                i += 2;
            }
            "--budget-mode" if i + 1 < args.len() => {
                budget_mode = Some(match args[i + 1].as_str() {
                    "none" => BudgetMode::None,
                    "gcp-pubsub" => BudgetMode::GcpPubsub,
                    "command" => BudgetMode::Command,
                    other => {
                        return Err((
                            format!("invalid --budget-mode {other:?} (expected: none, gcp-pubsub, command)"),
                            2,
                        ));
                    }
                });
                i += 2;
            }
            "--budget-subscription" if i + 1 < args.len() => {
                budget_sub = Some(args[i + 1].clone());
                i += 2;
            }
            "--budget-command" if i + 1 < args.len() => {
                budget_cmd = Some(args[i + 1].clone());
                i += 2;
            }
            "--budget-config" if i + 1 < args.len() => {
                budget_cfg = Some(args[i + 1].clone());
                i += 2;
            }
            "--budget-state" if i + 1 < args.len() => {
                budget_state = Some(args[i + 1].clone());
                i += 2;
            }
            "--stop-at-fraction" if i + 1 < args.len() => {
                let f: f64 = args[i + 1]
                    .parse()
                    .map_err(|_| ("--stop-at-fraction must be a number between 0.05 and 1.0".to_string(), 2))?;
                if !f.is_finite() || !(0.05..=1.0).contains(&f) {
                    return Err(("--stop-at-fraction must be between 0.05 and 1.0".to_string(), 2));
                }
                stop_at_fraction = Some(f);
                i += 2;
            }
            "--require-merged" => {
                require_merged = true;
                i += 1;
            }
            "--force" => {
                force = true;
                i += 1;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            other => {
                return Err((format!("unknown or incomplete init option: {other}"), 2));
            }
        }
    }

    let cfg_file = config_path();
    if cfg_file.exists() && !force {
        return Err((
            format!(
                "config already exists at {}; pass --force to overwrite",
                cfg_file.display()
            ),
            2,
        ));
    }

    let project_raw = match project_arg {
        Some(p) => p,
        None => detect_gcloud_default_project().ok_or_else(|| {
            (
                "could not detect default GCP project; pass --project <PROJECT_ID>".to_string(),
                2,
            )
        })?,
    };
    let project = validate_project_id(&project_raw)?;

    let existing_controller_id = if cfg_file.exists() {
        std::fs::read_to_string(&cfg_file)
            .ok()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            .and_then(|v| v.get("controllerId").and_then(|c| c.as_str()).map(|s| s.to_string()))
            .filter(|id| is_valid_controller_id(id))
    } else {
        None
    };
    let controller_id = match existing_controller_id {
        Some(id) => id,
        None => generate_controller_id().map_err(|e| (e, 1))?,
    };
    let mut cfg = Config {
        project,
        controller_id,
        ..Config::default()
    };

    let (region_alias, _) = resolve_region(&cfg, region_arg.as_deref())?;
    cfg.default_region = region_alias.clone();
    cfg.image_storage_location = default_storage_location_for_region(&region_alias).to_string();

    if let Some(mt) = machine_type {
        if mt.is_empty()
            || mt.len() > 64
            || !mt.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err((format!("invalid --machine-type {mt:?}"), 2));
        }
        cfg.machine_type = mt;
    }
    if let Some(gb) = disk_gb {
        cfg.disk_size_gb = gb;
    }
    if let Some(mw) = max_workers {
        cfg.max_workers = mw;
    }
    cfg.require_merged = require_merged;

    let effective_mode = match budget_mode {
        Some(m) => m,
        None if budget_sub.is_some() => BudgetMode::GcpPubsub,
        None if budget_cmd.is_some() => BudgetMode::Command,
        None => BudgetMode::None,
    };
    cfg.budget.mode = effective_mode;
    if let Some(sub) = budget_sub {
        cfg.budget.subscription = sub;
    }
    if let Some(cmd) = budget_cmd {
        cfg.budget.command = cmd;
    }
    if let Some(bcfg) = budget_cfg {
        cfg.budget.config_path = bcfg;
    }
    if let Some(bst) = budget_state {
        cfg.budget.state_path = bst;
    }
    if let Some(frac) = stop_at_fraction {
        cfg.budget.stop_at_fraction = frac;
    }
    if cfg.budget.mode == BudgetMode::GcpPubsub && cfg.budget.subscription.trim().is_empty() {
        return Err((
            "--budget-mode gcp-pubsub requires --budget-subscription <SUBSCRIPTION>".to_string(),
            2,
        ));
    }
    if cfg.budget.mode == BudgetMode::Command {
        let cmd = cfg.budget.command.trim();
        if cmd.is_empty() {
            return Err((
                "--budget-mode command requires --budget-command <ABS_PATH>".to_string(),
                2,
            ));
        }
        if !Path::new(cmd).is_absolute() {
            return Err((
                format!("--budget-command must be an absolute path (got {cmd:?})"),
                2,
            ));
        }
    }

    ensure_ssh_keypair(Path::new(&cfg.ssh_key), "cloud-fetch-runner").map_err(|e| (e, 4))?;
    save_config(&cfg).map_err(|e| (e, 1))?;

    if as_json {
        let _ = write_stdout_line(
            &json!({
                "configPath": cfg_file.display().to_string(),
                "provider": cfg.provider,
                "project": cfg.project,
                "defaultRegion": cfg.default_region,
                "imageStorageLocation": cfg.image_storage_location,
                "sshKey": cfg.ssh_key,
                "budgetMode": cfg.budget.mode,
            })
            .to_string(),
        );
    } else {
        let _ = write_stdout_line(&format!("initialized config: {}", cfg_file.display()));
        let _ = write_stdout_line(&format!(
            "  project: {} | default_region: {} | image_storage: {} | budget: {:?}",
            cfg.project, cfg.default_region, cfg.image_storage_location, cfg.budget.mode
        ));
        let _ = write_stdout_line(&format!("  ssh_key: {}", cfg.ssh_key));
        let _ = write_stdout_line("next step: run `cloud-fetch bake-image` to build your hardened runner image.");
    }
    Ok(0)
}

pub fn cmd_run(cfg: &Config, args: &[String]) -> Result<i32, (String, i32)> {
    execute_run(cfg, args)
}

pub fn cmd_bake_image(cfg: &Config, args: &[String]) -> Result<i32, (String, i32)> {
    let mut region_arg: Option<String> = None;
    let mut zone_override: Option<String> = None;
    let mut idle_seconds = cfg.idle_seconds;
    let mut force = false;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--region" | "-r" if i + 1 < args.len() => {
                region_arg = Some(args[i + 1].clone());
                i += 2;
            }
            "--zone" if i + 1 < args.len() => {
                zone_override = Some(args[i + 1].clone());
                i += 2;
            }
            "--idle-seconds" if i + 1 < args.len() => {
                let parsed: u32 = args[i + 1]
                    .parse()
                    .map_err(|_| ("--idle-seconds must be between 30 and 3600".to_string(), 2))?;
                if !(30..=3600).contains(&parsed) {
                    return Err(("--idle-seconds must be between 30 and 3600".to_string(), 2));
                }
                idle_seconds = parsed;
                i += 2;
            }
            "--force" => {
                force = true;
                i += 1;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            _ => return Err((BAKE_USAGE.to_string(), 2)),
        }
    }

    let provider = build_provider(cfg)?;
    let _lock = bake_lock().map_err(|e| (e, 1))?;
    let sig_guard = SignalGuard::install();
    let cancel_check = || sig_guard.received().is_some();

    enforce_budget_gate_cancelable(cfg, &cancel_check)?;
    if let Some(sig) = sig_guard.received() {
        return Ok(128 + sig);
    }

    let existing_img = provider.describe_image(&cfg.image_name)?;
    if !force && existing_img.is_some() {
        return Err((
            format!(
                "image {} already exists; pass --force to build and rotate to a new verified image",
                cfg.image_name
            ),
            2,
        ));
    }

    let (alias, region_cfg) = resolve_region(cfg, region_arg.as_deref())?;
    let candidate_zones: Vec<String> = if let Some(z) = zone_override {
        vec![z]
    } else {
        region_cfg.zones.clone()
    };
    if candidate_zones.is_empty() {
        return Err((format!("no zones configured for {alias}"), 2));
    }

    let runner_pub = ensure_ssh_keypair(Path::new(&cfg.ssh_key), "cloud-fetch-runner").map_err(|e| (e, 4))?;
    let req = BakeRequest {
        region_alias: &alias,
        region_cfg: &region_cfg,
        candidate_zones: &candidate_zones,
        idle_seconds,
        runner_pub: &runner_pub,
    };
    let outcome = provider.bake_image(&req, &cancel_check)?;

    let old_image_name = cfg.image_name.clone();
    if cfg.project_overridden_by_env {
        write_stderr_line(&format!(
            "cloud-fetch: CLOUD_FETCH_PROJECT override active ({}); skipping config.json writeback (built image: {})",
            cfg.project, outcome.candidate_image
        ));
    } else {
        let mut updated_cfg = cfg.clone();
        updated_cfg.image_name = outcome.candidate_image.clone();
        save_config(&updated_cfg).map_err(|e| (format!("failed saving updated config: {e}"), 1))?;

        if old_image_name != outcome.candidate_image {
            if let Ok(Some(old_val)) = provider.describe_image(&old_image_name) {
                if old_val.managed_by.as_deref() == Some("cloud-fetch-runner") {
                    write_stderr_line(&format!("cloud-fetch: retiring previous runner image {old_image_name}"));
                    let _ = provider.delete_image(&old_image_name);
                }
            }
        }
    }

    let payload = json!({
        "image": outcome.candidate_image,
        "previousImage": old_image_name,
        "storageLocation": outcome.storage_location,
        "bakedZone": outcome.baked_zone,
        "status": "READY",
    });
    if as_json {
        let _ = write_stdout_line(&payload.to_string());
    } else {
        let _ = write_stdout_line(&format!("image ready: {}", outcome.candidate_image));
    }
    Ok(0)
}

pub fn cmd_status(cfg: &Config, args: &[String]) -> Result<i32, (String, i32)> {
    let mut as_json = false;
    for a in args {
        if a == "--json" {
            as_json = true;
        } else {
            return Err((STATUS_USAGE.to_string(), 2));
        }
    }
    let provider = build_provider(cfg)?;
    let image = provider.describe_image(&cfg.image_name)?;
    let instances = provider.list_managed_vms()?;
    let b_enabled = budget_enabled(cfg);
    let (budget_snap, budget_ok) = read_budget_state(cfg, false);

    let inst_json: Vec<Value> = instances
        .iter()
        .map(|i| {
            let leased = probe_instance_lease_any(&i.name, &i.id).ok();
            let retained = probe_instance_retention(&i.id).ok().flatten();
            json!({
                "name": i.name,
                "id": i.id,
                "zone": i.zone,
                "status": i.status,
                "ip": i.ip,
                "managedBy": i.labels.get("managed-by"),
                "runId": i.labels.get("cloud-fetch-run"),
                "region": i.labels.get("cloud-fetch-region"),
                "shard": i.labels.get("cloud-fetch-shard"),
                "leased": leased,
                "retention": retained,
                "ageSeconds": instance_age_secs(i),
                "stoppedAgeSeconds": instance_stopped_age_secs(i),
            })
        })
        .collect();

    let image_status = image.as_ref().map(|v| v.status.as_str()).unwrap_or("MISSING");

    if as_json {
        let _ = write_stdout_line(
            &json!({
                "provider": provider.name(),
                "project": cfg.project,
                "defaultRegion": cfg.default_region,
                "image": {
                    "name": cfg.image_name,
                    "status": image_status,
                },
                "instances": inst_json,
                "budget": {
                    "enabled": b_enabled,
                    "mode": cfg.budget.mode,
                    "available": budget_ok,
                    "cost": budget_snap.cost,
                    "budget": budget_snap.budget,
                    "currency": budget_snap.currency.as_deref().unwrap_or("USD"),
                    "spentFraction": (spent_fraction(&budget_snap) * 10000.0).round() / 10000.0,
                    "stopAtFraction": budget_stop_fraction(cfg),
                    "overBudget": is_over_budget(cfg, &budget_snap),
                    "hardBudgetReached": is_hard_budget_reached(cfg, &budget_snap),
                }
            })
            .to_string(),
        );
    } else {
        let _ = write_stdout_line(&format!(
            "image: {} ({}) | default_region: {} | machine: {} | disk: {}GB | network: {}",
            cfg.image_name, image_status, cfg.default_region, cfg.machine_type, cfg.disk_size_gb, cfg.network_tier
        ));
        if instances.is_empty() {
            let _ = write_stdout_line("instances: none");
        } else {
            for i in &instances {
                let age = instance_age_secs(i)
                    .map(|s| format!("{s}s"))
                    .unwrap_or_else(|| "-".to_string());
                let leased = match probe_instance_lease_any(&i.name, &i.id) {
                    Ok(true) => "true",
                    Ok(false) => "false",
                    Err(_) => "unknown",
                };
                let ret_str = match probe_instance_retention(&i.id) {
                    Ok(Some(r)) => format!(" retained={}", r.reason),
                    _ => String::new(),
                };
                let _ = write_stdout_line(&format!(
                    "  {} (id={})  {}  status={}  ip={}  leased={}  age={}{}",
                    i.name,
                    i.id,
                    i.zone,
                    i.status,
                    i.ip.as_deref().unwrap_or("-"),
                    leased,
                    age,
                    ret_str
                ));
            }
        }
        if !b_enabled {
            let _ = write_stdout_line("budget: disabled");
        } else if budget_ok {
            let _ = write_stdout_line(&format!(
                "budget: {:.2} / {:.2} {} ({:.1}%)",
                budget_snap.cost.unwrap_or(0.0),
                budget_snap.budget.unwrap_or(0.0),
                budget_snap.currency.as_deref().unwrap_or("USD"),
                spent_fraction(&budget_snap) * 100.0
            ));
        } else {
            let _ = write_stdout_line("budget: unavailable (run `cloud-fetch budget`)");
        }
    }
    Ok(0)
}

pub fn cmd_quota(cfg: &Config, args: &[String]) -> Result<i32, (String, i32)> {
    let mut as_json = false;
    for a in args {
        if a == "--json" {
            as_json = true;
        } else {
            return Err((QUOTA_USAGE.to_string(), 2));
        }
    }
    let provider = build_provider(cfg)?;
    let Some(payload) = provider.query_quotas()? else {
        if as_json {
            let _ = write_stdout_line(&json!({"provider": provider.name(), "quotas": null}).to_string());
        } else {
            let _ = write_stdout_line(&format!("quota: not reported by provider {}", provider.name()));
        }
        return Ok(0);
    };
    if as_json {
        let _ = write_stdout_line(&payload.to_string());
    } else {
        for metric in ["CPUS_ALL_REGIONS", "IN_USE_ADDRESSES"] {
            if let Some(m) = payload.get("quotas").and_then(|q| q.get(metric)) {
                let u = m.get("usage").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let l = m.get("limit").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let _ = write_stdout_line(&format!("{metric}: {u:.0}/{l:.0}"));
            }
        }
        if let Some(arr) = payload.get("runningInstances").and_then(|v| v.as_array()) {
            let _ = write_stdout_line(&format!("running instances: {}", arr.len()));
            for row in arr {
                let _ = write_stdout_line(&format!(
                    "  {} ({}, {})",
                    row.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                    row.get("zone").and_then(|v| v.as_str()).unwrap_or(""),
                    row.get("machineType").and_then(|v| v.as_str()).unwrap_or(""),
                ));
            }
        }
    }
    Ok(0)
}

pub fn cmd_budget(cfg: &Config, args: &[String]) -> Result<i32, (String, i32)> {
    let mut as_json = false;
    for a in args {
        if a == "--json" {
            as_json = true;
        } else {
            return Err((BUDGET_USAGE.to_string(), 2));
        }
    }
    if !budget_enabled(cfg) {
        if as_json {
            let _ = write_stdout_line(&json!({"enabled": false, "mode": "none"}).to_string());
        } else {
            let _ = write_stdout_line("budget: disabled (configure with `cloud-fetch init --budget-mode gcp-pubsub ...`)");
        }
        return Ok(0);
    }
    let (snap, ok) = read_budget_state(cfg, true);
    let over = is_over_budget(cfg, &snap);
    let hard = is_hard_budget_reached(cfg, &snap);
    if as_json {
        let _ = write_stdout_line(
            &json!({
                "enabled": true,
                "mode": cfg.budget.mode,
                "available": ok,
                "cost": snap.cost,
                "budget": snap.budget,
                "currency": snap.currency.as_deref().unwrap_or("USD"),
                "spentFraction": (spent_fraction(&snap) * 10000.0).round() / 10000.0,
                "stopAtFraction": budget_stop_fraction(cfg),
                "overBudget": over,
                "hardBudgetReached": hard,
            })
            .to_string(),
        );
    } else if ok {
        let _ = write_stdout_line(&format!(
            "{:.2} / {:.2} {} ({:.1}%){}",
            snap.cost.unwrap_or(0.0),
            snap.budget.unwrap_or(0.0),
            snap.currency.as_deref().unwrap_or("USD"),
            spent_fraction(&snap) * 100.0,
            if hard {
                " [HARD BUDGET REACHED]"
            } else if over {
                " [OVER STOP THRESHOLD]"
            } else {
                ""
            }
        ));
    } else {
        let _ = write_stdout_line("budget: unavailable");
    }
    if over || hard {
        Ok(3)
    } else if !ok {
        Ok(4)
    } else {
        Ok(0)
    }
}

pub fn should_skip_fresh_provisioning(
    cfg: &Config,
    inst: &InstanceInfo,
    all_mode: bool,
    include_provisioning: bool,
) -> bool {
    if !all_mode || include_provisioning {
        return false;
    }
    if !matches!(inst.status.as_str(), "PROVISIONING" | "STAGING") {
        return false;
    }
    match instance_age_secs(inst) {
        Some(age) => age < cfg.cleanup_provisioning_grace_secs,
        None => true,
    }
}

pub fn cmd_cleanup(cfg: &Config, args: &[String]) -> Result<i32, (String, i32)> {
    let mut all = false;
    let mut run_id: Option<String> = None;
    let mut force = false;
    let mut include_provisioning = false;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--all" => {
                all = true;
                i += 1;
            }
            "--run-id" if i + 1 < args.len() => {
                run_id = Some(args[i + 1].clone());
                i += 2;
            }
            "--force" => {
                force = true;
                i += 1;
            }
            "--include-provisioning" => {
                include_provisioning = true;
                i += 1;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            _ => return Err((CLEANUP_USAGE.to_string(), 2)),
        }
    }
    if all == run_id.is_some() {
        return Err(("cleanup requires either --all or --run-id ID".to_string(), 2));
    }
    let provider = build_provider(cfg)?;
    let instances = provider.list_managed_vms()?;
    let mut deleted = Vec::new();
    let mut skipped = Vec::new();
    let mut errors = Vec::new();
    for inst in &instances {
        if let Some(ref rid) = run_id {
            if inst.labels.get("cloud-fetch-run").map(|s| s.as_str()) != Some(rid.as_str()) {
                continue;
            }
        }
        let managed_by = inst.labels.get("managed-by").map(|s| s.as_str()).unwrap_or("");
        if !matches!(managed_by, "cloud-fetch-runner" | "cloud-fetch-bake") {
            continue;
        }
        if should_skip_fresh_provisioning(cfg, inst, all, include_provisioning) {
            write_stderr_line(&format!(
                "cloud-fetch: cleanup skipping freshly provisioning VM {} (status={}, age={}s); use --run-id or --include-provisioning to target it",
                inst.name,
                inst.status,
                instance_age_secs(inst).unwrap_or(0)
            ));
            skipped.push(inst.name.clone());
            continue;
        }
        let lease_guard = if !force {
            match try_lock_instance_for_reap(&inst.name, &inst.id) {
                Ok(Some(guard)) => Some(guard),
                Ok(None) => {
                    skipped.push(inst.name.clone());
                    continue;
                }
                Err(e) => {
                    errors.push(format!("{}: lease probe failed: {e}", inst.name));
                    continue;
                }
            }
        } else {
            None
        };
        let bake_guard = if !force && managed_by == "cloud-fetch-bake" {
            match try_acquire_bake_lock() {
                Ok(Some(guard)) => Some(guard),
                Ok(None) => {
                    skipped.push(inst.name.clone());
                    continue;
                }
                Err(e) => {
                    errors.push(format!("{}: bake lock probe failed: {e}", inst.name));
                    continue;
                }
            }
        } else {
            None
        };
        if !force && matches!(inst.status.as_str(), "RUNNING" | "STAGING" | "PROVISIONING") {
            skipped.push(inst.name.clone());
            continue;
        }
        match provider.delete_vm_by_id_checked(&inst.id, &inst.zone, managed_by, !force) {
            Ok(true) => {
                clear_instance_retention(&inst.id);
                remove_deleted_instance_lease(&inst.name);
                remove_deleted_instance_lease(&inst.id);
                deleted.push(inst.name.clone());
            }
            Ok(false) => {
                clear_instance_retention(&inst.id);
                remove_deleted_instance_lease(&inst.name);
                remove_deleted_instance_lease(&inst.id);
            }
            Err((e, _)) => errors.push(format!("{}: {e}", inst.name)),
        }
        drop((lease_guard, bake_guard));
    }
    if as_json {
        let _ = write_stdout_line(
            &json!({"deleted": deleted, "skippedActive": skipped, "errors": errors}).to_string(),
        );
    } else {
        let _ = write_stdout_line(&format!(
            "cleanup: deleted={}, skipped_active={}, errors={}",
            deleted.len(),
            skipped.len(),
            errors.len()
        ));
        for err in &errors {
            write_stderr_line(&format!("cloud-fetch: cleanup error: {err}"));
        }
    }
    if !errors.is_empty() {
        Ok(1)
    } else {
        Ok(0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnforceAction {
    Keep,
    Stop,
    Delete { require_stopped: bool },
}

#[derive(Debug, Clone, Copy)]
pub struct EnforceTarget<'a> {
    pub managed_by: &'a str,
    pub status: &'a str,
    pub leased: bool,
    pub retained: bool,
    pub bake_locked: bool,
    pub age: u64,
    pub stopped_age: Option<u64>,
}

pub fn decide_enforce_action(
    cfg: &Config,
    over_stop: bool,
    hard_stop: bool,
    target: &EnforceTarget<'_>,
) -> EnforceAction {
    if hard_stop {
        return EnforceAction::Delete { require_stopped: false };
    }
    if over_stop {
        if target.leased {
            return EnforceAction::Keep;
        }
        if target.managed_by == "cloud-fetch-bake" {
            return if target.bake_locked {
                EnforceAction::Keep
            } else {
                EnforceAction::Delete { require_stopped: false }
            };
        }
        if target.retained {
            return if matches!(target.status, "RUNNING" | "STAGING" | "PROVISIONING") {
                EnforceAction::Stop
            } else {
                EnforceAction::Keep
            };
        }
        if matches!(target.status, "TERMINATED" | "STOPPED") {
            return EnforceAction::Delete { require_stopped: true };
        }
        if matches!(target.status, "RUNNING" | "STAGING" | "PROVISIONING") {
            return EnforceAction::Delete { require_stopped: false };
        }
        return EnforceAction::Keep;
    }
    if target.leased || target.retained {
        return EnforceAction::Keep;
    }
    if target.managed_by == "cloud-fetch-bake" {
        return if !target.bake_locked && target.age >= cfg.reap_bake_after_secs {
            EnforceAction::Delete { require_stopped: false }
        } else {
            EnforceAction::Keep
        };
    }
    if matches!(target.status, "TERMINATED" | "STOPPED") {
        return if target.stopped_age.is_some_and(|s| s >= cfg.reap_terminated_after_secs) {
            EnforceAction::Delete { require_stopped: true }
        } else {
            EnforceAction::Keep
        };
    }
    if matches!(target.status, "RUNNING" | "STAGING" | "PROVISIONING") {
        return if target.age >= cfg.reap_orphan_running_after_secs {
            EnforceAction::Delete { require_stopped: false }
        } else {
            EnforceAction::Keep
        };
    }
    EnforceAction::Keep
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnforceOutcome {
    None,
    Stopped,
    Reaped,
}

pub fn enforce_instance_with_lock<FStop, FDelete>(
    cfg: &Config,
    over_stop: bool,
    hard_stop: bool,
    inst: &InstanceInfo,
    managed_by: &str,
    mut stop_fn: FStop,
    mut delete_fn: FDelete,
) -> Result<EnforceOutcome, String>
where
    FStop: FnMut() -> Result<bool, String>,
    FDelete: FnMut(bool) -> Result<bool, String>,
{
    let age = instance_age_secs(inst).unwrap_or(0);
    let stopped_age = instance_stopped_age_secs(inst);
    let (lease_guard, bake_guard, action) = if hard_stop {
        (None, None, EnforceAction::Delete { require_stopped: false })
    } else {
        let lease_guard = match try_lock_instance_for_reap(&inst.name, &inst.id) {
            Ok(v) => v,
            Err(e) => {
                write_stderr_line(&format!("cloud-fetch: enforce skipping {} (lease unknown): {e}", inst.name));
                return Err(format!("lease probe failed: {e}"));
            }
        };
        let leased = lease_guard.is_none();
        let retained = match probe_instance_retention(&inst.id) {
            Ok(r) => r.is_some(),
            Err(e) => {
                write_stderr_line(&format!(
                    "cloud-fetch: enforce skipping {} (retention unknown): {e}",
                    inst.name
                ));
                return Err(format!("retention probe failed: {e}"));
            }
        };
        let bake_guard = if managed_by == "cloud-fetch-bake" {
            match try_acquire_bake_lock() {
                Ok(v) => v,
                Err(e) => return Err(format!("bake lock probe failed: {e}")),
            }
        } else {
            None
        };
        let bake_locked = managed_by == "cloud-fetch-bake" && bake_guard.is_none();
        let action = decide_enforce_action(
            cfg,
            over_stop,
            hard_stop,
            &EnforceTarget {
                managed_by,
                status: &inst.status,
                leased,
                retained,
                bake_locked,
                age,
                stopped_age,
            },
        );
        (lease_guard, bake_guard, action)
    };
    let res = match action {
        EnforceAction::Keep => Ok(EnforceOutcome::None),
        EnforceAction::Stop => match stop_fn() {
            Ok(true) => Ok(EnforceOutcome::Stopped),
            Ok(false) => Ok(EnforceOutcome::None),
            Err(e) => {
                write_stderr_line(&format!("cloud-fetch: enforce failed stopping {}: {e}", inst.name));
                Err(e)
            }
        },
        EnforceAction::Delete { require_stopped } => match delete_fn(require_stopped) {
            Ok(true) => {
                clear_instance_retention(&inst.id);
                remove_deleted_instance_lease(&inst.name);
                remove_deleted_instance_lease(&inst.id);
                Ok(EnforceOutcome::Reaped)
            }
            Ok(false) => {
                clear_instance_retention(&inst.id);
                remove_deleted_instance_lease(&inst.name);
                remove_deleted_instance_lease(&inst.id);
                Ok(EnforceOutcome::None)
            }
            Err(e) => {
                write_stderr_line(&format!("cloud-fetch: enforce failed deleting {}: {e}", inst.name));
                Err(e)
            }
        },
    };
    drop((lease_guard, bake_guard));
    res
}

pub fn cmd_enforce(cfg: &Config, args: &[String]) -> Result<i32, (String, i32)> {
    let mut as_json = false;
    for a in args {
        if a == "--json" {
            as_json = true;
        } else {
            return Err((ENFORCE_USAGE.to_string(), 2));
        }
    }
    let provider = build_provider(cfg)?;
    let b_enabled = budget_enabled(cfg);
    let (snap, ok) = read_budget_state(cfg, true);
    let over = is_over_budget(cfg, &snap);
    let hard = is_hard_budget_reached(cfg, &snap);
    if b_enabled && !ok && !over && !hard {
        write_stderr_line("cloud-fetch: warning: cloud budget observation unavailable during enforce");
    }
    let instances = provider.list_managed_vms()?;
    let mut stopped = Vec::new();
    let mut reaped = Vec::new();
    let mut errors = Vec::new();

    for inst in &instances {
        let managed_by = inst.labels.get("managed-by").map(|s| s.as_str()).unwrap_or("");
        if !matches!(managed_by, "cloud-fetch-runner" | "cloud-fetch-bake") {
            continue;
        }
        match enforce_instance_with_lock(
            cfg,
            over,
            hard,
            inst,
            managed_by,
            || {
                provider
                    .stop_vm_by_id_checked(&inst.id, &inst.zone, managed_by, false)
                    .map_err(|(e, _)| e)
            },
            |require_stopped| {
                provider
                    .delete_vm_by_id_checked(&inst.id, &inst.zone, managed_by, require_stopped)
                    .map_err(|(e, _)| e)
            },
        ) {
            Ok(EnforceOutcome::None) => {}
            Ok(EnforceOutcome::Stopped) => stopped.push(inst.name.clone()),
            Ok(EnforceOutcome::Reaped) => reaped.push(inst.name.clone()),
            Err(e) => errors.push(format!("{}: {e}", inst.name)),
        }
    }

    if as_json {
        let _ = write_stdout_line(
            &json!({
                "budgetEnabled": b_enabled,
                "budgetAvailable": ok,
                "overBudget": over,
                "hardBudgetReached": hard,
                "stopped": stopped,
                "reaped": reaped,
                "errors": errors,
            })
            .to_string(),
        );
    } else if !stopped.is_empty() || !reaped.is_empty() || over || hard || !errors.is_empty() {
        let _ = write_stdout_line(&format!(
            "enforce: budget_ok={ok} over_budget={over} hard_budget={hard} stopped={} reaped={} errors={}",
            stopped.len(),
            reaped.len(),
            errors.len()
        ));
    }

    if !errors.is_empty() {
        Ok(1)
    } else if over || hard {
        Ok(3)
    } else if b_enabled && !ok {
        Ok(4)
    } else {
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::Timestamp;

    fn target<'a>(
        managed_by: &'a str,
        status: &'a str,
        leased: bool,
        retained: bool,
        bake_locked: bool,
        age: u64,
        stopped_age: Option<u64>,
    ) -> EnforceTarget<'a> {
        EnforceTarget {
            managed_by,
            status,
            leased,
            retained,
            bake_locked,
            age,
            stopped_age,
        }
    }

    #[test]
    fn test_enforce_action_at_stop_threshold_vs_hard_budget() {
        let cfg = Config::default();

        assert_eq!(
            decide_enforce_action(&cfg, true, false, &target("cloud-fetch-runner", "RUNNING", true, false, false, 60, None)),
            EnforceAction::Keep
        );
        assert_eq!(
            decide_enforce_action(&cfg, true, false, &target("cloud-fetch-bake", "RUNNING", false, false, true, 60, None)),
            EnforceAction::Keep
        );
        assert_eq!(
            decide_enforce_action(&cfg, true, false, &target("cloud-fetch-runner", "RUNNING", false, true, false, 60, None)),
            EnforceAction::Stop
        );
        assert_eq!(
            decide_enforce_action(&cfg, true, false, &target("cloud-fetch-runner", "TERMINATED", false, true, false, 60, Some(60))),
            EnforceAction::Keep
        );
        assert_eq!(
            decide_enforce_action(&cfg, true, false, &target("cloud-fetch-runner", "TERMINATED", false, false, false, 60, Some(10))),
            EnforceAction::Delete { require_stopped: true }
        );
        assert_eq!(
            decide_enforce_action(&cfg, true, false, &target("cloud-fetch-runner", "RUNNING", false, false, false, 60, None)),
            EnforceAction::Delete { require_stopped: false }
        );
        assert_eq!(
            decide_enforce_action(&cfg, true, true, &target("cloud-fetch-runner", "RUNNING", true, false, false, 60, None)),
            EnforceAction::Delete { require_stopped: false }
        );
    }

    #[test]
    fn test_enforce_action_under_budget_respects_orphan_ttls() {
        let cfg = Config::default();
        assert_eq!(
            decide_enforce_action(&cfg, false, false, &target("cloud-fetch-runner", "TERMINATED", false, false, false, 100, Some(60))),
            EnforceAction::Keep
        );
        assert_eq!(
            decide_enforce_action(
                &cfg,
                false,
                false,
                &target("cloud-fetch-runner", "TERMINATED", false, false, false, 4000, Some(cfg.reap_terminated_after_secs)),
            ),
            EnforceAction::Delete { require_stopped: true }
        );
        assert_eq!(
            decide_enforce_action(&cfg, false, false, &target("cloud-fetch-bake", "RUNNING", false, false, false, 60, None)),
            EnforceAction::Keep
        );
        assert_eq!(
            decide_enforce_action(
                &cfg,
                false,
                false,
                &target("cloud-fetch-bake", "RUNNING", false, false, false, cfg.reap_bake_after_secs, None),
            ),
            EnforceAction::Delete { require_stopped: false }
        );
    }

    #[test]
    fn test_cleanup_provisioning_grace_window() {
        let cfg = Config::default();
        let fresh_vm = InstanceInfo {
            name: "cloud-fetch-run-1234-1".to_string(),
            status: "PROVISIONING".to_string(),
            creation_timestamp: Some(Timestamp::now().to_string()),
            ..InstanceInfo::default()
        };
        assert!(should_skip_fresh_provisioning(&cfg, &fresh_vm, true, false));
        assert!(!should_skip_fresh_provisioning(&cfg, &fresh_vm, true, true));
        assert!(!should_skip_fresh_provisioning(&cfg, &fresh_vm, false, false));

        let old_vm = InstanceInfo {
            name: "cloud-fetch-run-1234-2".to_string(),
            status: "PROVISIONING".to_string(),
            creation_timestamp: Some("2025-01-01T00:00:00Z".to_string()),
            ..InstanceInfo::default()
        };
        assert!(!should_skip_fresh_provisioning(&cfg, &old_vm, true, false));
    }

    #[test]
    fn test_enforce_holds_lease_lock_across_delete_and_respects_startup_lease() {
        let state = tempfile::tempdir().unwrap();
        let prev_state = std::env::var_os("CLOUD_FETCH_STATE");
        std::env::set_var("CLOUD_FETCH_STATE", state.path());

        let cfg = Config::default();
        let inst = InstanceInfo {
            name: "cloud-fetch-run-deadbeef-1".to_string(),
            zone: "us-east4-a".to_string(),
            status: "PROVISIONING".to_string(),
            id: "9876543210".to_string(),
            ..InstanceInfo::default()
        };

        let startup_lease = crate::locks::acquire_instance_lease(&inst.name).unwrap();
        let mut deleted = false;
        let outcome_starting = enforce_instance_with_lock(
            &cfg,
            true,
            false,
            &inst,
            "cloud-fetch-runner",
            || panic!("soft-budget enforce must not stop a startup-leased runner"),
            |_| {
                deleted = true;
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!(outcome_starting, EnforceOutcome::None);
        assert!(!deleted);
        drop(startup_lease);

        let inst2 = InstanceInfo {
            name: "cloud-fetch-run-cafebabe-1".to_string(),
            zone: "us-east4-a".to_string(),
            status: "RUNNING".to_string(),
            id: "1122334455".to_string(),
            ..InstanceInfo::default()
        };
        let mut lock_held_during_delete = false;
        let outcome_soft_delete = enforce_instance_with_lock(
            &cfg,
            true,
            false,
            &inst2,
            "cloud-fetch-runner",
            || panic!("unleased unretained running VM at soft budget should delete"),
            |require_stopped| {
                assert!(!require_stopped);
                lock_held_during_delete = crate::locks::probe_instance_lease(&inst2.name).unwrap()
                    && crate::locks::probe_instance_lease(&inst2.id).unwrap();
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!(outcome_soft_delete, EnforceOutcome::Reaped);
        assert!(lock_held_during_delete);

        if let Some(v) = prev_state {
            std::env::set_var("CLOUD_FETCH_STATE", v);
        } else {
            std::env::remove_var("CLOUD_FETCH_STATE");
        }
    }
}
