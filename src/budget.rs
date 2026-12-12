use crate::config::{scoped_budget_state_path, write_json_atomic, BudgetMode, Config};
use crate::locks::budget_lock;
use crate::ssh::run_subprocess_with_timeout_cancelable;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use jiff::{tz::{TimeZone, TimeZoneDatabase}, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BudgetSnapshot {
    pub pulled_at: Option<f64>,
    pub publish_time: Option<String>,
    pub cost: Option<f64>,
    pub budget: Option<f64>,
    pub interval: Option<String>,
    pub currency: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription: Option<String>,
    #[serde(skip)]
    pub over_flag: bool,
}

fn is_strict_rfc3339(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 20 {
        return false;
    }
    let digit = |i: usize| b.get(i).is_some_and(|c| c.is_ascii_digit());
    if !(digit(0) && digit(1) && digit(2) && digit(3)
        && b[4] == b'-'
        && digit(5) && digit(6)
        && b[7] == b'-'
        && digit(8) && digit(9)
        && b[10] == b'T'
        && digit(11) && digit(12)
        && b[13] == b':'
        && digit(14) && digit(15)
        && b[16] == b':'
        && digit(17) && digit(18))
    {
        return false;
    }
    let mut idx = 19;
    if b.get(idx) == Some(&b'.') {
        idx += 1;
        let frac_start = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        let frac_len = idx - frac_start;
        if frac_len == 0 || frac_len > 9 {
            return false;
        }
    }
    match b.get(idx) {
        Some(b'Z') => idx + 1 == b.len(),
        Some(b'+') | Some(b'-') => {
            if idx + 6 != b.len() {
                return false;
            }
            if !(digit(idx + 1) && digit(idx + 2) && b[idx + 3] == b':' && digit(idx + 4) && digit(idx + 5)) {
                return false;
            }
            let hh = (b[idx + 1] - b'0') * 10 + (b[idx + 2] - b'0');
            let mm = (b[idx + 4] - b'0') * 10 + (b[idx + 5] - b'0');
            hh <= 23 && mm <= 59
        }
        _ => false,
    }
}

fn la_timezone() -> TimeZone {
    TimeZoneDatabase::bundled()
        .get("America/Los_Angeles")
        .expect("bundled America/Los_Angeles timezone")
}

pub fn parse_budget_interval_month(interval: Option<&str>) -> Option<String> {
    let raw = interval?;
    if !is_strict_rfc3339(raw) {
        return None;
    }
    let dt: Timestamp = raw.parse().ok()?;
    let la = dt.to_zoned_datetime(la_timezone());
    Some(format!("{:04}-{:02}", la.year(), la.month()))
}

pub fn has_usable_budget_observation(saved: &BudgetSnapshot) -> bool {
    let (Some(cost), Some(limit)) = (saved.cost, saved.budget) else {
        return false;
    };
    if !cost.is_finite() || !limit.is_finite() || cost < 0.0 || limit <= 0.0 {
        return false;
    }
    parse_budget_interval_month(saved.interval.as_deref())
        .is_some_and(|interval_month| interval_month == current_la_month())
}

pub fn current_la_month() -> String {
    let la = Timestamp::now().to_zoned_datetime(la_timezone());
    format!("{:04}-{:02}", la.year(), la.month())
}

pub fn spent_fraction(saved: &BudgetSnapshot) -> f64 {
    if !has_usable_budget_observation(saved) {
        return 0.0;
    }
    saved.cost.unwrap_or(0.0) / saved.budget.unwrap_or(1.0)
}

pub fn budget_enabled(cfg: &Config) -> bool {
    cfg.budget.mode != BudgetMode::None
}

pub fn budget_stop_fraction(cfg: &Config) -> f64 {
    if !cfg.budget.config_path.trim().is_empty() {
        if let Ok(raw) = fs::read_to_string(&cfg.budget.config_path) {
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                if let Some(f) = val.get("stopAtFraction").and_then(|v| v.as_f64()) {
                    if f.is_finite() && f > 0.0 {
                        return f;
                    }
                }
            }
        }
    }
    if cfg.budget.stop_at_fraction.is_finite() && cfg.budget.stop_at_fraction > 0.0 {
        cfg.budget.stop_at_fraction
    } else {
        0.9
    }
}

fn budget_config_project(cfg: &Config) -> Option<String> {
    if cfg.budget.config_path.trim().is_empty() {
        return None;
    }
    let raw = fs::read_to_string(&cfg.budget.config_path).ok()?;
    let val = serde_json::from_str::<Value>(&raw).ok()?;
    val.get("project")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

pub fn snapshot_matches_config(cfg: &Config, saved: &BudgetSnapshot) -> bool {
    let target = cfg.project.trim();
    match cfg.budget.mode {
        BudgetMode::None => true,
        BudgetMode::GcpPubsub => {
            !target.is_empty()
                && saved.project.as_deref() == Some(target)
                && saved.subscription.as_deref() == Some(cfg.budget.subscription.trim())
        }
        BudgetMode::Command => {
            if target.is_empty() {
                return false;
            }
            if let Some(proj) = saved.project.as_deref() {
                return proj == target;
            }
            budget_config_project(cfg).as_deref() == Some(target)
        }
    }
}

pub fn has_usable_budget_observation_for_config(cfg: &Config, saved: &BudgetSnapshot) -> bool {
    has_usable_budget_observation(saved) && snapshot_matches_config(cfg, saved)
}

pub fn is_over_budget(cfg: &Config, saved: &BudgetSnapshot) -> bool {
    if !budget_enabled(cfg) {
        return false;
    }
    if saved.over_flag {
        return true;
    }
    if !has_usable_budget_observation_for_config(cfg, saved) {
        return false;
    }
    spent_fraction(saved) >= budget_stop_fraction(cfg)
}

pub fn is_hard_budget_reached(cfg: &Config, saved: &BudgetSnapshot) -> bool {
    if !budget_enabled(cfg) {
        return false;
    }
    if !has_usable_budget_observation_for_config(cfg, saved) {
        return false;
    }
    spent_fraction(saved) >= 1.0
}

fn resolve_budget_state_path(cfg: &Config) -> Option<PathBuf> {
    if !cfg.budget.state_path.trim().is_empty() {
        Some(PathBuf::from(cfg.budget.state_path.trim()))
    } else {
        scoped_budget_state_path(cfg).ok()
    }
}

fn parse_budget_json(raw: &str) -> Option<BudgetSnapshot> {
    let v: Value = serde_json::from_str(raw).ok()?;
    let obj = v.as_object()?;
    let get_f64 = |k: &str| match obj.get(k) {
        Some(Value::Number(n)) => n.as_f64(),
        _ => None,
    };
    let get_str = |k: &str| match obj.get(k) {
        Some(Value::String(s)) => Some(s.clone()),
        _ => None,
    };
    Some(BudgetSnapshot {
        pulled_at: get_f64("pulledAt"),
        publish_time: get_str("publishTime"),
        cost: get_f64("cost"),
        budget: get_f64("budget"),
        interval: get_str("interval"),
        currency: get_str("currency"),
        project: get_str("project"),
        subscription: get_str("subscription"),
        over_flag: false,
    })
}

pub fn read_budget_snapshot(cfg: &Config) -> (BudgetSnapshot, bool) {
    let Some(path) = resolve_budget_state_path(cfg) else {
        return (BudgetSnapshot::default(), false);
    };
    match fs::read_to_string(&path) {
        Ok(raw) => match parse_budget_json(&raw) {
            Some(snap) => (snap, true),
            None => (BudgetSnapshot::default(), false),
        },
        Err(_) => (BudgetSnapshot::default(), false),
    }
}

fn now_epoch() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn is_executable(path: &Path) -> bool {
    match fs::metadata(path) {
        Ok(meta) => meta.is_file() && (meta.permissions().mode() & 0o111 != 0),
        Err(_) => false,
    }
}

fn is_fresh_pulled_at(snap: &BudgetSnapshot) -> bool {
    match snap.pulled_at {
        Some(t) if t.is_finite() => {
            let age = now_epoch() - t;
            (-300.0..=600.0).contains(&age)
        }
        _ => false,
    }
}

pub fn merge_pubsub_messages_into_snapshot(
    saved: &mut BudgetSnapshot,
    raw_messages_json: &str,
) -> Result<Vec<String>, String> {
    let parsed: Value = serde_json::from_str(if raw_messages_json.trim().is_empty() {
        "[]"
    } else {
        raw_messages_json
    })
    .map_err(|e| format!("invalid pubsub JSON: {e}"))?;
    let arr = parsed
        .as_array()
        .ok_or_else(|| "pubsub pull response must be a JSON array".to_string())?;
    let mut ack_ids = Vec::new();
    for item in arr {
        if let Some(ack_id) = item.get("ackId").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            ack_ids.push(ack_id.to_string());
        }
        let Some(msg) = item.get("message").and_then(|v| v.as_object()) else {
            continue;
        };
        let Some(b64) = msg.get("data").and_then(|v| v.as_str()) else {
            continue;
        };
        let Ok(decoded) = BASE64.decode(b64.as_bytes()) else {
            continue;
        };
        let Ok(body) = serde_json::from_slice::<Value>(&decoded) else {
            continue;
        };
        let Some(bobj) = body.as_object() else {
            continue;
        };
        let published = msg
            .get("publishTime")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let prev_pub = saved.publish_time.as_deref().unwrap_or("");
        if published >= prev_pub {
            saved.publish_time = Some(published.to_string());
            if let Some(c) = bobj.get("costAmount").and_then(|v| v.as_f64()) {
                saved.cost = Some(c);
            }
            if let Some(b) = bobj.get("budgetAmount").and_then(|v| v.as_f64()) {
                saved.budget = Some(b);
            }
            if let Some(iv) = bobj.get("costIntervalStart").and_then(|v| v.as_str()) {
                saved.interval = Some(iv.to_string());
            }
            if let Some(cur) = bobj.get("currencyCode").and_then(|v| v.as_str()) {
                saved.currency = Some(cur.to_string());
            }
        }
    }
    saved.pulled_at = Some(now_epoch());
    Ok(ack_ids)
}

fn refresh_budget_gcp_pubsub<F>(cfg: &Config, cancel_check: &F) -> (BudgetSnapshot, bool)
where
    F: Fn() -> bool,
{
    let _lock = match budget_lock() {
        Ok(l) => l,
        Err(_) => return (BudgetSnapshot::default(), false),
    };
    let (mut saved, ok) = read_budget_snapshot(cfg);
    if !snapshot_matches_config(cfg, &saved) {
        saved = BudgetSnapshot::default();
    }
    let usable = ok && has_usable_budget_observation_for_config(cfg, &saved);
    if usable && is_fresh_pulled_at(&saved) {
        return (saved, true);
    }
    let sub = cfg.budget.subscription.trim();
    if sub.is_empty() || cfg.project.trim().is_empty() || cancel_check() {
        return (saved, false);
    }
    let args = vec![
        "pubsub".to_string(),
        "subscriptions".to_string(),
        "pull".to_string(),
        sub.to_string(),
        "--limit=100".to_string(),
        "--format=json".to_string(),
        format!("--project={}", cfg.project),
        "--quiet".to_string(),
    ];
    if let Ok((0, stdout, _)) =
        run_subprocess_with_timeout_cancelable("gcloud", &args, None, Duration::from_secs(60), cancel_check)
    {
        let mut candidate = saved.clone();
        if let Ok(ack_ids) = merge_pubsub_messages_into_snapshot(&mut candidate, &stdout) {
            candidate.project = Some(cfg.project.trim().to_string());
            candidate.subscription = Some(sub.to_string());
            let Some(path) = resolve_budget_state_path(cfg) else {
                return (candidate, false);
            };
            if write_json_atomic(&path, &candidate, 0o600).is_err() {
                return (candidate, false);
            }
            if !ack_ids.is_empty() {
                let ack_args = vec![
                    "pubsub".to_string(),
                    "subscriptions".to_string(),
                    "ack".to_string(),
                    sub.to_string(),
                    format!("--ack-ids={}", ack_ids.join(",")),
                    format!("--project={}", cfg.project),
                    "--quiet".to_string(),
                ];
                let _ = run_subprocess_with_timeout_cancelable(
                    "gcloud",
                    &ack_args,
                    None,
                    Duration::from_secs(30),
                    &|| false,
                );
            }
            let now_ok = has_usable_budget_observation_for_config(cfg, &candidate) && is_fresh_pulled_at(&candidate);
            return (candidate, now_ok);
        }
    }
    (saved, false)
}

fn refresh_budget_command<F>(cfg: &Config, saved: BudgetSnapshot, cancel_check: &F) -> (BudgetSnapshot, bool)
where
    F: Fn() -> bool,
{
    let cmd_str = cfg.budget.command.trim();
    let cmd_path = Path::new(cmd_str);
    if !cmd_str.is_empty() && cmd_path.is_absolute() && is_executable(cmd_path) {
        if let Ok((code, stdout, _)) = run_subprocess_with_timeout_cancelable(
            cmd_str,
            &["budget".to_string()],
            None,
            Duration::from_secs(60),
            cancel_check,
        ) {
            if code == 3 {
                let (mut snap, snap_ok) = read_budget_snapshot(cfg);
                if !snap_ok || !has_usable_budget_observation_for_config(cfg, &snap) {
                    if let Some(parsed) = parse_budget_json(stdout.trim()) {
                        snap = parsed;
                    }
                }
                snap.over_flag = true;
                return (snap, true);
            }
            if code == 0 {
                let (refreshed, refreshed_ok) = read_budget_snapshot(cfg);
                if refreshed_ok
                    && has_usable_budget_observation_for_config(cfg, &refreshed)
                    && is_fresh_pulled_at(&refreshed)
                {
                    return (refreshed, true);
                }
                if let Some(parsed) = parse_budget_json(stdout.trim()) {
                    if has_usable_budget_observation_for_config(cfg, &parsed) && is_fresh_pulled_at(&parsed) {
                        return (parsed, true);
                    }
                    if is_over_budget(cfg, &parsed) {
                        return (parsed, false);
                    }
                }
                if refreshed_ok && is_over_budget(cfg, &refreshed) {
                    return (refreshed, false);
                }
            } else {
                let (refreshed, refreshed_ok) = read_budget_snapshot(cfg);
                if refreshed_ok && is_over_budget(cfg, &refreshed) {
                    return (refreshed, false);
                }
            }
        }
    }
    (saved, false)
}

pub fn read_budget_state_cancelable<F>(cfg: &Config, allow_refresh: bool, cancel_check: &F) -> (BudgetSnapshot, bool)
where
    F: Fn() -> bool,
{
    if !budget_enabled(cfg) {
        return (BudgetSnapshot::default(), true);
    }
    let (mut saved, ok) = read_budget_snapshot(cfg);
    if !snapshot_matches_config(cfg, &saved) {
        saved = BudgetSnapshot::default();
    }
    let usable = ok && has_usable_budget_observation_for_config(cfg, &saved);
    let fresh = usable && is_fresh_pulled_at(&saved);
    if allow_refresh && !fresh && !cancel_check() {
        return match cfg.budget.mode {
            BudgetMode::None => (BudgetSnapshot::default(), true),
            BudgetMode::GcpPubsub => refresh_budget_gcp_pubsub(cfg, cancel_check),
            BudgetMode::Command => refresh_budget_command(cfg, saved, cancel_check),
        };
    }
    (saved, if allow_refresh { fresh } else { usable })
}

pub fn read_budget_state(cfg: &Config, allow_refresh: bool) -> (BudgetSnapshot, bool) {
    read_budget_state_cancelable(cfg, allow_refresh, &|| false)
}

pub fn enforce_budget_gate_cancelable<F>(cfg: &Config, cancel_check: &F) -> Result<BudgetSnapshot, (String, i32)>
where
    F: Fn() -> bool,
{
    if !budget_enabled(cfg) {
        return Ok(BudgetSnapshot::default());
    }
    if cancel_check() {
        return Err(("cancelled".to_string(), 130));
    }
    let (saved, usable) = read_budget_state_cancelable(cfg, true, cancel_check);
    if cancel_check() {
        return Err(("cancelled".to_string(), 130));
    }
    if is_over_budget(cfg, &saved) {
        let detail = match (saved.cost, saved.budget) {
            (Some(c), Some(b)) => format!("{c:.2} of {b:.2} {}", saved.currency.as_deref().unwrap_or("USD")),
            _ => "limit reached".to_string(),
        };
        return Err((format!("monthly cloud spend {detail} reached the stop threshold"), 3));
    }
    if !usable {
        return Err((
            "no usable cloud budget observation available (check `cloud-fetch budget` or budget config)".to_string(),
            4,
        ));
    }
    Ok(saved)
}

pub fn enforce_budget_gate(cfg: &Config) -> Result<BudgetSnapshot, (String, i32)> {
    enforce_budget_gate_cancelable(cfg, &|| false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::BudgetConfig;

    fn snapshot_for_current_month(cost: f64, budget: f64) -> BudgetSnapshot {
        let now_la = Timestamp::now().to_zoned_datetime(la_timezone());
        BudgetSnapshot {
            pulled_at: Some(now_epoch()),
            publish_time: Some(Timestamp::now().to_string()),
            cost: Some(cost),
            budget: Some(budget),
            interval: Some(now_la.strftime("%Y-%m-%dT%H:%M:%S%:z").to_string()),
            currency: Some("USD".to_string()),
            project: Some("test-proj".to_string()),
            subscription: None,
            over_flag: false,
        }
    }

    fn snapshot_for_prior_month(cost: f64, budget: f64) -> BudgetSnapshot {
        let now_la = Timestamp::now().to_zoned_datetime(la_timezone());
        let (year, month) = if now_la.month() == 1 {
            (now_la.year() - 1, 12)
        } else {
            (now_la.year(), now_la.month() - 1)
        };
        BudgetSnapshot {
            pulled_at: Some(now_epoch()),
            publish_time: Some(Timestamp::now().to_string()),
            cost: Some(cost),
            budget: Some(budget),
            interval: Some(format!("{year:04}-{month:02}-01T08:00:00Z")),
            currency: Some("USD".to_string()),
            project: Some("test-proj".to_string()),
            subscription: None,
            over_flag: false,
        }
    }

    #[test]
    fn test_budget_disabled_mode_allows_runs() {
        let cfg = Config::default();
        assert!(!budget_enabled(&cfg));
        assert!(enforce_budget_gate(&cfg).is_ok());
        let snap = snapshot_for_current_month(999.0, 100.0);
        assert!(!is_over_budget(&cfg, &snap));
        assert!(!is_hard_budget_reached(&cfg, &snap));
    }

    #[test]
    fn test_stop_fraction_vs_hard_budget_boundaries() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = Config {
            project: "test-proj".to_string(),
            budget: BudgetConfig {
                mode: BudgetMode::Command,
                config_path: tmp.path().join("missing-config.json").to_string_lossy().into_owned(),
                ..BudgetConfig::default()
            },
            ..Config::default()
        };
        assert!((budget_stop_fraction(&cfg) - 0.9).abs() < 1e-9);

        let below = snapshot_for_current_month(107.99, 120.0);
        assert!(!is_over_budget(&cfg, &below));
        assert!(!is_hard_budget_reached(&cfg, &below));

        let at_stop = snapshot_for_current_month(108.0, 120.0);
        assert!(is_over_budget(&cfg, &at_stop));
        assert!(!is_hard_budget_reached(&cfg, &at_stop));

        let between = snapshot_for_current_month(119.99, 120.0);
        assert!(is_over_budget(&cfg, &between));
        assert!(!is_hard_budget_reached(&cfg, &between));

        let at_hard = snapshot_for_current_month(120.0, 120.0);
        assert!(is_over_budget(&cfg, &at_hard));
        assert!(is_hard_budget_reached(&cfg, &at_hard));

        let above_hard = snapshot_for_current_month(130.0, 120.0);
        assert!(is_over_budget(&cfg, &above_hard));
        assert!(is_hard_budget_reached(&cfg, &above_hard));
    }

    #[test]
    fn test_custom_stop_fraction_and_over_flag_do_not_trigger_hard_stop() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.json");
        fs::write(&cfg_path, r#"{"stopAtFraction": 0.85}"#).unwrap();
        let cfg = Config {
            project: "test-proj".to_string(),
            budget: BudgetConfig {
                mode: BudgetMode::Command,
                config_path: cfg_path.to_string_lossy().into_owned(),
                ..BudgetConfig::default()
            },
            ..Config::default()
        };
        assert!((budget_stop_fraction(&cfg) - 0.85).abs() < 1e-9);

        let snap_85 = snapshot_for_current_month(102.0, 120.0);
        assert!(is_over_budget(&cfg, &snap_85));
        assert!(!is_hard_budget_reached(&cfg, &snap_85));

        let mut flagged = snapshot_for_current_month(110.0, 120.0);
        flagged.over_flag = true;
        assert!(is_over_budget(&cfg, &flagged));
        assert!(!is_hard_budget_reached(&cfg, &flagged));

        let empty = BudgetSnapshot {
            over_flag: true,
            ..BudgetSnapshot::default()
        };
        assert!(is_over_budget(&cfg, &empty));
        assert!(!is_hard_budget_reached(&cfg, &empty));
    }

    #[test]
    fn test_prior_month_snapshot_rejected_even_with_fresh_pulled_at() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("budget.json");
        let cfg = Config {
            project: "test-proj".to_string(),
            budget: BudgetConfig {
                mode: BudgetMode::Command,
                command: tmp.path().join("missing-cmd").to_string_lossy().into_owned(),
                config_path: tmp.path().join("missing-config.json").to_string_lossy().into_owned(),
                state_path: state_path.to_string_lossy().into_owned(),
                ..BudgetConfig::default()
            },
            ..Config::default()
        };

        let prior_low = snapshot_for_prior_month(5.0, 120.0);
        assert!(!has_usable_budget_observation(&prior_low));
        assert!(!is_over_budget(&cfg, &prior_low));
        assert!(!is_hard_budget_reached(&cfg, &prior_low));
        assert_eq!(spent_fraction(&prior_low), 0.0);

        fs::write(&state_path, serde_json::to_string(&prior_low).unwrap()).unwrap();
        let (_, usable_no_refresh) = read_budget_state(&cfg, false);
        assert!(!usable_no_refresh);
        let err = enforce_budget_gate(&cfg).unwrap_err();
        assert_eq!(err.1, 4);

        let current_ok = snapshot_for_current_month(10.0, 120.0);
        assert!(has_usable_budget_observation(&current_ok));
        fs::write(&state_path, serde_json::to_string(&current_ok).unwrap()).unwrap();
        assert!(enforce_budget_gate(&cfg).is_ok());
    }

    #[test]
    fn test_pubsub_message_merge_picks_newest_publish_time() {
        let older = BASE64.encode(
            r#"{"costAmount": 12.5, "budgetAmount": 100.0, "costIntervalStart": "2026-12-01T08:00:00Z", "currencyCode": "USD"}"#,
        );
        let newer = BASE64.encode(
            r#"{"costAmount": 42.25, "budgetAmount": 100.0, "costIntervalStart": "2026-12-01T08:00:00Z", "currencyCode": "USD"}"#,
        );
        let payload = serde_json::json!([
            {"ackId": "ack-1", "message": {"publishTime": "2026-12-10T08:00:00Z", "data": newer}},
            {"ackId": "ack-2", "message": {"publishTime": "2026-12-10T07:00:00Z", "data": older}},
        ])
        .to_string();
        let mut snap = BudgetSnapshot::default();
        let ack_ids = merge_pubsub_messages_into_snapshot(&mut snap, &payload).unwrap();
        assert_eq!(ack_ids, vec!["ack-1", "ack-2"]);
        assert_eq!(snap.cost, Some(42.25));
        assert_eq!(snap.budget, Some(100.0));
        assert_eq!(snap.currency.as_deref(), Some("USD"));
        assert!(snap.pulled_at.is_some());

        let mut cfg_a = Config {
            project: "proj-a".to_string(),
            budget: BudgetConfig {
                mode: BudgetMode::GcpPubsub,
                subscription: "sub-a".to_string(),
                ..BudgetConfig::default()
            },
            ..Config::default()
        };
        snap.project = Some("proj-a".to_string());
        snap.subscription = Some("sub-a".to_string());
        snap.interval = Some(
            Timestamp::now()
                .to_zoned_datetime(la_timezone())
                .strftime("%Y-%m-%dT%H:%M:%S%:z")
                .to_string(),
        );
        assert!(has_usable_budget_observation_for_config(&cfg_a, &snap));

        cfg_a.project = "proj-b".to_string();
        assert!(!has_usable_budget_observation_for_config(&cfg_a, &snap));
        assert!(!is_hard_budget_reached(&cfg_a, &snap));
    }
}
