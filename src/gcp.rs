use crate::config::Config;
use crate::locks::{acquire_instance_lease, remove_deleted_instance_lease};
use crate::proc_unix::{configure_child_session, terminate_process_group};
use crate::provider::{
    BakeOutcome, BakeRequest, CreateFailure, CreatedVm, ImageInfo, InstanceInfo, Provider, RunnerVmSpec,
};
use crate::runner::random_hex;
use crate::ssh::{
    build_bake_tarball, build_ssh_base_args, ensure_ssh_keypair, format_expiring_gce_ssh_key,
    parse_guest_attribute_ed25519_key, parse_serial_ed25519_host_key,
    run_subprocess_with_deadline_cancelable, run_subprocess_with_timeout_cancelable, ssh_banner_ready,
    write_ephemeral_known_hosts,
};
use crate::write_stderr_line;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct CmdResult {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub fn tail_str(s: &str, max_bytes: usize) -> &str {
    let trimmed = s.trim();
    if trimmed.len() <= max_bytes {
        return trimmed;
    }
    let mut start = trimmed.len() - max_bytes;
    while !trimmed.is_char_boundary(start) {
        start += 1;
    }
    &trimmed[start..]
}

pub fn classify_gcp_error(stderr: &str) -> &'static str {
    let text = stderr.to_ascii_lowercase();
    if text.contains("already exists") || text.contains("already_exists") {
        return "already_exists";
    }
    let quota_tokens = [
        "quota_exceeded",
        "cpus_all_regions",
        "in_use_addresses",
        "exceeded limit",
        "quota '",
        "exceeded quota",
    ];
    if quota_tokens.iter().any(|t| text.contains(t)) {
        return "quota";
    }
    let spot_tokens = [
        "zone_resource_pool_exhausted",
        "resource pool exhausted",
        "does not have enough resources",
        "stockout",
        "preempt",
    ];
    if spot_tokens.iter().any(|t| text.contains(t)) {
        return "spot_capacity";
    }
    if text.contains("not found") || text.contains("was not found") {
        return "not_found";
    }
    "gcp_error"
}

pub fn detect_gcloud_default_project() -> Option<String> {
    let out = Command::new("gcloud")
        .args(["config", "get-value", "project", "--quiet"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let val = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if val.is_empty() || val == "(unset)" {
        None
    } else {
        Some(val)
    }
}

pub fn gcloud_with_deadline_cancelable<F>(
    cfg: &Config,
    args: &[&str],
    deadline: Instant,
    cancel_check: &F,
) -> CmdResult
where
    F: Fn() -> bool,
{
    let mut full: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    full.push(format!("--project={}", cfg.project));
    full.push("--quiet".to_string());
    match run_subprocess_with_deadline_cancelable("gcloud", &full, None, deadline, cancel_check) {
        Ok((code, stdout, stderr)) => CmdResult { code, stdout, stderr },
        Err(e) => CmdResult {
            code: 1,
            stdout: String::new(),
            stderr: e,
        },
    }
}

pub fn gcloud_cancelable<F>(cfg: &Config, args: &[&str], timeout_secs: u64, cancel_check: &F) -> CmdResult
where
    F: Fn() -> bool,
{
    gcloud_with_deadline_cancelable(cfg, args, Instant::now() + Duration::from_secs(timeout_secs), cancel_check)
}

pub fn gcloud(cfg: &Config, args: &[&str], timeout_secs: u64) -> CmdResult {
    gcloud_cancelable(cfg, args, timeout_secs, &|| false)
}

pub fn gcloud_checked(cfg: &Config, args: &[&str], timeout_secs: u64, vm_error_code: i32) -> Result<String, (String, i32)> {
    let res = gcloud(cfg, args, timeout_secs);
    if res.code != 0 {
        let kind = classify_gcp_error(&res.stderr);
        let detail = tail_str(&res.stderr, 400);
        let code = if matches!(kind, "quota" | "spot_capacity" | "gcp_error" | "already_exists") {
            vm_error_code
        } else {
            1
        };
        let label = args.iter().take(3).copied().collect::<Vec<_>>().join(" ");
        return Err((format!("gcloud {label} failed ({kind}): {detail}"), code));
    }
    Ok(res.stdout)
}

pub fn parse_instance_value(data: &Value) -> Result<InstanceInfo, String> {
    let obj = data
        .as_object()
        .ok_or_else(|| "instance description must be a JSON object".to_string())?;
    let name = obj.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let zone = obj
        .get("zone")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_string();
    let status = obj
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("UNKNOWN")
        .to_string();
    let creation_timestamp = obj
        .get("creationTimestamp")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let last_start_timestamp = obj
        .get("lastStartTimestamp")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let last_stop_timestamp = obj
        .get("lastStopTimestamp")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let ip = obj
        .get("networkInterfaces")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|n| n.get("accessConfigs"))
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|ac| ac.get("natIP"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let id = match obj.get("id") {
        Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(_) => return Err("malformed instance id field".to_string()),
        None => return Err("missing instance id field".to_string()),
    };
    let mut labels = BTreeMap::new();
    if let Some(raw_labels) = obj.get("labels") {
        let map = raw_labels
            .as_object()
            .ok_or_else(|| "malformed labels field (expected object)".to_string())?;
        for (k, v) in map {
            let s = v.as_str().ok_or_else(|| format!("malformed label value for {k}"))?;
            labels.insert(k.clone(), s.to_string());
        }
    }
    let service_accounts = match obj.get("serviceAccounts") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => arr.clone(),
        Some(_) => return Err("malformed serviceAccounts field (expected array)".to_string()),
    };
    let machine_type = obj
        .get("machineType")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_string();
    let provisioning_model = obj
        .get("scheduling")
        .and_then(|s| s.get("provisioningModel"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut metadata_items = Vec::new();
    let mut metadata = BTreeMap::new();
    let mut metadata_fingerprint = String::new();
    if let Some(meta_val) = obj.get("metadata") {
        let meta_obj = meta_val
            .as_object()
            .ok_or_else(|| "malformed metadata field (expected object)".to_string())?;
        if let Some(fp) = meta_obj.get("fingerprint").and_then(|v| v.as_str()) {
            metadata_fingerprint = fp.to_string();
        }
        if let Some(items_val) = meta_obj.get("items") {
            let arr = items_val
                .as_array()
                .ok_or_else(|| "malformed metadata.items field (expected array)".to_string())?;
            for item in arr {
                let item_obj = item
                    .as_object()
                    .ok_or_else(|| "malformed metadata item".to_string())?;
                let k = item_obj
                    .get("key")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "malformed metadata item key".to_string())?;
                let val = match item_obj.get("value") {
                    Some(Value::String(s)) => s.clone(),
                    _ => return Err(format!("malformed metadata item value for key {k}")),
                };
                metadata.insert(k.to_string(), val.clone());
                metadata_items.push((k.to_string(), val));
            }
        }
    }
    Ok(InstanceInfo {
        name,
        zone,
        status,
        ip,
        id,
        creation_timestamp,
        last_start_timestamp,
        last_stop_timestamp,
        labels,
        service_accounts,
        machine_type,
        provisioning_model,
        metadata,
        metadata_items,
        metadata_fingerprint,
    })
}

pub fn parse_instance_json(raw: &str) -> Result<InstanceInfo, String> {
    let data: Value = serde_json::from_str(raw).map_err(|e| format!("invalid instance json: {e}"))?;
    if let Some(arr) = data.as_array() {
        let first = arr.first().ok_or_else(|| "empty instance array".to_string())?;
        return parse_instance_value(first);
    }
    parse_instance_value(&data)
}

fn elapsed_since_rfc3339(ts: Option<&str>) -> Option<u64> {
    let raw = ts?;
    let dt = DateTime::parse_from_rfc3339(raw).ok()?;
    let diff = Utc::now().signed_duration_since(dt.with_timezone(&Utc));
    if diff.num_seconds() < 0 {
        Some(0)
    } else {
        Some(diff.num_seconds() as u64)
    }
}

pub fn instance_age_secs(info: &InstanceInfo) -> Option<u64> {
    elapsed_since_rfc3339(info.creation_timestamp.as_deref())
}

pub fn instance_stopped_age_secs(info: &InstanceInfo) -> Option<u64> {
    elapsed_since_rfc3339(info.last_stop_timestamp.as_deref())
}

pub fn sleep_cancelable<F>(total: Duration, cancel_check: &F) -> bool
where
    F: Fn() -> bool,
{
    let deadline = Instant::now() + total;
    while Instant::now() < deadline {
        if cancel_check() {
            return true;
        }
        let step = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(100));
        thread::sleep(step);
    }
    cancel_check()
}

struct ZeroWipedFile {
    path: PathBuf,
    len: usize,
    _dir: tempfile::TempDir,
}

impl ZeroWipedFile {
    fn create(content: &[u8]) -> Result<Self, String> {
        let dir = tempfile::Builder::new()
            .prefix("cf-hdr-")
            .tempdir()
            .map_err(|e| format!("failed creating header tempdir: {e}"))?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed chmod header tempdir: {e}"))?;
        let path = dir.path().join("headers.txt");
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| format!("failed creating header file: {e}"))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed chmod header file: {e}"))?;
        f.write_all(content)
            .map_err(|e| format!("failed writing header file: {e}"))?;
        f.sync_all().map_err(|e| format!("failed syncing header file: {e}"))?;
        Ok(Self {
            path,
            len: content.len(),
            _dir: dir,
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ZeroWipedFile {
    fn drop(&mut self) {
        if let Ok(mut f) = OpenOptions::new().write(true).open(&self.path) {
            let zeros = vec![0u8; self.len];
            let _ = f.write_all(&zeros);
            let _ = f.sync_all();
        }
        let _ = fs::remove_file(&self.path);
    }
}

fn curl_post_with_headers<F>(
    url: &str,
    headers_text: &str,
    body_bytes: &[u8],
    timeout: Duration,
    cancel_check: &F,
) -> Result<(i32, String, String), String>
where
    F: Fn() -> bool,
{
    let hdr_file = ZeroWipedFile::create(headers_text.as_bytes())?;
    let mut cmd = Command::new("curl");
    cmd.args([
        "-sS",
        "--max-time",
        "60",
        "-w",
        "\n%{http_code}",
        "-X",
        "POST",
        "-H",
        &format!("@{}", hdr_file.path().display()),
        "--data-binary",
        "@-",
        url,
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    configure_child_session(&mut cmd);

    let mut child = cmd.spawn().map_err(|e| format!("failed spawning curl: {e}"))?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let (out_tx, out_rx) = mpsc::channel();
    let (err_tx, err_rx) = mpsc::channel();
    thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe.take() {
            let _ = r.read_to_end(&mut buf);
        }
        let _ = out_tx.send(buf);
    });
    thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe.take() {
            let _ = r.read_to_end(&mut buf);
        }
        let _ = err_tx.send(buf);
    });
    let payload = body_bytes.to_vec();
    if let Some(mut stdin_pipe) = child.stdin.take() {
        thread::spawn(move || {
            let _ = stdin_pipe.write_all(&payload);
        });
    }

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let mut cancelled = false;
    let code = loop {
        if cancel_check() {
            cancelled = true;
            break -libc::SIGTERM;
        }
        if let Ok(Some(status)) = child.try_wait() {
            break status.code().unwrap_or(1);
        }
        if Instant::now() >= deadline {
            timed_out = true;
            break 124;
        }
        thread::sleep(Duration::from_millis(50));
    };
    terminate_process_group(&mut child, Duration::from_secs(2), Duration::from_secs(1));
    drop(hdr_file);
    let out = out_rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
    let err = err_rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
    if timed_out {
        return Ok((124, String::new(), "curl timed out".to_string()));
    }
    if cancelled {
        return Ok((code, String::new(), "cancelled".to_string()));
    }
    Ok((
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    ))
}

pub struct GcpProvider {
    cfg: Config,
}

impl GcpProvider {
    pub fn new(cfg: Config) -> Self {
        Self { cfg }
    }

    fn describe_instance_cancelable(
        &self,
        target: &str,
        zone: &str,
        cancel_check: &dyn Fn() -> bool,
    ) -> Result<InstanceInfo, (String, i32)> {
        let zone_flag = format!("--zone={zone}");
        let res = gcloud_cancelable(
            &self.cfg,
            &["compute", "instances", "describe", target, &zone_flag, "--format=json"],
            60,
            &|| cancel_check(),
        );
        if cancel_check() {
            return Err(("cancelled".to_string(), 130));
        }
        if res.code != 0 {
            if classify_gcp_error(&res.stderr) == "not_found" {
                return Ok(InstanceInfo {
                    name: target.to_string(),
                    zone: zone.to_string(),
                    status: "MISSING".to_string(),
                    ..Default::default()
                });
            }
            return Err((format!("failed to describe {target}: {}", tail_str(&res.stderr, 300)), 4));
        }
        parse_instance_json(&res.stdout).map_err(|e| (e, 4))
    }

    fn wait_out_of_band_host_key_cancelable(
        &self,
        instance_id: &str,
        zone: &str,
        reject_previous_key: Option<&str>,
        timeout: Duration,
        cancel_check: &dyn Fn() -> bool,
    ) -> Result<String, (String, i32)> {
        let deadline = Instant::now() + timeout;
        let zone_flag = format!("--zone={zone}");
        while Instant::now() < deadline {
            if cancel_check() {
                return Err(("cancelled".to_string(), 130));
            }
            let ga = gcloud_cancelable(
                &self.cfg,
                &[
                    "compute",
                    "instances",
                    "get-guest-attributes",
                    instance_id,
                    &zone_flag,
                    "--query-path=hostkeys/",
                    "--format=json",
                ],
                30,
                &|| cancel_check(),
            );
            if cancel_check() {
                return Err(("cancelled".to_string(), 130));
            }
            if ga.code == 0 {
                if let Some(key) = parse_guest_attribute_ed25519_key(&ga.stdout) {
                    if reject_previous_key.is_none_or(|prev| prev != key) {
                        return Ok(key);
                    }
                }
            }
            let serial = gcloud_cancelable(
                &self.cfg,
                &["compute", "instances", "get-serial-port-output", instance_id, &zone_flag, "--port=1"],
                30,
                &|| cancel_check(),
            );
            if cancel_check() {
                return Err(("cancelled".to_string(), 130));
            }
            if serial.code == 0 {
                if let Some(key) = parse_serial_ed25519_host_key(&serial.stdout) {
                    if reject_previous_key.is_none_or(|prev| prev != key) {
                        return Ok(key);
                    }
                }
            }
            if sleep_cancelable(Duration::from_secs(3), &|| cancel_check()) {
                return Err(("cancelled".to_string(), 130));
            }
        }
        Err((
            format!("timed out reading out-of-band ssh-ed25519 host key for instance {instance_id}"),
            4,
        ))
    }

    fn wait_vm_ssh_ready_cancelable(
        &self,
        instance_id: &str,
        zone: &str,
        timeout: Duration,
        cancel_check: &dyn Fn() -> bool,
    ) -> Result<String, (String, i32)> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if cancel_check() {
                return Err(("cancelled".to_string(), 130));
            }
            let info = self.describe_instance_cancelable(instance_id, zone, cancel_check)?;
            if info.status == "MISSING" {
                return Err((format!("VM {instance_id} disappeared while starting"), 4));
            }
            if info.id != instance_id {
                return Err((format!("VM ID mismatch: expected {instance_id}, got {}", info.id), 4));
            }
            if info.status == "RUNNING" {
                if let Some(ip) = info.ip.as_deref() {
                    if ssh_banner_ready(ip, Duration::from_secs(3)) {
                        return Ok(ip.to_string());
                    }
                }
            } else if matches!(info.status.as_str(), "TERMINATED" | "STOPPED" | "STOPPING") {
                return Err((
                    format!(
                        "VM {instance_id} entered {} while waiting for SSH (possible Spot preemption)",
                        info.status
                    ),
                    4,
                ));
            }
            if sleep_cancelable(Duration::from_secs(2), &|| cancel_check()) {
                return Err(("cancelled".to_string(), 130));
            }
        }
        Err((format!("timed out waiting for SSH on {instance_id} ({zone})"), 4))
    }

    fn reconcile_delete_attempt_vm(
        &self,
        name: &str,
        zone: &str,
        expected_managed_by: &str,
        attempt_id: &str,
    ) -> bool {
        for idx in 0..4 {
            match self.describe_instance_cancelable(name, zone, &|| false) {
                Ok(info) if info.status == "MISSING" => {
                    if idx >= 1 {
                        return true;
                    }
                }
                Ok(info) => {
                    if info.labels.get("managed-by").map(|s| s.as_str()) == Some(expected_managed_by)
                        && info.labels.get("cloud-fetch-attempt").map(|s| s.as_str()) == Some(attempt_id)
                    {
                        if self
                            .delete_vm_by_id_checked(&info.id, zone, expected_managed_by, false)
                            .is_ok()
                        {
                            return true;
                        }
                        return false;
                    }
                    return true;
                }
                Err(_) => {}
            }
            thread::sleep(Duration::from_secs(4));
        }
        false
    }

    fn gcloud_access_token_cancelable(&self, cancel_check: &dyn Fn() -> bool) -> Result<String, (String, i32)> {
        let res = gcloud_cancelable(&self.cfg, &["auth", "print-access-token"], 30, &|| cancel_check());
        if cancel_check() {
            return Err(("cancelled".to_string(), 130));
        }
        if res.code != 0 {
            return Err((
                format!("failed obtaining gcloud access token: {}", tail_str(&res.stderr, 200)),
                4,
            ));
        }
        let token = res.stdout.trim().to_string();
        if token.is_empty() {
            return Err(("empty gcloud access token".to_string(), 4));
        }
        Ok(token)
    }

    fn update_ssh_keys_cas<F>(
        &self,
        zone: &str,
        expected_id: &str,
        mut transform: F,
        cancel_check: &dyn Fn() -> bool,
    ) -> Result<(), (String, i32)>
    where
        F: FnMut(Vec<String>) -> Vec<String>,
    {
        for _ in 0..5 {
            if cancel_check() {
                return Err(("cancelled".to_string(), 130));
            }
            let info = self.describe_instance_cancelable(expected_id, zone, cancel_check)?;
            if info.id != expected_id {
                return Err((format!("instance ID mismatch during metadata update: {}", info.id), 4));
            }
            let existing_lines: Vec<String> = info
                .metadata
                .get("ssh-keys")
                .map(|s| s.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect())
                .unwrap_or_default();
            let next_lines = transform(existing_lines);

            let mut items: Vec<Value> = Vec::new();
            for (k, v) in &info.metadata_items {
                if k == "ssh-keys" {
                    continue;
                }
                items.push(json!({"key": k, "value": v}));
            }
            if !next_lines.is_empty() {
                items.push(json!({"key": "ssh-keys", "value": next_lines.join("\n")}));
            }
            let payload = json!({
                "fingerprint": info.metadata_fingerprint,
                "items": items,
            })
            .to_string();

            let token = self.gcloud_access_token_cancelable(cancel_check)?;
            let url = format!(
                "https://compute.googleapis.com/compute/v1/projects/{}/zones/{}/instances/{}/setMetadata",
                self.cfg.project, zone, expected_id
            );
            let headers = format!("Authorization: Bearer {token}\nContent-Type: application/json\n");
            let (code, stdout, stderr) = curl_post_with_headers(
                &url,
                &headers,
                payload.as_bytes(),
                Duration::from_secs(70),
                &|| cancel_check(),
            )
            .map_err(|e| (format!("curl setMetadata failed: {e}"), 4))?;
            if cancel_check() {
                return Err(("cancelled".to_string(), 130));
            }
            if code != 0 {
                return Err((format!("setMetadata curl failed: {}", tail_str(&stderr, 300)), 4));
            }
            let mut lines = stdout.rsplitn(2, '\n');
            let status_str = lines.next().unwrap_or("").trim();
            let body = lines.next().unwrap_or("");
            let http_code: u16 = status_str.parse().unwrap_or(0);
            if http_code == 412 {
                continue;
            }
            if !(200..300).contains(&http_code) {
                return Err((format!("setMetadata HTTP {http_code}: {}", tail_str(body, 300)), 4));
            }
            let op_name = serde_json::from_str::<Value>(body)
                .ok()
                .and_then(|v| v.get("name").and_then(|n| n.as_str()).map(|s| s.to_string()))
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| ("setMetadata response missing operation name".to_string(), 4))?;
            let zone_flag = format!("--zone={zone}");
            let op_deadline = Instant::now() + Duration::from_secs(120);
            let cleanup_reserve = Duration::from_secs(4);
            loop {
                if cancel_check() {
                    return Err(("cancelled".to_string(), 130));
                }
                let now = Instant::now();
                let rem = op_deadline.saturating_duration_since(now);
                if rem <= cleanup_reserve {
                    return Err((format!("timed out waiting for setMetadata operation {op_name}"), 4));
                }
                let call_deadline = (now + Duration::from_secs(30)).min(op_deadline - cleanup_reserve);
                let desc_res = gcloud_with_deadline_cancelable(
                    &self.cfg,
                    &["compute", "operations", "describe", &op_name, &zone_flag, "--format=json"],
                    call_deadline,
                    &|| cancel_check(),
                );
                if cancel_check() {
                    return Err(("cancelled".to_string(), 130));
                }
                if Instant::now() >= op_deadline {
                    return Err((format!("timed out waiting for setMetadata operation {op_name}"), 4));
                }
                if desc_res.code != 0 {
                    return Err((
                        format!(
                            "setMetadata operation {op_name} describe failed: {}",
                            tail_str(&desc_res.stderr, 300)
                        ),
                        4,
                    ));
                }
                let op_val: Value = serde_json::from_str(&desc_res.stdout)
                    .map_err(|e| (format!("invalid operation JSON for {op_name}: {e}"), 4))?;
                if let Some(op_err) = op_val.get("error").filter(|v| !v.is_null()) {
                    return Err((format!("setMetadata operation {op_name} returned error: {op_err}"), 4));
                }
                if op_val.get("status").and_then(|s| s.as_str()) == Some("DONE") {
                    if Instant::now() >= op_deadline {
                        return Err((format!("timed out waiting for setMetadata operation {op_name}"), 4));
                    }
                    break;
                }
                let sleep_rem = op_deadline.saturating_duration_since(Instant::now());
                if sleep_rem <= cleanup_reserve {
                    return Err((format!("timed out waiting for setMetadata operation {op_name}"), 4));
                }
                if sleep_cancelable(
                    (sleep_rem - cleanup_reserve).min(Duration::from_secs(2)),
                    &|| cancel_check(),
                ) {
                    return Err(("cancelled".to_string(), 130));
                }
            }
            return Ok(());
        }
        Err((
            format!("setMetadata CAS conflict persisted for instance {expected_id}"),
            4,
        ))
    }

    fn attach_and_verify_ephemeral_ssh_key(
        &self,
        zone: &str,
        expected_id: &str,
        expiring_line: &str,
        key_blob: &str,
        cancel_check: &dyn Fn() -> bool,
    ) -> Result<(), (String, i32)> {
        self.update_ssh_keys_cas(
            zone,
            expected_id,
            |mut lines| {
                lines.retain(|l| !l.contains(key_blob));
                lines.push(expiring_line.to_string());
                lines
            },
            cancel_check,
        )?;
        let info = self.describe_instance_cancelable(expected_id, zone, cancel_check)?;
        if !info.metadata.get("ssh-keys").is_some_and(|s| s.contains(key_blob)) {
            return Err((
                format!("ephemeral ssh key missing after metadata update on {expected_id}"),
                4,
            ));
        }
        Ok(())
    }

    fn detach_and_verify_ephemeral_ssh_key(
        &self,
        zone: &str,
        expected_id: &str,
        key_blob: &str,
    ) -> Result<(), (String, i32)> {
        self.update_ssh_keys_cas(
            zone,
            expected_id,
            |lines| lines.into_iter().filter(|l| !l.contains(key_blob)).collect(),
            &|| false,
        )?;
        let info = self.describe_instance_cancelable(expected_id, zone, &|| false)?;
        if info.metadata.get("ssh-keys").is_some_and(|s| s.contains(key_blob)) {
            return Err((
                format!("ephemeral ssh key remained in metadata on {expected_id}"),
                4,
            ));
        }
        Ok(())
    }

    fn verify_candidate_image_boots(
        &self,
        candidate_image: &str,
        region_alias: &str,
        region_cfg: &crate::config::RegionConfig,
        temp_dir: &Path,
        cancel_check: &dyn Fn() -> bool,
    ) -> Result<(), (String, i32)> {
        let smoke_id = random_hex(6).map_err(|e| (e, 1))?;
        let vm_name = format!("cloud-fetch-smoke-{smoke_id}");
        let attempt_id = random_hex(8).map_err(|e| (e, 1))?;
        let _lease = acquire_instance_lease(&vm_name)
            .map_err(|e| (format!("failed acquiring smoke VM lease: {e}"), 1))?;
        write_stderr_line(&format!(
            "cloud-fetch: verifying candidate image {candidate_image} with smoke VM {vm_name}"
        ));
        let spec = RunnerVmSpec {
            name: &vm_name,
            region_alias,
            region_cfg,
            zone_offset: 0,
            run_id: &smoke_id,
            attempt_id: &attempt_id,
            shard: 1,
            image_name: candidate_image,
            machine_type: &self.cfg.machine_type,
            disk_gb: 25,
        };
        let vm = match self.create_runner_vm(&spec, cancel_check) {
            Ok(vm) => vm,
            Err(f) => {
                if f.cleaned_up {
                    remove_deleted_instance_lease(&vm_name);
                }
                return Err((format!("candidate image verification failed: {}", f.message), f.exit_code));
            }
        };

        let check_res = (|| -> Result<(), (String, i32)> {
            let kh = write_ephemeral_known_hosts(temp_dir, &vm.name, &vm.host_key).map_err(|e| (e, 4))?;
            let mut ssh_args = build_ssh_base_args(
                &kh,
                &vm.name,
                &vm.ip,
                &self.cfg.ssh_user,
                Path::new(&self.cfg.ssh_key),
            )?;
            ssh_args.push("/usr/local/bin/cloud-fetch-exec".to_string());
            let spec_payload = json!({
                "workdir": "",
                "command": ["/usr/bin/python3", "-c", "import sys; print('ok')"],
                "env": {},
                "secrets": [],
                "timeoutSecs": 30,
            })
            .to_string();
            let (code, stdout, stderr) = run_subprocess_with_timeout_cancelable(
                "ssh",
                &ssh_args,
                Some(spec_payload.as_bytes()),
                Duration::from_secs(60),
                &|| cancel_check(),
            )
            .map_err(|e| (format!("smoke SSH exec failed: {e}"), 4))?;
            if code != 0 || stdout.trim() != "ok" {
                return Err((
                    format!("smoke check failed (exit {code}): {}", tail_str(&stderr, 300)),
                    4,
                ));
            }
            Ok(())
        })();

        let del_res = self.delete_vm_by_id_checked(&vm.id, &vm.zone, "cloud-fetch-runner", false);
        if del_res.is_ok() {
            remove_deleted_instance_lease(&vm.name);
            remove_deleted_instance_lease(&vm.id);
        }
        check_res?;
        if let Err((e, _)) = del_res {
            return Err((format!("failed deleting smoke VM {} ({}): {e}", vm.name, vm.id), 1));
        }
        Ok(())
    }
}

impl Provider for GcpProvider {
    fn name(&self) -> &'static str {
        "gcp"
    }

    fn query_quotas(&self) -> Result<Option<Value>, (String, i32)> {
        let proj_raw = gcloud_checked(&self.cfg, &["compute", "project-info", "describe", "--format=json"], 60, 4)?;
        let proj: Value =
            serde_json::from_str(&proj_raw).map_err(|e| (format!("invalid project-info json: {e}"), 4))?;
        let mut quotas = BTreeMap::new();
        if let Some(arr) = proj.get("quotas").and_then(|q| q.as_array()) {
            for q in arr {
                let metric = q.get("metric").and_then(|v| v.as_str()).unwrap_or("");
                if matches!(metric, "CPUS_ALL_REGIONS" | "IN_USE_ADDRESSES") {
                    quotas.insert(
                        metric.to_string(),
                        json!({
                            "usage": q.get("usage").and_then(|v| v.as_f64()).unwrap_or(0.0),
                            "limit": q.get("limit").and_then(|v| v.as_f64()).unwrap_or(0.0),
                        }),
                    );
                }
            }
        }
        let inst_raw = gcloud_checked(
            &self.cfg,
            &["compute", "instances", "list", "--filter=status=RUNNING", "--format=json"],
            60,
            4,
        )?;
        let inst_arr: Vec<Value> = serde_json::from_str(if inst_raw.trim().is_empty() {
            "[]"
        } else {
            &inst_raw
        })
        .map_err(|e| (format!("invalid running instances json: {e}"), 4))?;
        let running: Vec<Value> = inst_arr
            .into_iter()
            .map(|row| {
                json!({
                    "name": row.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                    "zone": row.get("zone").and_then(|v| v.as_str()).unwrap_or("").rsplit('/').next().unwrap_or(""),
                    "machineType": row.get("machineType").and_then(|v| v.as_str()).unwrap_or("").rsplit('/').next().unwrap_or(""),
                })
            })
            .collect();
        Ok(Some(json!({
            "provider": "gcp",
            "project": self.cfg.project,
            "quotas": quotas,
            "runningInstances": running,
        })))
    }

    fn describe_image(&self, image_name: &str) -> Result<Option<ImageInfo>, (String, i32)> {
        let res = gcloud(&self.cfg, &["compute", "images", "describe", image_name, "--format=json"], 60);
        if res.code != 0 {
            if classify_gcp_error(&res.stderr) == "not_found" {
                return Ok(None);
            }
            return Err((
                format!("failed to describe image {image_name}: {}", tail_str(&res.stderr, 300)),
                4,
            ));
        }
        let val: Value = serde_json::from_str(&res.stdout).map_err(|e| (format!("invalid image json: {e}"), 4))?;
        let status = val
            .get("status")
            .and_then(|s| s.as_str())
            .unwrap_or("UNKNOWN")
            .to_string();
        let managed_by = val
            .get("labels")
            .and_then(|l| l.get("managed-by"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        Ok(Some(ImageInfo {
            name: image_name.to_string(),
            status,
            managed_by,
            raw: val,
        }))
    }

    fn delete_image(&self, image_name: &str) -> Result<(), (String, i32)> {
        gcloud_checked(&self.cfg, &["compute", "images", "delete", image_name], 180, 4)?;
        Ok(())
    }

    fn bake_image(
        &self,
        req: &BakeRequest<'_>,
        cancel_check: &dyn Fn() -> bool,
    ) -> Result<BakeOutcome, (String, i32)> {
        let tarball = build_bake_tarball(req.runner_pub).map_err(|e| (e, 1))?;
        let bake_id = random_hex(6).map_err(|e| (e, 1))?;
        let attempt_id = random_hex(8).map_err(|e| (e, 1))?;
        let vm_name = format!("cloud-fetch-bake-{bake_id}");
        let stamp = Utc::now().format("%Y%m%d").to_string();
        let candidate_image = format!("cloud-fetch-runner-{stamp}-{}", &bake_id[..6]);

        let temp_dir = tempfile::Builder::new()
            .prefix("cloud-fetch-bake-")
            .tempdir()
            .map_err(|e| (format!("failed creating temp dir: {e}"), 1))?;
        let admin_key_path = temp_dir.path().join("admin_ed25519");
        let admin_pub = ensure_ssh_keypair(&admin_key_path, "cloud-fetch-bake-ephemeral").map_err(|e| (e, 4))?;
        let (expiring_key_line, key_blob) =
            format_expiring_gce_ssh_key(&self.cfg.admin_user, &admin_pub, 25).map_err(|e| (e, 4))?;

        let mut chosen_zone = String::new();
        let mut instance_id = String::new();
        let mut last_err = String::new();
        for zone in req.candidate_zones {
            if cancel_check() {
                return Err(("cancelled".to_string(), 130));
            }
            write_stderr_line(&format!("cloud-fetch: creating temporary bake VM {vm_name} in {zone}"));
            let zone_flag = format!("--zone={zone}");
            let mt_flag = format!("--machine-type={}", self.cfg.machine_type);
            let disk_type_flag = format!("--boot-disk-type={}", self.cfg.disk_type);
            let net_flag = format!("--network-interface=network-tier={}", self.cfg.network_tier);
            let img_fam_flag = format!("--image-family={}", self.cfg.base_image_family);
            let img_proj_flag = format!("--image-project={}", self.cfg.base_image_project);
            let labels_flag = format!(
                "--labels=managed-by=cloud-fetch-bake,cloud-fetch-controller={},cloud-fetch-attempt={attempt_id}",
                self.cfg.controller_id
            );
            let res = gcloud_cancelable(
                &self.cfg,
                &[
                    "compute",
                    "instances",
                    "create",
                    &vm_name,
                    &zone_flag,
                    &mt_flag,
                    "--provisioning-model=SPOT",
                    "--instance-termination-action=STOP",
                    &img_fam_flag,
                    &img_proj_flag,
                    "--boot-disk-size=15GB",
                    &disk_type_flag,
                    &net_flag,
                    "--no-service-account",
                    "--no-scopes",
                    "--metadata=block-project-ssh-keys=TRUE,enable-oslogin=FALSE,enable-guest-attributes=TRUE",
                    &labels_flag,
                    "--format=json",
                ],
                180,
                &|| cancel_check(),
            );
            if cancel_check() {
                let _ = self.reconcile_delete_attempt_vm(&vm_name, zone, "cloud-fetch-bake", &attempt_id);
                return Err(("cancelled".to_string(), 130));
            }
            if res.code != 0 {
                let kind = classify_gcp_error(&res.stderr);
                last_err = format!("{zone}: {}", tail_str(&res.stderr, 300));
                if kind == "spot_capacity" {
                    continue;
                }
                if kind != "already_exists" && kind != "quota" {
                    let _ = self.reconcile_delete_attempt_vm(&vm_name, zone, "cloud-fetch-bake", &attempt_id);
                }
                return Err((format!("failed creating bake VM {vm_name} ({kind}): {last_err}"), 4));
            }
            match parse_instance_json(&res.stdout) {
                Ok(info) if !info.id.is_empty() => {
                    chosen_zone = zone.clone();
                    instance_id = info.id;
                    break;
                }
                _ => {
                    let _ = self.reconcile_delete_attempt_vm(&vm_name, zone, "cloud-fetch-bake", &attempt_id);
                    return Err((format!("unparseable instances create response for bake VM {vm_name}"), 4));
                }
            }
        }
        if chosen_zone.is_empty() {
            return Err((format!("failed creating bake VM in {}: {last_err}", req.region_alias), 4));
        }

        let mut key_attached = false;
        let mut candidate_created = false;
        let bake_result: Result<BakeOutcome, (String, i32)> = (|| {
            let ip = self.wait_vm_ssh_ready_cancelable(&instance_id, &chosen_zone, Duration::from_secs(180), cancel_check)?;
            let host_key = self.wait_out_of_band_host_key_cancelable(
                &instance_id,
                &chosen_zone,
                None,
                Duration::from_secs(120),
                cancel_check,
            )?;
            let known_hosts = write_ephemeral_known_hosts(temp_dir.path(), &vm_name, &host_key).map_err(|e| (e, 4))?;

            self.attach_and_verify_ephemeral_ssh_key(
                &chosen_zone,
                &instance_id,
                &expiring_key_line,
                &key_blob,
                cancel_check,
            )?;
            key_attached = true;

            write_stderr_line(&format!("cloud-fetch: provisioning bake VM {vm_name} ({ip})"));
            let mut ssh_args =
                build_ssh_base_args(&known_hosts, &vm_name, &ip, &self.cfg.admin_user, &admin_key_path)?;
            let remote_cmd = format!(
                "sudo bash -euo pipefail -c 'd=$(mktemp -d /var/tmp/cf-bake.XXXXXX); chmod 0700 \"$d\"; trap \"rm -rf \\\"$d\\\"\" EXIT; tar -xzf - -C \"$d\"; bash \"$d/bake.sh\" --runner-key \"$d/runner.pub\" --idle-seconds {}'",
                req.idle_seconds
            );
            ssh_args.push(remote_cmd);

            let mut last_ssh_err = String::new();
            let mut provisioned_out = String::new();
            let mut ok = false;
            for attempt in 0..8 {
                if cancel_check() {
                    return Err(("cancelled".to_string(), 130));
                }
                let (code, stdout, stderr) = run_subprocess_with_timeout_cancelable(
                    "ssh",
                    &ssh_args,
                    Some(&tarball),
                    Duration::from_secs(600),
                    &|| cancel_check(),
                )
                .map_err(|e| (format!("bake ssh failed: {e}"), 4))?;
                if code == 0 {
                    provisioned_out = stdout;
                    ok = true;
                    break;
                }
                last_ssh_err = tail_str(&stderr, 400).to_string();
                if code == 255 && attempt < 7 {
                    std::thread::sleep(Duration::from_secs(3));
                    continue;
                }
                return Err((format!("bake.sh failed (exit {code}): {last_ssh_err}"), 4));
            }
            if !ok {
                return Err((format!("bake SSH failed after retries: {last_ssh_err}"), 4));
            }
            for line in provisioned_out.lines().filter(|l| !l.trim().is_empty()) {
                write_stderr_line(&format!("cloud-fetch: {line}"));
            }

            self.detach_and_verify_ephemeral_ssh_key(&chosen_zone, &instance_id, &key_blob)?;
            key_attached = false;

            write_stderr_line(&format!("cloud-fetch: stopping bake VM {vm_name} before capturing image"));
            if !self.stop_vm_by_id_checked(&instance_id, &chosen_zone, "cloud-fetch-bake", true)? {
                return Err((format!("bake VM {vm_name} disappeared before image capture"), 4));
            }

            write_stderr_line(&format!(
                "cloud-fetch: creating candidate image {candidate_image} (storage={})",
                self.cfg.image_storage_location
            ));
            let disk_flag = format!("--source-disk={vm_name}");
            let disk_zone_flag = format!("--source-disk-zone={chosen_zone}");
            let loc_flag = format!("--storage-location={}", self.cfg.image_storage_location);
            gcloud_checked(
                &self.cfg,
                &[
                    "compute",
                    "images",
                    "create",
                    &candidate_image,
                    &disk_flag,
                    &disk_zone_flag,
                    &loc_flag,
                    "--labels=managed-by=cloud-fetch-runner",
                    "--description=cloud-fetch ephemeral script runner (Debian 13 + python3 + uv + node22 + poppler)",
                ],
                300,
                4,
            )?;
            candidate_created = true;

            self.verify_candidate_image_boots(
                &candidate_image,
                req.region_alias,
                req.region_cfg,
                temp_dir.path(),
                cancel_check,
            )?;

            Ok(BakeOutcome {
                candidate_image: candidate_image.clone(),
                storage_location: self.cfg.image_storage_location.clone(),
                baked_zone: chosen_zone.clone(),
            })
        })();

        if key_attached {
            let _ = self.detach_and_verify_ephemeral_ssh_key(&chosen_zone, &instance_id, &key_blob);
        }
        write_stderr_line(&format!("cloud-fetch: deleting temporary bake VM {vm_name}"));
        let bake_vm_deleted = match self.delete_vm_by_id_checked(&instance_id, &chosen_zone, "cloud-fetch-bake", false) {
            Ok(_) => true,
            Err((e, _)) => {
                write_stderr_line(&format!("cloud-fetch: warning: failed deleting bake VM {vm_name}: {e}"));
                false
            }
        };

        if bake_result.is_err() && candidate_created {
            write_stderr_line(&format!(
                "cloud-fetch: deleting unverified candidate image {candidate_image}"
            ));
            let _ = self.delete_image(&candidate_image);
        }

        match bake_result {
            Ok(outcome) => {
                if !bake_vm_deleted {
                    return Err((
                        format!("image {} created but failed deleting bake VM {vm_name}", outcome.candidate_image),
                        1,
                    ));
                }
                Ok(outcome)
            }
            Err(e) => Err(e),
        }
    }

    fn create_runner_vm(
        &self,
        spec: &RunnerVmSpec<'_>,
        cancel_check: &dyn Fn() -> bool,
    ) -> Result<CreatedVm, CreateFailure> {
        if spec.region_cfg.zones.is_empty() {
            return Err(CreateFailure {
                message: format!("region {} has no configured zones", spec.region_alias),
                exit_code: 2,
                cleaned_up: true,
            });
        }
        let n_zones = spec.region_cfg.zones.len();
        let mut last_err = String::new();

        for attempt in 0..n_zones {
            if cancel_check() {
                return Err(CreateFailure {
                    message: "cancelled".to_string(),
                    exit_code: 130,
                    cleaned_up: true,
                });
            }
            let zone = &spec.region_cfg.zones[(spec.zone_offset + attempt) % n_zones];
            let zone_flag = format!("--zone={zone}");
            let mt_flag = format!("--machine-type={}", spec.machine_type);
            let img_flag = format!("--image={}", spec.image_name);
            let disk_size_flag = format!("--boot-disk-size={}GB", spec.disk_gb);
            let disk_type_flag = format!("--boot-disk-type={}", self.cfg.disk_type);
            let net_flag = format!("--network-interface=network-tier={}", self.cfg.network_tier);
            let labels_flag = format!(
                "--labels=managed-by=cloud-fetch-runner,cloud-fetch-controller={},cloud-fetch-run={},cloud-fetch-attempt={},cloud-fetch-region={},cloud-fetch-shard={}",
                self.cfg.controller_id, spec.run_id, spec.attempt_id, spec.region_alias, spec.shard
            );
            let res = gcloud_cancelable(
                &self.cfg,
                &[
                    "compute",
                    "instances",
                    "create",
                    spec.name,
                    &zone_flag,
                    &mt_flag,
                    "--provisioning-model=SPOT",
                    "--instance-termination-action=STOP",
                    &img_flag,
                    &disk_size_flag,
                    &disk_type_flag,
                    &net_flag,
                    "--no-service-account",
                    "--no-scopes",
                    "--metadata=block-project-ssh-keys=TRUE,enable-oslogin=FALSE,enable-guest-attributes=TRUE",
                    &labels_flag,
                    "--format=json",
                ],
                180,
                &|| cancel_check(),
            );
            if cancel_check() {
                let cleaned =
                    self.reconcile_delete_attempt_vm(spec.name, zone, "cloud-fetch-runner", spec.attempt_id);
                return Err(CreateFailure {
                    message: "cancelled".to_string(),
                    exit_code: 130,
                    cleaned_up: cleaned,
                });
            }
            if res.code != 0 {
                let kind = classify_gcp_error(&res.stderr);
                last_err = format!("{zone}: {}", tail_str(&res.stderr, 300));
                if kind == "already_exists" {
                    return Err(CreateFailure {
                        message: format!("refusing to touch existing VM {} in {zone}: {last_err}", spec.name),
                        exit_code: 4,
                        cleaned_up: true,
                    });
                }
                if kind == "spot_capacity" && attempt + 1 < n_zones {
                    write_stderr_line(&format!(
                        "cloud-fetch: Spot capacity unavailable in {zone} for shard {}; trying next zone",
                        spec.shard
                    ));
                    continue;
                }
                let cleaned = if matches!(kind, "spot_capacity" | "quota") {
                    true
                } else {
                    self.reconcile_delete_attempt_vm(spec.name, zone, "cloud-fetch-runner", spec.attempt_id)
                };
                return Err(CreateFailure {
                    message: format!("failed creating runner VM {} ({kind}): {last_err}", spec.name),
                    exit_code: 4,
                    cleaned_up: cleaned,
                });
            }

            let instance_id = match parse_instance_json(&res.stdout) {
                Ok(info) if !info.id.is_empty() => info.id,
                _ => {
                    let cleaned =
                        self.reconcile_delete_attempt_vm(spec.name, zone, "cloud-fetch-runner", spec.attempt_id);
                    return Err(CreateFailure {
                        message: format!("unparseable instances create response for {} in {zone}", spec.name),
                        exit_code: 4,
                        cleaned_up: cleaned,
                    });
                }
            };

            let ip = match self.wait_vm_ssh_ready_cancelable(&instance_id, zone, Duration::from_secs(180), cancel_check)
            {
                Ok(v) => v,
                Err((msg, code)) => {
                    let cleaned = self
                        .delete_vm_by_id_checked(&instance_id, zone, "cloud-fetch-runner", false)
                        .is_ok();
                    return Err(CreateFailure {
                        message: msg,
                        exit_code: code,
                        cleaned_up: cleaned,
                    });
                }
            };
            let host_key = match self.wait_out_of_band_host_key_cancelable(
                &instance_id,
                zone,
                None,
                Duration::from_secs(120),
                cancel_check,
            ) {
                Ok(k) => k,
                Err((msg, code)) => {
                    let cleaned = self
                        .delete_vm_by_id_checked(&instance_id, zone, "cloud-fetch-runner", false)
                        .is_ok();
                    return Err(CreateFailure {
                        message: msg,
                        exit_code: code,
                        cleaned_up: cleaned,
                    });
                }
            };
            return Ok(CreatedVm {
                name: spec.name.to_string(),
                zone: zone.clone(),
                region_alias: spec.region_alias.to_string(),
                id: instance_id,
                ip,
                host_key,
            });
        }
        Err(CreateFailure {
            message: format!(
                "failed creating runner VM {} in {}: {last_err}",
                spec.name, spec.region_alias
            ),
            exit_code: 4,
            cleaned_up: true,
        })
    }

    fn describe_vm(
        &self,
        target: &str,
        zone: &str,
        cancel_check: &dyn Fn() -> bool,
    ) -> Result<InstanceInfo, (String, i32)> {
        self.describe_instance_cancelable(target, zone, cancel_check)
    }

    fn list_managed_vms(&self) -> Result<Vec<InstanceInfo>, (String, i32)> {
        let filter = format!(
            "--filter=(labels.managed-by=cloud-fetch-runner OR labels.managed-by=cloud-fetch-bake) AND labels.cloud-fetch-controller={}",
            self.cfg.controller_id
        );
        let stdout = gcloud_checked(
            &self.cfg,
            &["compute", "instances", "list", &filter, "--format=json"],
            60,
            4,
        )?;
        let arr: Vec<Value> = serde_json::from_str(if stdout.trim().is_empty() { "[]" } else { &stdout })
            .map_err(|e| (format!("invalid instances list json: {e}"), 4))?;
        let mut out = Vec::with_capacity(arr.len());
        for row in &arr {
            out.push(parse_instance_value(row).map_err(|e| (e, 4))?);
        }
        Ok(out)
    }

    fn start_vm_for_recovery(
        &self,
        instance_id: &str,
        zone: &str,
        previous_host_key: &str,
    ) -> Result<(String, String), (String, i32)> {
        let zone_flag = format!("--zone={zone}");
        let info = self.describe_instance_cancelable(instance_id, zone, &|| false)?;
        if info.status == "MISSING" {
            return Err((format!("preempted VM {instance_id} no longer exists"), 4));
        }
        if info.id != instance_id {
            return Err((format!("VM ID mismatch during recovery: {}", info.id), 4));
        }
        if info.status == "STOPPING" {
            let deadline = Instant::now() + Duration::from_secs(90);
            while Instant::now() < deadline {
                if let Ok(cur) = self.describe_instance_cancelable(instance_id, zone, &|| false) {
                    if matches!(cur.status.as_str(), "TERMINATED" | "STOPPED") {
                        break;
                    }
                }
                thread::sleep(Duration::from_secs(3));
            }
        }
        let res = gcloud(&self.cfg, &["compute", "instances", "start", instance_id, &zone_flag], 120);
        if res.code != 0 {
            return Err((
                format!(
                    "failed restarting preempted VM {instance_id}: {}",
                    tail_str(&res.stderr, 300)
                ),
                4,
            ));
        }
        let ip = self.wait_vm_ssh_ready_cancelable(instance_id, zone, Duration::from_secs(150), &|| false)?;
        let fresh_key = self.wait_out_of_band_host_key_cancelable(
            instance_id,
            zone,
            Some(previous_host_key),
            Duration::from_secs(120),
            &|| false,
        )?;
        Ok((ip, fresh_key))
    }

    fn stop_vm_by_id_checked(
        &self,
        instance_id: &str,
        zone: &str,
        expected_managed_by: &str,
        wait: bool,
    ) -> Result<bool, (String, i32)> {
        let info = self.describe_instance_cancelable(instance_id, zone, &|| false)?;
        if info.status == "MISSING" {
            return Ok(false);
        }
        if matches!(info.status.as_str(), "TERMINATED" | "STOPPED") {
            return Ok(true);
        }
        if info.id != instance_id {
            return Err((
                format!("refusing stop: ID mismatch (got {}, expected {instance_id})", info.id),
                4,
            ));
        }
        if info.labels.get("managed-by").map(|s| s.as_str()) != Some(expected_managed_by) {
            return Err((
                format!(
                    "refusing to stop {instance_id} ({zone}): label managed-by={:?} != {expected_managed_by:?}",
                    info.labels.get("managed-by")
                ),
                4,
            ));
        }
        if info.labels.get("cloud-fetch-controller").map(|s| s.as_str()) != Some(self.cfg.controller_id.as_str()) {
            return Err((
                format!(
                    "refusing to stop {instance_id} ({zone}): label cloud-fetch-controller={:?} != {:?}",
                    info.labels.get("cloud-fetch-controller"),
                    self.cfg.controller_id
                ),
                4,
            ));
        }
        let zone_flag = format!("--zone={zone}");
        let mut args = vec!["compute", "instances", "stop", instance_id, &zone_flag];
        if !wait {
            args.push("--async");
        }
        if let Err(err) = gcloud_checked(&self.cfg, &args, 180, 4) {
            if let Ok(recheck) = self.describe_instance_cancelable(instance_id, zone, &|| false) {
                if recheck.status == "MISSING" {
                    return Ok(false);
                }
            }
            return Err(err);
        }
        Ok(true)
    }

    fn delete_vm_by_id_checked(
        &self,
        instance_id: &str,
        zone: &str,
        expected_managed_by: &str,
        require_stopped: bool,
    ) -> Result<bool, (String, i32)> {
        let info = self.describe_instance_cancelable(instance_id, zone, &|| false)?;
        if info.status == "MISSING" {
            return Ok(false);
        }
        if info.id != instance_id {
            return Err((
                format!("refusing delete: ID mismatch (got {}, expected {instance_id})", info.id),
                4,
            ));
        }
        if info.labels.get("managed-by").map(|s| s.as_str()) != Some(expected_managed_by) {
            return Err((
                format!(
                    "refusing to delete {instance_id} ({zone}): label managed-by={:?} != {expected_managed_by:?}",
                    info.labels.get("managed-by")
                ),
                4,
            ));
        }
        if info.labels.get("cloud-fetch-controller").map(|s| s.as_str()) != Some(self.cfg.controller_id.as_str()) {
            return Err((
                format!(
                    "refusing to delete {instance_id} ({zone}): label cloud-fetch-controller={:?} != {:?}",
                    info.labels.get("cloud-fetch-controller"),
                    self.cfg.controller_id
                ),
                4,
            ));
        }
        if require_stopped && !matches!(info.status.as_str(), "TERMINATED" | "STOPPED") {
            return Err((
                format!(
                    "refusing non-forced delete of {instance_id} ({zone}): current status is {}",
                    info.status
                ),
                4,
            ));
        }
        let zone_flag = format!("--zone={zone}");
        gcloud_checked(&self.cfg, &["compute", "instances", "delete", instance_id, &zone_flag], 180, 4)?;
        Ok(true)
    }
}
