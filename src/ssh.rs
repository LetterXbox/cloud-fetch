use crate::config::write_bytes_atomic;
use crate::locks::ssh_key_lock;
use crate::proc_unix::{configure_child_session, terminate_process_group};
use crate::vm_assets::load_vm_assets;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::{Duration as ChronoDuration, Utc};
use flate2::write::GzEncoder;
use flate2::Compression;
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

fn exit_status_code(status: ExitStatus) -> i32 {
    if let Some(c) = status.code() {
        c
    } else if let Some(sig) = status.signal() {
        128 + sig
    } else {
        1
    }
}

fn is_valid_key_comment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'@' | b':' | b'-'))
}

pub fn ssh_banner_ready(ip: &str, timeout: Duration) -> bool {
    let Ok(addr_ip) = ip.parse::<IpAddr>() else {
        return false;
    };
    let sock = SocketAddr::new(addr_ip, 22);
    let Ok(mut stream) = TcpStream::connect_timeout(&sock, timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let mut buf = [0u8; 64];
    match stream.read(&mut buf) {
        Ok(n) if n >= 4 => buf[..n].starts_with(b"SSH-"),
        _ => false,
    }
}

pub fn validate_ed25519_wire_key(key_type: &str, key_blob: &str) -> Option<String> {
    if key_type != "ssh-ed25519" {
        return None;
    }
    let raw = BASE64.decode(key_blob.as_bytes()).ok()?;
    if raw.len() != 51 {
        return None;
    }
    let type_len = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    if type_len != 11 || &raw[4..15] != b"ssh-ed25519" {
        return None;
    }
    let key_len = u32::from_be_bytes([raw[15], raw[16], raw[17], raw[18]]) as usize;
    if key_len != 32 {
        return None;
    }
    Some(format!("{key_type} {key_blob}"))
}

pub fn parse_guest_attribute_ed25519_key(json_text: &str) -> Option<String> {
    let val: Value = serde_json::from_str(json_text).ok()?;
    let items: Vec<&Value> = if let Some(arr) = val.as_array() {
        arr.iter().collect()
    } else if let Some(arr) = val
        .get("queryValue")
        .and_then(|q| q.get("items"))
        .and_then(|i| i.as_array())
    {
        arr.iter().collect()
    } else {
        return None;
    };
    for item in items {
        let key_name = item.get("key").and_then(|v| v.as_str()).unwrap_or("");
        if key_name != "ssh-ed25519" {
            continue;
        }
        let raw_val = item.get("value").and_then(|v| v.as_str()).unwrap_or("").trim();
        let mut parts = raw_val.split_whitespace();
        let (Some(kt), Some(kb)) = (parts.next(), parts.next()) else {
            continue;
        };
        if let Some(valid) = validate_ed25519_wire_key(kt, kb) {
            return Some(valid);
        }
    }
    None
}

pub fn parse_serial_ed25519_host_key(serial_text: &str) -> Option<String> {
    let mut in_block = false;
    let mut candidate: Option<String> = None;
    for raw_line in serial_text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(pos) = line.find("-----BEGIN SSH HOST KEY KEYS-----") {
            let tail = line[pos + "-----BEGIN SSH HOST KEY KEYS-----".len()..].trim();
            if tail.is_empty() {
                in_block = true;
                continue;
            }
        }
        if !in_block {
            continue;
        }
        if line.contains("-----END SSH HOST KEY KEYS-----") {
            in_block = false;
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for idx in 0..tokens.len().saturating_sub(1) {
            if tokens[idx] == "ssh-ed25519" {
                if let Some(valid) = validate_ed25519_wire_key(tokens[idx], tokens[idx + 1]) {
                    candidate = Some(valid);
                }
            }
        }
    }
    candidate
}

pub fn ensure_ssh_keypair(key_path: &Path, comment: &str) -> Result<String, String> {
    let _lock = ssh_key_lock(key_path)?;
    let pub_path = PathBuf::from(format!("{}.pub", key_path.display()));
    if let Some(parent) = key_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    if !key_path.exists() {
        let tmp_dir = tempfile::Builder::new()
            .prefix("cloud-fetch-keygen-")
            .tempdir_in(key_path.parent().unwrap_or_else(|| Path::new("/tmp")))
            .map_err(|e| format!("failed creating keygen temp dir: {e}"))?;
        let tmp_priv = tmp_dir.path().join("key");
        let tmp_pub = tmp_dir.path().join("key.pub");
        let status = Command::new("ssh-keygen")
            .args([
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                comment,
                "-f",
                &tmp_priv.to_string_lossy(),
            ])
            .status()
            .map_err(|e| format!("failed running ssh-keygen: {e}"))?;
        if !status.success() {
            return Err("ssh-keygen failed".to_string());
        }
        let priv_bytes = fs::read(&tmp_priv).map_err(|e| format!("failed reading generated key: {e}"))?;
        let pub_bytes = fs::read(&tmp_pub).map_err(|e| format!("failed reading generated pubkey: {e}"))?;
        write_bytes_atomic(key_path, &priv_bytes, 0o600)?;
        write_bytes_atomic(&pub_path, &pub_bytes, 0o644)?;
    } else if !pub_path.exists() {
        let out = Command::new("ssh-keygen")
            .args(["-y", "-f", &key_path.to_string_lossy()])
            .output()
            .map_err(|e| format!("failed deriving public key: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "ssh-keygen -y failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let mut pub_line = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if pub_line.split_whitespace().count() == 2 {
            pub_line.push(' ');
            pub_line.push_str(comment);
        }
        pub_line.push('\n');
        write_bytes_atomic(&pub_path, pub_line.as_bytes(), 0o644)?;
    }
    let _ = fs::set_permissions(key_path, fs::Permissions::from_mode(0o600));
    let raw_pub = fs::read_to_string(&pub_path)
        .map_err(|e| format!("failed reading {}: {e}", pub_path.display()))?;
    let trimmed = raw_pub.trim();
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() < 2 || parts.len() > 3 {
        return Err(format!("invalid ssh public key in {}", pub_path.display()));
    }
    let valid = validate_ed25519_wire_key(parts[0], parts[1])
        .ok_or_else(|| format!("public key {} is not a valid ssh-ed25519 key", pub_path.display()))?;
    let key_comment = if parts.len() == 3 && is_valid_key_comment(parts[2]) {
        parts[2]
    } else {
        comment
    };
    Ok(format!("{valid} {key_comment}"))
}

pub fn format_expiring_gce_ssh_key(admin_user: &str, pub_line: &str, ttl_minutes: i64) -> Result<(String, String), String> {
    let parts: Vec<&str> = pub_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err("invalid public key line".to_string());
    }
    let valid = validate_ed25519_wire_key(parts[0], parts[1])
        .ok_or_else(|| "admin ephemeral key is not valid ssh-ed25519".to_string())?;
    let expire = (Utc::now() + ChronoDuration::minutes(ttl_minutes)).format("%Y-%m-%dT%H:%M:%S+0000");
    let meta = json!({
        "userName": admin_user,
        "expireOn": expire.to_string(),
    })
    .to_string();
    Ok((format!("{admin_user}:{valid} google-ssh {meta}"), parts[1].to_string()))
}

pub fn write_ephemeral_known_hosts(dir: &Path, host_alias: &str, key_entry: &str) -> Result<PathBuf, String> {
    let parts: Vec<&str> = key_entry.split_whitespace().collect();
    if parts.len() != 2 || validate_ed25519_wire_key(parts[0], parts[1]).is_none() {
        return Err(format!("refusing invalid host key entry: {key_entry:?}"));
    }
    let path = dir.join(format!("known_hosts_{host_alias}"));
    let content = format!("{host_alias} {key_entry}\n");
    write_bytes_atomic(&path, content.as_bytes(), 0o600)?;
    Ok(path)
}

pub fn build_ssh_base_args(
    known_hosts: &Path,
    host_alias: &str,
    ip: &str,
    user: &str,
    key_path: &Path,
) -> Result<Vec<String>, (String, i32)> {
    Ok(vec![
        "-o".into(),
        "BatchMode=yes".into(),
        "-o".into(),
        "ConnectTimeout=20".into(),
        "-o".into(),
        "ControlMaster=no".into(),
        "-o".into(),
        "ControlPath=none".into(),
        "-o".into(),
        "ServerAliveInterval=30".into(),
        "-o".into(),
        "ServerAliveCountMax=3".into(),
        "-o".into(),
        "StrictHostKeyChecking=yes".into(),
        "-o".into(),
        format!("UserKnownHostsFile={}", known_hosts.display()),
        "-o".into(),
        format!("HostKeyAlias={host_alias}"),
        "-o".into(),
        "IdentitiesOnly=yes".into(),
        "-i".into(),
        key_path.to_string_lossy().into_owned(),
        format!("{user}@{ip}"),
    ])
}

pub fn shell_single_quote(s: &str) -> Result<String, String> {
    if s.contains('\0') || s.contains('\n') || s.contains('\r') {
        return Err("control character in shell-quoted argument".to_string());
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\"'\"'");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    Ok(out)
}

pub fn build_rsync_ssh_command(known_hosts: &Path, host_alias: &str, key_path: &Path) -> Result<String, String> {
    let kh = known_hosts.to_string_lossy();
    let kp = key_path.to_string_lossy();
    let args = [
        "ssh".to_string(),
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "ConnectTimeout=20".to_string(),
        "-o".to_string(),
        "ControlMaster=no".to_string(),
        "-o".to_string(),
        "ControlPath=none".to_string(),
        "-o".to_string(),
        "ServerAliveInterval=30".to_string(),
        "-o".to_string(),
        "ServerAliveCountMax=3".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=yes".to_string(),
        "-o".to_string(),
        format!("UserKnownHostsFile={kh}"),
        "-o".to_string(),
        format!("HostKeyAlias={host_alias}"),
        "-o".to_string(),
        "IdentitiesOnly=yes".to_string(),
        "-i".to_string(),
        kp.into_owned(),
    ];
    let mut quoted = Vec::with_capacity(args.len());
    for a in &args {
        quoted.push(shell_single_quote(a)?);
    }
    Ok(quoted.join(" "))
}

pub fn build_bake_tarball(runner_pub_text: &str) -> Result<Vec<u8>, String> {
    let assets = load_vm_assets()?;
    let encoder = GzEncoder::new(Vec::new(), Compression::default());
    let mut tar = tar::Builder::new(encoder);
    for asset in assets {
        let mut header = tar::Header::new_gnu();
        header.set_size(asset.bytes.len() as u64);
        header.set_mode(asset.mode);
        header.set_cksum();
        tar.append_data(&mut header, asset.name, asset.bytes.as_slice())
            .map_err(|e| format!("failed adding {} to tarball: {e}", asset.name))?;
    }
    let pub_bytes = format!("{}\n", runner_pub_text.trim()).into_bytes();
    let mut header = tar::Header::new_gnu();
    header.set_size(pub_bytes.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    tar.append_data(&mut header, "runner.pub", pub_bytes.as_slice())
        .map_err(|e| format!("failed adding runner.pub to tarball: {e}"))?;
    let encoder = tar.into_inner().map_err(|e| format!("failed finalizing tar: {e}"))?;
    encoder.finish().map_err(|e| format!("failed finishing gzip: {e}"))
}

pub fn run_subprocess_bytes_with_deadline_cancelable<F>(
    program: &str,
    args: &[String],
    stdin_bytes: Option<&[u8]>,
    deadline: Instant,
    cancel_check: &F,
) -> Result<(i32, Vec<u8>, String), String>
where
    F: Fn() -> bool,
{
    if cancel_check() {
        return Ok((-libc::SIGTERM, Vec::new(), "interrupted by signal".to_string()));
    }
    if Instant::now() >= deadline {
        return Ok((124, Vec::new(), "timed out before spawn".to_string()));
    }
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_child_session(&mut cmd);
    let mut child = cmd.spawn().map_err(|e| format!("failed spawning {program}: {e}"))?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let (out_tx, out_rx) = mpsc::channel();
    let (err_tx, err_rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe.take() {
            let _ = r.read_to_end(&mut buf);
        }
        let _ = out_tx.send(buf);
    });
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe.take() {
            let _ = r.read_to_end(&mut buf);
        }
        let _ = err_tx.send(buf);
    });
    if let (Some(payload), Some(mut stdin_pipe)) = (stdin_bytes, child.stdin.take()) {
        let owned = payload.to_vec();
        thread::spawn(move || {
            let _ = stdin_pipe.write_all(&owned);
        });
    }

    let mut timed_out = false;
    let mut cancelled = false;
    let code = loop {
        if cancel_check() {
            cancelled = true;
            break -libc::SIGTERM;
        }
        if let Ok(Some(status)) = child.try_wait() {
            break exit_status_code(status);
        }
        if Instant::now() >= deadline {
            timed_out = true;
            break 124;
        }
        thread::sleep(Duration::from_millis(50));
    };
    terminate_process_group(&mut child, Duration::from_secs(2), Duration::from_secs(1));
    let out = out_rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
    let err = err_rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
    if timed_out {
        return Ok((124, Vec::new(), format!("{program} timed out")));
    }
    if cancelled {
        return Ok((code, Vec::new(), "interrupted by signal".to_string()));
    }
    Ok((code, out, String::from_utf8_lossy(&err).into_owned()))
}

pub fn run_subprocess_bytes_with_timeout_cancelable<F>(
    program: &str,
    args: &[String],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    cancel_check: &F,
) -> Result<(i32, Vec<u8>, String), String>
where
    F: Fn() -> bool,
{
    run_subprocess_bytes_with_deadline_cancelable(program, args, stdin_bytes, Instant::now() + timeout, cancel_check)
}

pub fn run_subprocess_with_deadline_cancelable<F>(
    program: &str,
    args: &[String],
    stdin_bytes: Option<&[u8]>,
    deadline: Instant,
    cancel_check: &F,
) -> Result<(i32, String, String), String>
where
    F: Fn() -> bool,
{
    let (code, out, err) =
        run_subprocess_bytes_with_deadline_cancelable(program, args, stdin_bytes, deadline, cancel_check)?;
    Ok((code, String::from_utf8_lossy(&out).into_owned(), err))
}

pub fn run_subprocess_with_timeout_cancelable<F>(
    program: &str,
    args: &[String],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    cancel_check: &F,
) -> Result<(i32, String, String), String>
where
    F: Fn() -> bool,
{
    run_subprocess_with_deadline_cancelable(program, args, stdin_bytes, Instant::now() + timeout, cancel_check)
}

pub fn run_subprocess_with_timeout(
    program: &str,
    args: &[String],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
) -> Result<(i32, String, String), String> {
    run_subprocess_with_timeout_cancelable(program, args, stdin_bytes, timeout, &|| false)
}

pub fn run_subprocess_stdout_to_file(
    program: &str,
    args: &[String],
    stdin_bytes: &[u8],
    dest_file: &Path,
    max_bytes: u64,
    timeout: Duration,
) -> Result<(i32, u64, String), String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_child_session(&mut cmd);
    let mut child = cmd.spawn().map_err(|e| format!("failed spawning {program}: {e}"))?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let dest_owned = dest_file.to_path_buf();
    let exceeded = Arc::new(AtomicBool::new(false));
    let exceeded_w = Arc::clone(&exceeded);

    let (out_tx, out_rx) = mpsc::channel();
    let (err_tx, err_rx) = mpsc::channel();

    thread::spawn(move || {
        let res = (|| -> Result<u64, String> {
            let mut out_f = File::create(&dest_owned)
                .map_err(|e| format!("failed creating {}: {e}", dest_owned.display()))?;
            let mut total: u64 = 0;
            if let Some(mut r) = stdout_pipe.take() {
                let mut buf = [0u8; 65536];
                loop {
                    let n = r.read(&mut buf).map_err(|e| format!("read stdout error: {e}"))?;
                    if n == 0 {
                        break;
                    }
                    total = total.saturating_add(n as u64);
                    if total > max_bytes {
                        exceeded_w.store(true, Ordering::Release);
                        return Err(format!("pull archive exceeded max size ({max_bytes} bytes)"));
                    }
                    out_f
                        .write_all(&buf[..n])
                        .map_err(|e| format!("write archive error: {e}"))?;
                }
            }
            out_f.sync_all().map_err(|e| format!("sync archive error: {e}"))?;
            Ok(total)
        })();
        let _ = out_tx.send(res);
    });

    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe.take() {
            let _ = r.read_to_end(&mut buf);
        }
        let _ = err_tx.send(buf);
    });

    let owned_in = stdin_bytes.to_vec();
    if let Some(mut stdin_pipe) = child.stdin.take() {
        thread::spawn(move || {
            let _ = stdin_pipe.write_all(&owned_in);
        });
    }

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let code = loop {
        if exceeded.load(Ordering::Acquire) {
            break 1;
        }
        if let Ok(Some(status)) = child.try_wait() {
            break exit_status_code(status);
        }
        if Instant::now() >= deadline {
            timed_out = true;
            break 124;
        }
        thread::sleep(Duration::from_millis(50));
    };
    terminate_process_group(&mut child, Duration::from_secs(2), Duration::from_secs(1));
    let out_res = out_rx
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_else(|_| Err("stdout writer timed out".to_string()));
    let err = err_rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
    if timed_out {
        return Err(format!("{program} pull timed out"));
    }
    let written = out_res?;
    Ok((code, written, String::from_utf8_lossy(&err).into_owned()))
}

pub struct StreamOutcome {
    pub exit_code: i32,
    pub timed_out: bool,
    pub cancelled: bool,
}

fn stream_reader_to_target(
    reader: impl Read,
    prefix: Option<String>,
    to_stderr: bool,
) -> Result<(), String> {
    let mut buf_reader = BufReader::new(reader);
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = buf_reader.read_until(b'\n', &mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        if to_stderr {
            let mut lock = io::stderr().lock();
            if let Some(p) = &prefix {
                let _ = lock.write_all(p.as_bytes());
            }
            let _ = lock.write_all(&line);
            let _ = lock.flush();
        } else {
            let mut lock = io::stdout().lock();
            if let Some(p) = &prefix {
                let _ = lock.write_all(p.as_bytes());
            }
            let _ = lock.write_all(&line);
            let _ = lock.flush();
        }
    }
    Ok(())
}

pub fn run_ssh_exec_streaming<F>(
    ssh_base_args: &[String],
    spec_bytes: &[u8],
    prefix: Option<String>,
    route_stdout_to_stderr: bool,
    timeout: Option<Duration>,
    cancel_check: &F,
) -> Result<StreamOutcome, String>
where
    F: Fn() -> bool,
{
    let mut args = ssh_base_args.to_vec();
    args.push("/usr/local/bin/cloud-fetch-exec".to_string());

    let mut cmd = Command::new("ssh");
    cmd.args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_child_session(&mut cmd);
    let mut child = cmd.spawn().map_err(|e| format!("failed spawning ssh: {e}"))?;

    let out_pipe = child.stdout.take();
    let err_pipe = child.stderr.take();
    let p_out = prefix.clone();
    let p_err = prefix;

    let out_handle = thread::spawn(move || {
        if let Some(r) = out_pipe {
            let _ = stream_reader_to_target(r, p_out, route_stdout_to_stderr);
        }
    });
    let err_handle = thread::spawn(move || {
        if let Some(r) = err_pipe {
            let _ = stream_reader_to_target(r, p_err, true);
        }
    });

    let owned_spec = spec_bytes.to_vec();
    if let Some(mut stdin_pipe) = child.stdin.take() {
        thread::spawn(move || {
            let _ = stdin_pipe.write_all(&owned_spec);
        });
    }

    let deadline = timeout.map(|t| Instant::now() + t + Duration::from_secs(30));
    let mut timed_out = false;
    let mut cancelled = false;
    let code = loop {
        if cancel_check() {
            cancelled = true;
            break 130;
        }
        if let Ok(Some(status)) = child.try_wait() {
            break exit_status_code(status);
        }
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                timed_out = true;
                break 124;
            }
        }
        thread::sleep(Duration::from_millis(50));
    };

    if cancelled || timed_out {
        terminate_process_group(&mut child, Duration::from_secs(3), Duration::from_secs(2));
    } else {
        let _ = child.wait();
    }
    let _ = out_handle.join();
    let _ = err_handle.join();

    Ok(StreamOutcome {
        exit_code: if code == 124 { 124 } else { code },
        timed_out: timed_out || code == 124,
        cancelled,
    })
}
