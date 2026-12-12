use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use cloud_fetch::budget::{
    enforce_budget_gate, has_usable_budget_observation_for_config, is_hard_budget_reached, is_over_budget,
    BudgetSnapshot,
};
use cloud_fetch::commands::{cmd_init, subcommand_usage};
use cloud_fetch::config::{
    default_regions, load_config, parse_config_with_migration, resolve_region, scoped_budget_state_path,
    BudgetConfig, BudgetMode, Config, CURRENT_SCHEMA_VERSION,
};
use cloud_fetch::gcp::{classify_gcp_error, instance_stopped_age_secs, parse_instance_json};
use cloud_fetch::locks::{
    acquire_instance_lease, clear_instance_retention, probe_instance_lease, probe_instance_retention,
    record_instance_retention,
};
use cloud_fetch::provider::build_provider;
use cloud_fetch::runner::{
    build_rsync_upload_args, check_source_merged, cleanup_run_checkpoints, escape_rsync_literal,
    expand_placeholders, extract_and_validate_pull_tar_file, parse_env_file_contents, parse_run_args,
    pattern_matches_rel_path, publish_under_root_fd, validate_env_key, validate_exact_rel_path,
    validate_pull_pattern, OwnershipTracker, WorkerSummary,
};
use cloud_fetch::ssh::{
    build_bake_tarball, build_rsync_ssh_command, ensure_ssh_keypair, format_expiring_gce_ssh_key,
    parse_guest_attribute_ed25519_key, parse_serial_ed25519_host_key, shell_single_quote,
    validate_ed25519_wire_key, write_ephemeral_known_hosts,
};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use tar::Archive;

fn make_ed25519_blob(seed: u8) -> String {
    let mut raw = Vec::with_capacity(51);
    raw.extend_from_slice(&11u32.to_be_bytes());
    raw.extend_from_slice(b"ssh-ed25519");
    raw.extend_from_slice(&32u32.to_be_bytes());
    raw.extend_from_slice(&[seed; 32]);
    BASE64.encode(raw)
}

#[test]
fn test_v2_to_v3_config_migration_preserves_command_budget_overlay() {
    let v2 = r#"{
      "schemaVersion": 2,
      "project": "custom-proj-123",
      "budgetCommand": "/usr/local/bin/custom-budget",
      "budgetConfig": "/etc/custom-budget/config.json",
      "budgetState": "/var/lib/custom-budget/budget.json",
      "defaultRegion": "hk",
      "sshUser": "runner",
      "machineType": "e2-medium",
      "diskSizeGb": 25,
      "imageName": "cloud-fetch-runner-20261127-abc123",
      "imageStorageLocation": "asia"
    }"#;
    let (cfg, migrated) = parse_config_with_migration(v2).unwrap();
    assert!(migrated);
    assert_eq!(cfg.schema_version, CURRENT_SCHEMA_VERSION);
    assert_eq!(cfg.project, "custom-proj-123");
    assert_eq!(cfg.default_region, "hk");
    assert_eq!(cfg.budget.mode, BudgetMode::Command);
    assert_eq!(cfg.budget.command, "/usr/local/bin/custom-budget");
    assert_eq!(cfg.budget.config_path, "/etc/custom-budget/config.json");
    assert_eq!(cfg.budget.state_path, "/var/lib/custom-budget/budget.json");

    let serialized = serde_json::to_string(&cfg).unwrap();
    let (cfg2, migrated2) = parse_config_with_migration(&serialized).unwrap();
    assert!(!migrated2);
    assert_eq!(cfg2.budget.mode, BudgetMode::Command);
}

#[test]
fn test_default_config_has_no_personal_defaults_and_requires_project() {
    let cfg = Config::default();
    assert!(cfg.project.is_empty());
    assert_eq!(cfg.provider, "gcp");
    assert_eq!(cfg.default_region, "us");
    assert_eq!(cfg.budget.mode, BudgetMode::None);
    assert!(!cfg.require_merged);
    assert!(build_provider(&cfg).is_err());

    let (alias, rc) = resolve_region(&cfg, None).unwrap();
    assert_eq!(alias, "us");
    assert_eq!(rc.region, "us-east4");
    assert_eq!(rc.zones.len(), 3);

    let (alias2, rc2) = resolve_region(&cfg, Some("asia-east2-b")).unwrap();
    assert_eq!(alias2, "hk");
    assert_eq!(rc2.region, "asia-east2");

    assert!(resolve_region(&cfg, Some("mars")).is_err());
    assert!(default_regions().contains_key("usw"));
}

#[test]
fn test_cmd_init_creates_config_and_ssh_key() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("config.json");
    let state_path = tmp.path().join("state");
    let prev_cfg = std::env::var_os("CLOUD_FETCH_CONFIG");
    let prev_state = std::env::var_os("CLOUD_FETCH_STATE");
    let prev_home = std::env::var_os("HOME");
    std::env::set_var("CLOUD_FETCH_CONFIG", &cfg_path);
    std::env::set_var("CLOUD_FETCH_STATE", &state_path);
    std::env::set_var("HOME", tmp.path());

    let rc = cmd_init(&[
        "--project".into(),
        "demo-project-123".into(),
        "--region".into(),
        "eu".into(),
        "--budget-mode".into(),
        "gcp-pubsub".into(),
        "--budget-subscription".into(),
        "my-budget-sub".into(),
        "--max-workers".into(),
        "12".into(),
        "--json".into(),
    ])
    .unwrap();
    assert_eq!(rc, 0);
    assert!(cfg_path.is_file());
    let raw = fs::read_to_string(&cfg_path).unwrap();
    let (cfg, migrated) = parse_config_with_migration(&raw).unwrap();
    assert!(!migrated);
    assert_eq!(cfg.project, "demo-project-123");
    assert_eq!(cfg.default_region, "eu");
    assert_eq!(cfg.image_storage_location, "eu");
    assert_eq!(cfg.max_workers, 12);
    assert_eq!(cfg.budget.mode, BudgetMode::GcpPubsub);
    assert_eq!(cfg.budget.subscription, "my-budget-sub");
    assert!(Path::new(&cfg.ssh_key).is_file());

    let dup_err = cmd_init(&["--project".into(), "demo-project-123".into()]);
    assert!(dup_err.is_err());

    if let Some(v) = prev_cfg {
        std::env::set_var("CLOUD_FETCH_CONFIG", v);
    } else {
        std::env::remove_var("CLOUD_FETCH_CONFIG");
    }
    if let Some(v) = prev_state {
        std::env::set_var("CLOUD_FETCH_STATE", v);
    } else {
        std::env::remove_var("CLOUD_FETCH_STATE");
    }
    if let Some(v) = prev_home {
        std::env::set_var("HOME", v);
    }
}

#[test]
fn test_subcommand_help_available_for_every_command() {
    for sub in ["init", "run", "bake-image", "status", "quota", "budget", "cleanup", "enforce"] {
        assert!(subcommand_usage(sub).is_some(), "missing help text for {sub}");
    }
}

#[test]
fn test_parse_run_args_defaults_and_sharding() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = Config::default();
    let args: Vec<String> = vec![
        "--source".into(),
        tmp.path().to_string_lossy().into_owned(),
        "--region".into(),
        "hk".into(),
        "--workers".into(),
        "4".into(),
        "--pull".into(),
        "out_part{shard}of{shards}.csv".into(),
        "--".into(),
        "./scan".into(),
        "-part".into(),
        "{shard}/{shards}".into(),
    ];
    let opts = parse_run_args(&cfg, &args).unwrap();
    assert!(!opts.require_merged);
    assert_eq!(opts.workers.len(), 4);
    assert_eq!(opts.workers[0].region_alias, "hk");
    assert_eq!(opts.workers[0].shard, 1);
    assert_eq!(opts.workers[0].zone_offset, 0);
    assert_eq!(opts.workers[3].shard, 4);
    assert_eq!(opts.workers[3].zone_offset, 3);
    assert_eq!(
        expand_placeholders("out_part{shard}of{shards}_{shard0}_{region}.csv", &opts.workers[2]),
        "out_part3of4_2_hk.csv"
    );

    let opts_req = parse_run_args(
        &cfg,
        &[
            "--source".into(),
            tmp.path().to_string_lossy().into_owned(),
            "--require-merged".into(),
            "--".into(),
            "true".into(),
        ],
    )
    .unwrap();
    assert!(opts_req.require_merged);
}

#[test]
fn test_cleanup_run_checkpoints_removes_superseded_and_preserves_unpulled() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&dest).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let victim = outside.join("keep.csv");
    fs::write(&victim, "precious\n").unwrap();

    let ckpt_dir = dest.join(".cloud-fetch-checkpoints/abc123/shard-1");
    fs::create_dir_all(&ckpt_dir).unwrap();
    fs::write(ckpt_dir.join("pulled.csv"), "a,b\n").unwrap();
    fs::write(ckpt_dir.join("result.csv"), "x,y\n").unwrap();
    std::os::unix::fs::symlink(&outside, ckpt_dir.join("escape")).unwrap();

    let summary = WorkerSummary {
        shard: 1,
        shards: 1,
        region: "us".to_string(),
        zone: "us-east4-a".to_string(),
        vm_name: "vm-1".to_string(),
        instance_id: None,
        ip: None,
        exit_code: 0,
        timed_out: false,
        cancelled: false,
        preempted: false,
        pulled_files: vec![
            "pulled.csv".to_string(),
            "shard-1/result.csv".to_string(),
            "escape/keep.csv".to_string(),
        ],
        last_checkpoint: Some(ckpt_dir.to_string_lossy().into_owned()),
        checkpoint_errors: Vec::new(),
        cleaned_up: true,
        retained_for_recovery: false,
        error: None,
    };

    cleanup_run_checkpoints(&dest, "abc123", &[summary], false);
    assert!(!ckpt_dir.join("pulled.csv").exists());
    assert!(
        ckpt_dir.join("result.csv").is_file(),
        "direct pull of shard-1/result.csv must not delete result.csv checkpoint"
    );
    assert!(
        victim.is_file(),
        "symlink inside checkpoint dir must not unlink outside file"
    );

    fs::remove_file(ckpt_dir.join("result.csv")).unwrap();
    fs::remove_file(ckpt_dir.join("escape")).unwrap();
    cleanup_run_checkpoints(&dest, "abc123", &[], false);
    assert!(!dest.join(".cloud-fetch-checkpoints/abc123").exists());
    assert!(!dest.join(".cloud-fetch-checkpoints").exists());
}

#[test]
fn test_explicit_secrets_with_brackets_excluded_even_with_user_include() {
    let src = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    let env_file = src.path().join("env[1].env");
    let custom_secret = src.path().join("creds[0].txt");
    let rbracket_secret = src.path().join("creds].txt");
    let star_secret = src.path().join("tok*.txt");
    let keep_file = src.path().join("script.py");
    fs::write(&env_file, "API_TOKEN=sentinel-env-value\n").unwrap();
    fs::write(&custom_secret, "sentinel-secret-body").unwrap();
    fs::write(&rbracket_secret, "sentinel-rbracket-body").unwrap();
    fs::write(&star_secret, "sentinel-star-body").unwrap();
    fs::write(&keep_file, "print('ok')\n").unwrap();

    assert_eq!(escape_rsync_literal("creds[0].txt"), r"creds\[0\].txt");
    assert_eq!(escape_rsync_literal("creds].txt"), "creds].txt");
    assert_eq!(escape_rsync_literal("tok*.txt"), r"tok\*.txt");

    let cfg = Config::default();
    let args: Vec<String> = vec![
        "--source".into(),
        src.path().to_string_lossy().into_owned(),
        "--secret-file".into(),
        format!("{}:mounted/app_creds.json", custom_secret.display()),
        "--secret-file".into(),
        format!("{}:mounted/rb.json", rbracket_secret.display()),
        "--secret-file".into(),
        format!("{}:mounted/st.json", star_secret.display()),
        "--env-file".into(),
        env_file.to_string_lossy().into_owned(),
        "--include".into(),
        "*".into(),
        "--".into(),
        "python3".into(),
        "script.py".into(),
    ];
    let opts = parse_run_args(&cfg, &args).unwrap();
    let mut rsync_args = build_rsync_upload_args(&opts, "ssh", "runner", "1.2.3.4");
    rsync_args.retain(|a| a != "-e" && a != "ssh");
    rsync_args.pop();
    let mut dst_str = dst.path().to_string_lossy().into_owned();
    dst_str.push('/');
    rsync_args.push(dst_str);

    let status = Command::new("rsync").args(&rsync_args).status().unwrap();
    assert!(status.success());
    assert!(dst.path().join("script.py").is_file());
    assert!(!dst.path().join("env[1].env").exists(), "bracket env file leaked to disk rsync!");
    assert!(!dst.path().join("creds[0].txt").exists(), "bracket secret leaked to disk rsync!");
    assert!(!dst.path().join("creds].txt").exists(), "right-bracket secret leaked to disk rsync!");
    assert!(!dst.path().join("tok*.txt").exists(), "wildcard secret leaked to disk rsync!");
}

#[test]
fn test_path_ownership_globs_and_symlink_safe_publish() {
    assert_eq!(validate_exact_rel_path("runs/r1/out.csv").unwrap(), "runs/r1/out.csv");
    assert_eq!(validate_exact_rel_path("trailing ").unwrap(), "trailing ");
    assert!(validate_exact_rel_path("../etc/passwd").is_err());
    assert!(validate_exact_rel_path("/etc/passwd").is_err());
    assert!(validate_exact_rel_path("a\0b").is_err());

    assert!(validate_pull_pattern("out_part*.csv").is_ok());
    assert!(validate_pull_pattern("file[0-9].csv").is_err());
    assert!(validate_pull_pattern("../secret").is_err());
    assert!(validate_pull_pattern("/tmp/x").is_err());

    assert!(pattern_matches_rel_path("out_part1of4.csv", &["out_part*.csv".into()]));
    assert!(pattern_matches_rel_path("runs/r1/a.xlsx", &["runs/r1".into()]));
    assert!(!pattern_matches_rel_path("other.csv", &["out_part*.csv".into()]));
    assert!(!pattern_matches_rel_path("nested/a.csv", &["*.csv".into()]));
    assert!(pattern_matches_rel_path("runs/sub/a.csv", &["runs/**/sub/*.csv".into()]));
    assert!(pattern_matches_rel_path("runs/x/y/sub/a.csv", &["runs/**/sub/*.csv".into()]));
    assert!(!pattern_matches_rel_path("runs/x/sub/deep/a.csv", &["runs/**/sub/*.csv".into()]));

    let mut tracker = OwnershipTracker::default();
    assert!(tracker.try_claim("a/file.csv"));
    assert!(!tracker.try_claim("a/file.csv"));
    assert!(!tracker.try_claim("a"));
    assert!(tracker.try_claim("b"));
    assert!(!tracker.try_claim("b/nested.csv"));

    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let outside = tmp.path().join("outside");
    let src_file = tmp.path().join("staged.txt");
    fs::create_dir_all(&dest).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(&src_file, "hello").unwrap();
    std::os::unix::fs::symlink(&outside, dest.join("escape_dir")).unwrap();

    assert!(publish_under_root_fd(&dest, "ok/out.txt", &src_file).is_ok());
    assert_eq!(fs::read_to_string(dest.join("ok/out.txt")).unwrap(), "hello");
    assert!(
        publish_under_root_fd(&dest, "escape_dir/pwn.txt", &src_file).is_err(),
        "must reject symlinked ancestor dir under --dest"
    );
    assert!(!outside.join("pwn.txt").exists());

    assert!(validate_env_key("API_KEY").is_ok());
    assert!(validate_env_key("LD_PRELOAD").is_err());
    assert!(validate_env_key("DYLD_INSERT_LIBRARIES").is_err());
    assert!(parse_env_file_contents("LD_PRELOAD=/tmp/x.so\n").is_err());
}

#[test]
fn test_pull_tar_script_and_local_extraction_enforcement() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let script = manifest_dir.join("vm/cloud-fetch-pull-tar");
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("work");
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::create_dir_all(root.join("runs/sub")).unwrap();
    fs::create_dir_all(root.join("runs/x/y/sub")).unwrap();
    fs::create_dir_all(root.join("runs/x/sub/deep")).unwrap();
    fs::create_dir_all(root.join("ignored_dir")).unwrap();
    fs::write(root.join("*daily.csv"), "k,v\n1,2\n").unwrap();
    fs::write(root.join("out_part1of2.csv"), "a,b\n1,2\n").unwrap();
    fs::write(root.join("sub/report.xlsx"), "bin").unwrap();
    fs::write(root.join("runs/sub/zero.csv"), "z").unwrap();
    fs::write(root.join("runs/x/y/sub/deep_match.csv"), "m").unwrap();
    fs::write(root.join("runs/x/sub/deep/too_deep.csv"), "n").unwrap();
    fs::write(root.join("ignored_dir/not_top.csv"), "no").unwrap();
    fs::write(root.join("secret_copy.csv"), "do-not-pull").unwrap();
    let outside = tmp.path().join("outside.txt");
    fs::write(&outside, "topsecret").unwrap();
    std::os::unix::fs::symlink(&outside, root.join("leak.csv")).unwrap();

    let patterns = vec!["*.csv".to_string(), "sub".to_string(), "runs/**/sub/*.csv".to_string()];
    let canon_root = fs::canonicalize(&root).unwrap();
    let spec = serde_json::json!({
        "root": canon_root.to_string_lossy(),
        "patterns": patterns,
        "excludeRelPaths": ["secret_copy.csv"],
    })
    .to_string();

    let mut child = Command::new("python3")
        .arg("-I")
        .arg(&script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(spec.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));

    let archive_path = tmp.path().join("pull.tar.gz");
    fs::write(&archive_path, &out.stdout).unwrap();
    let stage = tmp.path().join("stage");
    fs::create_dir_all(&stage).unwrap();
    let mut excl = HashSet::new();
    excl.insert("secret_copy.csv".to_string());
    let pulled = extract_and_validate_pull_tar_file(&archive_path, &stage, &patterns, &excl).unwrap();
    assert_eq!(
        pulled,
        vec![
            "*daily.csv",
            "out_part1of2.csv",
            "runs/sub/zero.csv",
            "runs/x/y/sub/deep_match.csv",
            "sub/report.xlsx",
        ]
    );

    let enc = GzEncoder::new(Vec::new(), Compression::default());
    let mut builder = tar::Builder::new(enc);
    let data = b"sneaky";
    let mut hdr = tar::Header::new_gnu();
    hdr.set_size(data.len() as u64);
    hdr.set_mode(0o644);
    hdr.set_cksum();
    builder.append_data(&mut hdr, "unauthorized.txt", &data[..]).unwrap();
    let bad_gz = builder.into_inner().unwrap().finish().unwrap();
    let bad_path = tmp.path().join("bad.tar.gz");
    fs::write(&bad_path, &bad_gz).unwrap();
    let stage2 = tmp.path().join("stage2");
    fs::create_dir_all(&stage2).unwrap();
    assert!(extract_and_validate_pull_tar_file(&bad_path, &stage2, &["*.csv".into()], &excl).is_err());
}

#[test]
fn test_host_key_parsing_and_known_hosts() {
    let blob1 = make_ed25519_blob(0x11);
    let blob2 = make_ed25519_blob(0x22);
    assert_eq!(
        validate_ed25519_wire_key("ssh-ed25519", &blob1).as_deref(),
        Some(format!("ssh-ed25519 {blob1}").as_str())
    );
    assert!(validate_ed25519_wire_key("ssh-rsa", &blob1).is_none());

    let ga = format!(
        r#"{{"queryValue":{{"items":[{{"namespace":"hostkeys","key":"ssh-ed25519","value":"ssh-ed25519 {blob1}"}}]}}}}"#
    );
    assert_eq!(
        parse_guest_attribute_ed25519_key(&ga).as_deref(),
        Some(format!("ssh-ed25519 {blob1}").as_str())
    );
    let ga_bare = format!(r#"{{"items":[{{"namespace":"hostkeys","key":"ssh-ed25519","value":"{blob2}"}}]}}"#);
    assert_eq!(
        parse_guest_attribute_ed25519_key(&ga_bare).as_deref(),
        Some(format!("ssh-ed25519 {blob2}").as_str())
    );

    let serial = format!(
        "-----BEGIN SSH HOST KEY KEYS-----\nssh-ed25519 {blob1}\n-----END SSH HOST KEY KEYS-----\n\
         -----BEGIN SSH HOST KEY KEYS-----\nssh-ed25519 {blob2}\n-----END SSH HOST KEY KEYS-----\n"
    );
    assert_eq!(
        parse_serial_ed25519_host_key(&serial).as_deref(),
        Some(format!("ssh-ed25519 {blob2}").as_str())
    );

    let tmp = tempfile::tempdir().unwrap();
    let kh = write_ephemeral_known_hosts(tmp.path(), "cloud-fetch-run-abcd-1", &format!("ssh-ed25519 {blob2}")).unwrap();
    let raw = fs::read_to_string(&kh).unwrap();
    assert_eq!(raw, format!("cloud-fetch-run-abcd-1 ssh-ed25519 {blob2}\n"));

    let (line, b) = format_expiring_gce_ssh_key("fetchops", &format!("ssh-ed25519 {blob1} test"), 15).unwrap();
    assert!(line.starts_with("fetchops:ssh-ed25519 "));
    assert_eq!(b, blob1);

    let rsync_ssh = build_rsync_ssh_command(&kh, "cloud-fetch-run-abcd-1", Path::new("/tmp/key's")).unwrap();
    assert!(rsync_ssh.contains("StrictHostKeyChecking=yes"));
    assert!(shell_single_quote("bad\nline").is_err());
}

#[test]
fn test_embedded_bake_tarball_contains_all_assets_without_env_override() {
    let prev = std::env::var_os("CLOUD_FETCH_VM_DIR");
    std::env::remove_var("CLOUD_FETCH_VM_DIR");
    let blob = make_ed25519_blob(0x33);
    let gz = build_bake_tarball(&format!("ssh-ed25519 {blob} runner")).unwrap();
    if let Some(v) = prev {
        std::env::set_var("CLOUD_FETCH_VM_DIR", v);
    }
    let mut archive = Archive::new(GzDecoder::new(gz.as_slice()));
    let names: HashSet<String> = archive
        .entries()
        .unwrap()
        .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
        .collect();
    for expected in [
        "bake.sh",
        "cloud-fetch-exec",
        "cloud-fetch-pull-tar",
        "cloud-fetch-idle",
        "cloud-fetch-idle.service",
        "cloud-fetch-idle.timer",
        "cloud-fetch-keygen",
        "cloud-fetch-keygen.service",
        "cloud-fetch-publish-hostkey",
        "cloud-fetch-publish-hostkey.service",
        "runner.pub",
    ] {
        assert!(names.contains(expected), "missing {expected} in embedded bake tarball");
    }
}

#[test]
fn test_gcp_instance_json_lease_retention_and_error_classification() {
    let sample = r#"{
        "id": "1234567890",
        "name": "cloud-fetch-run-aabb-1",
        "zone": "https://www.googleapis.com/compute/v1/projects/p/zones/us-east4-a",
        "status": "TERMINATED",
        "creationTimestamp": "2026-11-27T01:00:00.000-08:00",
        "lastStopTimestamp": "2026-11-27T02:00:00.000-08:00",
        "machineType": "https://www.googleapis.com/compute/v1/projects/p/zones/us-east4-a/machineTypes/e2-medium",
        "scheduling": {"provisioningModel": "SPOT"},
        "labels": {"managed-by": "cloud-fetch-runner", "cloud-fetch-run": "aabb"},
        "networkInterfaces": [{"accessConfigs": [{"natIP": "34.92.1.2"}]}]
    }"#;
    let info = parse_instance_json(sample).unwrap();
    assert_eq!(info.id, "1234567890");
    assert_eq!(info.zone, "us-east4-a");
    assert!(instance_stopped_age_secs(&info).is_some());
    assert_eq!(classify_gcp_error("The resource 'projects/p/zones/z/instances/x' already exists"), "already_exists");
    assert_eq!(classify_gcp_error("ZONE_RESOURCE_POOL_EXHAUSTED"), "spot_capacity");
    assert_eq!(classify_gcp_error("Quota 'IN_USE_ADDRESSES' exceeded"), "quota");
    assert_eq!(classify_gcp_error("The resource was not found"), "not_found");

    let state = tempfile::tempdir().unwrap();
    let prev = std::env::var_os("CLOUD_FETCH_STATE");
    std::env::set_var("CLOUD_FETCH_STATE", state.path());
    assert!(!probe_instance_lease("1234567890").unwrap());
    let guard = acquire_instance_lease("1234567890").unwrap();
    assert!(probe_instance_lease("1234567890").unwrap());
    drop(guard);
    assert!(!probe_instance_lease("1234567890").unwrap());

    assert!(probe_instance_retention("1234567890").unwrap().is_none());
    record_instance_retention("1234567890", "recovery", 3600).unwrap();
    assert_eq!(probe_instance_retention("1234567890").unwrap().unwrap().reason, "recovery");
    clear_instance_retention("1234567890");
    assert!(probe_instance_retention("1234567890").unwrap().is_none());
    if let Some(v) = prev {
        std::env::set_var("CLOUD_FETCH_STATE", v);
    } else {
        std::env::remove_var("CLOUD_FETCH_STATE");
    }
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "test")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_check_source_merged_enforces_origin_default_scope() {
    let tmp = tempfile::tempdir().unwrap();
    let non_git = tmp.path().join("plain");
    fs::create_dir_all(&non_git).unwrap();
    assert!(check_source_merged(&non_git, None).is_ok());

    let local_only = tmp.path().join("local-only");
    fs::create_dir_all(&local_only).unwrap();
    run_git(&local_only, &["init", "-b", "main"]);
    fs::write(local_only.join("a.py"), "x = 1\n").unwrap();
    run_git(&local_only, &["add", "a.py"]);
    run_git(&local_only, &["commit", "-m", "init"]);
    fs::write(local_only.join("a.py"), "x = 2\n").unwrap();
    assert!(check_source_merged(&local_only, None).is_ok());

    let remote = tmp.path().join("remote.git");
    fs::create_dir_all(&remote).unwrap();
    run_git(&remote, &["init", "--bare", "-b", "main"]);

    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("tool_a")).unwrap();
    fs::create_dir_all(repo.join("tool_b")).unwrap();
    run_git(&repo, &["init", "-b", "main"]);
    run_git(&repo, &["remote", "add", "origin", remote.to_str().unwrap()]);
    fs::write(repo.join("tool_a/a.py"), "a = 1\n").unwrap();
    fs::write(repo.join("tool_b/b.py"), "b = 1\n").unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "initial"]);
    run_git(&repo, &["push", "-u", "origin", "main"]);

    assert!(check_source_merged(&repo, None).is_ok());
    assert!(check_source_merged(&repo, Some("tool_a")).is_ok());

    fs::write(repo.join("tool_b/b.py"), "b = 2\n").unwrap();
    assert!(check_source_merged(&repo, Some("tool_a")).is_ok());
    assert!(check_source_merged(&repo, Some("tool_b")).is_err());
    assert!(check_source_merged(&repo, None).is_err());
    run_git(&repo, &["checkout", "--", "tool_b/b.py"]);

    let cfg = Config {
        require_merged: true,
        ..Config::default()
    };
    let parsed_default = parse_run_args(
        &cfg,
        &["--source".into(), repo.to_string_lossy().into_owned(), "--".into(), "true".into()],
    )
    .unwrap();
    assert!(parsed_default.require_merged);

    let parsed_override = parse_run_args(
        &cfg,
        &[
            "--source".into(),
            repo.to_string_lossy().into_owned(),
            "--allow-unmerged".into(),
            "--".into(),
            "true".into(),
        ],
    )
    .unwrap();
    assert!(!parsed_override.require_merged);
}

#[test]
fn test_r1_regressions_v1_v2_migration_budget_isolation_controller_and_ssh_perms() {
    use std::os::unix::fs::PermissionsExt;

    let v1_proxy = r#"{
      "project": "legacy-proj",
      "sshUser": "fetcher",
      "machineType": "e2-micro",
      "diskSizeGb": 10,
      "knownHosts": "/tmp/old-kh",
      "imageProject": "debian-cloud",
      "imageFamily": "debian-12",
      "regions": {
        "us": { "region": "us-east4", "zone": "us-east4-b", "instance": "old-vm", "port": 1080 }
      }
    }"#;
    let (v1_cfg, v1_mig) = parse_config_with_migration(v1_proxy).unwrap();
    assert!(v1_mig);
    assert_eq!(v1_cfg.ssh_user, "runner");
    assert_eq!(v1_cfg.machine_type, "e2-medium");
    assert_eq!(v1_cfg.disk_size_gb, 25);
    assert_eq!(v1_cfg.regions["us"].zones[0], "us-east4-b");
    assert_eq!(v1_cfg.budget.mode, BudgetMode::Command);
    assert!(!v1_cfg.controller_id.is_empty());

    let v2_only_budget_cfg = r#"{
      "schemaVersion": 2,
      "project": "proj-v2",
      "budgetConfig": "/etc/custom-budget/config.json"
    }"#;
    let (v2_cfg, v2_mig) = parse_config_with_migration(v2_only_budget_cfg).unwrap();
    assert!(v2_mig);
    assert_eq!(v2_cfg.budget.mode, BudgetMode::Command);
    assert_eq!(v2_cfg.budget.config_path, "/etc/custom-budget/config.json");
    assert!(enforce_budget_gate(&v2_cfg).is_err());

    let tmp = tempfile::tempdir().unwrap();
    let prev_state = std::env::var_os("CLOUD_FETCH_STATE");
    std::env::set_var("CLOUD_FETCH_STATE", tmp.path());
    let cfg_a = Config {
        project: "proj-a".to_string(),
        controller_id: "aaaa1111bbbb".to_string(),
        budget: BudgetConfig {
            mode: BudgetMode::GcpPubsub,
            subscription: "sub-a".to_string(),
            ..BudgetConfig::default()
        },
        ..Config::default()
    };
    let cfg_b = Config {
        project: "proj-b".to_string(),
        controller_id: "aaaa1111bbbb".to_string(),
        budget: BudgetConfig {
            mode: BudgetMode::GcpPubsub,
            subscription: "sub-a".to_string(),
            ..BudgetConfig::default()
        },
        ..Config::default()
    };
    assert_ne!(
        scoped_budget_state_path(&cfg_a).unwrap(),
        scoped_budget_state_path(&cfg_b).unwrap()
    );
    let snap_a = BudgetSnapshot {
        pulled_at: Some(1_700_000_000.0),
        publish_time: Some("2026-12-10T00:00:00Z".to_string()),
        cost: Some(120.0),
        budget: Some(100.0),
        interval: Some(jiff::Timestamp::now().to_string()),
        currency: Some("USD".to_string()),
        project: Some("proj-a".to_string()),
        subscription: Some("sub-a".to_string()),
        over_flag: false,
    };
    assert!(has_usable_budget_observation_for_config(&cfg_a, &snap_a));
    assert!(is_over_budget(&cfg_a, &snap_a));
    assert!(is_hard_budget_reached(&cfg_a, &snap_a));
    assert!(!has_usable_budget_observation_for_config(&cfg_b, &snap_a));
    assert!(!is_over_budget(&cfg_b, &snap_a));
    assert!(!is_hard_budget_reached(&cfg_b, &snap_a));

    let cfg_file = tmp.path().join("init-rel-cfg.json");
    let prev_cfg = std::env::var_os("CLOUD_FETCH_CONFIG");
    std::env::set_var("CLOUD_FETCH_CONFIG", &cfg_file);
    let rel_err = cmd_init(&[
        "--project".into(),
        "demo-project-123".into(),
        "--budget-mode".into(),
        "command".into(),
        "--budget-command".into(),
        "./relative-budget".into(),
    ]);
    assert!(rel_err.is_err());

    fs::write(
        &cfg_file,
        r#"{"schemaVersion":3,"project":"base-proj","controllerId":"aaaa1111bbbb"}"#,
    )
    .unwrap();
    let prev_proj = std::env::var_os("CLOUD_FETCH_PROJECT");
    std::env::set_var("CLOUD_FETCH_PROJECT", "override-proj");
    let loaded = load_config().unwrap();
    assert_eq!(loaded.project, "override-proj");
    assert!(loaded.project_overridden_by_env);

    let mut no_ctrl = Config {
        project: "base-proj".to_string(),
        ..Config::default()
    };
    no_ctrl.controller_id.clear();
    assert!(build_provider(&no_ctrl).is_err());

    let snap_no_proj = BudgetSnapshot {
        project: None,
        subscription: None,
        ..snap_a.clone()
    };
    let cmd_cfg_b_no_cfg = Config {
        project: "proj-b".to_string(),
        controller_id: "aaaa1111bbbb".to_string(),
        budget: BudgetConfig {
            mode: BudgetMode::Command,
            state_path: tmp.path().join("shared-budget.json").to_string_lossy().into_owned(),
            ..BudgetConfig::default()
        },
        ..Config::default()
    };
    assert!(!has_usable_budget_observation_for_config(&cmd_cfg_b_no_cfg, &snap_no_proj));
    assert!(!is_hard_budget_reached(&cmd_cfg_b_no_cfg, &snap_no_proj));

    let bcfg_path = tmp.path().join("budget-hook-config.json");
    fs::write(&bcfg_path, r#"{"project":"proj-b","stopAtFraction":0.9}"#).unwrap();
    let mut cmd_cfg_b_matched = cmd_cfg_b_no_cfg.clone();
    cmd_cfg_b_matched.budget.config_path = bcfg_path.to_string_lossy().into_owned();
    assert!(has_usable_budget_observation_for_config(&cmd_cfg_b_matched, &snap_no_proj));
    assert!(is_hard_budget_reached(&cmd_cfg_b_matched, &snap_no_proj));

    let shared_cfg_dir = tmp.path().join("shared-cfg");
    fs::create_dir_all(&shared_cfg_dir).unwrap();
    fs::set_permissions(&shared_cfg_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let shared_cfg_file = shared_cfg_dir.join("config.json");
    fs::write(&shared_cfg_file, r#"{"schemaVersion":3,"project":"base-proj"}"#).unwrap();
    std::env::set_var("CLOUD_FETCH_CONFIG", &shared_cfg_file);
    let migrated_loaded = load_config().unwrap();
    assert!(!migrated_loaded.controller_id.is_empty());
    let cfg_dir_mode = fs::metadata(&shared_cfg_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(cfg_dir_mode, 0o755, "existing config parent dir mode must not be altered");

    let ro_dir = tmp.path().join("ro-cfg");
    fs::create_dir_all(&ro_dir).unwrap();
    let ro_cfg_file = ro_dir.join("config.json");
    fs::write(&ro_cfg_file, r#"{"schemaVersion":3,"project":"base-proj"}"#).unwrap();
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
    std::env::set_var("CLOUD_FETCH_CONFIG", &ro_cfg_file);
    let ro_res = load_config();
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        ro_res.is_err(),
        "migration with missing controllerId in read-only dir must fail instead of using ephemeral ID"
    );

    let shared_dir = tmp.path().join("shared-keys");
    fs::create_dir_all(&shared_dir).unwrap();
    fs::set_permissions(&shared_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let key_path = shared_dir.join("id_ed25519");
    let blob = make_ed25519_blob(0x44);
    fs::write(&key_path, "dummy-private-key\n").unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(shared_dir.join("id_ed25519.pub"), format!("ssh-ed25519 {blob} test\n")).unwrap();
    let pub_out = ensure_ssh_keypair(&key_path, "test").unwrap();
    assert!(pub_out.starts_with("ssh-ed25519 "));
    let dir_mode = fs::metadata(&shared_dir).unwrap().permissions().mode() & 0o777;
    let key_mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o755, "existing key parent dir mode must not be altered");
    assert_eq!(key_mode, 0o600, "existing private key mode must be tightened to 0600");

    let dot_ssh = tmp.path().join("dot-ssh");
    fs::create_dir_all(&dot_ssh).unwrap();
    fs::set_permissions(&dot_ssh, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(ensure_ssh_keypair(&dot_ssh, "test").is_err());
    assert_eq!(
        fs::metadata(&dot_ssh).unwrap().permissions().mode() & 0o777,
        0o700,
        "directory sshKey must fail without modifying directory mode"
    );

    let sym_to_dir = tmp.path().join("sym-dir-key");
    std::os::unix::fs::symlink(&dot_ssh, &sym_to_dir).unwrap();
    assert!(ensure_ssh_keypair(&sym_to_dir, "test").is_err());
    assert_eq!(
        fs::metadata(&dot_ssh).unwrap().permissions().mode() & 0o777,
        0o700,
        "symlink to directory sshKey must fail without modifying target mode"
    );

    if let Some(v) = prev_proj {
        std::env::set_var("CLOUD_FETCH_PROJECT", v);
    } else {
        std::env::remove_var("CLOUD_FETCH_PROJECT");
    }
    if let Some(v) = prev_cfg {
        std::env::set_var("CLOUD_FETCH_CONFIG", v);
    } else {
        std::env::remove_var("CLOUD_FETCH_CONFIG");
    }
    if let Some(v) = prev_state {
        std::env::set_var("CLOUD_FETCH_STATE", v);
    } else {
        std::env::remove_var("CLOUD_FETCH_STATE");
    }
}
