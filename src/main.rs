use cloud_fetch::commands::{
    cmd_bake_image, cmd_budget, cmd_cleanup, cmd_enforce, cmd_init, cmd_quota, cmd_run, cmd_status,
    subcommand_usage, USAGE,
};
use cloud_fetch::config::load_config;
use cloud_fetch::{write_stderr_line, write_stdout_line};
use std::env;
use std::process::ExitCode;

fn run() -> Result<i32, (String, i32)> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        if args.first().map(|s| s.as_str()) == Some("help") && args.len() >= 2 {
            if let Some(u) = subcommand_usage(args[1].as_str()) {
                let _ = write_stdout_line(u);
                return Ok(0);
            }
            return Err((USAGE.to_string(), 2));
        }
        let _ = write_stdout_line(USAGE);
        return Ok(0);
    }
    if matches!(args[0].as_str(), "-V" | "--version") {
        let _ = write_stdout_line(&format!("cloud-fetch {}", env!("CARGO_PKG_VERSION")));
        return Ok(0);
    }
    let action = args[0].as_str();
    let rest = &args[1..];
    if rest.iter().take_while(|a| a.as_str() != "--").any(|a| matches!(a.as_str(), "-h" | "--help")) {
        if let Some(u) = subcommand_usage(action) {
            let _ = write_stdout_line(u);
            return Ok(0);
        }
    }
    if action == "init" {
        return cmd_init(rest);
    }
    let cfg = load_config().map_err(|e| (e, 1))?;
    match action {
        "run" => cmd_run(&cfg, rest),
        "bake-image" => cmd_bake_image(&cfg, rest),
        "status" => cmd_status(&cfg, rest),
        "quota" => cmd_quota(&cfg, rest),
        "budget" => cmd_budget(&cfg, rest),
        "cleanup" => cmd_cleanup(&cfg, rest),
        "enforce" => cmd_enforce(&cfg, rest),
        _ => Err((USAGE.to_string(), 2)),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from((code & 0xFF) as u8),
        Err((msg, code)) => {
            write_stderr_line(&format!("cloud-fetch: {msg}"));
            ExitCode::from((code & 0xFF) as u8)
        }
    }
}
