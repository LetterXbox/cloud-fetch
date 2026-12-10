# cloud-fetch

Standalone Rust CLI for running deterministic scripts on ephemeral cloud Spot VMs with RAM-only secret staging, out-of-band SSH host-key verification, and safe tar-streamed output retrieval.

## Repository layout

- `src/provider.rs`: Cloud provider trait (`Provider`) and provider-agnostic VM/image types.
- `src/gcp.rs`: Google Cloud Compute Engine implementation (`GcpProvider`).
- `src/runner.rs`: Worker orchestration, `rsync` staging, RAM-only secret transport, periodic checkpoints, and fd-relative output publishing.
- `src/budget.rs`: Optional standalone budget guard (`none`, `gcp-pubsub`, or `command` hook).
- `src/commands.rs`: CLI subcommands (`init`, `run`, `bake-image`, `status`, `quota`, `budget`, `cleanup`, `enforce`).
- `src/vm_assets.rs`: Compile-time embedded guest scripts and systemd units from `vm/` (overridable via `CLOUD_FETCH_VM_DIR`).
- `vm/`: Hardened Debian guest image scripts (`bake.sh`, `cloud-fetch-exec`, `cloud-fetch-pull-tar`, `cloud-fetch-idle`, `cloud-fetch-keygen`, `cloud-fetch-publish-hostkey`).
- `contrib/`: Example `systemd --user` and macOS `launchd` templates for periodic `cloud-fetch enforce`.

## Safety & security invariants

- Ephemeral VMs run with zero cloud IAM identity, unprivileged `runner` user (no `sudo`), disabled SSH forwarding, and per-boot host keys verified out of band before connecting.
- Secrets (`--secret-file`, `--env-file`, `--env`) never touch VM disk; they stream over authenticated SSH stdin into verified `tmpfs` (`/dev/shm`) and are zero-wiped on exit.
- Pulled outputs are walked via directory-FD syscalls on both the guest (`cloud-fetch-pull-tar`) and host (`openat`/`mkdirat`/`fstatat`/`renameat`), rejecting symlinks and path traversal.
- Changes affecting SSH auth, host-key pinning, VM provisioning/reaping, budget enforcement, or secret handling are Tier 1 security-sensitive and require thorough review and full test verification before release.
- Keep private project IDs, hostnames, LAN IPs, and personal paths out of the repository.

## Testing

```bash
cargo test -- --test-threads=1
cargo clippy --all-targets
```
