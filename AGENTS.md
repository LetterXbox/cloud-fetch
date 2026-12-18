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

## Code Review Rules

Changes to SSH authentication or pinning, VM provisioning or reaping, budget enforcement, or secret handling require Tier 1 review and full test verification before release.

- Give ephemeral VMs no IAM identity or scopes. Keep jobs under `runner` and verify during image bake that sudo and SSH forwarding are disabled.
- Verify each boot’s Ed25519 key out of band via guest attributes or serial output. Pin it in ephemeral `known_hosts`. Require strict checking for both SSH and rsync, including after recovery.
- In `ensure_ssh_keypair`, reject symlinks and non-regular private keys. Open with `O_NOFOLLOW`, verify the descriptor, and tighten permissions through it. Preserve existing parent directory modes.
- Exclude secrets from rsync and pulls. Stream them over authenticated SSH stdin, stage secret files only on verified `/dev/shm` tmpfs and zero-wipe on exit. Keep values out of logs and child process arguments.
- Reject symlinks, absolute paths and `..` during pulls. Walk guest and host paths from directory FDs (`openat`, `mkdirat`, `fstatat`, `renameat`). During checkpoint cleanup, use `unlinkat` only for superseded files and empty directories.
- Account for each VM on failure and cancellation. Check instance ID, management label and persisted controller ID before stopping or deleting. Respect leases and recovery retention during routine reaping. Preserve the hard budget stop override.
- Fail closed when an enabled budget guard lacks a usable observation or reaches its threshold. Match project and Pub/Sub subscription, and persist snapshots before acknowledging messages.
- Keep baked and embedded guests consistent. Match `vm/` script and unit names and install modes in `vm/bake.sh` and `src/vm_assets.rs`.
- Keep path tests portable across Linux and macOS. Canonicalize temporary roots before comparing resolved paths and cover case-insensitive output collisions.
- Use synthetic examples and fixtures. Keep private project IDs, hostnames, LAN IPs and personal paths out of tracked files and commit messages.

## Testing

Run `scripts/check.sh` for guest shell syntax, serial tests and Clippy with warnings denied. Use `scripts/check.sh --release` to include the CI release build.
