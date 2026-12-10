# cloud-fetch

`cloud-fetch` is a standalone Rust CLI that runs scripts on ephemeral Google Cloud Spot VMs from Linux and macOS. For each run, it boots one or more Spot VMs from a hardened project image, verifies each VM's per-boot SSH host key out of band, and syncs a local working directory with `rsync`. It streams secrets into guest RAM (`tmpfs`) only, forwards live output to your terminal, pulls requested artifacts safely, and deletes the VM when the job finishes.

Use `cloud-fetch` when you want cloud bandwidth, multi-region egress, or parallel worker shards without maintaining always-on servers. Ephemeral Spot VMs cost pennies per run, spend GCP Free Trial or Developer Program credits cleanly, and leave zero idle compute running after a job exits.

## Prerequisites

Install the following tools on your Linux or macOS workstation before starting:

- A stable Rust toolchain (`cargo`) to compile `cloud-fetch` from source.
- The Google Cloud CLI (`gcloud`), authenticated with `gcloud auth login` against a GCP project that has the Compute Engine API enabled. Enable the Cloud Pub/Sub API as well if you plan to use the `gcp-pubsub` budget guard.
- OpenSSH (`ssh` and `ssh-keygen`), `rsync`, and `curl`.
- `git` if you enable the `--require-merged` pre-flight check.

## Quick start

Follow these steps to install `cloud-fetch`, prepare a runner image, and execute your first single-worker and multi-worker runs.

### 1. Build and install from source

Clone the repository and install the release binary onto your `PATH`:

```bash
git clone https://github.com/LetterXbox/cloud-fetch.git
cd cloud-fetch
cargo install --path .
```

To build without installing into Cargo's bin directory, run `cargo build --release` and copy `target/release/cloud-fetch` to `~/.local/bin/cloud-fetch` or `/usr/local/bin/cloud-fetch`.

### 2. Initialize configuration and SSH keys

Create `~/.config/cloud-fetch/config.json` and generate the dedicated Ed25519 runner keypair at `~/.ssh/cloud_fetch_ed25519`:

```bash
cloud-fetch init --project my-gcp-project
```

If you omit `--project`, `cloud-fetch init` reads the default project from `gcloud config get-value project`. The command generates a random `controllerId` for this workstation, sets the image storage location based on the default region, and prints the initialized config summary.

### 3. Bake and smoke-test the runner image

Build the hardened Debian 13 runner image in your GCP project:

```bash
cloud-fetch bake-image
```

`bake-image` creates a temporary Spot VM from `debian-cloud/debian-13` and runs the embedded `vm/bake.sh` script to install Python 3, `uv` 0.13.9, Node.js 22.23.5, `poppler-utils`, `jq`, and the guest helper units. It then captures a project image named `cloud-fetch-runner-<YYYYMMDD>-<id>` and boots a disposable smoke VM to verify out-of-band host-key pinning and `cloud-fetch-exec`. After the smoke test passes, `bake-image` updates `imageName` in `config.json`, deletes both temporary VMs, retires the previous `cloud-fetch`-managed image, and prints `image ready: <image-name>`.

Because `cloud-fetch` embeds the `vm/` scripts at compile time, `bake-image` works from the installed binary without keeping the source tree around. Set `CLOUD_FETCH_VM_DIR` to override the embedded scripts with a local directory during development.

### 4. Run a single-worker job

Sync a local directory to a fresh Spot VM, execute a command, and pull matching output files back:

```bash
cloud-fetch run \
  --source ./collector \
  --pull "out/*.json" \
  -- python3 fetch.py --out out/result.json
```

`cloud-fetch` boots a Spot VM in your default region (`us`), verifies its per-boot host key, syncs `./collector` to `/home/runner/work`, runs `python3 fetch.py --out out/result.json`, streams stdout and stderr live, pulls matching files in `out/*.json` into `./collector`, and deletes the VM.

### 5. Run sharded multi-worker and multi-region jobs

Launch parallel workers in one region with `--workers N` (distributed across that region's zones), or launch one worker per entry across multiple regions with `--regions R1,R2,...`:

```bash
# Four parallel shards in the default region
cloud-fetch run \
  --workers 4 \
  --source ./collector \
  --pull "out/shard-{shard}.jsonl" \
  -- python3 fetch.py --shard {shard} --shards {shards} --out out/shard-{shard}.jsonl

# Three workers across Virginia, Frankfurt, and Tokyo
cloud-fetch run \
  --regions us,eu,jp \
  --source ./probe \
  --pull "results/{region}.json" \
  -- python3 check.py --region {region} --out results/{region}.json
```

`cloud-fetch` expands four placeholders inside `COMMAND`, `--setup`, and `--pull`:

| Placeholder | Value |
| --- | --- |
| `{shard}` | 1-based worker index (`1..N`) |
| `{shard0}` | 0-based worker index (`0..N-1`) |
| `{shards}` | Total number of workers (`N`) |
| `{region}` | Worker region alias (for example `us`, `eu`, or `jp`) |

Every worker job also receives `CLOUD_FETCH_SHARD`, `CLOUD_FETCH_SHARD0`, `CLOUD_FETCH_SHARDS`, `CLOUD_FETCH_REGION`, `CLOUD_FETCH_ZONE`, `CLOUD_FETCH_RUN_ID`, and `CLOUD_FETCH_EXIT_IP` in its environment. When running more than one worker, output lines are prefixed with `[shard k/N <region>] `.

When multiple workers pull files into the same `--dest` directory, the first worker to claim a relative path writes directly to `--dest`, and any colliding path from another worker is quarantined under `<dest>/.cloud-fetch-collisions/shard-<k>/` instead of overwriting the first file. Pass `--per-worker-out` to place every worker's outputs under `<dest>/shard-<k>/`.

## Security, recovery, and cost controls

### RAM-only secrets

Credentials never touch the VM's boot disk. Pass environment variables and secret files with `--env-file`, `--env`, and `--secret-file`:

```bash
cloud-fetch run \
  --source ./collector \
  --env-file ./collector/.env \
  --env API_TIER=batch \
  --secret-file ~/.secrets/service-token.json:creds/token.json \
  --pull "out/*.parquet" \
  -- python3 fetch.py
```

`cloud-fetch` enforces secret isolation across upload, execution, and output retrieval:

- `rsync` always excludes `.git/`, `config.json`, `config.*.json`, `.env`, `.env.*`, `*.pem`, `*.key`, and every in-tree path referenced by `--env-file` or `--secret-file` (while keeping `config.example.json` and `.env.example`). Passing `--no-default-excludes` removes cache exclusions such as `.venv/` and `node_modules/`, but keeps `.git/` and secret exclusions active.
- `cloud-fetch` sends the job specification, environment variables, and base64-encoded secret files solely over authenticated SSH stdin to `/usr/local/bin/cloud-fetch-exec`. Limits are 1 MiB per `--env-file`, 4 MiB per `--secret-file`, and 24 MiB for the serialized job specification. `cloud-fetch` rejects loader and startup injection variables (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`, `BASH_ENV`, `ENV`, `PYTHONSTARTUP`, `PYTHONPATH`).
- On the guest, `cloud-fetch-exec` checks `/proc/self/mountinfo` to verify `/dev/shm` is backed by `tmpfs`, creates a `0700` directory under `/dev/shm`, writes each secret file with `O_CREAT | O_EXCL | O_NOFOLLOW` and mode `0600`, and creates a symlink at `/home/runner/work/<REMOTE_REL>`. If you omit `:REMOTE_REL` in `--secret-file`, `cloud-fetch` uses the path relative to `--source` when the file lives inside `--source`, or the file's basename otherwise.
- When the job exits, times out, or receives a signal, `cloud-fetch-exec` terminates the child process group (`SIGTERM` then `SIGKILL`), unlinks the worktree symlinks, overwrites every secret file in `/dev/shm` with zero bytes, and deletes the temporary directory.
- Both the guest `cloud-fetch-pull-tar` helper and the host archive validator exclude secret target paths from `--pull` archives.

### Out-of-band SSH host-key verification and VM hardening

`cloud-fetch` never relies on Trust On First Use (TOFU) when connecting to a new VM:

- On every boot, `cloud-fetch-keygen.service` deletes any existing SSH host keys before `ssh.service` starts, generates a fresh Ed25519 host key, and removes temporary bake artifacts (`google_sudoers` and the `fetchops` account).
- `cloud-fetch-publish-hostkey.service` writes the new `ssh-ed25519` public key to GCE Guest Attributes (`hostkeys/ssh-ed25519`) and serial console port 1.
- The host polls GCE Guest Attributes (falling back to `gcloud compute instances get-serial-port-output --port=1`), validates the 51-byte Ed25519 SSH wire format, and writes an ephemeral `known_hosts` file in a private temporary directory.
- Every `ssh` and `rsync` invocation passes `StrictHostKeyChecking=yes`, `UserKnownHostsFile=<ephemeral>`, `HostKeyAlias=<vm_name>`, `IdentitiesOnly=yes`, `BatchMode=yes`, `ControlMaster=no`, and `ControlPath=none`.

Ephemeral runner VMs also boot with minimal privileges:

- `cloud-fetch` creates runner VMs with `--no-service-account`, `--no-scopes`, `block-project-ssh-keys=TRUE`, `enable-oslogin=FALSE`, and `enable-guest-attributes=TRUE`.
- Jobs run as the unprivileged `runner` account, which has a locked password, belongs only to group `runner`, and holds no `sudo` privileges.
- `sshd` accepts only `runner` using root-owned `/etc/ssh/authorized_keys/runner` and disables TCP, agent, X11, stream-local, gateway, and tunnel forwarding. `vm/bake.sh` disables the GCE accounts daemon in `/etc/default/instance_configs.cfg`.
- `cloud-fetch-idle.timer` checks activity every minute and powers the VM off after `idleSeconds` (default 240 seconds) with no active `runner` job or SSH session. This auto-poweroff stops compute billing even if your workstation disconnects or you pass `--keep`.

### Checkpointing, safe output pulls, and Spot recovery

`cloud-fetch` protects long-running jobs against Spot preemptions and untrusted remote filesystems:

- **Single-session `pull-tar` with symlink-safe publication.** When you pass `--pull`, the guest runs `/usr/local/bin/cloud-fetch-pull-tar`, which walks `/home/runner/work` strictly through directory-FD syscalls (`O_NOFOLLOW`), skips symlinks and secret paths, and streams a single `.tar.gz` archive over SSH (up to 4 GiB compressed on the host and 8 GiB uncompressed). The host verifies that every entry is a regular file matching the requested `--pull` globs (`*`, `?`, `**`; bracket expressions, absolute paths, and `..` fail validation), extracts into a `0700` staging directory, and publishes into `--dest` with `openat`, `mkdirat`, `fstatat` (`AT_SYMLINK_NOFOLLOW`), `O_CREAT | O_EXCL | O_NOFOLLOW`, `sync_all`, and atomic `renameat`.
- **Periodic checkpoints.** Passing `--checkpoint-every SECS` (minimum 15 seconds) spawns a background thread that periodically pulls matching `--pull` files into `<dest>/.cloud-fetch-checkpoints/<run_id>/shard-<k>/`. When the entire run exits `0` without recovery-retained VMs, `cloud-fetch` removes checkpoint files that were superseded by the final pull and prunes empty checkpoint directories.
- **Automatic Spot preemption recovery.** Runner VMs use `--provisioning-model=SPOT` with `--instance-termination-action=STOP` and automatically fail over across zones in a region when a zone reports a Spot stockout. If a running VM is preempted mid-job (SSH exit `255` and instance state `STOPPING`, `TERMINATED`, or `STOPPED`), `cloud-fetch` marks the worker preempted (exit code `4`). When `--pull` patterns are configured, `cloud-fetch` restarts the stopped VM once, waits for a newly generated boot host key (rejecting the previous boot's key), and pulls whatever outputs reached disk before preemption.
- **24-hour retention on recovery or pull failure.** If a preemption restart or final pull fails, `cloud-fetch` stops the VM to halt compute billing and writes a 24-hour retention record under `~/.local/state/cloud-fetch/retained/<instance_id>.json` so periodic `enforce` runs do not delete the boot disk before you recover files. Passing `--keep` also retains a VM for 24 hours while `cloud-fetch-idle` powers it off after `idleSeconds`.

### Budget guard and multi-workstation isolation

An optional monthly budget guard blocks new runs and reaps idle or over-budget VMs automatically. Configure `budget.mode` during `cloud-fetch init` or by editing `config.json`:

- `none` (default): disables budget gating.
- `gcp-pubsub`: pulls GCP Cloud Billing budget alert messages directly from a Cloud Pub/Sub pull subscription via `gcloud pubsub subscriptions pull`, merges alerts by newest `publishTime`, validates `costIntervalStart` against the current calendar month in `America/Los_Angeles` (Google Cloud Billing's timezone), atomically writes a scoped snapshot to `~/.local/state/cloud-fetch/budget-<hash>.json`, and acknowledges the messages. Cached observations stay fresh for 10 minutes.
- `command`: executes an external executable (configured as an absolute path in `budget.command`) with argument `budget`, then reads either `budget.statePath` or JSON from stdout. Exit code `3` from the hook marks the project over budget.

Budget enforcement uses two thresholds:

- **Soft threshold (`stopAtFraction`, default `0.9`).** Reaching `stopAtFraction` causes `cloud-fetch budget`, `cloud-fetch run`, and `cloud-fetch bake-image` to exit with code `3`. During `cloud-fetch enforce`, active leased VMs and active bake VMs keep running, running retained VMs stop to preserve their boot disks, and unleased, unretained VMs are deleted.
- **Hard budget (`1.0`, or 100%).** Reaching 100% causes `cloud-fetch enforce` to delete every VM owned by this controller regardless of local leases or retention records.

When spend is under budget, `cloud-fetch enforce` still reaps orphaned VMs that hold no active local `flock` lease or retention record after configurable grace periods (`reapTerminatedAfterSecs`: 1800s, `reapOrphanRunningAfterSecs`: 600s, `reapBakeAfterSecs`: 7200s).

Example setup with a GCP Billing Pub/Sub subscription and periodic enforcement:

```bash
cloud-fetch init \
  --project my-gcp-project \
  --budget-mode gcp-pubsub \
  --budget-subscription billing-alerts-sub \
  --stop-at-fraction 0.9 \
  --force

cloud-fetch budget
```

Install a periodic timer using the templates in `contrib/`:

- **Linux (`systemd --user`).** Copy `contrib/systemd/cloud-fetch-enforce.service` and `contrib/systemd/cloud-fetch-enforce.timer` to `~/.config/systemd/user/`, confirm `ExecStart` points to your `cloud-fetch` binary (default `%h/.local/bin/cloud-fetch`), and enable the timer with `systemctl --user daemon-reload && systemctl --user enable --now cloud-fetch-enforce.timer`. The unit runs every 30 minutes and treats exit code `3` as success.
- **macOS (`launchd`).** Copy `contrib/launchd/dev.cloudfetch.enforce.plist` to `~/Library/LaunchAgents/`, adjust `ProgramArguments` if your binary is not at `/usr/local/bin/cloud-fetch`, and load it with `launchctl load -w ~/Library/LaunchAgents/dev.cloudfetch.enforce.plist`.

**Multi-workstation isolation.** Every installation generates a unique `controllerId` (12 random hex characters by default) stored in `config.json` and preserved across `cloud-fetch init --force`. `cloud-fetch` stamps `cloud-fetch-controller=<controllerId>` on every runner and bake VM, and `status`, `cleanup`, `enforce`, stop, and delete operations filter and verify both `managed-by` and `cloud-fetch-controller`. Multiple workstations can share one GCP project without stopping or deleting each other's VMs.

### Git merge gate

For paid-API jobs or regulated pipelines where only reviewed code on the default branch should execute in the cloud, enable the Git merge gate globally via `cloud-fetch init --require-merged` (sets `requireMerged: true` in `config.json`) or per run via `cloud-fetch run --require-merged`. Bypass a configured default for a single run with `--allow-unmerged`.

When enabled inside a Git repository that has remotes, `cloud-fetch` requires an `origin` remote, resolves `origin/HEAD` (falling back to `origin/main` and `origin/master`), and runs `git diff --quiet` and `git diff --cached --quiet` against that commit for `--workdir` (or `--source` when `--workdir` is unset). Any unmerged commit, staged change, or unstaged modification to tracked files exits with code `2`. The check runs before VM provisioning and again right after `rsync` finishes so mid-upload edits cannot bypass the gate. Non-Git directories and local-only Git repositories with no remotes pass without error.

## Command reference

Run `cloud-fetch --help`, `cloud-fetch <subcommand> --help`, or `cloud-fetch --version` for built-in usage text.

### `cloud-fetch init`

Initialize `~/.config/cloud-fetch/config.json` and generate `~/.ssh/cloud_fetch_ed25519` if missing.

| Flag | Description |
| --- | --- |
| `--project ID` | GCP project ID (defaults to `gcloud config get-value project`) |
| `--region ALIAS`, `-r ALIAS` | Default region alias (default: `us`) |
| `--machine-type TYPE` | Default Spot VM machine type (default: `e2-medium`) |
| `--disk-gb N` | Default boot disk size in GB, `15..200` (default: `25`) |
| `--max-workers N` | Maximum parallel workers per run, `>= 1` (default: `8`) |
| `--budget-mode MODE` | Budget guard mode: `none` (default), `gcp-pubsub`, or `command` |
| `--budget-subscription SUB` | GCP Pub/Sub pull subscription name (implies `gcp-pubsub` mode if `--budget-mode` is omitted) |
| `--budget-command PATH` | Absolute path to external budget executable (implies `command` mode if `--budget-mode` is omitted) |
| `--budget-config PATH` | Optional JSON file containing `stopAtFraction` and `project` (for `command` mode) |
| `--budget-state PATH` | Custom budget state JSON file path |
| `--stop-at-fraction F` | Soft budget stop threshold fraction, `0.05..1.0` (default: `0.9`) |
| `--require-merged` | Enable the Git `origin/<default>` merge gate by default |
| `--force` | Overwrite an existing `config.json` (preserves existing `controllerId`) |
| `--json` | Print JSON summary to stdout |

### `cloud-fetch bake-image`

Build, smoke-test, and activate the hardened Debian 13 runner image.

| Flag | Description |
| --- | --- |
| `--region REGION`, `-r REGION` | Region alias for the temporary bake and smoke VMs (default from config) |
| `--zone ZONE` | Explicit GCE zone override for baking |
| `--idle-seconds N` | Guest idle auto-poweroff timeout in seconds, `30..3600` (default from config: `240`) |
| `--force` | Build and rotate to a new verified image even if `imageName` already exists |
| `--json` | Print JSON result to stdout |

### `cloud-fetch run`

Provision ephemeral Spot VMs, sync `--source`, run `COMMAND`, pull matching outputs, and delete the VMs:

```bash
cloud-fetch run [OPTIONS] -- COMMAND [ARG ...]
```

| Flag | Description |
| --- | --- |
| `--region REGION`, `-r REGION` | Target region alias (default from config) |
| `--regions R1,R2,...` | Comma-separated region aliases, 1 worker per entry (mutually exclusive with `--region` and `--workers`) |
| `--workers N`, `-w N` | Number of parallel sharded workers in `--region` (default: `1`, max: `maxWorkers`) |
| `--source DIR`, `-s DIR` | Local directory to sync to `/home/runner/work` (default: `.`) |
| `--dest DIR`, `-d DIR` | Local directory for pulled outputs (default: `--source`) |
| `--workdir SUBDIR` | Relative working subdirectory inside `--source` |
| `--pull PATTERN`, `-p PATTERN` | Relative file, directory, or glob (`*`, `?`, `**`) to pull back (repeatable) |
| `--per-worker-out` | Write multi-worker outputs under `<dest>/shard-<k>/` |
| `--exclude PATTERN` | Extra `rsync` exclude pattern (repeatable) |
| `--include PATTERN` | Extra `rsync` include pattern (repeatable) |
| `--no-default-excludes` | Keep `.venv/`, `node_modules/`, `target/`, and caches (`.git/` and secret exclusions stay active) |
| `--secret-file LOCAL[:REL]` | Stage a regular file in guest `tmpfs` at `REL` and zero-wipe on exit (repeatable, max 4 MiB each) |
| `--env-file LOCAL` | Load `KEY=VALUE` pairs into guest RAM for the run (repeatable, max 1 MiB each) |
| `--env KEY[=VALUE]`, `-e KEY[=VALUE]` | Pass an environment variable explicitly or copy it from the local environment (repeatable) |
| `--setup CMD` | Shell command run once via `bash -euo pipefail -c` before `COMMAND` (supports placeholders) |
| `--uv` | Run `uv sync --frozen \|\| uv sync` before `COMMAND` if `pyproject.toml` exists and `--setup` is unset |
| `--timeout SECONDS` | Maximum job duration per worker in seconds (`1..2592000`) |
| `--checkpoint-every SECS` | Periodically pull `--pull` outputs during long runs (`>= 15`) |
| `--machine-type TYPE` | Spot VM machine type override (default from config) |
| `--disk-gb N` | Ephemeral boot disk size in GB, `15..200` (default from config) |
| `--keep` | Retain the VM for 24 hours after exit (guest auto-powers off after `idleSeconds`) |
| `--require-merged` | Refuse unmerged or uncommitted tracked changes against `origin/<default>` |
| `--allow-unmerged` | Bypass `requireMerged` from `config.json` for this run |
| `--json` | Print JSON run summary to stdout and route remote job stdout to stderr |

### `cloud-fetch status`

Display the configured runner image status, active or retained VMs owned by this controller, and cached budget state. Accepts `--json`.

### `cloud-fetch quota`

Query `CPUS_ALL_REGIONS` and `IN_USE_ADDRESSES` project quotas alongside currently running instances in the GCP project. Accepts `--json`.

### `cloud-fetch budget`

Refresh (if stale) and display monthly budget spend. Accepts `--json`. Exits `0` if under threshold or disabled, `3` if over `stopAtFraction` or hard budget, and `4` if no usable current-month observation is available.

### `cloud-fetch cleanup`

Delete leftover ephemeral runner or bake VMs owned by this controller:

```bash
cloud-fetch cleanup (--all | --run-id ID) [--force] [--include-provisioning] [--json]
```

| Flag | Description |
| --- | --- |
| `--all` | Target all managed runner and bake VMs owned by this controller (mutually exclusive with `--run-id`) |
| `--run-id ID` | Target only VMs matching label `cloud-fetch-run=<ID>` |
| `--force` | Delete running, leased, or bake-locked VMs instead of skipping them |
| `--include-provisioning` | Allow `--all` to target `PROVISIONING` or `STAGING` VMs younger than `cleanupProvisioningGraceSecs` (default 60s), which `--all` skips even with `--force` |
| `--json` | Print JSON summary (`deleted`, `skippedActive`, `errors`) to stdout |

### `cloud-fetch enforce`

Evaluate budget thresholds and reap orphaned runner or bake VMs owned by this controller. Designed for periodic `systemd` or `launchd` timers. Accepts `--json`.

### Default region aliases

You can pass a short alias, a full GCE region name, or a configured zone name to `--region` and `--regions`:

| Alias | GCE region | Zones | Location |
| --- | --- | --- | --- |
| `us` (default) | `us-east4` | `us-east4-a`, `us-east4-b`, `us-east4-c` | Virginia, US |
| `usw` | `us-west1` | `us-west1-a`, `us-west1-b`, `us-west1-c` | Oregon, US |
| `eu` | `europe-west3` | `europe-west3-a`, `europe-west3-b`, `europe-west3-c` | Frankfurt, DE |
| `uk` | `europe-west2` | `europe-west2-a`, `europe-west2-b`, `europe-west2-c` | London, UK |
| `sg` | `asia-southeast1` | `asia-southeast1-a`, `asia-southeast1-b`, `asia-southeast1-c` | Singapore |
| `jp` | `asia-northeast1` | `asia-northeast1-a`, `asia-northeast1-b`, `asia-northeast1-c` | Tokyo, JP |
| `hk` | `asia-east2` | `asia-east2-a`, `asia-east2-b`, `asia-east2-c` | Hong Kong |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success (or budget OK / disabled) |
| `1` | Runtime error, config or state I/O error, output pull failure, cleanup error, or remote command exited `1` |
| `2` | Invalid CLI usage, unknown region, missing project or `controllerId`, invalid secret or pull pattern, or `--require-merged` rejection |
| `3` | Monthly budget stop threshold reached (`budget`, `enforce`, `run`, or `bake-image`) |
| `4` | Cloud API, quota, Spot capacity, preemption, VM/image readiness, SSH/rsync transport, or unavailable budget observation error |
| `124` | Remote job exceeded `--timeout` |
| `130` | Interrupted by `SIGINT` (`128 + signal`; `SIGTERM` exits `143`) |

During `cloud-fetch run`, if a worker's remote command finishes with a non-zero exit code, `cloud-fetch` propagates that exit code (or the first non-zero worker exit code across multi-worker shards).

## Configuration and environment variables

`cloud-fetch` stores configuration in `~/.config/cloud-fetch/config.json` (mode `0600`) and runtime locks, instance leases, retention records, and scoped budget snapshots in `~/.local/state/cloud-fetch/` (mode `0700`).

The table below lists the primary fields in `config.json`:

| Field | Default | Purpose |
| --- | --- | --- |
| `provider` | `"gcp"` | Cloud provider backend |
| `project` | `""` | GCP project ID |
| `controllerId` | generated | Per-workstation ownership tag stamped as `cloud-fetch-controller` |
| `defaultRegion` | `"us"` | Default region alias |
| `sshKey` | `"~/.ssh/cloud_fetch_ed25519"` | Ed25519 private key path used to authenticate as `runner` |
| `machineType` | `"e2-medium"` | Default Spot VM machine type |
| `diskSizeGb` | `25` | Default ephemeral boot disk size in GB (`15..200`) |
| `diskType` | `"pd-standard"` | Boot disk type |
| `networkTier` | `"STANDARD"` | GCE external network tier |
| `imageName` | `"cloud-fetch-runner-v1"` | Active runner image name (rotated by `bake-image`) |
| `imageStorageLocation` | `"us"` | Multi-region storage location for baked images (`us`, `eu`, or `asia`) |
| `idleSeconds` | `240` | Guest idle auto-poweroff timeout in seconds (`30..3600`) |
| `maxWorkers` | `8` | Upper bound on workers per run |
| `requireMerged` | `false` | Require tracked files to match `origin/<default>` before running |
| `cleanupProvisioningGraceSecs` | `60` | Grace period before `cleanup --all` touches `PROVISIONING`/`STAGING` VMs |
| `reapTerminatedAfterSecs` | `1800` | Age before `enforce` reaps stopped unleased VMs |
| `reapOrphanRunningAfterSecs` | `600` | Age before `enforce` reaps running unleased VMs |
| `reapBakeAfterSecs` | `7200` | Age before `enforce` reaps unlocked bake VMs |
| `budget` | `{"mode":"none","stopAtFraction":0.9}` | Optional budget guard configuration |
| `regions` | 7 built-in regions | Map of region aliases to GCE region name and candidate zones |

Set these environment variables to override default paths or the target project:

| Variable | Effect |
| --- | --- |
| `CLOUD_FETCH_CONFIG` | Override path to `config.json` |
| `CLOUD_FETCH_STATE` | Override state directory (`locks/`, `leases/`, `retained/`, budget snapshots) |
| `CLOUD_FETCH_PROJECT` | Override `project` for a single command without modifying `config.json` |
| `CLOUD_FETCH_VM_DIR` | Load guest bake scripts from a local directory instead of the compiled-in `vm/` assets |

## Architecture and roadmap

`cloud-fetch` separates cloud control-plane calls from worker execution, secret handling, and output retrieval:

- `src/provider.rs`: Provider-agnostic `Provider` trait (`create_runner_vm`, `bake_image`, `describe_vm`, `list_managed_vms`, `start_vm_for_recovery`, `stop_vm_by_id_checked`, `delete_vm_by_id_checked`, `query_quotas`, `describe_image`, `delete_image`) and shared VM/image structs.
- `src/gcp.rs`: `GcpProvider` implementation backed by `gcloud` and GCE REST metadata Compare-And-Swap updates during image baking.
- `src/runner.rs`: Worker orchestration, `rsync` staging, RAM-only secret transport, checkpoint scheduling, Spot preemption recovery, and directory-FD output publishing.
- `src/ssh.rs`: Keypair management, Ed25519 host-key wire validation, ephemeral `known_hosts`, and process-group-supervised SSH streaming.
- `src/budget.rs`: Standalone `none`, `gcp-pubsub`, and `command` budget evaluation.
- `src/locks.rs`: Local `flock` leases, bake and budget locks, and 24-hour retention records.
- `src/vm_assets.rs` and `vm/`: Compile-time embedded Debian 13 guest kit (`bake.sh`, `cloud-fetch-exec`, `cloud-fetch-pull-tar`, `cloud-fetch-idle`, `cloud-fetch-keygen`, `cloud-fetch-publish-hostkey`, and systemd units).

v0.1 ships `GcpProvider` for GCP Spot VMs. Future releases (v0.2 and later) can implement `Provider` in `src/provider.rs` for AWS EC2 Spot, Hetzner Cloud, DigitalOcean, or Vultr while reusing the guest image kit, serial-console host-key publishing, RAM-only execution wrapper, checkpointing, and `pull-tar` output pipeline.

## License

MIT. See [LICENSE](LICENSE).
