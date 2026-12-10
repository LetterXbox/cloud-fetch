#!/bin/bash
set -euo pipefail

if [[ $(id -u) -ne 0 ]]; then
    echo "bake: must run as root" >&2
    exit 1
fi

here=$(dirname -- "$(realpath -- "$0")")
runner_key=""
idle_seconds="240"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --runner-key)
            [[ $# -ge 2 ]] || { echo "bake: missing value for --runner-key" >&2; exit 2; }
            runner_key=$2
            shift 2
            ;;
        --idle-seconds)
            [[ $# -ge 2 ]] || { echo "bake: missing value for --idle-seconds" >&2; exit 2; }
            idle_seconds=$2
            shift 2
            ;;
        *)
            echo "bake: unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [[ -z $runner_key || ! -f $runner_key || -L $runner_key ]]; then
    echo "bake: --runner-key must point to a regular public key file" >&2
    exit 2
fi

if [[ ! $idle_seconds =~ ^[0-9]+$ ]] || (( idle_seconds < 30 || idle_seconds > 3600 )); then
    echo "bake: --idle-seconds must be between 30 and 3600" >&2
    exit 2
fi

validated_key=$(/usr/bin/python3 -I - "$runner_key" <<'PY'
import base64, re, struct, sys
from pathlib import Path

path = Path(sys.argv[1])
data = path.read_bytes()
if len(data) == 0 or len(data) > 1024:
    raise SystemExit("invalid key size")
lines = [line.strip() for line in data.decode("ascii").splitlines() if line.strip()]
if len(lines) != 1:
    raise SystemExit("key file must contain exactly one public key line")
parts = lines[0].split()
if len(parts) not in (2, 3) or parts[0] != "ssh-ed25519":
    raise SystemExit("key must be ssh-ed25519 without key options")
raw = base64.b64decode(parts[1].encode("ascii"), validate=True)
if len(raw) != 51:
    raise SystemExit("invalid ssh-ed25519 wire length")
type_len = struct.unpack(">I", raw[0:4])[0]
if type_len != 11 or raw[4:15] != b"ssh-ed25519":
    raise SystemExit("invalid ssh-ed25519 wire type")
key_len = struct.unpack(">I", raw[15:19])[0]
if key_len != 32:
    raise SystemExit("invalid ssh-ed25519 key payload length")
comment = parts[2] if len(parts) == 3 else "cloud-fetch-runner"
if not re.fullmatch(r"[A-Za-z0-9_.@:-]{1,128}", comment):
    raise SystemExit("invalid key comment")
print(f"{parts[0]} {parts[1]} {comment}")
PY
)

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
    ca-certificates \
    curl \
    iproute2 \
    jq \
    poppler-utils \
    python3 \
    python3-pip \
    python3-venv \
    rsync \
    unzip \
    xz-utils

dl_dir=$(mktemp -d /var/tmp/cloud-fetch-dl.XXXXXX)
trap 'rm -rf "$dl_dir"' EXIT

UV_VERSION="0.13.9"
UV_SHA256="a7fbaff2b9a271d85c1bdb540941090fd1ce011797b4abeb48e4dcd39c2471d5"
curl -fsSL -o "$dl_dir/uv.tar.gz" \
    "https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/uv-x86_64-unknown-linux-gnu.tar.gz"
echo "${UV_SHA256}  ${dl_dir}/uv.tar.gz" | sha256sum -c -
tar -xzf "$dl_dir/uv.tar.gz" -C "$dl_dir"
install -o root -g root -m 0755 "$dl_dir/uv-x86_64-unknown-linux-gnu/uv" /usr/local/bin/uv
install -o root -g root -m 0755 "$dl_dir/uv-x86_64-unknown-linux-gnu/uvx" /usr/local/bin/uvx

NODE_VERSION="22.23.5"
NODE_SHA256="cdeb8670a0c81f51b4dc4ac61919f9b1ad917b304bf8221eb939570663d240f8"
curl -fsSL -o "$dl_dir/node.tar.xz" \
    "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz"
echo "${NODE_SHA256}  ${dl_dir}/node.tar.xz" | sha256sum -c -
rm -rf "/usr/local/lib/node-v${NODE_VERSION}"
mkdir -p "/usr/local/lib/node-v${NODE_VERSION}"
tar -xJf "$dl_dir/node.tar.xz" --strip-components=1 -C "/usr/local/lib/node-v${NODE_VERSION}"
ln -sfn "/usr/local/lib/node-v${NODE_VERSION}/bin/node" /usr/local/bin/node
ln -sfn "/usr/local/lib/node-v${NODE_VERSION}/bin/npm" /usr/local/bin/npm
ln -sfn "/usr/local/lib/node-v${NODE_VERSION}/bin/npx" /usr/local/bin/npx

if ! id -u runner >/dev/null 2>&1; then
    useradd --create-home --home-dir /home/runner --shell /bin/bash --user-group runner
else
    usermod --home /home/runner --shell /bin/bash -G "" runner
fi
passwd -l runner >/dev/null 2>&1 || true
install -d -o runner -g runner -m 0700 /home/runner/work
install -d -o runner -g runner -m 0700 /home/runner/.cache/uv

mapfile -t runner_groups < <(id -nG runner | tr ' ' '\n')
if [[ ${#runner_groups[@]} -ne 1 || ${runner_groups[0]} != "runner" ]]; then
    echo "bake: runner retains unexpected groups: ${runner_groups[*]}" >&2
    exit 1
fi

install -d -o root -g root -m 0755 /etc/ssh/authorized_keys
printf '%s\n' "$validated_key" > /etc/ssh/authorized_keys/runner
chown root:root /etc/ssh/authorized_keys/runner
chmod 0644 /etc/ssh/authorized_keys/runner

cat > /etc/ssh/sshd_config.d/50-cloud-fetch-runner.conf <<'EOF'
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
HostKey /etc/ssh/ssh_host_ed25519_key
ClientAliveInterval 30
ClientAliveCountMax 3
MaxSessions 20
MaxStartups 20:30:60
AllowUsers runner

Match User runner
    AuthorizedKeysFile /etc/ssh/authorized_keys/%u
    AllowTcpForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    AllowStreamLocalForwarding no
    GatewayPorts no
    PermitTunnel no
    PermitUserRC no
EOF
chown root:root /etc/ssh/sshd_config.d/50-cloud-fetch-runner.conf
chmod 0644 /etc/ssh/sshd_config.d/50-cloud-fetch-runner.conf

sshd -t
effective_sshd=$(sshd -T -C user=runner,host=localhost,addr=127.0.0.1)
/usr/bin/python3 -I - "$effective_sshd" <<'PY'
import sys
lines = {}
for raw in sys.argv[1].splitlines():
    parts = raw.strip().split(None, 1)
    if len(parts) == 2:
        lines[parts[0].lower()] = parts[1].strip().lower()
expected = {
    "authorizedkeysfile": "/etc/ssh/authorized_keys/%u",
    "allowtcpforwarding": "no",
    "allowagentforwarding": "no",
    "x11forwarding": "no",
    "allowstreamlocalforwarding": "no",
    "gatewayports": "no",
    "permittunnel": "no",
    "permituserrc": "no",
    "permitrootlogin": "no",
    "passwordauthentication": "no",
}
for k, want in expected.items():
    got = lines.get(k)
    if got != want:
        raise SystemExit(f"bake: sshd setting mismatch for {k}: got {got!r}, want {want!r}")
PY

cat > /etc/default/instance_configs.cfg.template <<'EOF'
[AccountManager]
disable = true

[Accounts]
deprovision_remove = false

[Daemons]
accounts_daemon = false

[InstanceSetup]
set_host_keys = false
EOF
cp -f /etc/default/instance_configs.cfg.template /etc/default/instance_configs.cfg
chmod 0644 /etc/default/instance_configs.cfg

install -o root -g root -m 0755 "$here/cloud-fetch-exec" /usr/local/bin/cloud-fetch-exec
install -o root -g root -m 0755 "$here/cloud-fetch-pull-tar" /usr/local/bin/cloud-fetch-pull-tar
install -o root -g root -m 0755 "$here/cloud-fetch-idle" /usr/local/bin/cloud-fetch-idle
install -o root -g root -m 0755 "$here/cloud-fetch-keygen" /usr/local/bin/cloud-fetch-keygen
install -o root -g root -m 0755 "$here/cloud-fetch-publish-hostkey" /usr/local/bin/cloud-fetch-publish-hostkey

install -o root -g root -m 0644 "$here/cloud-fetch-idle.service" /etc/systemd/system/cloud-fetch-idle.service
install -o root -g root -m 0644 "$here/cloud-fetch-idle.timer" /etc/systemd/system/cloud-fetch-idle.timer
install -o root -g root -m 0644 "$here/cloud-fetch-keygen.service" /etc/systemd/system/cloud-fetch-keygen.service
install -o root -g root -m 0644 "$here/cloud-fetch-publish-hostkey.service" /etc/systemd/system/cloud-fetch-publish-hostkey.service
printf 'CLOUD_FETCH_IDLE_SECONDS=%s\n' "$idle_seconds" > /etc/default/cloud-fetch-idle
chmod 0644 /etc/default/cloud-fetch-idle

systemctl daemon-reload
systemctl enable cloud-fetch-keygen.service cloud-fetch-publish-hostkey.service cloud-fetch-idle.timer

if command -v sudo >/dev/null 2>&1; then
    sudo_out=$(sudo -l -U runner 2>&1 || true)
    if ! grep -qi "not allowed to run sudo" <<<"$sudo_out"; then
        echo "bake: runner appears to hold sudo privileges: $sudo_out" >&2
        exit 1
    fi
fi

apt-get clean
rm -rf /var/lib/apt/lists/*
rm -rf "$dl_dir"
rm -f /etc/sudoers.d/google_sudoers
rm -rf /home/fetchops/.ssh
rm -f /etc/ssh/ssh_host_*
truncate -s 0 /etc/machine-id
if [[ -f /var/lib/dbus/machine-id ]]; then
    truncate -s 0 /var/lib/dbus/machine-id
fi
sync

echo "baked: python=$(python3 --version) uv=$(uv --version) node=$(node --version) pdftotext=$(command -v pdftotext)"
