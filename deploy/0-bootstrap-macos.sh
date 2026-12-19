#!/usr/bin/env bash
# One-shot macOS bootstrap script for safe-server-ops-skill (idempotent).
# Integrates:
#   1. Create hidden non-login user 'sshops' & group 'opsclients'
#   2. Prepare isolated directories & permissions
#   3. Build (if needed) & install zero-dependency Rust binaries (opsd, ops-approve, opsctl)
#   4. Generate dedicated AI SSH keys under /Users/sshops/.ssh/ (if missing)
#   5. Initialize /Users/sshops/.local/config/opsd/{opsd.conf,.ssh-servers.env,policy.yaml} (if missing)
#   6. Link progressive Skill into ~/.gemini/config/skills/safe-server-ops
#   7. Install & start/restart launchd service com.local.safe-server-opsd
set -euo pipefail

usage() {
    cat <<'EOF'
Usage:
  sudo ./deploy/0-bootstrap-macos.sh [options] [daily_username]
  sudo ./deploy/0-bootstrap-macos.sh --launchd-only

Options:
  --launchd-only   Only install, reload and check the single opsd LaunchDaemon
  --skip-launchd   Do not install/start the launchd service yet
  --skip-skill     Do not symlink the Skill into ~/.gemini/config/skills/safe-server-ops
  -h, --help       Show this help message
EOF
}

SKIP_LAUNCHD=0
LAUNCHD_ONLY=0
SKIP_SKILL=0
DAILY_USER=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --launchd-only) LAUNCHD_ONLY=1; shift ;;
        --skip-launchd) SKIP_LAUNCHD=1; shift ;;
        --skip-skill) SKIP_SKILL=1; shift ;;
        -h|--help) usage; exit 0 ;;
        -*) echo "ERROR: Unknown option: $1" >&2; usage >&2; exit 1 ;;
        *) DAILY_USER="$1"; shift ;;
    esac
done

if [[ "$LAUNCHD_ONLY" == 1 && ( "$SKIP_LAUNCHD" == 1 || "$SKIP_SKILL" == 1 || -n "$DAILY_USER" ) ]]; then
    echo "ERROR: Use --launchd-only on its own." >&2
    exit 1
fi

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "ERROR: Please run this script with sudo." >&2
    usage >&2
    exit 1
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

install_launchd() {
    local PATH=/usr/bin:/bin:/usr/sbin:/sbin
    local label=com.local.safe-server-opsd
    local src="$SCRIPT_DIR/$label.plist" dst="/Library/LaunchDaemons/$label.plist"
    local job="system/$label" run=/var/run/sshops
    local program uid gid pid previous="" i

    # Preflight before replacing a working job. Only use system tools here.
    plutil -lint "$src"
    if [[ ! -x /usr/bin/ruby ]]; then
        echo "ERROR: The launchd job requires macOS system Ruby at /usr/bin/ruby." >&2
        return 1
    fi
    program=$(plutil -extract ProgramArguments.5 raw -o - "$src")
    /usr/bin/env -i /usr/bin/ruby --disable=all -c -e "$program"
    uid=$(id -u sshops)
    gid=$(dscl . -read /Groups/opsclients PrimaryGroupID | awk '{print $2}')
    if [[ ! "$uid" =~ ^[1-9][0-9]*$ || ! "$gid" =~ ^[1-9][0-9]*$ ||
          -L "$dst" || -d "$dst" || -L "$run" || ( -e "$run" && ! -d "$run" ) ]]; then
        echo "ERROR: Invalid service identity, plist destination or socket directory." >&2
        return 1
    fi

    install -o root -g wheel -m 644 "$src" "$dst"
    if launchctl print "$job" >/dev/null 2>&1; then
        launchctl bootout "$job"
        for ((i=0; i<40; i++)); do
            if ! launchctl print "$job" >/dev/null 2>&1; then break; fi
            sleep 0.25
        done
        if launchctl print "$job" >/dev/null 2>&1; then
            echo "ERROR: Timed out unloading $job." >&2
            return 1
        fi
    fi
    launchctl bootstrap system "$dst"

    # Check the live process and its two bound Unix sockets, including custom paths.
    for ((i=0; i<30; i++)); do
        sleep 0.5
        pid=$(launchctl print "$job" | awk '$1 == "pid" && $2 == "=" {print $3}')
        if [[ "$pid" =~ ^[1-9][0-9]*$ && "$pid" == "$previous" ]] &&
           ps -p "$pid" -o uid=,gid=,ucomm= |
               awk -v uid="$uid" -v gid="$gid" '$1 == uid && $2 == gid && $3 == "opsd" {ok=1} END {exit !ok}' &&
           lsof -nP -a -p "$pid" -U -Fn | awk '/^n\// {n++} END {exit n < 2}'; then
            echo "  opsd (PID $pid, sshops:opsclients) is running with both sockets."
            return 0
        fi
        previous=$pid
    done
    echo "ERROR: opsd did not become ready. Inspect 'sudo launchctl print $job' and opsd.stderr.log." >&2
    return 1
}

if [[ "$LAUNCHD_ONLY" == 1 ]]; then
    install_launchd
    exit 0
fi

if [[ -z "$DAILY_USER" ]]; then
    DAILY_USER="${SUDO_USER:-}"
fi
if [[ -z "$DAILY_USER" || "$DAILY_USER" == "root" ]]; then
    echo "ERROR: Please specify your daily non-root macOS username." >&2
    usage >&2
    exit 1
fi

REPO_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
OPS_USER="sshops"
OPS_GROUP="opsclients"
OPS_HOME="/Users/${OPS_USER}"
DAILY_HOME=$(dscl . -read "/Users/${DAILY_USER}" NFSHomeDirectory | awk '{print $2}')
DAILY_GROUP=$(id -gn "$DAILY_USER")

echo "==> Step 1/7: Ensure hidden restricted user '${OPS_USER}' & group '${OPS_GROUP}'"
"${SCRIPT_DIR}/1-create-sshops-user.sh" "$DAILY_USER"

echo "==> Step 2/7: Ensure isolated directories & permissions"
"${SCRIPT_DIR}/2-setup-macos-isolation.sh" "$DAILY_USER"

echo "==> Step 3/7: Install zero-dependency Rust binaries (opsd, ops-approve, opsctl)"
"${SCRIPT_DIR}/3-install.sh" "$DAILY_USER"

echo "==> Step 4/7: Ensure dedicated AI SSH keys exist under ${OPS_HOME}/.ssh/"
OPS_KEY="${OPS_HOME}/.ssh/id_ed25519_ai_ops"
SYNC_KEY="${OPS_HOME}/.ssh/id_ed25519_ai_rrsync"
KNOWN_HOSTS="${OPS_HOME}/.ssh/known_hosts"

if [[ ! -f "$OPS_KEY" ]]; then
    sudo -u "$OPS_USER" ssh-keygen -t ed25519 -N "" -C "ai-ops" -f "$OPS_KEY"
else
    echo "  Keeping existing ${OPS_KEY}"
fi
if [[ ! -f "$SYNC_KEY" ]]; then
    sudo -u "$OPS_USER" ssh-keygen -t ed25519 -N "" -C "ai-rrsync" -f "$SYNC_KEY"
else
    echo "  Keeping existing ${SYNC_KEY}"
fi
if [[ ! -f "$KNOWN_HOSTS" ]]; then
    install -m 600 -o "$OPS_USER" -g "$OPS_GROUP" /dev/null "$KNOWN_HOSTS"
fi
chown "${OPS_USER}:${OPS_GROUP}" "$OPS_KEY" "${OPS_KEY}.pub" "$SYNC_KEY" "${SYNC_KEY}.pub" "$KNOWN_HOSTS"
chmod 600 "$OPS_KEY" "$SYNC_KEY" "$KNOWN_HOSTS"
chmod 644 "${OPS_KEY}.pub" "${SYNC_KEY}.pub"

echo "==> Step 5/7: Initialize config templates under ${OPS_HOME}/.local/config/opsd/ (if missing)"
CFG_DIR="${OPS_HOME}/.local/config/opsd"
copy_if_missing() {
    local src="$1" dst="$2"
    if [[ ! -f "$dst" ]]; then
        cp "$src" "$dst"
        echo "  Created ${dst} from template"
    else
        echo "  Keeping existing ${dst}"
    fi
    chown "${OPS_USER}:${OPS_GROUP}" "$dst"
    chmod 600 "$dst"
}
copy_if_missing "${SCRIPT_DIR}/opsd.example.conf"       "${CFG_DIR}/opsd.conf"
copy_if_missing "${SCRIPT_DIR}/ssh-servers.example.env" "${CFG_DIR}/.ssh-servers.env"
copy_if_missing "${SCRIPT_DIR}/policy.example.yaml"     "${CFG_DIR}/policy.yaml"

if [[ "$SKIP_SKILL" -eq 0 ]]; then
    echo "==> Step 6/7: Link progressive Skill for '${DAILY_USER}'"
    SKILL_PARENT="${DAILY_HOME}/.gemini/config/skills"
    install -d -m 755 -o "$DAILY_USER" -g "$DAILY_GROUP" "${DAILY_HOME}/.gemini" "${DAILY_HOME}/.gemini/config" "$SKILL_PARENT"
    ln -sfn "${REPO_DIR}/skills/safe-server-ops" "${SKILL_PARENT}/safe-server-ops"
    chown -h "${DAILY_USER}:${DAILY_GROUP}" "${SKILL_PARENT}/safe-server-ops"
    echo "  Linked ${SKILL_PARENT}/safe-server-ops -> ${REPO_DIR}/skills/safe-server-ops"
else
    echo "==> Step 6/7: Skipped Skill symlink (--skip-skill)"
fi

if [[ "$SKIP_LAUNCHD" -eq 0 ]]; then
    echo "==> Step 7/7: Register & start launchd daemon com.local.safe-server-opsd"
    install_launchd
else
    echo "==> Step 7/7: Skipped launchd setup (--skip-launchd)"
fi

echo ""
echo "=================================================================="
echo "Bootstrap complete! Your AI public keys (for remote server setup):"
echo "------------------------------------------------------------------"
echo "[AI Ops Key] (logs / docker / config):"
cat "${OPS_KEY}.pub"
echo ""
echo "[AI Rsync Key] (file sync):"
cat "${SYNC_KEY}.pub"
echo "=================================================================="
cat <<EOF

Next steps:
  1. Register your real production server & trust its SSH host key:
       sudo ./deploy/4-add-server.sh
  2. Edit whitelist policies (logs, docker containers, configs, sync_targets):
       sudo vim ${CFG_DIR}/policy.yaml
       sudo launchctl kickstart -k system/com.local.safe-server-opsd
  3. On your production server (works with an existing user OR a new user):
       sudo ./remote/install-remote-gate.sh --user <remote_user> --ops-pubkey "<AI Ops Key>"
  4. Verify isolation in a terminal:
       opsctl capabilities
EOF
