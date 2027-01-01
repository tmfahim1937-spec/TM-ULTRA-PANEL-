#!/usr/bin/env bash
set -euo pipefail

# TM Node Agent Installer v1.1.4 (Ubuntu 22.04 LTS / 24.04 LTS)
# Non-destructive: never removes existing Docker containers, images, or volumes.
# Security: downloads exact matching release over HTTPS (TLS 1.2+, no redirects),
# verifies SHA-256, JS syntax, and version via static text parsing (never executes
# unverified code), installs atomically with rollback, removes unsafe CAP_FOWNER
# drop-in overrides, grants only CAP_CHOWN (with SupplementaryGroups=1000) to the
# systemd service, verifies CapEff=0x1 on upgrade, and safely restarts on upgrades.

AGENT_DIR="/opt/tm-node-agent"
CONFIG_DIR="/etc/tm-node-agent"
SERVERS_ROOT="/var/lib/tm-hosting/servers"
NETWORK_NAME="tm-isolated-net"
SERVICE_FILE="/etc/systemd/system/tm-node-agent.service"
DROPIN_DIR="/etc/systemd/system/tm-node-agent.service.d"
BACKUP_DROPIN_DIR="/etc/tm-node-agent/removed-dropins"

echo "=== TM HOSTING — TM Node Agent Installer v1.1.4 ==="

if [[ $EUID -ne 0 ]]; then
  echo "ERROR: Run this installer with sudo/root privileges."
  exit 1
fi

if [[ -f /etc/os-release ]]; then
  # shellcheck disable=SC1091
  source /etc/os-release
  echo "Detected OS: ${PRETTY_NAME:-unknown}"
  if [[ "${ID:-}" != "ubuntu" || ( "${VERSION_ID:-}" != "22.04" && "${VERSION_ID:-}" != "24.04" ) ]]; then
    echo "WARNING: Officially tested on Ubuntu 22.04 and 24.04. Proceeding cautiously."
  fi
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: Docker Engine is not installed yet."
  echo "Run step 3 first: curl -fsSL https://get.docker.com | sudo sh"
  exit 1
fi

systemctl enable --now docker
echo "Docker Engine: $(docker --version)"

if ! command -v node >/dev/null 2>&1 || [[ "$(node -v | sed 's/v//' | cut -d. -f1)" -lt 20 ]]; then
  echo "Installing Node.js 20 LTS..."
  apt-get update -y
  apt-get install -y ca-certificates curl gnupg
  curl -fsSL --proto '=https' --tlsv1.2 https://deb.nodesource.com/setup_20.x | bash -
  apt-get install -y nodejs
fi
echo "Node.js: $(node -v)"

if ! command -v sha256sum >/dev/null 2>&1; then
  echo "ERROR: sha256sum utility is required for integrity verification."
  exit 1
fi

mkdir -p "$AGENT_DIR" "$CONFIG_DIR" "$SERVERS_ROOT"
chown root:root "$AGENT_DIR" "$CONFIG_DIR" "$SERVERS_ROOT"
chmod 750 "$AGENT_DIR"
chmod 700 "$CONFIG_DIR"
chmod 750 "$SERVERS_ROOT"

TMP_AGENT=""
TMP_MANIFEST=""
cleanup() {
  [[ -n "$TMP_AGENT" && -f "$TMP_AGENT" ]] && rm -f "$TMP_AGENT"
  [[ -n "$TMP_MANIFEST" && -f "$TMP_MANIFEST" ]] && rm -f "$TMP_MANIFEST"
}
trap cleanup EXIT

EXPECTED_SHA256="${TM_AGENT_SHA256:-}"
EXPECTED_VERSION=""

if [[ -n "${TM_CONTROL_PLANE_URL:-}" ]]; then
  BASE_URL="${TM_CONTROL_PLANE_URL%/}"
  if [[ "$BASE_URL" != https://* ]]; then
    echo "ERROR: TM_CONTROL_PLANE_URL must use HTTPS (got: $BASE_URL)."
    exit 1
  fi
  if [[ "$BASE_URL" == *"@"* || "$BASE_URL" == *"?"* || "$BASE_URL" == *"#"* || "$BASE_URL" =~ [[:space:]] ]]; then
    echo "ERROR: TM_CONTROL_PLANE_URL must not contain credentials, query strings, fragments, or whitespace."
    exit 1
  fi

  TMP_MANIFEST="$(mktemp "$AGENT_DIR/.manifest.XXXXXX")"
  TMP_AGENT="$(mktemp "$AGENT_DIR/.agent.XXXXXX.mjs")"

  echo "Fetching release manifest from ${BASE_URL}/api/infra/agent-manifest.json..."
  curl --fail --show-error --silent \
    --proto '=https' --tlsv1.2 --max-redirs 0 \
    --connect-timeout 10 --max-time 30 \
    --retry 3 --retry-delay 2 \
    "${BASE_URL}/api/infra/agent-manifest.json" -o "$TMP_MANIFEST"

  MANIFEST_PARSED="$(node -e '
    const fs = require("node:fs");
    const m = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    if (!m || m.name !== "tm-node-agent" || !/^[a-f0-9]{64}$/.test(m.sha256 || "") || !/^\d+\.\d+\.\d+$/.test(m.version || "")) {
      process.exit(1);
    }
    console.log(m.sha256 + " " + m.version);
  ' "$TMP_MANIFEST")" || {
    echo "ERROR: Invalid agent release manifest received from control plane."
    exit 1
  }

  MANIFEST_SHA256="${MANIFEST_PARSED%% *}"
  EXPECTED_VERSION="${MANIFEST_PARSED#* }"

  if [[ -n "$EXPECTED_SHA256" && "$EXPECTED_SHA256" != "$MANIFEST_SHA256" ]]; then
    echo "ERROR: Pinned TM_AGENT_SHA256 does not match control plane manifest."
    exit 1
  fi
  EXPECTED_SHA256="$MANIFEST_SHA256"

  echo "Downloading tm-node-agent v${EXPECTED_VERSION} over HTTPS..."
  curl --fail --show-error --silent \
    --proto '=https' --tlsv1.2 --max-redirs 0 \
    --connect-timeout 10 --max-time 60 \
    --retry 3 --retry-delay 2 \
    "${BASE_URL}/api/infra/agent.mjs" -o "$TMP_AGENT"
elif [[ -f "./agent.mjs" && -f "./agent.mjs.sha256" ]]; then
  echo "Using verified local agent.mjs alongside agent.mjs.sha256..."
  TMP_AGENT="$(mktemp "$AGENT_DIR/.agent.XXXXXX.mjs")"
  cp "./agent.mjs" "$TMP_AGENT"
  EXPECTED_SHA256="$(awk '{print $1}' ./agent.mjs.sha256 | head -n1)"
  if [[ ! "$EXPECTED_SHA256" =~ ^[a-f0-9]{64}$ ]]; then
    echo "ERROR: Invalid SHA-256 format in ./agent.mjs.sha256."
    exit 1
  fi
else
  echo "ERROR: TM_CONTROL_PLANE_URL (HTTPS) is required to download and verify agent.mjs."
  echo "Alternatively, provide both ./agent.mjs and ./agent.mjs.sha256 in the current directory."
  exit 1
fi

ACTUAL_SHA256="$(sha256sum "$TMP_AGENT" | awk '{print $1}')"
if [[ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]]; then
  echo "ERROR: SHA-256 verification failed for agent.mjs!"
  echo "  Expected: $EXPECTED_SHA256"
  echo "  Actual:   $ACTUAL_SHA256"
  exit 1
fi
echo "SHA-256 verified: $ACTUAL_SHA256"

if ! node --check "$TMP_AGENT"; then
  echo "ERROR: Downloaded agent.mjs failed Node.js syntax check."
  exit 1
fi

# Safe static text parsing — NEVER executes/imports the downloaded file
REPORTED_VERSION="$(node -e '
  const fs = require("node:fs");
  const src = fs.readFileSync(process.argv[1], "utf8");
  const m = src.match(/^export\s+const\s+AGENT_VERSION\s*=\s*[\x27"](\d+\.\d+\.\d+)[\x27"];?$/m);
  if (!m) process.exit(1);
  console.log(m[1]);
' "$TMP_AGENT")" || {
  echo "ERROR: Could not statically parse AGENT_VERSION from agent.mjs."
  exit 1
}

if [[ -n "$EXPECTED_VERSION" && "$REPORTED_VERSION" != "$EXPECTED_VERSION" ]]; then
  echo "ERROR: Agent version mismatch (manifest: $EXPECTED_VERSION, file: $REPORTED_VERSION)."
  exit 1
fi
echo "Release version statically verified: v${REPORTED_VERSION}"

WAS_ACTIVE=0
if systemctl is-active --quiet tm-node-agent 2>/dev/null; then
  WAS_ACTIVE=1
fi

HAS_PREV=0
if [[ -f "$AGENT_DIR/agent.mjs" ]]; then
  cp -p "$AGENT_DIR/agent.mjs" "$AGENT_DIR/agent.mjs.prev"
  chmod 750 "$AGENT_DIR/agent.mjs.prev"
  HAS_PREV=1
fi

chown root:root "$TMP_AGENT"
chmod 750 "$TMP_AGENT"
mv -f "$TMP_AGENT" "$AGENT_DIR/agent.mjs"
TMP_AGENT=""

if ! docker network inspect "$NETWORK_NAME" >/dev/null 2>&1; then
  echo "Creating isolated Docker bridge network: $NETWORK_NAME"
  docker network create \
    --driver bridge \
    --opt com.docker.network.bridge.enable_icc=false \
    "$NETWORK_NAME"
else
  echo "Isolated Docker network '$NETWORK_NAME' already exists (preserved)."
fi

cat > "$SERVICE_FILE" <<'UNIT'
[Unit]
Description=TM HOSTING Independent Node Agent
After=network-online.target docker.service
Wants=network-online.target
Requires=docker.service

[Service]
Type=simple
WorkingDirectory=/opt/tm-node-agent
ExecStart=/usr/bin/node /opt/tm-node-agent/agent.mjs
Restart=always
RestartSec=5
RestartPreventExitStatus=78
Environment=TM_AGENT_CONFIG=/etc/tm-node-agent/config.json
Environment=TM_DOCKER_SOCKET=/var/run/docker.sock
Environment=TM_SERVERS_ROOT=/var/lib/tm-hosting/servers
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
LockPersonality=true
RestrictSUIDSGID=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
SystemCallArchitectures=native
CapabilityBoundingSet=CAP_CHOWN
AmbientCapabilities=
SupplementaryGroups=1000
ReadWritePaths=/var/lib/tm-hosting /etc/tm-node-agent /var/run/docker.sock

[Install]
WantedBy=multi-user.target
UNIT

# Remove legacy/unsafe permissions.conf drop-in that adds CAP_FOWNER
if [[ -f "$DROPIN_DIR/permissions.conf" ]]; then
  mkdir -p "$BACKUP_DROPIN_DIR"
  chmod 700 "$BACKUP_DROPIN_DIR"
  ARCHIVED_DROPIN="$BACKUP_DROPIN_DIR/permissions.conf.$(date +%Y%m%d%H%M%S).bak"
  cp -p "$DROPIN_DIR/permissions.conf" "$ARCHIVED_DROPIN"
  chmod 600 "$ARCHIVED_DROPIN"
  rm -f "$DROPIN_DIR/permissions.conf"
  echo "Removed unsafe systemd drop-in $DROPIN_DIR/permissions.conf (archived disabled copy to $ARCHIVED_DROPIN)."
fi

# Audit any remaining systemd drop-ins so unsafe capability/privilege overrides cannot persist
if [[ -d "$DROPIN_DIR" ]]; then
  shopt -s nullglob
  for dropin in "$DROPIN_DIR"/*.conf; do
    if grep -Eqi 'CAP_FOWNER|CAP_DAC_OVERRIDE|CAP_DAC_READ_SEARCH|CAP_SYS_ADMIN|NoNewPrivileges[[:space:]]*=[[:space:]]*(false|no|0)|AmbientCapabilities[[:space:]]*=[[:space:]]*[^[:space:]]' "$dropin"; then
      echo "ERROR: Unsafe systemd drop-in override detected in $dropin."
      echo "Remove or fix this file to preserve the CAP_CHOWN-only least-privilege policy, then re-run install.sh."
      exit 1
    fi
    if grep -Eq '^[[:space:]]*CapabilityBoundingSet[[:space:]]*=' "$dropin"; then
      if grep -Eqv '^[[:space:]]*CapabilityBoundingSet[[:space:]]*=[[:space:]]*CAP_CHOWN[[:space:]]*$' <(grep -E '^[[:space:]]*CapabilityBoundingSet[[:space:]]*=' "$dropin"); then
        echo "ERROR: Unauthorized CapabilityBoundingSet override detected in $dropin (only CAP_CHOWN is permitted)."
        exit 1
      fi
    fi
  done
  shopt -u nullglob
fi

systemctl daemon-reload
echo "Installed hardened systemd unit at $SERVICE_FILE"

if [[ $WAS_ACTIVE -eq 1 ]]; then
  echo "Restarting running tm-node-agent service for upgrade..."
  if systemctl restart tm-node-agent && sleep 2 && systemctl is-active --quiet tm-node-agent; then
    MAIN_PID="$(systemctl show -p MainPID --value tm-node-agent 2>/dev/null || echo 0)"
    if [[ "$MAIN_PID" =~ ^[0-9]+$ && "$MAIN_PID" -gt 0 && -r "/proc/$MAIN_PID/status" ]]; then
      CAP_EFF_RAW="$(awk '/^CapEff:/{print $2}' "/proc/$MAIN_PID/status" | tr -d '[:space:]')"
      CAP_EFF_NORM="$(printf '%s' "$CAP_EFF_RAW" | tr 'A-F' 'a-f' | sed 's/^0*//')"
      if [[ "$CAP_EFF_NORM" != "1" ]]; then
        echo "ERROR: Post-upgrade capability check failed for PID $MAIN_PID: expected CapEff=0x1 (CAP_CHOWN only), got 0x${CAP_EFF_RAW:-unknown}."
        echo "Check 'systemctl cat tm-node-agent' and '/etc/systemd/system/tm-node-agent.service.d/' for overrides."
        if [[ $HAS_PREV -eq 1 ]]; then
          echo "Rolling back to previous agent.mjs..."
          mv -f "$AGENT_DIR/agent.mjs.prev" "$AGENT_DIR/agent.mjs"
          systemctl restart tm-node-agent || true
        fi
        exit 1
      fi
      echo "Capability check verified: PID $MAIN_PID has CapEff=0x${CAP_EFF_RAW} (CAP_CHOWN only)."
    fi
    echo "Upgrade successful: tm-node-agent v${REPORTED_VERSION} is active."
  else
    echo "ERROR: tm-node-agent failed to restart after upgrade."
    if [[ $HAS_PREV -eq 1 ]]; then
      echo "Rolling back to previous agent.mjs..."
      mv -f "$AGENT_DIR/agent.mjs.prev" "$AGENT_DIR/agent.mjs"
      systemctl restart tm-node-agent || true
    fi
    systemctl status tm-node-agent --no-pager || true
    exit 1
  fi
elif [[ -f "$CONFIG_DIR/config.json" ]]; then
  echo "Existing registration config found. Run 'sudo systemctl enable --now tm-node-agent' to start."
fi

echo "No inbound agent ports or Docker TCP ports (2375/2376) are needed."
echo "Next steps:"
echo "  1. Generate a 15-minute one-time registration token in the TM HOSTING VPS Setup Wizard."
echo "  2. Run: read -rsp 'Token: ' TM_REGISTRATION_TOKEN && echo && sudo TM_REGISTRATION_TOKEN=\"\$TM_REGISTRATION_TOKEN\" node /opt/tm-node-agent/agent.mjs --register --panel=\"https://YOUR_PANEL\" --name=\"node-01\" && unset TM_REGISTRATION_TOKEN"
echo "  3. Start service: sudo systemctl enable --now tm-node-agent"
