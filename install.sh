#!/usr/bin/env bash
# =============================================================================
#  Tiscord — ez-mode installer (Linux + Docker)
#
#  One command, fresh server, working Tiscord with HTTPS + voice:
#
#    curl -fsSL https://raw.githubusercontent.com/TiscordRust/server/main/install.sh | sudo bash
#
#  Re-running the same command later UPDATES an existing install (your .env,
#  database and uploads are kept).
#
#  Every prompt can be pre-answered with an environment variable, e.g.:
#
#    curl -fsSL .../install.sh | sudo TISCORD_DOMAIN=chat.example.com TISCORD_YES=1 bash
#
#  Variables:
#    TISCORD_BRANCH        git branch to deploy                (default: main)
#    TISCORD_REPO          git repository                      (default: GitHub repo)
#    TISCORD_DIR           install directory                   (default: /opt/tiscord)
#    TISCORD_ROLE          standalone | primary | replica | edge | hybrid | core
#    TISCORD_LOCAL_WEB     core only, 0 (separate) or 1 (local)
#    TISCORD_LOCAL_VOICE   core only, 0 (external) or 1 (local)
#    TISCORD_WEB_ORIGIN    HTTPS origin of a separate web host
#    TISCORD_PRIMARY_URL   HTTPS origin of Tiscord for edge webhooks
#    TISCORD_NODE_NAME     optional server display name
#    TISCORD_NODE_REGION   optional region label
#    TISCORD_NODE_COUNTRY  optional two-letter country code
#    TISCORD_MODE          tls | http                          (default: tls)
#    TISCORD_PORT          Tiscord HTTP/WS port                 (default: 8080)
#    TISCORD_DOMAIN        domain with optional :TLS-port (also use on LIVEKIT_DOMAIN); empty = free <ip>.sslip.io domain
#    LIVEKIT_METRICS_PORT optional loopback-only Prometheus port for tiscord traffic
#    LIVEKIT_UDP_START     first of 101 consecutive UDP ports (default: 50000)
#    LIVEKIT_DOMAIN        voice domain                        (default: lk.<TISCORD_DOMAIN>)
#    TISCORD_ADMIN_USER    first owner account                 (default: admin)
#    TISCORD_ADMIN_PASS    owner password                      (default: random)
#    TISCORD_IMAGE         server image                        (default: <GHCR_MIRROR>/tiscordrust/server:<branch>)
#    TISCORD_WEB_IMAGE     web client image                    (default: <GHCR_MIRROR>/tiscordrust/client-web:<branch>)
#    GHCR_MIRROR           GitHub registry host or mirror      (default: ghcr.io; Iran: ghcr-mirror.liara.ir or focker.ir/ghcr.io)
#    TISCORD_BUILD_LOCAL=1 force building from source instead of pulling the prebuilt image
#    DOCKER_MIRROR         Docker Hub mirror, e.g. https://docker.arvancloud.ir
#    TISCORD_SKIP_SWAP=1   don't create a swap file on low-RAM machines
#    TISCORD_YES=1         never ask, use defaults
# =============================================================================
set -Eeuo pipefail

TISCORD_REPO="${TISCORD_REPO:-https://github.com/TiscordRust/server.git}"
TISCORD_BRANCH="${TISCORD_BRANCH:-main}"
export TISCORD_WEB_CONTEXT="${TISCORD_WEB_CONTEXT:-https://github.com/TiscordRust/client.git#$TISCORD_BRANCH:apps/ui}"
TISCORD_DIR="${TISCORD_DIR:-/opt/tiscord}"
TISCORD_ROLE="${TISCORD_ROLE:-}"
TISCORD_PRIMARY_URL="${TISCORD_PRIMARY_URL:-}"
TISCORD_MODE="${TISCORD_MODE:-}"
TISCORD_PORT="${TISCORD_PORT:-}"
TISCORD_DOMAIN="${TISCORD_DOMAIN:-}"
LIVEKIT_DOMAIN="${LIVEKIT_DOMAIN:-}"
TISCORD_ADMIN_USER="${TISCORD_ADMIN_USER:-}"
TISCORD_ADMIN_PASS="${TISCORD_ADMIN_PASS:-}"
GHCR_MIRROR="${GHCR_MIRROR:-}"; GHCR_MIRROR="${GHCR_MIRROR#https://}"; GHCR_MIRROR="${GHCR_MIRROR#http://}"; GHCR_MIRROR="${GHCR_MIRROR%/}"
TISCORD_UPDATE="${TISCORD_UPDATE:-all}"
TISCORD_BUILD_LOCAL="${TISCORD_BUILD_LOCAL:-0}"
DOCKER_MIRROR="${DOCKER_MIRROR:-}"
TISCORD_SKIP_SWAP="${TISCORD_SKIP_SWAP:-0}"
TISCORD_YES="${TISCORD_YES:-0}"

# ----------------------------------------------------------------------------- ui
if [ -t 1 ]; then
  C_R=$'\033[31m'; C_G=$'\033[32m'; C_Y=$'\033[33m'; C_B=$'\033[34m'; C_C=$'\033[36m'; C_BOLD=$'\033[1m'; C_0=$'\033[0m'
else
  C_R=; C_G=; C_Y=; C_B=; C_C=; C_BOLD=; C_0=
fi
STAGE="Startup"
step()  { STAGE="$*"; printf '\n%s==>%s %s%s%s\n' "$C_B" "$C_0" "$C_BOLD" "$*" "$C_0"; }
info()  { printf '    %s\n' "$*"; }
ok()    { printf '    %s✔%s %s\n' "$C_G" "$C_0" "$*"; }
warn()  { printf '    %s!%s %s\n' "$C_Y" "$C_0" "$*" >&2; }
die()   { printf '\n%s✖ %s%s\n' "$C_R" "$*" "$C_0" >&2; exit 1; }
trap 'die "Failed during $STAGE (line $LINENO). Check the error above, then retry with the same settings."' ERR

HAS_TTY=0
if [ "$TISCORD_YES" != "1" ] && { : </dev/tty; } 2>/dev/null; then HAS_TTY=1; fi

# ask "Question" "default" -> echoes answer (reads from the terminal even under curl | bash)
ask() {
  local q="$1" def="${2:-}" ans=""
  if [ "$HAS_TTY" = "1" ]; then
    if [ -n "$def" ]; then printf '    %s?%s %s [%s]: ' "$C_C" "$C_0" "$q" "$def" >/dev/tty
    else printf '    %s?%s %s: ' "$C_C" "$C_0" "$q" >/dev/tty; fi
    if [ "${3:-}" = secret ]; then
      IFS= read -rs ans </dev/tty || true
      printf '\n' >/dev/tty
    else
      IFS= read -r ans </dev/tty || true
    fi
  fi
  printf '%s' "${ans:-$def}"
}
have() { command -v "$1" >/dev/null 2>&1; }
rand_hex() { openssl rand -hex "$1"; }
rand_pass() { local s; s="$(openssl rand -base64 32 | tr -dc 'A-Za-z0-9')"; printf '%s' "${s:0:20}"; }

# ------------------------------------------------------------------- preflight
preflight() {
  step "Host checks"
  [ "$(id -u)" -eq 0 ] || die "Please run as root, e.g.:  curl -fsSL <url>/install.sh | sudo bash"
  [ "$(uname -s)" = "Linux" ] || die "This installer supports Linux only (on Windows use WSL2 or a Linux VPS)."

  case "$(uname -m)" in
    x86_64|amd64|aarch64|arm64) ok "Architecture: $(uname -m)" ;;
    *) die "Unsupported CPU architecture: $(uname -m) (need x86_64 or arm64)" ;;
  esac

  OS_ID=unknown; OS_NAME="Linux"
  if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    OS_ID="${ID:-unknown}"; OS_NAME="${PRETTY_NAME:-$OS_ID}"
  fi
  ok "OS: $OS_NAME"

  if have apt-get; then PKG=apt
  elif have dnf; then PKG=dnf
  elif have yum; then PKG=yum
  elif have pacman; then PKG=pacman
  elif have zypper; then PKG=zypper
  elif have apk; then PKG=apk
  else PKG=none; warn "No known package manager found; make sure git, curl, openssl and Docker are installed."
  fi

  local mem_mb swap_mb disk_gb
  mem_mb=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
  swap_mb=$(awk '/SwapTotal/ {print int($2/1024)}' /proc/meminfo)
  mkdir -p "$(dirname "$TISCORD_DIR")"
  disk_gb=$(df -Pk "$(dirname "$TISCORD_DIR")" | awk 'NR==2 {print int($4/1024/1024)}')
  ok "RAM: ${mem_mb} MB, swap: ${swap_mb} MB, free disk: ${disk_gb} GB"
  [ "$disk_gb" -ge 6 ] || warn "Less than 6 GB free disk. The first build needs ~5 GB (Rust + Node images)."
  MEM_MB=$mem_mb; SWAP_MB=$swap_mb
}

# ----------------------------------------------------------------- packages
pkg_install() {
  case "$PKG" in
    apt)    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" >/dev/null ;;
    dnf)    dnf install -y -q "$@" >/dev/null ;;
    yum)    yum install -y -q "$@" >/dev/null ;;
    pacman) pacman -Sy --noconfirm --needed "$@" >/dev/null ;;
    zypper) zypper -n -q install "$@" >/dev/null ;;
    apk)    apk add -q "$@" >/dev/null ;;
    *)      return 1 ;;
  esac
}

install_base() {
  step "Prerequisites"
  local need=()
  for b in git curl openssl python3; do have "$b" || need+=("$b"); done
  if [ "${#need[@]}" -gt 0 ]; then
    [ "$PKG" = apt ] && DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null
    pkg_install "${need[@]}" ca-certificates || die "Could not install: ${need[*]}"
  fi
  ok "git, curl and openssl are ready"
}

ensure_swap() {
  # The Rust release build is memory hungry; tiny VPSes get OOM-killed without swap.
  [ "$TISCORD_SKIP_SWAP" = "1" ] && return 0
  local total=$((MEM_MB + SWAP_MB))
  [ "$total" -ge 3500 ] && return 0
  [ -e /swapfile ] && return 0
  step "Low memory (${total} MB) — creating a 4 GB swap file so the build doesn't crash"
  if fallocate -l 4G /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=4096 status=none; then
    chmod 600 /swapfile
    mkswap /swapfile >/dev/null && swapon /swapfile
    grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
    ok "Swap enabled (/swapfile)"
  else
    warn "Could not create swap; the build may fail on machines with < 2 GB RAM."
  fi
}

# ------------------------------------------------------------------- docker
configure_docker_mirror() {
  [ -n "$DOCKER_MIRROR" ] || return 0
  step "Configuring Docker registry mirror: $DOCKER_MIRROR"
  mkdir -p /etc/docker
  if [ -s /etc/docker/daemon.json ] && ! grep -q registry-mirrors /etc/docker/daemon.json; then
    if have python3; then
      cp /etc/docker/daemon.json /etc/docker/daemon.json.bak
      python3 - "$DOCKER_MIRROR" <<'PY'
import json, sys
p = "/etc/docker/daemon.json"
d = json.load(open(p))
d["registry-mirrors"] = [sys.argv[1]]
json.dump(d, open(p, "w"), indent=2)
PY
    else
      warn "/etc/docker/daemon.json already exists; add \"registry-mirrors\": [\"$DOCKER_MIRROR\"] manually."
      return 0
    fi
  elif [ ! -s /etc/docker/daemon.json ]; then
    if have python3; then
      python3 -c 'import json, sys; print(json.dumps({"registry-mirrors": [sys.argv[1]]}, indent=2))' "$DOCKER_MIRROR" > /etc/docker/daemon.json
    else
      printf '{\n  "registry-mirrors": ["%s"]\n}\n' "${DOCKER_MIRROR//\"/}" > /etc/docker/daemon.json
    fi
  fi
  if have systemctl; then systemctl restart docker 2>/dev/null || true; fi
  ok "Mirror configured"
}

install_docker() {
  step "Docker and Compose"
  if have docker && docker compose version >/dev/null 2>&1; then
    ok "Docker $(docker --version | awk '{print $3}' | tr -d ,) with Compose is already installed"
  else
    if ! have docker; then
      info "Trying the official Docker install script (get.docker.com)…"
      local tmp_dir
      tmp_dir="$(mktemp -d)"
      chmod 700 "$tmp_dir"
      if curl -fsSL --max-time 60 https://get.docker.com -o "$tmp_dir/get-docker.sh" && sh "$tmp_dir/get-docker.sh" >"$tmp_dir/get-docker.log" 2>&1; then
        rm -rf "$tmp_dir"
        ok "Docker installed from download.docker.com"
      else
        rm -rf "$tmp_dir"
        warn "Official Docker repo unreachable (common on restricted networks). Falling back to distro packages…"
        case "$PKG" in
          apt)    apt-get update -qq >/dev/null
                  pkg_install docker.io || die "Could not install docker.io"
                  pkg_install docker-compose-v2 || pkg_install docker-compose-plugin || true ;;
          dnf|yum) pkg_install moby-engine docker-compose || pkg_install docker docker-compose-plugin || die "Could not install Docker" ;;
          pacman) pkg_install docker docker-compose || die "Could not install Docker" ;;
          zypper) pkg_install docker docker-compose || die "Could not install Docker" ;;
          apk)    pkg_install docker docker-cli-compose || die "Could not install Docker" ;;
          *)      die "Install Docker manually (https://docs.docker.com/engine/install/) and re-run." ;;
        esac
      fi
    fi
    if ! docker compose version >/dev/null 2>&1; then
      info "Installing the Docker Compose plugin from GitHub…"
      local arch; arch="$(uname -m)"; [ "$arch" = arm64 ] && arch=aarch64; [ "$arch" = amd64 ] && arch=x86_64
      mkdir -p /usr/local/lib/docker/cli-plugins
      curl -fsSL --max-time 120 "https://github.com/docker/compose/releases/latest/download/docker-compose-linux-${arch}" \
        -o /usr/local/lib/docker/cli-plugins/docker-compose || die "Could not download Docker Compose"
      chmod +x /usr/local/lib/docker/cli-plugins/docker-compose
    fi
  fi
  if have systemctl; then systemctl enable --now docker >/dev/null 2>&1 || true
  elif have rc-service; then rc-update add docker default >/dev/null 2>&1 || true; rc-service docker start >/dev/null 2>&1 || true
  fi
  configure_docker_mirror
  docker info >/dev/null 2>&1 || die "Docker is installed but the daemon is not running (try: systemctl status docker)"
  ok "Docker Compose $(docker compose version --short 2>/dev/null || echo ready)"
}

# --------------------------------------------------------------------- code
fetch_code() {
  step "Getting Tiscord ($TISCORD_BRANCH branch) into $TISCORD_DIR"
  if [ -d "$TISCORD_DIR/.git" ]; then
    # The host agent runs an operator-approved, already staged commit. Never
    # resolve a moving branch or discard local changes during this operation.
    if [ -n "${TISCORD_APPROVED_COMMIT:-}" ]; then
      [[ "$TISCORD_APPROVED_COMMIT" =~ ^[0-9a-f]{40}$ ]] || die "Invalid release"
      [ "$(git -C "$TISCORD_DIR" rev-parse "$TISCORD_APPROVED_COMMIT^{commit}")" = "$TISCORD_APPROVED_COMMIT" ] || die "Missing release"
      [ -z "$(git -C "$TISCORD_DIR" status --porcelain --untracked-files=no)" ] || die "Modified checkout"
      git -C "$TISCORD_DIR" merge --ff-only "$TISCORD_APPROVED_COMMIT"
      [ "$(git -C "$TISCORD_DIR" rev-parse HEAD)" = "$TISCORD_APPROVED_COMMIT" ] || die "Wrong revision"
      return
    fi
    # Older installs follow the original monorepo, now the desktop client.
    case "$(git -C "$TISCORD_DIR" remote get-url origin)" in
      https://github.com/MatinDehghanian/Tiscord|https://github.com/MatinDehghanian/Tiscord.git|https://github.com/TiscordRust/client|https://github.com/TiscordRust/client.git)
        git -C "$TISCORD_DIR" remote set-url origin "$TISCORD_REPO" ;;
    esac
    git -C "$TISCORD_DIR" fetch --depth 1 origin "$TISCORD_BRANCH" -q
    git -C "$TISCORD_DIR" checkout -q -B "$TISCORD_BRANCH" FETCH_HEAD
    git -C "$TISCORD_DIR" reset -q --hard FETCH_HEAD
    ok "Updated to $(git -C "$TISCORD_DIR" rev-parse --short HEAD)"
  else
    [ -e "$TISCORD_DIR" ] && [ -n "$(ls -A "$TISCORD_DIR" 2>/dev/null)" ] && die "$TISCORD_DIR exists and is not a Tiscord checkout"
    git clone -q --depth 1 --branch "$TISCORD_BRANCH" "$TISCORD_REPO" "$TISCORD_DIR"
    ok "Cloned $(git -C "$TISCORD_DIR" rev-parse --short HEAD)"
  fi
  DEPLOY="$TISCORD_DIR/deploy"
}

# ------------------------------------------------------------------- config
public_ip() {
  local ip=""
  for u in https://api.ipify.org https://ifconfig.me/ip https://icanhazip.com https://ipv4.icanhazip.com; do
    ip="$(curl -4 -fsS --max-time 6 "$u" 2>/dev/null | tr -d '[:space:]')" || true
    [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && { printf '%s' "$ip"; return 0; }
  done
  (hostname -I 2>/dev/null || true) | awk '{print $1}'
}

resolve_ip() { (getent ahostsv4 "$1" 2>/dev/null || true) | awk 'NR==1 {print $1}'; }

env_get() { grep -E "^$1=" "$DEPLOY/.env" 2>/dev/null | tail -n1 | cut -d= -f2- || true; }

env_set() {
  local key="$1" val="$2" file="$DEPLOY/.env" tmp
  tmp="$(mktemp "$DEPLOY/.env.XXXXXX")"
  chmod 600 "$tmp"
  if TISCORD_ENV_KEY="$key" TISCORD_ENV_VAL="$val" awk '
    BEGIN { k = ENVIRON["TISCORD_ENV_KEY"]; v = ENVIRON["TISCORD_ENV_VAL"]; found = 0 }
    index($0, k "=") == 1 { print k "=" v; found = 1; next }
    { print }
    END { if (!found) print k "=" v }
  ' "$file" > "$tmp" && mv -f "$tmp" "$file"; then
    return 0
  fi
  rm -f "$tmp"
  return 1
}

describe_role() {
  case "$1" in
    core) info "Core API + database + admin. Optional local web and voice (TISCORD_LOCAL_WEB=1, TISCORD_LOCAL_VOICE=1)." ;;
    standalone) info "Standalone Server — web, API, local database, uploads and LiveKit." ;;
    primary) info "Primary Server — full stack with local LiveKit. Replication and regional routing are not enabled." ;;
    replica) info "Full Replica Node — fenced standby with verified uploads and manual handoff." ;;
    edge) info "Edge Node — dedicated LiveKit and HTTPS only. No chat, files, web client or database. Use tiscord peer init for enrollment." ;;
    hybrid) info "Hybrid Node — regional chat, files and audio for approved devices during an outage." ;;
    *) die "Use TISCORD_ROLE=standalone, core, primary, replica, edge or hybrid." ;;
  esac
}

has_web() { [[ "$TISCORD_ROLE" != core || "${TISCORD_LOCAL_WEB:-0}" = 1 ]]; }
has_voice() { [[ "$TISCORD_ROLE" != core || "${TISCORD_LOCAL_VOICE:-0}" = 1 ]]; }

select_core() {
  local files=docker-compose.core.yml
  if [ -f "$DEPLOY/.env" ]; then
    TISCORD_LOCAL_WEB="$(env_get TISCORD_LOCAL_WEB)"
    TISCORD_LOCAL_VOICE="$(env_get TISCORD_LOCAL_VOICE)"
    TISCORD_WEB_ORIGIN="$(env_get TISCORD_WEB_ORIGIN)"
    [ -n "$(env_get TISCORD_JWT_SECRET)" ] || die "Restore the core .env before updating."
  else
    TISCORD_LOCAL_WEB="${TISCORD_LOCAL_WEB:-$(ask "Serve the web client here? 1=yes, 0=no" 0)}"
    TISCORD_LOCAL_VOICE="${TISCORD_LOCAL_VOICE:-$(ask "Run LiveKit here? 1=yes, 0=no" 0)}"
    TISCORD_WEB_ORIGIN="${TISCORD_WEB_ORIGIN:-}"
    if ! has_web && [ -z "$TISCORD_WEB_ORIGIN" ]; then
      TISCORD_WEB_ORIGIN="$(ask "External HTTPS web origin (blank for desktop only)" "")"
    fi
  fi
  [[ "$TISCORD_LOCAL_WEB$TISCORD_LOCAL_VOICE" =~ ^[01][01]$ ]] || die "Local component flags must be 0 or 1."
  if [ -n "$TISCORD_WEB_ORIGIN" ]; then
    TISCORD_WEB_ORIGIN="${TISCORD_WEB_ORIGIN%/}"
    [[ "$TISCORD_WEB_ORIGIN" = https://* ]] && valid_endpoint "${TISCORD_WEB_ORIGIN#https://}" ||
      die "TISCORD_WEB_ORIGIN must be one HTTPS origin without a path."
  fi
  if has_web; then files+=:docker-compose.with-web.yml
  else
    case "$TISCORD_UPDATE" in
      web) die "Update the web client on its own host." ;;
      both) TISCORD_UPDATE=server ;;
    esac
  fi
  if has_voice; then files+=:docker-compose.with-voice.yml; fi
  if [ -f "$DEPLOY/.env" ]; then
    [ "$(env_get COMPOSE_FILE)" = "$files" ] || die "Core flags and COMPOSE_FILE disagree. Check deploy/.env."
  fi
  if [ "${TISCORD_MODE:-tls}" != tls ]; then die "Core requires TLS."; fi
  export COMPOSE_FILE="$files"
  TISCORD_MODE=tls
}

select_role() {
  local saved="" choice
  LIVEKIT_METRICS_PORT="${LIVEKIT_METRICS_PORT:-}"
  LIVEKIT_UDP_START="${LIVEKIT_UDP_START:-50000}"
  if [ -f "$DEPLOY/.env" ]; then
    LIVEKIT_UDP_START="$(env_get LIVEKIT_UDP_START)"
    LIVEKIT_UDP_START="${LIVEKIT_UDP_START:-50000}"
    LIVEKIT_METRICS_PORT="$(env_get LIVEKIT_METRICS_PORT)"
    saved="$(env_get TISCORD_ROLE)"
    saved="${saved:-standalone}"
    TISCORD_ROLE="${TISCORD_ROLE:-$saved}"
    if [ "$saved" != "$TISCORD_ROLE" ]; then
      [[ "$saved/$TISCORD_ROLE/$TISCORD_UPDATE" = standalone/primary/all ]] ||
        die "Existing role is $saved. Use a separate host for a different deployment."
    fi
  elif [ -e "$DEPLOY/livekit.generated.yaml" ]; then
    die "Missing deploy/.env for an existing installation. Restore it from backup before continuing."
  elif [ -z "$TISCORD_ROLE" ]; then
    step "Choose a deployment role"
    info "1   Standalone  ·  complete server with local voice (default)"
    info "2   Primary     ·  full server, local voice, optional replication"
    info "3   Replica     ·  standby copy with controlled handoff"
    info "4   Edge        ·  media only, requires a separate API host"
    info "5   Hybrid      ·  regional outage room for approved devices"
    info "6   Core        ·  API and storage, optional local web and voice"
    choice="$(ask "Role" 1)"
    case "$choice" in
      1) TISCORD_ROLE=standalone ;; 2) TISCORD_ROLE=primary ;;
      3) TISCORD_ROLE=replica ;; 4) TISCORD_ROLE=edge ;;
      5) TISCORD_ROLE=hybrid ;; 6) TISCORD_ROLE=core ;; *) die "Pick a role from 1 to 6." ;;
    esac
  fi
  if [ -n "$LIVEKIT_METRICS_PORT" ]; then
    [[ "$LIVEKIT_METRICS_PORT" =~ ^[1-9][0-9]{3,4}$ ]] && (( LIVEKIT_METRICS_PORT >= 1024 && LIVEKIT_METRICS_PORT <= 65535 )) ||
      die "LIVEKIT_METRICS_PORT must be 1024–65535."
  fi
  [[ "$LIVEKIT_UDP_START" =~ ^[1-9][0-9]{3,4}$ ]] && (( LIVEKIT_UDP_START >= 1024 && LIVEKIT_UDP_START <= 65435 )) ||
    die "LIVEKIT_UDP_START must be 1024–65435 (101 consecutive UDP ports)."
  describe_role "$TISCORD_ROLE"
  case "$TISCORD_ROLE" in
    core) select_core ;;
    replica)
      [ "$TISCORD_UPDATE" = all ] || die "Use the full installer for replica preparation."
      [ -z "$saved" ] || die "Replica already configured. Manage writer changes with replica.py."
      ;;
    edge|hybrid)
      [ "$TISCORD_UPDATE" = all ] || die "An edge has no server or web client. Use tiscord update all."
      [ "${TISCORD_MODE:-tls}" = tls ] || die "Edge requires TLS."
      TISCORD_MODE=tls
      if [ -n "$saved" ]; then
        TISCORD_PRIMARY_URL="$(env_get TISCORD_PRIMARY_URL)"
        LIVEKIT_DOMAIN="$(env_get LIVEKIT_DOMAIN)"
        [ "$(env_get COMPOSE_FILE)" = "docker-compose.$TISCORD_ROLE.yml" ] &&
          [ "$(env_get COMPOSE_PROJECT_NAME)" = "tiscord-$TISCORD_ROLE" ] &&
          [ -n "$(env_get LIVEKIT_API_KEY)" ] && [ -n "$(env_get LIVEKIT_API_SECRET)" ] &&
          [ -n "$LIVEKIT_DOMAIN" ] && [ -n "$TISCORD_PRIMARY_URL" ] ||
          die "Incomplete edge config. Restore deploy/.env from backup."
      fi
      TISCORD_PRIMARY_URL="${TISCORD_PRIMARY_URL:-$(ask "Primary HTTPS origin (https://chat.example.com)")}"
      TISCORD_PRIMARY_URL="${TISCORD_PRIMARY_URL%/}"
      LIVEKIT_DOMAIN="${LIVEKIT_DOMAIN:-$(ask "DNS name for this LiveKit edge (lk.example.com)")}"
      [[ "$TISCORD_PRIMARY_URL" = https://* ]] && valid_endpoint "${TISCORD_PRIMARY_URL#https://}" ||
        die "TISCORD_PRIMARY_URL must be https:// followed by a DNS name."
      valid_endpoint "$LIVEKIT_DOMAIN" || die "Use a DNS name with optional :port for LIVEKIT_DOMAIN."
      local primary_host="${TISCORD_PRIMARY_URL#https://}" media_host="${LIVEKIT_DOMAIN%%:*}"
      primary_host="${primary_host%%:*}"
      [[ "${primary_host,,}" != "${media_host,,}" ]] || die "Use distinct primary and edge domains."
      export COMPOSE_FILE="docker-compose.$TISCORD_ROLE.yml" COMPOSE_PROJECT_NAME="tiscord-$TISCORD_ROLE"
      ;;
    *)
      local cf; cf="$(env_get COMPOSE_FILE)"
      [[ "$cf" != docker-compose.edge.yml && "$cf" != docker-compose.hybrid.yml ]] ||
        die "Edge/Hybrid Compose file in deploy/.env. Check the deployment role."
      ;;
  esac
}

valid_domain() {
  local LC_ALL=C label='[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?'
  [[ ${#1} -le 253 && "$1" =~ ^($label\.)+[a-zA-Z]{2,63}$ ]]
}

valid_endpoint() {
  valid_domain "${1%%:*}" || return 1
  [[ "$1" == *:* ]] || return 0
  local port="${1#*:}"
  [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && (( port <= 65535 && port != 80 && port != 7880 && port != 7881 ))
}

tls_port() {
  if ! has_voice; then
    if [[ "$TISCORD_DOMAIN" = *:* ]]; then printf '%s' "${TISCORD_DOMAIN##*:}"; else printf 443; fi
    return
  fi
  if [[ "$LIVEKIT_DOMAIN" = *:* ]]; then printf '%s' "${LIVEKIT_DOMAIN##*:}"; else printf 443; fi
}

# Offer an alternate port before persisting a fresh install. Never take over another service.
choose_tls_listener() {
  [ "$HAS_TTY" = 1 ] && [[ "$LIVEKIT_DOMAIN" != *:* ]] && have ss || return 0
  [ -n "$(ss -ltnH 'sport = :443' 2>/dev/null)" ] || return 0
  warn "Port 443 is busy. Keep the existing service and use another HTTPS port, or use your own proxy."
  local port
  port="$(ask "HTTPS port (enter 443 for an existing proxy)" 8443)"
  [ "$port" != 443 ] || return 0
  valid_endpoint "$LIVEKIT_DOMAIN:$port" || die "Invalid HTTPS port."
  [ -z "$(ss -ltnH "sport = :$port" 2>/dev/null)" ] || die "TCP $port is already in use."
  LIVEKIT_DOMAIN="$LIVEKIT_DOMAIN:$port"
  if [[ "$TISCORD_ROLE" != edge && "$TISCORD_ROLE" != hybrid ]]; then TISCORD_DOMAIN="$TISCORD_DOMAIN:$port"; fi
}

configure_edge() {
  if [ -f "$DEPLOY/.env" ]; then
    chmod 600 "$DEPLOY/.env"
    ok "Keeping existing LiveKit credentials and endpoints"
    return
  fi
  choose_tls_listener
  local key secret
  key="tiscord$(rand_hex 4)"
  secret="$(rand_hex 32)"
  umask 077
  cat > "$DEPLOY/.env" <<EOF
TISCORD_ROLE=$TISCORD_ROLE
COMPOSE_FILE=docker-compose.$TISCORD_ROLE.yml
COMPOSE_PROJECT_NAME=tiscord-$TISCORD_ROLE
COMPOSE_PROFILES=tls
TISCORD_MODE=tls
TISCORD_PRIMARY_URL=$TISCORD_PRIMARY_URL
LIVEKIT_DOMAIN=$LIVEKIT_DOMAIN
TISCORD_LOOPBACK=1
LIVEKIT_UDP_START=$LIVEKIT_UDP_START
LIVEKIT_METRICS_PORT=$LIVEKIT_METRICS_PORT
LIVEKIT_URL=wss://$LIVEKIT_DOMAIN
LIVEKIT_HTTP_URL=https://$LIVEKIT_DOMAIN
LIVEKIT_API_KEY=$key
LIVEKIT_API_SECRET=$secret
EOF
  umask 022
  ok "Wrote $DEPLOY/.env for $TISCORD_ROLE"
}

# Follow the deployment branch for managed tags. Preserve custom images and version pins.
configure_images() {
  local registry="${GHCR_MIRROR:-ghcr.io}" saved key repo image
  saved="$(env_get TISCORD_IMAGE)"
  if [ -z "$GHCR_MIRROR" ] && [[ "$saved" =~ ^(.+)/(tiscordrust/server|matindehghanian/tiscord):[^:/]+$ ]]; then
    registry="${BASH_REMATCH[1]}"
  fi
  for key in TISCORD_IMAGE TISCORD_WEB_IMAGE; do
    repo=tiscordrust/server
    if [ "$key" = TISCORD_WEB_IMAGE ]; then repo=tiscordrust/client-web; fi
    saved="$(env_get "$key")"
    # Migrate only managed, floating tags. Leave explicit versions pinned.
    case "$key:$saved" in
      TISCORD_IMAGE:*/matindehghanian/tiscord:main|TISCORD_IMAGE:*/matindehghanian/tiscord:dev)
        saved="${saved%/matindehghanian/tiscord:*}/$repo:${saved##*:}" ;;
      TISCORD_WEB_IMAGE:*/matindehghanian/tiscord-web:main|TISCORD_WEB_IMAGE:*/matindehghanian/tiscord-web:dev)
        saved="${saved%/matindehghanian/tiscord-web:*}/$repo:${saved##*:}" ;;
    esac
    image="${!key:-}"
    if [ -z "$image" ]; then
      case "$saved" in
        "") image="$registry/$repo:${TISCORD_BRANCH//\//-}" ;;
        */"$repo":main|*/"$repo":dev) image="${GHCR_MIRROR:-${saved%/$repo:*}}/$repo:${TISCORD_BRANCH//\//-}" ;;
        *) image="$saved" ;;
      esac
    fi
    printf -v "$key" '%s' "$image"
    if [ "$FRESH" = 0 ] && [ "$(env_get "$key")" != "$image" ]; then
      env_set "$key" "$image"
      ok "$key set to $image"
    fi
  done
}

configure_port() {
  local saved_port="${1:-8080}"
  TISCORD_PORT="${TISCORD_PORT:-$saved_port}"
  if ! [[ "$TISCORD_PORT" =~ ^[1-9][0-9]{0,4}$ ]] || (( TISCORD_PORT > 65535 )); then
    die "TISCORD_PORT must be a number from 1 to 65535."
  fi
  export TISCORD_PORT
}

configure() {
  step "Deployment settings"
  if [[ "$TISCORD_ROLE" = edge || "$TISCORD_ROLE" = hybrid ]]; then
    configure_edge
    local expected actual
    expected="$(public_ip)"
    actual="$(resolve_ip "${LIVEKIT_DOMAIN%%:*}")"
    if [ -n "$expected" ] && [ "$actual" = "$expected" ]; then ok "$LIVEKIT_DOMAIN → $actual"
    else warn "Check edge DNS. Expected ${expected:-this host}, resolved ${actual:-nothing}."; fi
    return
  fi
  if [ -f "$DEPLOY/.env" ] && { [ "$TISCORD_ROLE" = core ] || grep -q '^LIVEKIT_API_KEY=' "$DEPLOY/.env"; }; then
    chmod 600 "$DEPLOY/.env"
    ok "Existing configuration found ($DEPLOY/.env) — keeping it"
    TISCORD_MODE="$(env_get TISCORD_MODE)"; TISCORD_MODE="${TISCORD_MODE:-tls}"
    TISCORD_DOMAIN="$(env_get TISCORD_DOMAIN)"
    LIVEKIT_DOMAIN="$(env_get LIVEKIT_DOMAIN)"
    TISCORD_ADMIN_USER="$(env_get TISCORD_ADMIN_USER)"
    TISCORD_ADMIN_PASS="$(env_get TISCORD_ADMIN_PASS)"
    PUBLIC_IP="$(env_get TISCORD_SERVER_IP)"
    FRESH=0
    configure_images
    local saved_port
    saved_port="$(env_get TISCORD_PORT)"
    configure_port "$saved_port"
    env_set TISCORD_ROLE "$TISCORD_ROLE"
    if [ "$TISCORD_PORT" != "$saved_port" ]; then
      env_set TISCORD_PORT "$TISCORD_PORT"
      if [ "$TISCORD_MODE" = http ] && [ -n "$PUBLIC_IP" ] &&
        [ "$(env_get TISCORD_PUBLIC_URL)" = "http://${PUBLIC_IP}:${saved_port:-8080}" ]; then
        env_set TISCORD_PUBLIC_URL "http://${PUBLIC_IP}:${TISCORD_PORT}"
      fi
    fi
    return 0
  fi
  FRESH=1
  local field
  for field in "${TISCORD_NODE_NAME:-}" "${TISCORD_NODE_REGION:-}"; do
    [[ "$field" =~ ^[[:alnum:]\ ._-]*$ ]] || die "Use letters, numbers, spaces, dots, _ or - in node labels."
  done
  [[ "${TISCORD_NODE_COUNTRY:-}" =~ ^([A-Za-z]{2})?$ ]] || die "Use a two-letter node country code."
  configure_images
  configure_port

  PUBLIC_IP="$(public_ip)"
  [ -n "$PUBLIC_IP" ] || die "Could not detect this server's IP address"
  ok "Server IP: $PUBLIC_IP"

  if [ "$TISCORD_ROLE" = core ] && [ -z "$TISCORD_DOMAIN" ]; then
    TISCORD_DOMAIN="$(ask "Core API hostname (blank for automatic HTTPS)" "")"
  fi
  if [ -z "$TISCORD_MODE" ]; then
    info ""
    info "Voice & screen share need HTTPS. Choose how people will reach your server:"
    info "  1) HTTPS with a free automatic domain ($(echo "$PUBLIC_IP" | tr . -).sslip.io) — easiest"
    info "  2) HTTPS with my own domain (needs 2 DNS records)"
    info "  3) Plain HTTP on the IP (LAN/testing only — browsers block the mic over HTTP)"
    case "$(ask "Pick 1, 2 or 3" "$([ -n "$TISCORD_DOMAIN" ] && echo 2 || echo 1)")" in
      2) TISCORD_MODE=tls; [ -n "$TISCORD_DOMAIN" ] || TISCORD_DOMAIN="$(ask "Your domain for Tiscord (e.g. chat.example.com)")" ;;
      3) TISCORD_MODE=http ;;
      *) TISCORD_MODE=tls; TISCORD_DOMAIN="" ;;
    esac
  fi

  if [ "$TISCORD_MODE" = tls ]; then
    if ! has_voice; then
      TISCORD_DOMAIN="${TISCORD_DOMAIN:-${PUBLIC_IP//./-}.sslip.io}"
      valid_endpoint "$TISCORD_DOMAIN" || die "Use a DNS hostname for the API."
      LIVEKIT_DOMAIN=""
    elif [ -z "$TISCORD_DOMAIN" ]; then
      local dashed; dashed="$(echo "$PUBLIC_IP" | tr . -)"
      TISCORD_DOMAIN="${dashed}.sslip.io"
      LIVEKIT_DOMAIN="${LIVEKIT_DOMAIN:-lk.${dashed}.sslip.io}"
      ok "Using free domains $TISCORD_DOMAIN + $LIVEKIT_DOMAIN"
    else
      TISCORD_DOMAIN="${TISCORD_DOMAIN#http://}"; TISCORD_DOMAIN="${TISCORD_DOMAIN#https://}"; TISCORD_DOMAIN="${TISCORD_DOMAIN%%/*}"
      [ -n "$LIVEKIT_DOMAIN" ] || LIVEKIT_DOMAIN="$(ask "Domain for voice (LiveKit)" "lk.${TISCORD_DOMAIN}")"
      valid_endpoint "$TISCORD_DOMAIN" && valid_endpoint "$LIVEKIT_DOMAIN" ||
        die "Use DNS names with an optional :port for HTTPS."
      info "Both names need a DNS A record pointing to $PUBLIC_IP (if using Cloudflare: DNS only, grey cloud)."
      local d r
      for d in "$TISCORD_DOMAIN" "$LIVEKIT_DOMAIN"; do
        r="$(resolve_ip "${d%%:*}")"
        if [ "$r" = "$PUBLIC_IP" ]; then ok "$d → $r"
        else warn "$d resolves to '${r:-nothing}', expected $PUBLIC_IP. HTTPS certificates will fail until DNS is fixed."
        fi
      done
    fi
  fi

  if [ "$TISCORD_MODE" = tls ]; then
    if has_voice && [[ "$TISCORD_DOMAIN" != *:* ]]; then choose_tls_listener; fi
    local web_port=443
    if [[ "$TISCORD_DOMAIN" = *:* ]]; then web_port="${TISCORD_DOMAIN##*:}"; fi
    [ "$web_port" = "$(tls_port)" ] || die "Use the same TLS port on the API and LiveKit domains."
    [ "$web_port" != "$TISCORD_PORT" ] || die "TLS and API listener ports must differ."
    [ "${TISCORD_DOMAIN,,}" != "${LIVEKIT_DOMAIN,,}" ] || die "Use separate API and LiveKit domains."
  fi

  local seed=true
  if [ "$TISCORD_ROLE" = replica ]; then
    seed=false
    TISCORD_ADMIN_USER=""
    TISCORD_ADMIN_PASS=""
  else
    if [ -z "$TISCORD_ADMIN_USER" ]; then TISCORD_ADMIN_USER="$(ask "Owner (admin) username" "admin")"; fi
    [[ "$TISCORD_ADMIN_USER" =~ ^[A-Za-z0-9_.-]{2,32}$ ]] || die "Username must be 2-32 chars: letters, digits, _ . -"
    if [ -z "$TISCORD_ADMIN_PASS" ]; then
      TISCORD_ADMIN_PASS="$(ask "Owner password (leave empty to generate a strong one)" "" secret "")"
      [ -n "$TISCORD_ADMIN_PASS" ] || TISCORD_ADMIN_PASS="$(rand_pass)"
    fi
    [ "${#TISCORD_ADMIN_PASS}" -ge 8 ] || die "Password must be at least 8 characters"
    case "$TISCORD_ADMIN_PASS" in *[[:space:]\"\'\$\`\\]*) die "Password must not contain spaces, quotes, \$, \` or \\" ;; esac
  fi

  local lk_key lk_secret livekit_url public_url profiles
  lk_key="tiscord$(rand_hex 4)"
  lk_secret="$(rand_hex 32)"
  if [ "$TISCORD_MODE" = tls ]; then
    livekit_url="wss://${LIVEKIT_DOMAIN}"; public_url="https://${TISCORD_DOMAIN}"; profiles="tls"
  else
    livekit_url="ws://${PUBLIC_IP}:7880"; public_url="http://${PUBLIC_IP}:${TISCORD_PORT}"; profiles=""
  fi

  if ! has_voice; then
    lk_key=""; lk_secret=""; livekit_url=""
  fi
  umask 077
  cat > "$DEPLOY/.env" <<EOF
# Generated by install.sh on $(date -u +%Y-%m-%dT%H:%M:%SZ). Keep this file secret.
# After editing, apply with:  tiscord restart
# To change TISCORD_PORT, run:  TISCORD_PORT=8090 tiscord update
TISCORD_ROLE=$TISCORD_ROLE
TISCORD_MODE=${TISCORD_MODE}
TISCORD_PORT=${TISCORD_PORT}
COMPOSE_PROFILES=${profiles}
TISCORD_IMAGE=${TISCORD_IMAGE}
TISCORD_WEB_IMAGE=${TISCORD_WEB_IMAGE}
TISCORD_SERVER_IP=${PUBLIC_IP}

TISCORD_JWT_SECRET=$(rand_hex 32)
LIVEKIT_API_KEY=${lk_key}
LIVEKIT_API_SECRET=${lk_secret}
LIVEKIT_URL=${livekit_url}
LIVEKIT_HTTP_URL=$(if has_voice; then echo http://127.0.0.1:7880; fi)

TISCORD_DOMAIN=${TISCORD_DOMAIN}
LIVEKIT_DOMAIN=${LIVEKIT_DOMAIN}
TISCORD_LOOPBACK=1
LIVEKIT_UDP_START=$LIVEKIT_UDP_START
LIVEKIT_METRICS_PORT=$LIVEKIT_METRICS_PORT
TISCORD_PUBLIC_URL=${public_url}

TISCORD_NODE_NAME=${TISCORD_NODE_NAME:-}
TISCORD_NODE_REGION=${TISCORD_NODE_REGION:-}
TISCORD_NODE_COUNTRY=${TISCORD_NODE_COUNTRY:-}
TISCORD_SEED_DEFAULT_GUILD=$seed

# Only used on the very first boot (empty database) to create the owner account.
TISCORD_ADMIN_USER=${TISCORD_ADMIN_USER}
TISCORD_ADMIN_PASS=${TISCORD_ADMIN_PASS}
EOF
  if [ "$TISCORD_ROLE" = core ]; then
    cat >> "$DEPLOY/.env" <<EOF
COMPOSE_FILE=$COMPOSE_FILE
TISCORD_LOCAL_WEB=$TISCORD_LOCAL_WEB
TISCORD_LOCAL_VOICE=$TISCORD_LOCAL_VOICE
TISCORD_WEB_ORIGIN=$TISCORD_WEB_ORIGIN
EOF
  fi
  umask 022
  ok "Wrote $DEPLOY/.env (secrets generated)"
}

# Regenerated on every run from .env so LiveKit's key always matches tiscord-server.
write_livekit_config() {
  has_voice || return 0
  local key secret origin binding="" metrics=""
  # Preserve older external proxy deployments that may reach the backend over a private network.
  if [ "$TISCORD_MODE" = tls ] && { [ "${EXTERNAL_PROXY:-0}" = 0 ] || [ "$(env_get TISCORD_LOOPBACK)" = 1 ]; }; then
    binding='bind_addresses: ["127.0.0.1"]'
  fi
  if [ -n "${LIVEKIT_METRICS_PORT:-}" ]; then
    [ -n "$binding" ] || die "LiveKit metrics require loopback binding."
    metrics="prometheus: {port: $LIVEKIT_METRICS_PORT}"
  fi
  if [[ "$TISCORD_ROLE" = edge || "$TISCORD_ROLE" = hybrid ]]; then origin="$TISCORD_PRIMARY_URL"
  else origin="http://127.0.0.1:${TISCORD_PORT}"; fi
  key="$(env_get LIVEKIT_API_KEY)"; secret="$(env_get LIVEKIT_API_SECRET)"
  [ -n "$key" ] && [ -n "$secret" ] || die "LIVEKIT_API_KEY / LIVEKIT_API_SECRET missing in $DEPLOY/.env"
  umask 077
  cat > "$DEPLOY/livekit.generated.yaml" <<EOF
# Generated by install.sh from deploy/.env — do not edit (edit deploy/livekit.yaml for reference only).
port: 7880
$binding
$metrics
rtc:
  tcp_port: 7881
  port_range_start: $LIVEKIT_UDP_START
  port_range_end: $((LIVEKIT_UDP_START + 100))
  use_external_ip: true
keys:
  ${key}: ${secret}
webhook:
  api_key: ${key}
  urls:
    - ${origin}/api/livekit/webhook
EOF
  umask 022
  if [[ "$TISCORD_ROLE" = edge || "$TISCORD_ROLE" = hybrid ]]; then
    chmod 600 "$DEPLOY/livekit.generated.yaml"
    return
  fi
  chmod 600 "$DEPLOY/livekit.generated.yaml"
  if [ "$TISCORD_ROLE" = core ]; then return 0; fi
  cat > "$DEPLOY/docker-compose.override.yml" <<'EOF'
# Generated by install.sh — uses the LiveKit config generated from deploy/.env.
services:
  livekit:
    volumes:
      - ./livekit.generated.yaml:/etc/livekit.yaml:ro
EOF
  if [ -n "$binding" ]; then
    cat >> "$DEPLOY/docker-compose.override.yml" <<'EOF'
  tiscord:
    environment:
      TISCORD_BIND: "127.0.0.1:${TISCORD_PORT:-8080}"
EOF
  fi
  ok "LiveKit config generated"
}

# ------------------------------------------------------------------ network
check_ports() {
  EXTERNAL_PROXY=0
  [ "$TISCORD_MODE" = tls ] || return 0
  if [ -z "$(env_get COMPOSE_PROFILES)" ]; then
    EXTERNAL_PROXY=1
    return 0
  fi
  have ss || return 0
  local p owner
  for p in 80 "$(tls_port)"; do
    owner="$(ss -ltnpH "sport = :$p" 2>/dev/null | grep -o 'users:(("[^"]*' | head -n1 | cut -d'"' -f2 || true)"
    if [ -n "$owner" ] && [ "$owner" != caddy ] && [ "$owner" != docker-proxy ]; then
      warn "Port $p is already used by '$owner'. Caddy needs TCP 80 and $(tls_port). For a shared host, use a free TLS port on both DNS names."
      if has_voice; then warn "Keeping '$owner'. Disabling bundled Caddy. Proxy $LIVEKIT_DOMAIN to 127.0.0.1:7880."; fi
      if [[ "$TISCORD_ROLE" != edge && "$TISCORD_ROLE" != hybrid ]]; then warn "Proxy $TISCORD_DOMAIN to 127.0.0.1:${TISCORD_PORT}."; fi
      env_set COMPOSE_PROFILES ""
      EXTERNAL_PROXY=1
      return 0
    fi
  done
}

open_firewall() {
  step "Firewall and provider rules"
  local tcp=(7881) udp="$LIVEKIT_UDP_START:$((LIVEKIT_UDP_START + 100))"
  if ! has_voice; then tcp=(); udp=""; fi
  if [ "$TISCORD_MODE" = tls ]; then tcp+=(80 "$(tls_port)"); else tcp+=("$TISCORD_PORT" 7880); fi
  if have ufw && [[ "$(ufw status 2>/dev/null || true)" == *"Status: active"* ]]; then
    local p; for p in "${tcp[@]}"; do ufw allow "$p/tcp" >/dev/null; done
    if has_voice; then ufw allow "$udp/udp" >/dev/null; fi
    ok "ufw: allowed tcp ${tcp[*]} ${udp:+and udp ${udp/:/-}}"
  elif have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then
    local p; for p in "${tcp[@]}"; do firewall-cmd -q --permanent --add-port="$p/tcp"; done
    if has_voice; then firewall-cmd -q --permanent --add-port="${udp/:/-}/udp"; fi
    firewall-cmd -q --reload
    ok "firewalld: allowed tcp ${tcp[*]} ${udp:+and udp ${udp/:/-}}"
  else
    ok "No active host firewall detected"
  fi
  info "If your provider has a cloud firewall / security group, allow: tcp ${tcp[*]} ${udp:+and udp ${udp/:/-}}"
}

# ---------------------------------------------------------------- management
render_cli() {
  cat <<EOF
#!/usr/bin/env bash
# Tiscord management helper (installed by install.sh)
set -euo pipefail
DIR="${TISCORD_DIR}"
cd "\$DIR/deploy"
ROLE="$TISCORD_ROLE"
if [ "\$ROLE" = core ]; then
  grep -Fxq 'TISCORD_ROLE=core' .env && grep -q '^COMPOSE_FILE=docker-compose.core.yml' .env ||
    { echo "Restore the core deploy/.env first." >&2; exit 1; }
fi
if [ "\${1:-}" = replica ]; then
  [ "\$ROLE" = primary ] || [ "\$ROLE" = replica ] || exit 1
  exec python3 "\$DIR/scripts/replica.py" agent "\$(docker compose ps -aq tiscord)" status
fi
if [ "\$ROLE" = replica ]; then
  cid="\$(docker compose ps -aq tiscord 2>/dev/null || true)"
  active_mode=""
  if [ -n "\$cid" ]; then
    active_mode="\$(python3 "\$DIR/scripts/replica.py" agent "\$cid" status 2>/dev/null | sed -n 's/.*"mode":[[:space:]]*"\\([^"]*\\)".*/\\1/p' || true)"
  fi
  if [ "\$active_mode" != active ]; then
    case "\${1:-}" in
      status|node|logs|stop) ;;
      *) echo "Use tiscord replica for writer status. Use replica.py handoff to switch hosts." >&2; exit 1 ;;
    esac
  fi
fi
if [ "\${1:-}" = peer ]; then
  shift
  if [[ "\$ROLE" = edge || "\$ROLE" = hybrid ]]; then
    if [ "\${1:-}" = sync ]; then
      shift
      exec python3 "\$DIR/scripts/channel_sync.py" "\$@"
    fi
    exec python3 "\$DIR/scripts/peer.py" "\$@"
  fi
  if [ "\${1:-}" = invite ] && [ -t 1 ]; then
    echo "Pipe the invitation directly to the intended Edge." >&2
    exit 1
  fi
  exec docker compose exec -T -e RUST_LOG=off tiscord tiscord-server peer "\$@"
fi
if [ "\${1:-}" = traffic ]; then
  port="\$(sed -n 's/^LIVEKIT_METRICS_PORT=//p' .env)"
  [[ "\$port" =~ ^[1-9][0-9]{3,4}\$ ]] || { echo "Set LIVEKIT_METRICS_PORT in deploy/.env and reconfigure LiveKit first." >&2; exit 1; }
  curl --noproxy '*' -fsS --max-time 4 "http://127.0.0.1:\$port/metrics" |
    awk -v role="\$ROLE" '
      /^# HELP livekit_/ { livekit=1 }
      /^livekit_packet_bytes[{]/ && /direction="incoming"/ { rx += \$NF }
      /^livekit_packet_bytes[{]/ && /direction="outgoing"/ { tx += \$NF }
      END {
        if (!livekit) exit 1
        printf "%s · LiveKit media since startup · received %.0f B · sent %.0f B\n", role, rx, tx
      }'
  exit
fi
if [[ "\$ROLE" = edge || "\$ROLE" = hybrid ]]; then
  grep -Fxq "TISCORD_ROLE=\$ROLE" .env && grep -Fxq "COMPOSE_FILE=docker-compose.\$ROLE.yml" .env ||
    { echo "Missing or inconsistent edge configuration. Restore deploy/.env first." >&2; exit 1; }
  export COMPOSE_FILE="docker-compose.\$ROLE.yml" COMPOSE_PROJECT_NAME="tiscord-\$ROLE"
  if [ "\$ROLE" = hybrid ] && [ "\${1:-}" = hybrid ]; then
    case "\${2:-status}" in
      auto|pause|isolate|status|review) exec docker compose exec -T regional python3 -B hybrid.py "\${2:-status}" ;;
      *) echo "Use tiscord hybrid [status|review|auto|pause|isolate]" >&2; exit 1 ;;
    esac
  fi
  case "\${1:-help}" in
    update) [ "\${2:-all}" = all ] || { echo "Edge supports only update all." >&2; exit 1; } ;;
    info|node) grep -E '^(TISCORD_ROLE|LIVEKIT_URL|TISCORD_PRIMARY_URL)=' .env; exit ;;
    status|start|stop|restart|logs|uninstall) ;;
    backup) echo "Edge has no Tiscord database or uploads." >&2; exit 1 ;;
    *) echo "Usage: tiscord status | node | traffic | peer | info | logs [livekit|caddy] | start | stop | restart | update all | uninstall"; exit ;;
  esac
fi
case "\${1:-help}" in
  node)     grep -E '^(TISCORD_ROLE|TISCORD_NODE_NAME|TISCORD_NODE_REGION|TISCORD_NODE_COUNTRY|TISCORD_PUBLIC_URL|LIVEKIT_URL)=' .env ;;
  status)   docker compose ps ;;
  logs)     shift; docker compose logs -f --tail=200 "\$@" ;;
  restart)  docker compose up -d --force-recreate ;;
  stop)     docker compose stop ;;
  start)    docker compose up -d ;;
  update)   branch="\$(git -C "\$DIR" rev-parse --abbrev-ref HEAD)"
            if [ "\$branch" = HEAD ] || [ -z "\$branch" ]; then branch="\${TISCORD_BRANCH:-main}"; fi
            installer="\$(mktemp)"
            trap 'rm -f "\$installer"' EXIT
            curl -fsSL "https://raw.githubusercontent.com/TiscordRust/server/\$branch/install.sh" > "\$installer"
            if [ -f .env ] && grep -q '^LIVEKIT_UDP_START=' .env && ! grep -q 'LIVEKIT_UDP_START' "\$installer"; then
              echo "Update stopped. Published installer lacks support for this deployment's network settings." >&2
              exit 1
            fi
            TISCORD_DIR="\$DIR" TISCORD_BRANCH="\$branch" TISCORD_UPDATE="\${2:-all}" TISCORD_YES=1 bash "\$installer" ;;
  backup)   umask 077
            out="\$DIR/backup-\$(date +%Y%m%d-%H%M%S).tar.gz"
            cid="\$(docker compose ps -aq tiscord)"
            vol="\$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}}{{end}}{{end}}' "\$cid" 2>/dev/null || true)"
            vol="\${vol:-deploy_tiscord-data}"
            trap 'docker compose start tiscord >/dev/null 2>&1 || true' EXIT
            docker compose stop tiscord
            docker run --rm -v "\${vol}:/data:ro" -v "\$DIR:/out" alpine tar czf "/out/\$(basename "\$out")" -C /data .
            chmod 600 "\$out"
            docker compose start tiscord
            trap - EXIT
            echo "Backup written to \$out" ;;
  info)     grep -E '^(TISCORD_DOMAIN|LIVEKIT_DOMAIN|TISCORD_PUBLIC_URL|TISCORD_ADMIN_USER|TISCORD_ADMIN_PASS)=' .env ;;
  uninstall) read -r -p "Delete Tiscord, its database and uploads permanently? Type 'yes': " a </dev/tty
            [ "\$a" = yes ] || exit 1
            docker compose --profile tls down -v --rmi local
            rm -rf "\$DIR" /usr/local/bin/tiscord
            echo "Tiscord removed." ;;
  *) cat <<'H'
Usage: tiscord <command>
  replica     inspect writer epoch and last snapshot
  node        show deployment role and endpoints
  peer        invite BACKEND NODE PUBLIC_KEY | list | revoke BACKEND
  peer        sync-grant BACKEND CHANNEL | sync-revoke BACKEND
  peer        hybrid-grant BACKEND TEXT VOICE_OR_DASH USER PUBLIC_KEY
  peer        hybrid-revoke DEVICE | hybrid-disable BACKEND
  traffic     show local LiveKit media byte counters
  status      show containers
  logs [svc]  follow logs (svc: tiscord | web | livekit | caddy)
  restart     apply .env changes / restart everything
  start|stop  start or stop the stack
  update         refresh the full stack and installer (same as update all)
  update both    update the server and web client together, keeping LiveKit and Caddy running
  update web     replace the web client without restarting the server
  update server  update only the API and WebSocket server
  backup      archive the database + uploads
  info        print URL and owner login
  uninstall   remove everything (asks first)
H
  ;;
esac
EOF
}

install_cli() {
  local target="${1:-/usr/local/bin/tiscord}" tmp
  # Replace atomically via a new inode so a running `tiscord update` does not
  # read past its old EOF into the rewritten script.
  tmp="$(mktemp "${target}.XXXXXX")"
  if ! render_cli > "$tmp" || ! chmod 755 "$tmp" || ! mv -f "$tmp" "$target"; then
    rm -f "$tmp"
    die "Failed to install $target"
  fi
  ok "Installed the 'tiscord' command (try: tiscord help)"
}

# --------------------------------------------------------------------- start
prepare_images() {
  local service key image i
  local -a services=("$@") pulls=() builds=()
  if [ "$TISCORD_BUILD_LOCAL" != 1 ]; then
    # Fetch both images in parallel. Keep local builds sequential on small hosts.
    for service in "${services[@]}"; do
      docker compose pull --quiet "$service" &
      pulls+=("$!")
    done
    for i in "${!pulls[@]}"; do
      if ! wait "${pulls[$i]}"; then builds+=("${services[$i]}"); fi
    done
  else
    builds=("${services[@]}")
  fi
  for service in "${builds[@]}"; do
    key=TISCORD_IMAGE
    if [ "$service" = web ]; then key=TISCORD_WEB_IMAGE; fi
    image="${!key:-$(env_get "$key")}"
    if [ -n "$image" ] && [[ "$image" != *":${TISCORD_BRANCH//\//-}" ]]; then
      die "Refusing to replace a pinned image ($image) with a branch build."
    fi
    step "Building $service from source"
    docker compose build "$service" || die "Could not build $service."
  done
}

update_component() {
  cd "$DEPLOY"
  local -a services=()
  if [ "$TISCORD_UPDATE" != web ]; then
    configure_port "$(env_get TISCORD_PORT)"
    services+=(tiscord)
  fi
  if [ "$TISCORD_UPDATE" != server ]; then services+=(web); fi
  prepare_images "${services[@]}"

  # Keep the existing web bundle live until the updated API is ready.
  if [ "$TISCORD_UPDATE" != web ]; then
    docker compose up -d --no-build --no-deps hbbr tiscord
    wait_for_server
    ok "Server updated"
  fi
  if [ "$TISCORD_UPDATE" != server ]; then
    docker compose run --rm --no-deps web
    ok "Web client updated"
  fi
}

start_stack() {
  cd "$DEPLOY"
  if [[ "$TISCORD_ROLE" = edge || "$TISCORD_ROLE" = hybrid ]]; then
    step "Starting $TISCORD_ROLE"
    if [ "$TISCORD_ROLE" = hybrid ]; then
      install -d -m 700 /etc/tiscord/peer
      docker compose build regional
      docker compose pull --quiet --ignore-buildable
    else
      docker compose pull --quiet
    fi
    docker compose up -d --no-build --force-recreate
    local attempt
    for ((attempt = 1; attempt <= 30; attempt++)); do
      if docker compose ps --status running --services | grep -Fxq livekit &&
          curl --noproxy '*' -fsS -o /dev/null --max-time 3 http://127.0.0.1:7880/ 2>/dev/null; then
        if [ "$TISCORD_ROLE" = hybrid ] && ! curl --noproxy '*' -fsS --max-time 3 -H "Host: $LIVEKIT_DOMAIN" http://127.0.0.1:8791/hybrid/status >/dev/null; then
          sleep 2
          continue
        fi
        ok "LiveKit is responding locally"
        if [ "${EXTERNAL_PROXY:-0}" = 0 ]; then wait_for_https "$LIVEKIT_DOMAIN"; fi
        return
      fi
      sleep 2
    done
    die "LiveKit did not start. Check tiscord logs livekit."
  fi
  step "Preparing application images"
  info "API     $TISCORD_IMAGE"
  if has_web; then
    info "Web     $TISCORD_WEB_IMAGE"
    prepare_images tiscord web
  else
    prepare_images tiscord
  fi
  docker compose pull --quiet --ignore-buildable 2>/dev/null || true
  docker compose up -d --no-build --remove-orphans || die "docker compose failed to start."

  wait_for_server
  if [ "$TISCORD_MODE" = tls ] && [ "${EXTERNAL_PROXY:-0}" = "0" ]; then
    if has_web; then wait_for_https "$TISCORD_DOMAIN"; else wait_for_https "$TISCORD_DOMAIN" readyz; fi
    if has_voice; then wait_for_https "$LIVEKIT_DOMAIN"; fi
  fi
}

wait_for_https() {
  local host="$1" attempt
  info "Checking public HTTPS · $host"
  for ((attempt = 1; attempt <= 20; attempt++)); do
    if curl -fsS -o /dev/null --max-time 5 "https://$host/${2:-}" 2>/dev/null; then
      ok "HTTPS ready · $host"
      return
    fi
    sleep 3
  done
  TLS_PENDING=1
  warn "Certificate pending for $host. Check DNS and TCP 80/$(tls_port), then run tiscord logs caddy."
}

wait_for_server() {
  info "Waiting for the server to come up…"
  local attempt
  for ((attempt = 1; attempt <= 90; attempt++)); do
    if curl --noproxy '*' -fsS -o /dev/null --max-time 3 "http://127.0.0.1:${TISCORD_PORT}/api/node/info" 2>/dev/null; then
      break
    fi
    sleep 2
  done
  (( attempt <= 90 )) || die "Tiscord did not start on :${TISCORD_PORT}. Check:  tiscord logs tiscord"
  ok "Tiscord is responding on :${TISCORD_PORT}"
}

summary() {
  local state="Ready"
  if [ "${EXTERNAL_PROXY:-0}" = 1 ]; then state="Local services ready · check your proxy"
  elif [ "${TLS_PENDING:-0}" = 1 ]; then state="Local services ready · HTTPS pending"; fi
  printf '\n%s%s  Tiscord  /  %s  ·  %s%s\n' "$C_BOLD" "$C_C" "$TISCORD_ROLE" "$state" "$C_0"
  if [[ "$TISCORD_ROLE" = edge || "$TISCORD_ROLE" = hybrid ]]; then
    if [ "$TISCORD_ROLE" = hybrid ]; then
      info "Regional chat    https://$LIVEKIT_DOMAIN/hybrid/"
      info "Check access     tiscord hybrid status | review"
      warn "Enroll this peer and approve devices on the Primary. Proxy /hybrid/* to 127.0.0.1:8791."
    fi
    info "Media     wss://$LIVEKIT_DOMAIN"
    info "Manage    tiscord node | status | logs livekit | logs caddy"
    info "Webhook destination: $TISCORD_PRIMARY_URL"
    info "Keep LiveKit credentials in $DEPLOY/.env. For regional voice, follow Peer enrollment in docs/NODE_ARCHITECTURE.md."
    warn "Use tiscord peer init with Python 3 and python3-cryptography. Replacing the default LiveKit affects all calls."
    return
  fi
  local url
  if [ "$TISCORD_MODE" = tls ]; then url="https://${TISCORD_DOMAIN}"; else url="http://${PUBLIC_IP}:${TISCORD_PORT}"; fi
  if has_web; then
    printf '    Open:        %s%s%s\n' "$C_BOLD" "$url" "$C_0"
  else
    info "Admin: $url/admin/"
    info "Web: ${TISCORD_WEB_ORIGIN:-desktop only}"
  fi
  if ! has_voice; then
    info "Remote voice: configure the four LiveKit values in Admin and restart the API."
  fi
  if [ "$FRESH" = 1 ] && [ -t 1 ] && [ "$TISCORD_YES" != 1 ]; then
    printf '    Owner login: %s / %s\n' "$TISCORD_ADMIN_USER" "$TISCORD_ADMIN_PASS"
    printf '    %s(saved in %s/.env — run "tiscord info" to see it again)%s\n' "$C_Y" "$DEPLOY" "$C_0"
  else
    printf '    Owner login: run "tiscord info"\n'
  fi
  printf '    Desktop app: enter %s as the server URL on the login screen\n' "$url"
  [ "$TISCORD_MODE" = http ] && warn "HTTP mode: voice/screen-share only work from http://localhost. Re-run with TISCORD_MODE=tls for real use."
  printf '\n    Manage:  tiscord status | logs | update [both|web|server|all] | backup | restart | uninstall\n\n'
}

main() {
  printf '%s%s  Tiscord  /  Deployment  %s·  %s\n' "$C_BOLD" "$C_C" "$C_0" "$TISCORD_BRANCH"
  if [ "${1:-}" = --plan ]; then
    if [ -n "$TISCORD_ROLE" ]; then describe_role "$TISCORD_ROLE"
    else
      local role
      for role in standalone primary replica edge hybrid core; do describe_role "$role"; done
    fi
    return
  fi
  [ "$#" = 0 ] || die "Usage: bash install.sh [--plan]"
  DEPLOY="$TISCORD_DIR/deploy"
  select_role
  case "$TISCORD_UPDATE" in
    web|server|both)
      [ -f "$TISCORD_DIR/deploy/.env" ] || die "Run the full installer first."
      fetch_code
      update_component
      return ;;
    all) ;;
    *) die "Use tiscord update [both|web|server|all]" ;;
  esac
  preflight
  install_base
  if [ "$TISCORD_ROLE" = hybrid ]; then
    python3 -c 'import cryptography' 2>/dev/null || pkg_install python3-cryptography
  fi
  if [[ "$TISCORD_ROLE" != edge && "$TISCORD_ROLE" != hybrid ]]; then ensure_swap; fi
  install_docker
  fetch_code
  configure
  step "Network plan · $TISCORD_ROLE"
  if [ "$TISCORD_MODE" = tls ]; then
    if [[ "$TISCORD_ROLE" != edge && "$TISCORD_ROLE" != hybrid ]]; then info "API     https://$TISCORD_DOMAIN"; fi
    if has_voice; then info "Media   wss://$LIVEKIT_DOMAIN"; fi
    info "TLS     TCP 80 (certificate) · TCP $(tls_port) (HTTPS/WSS)"
  fi
  if [[ "$TISCORD_ROLE" = edge || "$TISCORD_ROLE" = hybrid ]]; then info "API     $TISCORD_PRIMARY_URL"; fi
  if has_voice; then info "RTC     TCP 7881 · UDP $LIVEKIT_UDP_START–$((LIVEKIT_UDP_START + 100))"; fi
  check_ports
  write_livekit_config
  if [ "$TISCORD_ROLE" != replica ]; then open_firewall; fi
  install_cli
  if [ "$TISCORD_ROLE" = replica ]; then
    cd "$DEPLOY"
    step "Preparing a fenced standby"
    prepare_images tiscord web
    [ "$(timeout 30 docker run --rm --network none --entrypoint tiscord-server "$TISCORD_IMAGE" replica-version)" = tiscord-replica-v1 ] ||
      die "Use a server build with replica fencing."
    docker compose up --no-build --no-start --no-deps tiscord
    python3 "$TISCORD_DIR/scripts/replica.py" agent "$(docker compose ps -aq tiscord)" init
    docker compose run --rm --no-deps web
    ok "Standby prepared. API stopped. Provision credentials and run replica.py sync before handoff."
    return
  fi
  start_stack
  summary
}

main "$@"
