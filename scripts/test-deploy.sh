#!/usr/bin/env bash
# Exercise installer routing without a Docker daemon, a network connection or root.
set -euo pipefail
cd "$(dirname "$0")/.."
export TISCORD_YES=1
unset LIVEKIT_METRICS_PORT LIVEKIT_UDP_START GHCR_MIRROR TISCORD_IMAGE TISCORD_WEB_IMAGE TISCORD_ROLE TISCORD_PRIMARY_URL TISCORD_UPDATE LIVEKIT_DOMAIN TISCORD_MODE
unset TISCORD_NODE_NAME TISCORD_NODE_REGION TISCORD_NODE_COUNTRY TISCORD_DOMAIN TISCORD_ADMIN_USER TISCORD_ADMIN_PASS
bash -n install.sh
source <(sed '/^main "\$@"/d' install.sh)
trap - ERR
file_mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
file_inode() { stat -c %i "$1" 2>/dev/null || stat -f %i "$1"; }
DEPLOY=$(mktemp -d)
trap 'rm -f "$DEPLOY/.env" "$DEPLOY/calls"; rmdir "$DEPLOY"' EXIT

# Shared host: select an alternate port without touching the service on 443.
(
  HAS_TTY=1
  TISCORD_ROLE=primary
  TISCORD_DOMAIN=chat.example.com
  LIVEKIT_DOMAIN=lk.example.com
  ss() { if [[ "$*" == *:443 ]]; then echo busy; fi; }
  ask() { echo 8443; }
  choose_tls_listener
  [[ $TISCORD_DOMAIN = chat.example.com:8443 && $LIVEKIT_DOMAIN = lk.example.com:8443 ]]
  [[ $(tls_port) = 8443 ]]
)

# Exercise fresh installs and upgrades in an isolated checkout with no system writes.
(
  TISCORD_DIR="$DEPLOY"
  DEPLOY="$TISCORD_DIR/deploy"
  mkdir "$DEPLOY"
  preflight() { echo preflight >> "$DEPLOY/calls"; }
  install_base() { :; }
  ensure_swap() { echo swap >> "$DEPLOY/calls"; }
  install_docker() { :; }
  fetch_code() { :; }
  install_cli() { render_cli > "$DEPLOY/tiscord"; }
  check_ports() { EXTERNAL_PROXY=0; }
  # Exercise firewall reporting without invoking the host's firewall tools.
  have() { return 1; }
  public_ip() { echo 192.0.2.1; }
  resolve_ip() { echo 192.0.2.1; }
  docker() {
    echo "${COMPOSE_FILE:-default} $*" >> "$DEPLOY/calls"
    if [[ "$*" = "compose ps --status running --services" ]]; then echo livekit; fi
  }
  curl() { echo "curl $*" >> "$DEPLOY/calls"; }
  [[ $(main --plan) == *"Hybrid Node"* ]]
  for role in unknown; do
    if (TISCORD_ROLE=$role; main) >/dev/null 2>&1; then exit 1; fi
  done
  (TISCORD_ROLE=replica; select_role; [[ "$TISCORD_ROLE" = replica ]])
  if (TISCORD_ROLE=replica; TISCORD_UPDATE=server; select_role) >/dev/null 2>&1; then exit 1; fi
  TISCORD_PRIMARY_URL=https://chat.example.com/
  LIVEKIT_DOMAIN=lk.example.com
  for bad in http://chat.example.com https://user@chat.example.com https://chat.example.com/path https://lk.example.com; do
    if (TISCORD_ROLE=edge; TISCORD_PRIMARY_URL=$bad; main) >/dev/null 2>&1; then exit 1; fi
  done
  for bad in 0 65500 invalid; do
    if (TISCORD_ROLE=edge; LIVEKIT_UDP_START=$bad; main) >/dev/null 2>&1; then exit 1; fi
  done
  for bad in lk.example.com:65536 lk.example.com:80 lk.example.com:7880 chat.example.com:8443; do
    if (TISCORD_ROLE=edge; LIVEKIT_DOMAIN=$bad; main) >/dev/null 2>&1; then exit 1; fi
  done
  [[ ! -e "$DEPLOY/calls" && ! -e "$DEPLOY/.env" ]]
  if (TISCORD_ROLE=edge; LIVEKIT_METRICS_PORT=99999; main) >/dev/null 2>&1; then exit 1; fi
  (
    TISCORD_ROLE=replica
    configure() { TISCORD_IMAGE=test; TISCORD_MODE=http; }
    write_livekit_config() { :; }
    open_firewall() { exit 1; }
    timeout() { shift; "$@"; }
    prepare_images() { [[ "$*" = "tiscord web" ]]; }
    docker() {
      echo "$*" >> "$DEPLOY/calls"
      case "$*" in
        *replica-version) echo tiscord-replica-v1 ;;
        "compose ps -aq tiscord") echo stopped-container ;;
      esac
    }
    python3() { [[ "$*" = "$TISCORD_DIR/scripts/replica.py agent stopped-container init" ]]; }
    main
    grep -Fxq 'compose up --no-build --no-start --no-deps tiscord' "$DEPLOY/calls"
    if grep -Eq 'compose (start|up -d)' "$DEPLOY/calls"; then exit 1; fi
    if bash "$DEPLOY/tiscord" start; then exit 1; fi
  )
  : > "$DEPLOY/calls"
  (LIVEKIT_METRICS_PORT=16789; ask() { echo 4; }; main) > "$DEPLOY/output"
  [[ $(env_get TISCORD_ROLE) = edge && $(env_get LIVEKIT_URL) = wss://lk.example.com ]]
  [[ $(file_mode "$DEPLOY/.env") = 600 && $(file_mode "$DEPLOY/livekit.generated.yaml") = 600 ]]
  grep -Fq 'https://chat.example.com/api/livekit/webhook' "$DEPLOY/livekit.generated.yaml"
  grep -Fxq 'docker-compose.edge.yml compose pull --quiet' "$DEPLOY/calls"
  grep -Fxq 'docker-compose.edge.yml compose up -d --no-build --force-recreate' "$DEPLOY/calls"
  if grep -Eq 'TISCORD_(ADMIN|JWT|IMAGE)|swap|8080|api/node/info|build (web|tiscord)' "$DEPLOY/.env" "$DEPLOY/calls"; then exit 1; fi
  secret="$(env_get LIVEKIT_API_SECRET)"
  [[ -n "$secret" ]]
  grep -Fxq 'prometheus: {port: 16789}' "$DEPLOY/livekit.generated.yaml"
  (
    curl() { printf '%s\n' '# HELP livekit_packet_bytes' 'livekit_packet_bytes{direction="incoming"} 10' 'livekit_packet_bytes{direction="incoming"} 3' 'livekit_packet_bytes{direction="outgoing"} 8'; }
    export -f curl
    bash "$DEPLOY/tiscord" traffic | grep -q 'received 13 B · sent 8 B'
  )
  bash "$DEPLOY/tiscord" node >> "$DEPLOY/output"
  if grep -Fq "$secret" "$DEPLOY/output"; then exit 1; fi
  export -f docker
  export DEPLOY
  bash "$DEPLOY/tiscord" restart
  grep -Fxq 'docker-compose.edge.yml compose up -d --force-recreate' "$DEPLOY/calls"
  if bash "$DEPLOY/tiscord" backup 2>/dev/null; then exit 1; fi
  if bash "$DEPLOY/tiscord" update web 2>/dev/null; then exit 1; fi
  if (TISCORD_UPDATE=both; main) >/dev/null 2>&1; then exit 1; fi
  if (TISCORD_ROLE=primary; main) >/dev/null 2>&1; then exit 1; fi
  (unset LIVEKIT_DOMAIN TISCORD_PRIMARY_URL; main) >/dev/null
  [[ $(env_get LIVEKIT_API_SECRET) = "$secret" ]]
  rm "$DEPLOY/.env"
  if (main) >/dev/null 2>&1; then exit 1; fi
  if bash "$DEPLOY/tiscord" restart 2>/dev/null; then exit 1; fi
  [[ ! -e "$DEPLOY/.env" ]]
  rm "$DEPLOY/livekit.generated.yaml"
  (
    TISCORD_ROLE=edge
    TISCORD_PRIMARY_URL=https://chat.example.com:8443
    LIVEKIT_DOMAIN=lk.example.com:8443
    LIVEKIT_UDP_START=30000
    main > "$DEPLOY/output"
    grep -Fq 'https://chat.example.com:8443/api/livekit/webhook' "$DEPLOY/livekit.generated.yaml"
    grep -Fq 'bind_addresses: ["127.0.0.1"]' "$DEPLOY/livekit.generated.yaml"
    grep -Fq 'tcp 7881 80 8443 and udp 30000-30100' "$DEPLOY/output"
    [[ $(env_get LIVEKIT_URL) = wss://lk.example.com:8443 ]]
    LIVEKIT_UDP_START=50000
    main >/dev/null
    grep -Fq 'port_range_end: 30100' "$DEPLOY/livekit.generated.yaml"
    rm "$DEPLOY/.env" "$DEPLOY/livekit.generated.yaml"
  )
  (
    TISCORD_ROLE=hybrid
    python3() { :; }
    install() { [[ "$*" = "-d -m 700 /etc/tiscord/peer" ]]; }
    main > "$DEPLOY/output"
    [[ $(env_get TISCORD_ROLE) = hybrid && $(env_get COMPOSE_FILE) = docker-compose.hybrid.yml ]]
    grep -Fq 'https://lk.example.com/hybrid/' "$DEPLOY/output"
    grep -Fxq 'docker-compose.hybrid.yml compose build regional' "$DEPLOY/calls"
    if grep -Eq 'TISCORD_(ADMIN|JWT|IMAGE)' "$DEPLOY/.env"; then exit 1; fi
    if bash "$DEPLOY/tiscord" hybrid unknown; then exit 1; fi
    main >/dev/null
    rm "$DEPLOY/.env" "$DEPLOY/livekit.generated.yaml"
  )
  TISCORD_DOMAIN=chat.example.com
  # The two local components are independent. Core must retain keys on update.
  for web in 0 1; do
    for voice in 0 1; do
      (
        TISCORD_ROLE=core
        TISCORD_LOCAL_WEB=$web
        TISCORD_LOCAL_VOICE=$voice
        TISCORD_WEB_ORIGIN=https://app.example.com
        : > "$DEPLOY/calls"
        main > "$DEPLOY/output"
        [[ $(env_get TISCORD_ROLE) = core ]]
        [[ $(env_get TISCORD_WEB_ORIGIN) = https://app.example.com ]]
        secret="$(env_get TISCORD_JWT_SECRET)"
        [[ -n "$secret" ]]
        if [[ $web = 0 ]]; then
          ! grep -q 'pull --quiet web' "$DEPLOY/calls" || exit 1
          grep -q '/readyz' "$DEPLOY/calls"
          if (TISCORD_UPDATE=web; main) >/dev/null 2>&1; then exit 1; fi
        else
          grep -q 'pull --quiet web' "$DEPLOY/calls"
        fi
        if [[ $voice = 0 ]]; then
          [[ ! -e "$DEPLOY/livekit.generated.yaml" && -z $(env_get LIVEKIT_API_SECRET) ]]
          if grep -Eq '7881|50000|lk.example.com' "$DEPLOY/output"; then exit 1; fi
        else
          [[ -s "$DEPLOY/livekit.generated.yaml" ]]
        fi
        main >/dev/null
        [[ $(env_get TISCORD_JWT_SECRET) = "$secret" ]]
        rm "$DEPLOY/.env"
        if [[ $voice = 1 ]]; then rm "$DEPLOY/livekit.generated.yaml"; fi
      )
    done
  done
  if (TISCORD_ROLE=core; TISCORD_WEB_ORIGIN=https://bad.example.com/path; main) >/dev/null 2>&1; then exit 1; fi
  TISCORD_NODE_COUNTRY=DE
  TISCORD_NODE_REGION=Frankfurt
  TISCORD_NODE_NAME="Germany Server"
  (main) > "$DEPLOY/output"
  if grep -Fq "$(env_get TISCORD_ADMIN_PASS)" "$DEPLOY/output"; then exit 1; fi
  grep -Fq 'TISCORD_BIND: "127.0.0.1:' "$DEPLOY/docker-compose.override.yml"
  [[ $(env_get TISCORD_ROLE) = standalone && $(env_get TISCORD_NODE_NAME) = "Germany Server" ]]
  secret="$(env_get TISCORD_JWT_SECRET)"
  [[ -n "$secret" ]]
  grep -v '^TISCORD_ROLE=' "$DEPLOY/.env" > "$DEPLOY/.env.tmp" && mv "$DEPLOY/.env.tmp" "$DEPLOY/.env"
  if (TISCORD_ROLE=edge; main) >/dev/null 2>&1; then exit 1; fi
  (main) >/dev/null
  [[ $(env_get TISCORD_ROLE) = standalone ]]
  (TISCORD_ROLE=primary; main) >/dev/null
  [[ $(env_get TISCORD_ROLE) = primary && $(env_get TISCORD_JWT_SECRET) = "$secret" ]]
  grep -Fq 'http://127.0.0.1:8080/api/livekit/webhook' "$DEPLOY/livekit.generated.yaml"
  rm "$DEPLOY/"{.env,output,calls,tiscord,livekit.generated.yaml,docker-compose.override.yml}
  rmdir "$DEPLOY"
  echo "Deployment roles passed"
)

# Test the command users actually run, without installing it or contacting GitHub.
(
  TISCORD_DIR="$DEPLOY"
  TISCORD_ROLE=standalone
  mkdir "$DEPLOY/deploy"
  touch "$DEPLOY/deploy/.env"
  # Simulate an older, shorter tiscord CLI replacing itself via install_cli.
  cat > "$DEPLOY/tiscord" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-help}" in
  update) install_cli "$0" >/dev/null ;;
esac
EOF
  old_inode="$(file_inode "$DEPLOY/tiscord")"
  ok() { :; }
  export TISCORD_DIR TISCORD_ROLE
  export -f install_cli render_cli ok die
  bash "$DEPLOY/tiscord" update
  new_inode="$(file_inode "$DEPLOY/tiscord")"
  [[ "$old_inode" != "$new_inode" ]]
  bash -n "$DEPLOY/tiscord"
  git() { echo main; }
  curl() { echo 'echo "$TISCORD_BRANCH/$TISCORD_UPDATE"'; }
  export -f git curl
  [[ $(bash "$DEPLOY/tiscord" update) == main/all ]]
  for scope in both server web all; do
    [[ $(bash "$DEPLOY/tiscord" update "$scope") == "main/$scope" ]]
  done
  echo LIVEKIT_UDP_START=30000 > "$DEPLOY/deploy/.env"
  if bash "$DEPLOY/tiscord" update all 2>/dev/null; then exit 1; fi
  rm "$DEPLOY/tiscord" "$DEPLOY/deploy/.env"
  rmdir "$DEPLOY/deploy"
)

TISCORD_BRANCH=main
TISCORD_BUILD_LOCAL=0
FRESH=0
printf 'TISCORD_IMAGE=mirror.example/ghcr.io/matindehghanian/tiscord:dev\n' > "$DEPLOY/.env"
configure_images
[[ $(env_get TISCORD_IMAGE) == mirror.example/ghcr.io/tiscordrust/server:main ]]
[[ $(env_get TISCORD_WEB_IMAGE) == mirror.example/ghcr.io/tiscordrust/client-web:main ]]

docker() {
  echo "$*" >> "$DEPLOY/calls"
  [[ "$*" != "compose pull --quiet web" ]]
}
curl() {
  if [ "${CHECK_HEALTH:-0}" = 1 ]; then echo "check API" >> "$DEPLOY/calls"; fi
  return 0
}
TISCORD_UPDATE=web
(update_component)
[[ $(cat "$DEPLOY/calls") == $'compose pull --quiet web\ncompose build web\ncompose run --rm --no-deps web' ]]

: > "$DEPLOY/calls"
TISCORD_UPDATE=server
(update_component)
[[ $(cat "$DEPLOY/calls") == $'compose pull --quiet tiscord\ncompose up -d --no-build --no-deps hbbr tiscord' ]]

: > "$DEPLOY/calls"
TISCORD_UPDATE=both
(CHECK_HEALTH=1; update_component)
[[ $(head -n2 "$DEPLOY/calls" | sort) == $'compose pull --quiet tiscord\ncompose pull --quiet web' ]]
[[ $(tail -n+3 "$DEPLOY/calls") == $'compose build web\ncompose up -d --no-build --no-deps hbbr tiscord\ncheck API\ncompose run --rm --no-deps web' ]]

: > "$DEPLOY/calls"
if (curl() { return 1; }; sleep() { :; }; update_component) >/dev/null 2>&1; then exit 1; fi
if grep -q 'compose run' "$DEPLOY/calls"; then exit 1; fi

: > "$DEPLOY/calls"
(TISCORD_BUILD_LOCAL=1; update_component)
[[ $(cat "$DEPLOY/calls") == $'compose build tiscord\ncompose build web\ncompose up -d --no-build --no-deps hbbr tiscord\ncompose run --rm --no-deps web' ]]

: > "$DEPLOY/calls"
TISCORD_MODE=http
TISCORD_PORT=8080
(start_stack)
[[ $(grep 'compose build' "$DEPLOY/calls") == 'compose build web' ]]

unset TISCORD_IMAGE TISCORD_WEB_IMAGE
printf 'TISCORD_IMAGE=registry.example/private/api:stable\nTISCORD_WEB_IMAGE=ghcr.io/matindehghanian/tiscord-web:0.3.8\n' > "$DEPLOY/.env"
configure_images
[[ $TISCORD_IMAGE == registry.example/private/api:stable ]]
[[ $TISCORD_WEB_IMAGE == ghcr.io/matindehghanian/tiscord-web:0.3.8 ]]
: > "$DEPLOY/calls"
if (update_component) 2>/dev/null; then exit 1; fi
if grep -Eq 'compose (up|run|build)' "$DEPLOY/calls"; then exit 1; fi
echo "Deployment routing passed"
