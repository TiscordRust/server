# Split deployment

Use three HTTPS origins. Replace the example names with DNS records pointing at their respective hosts. The web and voice choices are independent.

| On the API machine | TISCORD_LOCAL_WEB | TISCORD_LOCAL_VOICE |
| --- | --- | --- |
| Neither component | 0 | 0 |
| Web only | 1 | 0 |
| LiveKit only | 0 | 1 |
| Both | 1 | 1 |

The following commands assume a checkout and images containing the core role and runtime web configuration. When testing before release, use matching server and client checkouts, add TISCORD_BRANCH=codex/independent-services and TISCORD_BUILD_LOCAL=1 after sudo in the installer commands below, and build web from the client checkout. Never use an older server image for external mode.

## 1. API machine

Start on a fresh Linux VPS with Bash, sudo and curl. Allow TCP 80/443 for Caddy. The API listens on loopback. Keep the same API domain for desktop clients and webhooks.

~~~sh
sudo TISCORD_ROLE=core TISCORD_DOMAIN=api.example.org TISCORD_WEB_ORIGIN=https://app.example.org TISCORD_LOCAL_WEB=0 TISCORD_LOCAL_VOICE=0 bash install.sh
sudo tiscord status
curl -fsS https://api.example.org/readyz
~~~

Open https://api.example.org/admin/ as the owner. Expect the API, hbbr relay and Caddy, with no LiveKit ports, client image, web volume or voice credentials required. Chat works immediately. A voice token request returns 503 until configured.

Set TISCORD_LOCAL_WEB=1 to publish locally and omit TISCORD_WEB_ORIGIN for same-origin browsing. Set TISCORD_LOCAL_VOICE=1 to generate local keys, provide LIVEKIT_DOMAIN=lk.example.org and open the media ports below. Existing standalone and primary roles remain available.

For a native API process, set TISCORD_ROLE=core alongside your database, upload directory, public API URL, strong JWT secret and loopback bind settings. Terminate TLS at your reverse proxy and forward /ws and /ws/screen with WebSocket upgrades. Core defaults to an empty TISCORD_WEB_DIR and external media. The embedded admin console remains on the API.

## 2. Web machine

Follow the [client deployment guide](https://github.com/TiscordRust/client/tree/main/deploy). The browser calls the API directly. TISCORD_WEB_ORIGIN sets the allowed browser origin and the redirect for invite links. An explicit TISCORD_CORS_ORIGINS replaces the defaults. If using one, include the web and API origins and tauri://localhost, http://tauri.localhost and https://tauri.localhost for desktop clients. Avoid wildcards. The admin panel stays on the API origin.

## 3. Voice machine

Allow TCP 80, 443 and 7881 plus UDP 50000–50100. Keep the LiveKit control listener on loopback. Use a DNS-only record. Permit HTTPS from this machine to the API.

~~~sh
sudo TISCORD_ROLE=edge TISCORD_PRIMARY_URL=https://api.example.org LIVEKIT_DOMAIN=voice.example.org bash install.sh
sudo tiscord status
curl -fsS https://voice.example.org/
~~~

Read the two generated credentials privately from /opt/tiscord/deploy/.env on the voice host. On the API open /admin/#config → Voice & LiveKit, clear any search filter and fill in the four fields together.

| Setting | Value |
| --- | --- |
| LIVEKIT_URL | wss://voice.example.org |
| LIVEKIT_HTTP_URL | https://voice.example.org |
| LIVEKIT_API_KEY | Dedicated key from the edge |
| LIVEKIT_API_SECRET | Matching secret from the edge |

Select **Save LiveKit settings**. Drain calls, then run the following on the API host.

~~~sh
cd /opt/tiscord/deploy
sudo docker compose restart tiscord
~~~

Use **Check active voice server** to verify the configured RoomService. Check the trusted certificate, DNS, control endpoint and credentials if it fails. Start a call from two networks, speak both ways and check again for a new signed webhook. The edge must deliver events to https://api.example.org/api/livekit/webhook. The timestamp resets on API restart.

The encrypted panel values take precedence as a set. For environment-only deployment, clear all four panel overrides, set all four values in the API .env and recreate only tiscord with docker compose up -d --force-recreate --no-deps tiscord. Partial configuration disables the default destination. Protect the API JWT and TOTP keys when backing up the database. Never put media credentials on the web host. Manage additional microphone destinations in Nodes & Voice or keep using the [file registry](https://github.com/TiscordRust/docs/blob/main/NODE_ARCHITECTURE.md#backend-registry). Use unique IDs, endpoints and credentials across both sources.

## Existing TLS installations

Plan downtime. Back up the data volume, snapshot the host and save deploy/.env and livekit.generated.yaml privately. Stage a matching web host and edge first. Drain calls. In the existing deploy directory keep the project name, database, JWT keys and API domain unchanged. Stop the previous set with docker compose stop before changing the file list. This preserves volumes. For a fully split installation set these lines once in .env.

~~~dotenv
TISCORD_ROLE=core
COMPOSE_FILE=docker-compose.core.yml
TISCORD_LOCAL_WEB=0
TISCORD_LOCAL_VOICE=0
TISCORD_WEB_ORIGIN=https://app.example.org
~~~

Clear the four previous local LIVEKIT values and LIVEKIT_DOMAIN. Check for an explicit CORS override and previously saved panel settings. For a mixed installation append :docker-compose.with-web.yml or :docker-compose.with-voice.yml to COMPOSE_FILE and set the matching flag to 1. Preserve the local LiveKit settings if keeping voice. Include any custom registry overlay last when using manual Compose. The installer manages only its own file combinations.

Run docker compose config --services before starting. Use docker compose up -d and check /readyz, /admin/, login, message delivery, file transfer and voice. Reinstall the CLI with the matching installer after verification. Never run two writers against the same volume. For rollback stop the new services, restore the previous checkout, configuration and CLI, and restart the original topology. Restore the snapshot if a database migration requires it. Preserve newer writes first. Never remove the data volume.

## Verification scope

Local tests used separate HTTPS origins, a real Rust API, two Chrome sessions, synthetic microphones and LiveKit 1.14.1. Both sessions received audio. The private test certificate failed the RoomService trust check and the signed webhook arrived. Test trusted TLS and public NAT traversal on the destination machines before routing production calls.
