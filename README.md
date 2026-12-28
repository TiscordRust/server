# Tiscord Server

Rust and Axum API, WebSocket events, SQLite storage, administration, LiveKit coordination and regional deployment tools.

[Desktop downloads](https://tiscordrust.github.io/#/en/join) · [Client source](https://github.com/TiscordRust/client) · [Documentation](https://github.com/TiscordRust/docs) · [Music bot](https://github.com/TiscordRust/music-bot)

[Install](#install-the-stable-release) · [Administration](#superadmin-panel-admin) · [Music](#standalone-music-bot) · [Updates](#updates) · [Development](#development)

## Install the Stable Release

[English guide](https://tiscordrust.github.io/#/en/install) · [راهنمای فارسی](https://tiscordrust.github.io/#/fa/install) · [All projects](https://github.com/TiscordRust)

For a **fresh Linux host**, use [Tiscord Deploy](https://github.com/TiscordRust/deploy). The command downloads the current main installer. Review [the script](https://github.com/TiscordRust/deploy/blob/main/install.sh) before running as root. For a reproducible installation pin the installer revision and component image digests.

~~~sh
curl -fsSL https://raw.githubusercontent.com/TiscordRust/deploy/main/install.sh | sudo bash
~~~

| Layout | Choose | Next step |
| --- | --- | --- |
| Everything on one VPS | 1 · EZ Mode | [DNS, ports and owner login](https://tiscordrust.github.io/#/en/install) |
| API, SQLite and uploads | 2 · Core | Choose local web and local media independently. |
| Separate browser host | 3 · Web | [Configure the allowed origin on Core first](https://tiscordrust.github.io/#/en/split). |
| Additional country | 4 · Media node | [Pair a LiveKit destination](https://tiscordrust.github.io/#/en/voice). |
| Player on a separate host | 5 · Music bot | [Link a bot account](https://tiscordrust.github.io/#/en/music). |

Allow TCP 80 and 443 on public hosts. Media hosts also need TCP 7881 and UDP 3478, 40000–40999 and 50000–50100. On Core, open the printed HTTPS address followed by /admin/ and use a private terminal for the generated owner login.

~~~sh
sudo /opt/tiscord-deploy/manage credentials
sudo /opt/tiscord-deploy/manage check
~~~

![Tiscord owner console overview](https://raw.githubusercontent.com/TiscordRust/docs/main/screenshots/superadmin-overview.png)

### Independent web and LiveKit

Web serves the client bundle. Core stores accounts, permissions, messages and uploads. Each LiveKit node forwards live media and reports signed events to Core. Use [the deployment planner](https://tiscordrust.github.io/#/en/host) to select a layout.

### Per-channel voice regions

Open **Nodes & Voice** in the installation admin console to add LiveKit destinations, test RoomService and assign one or more regions per voice channel. Clear **Default** to restrict a channel to its selected regions. The first participant pins the room until the call ends. All four sources (microphone, camera, screen and system audio) use the selected LiveKit destination. Upgrade clients and server together for screen sharing. See the [Persian setup and maintenance guide](deploy/REGIONS.fa.md).

![The Lobby channel assigned to Frankfurt](https://raw.githubusercontent.com/TiscordRust/docs/main/screenshots/channel-routing.png)

### Deployment Roles

The following menu is specific to the **original server installer** in this repository. Existing installations under /opt/tiscord should keep their CLI and follow the [migration guide](deploy/CORE.md). Do not mix its menu numbers or commands with Tiscord Deploy.


Run `bash install.sh --plan` in a checkout to preview choices without root or host changes. Check a server's saved role with `sudo tiscord node`.

| Choice | `TISCORD_ROLE` | Role Summary |
|---|---|---|
| 1. Standalone Server | `standalone` | **Default.** Independent web, API, SQLite, uploads, and LiveKit. |
| 2. Primary Server | `primary` | Full stack marked as the authoritative primary; all traffic stays local by default. |
| 3. Full Replica Node | `replica` | [Full database & uploads standby](https://github.com/TiscordRust/docs/blob/main/NODE_ARCHITECTURE.md#full-replica) with fenced manual handoff. |
| 4. Edge Node | `edge` | Dedicated HTTPS LiveKit host with optional local channel mirror; no Tiscord API or login. |
| 5. Hybrid Node | `hybrid` | [Regional outage room](https://github.com/TiscordRust/docs/blob/main/NODE_ARCHITECTURE.md#hybrid-outage-room) for approved browsers, local audio, and queued messages. |
| 6. Core | `core` | API and storage with optional web and local media. |

> [!IMPORTANT]
> Deploying a **Germany Primary + Iran Edge/Hybrid** topology? Start with the [installation and verification guide](https://github.com/TiscordRust/docs/blob/main/NODE_ARCHITECTURE.md#installation). Keep the primary on its local LiveKit for normal traffic and use the [backend registry](https://github.com/TiscordRust/docs/blob/main/NODE_ARCHITECTURE.md#backend-registry), [room policy](https://github.com/TiscordRust/docs/blob/main/NODE_ARCHITECTURE.md#room-policy), and [peer enrollment](https://github.com/TiscordRust/docs/blob/main/NODE_ARCHITECTURE.md#peer-enrollment) for regional channel calls.

---

## Superadmin Panel (`/admin/`)

Installation governance, Primary Hub administration, regional voice routing, Hybrid device grants, and managed host operations live in a dedicated web app embedded inside the Rust server binary at `/admin/` (full design & rollout plan in [docs/SUPERADMIN_PANEL.md](https://github.com/TiscordRust/docs/blob/main/SUPERADMIN_PANEL.md)).

> [!IMPORTANT]
> **Strict credential isolation:** normal chat JWTs and bot tokens are rejected on every `/api/admin/*` route, and chat sessions are blocked from mutating the Primary Hub server-side. If the installation owner has no password or loses their 2FA device, run `docker compose exec -T tiscord tiscord-server admin-code` on the host for a single-use 5-minute console recovery code.

- **Four-Role RBAC & Encrypted TOTP 2FA**: delegate panel access independently of Primary Hub roles across **Owner**, **Policy Admin** (Hub & policy only), **Operator** (voice routing & assigned hosts only), and read-only **Auditor**. Any panel user can enable RFC 6238 TOTP 2FA (secrets encrypted at rest with AES-256-GCM bound to `user_id`).
- **Pre-Change Policy Preview & Support Diagnostics**: preview how many existing servers exceed lowered limits and how many accounts' quotas change when switching Primary Hub (`POST /api/admin/policy/preview`), diagnose *"Why can't this user create a server?"* without signing into their account, and transfer Installation Ownership independently of Hub ownership.
- **Voice Route Preview & Hybrid Management**: inspect active room placement separately from next-call routing, media restrictions, maintenance drains, and budget blocks; grant/revoke Hybrid outage browser keys (users copy their device key from **Settings → Devices**).
- **Host Agent, Telemetry, Budgets & Restore Drills**: enroll outbound-only host agents (`scripts/node_agent.py`) for staged Git updates, monitor live disk/memory/CPU/service/Hybrid/Replica telemetry and active alerts, track restart-safe monthly regional traffic with optional auto-block on new rooms, and record verified test-host restore drills.

---

## Upgrade to required encryption

Back up SQLite and uploads together before installing this version. Ask users to export their identity vaults and update the web and desktop clients with the server. Stop older writers before starting the new server. Migration 0045 runs on startup. It enables end-to-end encryption for existing guilds and group chats. New guilds and groups always use encryption. Old clients attempting plaintext sends, edits or unencrypted file uploads are rejected.

* Existing plaintext messages and files remain in their original form, readable with the original access rules. Legacy messages are read-only and can still be deleted. Backups and past search indexes can contain plaintext. Existing encrypted history still needs its original keys.
* The owner should sign in first, verify the registered devices and approve member devices in the security panel. Other members should open the updated client and enter the channel to request access. Newly admitted devices cannot recover earlier encrypted epochs automatically.
* New DMs, Saved Messages, group chats, channel messages, thread replies and attachments use the client encryption flow. Voice in guilds also requires an admitted device. Calls no longer insert plaintext summaries.
* Plaintext-dependent features, including server-side content search, webhooks and hybrid text writes, are unavailable in encrypted guilds. Review these dependencies before upgrading. To roll back, restore the matched server, database and upload backup. Changes made after the backup will need separate recovery.

## Standalone Music Bot

![The music bot console with a connected community](https://raw.githubusercontent.com/TiscordRust/docs/main/screenshots/music-console.png)

For managed installs choose **7** in EZ or Core settings. After creating a bot account and linking it, run `sudo /opt/tiscord-deploy/manage music-link` and enter the token privately. Use `manage check` to check the bridge. The [full guide](https://tiscordrust.github.io/#/en/music) covers tunnelling to the console.

### Manual deployment

Tiscord hosts the player panel and checks membership, roles and app permissions. The [standalone Rust music bot](https://github.com/TiscordRust/music-bot) owns its database, search, playlists, queue and audio cache. It can run on a separate machine with outbound HTTPS and WebSocket access.

1. Deploy a Tiscord build with the music bridge. Open **Bot Apps / Bots & Apps / My Bot Accounts**, create a dedicated account, save the one-time token and click **Link music only**. You must own the bot and have Manage Server permission.
2. In the bot repository copy `.env.example` to `.env`. Set `TISCORD_URL` to the server origin without `/api`, set `TISCORD_BOT_TOKEN` and choose a strong `MUSIC_BOT_ADMIN_PASSWORD`.
3. Run `docker compose up -d --build` from the bot repository. For the optional YouTube sidecar set `TISCORD_YTDLP_SIDECAR_URL=http://ytdlp-sidecar:8096` and run `docker compose --profile youtube up -d --build`.
4. Check the bridge in the bot console at `http://localhost:8095` and launch Music Player in Tiscord. Reverse proxies must support upgrades at `/api/bots/music-bridge` and streaming POST bodies at `/api/bots/music-bridge/streams/*`.

Each community can link one player. After upgrading, explicitly link the player even if it was previously invited. Use **Disconnect player** to revoke access before replacing it. The service receives music searches, queue, requester details and audio. It does not need chat membership, key admission or a LiveKit token. Music uses HTTPS and WSS separately from end-to-end encrypted chat. Rotating a token disconnects its bridge. Update the bot environment and recreate its container to reconnect.

Back up the node before upgrading. Existing queues, playlists, cache files and resolver secrets stay on the old installation. The external service starts with its own data and requires separate provider configuration. Tiscord retains the DJ role.

To run the integration test, set `TISCORD_MUSIC_BOT_BIN` to the absolute path of the compiled bot and run `cargo test -p tiscord-server music_bot_dj -- --ignored`. It starts a temporary local server and bot and checks playback with a local cache fixture.

## Updates

For /opt/tiscord-deploy follow the [backup and update guide](https://tiscordrust.github.io/#/en/care). Update web and desktop clients before upgrading Core for native LiveKit screen sharing.

### Original /opt/tiscord installations

> [!WARNING]
> **Upgrading from the older combined image?** Run `sudo tiscord backup` and then `sudo tiscord update` once to mount the split web volume and install the component update commands while preserving your database, uploads, and `.env`.

To update both the Rust server and hosted web client together while keeping LiveKit and Caddy running:

```sh
sudo tiscord update both
```

| Command | Scope |
|---|---|
| `sudo tiscord update both` | Server and hosted web client (recommended) |
| `sudo tiscord update web` | Web client only — zero API/voice interruption |
| `sudo tiscord update server` | Rust API and WebSocket server only |
| `sudo tiscord update` / `update all` | Full stack including LiveKit, Caddy, and `tiscord` CLI |

> [!TIP]
> On an **Edge** node, use `sudo tiscord update all`. Desktop clients update independently via **Settings → Updates**.

---

## Quick Start (Docker Compose)

> [!IMPORTANT]
> Browsers only expose microphone and screen capture over **`https://`** or `localhost`. For public servers, configure DNS and run with `--profile tls` so Caddy provisions Let's Encrypt certificates automatically.

```sh
git clone --branch main --depth 1 https://github.com/TiscordRust/server.git
cd server/deploy
cp .env.example .env
# Generate two secrets (`openssl rand -hex 32`) for TISCORD_JWT_SECRET and LIVEKIT_API_SECRET
# Put the same LiveKit secret in deploy/livekit.yaml under keys.devkey

docker compose up -d --build                 # Local HTTP → http://localhost:8080
docker compose --profile tls up -d --build   # Production HTTPS (set TISCORD_DOMAIN & LIVEKIT_DOMAIN)
```

<details>
<summary><strong>Independent client &amp; server Compose commands &amp; mobile PWA push notes</strong></summary>

#### Independent client and server updates

Compose runs the `web` container once to publish the UI bundle to a shared volume (`/srv/web/current`). Keep the same Compose project name when migrating from the old combined image so database and uploads volumes stay intact.

| What to update | Installer command | Manual Compose (from `deploy/`) |
|---|---|---|
| Server + hosted web client | `sudo tiscord update both` | `docker compose pull tiscord web && docker compose up -d --no-deps tiscord && docker compose run --rm --no-deps web` |
| Web client only | `sudo tiscord update web` | `docker compose pull web && docker compose run --rm --no-deps web` |
| API & WebSocket server | `sudo tiscord update server` | `docker compose pull tiscord && docker compose up -d --no-deps tiscord` |
| Desktop client | **Settings → Updates** | Download installer from [GitHub Releases](https://github.com/TiscordRust/client/releases) |

See [Independent releases](CONTRIBUTING.md#independent-releases) for tag conventions.

#### Mobile PWA & background push notifications

Open your HTTPS Tiscord URL on Android (**Install app**) or iOS Safari (**Share → Add to Home Screen**), then enable **Settings → Notifications → Background push**. The node generates and persists its VAPID key inside SQLite (keep the database when moving hosts). Optionally set `TISCORD_VAPID_SUBJECT` to an HTTPS contact URL or `mailto:` URI. For encrypted rooms, mentions-only push cannot inspect ciphertext.

</details>

<details>
<summary><strong>Environment variables reference</strong></summary>

| Variable | Default | Description |
|---|---|---|
| `TISCORD_BIND` | `0.0.0.0:8080` | HTTP/WS bind address |
| `TISCORD_ROLE` | `standalone` | Deployment role (`standalone`, `primary`, `replica`, `edge`, `hybrid`) |
| `DATABASE_URL` | `sqlite://tiscord.db?mode=rwc` | SQLite database connection URL |
| `TISCORD_JWT_SECRET` | *(required in prod)* | Long random secret (`openssl rand -hex 32`) |
| `TISCORD_TOTP_KEY` | *(falls back to JWT secret)* | Optional dedicated secret for encrypting Superadmin TOTP 2FA seeds |
| `TISCORD_TRUSTED_PROXIES` | `127.0.0.1,::1` | Comma-separated reverse proxy IPs trusted to supply `X-Forwarded-For` |
| `LIVEKIT_URL` | `ws://localhost:7880` | Public LiveKit URL for clients (`wss://` in prod) |
| `LIVEKIT_HTTP_URL` | derived from `LIVEKIT_URL` | Internal HTTP URL for LiveKit RoomService calls |
| `LIVEKIT_API_KEY` | `devkey` | LiveKit API key (must match `livekit.yaml`) |
| `LIVEKIT_API_SECRET` | *(required in prod)* | LiveKit API secret (must match `livekit.yaml`) |
| `TISCORD_MEDIA_REGISTRY` | *(optional)* | Path to JSON regional media backend registry |
| `TISCORD_PEER_KEY_FILE` | *(optional)* | Path to Primary Ed25519 peer authority key (`/data/peer-authority.key`) |
| `TISCORD_VAPID_SUBJECT` | *(optional)* | Contact URL or `mailto:` URI for Web Push VAPID notifications |
| `TISCORD_WEB_DIR` | `../client/apps/ui/dist` | Path to built web UI static assets |
| `TISCORD_IMAGE` | `ghcr.io/tiscordrust/server:main` | Compose server image |
| `TISCORD_WEB_IMAGE` | `ghcr.io/tiscordrust/client-web:main` | Compose web client image |
| `TISCORD_UPLOAD_DIR` | `uploads` | Directory for attachments, avatars, icons, banners, emojis, stickers, sounds |
| `TISCORD_PUBLIC_URL` | *(see below)* | Comma-separated trusted origins for key sign-in and device linking |
| `TISCORD_NODE_NAME` | *(unset)* | Optional override. Leave empty to retain the label saved in `/admin/` |
| `TISCORD_NODE_REGION` | *(optional)* | Human-readable node location (e.g. `Tehran`, `Frankfurt`) |
| `TISCORD_NODE_COUNTRY` | *(optional)* | 2-letter ISO country badge shown in the server rail (e.g. `IR`, `DE`) |
| `TISCORD_SEED_DEFAULT_GUILD` | `true` | Auto-seed the default **Squad** Primary Hub on fresh installs |
| `TISCORD_ADMIN_USER` | *(optional)* | Unattended first-boot owner username (requires `TISCORD_ADMIN_PASS`) |
| `TISCORD_ADMIN_PASS` | *(optional)* | Unattended first-boot owner password (8–128 chars) |
| `TISCORD_INSTANCE_OWNER` | *(optional)* | Override/bootstrap instance owner by username or user ID |
| `TISCORD_PRIMARY_GUILD` | *(optional)* | Override/bootstrap Primary Hub by name or guild ID |

Set `TISCORD_PUBLIC_URL` to the exact origins users open (e.g. `https://chat.example.org,https://mirror.example.org`). Without it, the server uses `https://<TISCORD_DOMAIN>` or localhost/127.0.0.1 for local dev.

</details>

---

## Download Tiscord

<p align="center">
  <a href="https://tiscordrust.github.io/#/en/join"><img src="https://img.shields.io/badge/Find_my_download-5948EC?style=for-the-badge&logo=github&logoColor=white" alt="Find my download"></a>
  <a href="https://tiscordrust.github.io/#/fa/join"><strong>دانلود پیشنهادی برای دستگاه من</strong></a>
</p>

The download page checks your browser for the operating system and processor. Choose manually if you are downloading for another machine.

| Platform | Processor | Packages |
| :--- | :--- | :--- |
| 🪟 [Windows](https://tiscordrust.github.io/#/en/join/windows) | x64 · ARM64 | EXE · MSI where available |
| 🍎 [macOS](https://tiscordrust.github.io/#/en/join/macos) | Apple silicon · Intel | DMG |
| 🐧 [Linux](https://tiscordrust.github.io/#/en/join/linux) | x64 · ARM64 | AppImage · DEB · RPM |
| 🌐 [Web & mobile](https://tiscordrust.github.io/#/en/join/web) | Android · iOS · desktop | Open your community’s HTTPS address |

Package availability varies by release. [Browse all releases](https://github.com/TiscordRust/client/releases) or [verify a download with SHA256SUMS](https://github.com/TiscordRust/client/releases/latest/download/SHA256SUMS).

## Development

Clone the client and server as sibling directories. For local web hosting, build the client with `npm --prefix ../client/apps/ui ci` and `npm --prefix ../client/apps/ui run build` or set `TISCORD_WEB_DIR` to an existing bundle. The embedded admin panel builds independently.

Run `cargo run --locked -p tiscord-server` for the API. See [development and release checks](https://github.com/TiscordRust/docs/blob/main/DEVELOPMENT.md).

Compose builds the web image from the client Git repository. For an offline checkout set `TISCORD_WEB_CONTEXT` to the absolute path of your local `client/apps/ui` directory. Tagged server images use `ghcr.io/tiscordrust/server` and web images use `ghcr.io/tiscordrust/client-web`.
