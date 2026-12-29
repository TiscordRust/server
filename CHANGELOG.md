# Changelog

All notable changes to Tiscord are documented in this file.

## [Unreleased]

## [0.5.7] - 2026-12-29 (Stable)

### Added
- Scoped Music Bot playback, queues, vote-skip counts, and `music.state` WebSocket broadcasts to each participant's active voice channel so different voice rooms in the same server can play independent music simultaneously.
- Required active voice channel membership for music playback and queue mutations, automatically syncing room state on voice join and notifying the music bot on voice leave.

### Fixed
- Added `Content-Length` headers on `206 Partial Content` audio stream responses for cleaner browser seeking and range playback.

## [0.5.6] - 2026-12-29 (Stable)

### Changed
- Updated admin console and onboarding guidance for managed music bot pairing and platform-specific desktop packages.

## [0.5.5] - 2026-12-28 (Stable)

### Added
- Permission-aware live previews, activity details and call synchronisation.
- Upgraded superadmin console UX, interactive API docs and tuned SQLite WAL.

### Changed
- Dependency updates: livekit-api 0.12.3, uuid 1.30, tokio-tungstenite 0.30, infer 0.22, logos 0.16, and Docker/GitHub Actions bumps.

## [0.4.16] - 2026-12-19 (Server)

### Added
- **Optional `yt-dlp` + `bgutil` PO-Token Sidecar (`youtube` Compose Profile)**: Added an opt-in loopback-only sidecar (`deploy/ytdlp-sidecar/`) and `bgutil-ytdlp-pot-provider` service under `profiles: ["youtube"]` in `deploy/docker-compose.yml`, keeping the main Rust server image dependency-free. Added hot-reloadable `TISCORD_YTDLP_SIDECAR_URL` and encrypted `TISCORD_YTDLP_SIDECAR_TOKEN` settings (plus `node_agent.py` allowlist support), Cookie Pool failover rotation, dedicated no-proxy loopback client, `POST /api/admin/music/sidecar/test`, `DELETE /api/admin/music/sidecar`, and the **Optional YouTube Sidecar** card in `/admin/` (`Music & Bots`).

### Fixed
- **End-of-Stream Tail Probing & Accurate Debug Matrix**: `probe_stream_url_raw` and the YouTube Debug Matrix now probe the tail of streams larger than 320 KiB (`bytes={cl-2}-{cl-1}`) to immediately catch YouTube PO-Token/range cutoffs occurring past 256 KiB or 1 MiB. Lowered chunked range downloads to `256 KiB` with `WARN` logging on chunk/download failures.
- **Fallback Cache Isolation & Distinctive Title Matching**: Saved SoundCloud fallback downloads under a separate `fallback:sc:...` cache key so they never poison a YouTube target's cache key, and added `has_distinctive_title_match` (with minimum score raised to `70`) so SoundCloud fallback never substitutes a different song sharing only generic words with the requested track.

## [0.4.15] - 2026-12-19 (Server)

### Fixed
- **YouTube Player Profile Priority & Premature Cookie Break**: Reordered `PLAYER_PROFILES` to try `ANDROID` and `IOS` before `ANDROID_VR` and `TVHTML5_SIMPLY_EMBEDDED_PLAYER`, and removed the early `break` on `LOGIN_REQUIRED` / HTTP `403` from a single profile so healthy clients (`ANDROID`/`IOS`) are still attempted with the same cookie (and the cookie is only placed on cooldown if every profile and Watch HTML fail).

## [0.4.14] - 2026-12-19

### Added
- **Superadmin YouTube Debug Matrix (`POST /api/admin/music/youtube/debug`)**: Added a secret-safe diagnostic matrix in `/admin/` (`Music & Bots`) that tests every cookie (plus anonymous), every InnerTube player profile, Watch HTML, Invidious/Piped fallbacks, and SoundCloud fallback query scoring—probing both `bytes=0-1` and `bytes=300000-300001` to pinpoint PO-Token/bot-check/HTTP 403 causes without returning cookie secrets, proxy credentials, or signed URLs/IPs.
- **Music Search Source Selector**: Added a persistent `Auto | SoundCloud | YT Music | YouTube` selector above the music player search bar (`BotAppsPanel.tsx`), wired directly to both `/music/search` and `/music/queue`.
- **Smart Music Auto-Ducking Threshold**: Added a `280 ms` attack debounce, `4 dB` hysteresis, and a user-configurable threshold slider (`-60 dB` to `-15 dB`, default `-38 dB`) with a live remote microphone level meter popover next to `Duck` (`speaking.ts`, `voice.ts`, `music.ts`, `BotAppsPanel.tsx`).
- **Discord-Style Inline Roles in MiniProfile**: Admins and members with `MANAGE_ROLES` can now remove roles on hover (`×`) and add/toggle roles directly from the `+` searchable picker inside `MiniProfile.tsx`, respecting 52-bit permission checks and role hierarchy.

### Fixed
- **Resolver Logging Filter**: Removed the custom `target: "tiscord::music"` override in `media_resolver.rs` so music resolver diagnostics appear under the default `tiscord_server=info` filter in container logs.

## [0.4.13] - 2026-12-19 (Server)

### Fixed
- **YouTube 256 KiB PO-Token `403` Detection & Generic SoundCloud Fallback**: `probe_stream_url_raw` now probes 2 bytes at offset `300_000` (`bytes=300000-300001`) for streams larger than 320 KiB (or `googlevideo.com` URLs with unknown length) to immediately reject YouTube streams that return `206` for `bytes=0-262143` and `403` past 256 KiB, logging rejections at `INFO` level for live diagnostics. Upgraded `clean_youtube_title` and added `build_soundcloud_fallback_queries` to strip common YouTube video tags, avoid duplicating artist names, and split mixed-script (e.g. Latin + Persian/Arabic) titles across ordered fallback queries.

## [0.4.12] - 2026-12-19

### Added
- **Default `DJ` Role on Primary Hub (`seed.rs`, `0043_hub_dj_role.sql`)**: Added a hoisted `DJ` role (`#9b59b6`, `🎧`, `position: 25`, `PERM_MANAGE_MUSIC`) to newly seeded Primary Hubs and existing hubs via one-time migration (without overriding future deletions/renames), automatically wired into `music_settings.dj_role_id`.

### Changed & Fixed
- **Full In-App Server & Role Management for Primary Hub**: Removed the legacy chat-API lock (`hub_admin.rs`, `bots.rs`) and UI `is_primary` restrictions (`Shell.tsx`, `SettingsModal.tsx`) so owners and permitted members can manage Server Settings, Roles & Permissions, channels, invites, moderation, and bots directly inside the app for every server including the Main Server. Superadmin (`/admin/`) remains focused on Linux server/instance-level configuration, while deleting the active Primary Hub (`409 Conflict`) and editing instance-wide role quotas (`max_owned_servers`) remain safely guarded. Also fixed `transfer_ownership` (`governance.rs`) to verify ownership before rejecting self-transfer.
- **Smooth Music Auto-Ducking**: Added a default `3s` release hold (`DUCK_RELEASE_DELAY_MS = 3000`) and smoothstep `500ms` fade-in/fade-out (`DUCK_FADE_MS = 500`, timer-driven so it completes even in background tabs) in `apps/ui/src/lib/music.ts`.
- **Edit Profile & Activity Modal Scroll**: Fixed trapped nested scrolling in `.profile-layout` by extending `.ui-modal-body:has(> .profile-layout)` and flexing `.profile-layout > .set-pane` in `apps/ui/src/styles.css`.

## [0.4.11] - 2026-12-19 (Server)

### Fixed
- **YouTube Upstream Audio `HTTP 403` Failover & Probing**: `resolve_youtube_stream` now probes candidate audio stream URLs with a lightweight `Range: bytes=0-1` request (matching `User-Agent`, `Origin`, and `Referer` headers) before accepting them, rejecting `403`/`401`/`429` CDN URLs and failing over across remaining InnerTube client profiles, cookies in the pool (marking a cookie cooling down only when all profiles fail), anonymous mode, and Invidious/Piped instances. Added a second-line automatic SoundCloud fallback in `music.rs` when a resolved YouTube CDN URL fails with HTTP `403`, `401`, or `410` during download.

## [0.4.10] - 2026-12-19 (Server)

### Added
- **YouTube / YT Music Multi-Cookie Failover Pool**: Upgraded encrypted `TISCORD_YOUTUBE_COOKIE` storage to support up to 20 ordered cookies (JSON array, `---`-separated paste, or legacy single raw/Netscape cookie strings) with zero DB migrations and `256 KB` value capacity. Added automatic failover across `PLAYER_PROFILES` and Watch HTML fallback with per-cookie in-memory health tracking and escalating cooldown on bot-check, `LOGIN_REQUIRED`, and HTTP `401`/`403`/`429` responses (ignoring unrelated errors like `Video unavailable`), plus anonymous fallback before Invidious/Piped.
- **Superadmin Cookie Pool UI & API**: Added `POST /api/admin/music/cookies`, `POST /api/admin/music/cookies/upload`, `POST /api/admin/music/cookies/{id}/move` (`top`/`up`/`down`), `POST /api/admin/music/cookies/{id}/reset-health`, and `DELETE /api/admin/music/cookies/{id}` (never exposing plaintext cookie secrets), alongside the ordered **YouTube / YT Music Cookie Pool** management card in `/admin/` with priority controls, health/cooldown badges, `ok`/`fail` counters, and pool counts in Music KPI and `.env` views.

## [0.4.9] - 2026-12-19

### Added
- **Music Bot Outbound Proxy (`TISCORD_MUSIC_PROXY`)**: Enabled `reqwest` `socks` feature (`http://`, `https://`, `socks4://`, `socks4a://`, `socks5://`, `socks5h://` with auth) for hot-reloadable outbound proxying across YouTube, YT Music, SoundCloud, Spotify, Invidious/Piped, and direct audio downloads. Skips local DNS checks when proxied (avoiding poisoned DNS sinkhole IPs in filtered networks while still blocking literal local/private IPs). Added encrypted storage, redacted status display, Superadmin **Outbound Proxy** card, `DELETE /api/admin/music/proxy`, `POST /api/admin/music/proxy/test`, Compose env passthrough, and `node_agent.py` allowlist support.
- **Authentic Stoat Sound Effects (AGPL-3.0)**: Replaced synthesized sine-wave beeps across notifications, DM/group/channel/mention/friend alerts, incoming/outgoing ringtones, poke, call join/leave, voice user join/leave, mute/unmute, deafen/undeafen, and stream start/end with real Stoat audio assets (`stoatchat/for-android` and `stoatchat/for-legacy-web`) bundled under `apps/ui/public/sounds/` with automatic `.ogg` / `.mp3` fallback and added `Mute`, `Deafen`, and `Stream` previews in Settings.
- **Live Stream Viewers List & Join/Leave Audio**: Added real-time viewer tracking and `{ type: "viewers" }` room broadcasts in `streams.ts`, Discord-style subtle viewer join/leave cues for the streamer (without retry spam), hover/click viewer list popover on the stream stage, and viewer count badges on streamer tiles and DM calls.
- **Live Stream & Camera Settings Popovers**: Added `<StreamControlsPopover>` (live resolution `720p`/`1080p`/`Source`, FPS `5`/`15`/`30`/`60`, viewer count, change source, stop stream via `ScreenEncoder.reconfigure()`) and `<CameraControlsPopover>` (device picker, quality `480p`/`720p`/`1080p`, FPS `15`/`30`, background `Off`/`Blur`/`Color` + swatches, turn off camera) wired into the voice dock (`Shell.tsx`), voice channel header (`VoiceView.tsx`), and direct calls (`CallLayer.tsx`).

## [0.4.8] - 2026-12-19 (Server)

### Added
- **Superadmin Console Redesign (`/admin/`)**: Complete dark-mode Linux infrastructure console redesign with grouped sidebar navigation (`Server`, `Music & Bots`, `Governance`, `Infrastructure`, `Security`), tabbed **Primary Hub** navigation, live progress bars (memory, disk, audio cache, traffic budgets), clean tables, and strict CSP-safe DOM rendering (zero `innerHTML`).
- **Encrypted Runtime `.env` Configuration (`0041_runtime_config.sql`, `runtime_config.rs`)**: Manage and override `.env` variables directly from `/admin/` with `AES-256-GCM` encryption bound per key (secrets are never returned to the browser). Hot-reloadable settings apply immediately without restart (`TISCORD_YOUTUBE_COOKIE`, `SPOTIFY_CLIENT_ID`/`SECRET`, `SOUNDCLOUD_CLIENT_ID`, `TISCORD_INVIDIOUS_INSTANCES`, `TISCORD_PIPED_INSTANCES`, `TISCORD_MUSIC_CACHE_LIMIT_MB`, node identity, `TISCORD_METRICS_TOKEN`, `OTEL_EXPORTER_OTLP_ENDPOINT`); startup-bound settings support password-confirmed `.env` export.
- **Music & Bot Studio (`#music`)**: Dedicated YouTube/YT Music cookie manager accepting both raw `Cookie:` headers and Netscape `cookies.txt` file paste/upload with safe auth-token health diagnostics, provider key overrides, Invidious/Piped fallback lists, SoundCloud `client_id` refresh, LRU disk cache stats & purge, live resolver/search tester with latency reporting, per-guild music bot enable/disable toggle, DJ/queue settings editor, queue inspector, and playback controls (`pause`, `resume`, `skip`, `stop`, `clear_queue`).
- **Linux Host Diagnostics (`GET /api/admin/system`)**: Exposes host memory (`/proc/meminfo`), load average, uptime, SQLite DB/WAL size, uploads size, music cache usage, entity counts, and configuration security advisories.
- **Allowlisted Remote Host Actions (`0042_host_actions.sql`, `scripts/node_agent.py`)**: Encrypted outbound-agent dispatch for `sync_env` (writes only allowlisted keys to `deploy/.env` with timestamped `0600` backup, preserves comments/unrelated keys, escapes `$` as `$$`, optional `docker compose up -d tiscord`), `restart_service` (`tiscord`, `livekit`, `caddy`, `hbbr`, `regional`), and `compose_status`. Passed all music and observability env vars through `deploy/docker-compose.yml`.

## [0.4.7] - 2026-12-19

### Added
- **Interactive Bot Apps & Music Player UI**: First-class embedded Bot Apps panel (`Music & Bot Apps` button in the guild sidebar, `Music` shortcut in voice channels, and a live `MusicMiniDock` above the user bar) with 5 tabs (`Music Player`, `Artists`, `Playlists`, `DJ & Roles`, `Bots & Apps`) and personal bot account management wired to `/api/bots`.
- **100% Pure-Rust Native Media Resolver** (`crates/server/src/media_resolver.rs`): Zero external binaries (`yt-dlp`, Python, `ffmpeg` removed from `deploy/Dockerfile`). Supports YouTube & YouTube Music via InnerTube (`WEB`, `WEB_REMIX`, `ANDROID_VR`, `ANDROID`, `IOS`, `TVHTML5_SIMPLY_EMBEDDED_PLAYER`, playlist `playlistVideoRenderer` + `lockupViewModel`, chunked HTTP Range downloads), SoundCloud API v2 (auto `client_id` discovery, progressive MP3 & unencrypted HLS `.m3u8` segment concatenation), Spotify track/album/playlist auto-conversion (optional official API + key-free embed/oEmbed fallback), SSRF-safe direct audio URLs, optional `TISCORD_YOUTUBE_COOKIE`, and optional `TISCORD_INVIDIOUS_INSTANCES` / `TISCORD_PIPED_INSTANCES` fallbacks.
- **Artist Radio & Multi-Artist Shuffle**: Verify official artist profiles (`YT Music` / `SoundCloud`) before queuing their top songs, or select up to 10 artists for round-robin shuffled mixes (`GET /api/guilds/{id}/music/artists`, `POST /api/guilds/{id}/music/artist-radio`).
- **DJ Role & Collaborative Queue**: Added `PERM_MANAGE_MUSIC` (`1 << 27`), per-guild `dj_role_id`, JMusicBot-style `FairQueue` interleaving (`linear`/`fair`), `Vote Skip`, requester track ownership, persistent SQLite queue, `Auto-Playlist` fallback, LRU disk cache, and Muse-style speaking auto-ducking.
- **Windows Native Self-Excluding Screen-Share Audio**: Added WASAPI Process Loopback capture (`PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE`) for native DXGI/GDI screen sharing on Windows 10 2004+ / Windows 11 so Tiscord's own audio is excluded automatically, matching macOS ScreenCaptureKit.

### Changed & Fixed
- Unified smart search automatically searches YouTube Music first and falls back to SoundCloud without requiring a manual source toggle.
- Skipped and finished tracks are automatically removed from the queue (respecting `Repeat 1` replay and `Repeat All` queue rotation).
- Seamless YouTube → SoundCloud fallback across all YouTube, YT Music, Spotify, and Artist Radio tracks, rejecting unwanted variants (`remix`, `cover`, `slowed`, `reverb`, `live`, etc.) unless requested, and updating real matched title, artist, duration, thumbnail, and source badge in the database.
- Proactive sequential lookahead worker pre-resolves and caches up to 6 upcoming tracks ahead of playback.
- Failed tracks stop the playback clock, hide the `Play` button, and expose `Retry`, `Search Alternative`, and `Delete` actions; unknown durations read real duration from `<audio>` metadata so seeking works reliably.
- Artwork uses `<TrackArt />` with `referrerPolicy="no-referrer"` and clean icon fallbacks to prevent broken Google/YouTube CDN thumbnails.
- Browser/WebView2 screen-share audio now requests `restrictOwnAudio: true`, `suppressLocalAudioPlayback: true`, and `selfBrowserSurface: "exclude"` (with safe fallback on older browsers/WebViews) to prevent Tiscord audio echo, and defaults `suppressLocalAudioPlayback` to `true`.
- Settings modals (user, server, and channel) now scroll the sidebar navigation and content pane independently on desktop and mobile.

## [0.4.6] - 2026-12-18

### Added
- **Camera Background Effects**: Blur and Virtual backgrounds now use ML person segmentation (MediaPipe Tasks Vision `ImageSegmenter` with the Selfie Segmenter model, GPU with CPU fallback) so only the background is blurred/replaced while the user stays sharp, with temporally smoothed, feathered mask edges. The WASM runtime and model are bundled same-origin (offline-capable and compatible with the desktop CSP) and lazy-loaded only when an effect is enabled; the previous oval vignette remains as a fallback while the model loads or when ML is unavailable. Applies identically in Settings preview and live calls.

## [0.4.5] - 2026-12-18

### Added
- **CI & Supply Chain**: Added `test:protocol`, Vitest coverage (`test:coverage`), and UI regression test suites to UI CI, `rustfmt`/`clippy` checks across both Rust workspaces on Linux/macOS/Windows, Dependabot configuration (Cargo, npm, Docker, GitHub Actions), CodeQL + Trivy SARIF + dual-workspace `cargo audit`/`npm audit` security workflow, Windows/Linux ARM64 release targets, and automated `SHA256SUMS` verification.
- **Desktop**: macOS Dock reopen handling, deep-link invite routing (`tiscord://join`), debounced atomic window geometry persistence with off-screen monitor & title-bar clamping, two-way tray status & unread badge sync, bounded redacted local diagnostics & non-deadlocking panic logging, Win32 `ShellExecuteW` validated system browser opening (no `cmd.exe`), global hotkey startup sync & capability notices, cross-platform idle detection, OS permission settings shortcuts, native spellcheck preservation for text inputs, desktop zoom shortcuts (0.7–2.0), macOS native menus, and MediaSession integration across voice channels and direct calls.
- **Server & Security**: Graceful SIGTERM/SIGINT shutdown with WebSocket `CloseFrame(1001)`, `/readyz` 503 draining, and bounded `AckerBuffer` flush; `/healthz` & `/readyz` probes with Docker Compose healthcheck; per-session server-side logout/revocation (`user_sessions`) that also closes active WebSockets; configurable CORS allowlist (`TISCORD_CORS_ORIGINS`) exposing `X-Request-Id`; security response headers (CSP, `Permissions-Policy`, `nosniff`); user TOTP 2FA (`user_totp.rs`, AES-256-GCM at-rest encryption, 80-bit salted CAS single-use recovery codes, independent of admin RBAC TOTP); configured OIDC/SSO flow with PKCE (`S256`), `nonce`, server-side code exchange, and JWKS/HS256 ID-token verification (fail-closed when unconfigured); account data export & FK-safe confirmed deletion; structured JSON request logging with `X-Request-Id`; loopback/token-gated Prometheus `/metrics` with route-template cardinality protection & bounded OTel exporter; `/api/v1/*` parity across public REST & hub-managed endpoints with OpenAPI 3.1 route catalog and machine-readable `ApiError.code`; permission-gated voice channel status & pre-Watch stream thumbnails (`/api/v1/channels/{id}/voice-status`, blocked in E2EE guilds); WebSocket `session_id`/`seq` resume buffer with fail-closed channel/group/thread re-validation; unified cursor pagination across list endpoints; SQLite FTS5 (`unicode61`) Persian/English search; and backend APIs for P2 features (filtered guild search, polls, bookmarks, edit history, private threads, bot slash commands/interactions, rich presence, connections, per-guild profiles, timed status, DM privacy, group call tokens).
- **Voice, Video & Capture**: Shared camera device/quality/effect pipeline (`camera.ts`) across Settings preview and live voice/direct calls with recoverable unplug handling, Picture-in-Picture & Popout stream viewer surviving channel switches and closing cleanly on stream/call end (`streamWatch.ts`), Windows DXGI Desktop Duplication capturer with automatic GDI fallback, DXGI re-acquisition, and RAII-safe WASAPI loopback probing (`screen/dxgi.rs`, `docs/V04_WINDOWS_CAPTURE.md`), and cross-platform capture transport analysis (`docs/V05_SELECTIVE_CAPTURE.md`).
- **UI & Accessibility**: React `ErrorBoundary` recovery with desktop diagnostics logging, E2EE device revocation panel, Skip Link & modal/lightbox focus trapping with restoration, high-contrast & reduced-motion CSS rules, RTL/LTR bidi isolation, PWA maskable icons, and foundational UI helpers for i18n, view state, virtual list, optimistic messaging, upload progress, call reconnect, emoji/GIF, unread boundary, voice notes, push-to-mute, and streamer mode.

## [0.4.0] - 2026-04-01

- Core v0.4.0 release with Hybrid Node Discovery, Post-Quantum E2EE (X-Wing ML-KEM-768 + X25519 + SFrame), RustDesk view-only screen relay, and Superadmin RBAC panel.
