# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **Tiscord**, please **do not** open a public GitHub issue with exploit details.

Instead, report it privately via GitHub **Security Advisories** (*Security → Advisories → Report a vulnerability* in this repository) or contact the maintainer directly through their GitHub profile. Include:

- A clear description of the vulnerability and its potential impact
- Steps to reproduce or a minimal proof of concept
- Any suggested fix or mitigation (optional)

We aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.

---

## Production Deployment Checklist

Before exposing a self-hosted Tiscord server to the internet:

1. **Always set a strong `TISCORD_JWT_SECRET`** (at least 32 random bytes, e.g. `openssl rand -hex 32`). Never use the development fallback secret.
2. **Replace default LiveKit credentials** in both `deploy/livekit.yaml` and `deploy/.env` (`LIVEKIT_API_KEY` / `LIVEKIT_API_SECRET`).
3. **Terminate TLS (`https://` and `wss://`)** in front of both Tiscord and LiveKit (for example using `docker compose --profile tls up -d --build` with Caddy).
4. **Lock down registrations once your group has joined**: sign in to the **`/admin/` Superadmin Panel** (**Policy & limits**) and switch **New Account Registrations** to *Closed*, or set a **Verification Level** / **Pause All Invites** on your servers as needed.
5. **Review Role Server-Creation Quotas** in **`/admin/` → Policy & limits**: keep `@everyone` at `0` servers unless you want members to create additional servers on your host.
6. **Enable Superadmin 2FA & proxy controls**: enable TOTP 2FA in **`/admin/` → Access & 2FA** (optionally backing it with a dedicated `TISCORD_TOTP_KEY`), and set `TISCORD_TRUSTED_PROXIES` if your reverse proxy runs on a non-loopback address.

---

## Built-In Security Controls

- **Passwords & Auth** use Argon2id, an 8–128 byte password limit, signed JWTs, trusted-proxy-aware per-IP auth rate limiting (`TISCORD_TRUSTED_PROXIES`), and bounded challenge/rate-limit stores. Changing a password increments `session_version`, disconnects active gateway sockets, revokes Superadmin panel sessions and console codes, and returns a fresh session token.
- **Password recovery** requires a code created in Settings → Password while you still know the current password. Save it privately. The server stores its SHA-256 digest. The code expires after one year or when replaced or used. A successful reset invalidates existing session tokens, revokes Superadmin panel sessions and console codes, and disconnects the account's gateway sockets. Password recovery does not restore encryption keys or revoke linked cryptographic identities.
- **Superadmin Panel (`/admin/`) & Host Operations**: isolated in-memory admin sessions (normal chat JWTs and bot tokens are rejected on `/api/admin/*`, and permissive CORS is excluded from `/admin/*`, `/api/admin/*`, and `/api/agent/*`), four-role RBAC (**Owner**, **Policy Admin**, host-scoped **Operator**, **Auditor**), AES-256-GCM encrypted RFC 6238 TOTP 2FA, single-use 5-minute console recovery codes, and an outbound-only host agent (`scripts/node_agent.py`) that executes only locally staged Git commits.
- **Role Hierarchy & Anti-Escalation**: 52-bit RBAC permissions enforced server-side; non-admin role managers cannot grant permissions they lack (including via channel overrides), edit/delete/assign roles at or above their own rank, or modify Primary Hub server-creation quotas.
- **Regional Edge, Hybrid & Replica Isolation**: Ed25519 domain-separated peer authentication (`POST /api/peers/exchange`), signed Hybrid outage grants bound to specific browser keys with no primary JWTs or account DB on regional hosts, and epoch-fenced standby Replicas (`scripts/replica.py`) preventing split-brain writers.
- **Channel & Upload Isolation**: Channel attachment uploads require `VIEW_CHANNEL | SEND_MESSAGES | ATTACH_FILES` and non-timed-out status; attachment downloads enforce channel `VIEW_CHANNEL` visibility and respect dynamic `max_upload_mb` limits.
- **SSRF Protection**: Link preview unfurling validates URL schemes, blocks private/loopback/link-local/metadata IP ranges, caps redirects and body size, and proxies only validated raster images.
- **Anti-Abuse Rate Limiters & Caps**: Per-user sliding-window limiters for messages, uploads, and resource creation, plus configurable instance-wide maximums for channels, categories, roles, members, and upload sizes.
- **Remote Desktop Hardening**: Mutual Close Friend check, per-session host acceptance, scoped 5-minute LiveKit tokens, native OS control confirmation dialog on desktop, server-side room eviction on revoke/disconnect, and `Ctrl/Cmd+Alt+Shift+Q` global emergency kill switch.
- The [desktop capture preview](https://github.com/TiscordRust/docs/blob/main/RUSTDESK_SCREEN_SHARE.md) asks for native confirmation of one entire display per share. Notifications and other visible windows can appear. System audio requires a separate opt-in on supported Macs. Capture grants no input or file access. Native capture stays disabled in encrypted rooms. Microphone-only rooms receive no screen ticket. Closing the main window or using the emergency shortcut revokes native capture.
- Screen video in voice channels and direct calls uses a private RustDesk relay. Publish only the Tiscord TLS endpoint, keep hbbr on loopback and forward WebSocket upgrades for `/ws/screen`. The API validates a separate screen ticket and checks current LiveKit membership at admission and every ten seconds. Each Watch derives a fresh secretbox key. Outside encrypted rooms, peer identity and key exchange rely on trusted Tiscord and LiveKit signaling. In encrypted rooms, key derivation also requires the current voice epoch key. System audio uses a separate LiveKit publication. Watch is a client subscription choice, not an access boundary among authorized room members.

---

## Post-Quantum E2EE & Multi-Node Security Model

### Cryptographic Design
- **Hybrid Post-Quantum Key Exchange**: `X-Wing` (`ML-KEM-768` FIPS 203 + `X25519` + `SHA3-256`) defends against *Harvest Now, Decrypt Later* quantum adversaries while remaining at least as strong as classical `X25519`.
- **Authenticated Encryption**: `AES-256-GCM` (256-bit keys for 128-bit post-quantum Grover security) with strict AAD binding (`group_id`, `epoch`, `sender_device_id`, `counter`) and 256-byte bucket padding to reduce message length leakage.
- **Attachments**: Encrypted client-side with a fresh random 256-bit `AES-256-GCM` key + SHA-256 plaintext hash stored inside the encrypted message envelope. The server scrubs uploaded filename/MIME to `blob.enc` / `application/octet-stream`.
- **Voice, Video & Screen Share**: End-to-end encrypted in WebRTC using LiveKit's **SFrame 256-bit AES-GCM** worker with per-sender keys derived via HKDF-SHA256 from the voice channel's PQ-E2EE epoch secret. LiveKit SFU forwards only opaque encrypted frames.
- The client checks master-signed device bindings, owner signatures on guild admissions, predecessor signatures, wrap digests and per-message device signatures. It pins master keys on first use. Compare safety numbers independently before trusting a new contact or approving their device. Initial discovery and group DM membership still depend on the node. A malicious node can hide devices or fork the view of a group.
- An owner signs a pending request for a specific guild, account, device binding and nonce. In ticket mode the owner can copy that signature to the requester through a separate channel. The requester redeems it once from the Security panel. Leaving the guild clears admission.
- New epochs use signed X-Wing prekeys when available. The recipient stores the private seed locally, then erases it after durably installing the epoch. An exhausted pool uses the signed long-term device key, so later compromise of that key can reveal those wraps. The local cache retains up to 64 epochs for history. A compromised device can expose cached history. The protocol does not guarantee forward secrecy or immediate post-compromise recovery.
- Clients compare recipients before sending and refresh after 50 local sends per epoch. The server rejects stale recipient lists and epochs on writes. Live voice rechecks membership periodically and disconnects on key verification failure. Whispers are disabled in encrypted guilds. Removing access cannot erase previously delivered data.
- The desktop client verifies a round trip to the OS keychain before reporting success. On the web, local storage contains the key used to encrypt the local cache. Protect the browser profile. Offline vault exports recover the master identity only. Keep the encrypted file and recovery key separate.
- JPEG, PNG and WebP uploads are re-encoded to remove image metadata. GIF animation retains the original file and its metadata. Other file types can also contain identifying metadata.
- **Anti-Downgrade & Zero Server Leakage**: `is_encrypted` is immutable once created; clients locally pin encrypted guilds and lock sending if a server ever reports a downgrade; server-side link previews, AutoMod content scanning, and SQLite `LIKE` search are disabled on encrypted servers.

### Upgrading from a development build of PR 5

Upgrade the server and clients together. Back up the database and export identity vaults first. Migration 0017 archives old epoch transcripts and starts a fresh signed chain. The updated client refuses to display earlier unsigned encrypted messages. Non-owner devices require a new signed admission. Existing plaintext conversations remain available.

### Hosting and device trust
- **Passive SSH Compromise** (reading `tiscord.db`, `uploads/`, memory dumps, or LiveKit traffic): **Both Desktop and Web clients** protect message, file, and voice confidentiality.
- **Active Root SSH Compromise** (an attacker modifying files on the server host in real time):
  - Use a verified desktop build from a trusted source. The UI is bundled locally and uses OS key storage. Neither client protects a compromised endpoint.
  - A standard web browser loads JS/HTML directly from the server on every visit, so no browser-served app can defend against a root attacker who actively tampers with the served JS bundle.
- **Metadata Boundaries**: Like Signal/Discord DAVE, the Delivery Service still observes account usernames, guild/channel membership lists, timestamps, IP addresses, and ciphertext bucket sizes. For network-level privacy across regional nodes, pair Sovereign Multi-Node routing with TLS/TURN or a trusted VPN.
