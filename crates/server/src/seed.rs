//! Default self-hosted `Squad` hub server seeder.
//!
//! When Tiscord is deployed fresh on a server, the first registered user (or an optional
//! `TISCORD_ADMIN_USER` + `TISCORD_ADMIN_PASS` bootstrap account) automatically becomes
//! the Instance Owner and receives a pre-configured **Squad** Main Hub Server complete with:
//! - Bundled Squad icon & banner (embedded directly into the server binary)
//! - Default hoisted roles (`Founder`, `Moderator`, `VIP`, `DJ`, `Gamer`, `Muted`, `@everyone`)
//!   with curated permissions and server-creation quotas (`@everyone = 0`, `Moderator = 1`,
//!   `VIP = 2`, `Founder = unlimited`)
//! - Organized categories (`Start Here`, `Community`, `Voice & Gaming`)
//! - Read-only guide & announcement channels (`#welcome`, `#tiscord-guide`, `#announcements`),
//!   community channels (`#general`, `#media-and-clips`, `#off-topic`), and voice rooms
//!   (`Lobby`, `Gaming Squad`, `Chill & Music`, `AFK Lounge` wired as the server AFK channel)
//! - Pinned welcome & Tiscord feature guide messages
//! - `auto_join_primary = true` so subsequent members land directly in Squad on signup.

use std::path::PathBuf;

use crate::{
    AppState,
    auth::hash_password,
    new_id, now,
    roles::{
        DEFAULT_EVERYONE_PERMS, DEFAULT_MOD_PERMS, PERM_ADD_REACTIONS, PERM_ALL, PERM_ATTACH_FILES,
        PERM_BAN_MEMBERS, PERM_CREATE_INVITES, PERM_CREATE_THREADS, PERM_MANAGE_EXPRESSIONS,
        PERM_MANAGE_MUSIC, PERM_POKE_MEMBERS, PERM_PRIORITY_SPEAKER, PERM_SEND_MESSAGES,
        PERM_USE_SOUNDBOARD, PERM_VIEW_CHANNEL, PERM_VOICE_CONNECT, PERM_VOICE_SPEAK,
    },
};

pub const DEFAULT_SQUAD_ICON: &[u8] = include_bytes!("../assets/default-squad-icon.webp");
pub const DEFAULT_SQUAD_BANNER: &[u8] = include_bytes!("../assets/default-squad-banner.webp");

const DEFAULT_SQUAD_NAME: &str = "Squad";
const DEFAULT_SQUAD_DESC: &str = "Pro Gaming & Voice Community — Self-Hosted Tiscord HQ";

const WELCOME_MSG: &str = "\
**Welcome to Squad — Your Self-Hosted Tiscord HQ!**

This is the default primary hub server of your private Tiscord instance. Every new member who joins your server lands here automatically.

**Server Rules**
1. Be respectful — no harassment, hate speech, or spam.
2. Keep media & clips in `#media-and-clips` and casual chat in `#general`.
3. Use `Gaming Squad` for 5-stack sessions and `Chill & Music` for relaxed hangs.
4. Going away? You'll automatically move to `AFK Lounge` after 5 minutes of silence.

**Default Roles & Server Quotas**
• 👑 **Founder** — Full instance & server administration (unlimited servers)
• 🛡️ **Moderator** — Chat & voice moderation, timeouts, kicks/bans, audit logs (up to 1 extra server)
• ⭐ **VIP** — Priority Speaker, custom invites & soundboard perks (up to 2 extra servers)
• 🎮 **Gamer** — Community member badge with voice, streaming & threads
• 🎧 **DJ** — Controls the music bot queue, playback & playlists
• **@everyone** — Standard member access (cannot create extra servers unless granted a role above)

Check out `#tiscord-guide` next to explore every built-in feature!";

const GUIDE_MSG: &str = "\
**Tiscord Feature Guide — Everything Built Into Your Server**

**1. Voice & TeamSpeak-Grade Audio**
• Join any voice room under **Voice & Gaming** for ultra-low-latency audio with built-in **RNNoise** noise suppression and **Push-to-Talk**.
• Right-click any voice participant to adjust their **individual volume (0–200%)** or **Local Mute** them just for yourself.
• Moderators can **Server Mute**, **Server Deafen**, **Disconnect**, or **drag & drop** a member directly onto another voice channel to move them!
• Use **Soundboard**, **Whisper Lists** (private voice side-channels), **Priority Speaker**, **Poke**, and **Password-Protected Voice Rooms**.

**2. Drag & Drop Sorting**
• **Servers**: Drag server icons in the left rail to set your personal order.
• **Categories & Channels**: Users with *Manage Channels* can drag categories up/down, reorder channels, or drop any channel right into another category.
• **Roles**: Drag custom roles in **Server Settings → Roles** to arrange hierarchy priority.

**3. Private Server Governance & Security**
• Open **Server Settings → Security & Limits** to control **Verification Levels**, **Pause All Invites (Emergency Lockdown)**, **Open/Closed Registrations**, **Auto-Join to Main Server**, and global anti-abuse limits.
• Configure **Server Creation Quotas** per role inside **Squad → Roles** so only trusted roles can create additional servers on your host.

**4. Community & Friends**
• Right-click anywhere for custom context menus; click any member to open their **Mini Profile**, custom status, bio, banner, and live **Game Activity**.
• Add **Friends** for 1-on-1 DMs, **Voice/Video Calls**, and mutual **Close-Friend Remote Desktop** screen control.
• Press `Ctrl+F` to search messages, start **Threads**, **Pin** messages, or set up **AutoMod**, **Slowmode**, **Custom Emojis/Stickers**, and **Server Templates** in Server Settings.";

const ANNOUNCEMENT_MSG: &str = "\
🎉 **Your private Tiscord instance is live!**
Invite your squad by copying an invite code from the **Squad** menu (top-left) or creating timed/limited invite links under **Server Settings → Invites**.
To lock down public signups once everyone has joined, switch **New Account Registrations** to *Closed* inside **Server Settings → Security & Limits**.";

const GENERAL_MSG: &str = "\
Hey everyone! 👋 Welcome to `#general` — drop a message, test link previews & uploads, or hop into **Lobby** to test your mic!";

/// Optional unattended first-boot bootstrap: if `TISCORD_ADMIN_USER` and `TISCORD_ADMIN_PASS`
/// are both configured and the database currently has zero users, create the admin user and
/// seed the default `Squad` hub server immediately on startup.
pub async fn bootstrap_default_instance(s: &AppState) {
    if !s.config.seed_default_guild {
        return;
    }
    let Ok(admin_user) = std::env::var("TISCORD_ADMIN_USER") else {
        return;
    };
    let Ok(admin_pass) = std::env::var("TISCORD_ADMIN_PASS") else {
        return;
    };
    let username = admin_user.trim();
    if username.len() < 2 || username.len() > 32 || admin_pass.len() < 8 || admin_pass.len() > 128 {
        tracing::warn!(
            "TISCORD_ADMIN_USER / TISCORD_ADMIN_PASS ignored: username must be 2-32 chars and password 8-128 chars"
        );
        return;
    }

    let user_count: i64 = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users")
        .fetch_one(&s.db)
        .await
        .unwrap_or(1);
    if user_count > 0 {
        return;
    }

    let Ok(hash) = hash_password(admin_pass).await else {
        return;
    };
    let uid = new_id();
    let ts = now();
    if sqlx::query(
        "INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, ?, ?)",
    )
    .bind(&uid)
    .bind(username)
    .bind(&hash)
    .bind(ts)
    .execute(&s.db)
    .await
    .is_ok()
    {
        tracing::info!("bootstrapped initial instance owner account '{username}'");
        if let Err(e) = seed_default_squad(s, &uid).await {
            tracing::warn!("failed to seed default Squad server on bootstrap: {e:?}");
        }
    }
}

/// Seed the default **Squad** Primary Hub Server for `owner_id` on a fresh instance (zero guilds).
/// Returns `Ok(Some(guild_id))` if seeded, or `Ok(None)` if a guild already existed.
pub async fn seed_default_squad(
    s: &AppState,
    owner_id: &str,
) -> Result<Option<String>, sqlx::Error> {
    let guild_count: i64 = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM guilds")
        .fetch_one(&s.db)
        .await?;
    if guild_count > 0 {
        return Ok(None);
    }

    let ts = now();
    let gid = new_id();
    let invite: String = new_id().chars().filter(|c| *c != '-').take(8).collect();

    // Write bundled Squad icon & banner into the server's uploads directory.
    let icon_path = PathBuf::from(&s.config.upload_dir)
        .join("guild_icons")
        .join(&gid);
    let banner_path = PathBuf::from(&s.config.upload_dir)
        .join("guild_banners")
        .join(&gid);
    let mut icon_ts: Option<i64> = None;
    let mut banner_ts: Option<i64> = None;
    if let Some(p) = icon_path.parent()
        && tokio::fs::create_dir_all(p).await.is_ok()
        && tokio::fs::write(&icon_path, DEFAULT_SQUAD_ICON)
            .await
            .is_ok()
    {
        icon_ts = Some(ts);
    }
    if let Some(p) = banner_path.parent()
        && tokio::fs::create_dir_all(p).await.is_ok()
        && tokio::fs::write(&banner_path, DEFAULT_SQUAD_BANNER)
            .await
            .is_ok()
    {
        banner_ts = Some(ts);
    }

    let mut tx = s.db.begin().await?;

    // Double-check inside transaction to avoid races if two users register simultaneously.
    let existing_guilds: i64 = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM guilds")
        .fetch_one(&mut *tx)
        .await?;
    if existing_guilds > 0 {
        tx.rollback().await?;
        let _ = tokio::fs::remove_file(&icon_path).await;
        let _ = tokio::fs::remove_file(&banner_path).await;
        return Ok(None);
    }

    // 1. Guild & owner membership
    sqlx::query(
        "INSERT INTO guilds (id, name, owner_id, invite_code, description, icon_updated_at, banner_updated_at, afk_timeout_secs, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 300, ?)",
    )
    .bind(&gid)
    .bind(DEFAULT_SQUAD_NAME)
    .bind(owner_id)
    .bind(&invite)
    .bind(DEFAULT_SQUAD_DESC)
    .bind(icon_ts)
    .bind(banner_ts)
    .bind(ts)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO guild_members (guild_id, user_id, role, joined_at) VALUES (?, ?, 'owner', ?)",
    )
    .bind(&gid)
    .bind(owner_id)
    .bind(ts)
    .execute(&mut *tx)
    .await?;

    // 2. Default roles (curated permissions, hoist, icons, and server-creation quotas)
    let everyone_id = new_id();
    let founder_id = new_id();
    let mod_id = new_id();
    let vip_id = new_id();
    let dj_id = new_id();
    let gamer_id = new_id();
    let muted_id = new_id();

    let mod_perms =
        DEFAULT_EVERYONE_PERMS | DEFAULT_MOD_PERMS | PERM_BAN_MEMBERS | PERM_MANAGE_EXPRESSIONS;
    let vip_perms = DEFAULT_EVERYONE_PERMS | PERM_PRIORITY_SPEAKER | PERM_CREATE_INVITES;
    let dj_perms = DEFAULT_EVERYONE_PERMS | PERM_MANAGE_MUSIC;
    let gamer_perms = PERM_VIEW_CHANNEL
        | PERM_SEND_MESSAGES
        | PERM_VOICE_CONNECT
        | PERM_VOICE_SPEAK
        | PERM_USE_SOUNDBOARD
        | PERM_POKE_MEMBERS
        | PERM_ATTACH_FILES
        | PERM_ADD_REACTIONS
        | PERM_CREATE_THREADS;
    let muted_perms = PERM_VIEW_CHANNEL;

    struct RoleSeed<'a> {
        id: &'a str,
        name: &'a str,
        color: &'a str,
        perms: i64,
        pos: i64,
        is_def: i64,
        hoist: i64,
        icon: &'a str,
        quota: i64,
    }
    let roles_seed = [
        RoleSeed {
            id: &everyone_id,
            name: "@everyone",
            color: "#99aab5",
            perms: DEFAULT_EVERYONE_PERMS,
            pos: 0,
            is_def: 1,
            hoist: 0,
            icon: "",
            quota: 0,
        },
        RoleSeed {
            id: &founder_id,
            name: "Founder",
            color: "#f1c40f",
            perms: PERM_ALL,
            pos: 50,
            is_def: 0,
            hoist: 1,
            icon: "👑",
            quota: -1,
        },
        RoleSeed {
            id: &mod_id,
            name: "Moderator",
            color: "#23a55a",
            perms: mod_perms,
            pos: 40,
            is_def: 0,
            hoist: 1,
            icon: "🛡️",
            quota: 1,
        },
        RoleSeed {
            id: &vip_id,
            name: "VIP",
            color: "#f0b232",
            perms: vip_perms,
            pos: 30,
            is_def: 0,
            hoist: 1,
            icon: "⭐",
            quota: 2,
        },
        RoleSeed {
            id: &dj_id,
            name: "DJ",
            color: "#9b59b6",
            perms: dj_perms,
            pos: 25,
            is_def: 0,
            hoist: 1,
            icon: "🎧",
            quota: 0,
        },
        RoleSeed {
            id: &gamer_id,
            name: "Gamer",
            color: "#5865f2",
            perms: gamer_perms,
            pos: 20,
            is_def: 0,
            hoist: 1,
            icon: "🎮",
            quota: 0,
        },
        RoleSeed {
            id: &muted_id,
            name: "Muted",
            color: "#95a5a6",
            perms: muted_perms,
            pos: 10,
            is_def: 0,
            hoist: 0,
            icon: "🔇",
            quota: 0,
        },
    ];
    for r in roles_seed {
        sqlx::query(
            "INSERT INTO guild_roles (id, guild_id, name, color, permissions, position, is_default, hoist, icon, max_owned_servers, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(r.id)
        .bind(&gid)
        .bind(r.name)
        .bind(r.color)
        .bind(r.perms)
        .bind(r.pos)
        .bind(r.is_def)
        .bind(r.hoist)
        .bind(r.icon)
        .bind(r.quota)
        .bind(ts)
        .execute(&mut *tx)
        .await?;
    }

    // Assign Founder role to initial owner so they immediately show the hoisted badge
    sqlx::query("INSERT INTO member_roles (guild_id, user_id, role_id) VALUES (?, ?, ?)")
        .bind(&gid)
        .bind(owner_id)
        .bind(&founder_id)
        .execute(&mut *tx)
        .await?;

    // 3. Default categories
    let cat_info = new_id();
    let cat_comm = new_id();
    let cat_voice = new_id();
    for (cid, name, pos) in [
        (&cat_info, "Start Here", 0i64),
        (&cat_comm, "Community", 1i64),
        (&cat_voice, "Voice & Gaming", 2i64),
    ] {
        sqlx::query(
            "INSERT INTO channel_categories (id, guild_id, name, position, created_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(cid)
        .bind(&gid)
        .bind(name)
        .bind(pos)
        .bind(ts)
        .execute(&mut *tx)
        .await?;
    }

    // 4. Default channels
    let ch_welcome = new_id();
    let ch_guide = new_id();
    let ch_announce = new_id();
    let ch_general = new_id();
    let ch_media = new_id();
    let ch_offtopic = new_id();
    let ch_lobby = new_id();
    let ch_gaming = new_id();
    let ch_chill = new_id();
    let ch_afk = new_id();

    let chans_seed: [(&str, &str, &str, &str, i64, i64, i64); 10] = [
        (&ch_welcome, "welcome", "text", &cat_info, 0, 0, 64_000),
        (&ch_guide, "tiscord-guide", "text", &cat_info, 1, 0, 64_000),
        (
            &ch_announce,
            "announcements",
            "text",
            &cat_info,
            2,
            0,
            64_000,
        ),
        (&ch_general, "general", "text", &cat_comm, 0, 0, 64_000),
        (
            &ch_media,
            "media-and-clips",
            "text",
            &cat_comm,
            1,
            0,
            64_000,
        ),
        (&ch_offtopic, "off-topic", "text", &cat_comm, 2, 0, 64_000),
        (&ch_lobby, "Lobby", "voice", &cat_voice, 0, 0, 64_000),
        (
            &ch_gaming,
            "Gaming Squad",
            "voice",
            &cat_voice,
            1,
            5,
            96_000,
        ),
        (
            &ch_chill,
            "Chill & Music",
            "voice",
            &cat_voice,
            2,
            0,
            128_000,
        ),
        (&ch_afk, "AFK Lounge", "voice", &cat_voice, 3, 0, 64_000),
    ];
    for (cid, name, kind, cat, pos, user_limit, bitrate) in chans_seed {
        sqlx::query(
            "INSERT INTO channels (id, guild_id, name, kind, category_id, position, user_limit, bitrate, slowmode_secs, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)",
        )
        .bind(cid)
        .bind(&gid)
        .bind(name)
        .bind(kind)
        .bind(cat)
        .bind(pos)
        .bind(user_limit)
        .bind(bitrate)
        .bind(ts)
        .execute(&mut *tx)
        .await?;
    }

    // Wire AFK Lounge as the server's AFK voice channel
    sqlx::query("UPDATE guilds SET afk_channel_id = ? WHERE id = ?")
        .bind(&ch_afk)
        .bind(&gid)
        .execute(&mut *tx)
        .await?;

    // Make #welcome, #tiscord-guide, and #announcements read-only for @everyone (still allowing reactions)
    let ro_allow = PERM_VIEW_CHANNEL | PERM_ADD_REACTIONS;
    let ro_deny = PERM_SEND_MESSAGES | PERM_CREATE_THREADS | PERM_ATTACH_FILES;
    for ro_ch in [&ch_welcome, &ch_guide, &ch_announce] {
        sqlx::query(
            "INSERT INTO channel_overrides (channel_id, role_id, allow_perms, deny_perms) VALUES (?, ?, ?, ?)",
        )
        .bind(ro_ch)
        .bind(&everyone_id)
        .bind(ro_allow)
        .bind(ro_deny)
        .execute(&mut *tx)
        .await?;
    }

    // 5. Starter pinned guide & welcome messages
    let starter_msgs: [(&str, &str, bool); 4] = [
        (&ch_welcome, WELCOME_MSG, true),
        (&ch_guide, GUIDE_MSG, true),
        (&ch_announce, ANNOUNCEMENT_MSG, true),
        (&ch_general, GENERAL_MSG, false),
    ];
    // Only legacy fixtures can contain server-authored guide messages.
    let encrypted: bool = sqlx::query_scalar("SELECT is_encrypted FROM guilds WHERE id=?")
        .bind(&gid)
        .fetch_one(&mut *tx)
        .await?;
    for (ch_id, body, pinned) in starter_msgs.into_iter().filter(|_| !encrypted) {
        sqlx::query(
            "INSERT INTO messages (id, channel_id, author_id, content, created_at, pinned_at, pinned_by)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(new_id())
        .bind(ch_id)
        .bind(owner_id)
        .bind(body)
        .bind(ts)
        .bind(if pinned { Some(ts) } else { None })
        .bind(if pinned { Some(owner_id) } else { None })
        .execute(&mut *tx)
        .await?;
    }

    // 6. Default AutoMod starter preset (disabled until owner enables)
    sqlx::query(
        "INSERT OR IGNORE INTO guild_automod (guild_id, enabled, blocked_words, block_links, max_mentions, action, timeout_secs, updated_at)
         VALUES (?, 0, '', 0, 6, 'block', 300, ?)",
    )
    .bind(&gid)
    .bind(ts)
    .execute(&mut *tx)
    .await?;

    // 7. Wire default DJ role into music_settings for the Hub
    sqlx::query(
        "INSERT OR IGNORE INTO music_settings (guild_id, dj_role_id, updated_at) VALUES (?, ?, ?)",
    )
    .bind(&gid)
    .bind(&dj_id)
    .bind(ts)
    .execute(&mut *tx)
    .await?;

    // 8. Mark Squad as Primary Hub Server + enable auto_join_primary for self-hosted private workflow
    sqlx::query("INSERT OR IGNORE INTO app_settings (id) VALUES (1)")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE app_settings
         SET primary_guild_id = ?,
             instance_owner_id = ?,
             auto_join_primary = 1,
             updated_at = ?
         WHERE id = 1",
    )
    .bind(&gid)
    .bind(owner_id)
    .bind(ts)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    // 8. Best-effort default server template so owners can clone the Squad layout in one click
    if let Ok(snap) = crate::server_pro::capture_guild_snapshot(s, &gid).await
        && let Ok(snap_json) = serde_json::to_string(&snap)
    {
        let code = format!(
            "tpl_{}",
            new_id()
                .chars()
                .filter(|c| *c != '-')
                .take(10)
                .collect::<String>()
        );
        let _ = sqlx::query(
            "INSERT INTO guild_templates (code, source_guild_id, name, description, snapshot_json, created_by, uses, created_at)
             VALUES (?, ?, ?, ?, ?, ?, 0, ?)",
        )
        .bind(&code)
        .bind(&gid)
        .bind("Squad Starter")
        .bind("Default Squad categories, channels, and roles layout")
        .bind(&snap_json)
        .bind(owner_id)
        .bind(ts)
        .execute(&s.db)
        .await;
    }

    tracing::info!("seeded default Squad Primary Hub Server ({gid}) for owner {owner_id}");
    Ok(Some(gid))
}
