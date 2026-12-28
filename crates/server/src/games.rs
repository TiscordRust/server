//! Server-managed game catalog (metadata + SVG logos) and live game activity presence.
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, header},
    response::IntoResponse,
};
use serde::Serialize;
use serde_json::json;
use sqlx::SqlitePool;

use crate::{
    AppState,
    auth::AuthUser,
    error::{ApiError, ApiResult},
    hub::GameActivity,
};

struct GameSeed {
    id: &'static str,
    name: &'static str,
    exes: &'static [&'static str],
    category: &'static str,
    color: &'static str,
}

/// Wrap a bundled official game/app icon PNG in an SVG so `/icon` keeps a single content type.
fn build_image_svg(png: &[u8]) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(png);
    // Tiny pixel-art icons (e.g. Stardew Valley's 32x32) look better scaled without smoothing.
    let pixelated = imagesize::blob_size(png).is_ok_and(|s| s.width < 64);
    let style = if pixelated {
        r#" style="image-rendering:pixelated""#
    } else {
        ""
    };
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64"><image href="data:image/png;base64,{b64}" x="0" y="0" width="64" height="64" preserveAspectRatio="xMidYMid meet"{style}/></svg>"##
    )
}

/// Official bundled icons for every catalog game/app, keyed by catalog id.
macro_rules! game_icons {
    ($($id:literal),* $(,)?) => {
        fn bundled_icon(id: &str) -> Option<&'static [u8]> {
            match id {
                $($id => Some(include_bytes!(concat!("../assets/games/", $id, ".png")).as_slice()),)*
                _ => None,
            }
        }
    };
}

game_icons!(
    "cs2",
    "valorant",
    "dota2",
    "lol",
    "gtav",
    "fivem",
    "minecraft",
    "fortnite",
    "apex",
    "warzone",
    "pubg",
    "overwatch2",
    "rocketleague",
    "r6siege",
    "rust",
    "eldenring",
    "cyberpunk2077",
    "rdr2",
    "eafc",
    "wow",
    "genshin",
    "roblox",
    "terraria",
    "stardew",
    "bg3",
    "dbd",
    "helldivers2",
    "lethalcompany",
    "tarkov",
    "witcher3",
    "palworld",
    "vscode",
);

const CATALOG: &[GameSeed] = &[
    GameSeed {
        id: "cs2",
        name: "Counter-Strike 2",
        exes: &["cs2.exe", "csgo.exe", "cs2"],
        category: "FPS",
        color: "#de9b35",
    },
    GameSeed {
        id: "valorant",
        name: "VALORANT",
        exes: &["valorant-win64-shipping.exe", "valorant.exe"],
        category: "FPS",
        color: "#ff4655",
    },
    GameSeed {
        id: "dota2",
        name: "Dota 2",
        exes: &["dota2.exe", "dota2"],
        category: "MOBA",
        color: "#c23c2a",
    },
    GameSeed {
        id: "lol",
        name: "League of Legends",
        exes: &["league of legends.exe", "leagueclientux.exe"],
        category: "MOBA",
        color: "#0ac8b9",
    },
    GameSeed {
        id: "gtav",
        name: "Grand Theft Auto V",
        exes: &["gta5.exe", "playgtav.exe", "gta5_enhanced.exe"],
        category: "Action",
        color: "#4ea84f",
    },
    GameSeed {
        id: "fivem",
        name: "FiveM",
        exes: &[
            "fivem.exe",
            "fivem_gtaprocess.exe",
            "fivem_b3095_gtaprocess.exe",
            "fivem_b2944_gtaprocess.exe",
            "fivem_b2802_gtaprocess.exe",
        ],
        category: "Roleplay",
        color: "#f97316",
    },
    GameSeed {
        id: "minecraft",
        name: "Minecraft",
        exes: &[
            "minecraft.windows.exe",
            "minecraft.exe",
            "badlion client.exe",
            "lunar client.exe",
            "tlauncher.exe",
        ],
        category: "Sandbox",
        color: "#52a535",
    },
    GameSeed {
        id: "fortnite",
        name: "Fortnite",
        exes: &[
            "fortniteclient-win64-shipping.exe",
            "fortniteclient-win64-shipping_eac.exe",
        ],
        category: "Battle Royale",
        color: "#3b82f6",
    },
    GameSeed {
        id: "apex",
        name: "Apex Legends",
        exes: &["r5apex.exe", "r5apex_dx12.exe"],
        category: "Battle Royale",
        color: "#da292a",
    },
    GameSeed {
        id: "warzone",
        name: "Call of Duty",
        exes: &[
            "cod.exe",
            "modernwarfare.exe",
            "blackops6.exe",
            "iw8ship.exe",
        ],
        category: "FPS",
        color: "#65a30d",
    },
    GameSeed {
        id: "pubg",
        name: "PUBG: BATTLEGROUNDS",
        exes: &["tslgame.exe"],
        category: "Battle Royale",
        color: "#eab308",
    },
    GameSeed {
        id: "overwatch2",
        name: "Overwatch 2",
        exes: &["overwatch.exe"],
        category: "FPS",
        color: "#f99e1a",
    },
    GameSeed {
        id: "rocketleague",
        name: "Rocket League",
        exes: &["rocketleague.exe"],
        category: "Sports",
        color: "#2563eb",
    },
    GameSeed {
        id: "r6siege",
        name: "Rainbow Six Siege",
        exes: &[
            "rainbowsix.exe",
            "rainbowsix_vulkan.exe",
            "rainbowsix_be.exe",
        ],
        category: "FPS",
        color: "#475569",
    },
    GameSeed {
        id: "rust",
        name: "Rust",
        exes: &["rustclient.exe", "rust.exe"],
        category: "Survival",
        color: "#cd412b",
    },
    GameSeed {
        id: "eldenring",
        name: "ELDEN RING",
        exes: &["eldenring.exe"],
        category: "RPG",
        color: "#ca8a04",
    },
    GameSeed {
        id: "cyberpunk2077",
        name: "Cyberpunk 2077",
        exes: &["cyberpunk2077.exe"],
        category: "RPG",
        color: "#facc15",
    },
    GameSeed {
        id: "rdr2",
        name: "Red Dead Redemption 2",
        exes: &["rdr2.exe"],
        category: "Action",
        color: "#b91c1c",
    },
    GameSeed {
        id: "eafc",
        name: "EA SPORTS FC",
        exes: &["fc25.exe", "fc24.exe", "fifa23.exe", "fifa22.exe"],
        category: "Sports",
        color: "#16a34a",
    },
    GameSeed {
        id: "wow",
        name: "World of Warcraft",
        exes: &["wow.exe", "wowclassic.exe"],
        category: "MMORPG",
        color: "#0284c7",
    },
    GameSeed {
        id: "genshin",
        name: "Genshin Impact",
        exes: &["genshinimpact.exe", "yuanshen.exe"],
        category: "RPG",
        color: "#6366f1",
    },
    GameSeed {
        id: "roblox",
        name: "Roblox",
        exes: &["robloxplayerbeta.exe", "robloxstudio.exe"],
        category: "Sandbox",
        color: "#e11d48",
    },
    GameSeed {
        id: "terraria",
        name: "Terraria",
        exes: &["terraria.exe"],
        category: "Sandbox",
        color: "#15803d",
    },
    GameSeed {
        id: "stardew",
        name: "Stardew Valley",
        exes: &["stardew valley.exe", "stardewmoddingapi.exe"],
        category: "Sim",
        color: "#d97706",
    },
    GameSeed {
        id: "bg3",
        name: "Baldur's Gate 3",
        exes: &["bg3.exe", "bg3_dx11.exe"],
        category: "RPG",
        color: "#7c3aed",
    },
    GameSeed {
        id: "dbd",
        name: "Dead by Daylight",
        exes: &["deadbydaylight-win64-shipping.exe"],
        category: "Horror",
        color: "#991b1b",
    },
    GameSeed {
        id: "helldivers2",
        name: "HELLDIVERS 2",
        exes: &["helldivers2.exe"],
        category: "Co-op",
        color: "#eab308",
    },
    GameSeed {
        id: "lethalcompany",
        name: "Lethal Company",
        exes: &["lethal company.exe"],
        category: "Co-op",
        color: "#dc2626",
    },
    GameSeed {
        id: "tarkov",
        name: "Escape from Tarkov",
        exes: &["escapefromtarkov.exe"],
        category: "FPS",
        color: "#78716c",
    },
    GameSeed {
        id: "witcher3",
        name: "The Witcher 3",
        exes: &["witcher3.exe"],
        category: "RPG",
        color: "#dc2626",
    },
    GameSeed {
        id: "palworld",
        name: "Palworld",
        exes: &["palworld-win64-shipping.exe"],
        category: "Survival",
        color: "#0ea5e9",
    },
    GameSeed {
        id: "vscode",
        name: "Visual Studio Code",
        exes: &["code.exe", "code"],
        category: "Dev",
        color: "#007acc",
    },
];

pub async fn seed_games(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for g in CATALOG {
        let exes_json = serde_json::to_string(g.exes).unwrap_or_else(|_| "[]".into());
        let svg =
            build_image_svg(bundled_icon(g.id).expect("every catalog game has a bundled PNG icon"));
        sqlx::query(
            "INSERT INTO games (id, name, exe_names, category, color, icon_svg)
             VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name,
               exe_names = excluded.exe_names,
               category = excluded.category,
               color = excluded.color,
               icon_svg = excluded.icon_svg",
        )
        .bind(g.id)
        .bind(g.name)
        .bind(exes_json)
        .bind(g.category)
        .bind(g.color)
        .bind(svg)
        .execute(pool)
        .await?;
    }
    Ok(())
}

#[derive(Serialize)]
pub struct GameOut {
    pub id: String,
    pub name: String,
    pub exe_names: Vec<String>,
    pub category: String,
    pub color: String,
}

#[derive(sqlx::FromRow)]
struct GameRow {
    id: String,
    name: String,
    exe_names: String,
    category: String,
    color: String,
}

pub async fn list_games(
    State(s): State<AppState>,
    AuthUser(_me): AuthUser,
) -> ApiResult<Json<Vec<GameOut>>> {
    let rows: Vec<GameRow> =
        sqlx::query_as("SELECT id, name, exe_names, category, color FROM games ORDER BY name ASC")
            .fetch_all(&s.db)
            .await?;
    let out = rows
        .into_iter()
        .map(|r| GameOut {
            id: r.id,
            name: r.name,
            exe_names: serde_json::from_str(&r.exe_names).unwrap_or_default(),
            category: r.category,
            color: r.color,
        })
        .collect();
    Ok(Json(out))
}

pub async fn game_icon(
    State(s): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let row: Option<(String,)> = sqlx::query_as("SELECT icon_svg FROM games WHERE id = ?")
        .bind(&id)
        .fetch_optional(&s.db)
        .await?;
    let (svg,) = row.ok_or(ApiError::NotFound)?;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("image/svg+xml; charset=utf-8"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=86400"),
    );
    Ok((headers, svg))
}

pub async fn lookup_game_name(s: &AppState, game_id: &str) -> ApiResult<Option<String>> {
    let row: Option<(String,)> = sqlx::query_as("SELECT name FROM games WHERE id = ?")
        .bind(game_id)
        .fetch_optional(&s.db)
        .await?;
    Ok(row.map(|(n,)| n))
}

/// Only public activity labels can travel through presence. Never relay arbitrary
/// window titles, filenames or other free text from a desktop client.
pub fn activity_detail(game_id: &str, detail: Option<&str>) -> Option<String> {
    let value = detail?;
    let allowed = if game_id == "vscode" {
        matches!(
            value,
            "TypeScript"
                | "JavaScript"
                | "Python"
                | "Rust"
                | "Go"
                | "C"
                | "C++"
                | "C#"
                | "Java"
                | "Kotlin"
                | "Swift"
                | "Dart"
                | "PHP"
                | "Ruby"
                | "Lua"
                | "HTML"
                | "CSS"
                | "Vue"
                | "Svelte"
                | "SQL"
                | "JSON"
                | "Markdown"
                | "YAML"
                | "Shell"
                | "PowerShell"
        )
    } else {
        matches!(
            value,
            "In lobby"
                | "In a match"
                | "Matchmaking"
                | "In the menu"
                | "Spectating"
                | "In client"
                | "Singleplayer"
                | "Multiplayer"
                | "Practicing"
        )
    };
    allowed.then(|| value.to_owned())
}

pub async fn broadcast_activity(s: &AppState, user_id: &str, activity: Option<&GameActivity>) {
    let peers: Vec<(String,)> = sqlx::query_as(
        "SELECT friend_id AS uid FROM friendships WHERE owner_id = ?1 AND status = 'accepted'
         UNION
         SELECT m2.user_id AS uid FROM guild_members m1
         JOIN guilds g ON g.id = m1.guild_id
         JOIN guild_members m2 ON m2.guild_id = m1.guild_id
         WHERE m1.user_id = ?1 AND g.hide_members = 0 AND NOT m1.hidden",
    )
    .bind(user_id)
    .fetch_all(&s.db)
    .await
    .unwrap_or_default();
    let mut targets: std::collections::HashSet<String> = peers.into_iter().map(|(u,)| u).collect();
    let hidden_guilds: Vec<(String,)> = sqlx::query_as(
        "SELECT gm.guild_id FROM guild_members gm
         JOIN guilds g ON g.id = gm.guild_id
         WHERE gm.user_id = ? AND (g.hide_members = 1 OR gm.hidden)",
    )
    .bind(user_id)
    .fetch_all(&s.db)
    .await
    .unwrap_or_default();
    for (gid,) in hidden_guilds {
        if let Ok(cache) = crate::roles::GuildPermCache::load(s, &gid, None).await {
            for uid in cache.member_ids() {
                if s.hub.is_connected(uid).await
                    && cache.guild_perms(uid).is_some_and(|p| {
                        crate::roles::has_perm(p, crate::roles::PERM_MANAGE_SERVER)
                    })
                {
                    targets.insert(uid.to_string());
                }
            }
        }
    }

    let payload = json!({
        "user_id": user_id,
        "activity": activity,
    });
    s.hub.send(user_id, "activity.update", &payload).await;
    if !s.hub.is_online(user_id).await {
        return;
    }
    for uid in targets {
        if uid != user_id {
            s.hub.send(&uid, "activity.update", &payload).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_catalog_game_has_a_valid_bundled_png_icon() {
        for g in CATALOG {
            let png = bundled_icon(g.id).unwrap_or_else(|| panic!("missing icon for {}", g.id));
            let size = imagesize::blob_size(png)
                .unwrap_or_else(|e| panic!("invalid image for {}: {e}", g.id));
            assert!(
                size.width >= 32 && size.height >= 32,
                "icon too small for {}",
                g.id
            );
        }
    }
}
