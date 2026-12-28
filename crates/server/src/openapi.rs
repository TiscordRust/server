use axum::{
    Json,
    http::{StatusCode, header},
    response::IntoResponse,
};
use serde_json::{Map, Value, json};

fn err_ref() -> Value {
    json!({
        "content": {
            "application/json": {
                "schema": { "$ref": "#/components/schemas/ApiError" }
            }
        }
    })
}

fn op(tag: &str, summary: &str, auth: bool, ok_desc: &str, extra_errors: &[(&str, &str)]) -> Value {
    let mut responses = Map::new();
    responses.insert("200".into(), json!({ "description": ok_desc }));
    if auth {
        let mut r = err_ref();
        r["description"] = json!("Unauthorized");
        responses.insert("401".into(), r);
    }
    for (status, desc) in extra_errors {
        let mut r = err_ref();
        r["description"] = json!(desc);
        responses.insert((*status).into(), r);
    }
    let mut obj = Map::new();
    obj.insert("tags".into(), json!([tag]));
    obj.insert("summary".into(), json!(summary));
    if auth {
        obj.insert("security".into(), json!([{ "BearerAuth": [] }]));
    }
    obj.insert("responses".into(), Value::Object(responses));
    Value::Object(obj)
}

/// All public REST paths mounted identically under both `/api/v1/*` and backward-compatible `/api/*`.
pub fn build_openapi_spec() -> Value {
    let mut paths = Map::new();
    let mut add = |path: &str, methods: Vec<(&str, Value)>| {
        let mut item = Map::new();
        for (m, v) in methods {
            item.insert(m.into(), v);
        }
        paths.insert(path.into(), Value::Object(item));
    };

    // Node & OpenAPI & Observability
    add(
        "/openapi.json",
        vec![(
            "get",
            op(
                "System",
                "Get OpenAPI 3.1 contract document",
                false,
                "OpenAPI 3.1 JSON",
                &[],
            ),
        )],
    );
    add(
        "/docs",
        vec![(
            "get",
            op(
                "System",
                "Interactive API documentation page",
                false,
                "HTML documentation",
                &[],
            ),
        )],
    );
    add(
        "/node/info",
        vec![(
            "get",
            op(
                "System",
                "Get node metadata and capabilities",
                false,
                "NodeInfo",
                &[],
            ),
        )],
    );
    add(
        "/instance/policy",
        vec![(
            "get",
            op(
                "System",
                "Get instance policy and registration mode",
                false,
                "Instance policy",
                &[],
            ),
        )],
    );
    add(
        "/peers/exchange",
        vec![(
            "post",
            op(
                "System",
                "Exchange signed peer enrollment capability",
                false,
                "Signed peer exchange",
                &[("400", "Bad request"), ("403", "Forbidden")],
            ),
        )],
    );

    // Authentication, Sessions, 2FA, Passkeys, SSO, Key Auth
    add(
        "/auth/register",
        vec![(
            "post",
            op(
                "Auth",
                "Register a new account",
                false,
                "Created account and JWT",
                &[
                    ("400", "Validation error"),
                    ("403", "Registration closed"),
                    ("409", "Username taken"),
                ],
            ),
        )],
    );
    add(
        "/auth/login",
        vec![(
            "post",
            op(
                "Auth",
                "Sign in with username, password, and optional 2FA code",
                false,
                "Authenticated session and JWT",
                &[("401", "Invalid credentials"), ("403", "2FA code required")],
            ),
        )],
    );
    add(
        "/auth/logout",
        vec![(
            "post",
            op(
                "Auth",
                "Revoke the current session",
                true,
                "Session revoked",
                &[],
            ),
        )],
    );
    add(
        "/auth/refresh",
        vec![(
            "post",
            op(
                "Auth",
                "Refresh current JWT session",
                true,
                "Fresh JWT",
                &[],
            ),
        )],
    );
    add(
        "/auth/reset-password",
        vec![(
            "post",
            op(
                "Auth",
                "Reset password using a single-use recovery code",
                false,
                "Password reset",
                &[("400", "Bad request"), ("401", "Invalid recovery code")],
            ),
        )],
    );
    add(
        "/auth/sessions",
        vec![(
            "get",
            op(
                "Auth",
                "List active sessions for the current user",
                true,
                "Active sessions",
                &[],
            ),
        )],
    );
    add(
        "/auth/sessions/{sid}",
        vec![(
            "delete",
            op(
                "Auth",
                "Revoke a specific session",
                true,
                "Session revoked",
                &[("404", "Not found")],
            ),
        )],
    );
    add(
        "/auth/2fa/status",
        vec![(
            "get",
            op("Auth", "Get user TOTP 2FA status", true, "2FA status", &[]),
        )],
    );
    add(
        "/auth/2fa/setup",
        vec![(
            "post",
            op(
                "Auth",
                "Start user TOTP 2FA enrollment",
                true,
                "TOTP secret and otpauth URI",
                &[],
            ),
        )],
    );
    add(
        "/auth/2fa/verify",
        vec![(
            "post",
            op(
                "Auth",
                "Verify TOTP code and enable 2FA",
                true,
                "2FA enabled with recovery codes",
                &[("400", "Invalid TOTP code")],
            ),
        )],
    );
    add(
        "/auth/2fa/disable",
        vec![(
            "post",
            op(
                "Auth",
                "Disable user TOTP 2FA",
                true,
                "2FA disabled",
                &[("403", "Invalid code")],
            ),
        )],
    );
    add(
        "/auth/passkey/register/options",
        vec![(
            "post",
            op(
                "Auth",
                "Create WebAuthn passkey registration challenge",
                true,
                "Registration options",
                &[],
            ),
        )],
    );
    add(
        "/auth/passkey/register/verify",
        vec![(
            "post",
            op(
                "Auth",
                "Verify and store a new passkey credential",
                true,
                "Passkey registered",
                &[("400", "Invalid challenge")],
            ),
        )],
    );
    add(
        "/auth/passkey/login/options",
        vec![(
            "post",
            op(
                "Auth",
                "Create WebAuthn passkey login challenge",
                false,
                "Login options",
                &[],
            ),
        )],
    );
    add(
        "/auth/passkey/login/verify",
        vec![(
            "post",
            op(
                "Auth",
                "Verify passkey assertion and issue session JWT",
                false,
                "Authenticated session",
                &[("401", "Invalid assertion")],
            ),
        )],
    );
    add(
        "/auth/passkeys",
        vec![(
            "get",
            op(
                "Auth",
                "List registered passkeys",
                true,
                "Passkey list",
                &[],
            ),
        )],
    );
    add(
        "/auth/passkeys/{cid}",
        vec![(
            "delete",
            op(
                "Auth",
                "Revoke a passkey credential",
                true,
                "Passkey revoked",
                &[("404", "Not found")],
            ),
        )],
    );
    add(
        "/auth/sso/start",
        vec![(
            "post",
            op(
                "Auth",
                "Start OIDC SSO sign-in flow",
                false,
                "SSO state and redirect",
                &[("400", "Unsupported provider")],
            ),
        )],
    );
    add(
        "/auth/sso/link",
        vec![(
            "post",
            op(
                "Auth",
                "Start OIDC SSO account link flow",
                true,
                "SSO link state",
                &[("400", "Unsupported provider")],
            ),
        )],
    );
    add(
        "/auth/sso/callback",
        vec![(
            "post",
            op(
                "Auth",
                "Complete OIDC SSO callback",
                false,
                "Authenticated or linked account",
                &[("400", "Invalid state"), ("409", "Subject already linked")],
            ),
        )],
    );
    add(
        "/auth/key/challenge",
        vec![(
            "post",
            op(
                "Auth",
                "Issue domain-bound Ed25519 challenge",
                false,
                "Challenge nonce",
                &[("403", "Unconfigured origin")],
            ),
        )],
    );
    add(
        "/auth/key/verify",
        vec![(
            "post",
            op(
                "Auth",
                "Verify Ed25519 signature and sign in",
                false,
                "Authenticated session",
                &[("400", "Invalid signature")],
            ),
        )],
    );
    add(
        "/auth/key/link",
        vec![(
            "post",
            op(
                "Auth",
                "Link Ed25519 identity to current account",
                true,
                "Identity linked",
                &[("409", "Conflict")],
            ),
        )],
    );

    // Account, Profile, Privacy, Notifications, Bookmarks, Rich Presence
    add(
        "/me",
        vec![
            (
                "get",
                op(
                    "Account",
                    "Get current authenticated user profile",
                    true,
                    "User profile",
                    &[],
                ),
            ),
            (
                "patch",
                op(
                    "Account",
                    "Update current user profile",
                    true,
                    "Updated profile",
                    &[("400", "Bad request")],
                ),
            ),
            (
                "delete",
                op(
                    "Account",
                    "Permanently delete current account with confirmation",
                    true,
                    "Account deleted",
                    &[("400", "Confirmation mismatch")],
                ),
            ),
        ],
    );
    add(
        "/me/export",
        vec![(
            "get",
            op(
                "Account",
                "Export authenticated user's own account data",
                true,
                "User data export JSON",
                &[],
            ),
        )],
    );
    add(
        "/me/password",
        vec![(
            "post",
            op(
                "Account",
                "Change account password and revoke other sessions",
                true,
                "Fresh session token",
                &[("403", "Incorrect password")],
            ),
        )],
    );
    add(
        "/me/recovery-code",
        vec![(
            "post",
            op(
                "Account",
                "Generate single-use password recovery code",
                true,
                "Recovery code",
                &[],
            ),
        )],
    );
    add(
        "/me/vault",
        vec![
            (
                "get",
                op(
                    "Account",
                    "Fetch encrypted E2EE key vault",
                    true,
                    "Encrypted vault",
                    &[("404", "Not found")],
                ),
            ),
            (
                "put",
                op(
                    "Account",
                    "Store encrypted E2EE key vault",
                    true,
                    "Vault saved",
                    &[("400", "Payload invalid")],
                ),
            ),
        ],
    );
    add(
        "/me/avatar",
        vec![
            (
                "post",
                op(
                    "Account",
                    "Upload user avatar",
                    true,
                    "Avatar uploaded",
                    &[("400", "Invalid image")],
                ),
            ),
            (
                "delete",
                op("Account", "Delete user avatar", true, "Avatar deleted", &[]),
            ),
        ],
    );
    add(
        "/me/banner",
        vec![
            (
                "post",
                op(
                    "Account",
                    "Upload user banner",
                    true,
                    "Banner uploaded",
                    &[("400", "Invalid image")],
                ),
            ),
            (
                "delete",
                op("Account", "Delete user banner", true, "Banner deleted", &[]),
            ),
        ],
    );
    add(
        "/me/privacy",
        vec![
            (
                "get",
                op(
                    "Account",
                    "Get user DM and privacy settings",
                    true,
                    "Privacy settings",
                    &[],
                ),
            ),
            (
                "put",
                op(
                    "Account",
                    "Update user DM and privacy settings",
                    true,
                    "Updated settings",
                    &[],
                ),
            ),
        ],
    );
    add(
        "/me/connections",
        vec![(
            "get",
            op(
                "Account",
                "List connected external accounts",
                true,
                "Connections list",
                &[],
            ),
        )],
    );
    add(
        "/me/connections/{provider}",
        vec![
            (
                "put",
                op(
                    "Account",
                    "Connect or update external account",
                    true,
                    "Connection saved",
                    &[("400", "Bad request")],
                ),
            ),
            (
                "delete",
                op(
                    "Account",
                    "Remove connected external account",
                    true,
                    "Connection removed",
                    &[("404", "Not found")],
                ),
            ),
        ],
    );
    add(
        "/me/timed-status",
        vec![
            (
                "get",
                op(
                    "Account",
                    "Get timed status message",
                    true,
                    "Timed status",
                    &[],
                ),
            ),
            (
                "put",
                op(
                    "Account",
                    "Set timed status with expiration",
                    true,
                    "Timed status saved",
                    &[],
                ),
            ),
        ],
    );
    add(
        "/me/rich-presence",
        vec![
            (
                "get",
                op(
                    "Account",
                    "Get current Rich Presence",
                    true,
                    "Rich Presence state",
                    &[],
                ),
            ),
            (
                "put",
                op(
                    "Account",
                    "Set current Rich Presence with user consent",
                    true,
                    "Rich Presence updated",
                    &[("400", "Bad request")],
                ),
            ),
            (
                "delete",
                op(
                    "Account",
                    "Clear Rich Presence",
                    true,
                    "Rich Presence cleared",
                    &[],
                ),
            ),
        ],
    );
    add(
        "/me/notifications",
        vec![(
            "get",
            op(
                "Account",
                "List notification preferences",
                true,
                "Preferences",
                &[],
            ),
        )],
    );
    add(
        "/me/notifications/{scope}/{target}",
        vec![(
            "put",
            op(
                "Account",
                "Set notification preference for scope",
                true,
                "Preference updated",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/me/push/key",
        vec![(
            "get",
            op(
                "Account",
                "Get Web Push VAPID public key",
                true,
                "VAPID public key",
                &[],
            ),
        )],
    );
    add(
        "/me/push",
        vec![
            (
                "put",
                op(
                    "Account",
                    "Subscribe device for Web Push",
                    true,
                    "Subscribed",
                    &[],
                ),
            ),
            (
                "delete",
                op(
                    "Account",
                    "Unsubscribe device from Web Push",
                    true,
                    "Unsubscribed",
                    &[],
                ),
            ),
        ],
    );
    add(
        "/me/hybrid",
        vec![(
            "get",
            op(
                "Account",
                "Discover authorized Hybrid outage routes",
                true,
                "Hybrid routes",
                &[],
            ),
        )],
    );
    add(
        "/bookmarks",
        vec![(
            "get",
            op(
                "Account",
                "List permitted message bookmarks",
                true,
                "Bookmarks list",
                &[],
            ),
        )],
    );
    add(
        "/bookmarks/{mid}",
        vec![
            (
                "put",
                op(
                    "Account",
                    "Bookmark a permitted message",
                    true,
                    "Bookmark added",
                    &[("403", "Forbidden"), ("404", "Not found")],
                ),
            ),
            (
                "delete",
                op(
                    "Account",
                    "Remove a bookmark",
                    true,
                    "Bookmark removed",
                    &[],
                ),
            ),
        ],
    );

    // E2EE
    add(
        "/e2ee/devices",
        vec![
            (
                "get",
                op(
                    "E2EE",
                    "List current user's E2EE devices",
                    true,
                    "Device list",
                    &[],
                ),
            ),
            (
                "post",
                op(
                    "E2EE",
                    "Register a PQ-E2EE device",
                    true,
                    "Device registered",
                    &[("400", "Invalid key")],
                ),
            ),
        ],
    );
    add(
        "/e2ee/devices/{did}",
        vec![(
            "delete",
            op(
                "E2EE",
                "Revoke an E2EE device",
                true,
                "Device revoked",
                &[("404", "Not found")],
            ),
        )],
    );
    add(
        "/e2ee/users/{uid}/devices",
        vec![(
            "get",
            op(
                "E2EE",
                "Get active E2EE devices for a user",
                true,
                "User devices",
                &[],
            ),
        )],
    );
    add(
        "/e2ee/key-packages",
        vec![(
            "post",
            op(
                "E2EE",
                "Upload PQ KeyPackages",
                true,
                "KeyPackages stored",
                &[],
            ),
        )],
    );
    add(
        "/e2ee/key-packages/claim",
        vec![(
            "post",
            op(
                "E2EE",
                "Claim a one-time KeyPackage",
                true,
                "Claimed KeyPackage",
                &[("404", "Not found")],
            ),
        )],
    );
    add(
        "/e2ee/groups/{gid}/commit",
        vec![(
            "post",
            op(
                "E2EE",
                "Commit a new E2EE group epoch",
                true,
                "Epoch committed",
                &[("403", "Forbidden"), ("409", "Epoch conflict")],
            ),
        )],
    );
    add(
        "/e2ee/groups/{gid}/state",
        vec![(
            "get",
            op(
                "E2EE",
                "Get current E2EE group state",
                true,
                "Group epoch state",
                &[("403", "Forbidden")],
            ),
        )],
    );

    // Users & Public Media
    add(
        "/users/{id}/profile",
        vec![(
            "get",
            op(
                "Users",
                "Get user profile summary",
                true,
                "Profile summary",
                &[("404", "Not found")],
            ),
        )],
    );
    add(
        "/users/{id}/avatar",
        vec![(
            "get",
            op(
                "Users",
                "Download user avatar",
                false,
                "Avatar image",
                &[("404", "Not found")],
            ),
        )],
    );
    add(
        "/users/{id}/banner",
        vec![(
            "get",
            op(
                "Users",
                "Download user banner",
                false,
                "Banner image",
                &[("404", "Not found")],
            ),
        )],
    );
    add(
        "/guild-avatars/{id}",
        vec![(
            "get",
            op(
                "Users",
                "Download per-guild avatar",
                false,
                "Avatar image",
                &[("404", "Not found")],
            ),
        )],
    );
    add(
        "/stickers/{sid}",
        vec![(
            "get",
            op(
                "Guilds",
                "Download sticker asset",
                false,
                "Sticker image",
                &[("404", "Not found")],
            ),
        )],
    );
    add(
        "/emojis/{eid}",
        vec![(
            "get",
            op(
                "Guilds",
                "Download custom emoji asset",
                false,
                "Emoji image",
                &[("404", "Not found")],
            ),
        )],
    );
    add(
        "/sounds/{sid}",
        vec![(
            "get",
            op(
                "Guilds",
                "Download soundboard clip",
                false,
                "Audio clip",
                &[("404", "Not found")],
            ),
        )],
    );
    add(
        "/templates/{code}",
        vec![(
            "get",
            op(
                "Guilds",
                "Inspect a server template",
                false,
                "Template details",
                &[("404", "Not found")],
            ),
        )],
    );
    add(
        "/templates/{code}/apply",
        vec![(
            "post",
            op(
                "Guilds",
                "Create guild from template",
                true,
                "Guild created",
                &[("404", "Not found")],
            ),
        )],
    );

    // Guilds, Channels, Roles, Moderation, Search
    add(
        "/guilds",
        vec![
            (
                "get",
                op(
                    "Guilds",
                    "List guilds the user belongs to",
                    true,
                    "Guild list",
                    &[],
                ),
            ),
            (
                "post",
                op(
                    "Guilds",
                    "Create a new guild",
                    true,
                    "Guild created",
                    &[("400", "Bad request")],
                ),
            ),
        ],
    );
    add(
        "/guilds/join",
        vec![(
            "post",
            op(
                "Guilds",
                "Join a guild by invite code",
                true,
                "Joined guild",
                &[("404", "Invalid invite")],
            ),
        )],
    );
    add(
        "/guilds/invite-preview",
        vec![(
            "get",
            op(
                "Guilds",
                "Preview a guild invite",
                false,
                "Invite preview",
                &[("404", "Not found")],
            ),
        )],
    );
    add(
        "/guilds/{id}",
        vec![
            (
                "patch",
                op(
                    "Guilds",
                    "Update guild settings",
                    true,
                    "Guild updated",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "delete",
                op(
                    "Guilds",
                    "Delete guild",
                    true,
                    "Guild deleted",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/guilds/{id}/leave",
        vec![(
            "post",
            op(
                "Guilds",
                "Leave a guild",
                true,
                "Left guild",
                &[("400", "Owner cannot leave")],
            ),
        )],
    );
    add(
        "/guilds/{id}/transfer",
        vec![(
            "post",
            op(
                "Guilds",
                "Transfer guild ownership",
                true,
                "Ownership transferred",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/online",
        vec![(
            "get",
            op(
                "Guilds",
                "Get online member summary",
                true,
                "Online summary",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/search",
        vec![(
            "get",
            op(
                "Guilds",
                "Filtered guild message search (from/in/has/before/after)",
                true,
                "Search results",
                &[("400", "Encrypted guild"), ("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/me/profile",
        vec![
            (
                "get",
                op(
                    "Guilds",
                    "Get per-guild member profile",
                    true,
                    "Guild profile",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "put",
                op(
                    "Guilds",
                    "Update per-guild member profile",
                    true,
                    "Guild profile updated",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/guilds/{id}/me/avatar",
        vec![
            (
                "post",
                op(
                    "Guilds",
                    "Upload per-guild avatar",
                    true,
                    "Guild avatar uploaded",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "delete",
                op(
                    "Guilds",
                    "Delete per-guild avatar",
                    true,
                    "Guild avatar deleted",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/guilds/{id}/icon",
        vec![
            (
                "get",
                op(
                    "Guilds",
                    "Download guild icon",
                    false,
                    "Guild icon",
                    &[("404", "Not found")],
                ),
            ),
            (
                "post",
                op(
                    "Guilds",
                    "Upload guild icon",
                    true,
                    "Guild icon uploaded",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "delete",
                op(
                    "Guilds",
                    "Delete guild icon",
                    true,
                    "Guild icon deleted",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/guilds/{id}/banner",
        vec![
            (
                "get",
                op(
                    "Guilds",
                    "Download guild banner",
                    false,
                    "Guild banner",
                    &[("404", "Not found")],
                ),
            ),
            (
                "post",
                op(
                    "Guilds",
                    "Upload guild banner",
                    true,
                    "Guild banner uploaded",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "delete",
                op(
                    "Guilds",
                    "Delete guild banner",
                    true,
                    "Guild banner deleted",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/guilds/{id}/channels",
        vec![
            (
                "get",
                op(
                    "Channels",
                    "List visible guild channels",
                    true,
                    "Channel list",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "post",
                op(
                    "Channels",
                    "Create a guild channel",
                    true,
                    "Channel created",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/guilds/{id}/private-channels",
        vec![(
            "post",
            op(
                "Channels",
                "Create a private channel with overrides",
                true,
                "Private channel created",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/channels/reorder",
        vec![(
            "put",
            op(
                "Channels",
                "Reorder guild channels",
                true,
                "Reordered",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/channels/{cid}",
        vec![
            (
                "patch",
                op(
                    "Channels",
                    "Update channel settings",
                    true,
                    "Channel updated",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "delete",
                op(
                    "Channels",
                    "Delete channel",
                    true,
                    "Channel deleted",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/guilds/{id}/channels/{cid}/overrides",
        vec![(
            "get",
            op(
                "Channels",
                "List channel permission overrides",
                true,
                "Overrides",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/channels/{cid}/overrides/{rid}",
        vec![
            (
                "put",
                op(
                    "Channels",
                    "Set role permission override",
                    true,
                    "Override saved",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "delete",
                op(
                    "Channels",
                    "Delete role permission override",
                    true,
                    "Override removed",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/guilds/{id}/channels/{cid}/member-overrides/{uid}",
        vec![
            (
                "put",
                op(
                    "Channels",
                    "Set member permission override",
                    true,
                    "Override saved",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "delete",
                op(
                    "Channels",
                    "Delete member permission override",
                    true,
                    "Override removed",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/guilds/{id}/categories",
        vec![
            (
                "get",
                op(
                    "Channels",
                    "List channel categories",
                    true,
                    "Categories",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "post",
                op(
                    "Channels",
                    "Create channel category",
                    true,
                    "Category created",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/guilds/{id}/categories/reorder",
        vec![(
            "put",
            op(
                "Channels",
                "Reorder channel categories",
                true,
                "Reordered",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/categories/{cat}",
        vec![
            (
                "patch",
                op(
                    "Channels",
                    "Update channel category",
                    true,
                    "Category updated",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "delete",
                op(
                    "Channels",
                    "Delete channel category",
                    true,
                    "Category deleted",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/guilds/{id}/members",
        vec![(
            "get",
            op(
                "Guilds",
                "List guild members (supports cursor pagination)",
                true,
                "Member list or CursorPage",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/members/{uid}",
        vec![(
            "delete",
            op(
                "Guilds",
                "Kick or ban member",
                true,
                "Member removed",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/members/{uid}/nickname",
        vec![(
            "put",
            op(
                "Guilds",
                "Set member nickname",
                true,
                "Nickname updated",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/members/{uid}/role",
        vec![(
            "put",
            op(
                "Guilds",
                "Set legacy member role",
                true,
                "Role updated",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/members/{uid}/roles",
        vec![(
            "put",
            op(
                "Guilds",
                "Assign custom roles to member",
                true,
                "Roles assigned",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/members/{uid}/timeout",
        vec![(
            "put",
            op(
                "Guilds",
                "Timeout a guild member",
                true,
                "Timeout applied",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/roles",
        vec![
            (
                "get",
                op(
                    "Guilds",
                    "List guild roles",
                    true,
                    "Role list",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "post",
                op(
                    "Guilds",
                    "Create guild role",
                    true,
                    "Role created",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/guilds/{id}/roles/reorder",
        vec![(
            "put",
            op(
                "Guilds",
                "Reorder guild roles",
                true,
                "Roles reordered",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/roles/{rid}",
        vec![
            (
                "patch",
                op(
                    "Guilds",
                    "Update guild role",
                    true,
                    "Role updated",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "delete",
                op(
                    "Guilds",
                    "Delete guild role",
                    true,
                    "Role deleted",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/guilds/{id}/bans",
        vec![(
            "get",
            op(
                "Moderation",
                "List guild bans (supports cursor pagination)",
                true,
                "Bans list or CursorPage",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/bans/{uid}",
        vec![(
            "delete",
            op(
                "Moderation",
                "Unban a user",
                true,
                "User unbanned",
                &[("403", "Forbidden"), ("404", "Not found")],
            ),
        )],
    );
    add(
        "/guilds/{id}/audit-logs",
        vec![(
            "get",
            op(
                "Moderation",
                "List guild audit logs (supports cursor pagination)",
                true,
                "Audit logs or CursorPage",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/invites",
        vec![
            (
                "get",
                op(
                    "Guilds",
                    "List managed invites (supports cursor pagination)",
                    true,
                    "Invites or CursorPage",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "post",
                op(
                    "Guilds",
                    "Create managed invite",
                    true,
                    "Invite created",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/guilds/{id}/invites/{code}",
        vec![(
            "delete",
            op(
                "Guilds",
                "Revoke managed invite",
                true,
                "Invite deleted",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/invite",
        vec![(
            "post",
            op(
                "Guilds",
                "Regenerate guild default invite",
                true,
                "Invite regenerated",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/automod",
        vec![
            (
                "get",
                op(
                    "Moderation",
                    "Get guild automod rules",
                    true,
                    "Automod config",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "put",
                op(
                    "Moderation",
                    "Update guild automod rules",
                    true,
                    "Automod updated",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/guilds/{id}/stickers",
        vec![
            (
                "get",
                op(
                    "Guilds",
                    "List guild stickers",
                    true,
                    "Stickers",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "post",
                op(
                    "Guilds",
                    "Upload guild sticker",
                    true,
                    "Sticker created",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/guilds/{id}/stickers/{sid}",
        vec![(
            "delete",
            op(
                "Guilds",
                "Delete guild sticker",
                true,
                "Sticker deleted",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/emojis",
        vec![
            (
                "get",
                op(
                    "Guilds",
                    "List guild emojis",
                    true,
                    "Emojis",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "post",
                op(
                    "Guilds",
                    "Upload custom emoji",
                    true,
                    "Emoji created",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/guilds/{id}/emojis/{eid}",
        vec![(
            "delete",
            op(
                "Guilds",
                "Delete custom emoji",
                true,
                "Emoji deleted",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/templates",
        vec![
            (
                "get",
                op(
                    "Guilds",
                    "List guild templates",
                    true,
                    "Templates",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "post",
                op(
                    "Guilds",
                    "Create guild template",
                    true,
                    "Template created",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/guilds/{id}/templates/{code}",
        vec![(
            "delete",
            op(
                "Guilds",
                "Delete guild template",
                true,
                "Template deleted",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/e2ee/devices",
        vec![(
            "get",
            op(
                "E2EE",
                "List guild E2EE devices",
                true,
                "Guild devices",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/e2ee/admission",
        vec![(
            "post",
            op(
                "E2EE",
                "Request device admission to encrypted guild",
                true,
                "Admission requested",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/e2ee/admissions/{did}",
        vec![(
            "post",
            op(
                "E2EE",
                "Approve or reject device admission",
                true,
                "Admission decided",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/soundboard",
        vec![
            (
                "get",
                op(
                    "Voice",
                    "List guild soundboard clips",
                    true,
                    "Soundboard clips",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "post",
                op(
                    "Voice",
                    "Upload soundboard clip",
                    true,
                    "Clip uploaded",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/guilds/{id}/soundboard/play",
        vec![(
            "post",
            op(
                "Voice",
                "Play a soundboard clip in voice",
                true,
                "Clip triggered",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/soundboard/{sid}",
        vec![(
            "delete",
            op(
                "Voice",
                "Delete soundboard clip",
                true,
                "Clip deleted",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/voice",
        vec![(
            "get",
            op(
                "Voice",
                "Get guild voice presence snapshot and channel statuses",
                true,
                "Voice snapshot",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/voice/afk",
        vec![(
            "post",
            op(
                "Voice",
                "Move self to AFK voice channel",
                true,
                "Moved to AFK",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/voice/whisper/start",
        vec![(
            "post",
            op(
                "Voice",
                "Start voice whisper",
                true,
                "Whisper started",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/voice/whisper/stop",
        vec![(
            "post",
            op(
                "Voice",
                "Stop voice whisper",
                true,
                "Whisper stopped",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/voice/{uid}",
        vec![(
            "post",
            op(
                "Voice",
                "Moderate member in voice",
                true,
                "Voice moderation applied",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/guilds/{id}/ack",
        vec![(
            "post",
            op(
                "Unreads",
                "Acknowledge all unread messages in guild",
                true,
                "Guild acked",
                &[],
            ),
        )],
    );

    // Messages, Pins, Threads, Polls, Edits, Voice Channel Tokens/Status
    add(
        "/channels/{id}/messages",
        vec![
            (
                "get",
                op(
                    "Messages",
                    "List or FTS5-search channel messages",
                    true,
                    "Message list",
                    &[("400", "Bad request"), ("403", "Forbidden")],
                ),
            ),
            (
                "post",
                op(
                    "Messages",
                    "Send a channel message",
                    true,
                    "Message created",
                    &[("400", "Bad request"), ("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/channels/{id}/messages/{mid}",
        vec![
            (
                "patch",
                op(
                    "Messages",
                    "Edit a channel message",
                    true,
                    "Message updated",
                    &[("403", "Forbidden"), ("404", "Not found")],
                ),
            ),
            (
                "delete",
                op(
                    "Messages",
                    "Delete a channel message",
                    true,
                    "Message deleted",
                    &[("403", "Forbidden"), ("404", "Not found")],
                ),
            ),
        ],
    );
    add(
        "/channels/{id}/messages/{mid}/reactions",
        vec![(
            "put",
            op(
                "Messages",
                "Toggle reaction on channel message",
                true,
                "Reaction toggled",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/channels/{id}/messages/{mid}/thread",
        vec![(
            "post",
            op(
                "Threads",
                "Open or create a thread on a message",
                true,
                "Thread",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/messages/{mid}/edits",
        vec![(
            "get",
            op(
                "Messages",
                "List edit history for a message",
                true,
                "Edit history",
                &[("403", "Forbidden"), ("404", "Not found")],
            ),
        )],
    );
    add(
        "/channels/{id}/pins",
        vec![(
            "get",
            op(
                "Messages",
                "List pinned messages (supports cursor pagination)",
                true,
                "Pins or CursorPage",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/channels/{id}/pins/{mid}",
        vec![
            (
                "put",
                op(
                    "Messages",
                    "Pin a message",
                    true,
                    "Pinned",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "delete",
                op(
                    "Messages",
                    "Unpin a message",
                    true,
                    "Unpinned",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/channels/{id}/threads",
        vec![(
            "get",
            op(
                "Threads",
                "List channel threads (supports cursor pagination)",
                true,
                "Threads or CursorPage",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/channels/{id}/threads/private",
        vec![(
            "post",
            op(
                "Threads",
                "Create a public or private thread",
                true,
                "Thread created",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/threads/{tid}/messages",
        vec![
            (
                "get",
                op(
                    "Threads",
                    "List thread messages",
                    true,
                    "Thread messages",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "post",
                op(
                    "Threads",
                    "Post message in thread",
                    true,
                    "Thread message created",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/threads/{tid}/state",
        vec![(
            "patch",
            op(
                "Threads",
                "Archive, unarchive, lock, or unlock a thread",
                true,
                "Thread state updated",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/channels/{id}/polls",
        vec![(
            "post",
            op(
                "Messages",
                "Create a poll in channel",
                true,
                "Poll created",
                &[("400", "Invalid poll"), ("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/polls/{pid}/vote",
        vec![(
            "post",
            op(
                "Messages",
                "Vote on a poll option",
                true,
                "Vote recorded",
                &[("403", "Forbidden"), ("409", "Poll closed")],
            ),
        )],
    );
    add(
        "/polls/{pid}/close",
        vec![(
            "post",
            op(
                "Messages",
                "Close an active poll",
                true,
                "Poll closed",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/channels/{id}/ack",
        vec![(
            "post",
            op(
                "Unreads",
                "Acknowledge read cursor in channel",
                true,
                "Channel acked",
                &[],
            ),
        )],
    );
    add(
        "/channels/{id}/voice-policy",
        vec![(
            "get",
            op(
                "Voice",
                "Get voice channel backend policy and limits",
                true,
                "Voice policy",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/channels/{id}/voice-token",
        vec![(
            "post",
            op(
                "Voice",
                "Mint LiveKit access token for voice channel",
                true,
                "Voice token",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/channels/{id}/voice-status",
        vec![
            (
                "get",
                op(
                    "Voice",
                    "Get voice channel status for authorized viewers",
                    true,
                    "Voice channel status",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "put",
                op(
                    "Voice",
                    "Set or clear voice channel status",
                    true,
                    "Voice channel status updated",
                    &[("400", "Bad request"), ("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/channels/{id}/webhooks",
        vec![
            (
                "get",
                op(
                    "Bots",
                    "List channel webhooks",
                    true,
                    "Webhooks",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "post",
                op(
                    "Bots",
                    "Create channel webhook",
                    true,
                    "Webhook created",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/webhooks/{id}",
        vec![
            (
                "patch",
                op(
                    "Bots",
                    "Update webhook",
                    true,
                    "Webhook updated",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "delete",
                op(
                    "Bots",
                    "Delete webhook",
                    true,
                    "Webhook deleted",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/webhooks/{id}/{token}",
        vec![(
            "post",
            op(
                "Bots",
                "Execute channel webhook",
                false,
                "Webhook message sent",
                &[("401", "Invalid token")],
            ),
        )],
    );

    // Bots & Interactions
    add(
        "/bots",
        vec![
            (
                "get",
                op("Bots", "List caller's bot accounts", true, "Bots list", &[]),
            ),
            (
                "post",
                op(
                    "Bots",
                    "Create a bot account",
                    true,
                    "Bot created",
                    &[("400", "Bad request")],
                ),
            ),
        ],
    );
    add(
        "/bots/{id}",
        vec![(
            "delete",
            op(
                "Bots",
                "Delete a bot account",
                true,
                "Bot deleted",
                &[("404", "Not found")],
            ),
        )],
    );
    add(
        "/bots/{id}/regenerate-token",
        vec![(
            "post",
            op(
                "Bots",
                "Regenerate bot token",
                true,
                "New bot token",
                &[("404", "Not found")],
            ),
        )],
    );
    add(
        "/bots/{id}/invite",
        vec![(
            "post",
            op(
                "Bots",
                "Invite bot to guild",
                true,
                "Bot invited",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/bots/commands",
        vec![(
            "post",
            op(
                "Bots",
                "Register bot slash command",
                true,
                "Command registered",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/channels/{id}/interactions",
        vec![
            (
                "get",
                op(
                    "Bots",
                    "List channel interactions (including caller's ephemeral responses)",
                    true,
                    "Interactions",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "post",
                op(
                    "Bots",
                    "Invoke bot slash command or component interaction",
                    true,
                    "Interaction response",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );

    // Friends, Blocks, DMs, Saved Messages, Groups, Unreads
    add(
        "/poke/{uid}",
        vec![(
            "post",
            op(
                "Social",
                "Poke a user in a shared guild",
                true,
                "Poked",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/friends",
        vec![
            (
                "get",
                op(
                    "Social",
                    "List friends and pending friend requests",
                    true,
                    "Friends",
                    &[],
                ),
            ),
            (
                "post",
                op(
                    "Social",
                    "Send a friend request",
                    true,
                    "Request sent",
                    &[("404", "User not found")],
                ),
            ),
        ],
    );
    add(
        "/friends/{id}",
        vec![(
            "delete",
            op(
                "Social",
                "Remove friend or cancel request",
                true,
                "Removed",
                &[],
            ),
        )],
    );
    add(
        "/friends/{id}/accept",
        vec![(
            "post",
            op(
                "Social",
                "Accept incoming friend request",
                true,
                "Accepted",
                &[("404", "Not found")],
            ),
        )],
    );
    add(
        "/friends/{id}/close",
        vec![(
            "put",
            op(
                "Social",
                "Toggle close-friend status",
                true,
                "Updated",
                &[("404", "Not found")],
            ),
        )],
    );
    add(
        "/blocks/{id}",
        vec![
            ("post", op("Social", "Block a user", true, "Blocked", &[])),
            (
                "delete",
                op("Social", "Unblock a user", true, "Unblocked", &[]),
            ),
        ],
    );
    add(
        "/dms",
        vec![(
            "get",
            op("DMs", "List DM conversations", true, "Conversations", &[]),
        )],
    );
    add(
        "/dms/{id}/messages",
        vec![
            (
                "get",
                op(
                    "DMs",
                    "List DM messages with a peer",
                    true,
                    "DM messages",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "post",
                op(
                    "DMs",
                    "Send a DM message",
                    true,
                    "DM sent",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/dms/{id}/messages/{mid}",
        vec![
            (
                "patch",
                op(
                    "DMs",
                    "Edit a DM message",
                    true,
                    "DM updated",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "delete",
                op(
                    "DMs",
                    "Delete a DM message",
                    true,
                    "DM deleted",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/dms/{id}/messages/{mid}/reactions",
        vec![(
            "put",
            op(
                "DMs",
                "Toggle reaction on DM message",
                true,
                "Reaction toggled",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/dms/{id}/ack",
        vec![(
            "post",
            op(
                "Unreads",
                "Acknowledge DM read cursor",
                true,
                "DM acked",
                &[],
            ),
        )],
    );
    add(
        "/saved-messages",
        vec![
            (
                "get",
                op(
                    "DMs",
                    "List personal saved messages",
                    true,
                    "Saved messages",
                    &[],
                ),
            ),
            (
                "post",
                op(
                    "DMs",
                    "Post a personal saved message",
                    true,
                    "Saved message created",
                    &[],
                ),
            ),
        ],
    );
    add(
        "/groups",
        vec![
            ("get", op("Groups", "List group DMs", true, "Groups", &[])),
            (
                "post",
                op(
                    "Groups",
                    "Create a group DM",
                    true,
                    "Group created",
                    &[("400", "Bad request")],
                ),
            ),
        ],
    );
    add(
        "/groups/{id}",
        vec![
            (
                "get",
                op(
                    "Groups",
                    "Get group DM details",
                    true,
                    "Group details",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "patch",
                op(
                    "Groups",
                    "Update group DM name/icon",
                    true,
                    "Group updated",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/groups/{id}/members",
        vec![(
            "post",
            op(
                "Groups",
                "Add member to group DM",
                true,
                "Member added",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/groups/{id}/members/{uid}",
        vec![(
            "delete",
            op(
                "Groups",
                "Remove member from group DM",
                true,
                "Member removed",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/groups/{id}/messages",
        vec![
            (
                "get",
                op(
                    "Groups",
                    "List group DM messages",
                    true,
                    "Messages",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "post",
                op(
                    "Groups",
                    "Send group DM message",
                    true,
                    "Message sent",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/groups/{id}/messages/{mid}",
        vec![
            (
                "patch",
                op(
                    "Groups",
                    "Edit group DM message",
                    true,
                    "Message updated",
                    &[("403", "Forbidden")],
                ),
            ),
            (
                "delete",
                op(
                    "Groups",
                    "Delete group DM message",
                    true,
                    "Message deleted",
                    &[("403", "Forbidden")],
                ),
            ),
        ],
    );
    add(
        "/groups/{id}/messages/{mid}/reactions",
        vec![(
            "put",
            op(
                "Groups",
                "Toggle reaction on group message",
                true,
                "Reaction toggled",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/groups/{id}/ack",
        vec![(
            "post",
            op(
                "Unreads",
                "Acknowledge group DM read cursor",
                true,
                "Group acked",
                &[],
            ),
        )],
    );
    add(
        "/groups/{id}/call-token",
        vec![(
            "post",
            op(
                "Voice",
                "Mint LiveKit token for group DM voice/video call",
                true,
                "Group call token",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/unreads",
        vec![(
            "get",
            op(
                "Unreads",
                "Get unread counts and mention badges",
                true,
                "Unreads snapshot",
                &[],
            ),
        )],
    );

    // Uploads, Link Previews, Games, Calls, Remote Desktop, Screen Relay
    add(
        "/uploads",
        vec![(
            "post",
            op(
                "Media",
                "Upload an attachment file",
                true,
                "Attachment metadata",
                &[("400", "Invalid upload")],
            ),
        )],
    );
    add(
        "/uploads/{id}",
        vec![(
            "get",
            op(
                "Media",
                "Download an uploaded attachment",
                true,
                "Attachment binary",
                &[("403", "Forbidden"), ("404", "Not found")],
            ),
        )],
    );
    add(
        "/uploads/{id}/preview",
        vec![(
            "get",
            op(
                "Media",
                "Download attachment preview thumbnail",
                true,
                "Thumbnail binary",
                &[("403", "Forbidden"), ("404", "Not found")],
            ),
        )],
    );
    add(
        "/link-preview",
        vec![(
            "get",
            op(
                "Media",
                "Fetch safe OpenGraph link preview",
                true,
                "Link metadata",
                &[("400", "Blocked URL")],
            ),
        )],
    );
    add(
        "/link-preview/image",
        vec![(
            "get",
            op(
                "Media",
                "Proxy safe preview image",
                true,
                "Image binary",
                &[("400", "Blocked URL")],
            ),
        )],
    );
    add(
        "/games",
        vec![(
            "get",
            op(
                "Social",
                "List detectable games/apps catalog",
                true,
                "Games catalog",
                &[],
            ),
        )],
    );
    add(
        "/games/{id}/icon",
        vec![(
            "get",
            op(
                "Social",
                "Download bundled game/app icon",
                false,
                "PNG icon",
                &[("404", "Not found")],
            ),
        )],
    );
    add(
        "/calls",
        vec![(
            "post",
            op(
                "Calls",
                "Start a direct 1:1 call",
                true,
                "Call started",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/calls/{id}/incoming",
        vec![(
            "get",
            op(
                "Calls",
                "Fetch active incoming call details",
                true,
                "Incoming call",
                &[("404", "Not found")],
            ),
        )],
    );
    add(
        "/calls/{id}/respond",
        vec![(
            "post",
            op(
                "Calls",
                "Accept or decline a direct call",
                true,
                "Call response recorded",
                &[("404", "Not found")],
            ),
        )],
    );
    add(
        "/calls/{id}/token",
        vec![(
            "post",
            op(
                "Calls",
                "Mint LiveKit token for active direct call",
                true,
                "Call token",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/calls/{id}/end",
        vec![(
            "post",
            op("Calls", "End a direct call", true, "Call ended", &[]),
        )],
    );
    add(
        "/livekit/webhook",
        vec![(
            "post",
            op(
                "Voice",
                "Handle signed LiveKit webhook",
                false,
                "Webhook processed",
                &[("401", "Invalid webhook JWT")],
            ),
        )],
    );
    add(
        "/remote/request",
        vec![(
            "post",
            op(
                "Remote",
                "Request a Remote Desktop session",
                true,
                "Request sent",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/remote/{id}/respond",
        vec![(
            "post",
            op(
                "Remote",
                "Accept or decline a Remote Desktop session",
                true,
                "Response recorded",
                &[("404", "Not found")],
            ),
        )],
    );
    add(
        "/remote/{id}/token",
        vec![(
            "post",
            op(
                "Remote",
                "Mint token for Remote Desktop session",
                true,
                "Remote token",
                &[("403", "Forbidden")],
            ),
        )],
    );
    add(
        "/remote/{id}/end",
        vec![(
            "post",
            op(
                "Remote",
                "End a Remote Desktop session",
                true,
                "Session ended",
                &[],
            ),
        )],
    );
    add(
        "/screen/renew",
        vec![(
            "post",
            op(
                "Voice",
                "Renew screen-share relay ticket",
                true,
                "Renewed ticket",
                &[("403", "Forbidden")],
            ),
        )],
    );

    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Tiscord API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Complete versioned REST API contract (/api/v1/) with full backward-compatible /api/ aliases."
        },
        "servers": [
            { "url": "/api/v1", "description": "Versioned API v1" },
            { "url": "/api", "description": "Legacy compatible API" }
        ],
        "components": {
            "securitySchemes": {
                "BearerAuth": { "type": "http", "scheme": "bearer", "bearerFormat": "JWT" },
                "BotAuth": { "type": "apiKey", "in": "header", "name": "Authorization", "description": "Bot tbot_..." }
            },
            "schemas": {
                "ApiError": {
                    "type": "object",
                    "required": ["error", "code"],
                    "properties": {
                        "error": { "type": "string" },
                        "code": {
                            "type": "string",
                            "enum": ["BAD_REQUEST", "UNAUTHORIZED", "FORBIDDEN", "NOT_FOUND", "CONFLICT", "RATE_LIMITED", "INTERNAL_ERROR"]
                        }
                    }
                },
                "NodeInfo": {
                    "type": "object",
                    "properties": {
                        "node_id": { "type": "string" },
                        "name": { "type": "string" },
                        "version": { "type": "string" },
                        "capabilities": { "type": "array", "items": { "type": "string" } }
                    }
                },
                "SessionItem": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "user_agent": { "type": ["string", "null"] },
                        "created_at": { "type": "integer" },
                        "last_seen_at": { "type": "integer" },
                        "is_current": { "type": "boolean" }
                    }
                },
                "CursorPage": {
                    "type": "object",
                    "required": ["items", "next_cursor"],
                    "properties": {
                        "items": { "type": "array", "items": { "type": "object" } },
                        "next_cursor": { "type": ["string", "null"] }
                    }
                }
            }
        },
        "paths": Value::Object(paths)
    })
}

pub async fn openapi_json() -> Json<Value> {
    Json(build_openapi_spec())
}

pub async fn swagger_docs_js() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        include_str!("../assets/docs.js"),
    )
}

pub async fn swagger_docs_html() -> impl IntoResponse {
    const HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Tiscord API v1 Docs</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #0b0e14; --surface: #131823; --elev: #1a2030; --line: #252d40;
      --text: #eef1f8; --muted: #8f98b0; --accent: #6366f1;
      --ok: #10b981; --warn: #f59e0b; --bad: #ef4444; --info: #38bdf8;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    * { box-sizing: border-box; }
    body { margin: 0; font: 14px/1.55 Inter, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); }
    main { max-width: 1120px; margin: 0 auto; padding: 28px 20px 64px; display: grid; gap: 18px; }
    h1 { margin: 0; font-size: 1.5rem; }
    h2 { margin: 0; font-size: 1.02rem; }
    p { margin: 4px 0 0; }
    .muted { color: var(--muted); font-size: .86rem; }
    .doc-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 14px; flex-wrap: wrap; padding-bottom: 16px; border-bottom: 1px solid var(--line); }
    .row-wrap { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .btn, .btn-sm, .chip {
      display: inline-flex; align-items: center; gap: 6px; padding: 8px 14px; border-radius: 9px;
      border: 1px solid var(--line); background: var(--elev); color: var(--text); text-decoration: none;
      font: 600 .82rem/1 inherit; cursor: pointer;
    }
    .btn:hover, .btn-sm:hover, .chip:hover { border-color: var(--accent); }
    .btn-sm { padding: 5px 10px; font-size: .76rem; }
    .controls { display: grid; grid-template-columns: minmax(0, 1fr) 210px; gap: 10px; align-items: center; }
    .controls input, .controls select {
      width: 100%; padding: 9px 12px; border-radius: 9px; border: 1px solid var(--line);
      background: var(--surface); color: var(--text); font: inherit;
    }
    .pill-bar { grid-column: 1 / -1; display: flex; flex-wrap: wrap; gap: 6px; }
    .chip.active { background: #6366f128; border-color: var(--accent); color: #c7cbff; }
    .badge, .verb {
      display: inline-flex; align-items: center; padding: 2px 8px; border-radius: 999px;
      font: 700 .72rem/1.4 var(--mono); background: var(--elev); border: 1px solid var(--line); color: #cbd2e6;
    }
    .badge.ok, .verb.m-get { background: #10b98120; border-color: #10b98155; color: #6ee7b7; }
    .badge.warn, .verb.m-put, .verb.m-patch { background: #f59e0b20; border-color: #f59e0b55; color: #fcd34d; }
    .badge.bad, .verb.m-delete { background: #ef444422; border-color: #ef444455; color: #fca5a5; }
    .badge.indigo, .verb.m-post { background: #6366f124; border-color: #6366f155; color: #b7bcff; }
    .ep-list, .tag-group { display: grid; gap: 10px; }
    .tag-head { display: flex; align-items: center; gap: 8px; margin-top: 8px; }
    details.ep, details.schema-box, details.schema-item {
      background: var(--surface); border: 1px solid var(--line); border-radius: 11px; overflow: hidden;
    }
    summary.ep-sum {
      list-style: none; cursor: pointer; display: flex; align-items: center; gap: 10px; flex-wrap: wrap;
      padding: 11px 14px;
    }
    summary.ep-sum::-webkit-details-marker { display: none; }
    .ep-path { font: 600 .84rem var(--mono); color: #e2e8ff; }
    .ep-desc { color: var(--muted); font-size: .84rem; margin-inline-end: auto; }
    .ep-body { padding: 12px 14px 14px; border-top: 1px solid var(--line); display: grid; gap: 10px; background: #0e121b; }
    .resp-list { display: grid; gap: 6px; }
    .resp-row { display: flex; align-items: center; gap: 8px; }
    .curl-head { display: flex; justify-content: space-between; align-items: center; }
    pre { margin: 0; padding: 11px 13px; border-radius: 8px; background: #090c12; border: 1px solid var(--line); font: .78rem/1.5 var(--mono); overflow-x: auto; color: #dbe2ff; }
    details.schema-box > summary, details.schema-item > summary { padding: 11px 14px; cursor: pointer; font-weight: 600; }
    .schema-grid { display: grid; gap: 8px; padding: 0 14px 14px; }
    .empty { padding: 28px; text-align: center; border: 1px dashed var(--line); border-radius: 11px; color: var(--muted); }
    @media (max-width: 720px) { .controls { grid-template-columns: 1fr; } }
  </style>
  <script src="/api/v1/docs/app.js" defer></script>
</head>
<body>
  <main id="explorer">
    <h1>Tiscord OpenAPI v1</h1>
    <p class="muted">Loading <a href="/api/v1/openapi.json">/api/v1/openapi.json</a>…</p>
  </main>
</body>
</html>"#;
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        HTML,
    )
}
