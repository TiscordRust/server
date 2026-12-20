-- Music access is independent of chat membership and key admission.
CREATE TABLE guild_music_links (
    guild_id TEXT PRIMARY KEY REFERENCES guilds(id) ON DELETE CASCADE,
    bot_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX guild_music_links_bot ON guild_music_links(bot_id);
CREATE TRIGGER unlink_banned_music_bot AFTER INSERT ON guild_bans BEGIN
    DELETE FROM guild_music_links WHERE guild_id=NEW.guild_id AND bot_id=NEW.user_id;
END;
