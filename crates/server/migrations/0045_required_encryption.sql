-- Mark only pre-upgrade rows. Never interpret ordinary unencrypted input as history.
ALTER TABLE messages ADD COLUMN legacy_plaintext INTEGER NOT NULL DEFAULT 0;
ALTER TABLE thread_messages ADD COLUMN legacy_plaintext INTEGER NOT NULL DEFAULT 0;
ALTER TABLE dm_group_messages ADD COLUMN legacy_plaintext INTEGER NOT NULL DEFAULT 0;
UPDATE messages SET legacy_plaintext=1 WHERE encryption_version=0 AND channel_id IN
 (SELECT c.id FROM channels c JOIN guilds g ON g.id=c.guild_id WHERE g.is_encrypted=0);
UPDATE thread_messages SET legacy_plaintext=1 WHERE encryption_version=0 AND thread_id IN
 (SELECT t.id FROM threads t JOIN guilds g ON g.id=t.guild_id WHERE g.is_encrypted=0);
UPDATE dm_group_messages SET legacy_plaintext=1 WHERE encryption_version=0 AND group_id IN
 (SELECT id FROM dm_groups WHERE is_encrypted=0);

-- Owners bootstrap the signed roster. Other devices use the existing approval flow.
INSERT OR IGNORE INTO e2ee_admission_requests
 (guild_id,user_id,device_id,status,decided_by,created_at,updated_at)
 SELECT g.id,g.owner_id,d.id,'admitted',g.owner_id,unixepoch(),unixepoch()
 FROM guilds g JOIN user_devices d ON d.user_id=g.owner_id
 WHERE g.is_encrypted=0 AND d.revoked_at IS NULL;
UPDATE guilds SET is_encrypted=1,e2ee_suite='TISCORD_PQ_XWING_AES256GCM_SHA256_ED25519'
 WHERE is_encrypted=0;
UPDATE dm_groups SET is_encrypted=1 WHERE is_encrypted=0;

-- Template import and bootstrap inserts may omit encryption metadata.
CREATE TRIGGER require_guild_encryption AFTER INSERT ON guilds WHEN NEW.is_encrypted=0 BEGIN
 UPDATE guilds SET is_encrypted=1,e2ee_suite='TISCORD_PQ_XWING_AES256GCM_SHA256_ED25519' WHERE id=NEW.id;
 INSERT OR IGNORE INTO e2ee_admission_requests
 (guild_id,user_id,device_id,status,decided_by,created_at,updated_at)
 SELECT NEW.id,NEW.owner_id,id,'admitted',NEW.owner_id,unixepoch(),unixepoch()
 FROM user_devices WHERE user_id=NEW.owner_id AND revoked_at IS NULL;
END;
CREATE TRIGGER require_group_encryption AFTER INSERT ON dm_groups WHEN NEW.is_encrypted=0 BEGIN
 UPDATE dm_groups SET is_encrypted=1 WHERE id=NEW.id;
END;
