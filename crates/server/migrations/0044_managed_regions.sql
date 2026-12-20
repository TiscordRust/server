-- Operator-managed endpoints. The payload includes credentials and is encrypted per ID.
CREATE TABLE voice_nodes (
    id TEXT PRIMARY KEY,
    ciphertext TEXT NOT NULL,
    nonce TEXT NOT NULL
);
-- Existing channels retain the default destination until explicitly restricted.
CREATE TABLE voice_regional_only (
    channel_id TEXT PRIMARY KEY REFERENCES channels(id) ON DELETE CASCADE
);
