CREATE TABLE manual_transfers (
    chat_id TEXT PRIMARY KEY REFERENCES chats(id) ON DELETE CASCADE,
    id TEXT NOT NULL,
    digest TEXT NOT NULL,
    state_enc BLOB NOT NULL,
    replacement_count INTEGER NOT NULL
);
