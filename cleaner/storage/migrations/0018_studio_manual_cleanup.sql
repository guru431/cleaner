CREATE TABLE studio_manual_cleanup (
    chat_id TEXT PRIMARY KEY REFERENCES chats(id) ON DELETE CASCADE,
    digest TEXT NOT NULL
);
