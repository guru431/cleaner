-- A stale snapshot is already unavailable to the user and may hold old sensitive content.
UPDATE chats
SET undo_enc = NULL, undo_action = NULL, undo_version = NULL
WHERE undo_enc IS NOT NULL AND undo_version IS NOT version;
