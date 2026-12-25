CREATE TABLE encrypted_patterns (
    id        TEXT PRIMARY KEY,
    name_enc  BLOB NOT NULL,
    regex_enc BLOB NOT NULL,
    type      TEXT NOT NULL,
    enabled   INTEGER NOT NULL DEFAULT 1
);
INSERT INTO encrypted_patterns
SELECT id, seal_pattern(name, 'patterns.name:' || id), seal_pattern(regex, 'patterns.regex:' || id), type, enabled
FROM patterns ORDER BY rowid;
DROP TABLE patterns;
ALTER TABLE encrypted_patterns RENAME TO patterns;
