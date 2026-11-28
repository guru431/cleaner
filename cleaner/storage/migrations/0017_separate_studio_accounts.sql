ALTER TABLE users ADD COLUMN auth_source TEXT NOT NULL DEFAULT 'local'
    CHECK (auth_source = 'local' OR (auth_source = 'studio' AND password_hash = ''));

-- Профили, созданные прежним SSO, имеют пустой хэш. Их данные остаются у них.
UPDATE users SET auth_source = 'studio'
WHERE password_hash = '' AND id IN (SELECT user_id FROM studio_access WHERE linked = 1);

-- Прежний вход Студии в локальную учётную запись прекращается. Локальные сессии остаются.
DELETE FROM sessions WHERE token_hash IN (SELECT token_hash FROM studio_sessions)
    AND user_id IN (SELECT id FROM users WHERE auth_source = 'local');

CREATE TABLE studio_access_new (
    issuer  TEXT NOT NULL,
    subject TEXT NOT NULL,
    user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    PRIMARY KEY (issuer, subject),
    UNIQUE (issuer, user_id)
);

INSERT INTO studio_access_new (issuer, subject, user_id, enabled)
SELECT a.issuer, a.subject, u.id, a.enabled FROM studio_access a
LEFT JOIN users u ON u.id = a.user_id AND u.auth_source = 'studio';
DROP TABLE studio_access;
ALTER TABLE studio_access_new RENAME TO studio_access;

-- Удалённый профиль не должен создаваться снова при следующем входе.
CREATE TRIGGER studio_access_on_delete BEFORE DELETE ON users
WHEN OLD.auth_source = 'studio'
BEGIN
    UPDATE studio_access SET enabled = 0 WHERE user_id = OLD.id;
END;
