-- Старые паспорта могли сохранить содержимое произвольных полей манифеста.
UPDATE settings
SET value = (
    SELECT json_group_object(entry.key, json(json_set(entry.value, '$.source', json((
        SELECT json_group_object(field.key,
            CASE field.type WHEN 'true' THEN json('true') WHEN 'false' THEN json('false') ELSE field.value END)
        FROM json_each(entry.value, '$.source') AS field
        WHERE (field.key IN ('converter', 'examples') AND field.type = 'integer'
                   AND field.value BETWEEN 0 AND 2147483647)
           OR (field.key = 'manifest_status' AND field.value IN ('match', 'mismatch', 'missing'))
           OR (field.key = 'sha256' AND field.type = 'text' AND length(field.value) = 64
                   AND field.value NOT GLOB '*[^0-9a-f]*')
           OR (
               (json_extract(entry.value, '$.source.name'), json_extract(entry.value, '$.source.source')) IN (
                   VALUES ('pii_benchmark', 'redmadrobot-rnd/pii_benchmark'),
                          ('hivetrace', 'hivetrace/pii-bench'),
                          ('jayguard', 'just-ai/jayguard-ner-benchmark')
               )
               AND (field.key IN ('name', 'source')
                    OR (field.key = 'pinned' AND field.type IN ('true', 'false'))
                    OR (field.key = 'revision' AND field.type = 'text' AND length(field.value) BETWEEN 7 AND 64
                         AND field.value NOT GLOB '*[^0-9a-f]*'))
           )
    )))))
    FROM json_each(settings.value) AS entry
    WHERE entry.type = 'object'
)
WHERE key = 'eval.passport' AND json_valid(value) AND json_type(value) = 'object';
