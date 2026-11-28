ALTER TABLE dns_config
    ADD COLUMN upstream_selection ENUM('adaptive', 'ordered') NOT NULL DEFAULT 'adaptive';

UPDATE blackwire_schema_version
SET version = 18, updated_at = UTC_TIMESTAMP(6)
WHERE singleton_id = 1;
