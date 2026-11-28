ALTER TABLE dns_config
    ADD COLUMN fallback_invalid_upstreams BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN fallback_routing_errors BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN fallback_routing_timeouts BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN fallback_prefetch_timeouts BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE blackwire_schema_version
SET version = 17, updated_at = UTC_TIMESTAMP(6)
WHERE singleton_id = 1;
