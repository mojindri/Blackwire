-- NULL preserves dedicated behavior for existing revisions. Only outbounds own pools.
ALTER TABLE outbound_protocol_settings
    ADD COLUMN udp_pool_enabled BOOLEAN NULL DEFAULT NULL;

UPDATE blackwire_schema_version
SET version = 19, updated_at = UTC_TIMESTAMP(6)
WHERE singleton_id = 1;
