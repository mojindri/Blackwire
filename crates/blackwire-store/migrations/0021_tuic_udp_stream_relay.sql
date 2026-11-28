ALTER TABLE outbound_protocol_settings
    ADD COLUMN tuic_udp_stream_relay BOOLEAN NULL DEFAULT NULL;

UPDATE blackwire_schema_version
SET version = 21, updated_at = UTC_TIMESTAMP(6)
WHERE singleton_id = 1;
