ALTER TABLE tls_settings ADD COLUMN fingerprint VARCHAR(64) NULL DEFAULT NULL;

CREATE TABLE socket_settings (
    revision_id BIGINT NOT NULL,
    endpoint_kind VARCHAR(16) NOT NULL,
    endpoint_id BIGINT NOT NULL,
    routing_mark INT UNSIGNED NULL,
    tcp_fast_open BOOLEAN NOT NULL DEFAULT FALSE,
    nodelay BOOLEAN NULL,
    recv_buffer_size INT UNSIGNED NULL,
    send_buffer_size INT UNSIGNED NULL,
    connect_timeout_ms BIGINT UNSIGNED NULL,
    keepalive_idle_secs INT UNSIGNED NULL,
    keepalive_interval_secs INT UNSIGNED NULL,
    keepalive_retries INT UNSIGNED NULL,
    PRIMARY KEY (revision_id, endpoint_kind, endpoint_id),
    CONSTRAINT fk_socket_stream FOREIGN KEY (revision_id, endpoint_kind, endpoint_id)
        REFERENCES stream_settings(revision_id, endpoint_kind, endpoint_id) ON DELETE CASCADE,
    CONSTRAINT chk_socket_buffers CHECK ((recv_buffer_size IS NULL OR recv_buffer_size > 0)
        AND (send_buffer_size IS NULL OR send_buffer_size > 0)),
    CONSTRAINT chk_socket_timeout CHECK (connect_timeout_ms IS NULL OR connect_timeout_ms BETWEEN 1 AND 3600000),
    CONSTRAINT chk_socket_keepalive CHECK (
        (keepalive_idle_secs IS NULL AND keepalive_interval_secs IS NULL AND keepalive_retries IS NULL)
        OR (keepalive_idle_secs IS NOT NULL AND keepalive_idle_secs BETWEEN 1 AND 86400
            AND keepalive_interval_secs IS NOT NULL AND keepalive_interval_secs BETWEEN 1 AND 3600
            AND (keepalive_retries IS NULL OR keepalive_retries BETWEEN 1 AND 255)))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

UPDATE blackwire_schema_version
SET version = 20, updated_at = UTC_TIMESTAMP(6)
WHERE singleton_id = 1;
