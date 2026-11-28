use super::*;
#[tokio::test]
#[ignore = "requires a fresh isolated MySQL 8 database in BLACKWIRE_TEST_DATABASE_URL"]
async fn mysql_socket_and_tls_profile_upgrade_save_fork_reset_and_delete() {
    let database = Database::connect(DatabaseOptions {
        url: std::env::var("BLACKWIRE_TEST_DATABASE_URL").expect("isolated test URL"),
        max_connections: 4,
        acquire_timeout: Duration::from_secs(5),
    })
    .await
    .unwrap();
    let mut connection = database.pool.acquire().await.unwrap();
    for (_, script) in MIGRATIONS.iter().filter(|(version, _)| *version < 20) {
        execute_migration_script(&mut connection, script)
            .await
            .unwrap();
    }
    drop(connection);
    database.migrate().await.unwrap();
    database.verify_schema().await.unwrap();
    let initial = database.state().await.unwrap().desired_revision;
    let write:crate::OutboundWrite=serde_json::from_value(serde_json::json!({
        "tag":"socket-profile", "protocol":"vless", "enabled":true,"address":"127.0.0.1","port":443,"transport":"tcp","security":"tls",
        "settings":{"users":[{"id":"11111111-1111-1111-1111-111111111111"}]},
        "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"localhost","fingerprint":"chrome-131"},"sockopt":{"nodelay":false,"connectTimeoutMs":500,"recvBufferSize":65536,"sendBufferSize":65536,"keepalive":{"idleSecs":30,"intervalSecs":10}}}
    })).unwrap();
    let saved = database
        .save_outbound("socket-profile-test", initial, write.clone())
        .await
        .unwrap();
    assert_eq!(saved.activation_class, ActivationClass::ListenerHandover);
    let config = database.load_config(saved.revision).await.unwrap();
    let target = config
        .config
        .outbounds
        .iter()
        .find(|value| value.tag == "socket-profile")
        .unwrap();
    let stream = target.stream_settings.as_ref().unwrap();
    assert_eq!(
        stream.tls_settings.as_ref().unwrap().fingerprint.as_deref(),
        Some("chrome-131")
    );
    assert_eq!(stream.sockopt.as_ref().unwrap().nodelay, Some(false));
    assert_eq!(
        stream
            .sockopt
            .as_ref()
            .unwrap()
            .keepalive
            .as_ref()
            .unwrap()
            .interval_secs,
        10
    );
    assert!(database
        .load_config(initial)
        .await
        .unwrap()
        .config
        .outbounds
        .iter()
        .all(|value| value.tag != "socket-profile"));
    let id = database
        .list_outbounds(saved.revision)
        .await
        .unwrap()
        .iter()
        .find(|row| row.tag == "socket-profile")
        .unwrap()
        .id;
    let mut envelope = write.clone();
    envelope.id = Some(id);
    envelope.stream_settings = None;
    envelope.settings = None;
    let fork = database
        .save_outbound("socket-profile-test", saved.revision, envelope)
        .await
        .unwrap();
    let inherited = database.load_config(fork.revision).await.unwrap();
    let stream = inherited
        .config
        .outbounds
        .iter()
        .find(|value| value.tag == "socket-profile")
        .unwrap()
        .stream_settings
        .as_ref()
        .unwrap();
    assert_eq!(
        stream.tls_settings.as_ref().unwrap().fingerprint.as_deref(),
        Some("chrome-131")
    );
    assert!(stream.sockopt.is_some());
    let mut reset = write.clone();
    reset.id = Some(id);
    let stream = reset.stream_settings.as_mut().unwrap();
    stream.sockopt = None;
    stream.tls_settings.as_mut().unwrap().fingerprint = None;
    let reset = database
        .save_outbound("socket-profile-test", fork.revision, reset)
        .await
        .unwrap();
    let config = database.load_config(reset.revision).await.unwrap();
    let stream = config
        .config
        .outbounds
        .iter()
        .find(|value| value.tag == "socket-profile")
        .unwrap()
        .stream_settings
        .as_ref()
        .unwrap();
    assert!(stream.sockopt.is_none());
    assert!(stream.tls_settings.as_ref().unwrap().fingerprint.is_none());
    assert!(database
        .load_config(fork.revision)
        .await
        .unwrap()
        .config
        .outbounds
        .iter()
        .find(|value| value.tag == "socket-profile")
        .unwrap()
        .stream_settings
        .as_ref()
        .unwrap()
        .sockopt
        .is_some());
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM socket_settings WHERE revision_id=? AND endpoint_id=?",
    )
    .bind(reset.revision)
    .bind(id)
    .fetch_one(&database.pool)
    .await
    .unwrap();
    assert_eq!(count, 0);
    let mut reenable = write;
    reenable.id = Some(id);
    let reenabled = database
        .save_outbound("socket-profile-test", reset.revision, reenable)
        .await
        .unwrap();
    let deleted = database
        .delete_outbound("socket-profile-test", reenabled.revision, id)
        .await
        .unwrap();
    assert!(database
        .load_config(deleted.revision)
        .await
        .unwrap()
        .config
        .outbounds
        .iter()
        .all(|value| value.tag != "socket-profile"));
    for table in ["socket_settings", "tls_settings", "stream_settings"] {
        let count: i64 = sqlx::query_scalar(&format!(
            "SELECT COUNT(*) FROM {table} WHERE revision_id=? AND endpoint_id=?"
        ))
        .bind(deleted.revision)
        .bind(id)
        .fetch_one(&database.pool)
        .await
        .unwrap();
        assert_eq!(count, 0, "{table} orphan after endpoint deletion");
    }
}
