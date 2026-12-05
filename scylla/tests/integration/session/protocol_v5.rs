//! Tests of native protocol v5, which Apache Cassandra supports since 4.0 and
//! ScyllaDB doesn't: segment framing (with and without LZ4), messages larger
//! than a segment, result metadata ids, and version negotiation.

use scylla::client::session::Session;
use scylla::client::{Compression, ProtocolVersionPolicy};
use scylla::statement::batch::Batch;

use crate::utils::{PerformDDL, create_new_session_builder, setup_tracing, unique_keyspace_name};

async fn create_session(
    policy: ProtocolVersionPolicy,
    compression: Option<Compression>,
) -> Session {
    create_new_session_builder()
        .protocol_version(policy)
        .compression(compression)
        .build()
        .await
        .unwrap()
}

async fn create_keyspace(session: &Session) -> String {
    let ks = unique_keyspace_name();
    session
        .ddl(format!(
            "CREATE KEYSPACE {ks} WITH REPLICATION = {{'class': 'NetworkTopologyStrategy', 'replication_factor': 1}}"
        ))
        .await
        .unwrap();
    ks
}

/// The protocol version and compression the server reports for this session's
/// connections.
async fn server_side_connections(session: &Session) -> Vec<(i32, Option<String>)> {
    let mut connections: Vec<(i32, Option<String>)> = session
        .query_unpaged(
            "SELECT protocol_version, client_options FROM system_views.clients",
            &[],
        )
        .await
        .unwrap()
        .into_rows_result()
        .unwrap()
        .rows::<(i32, Option<std::collections::HashMap<String, String>>)>()
        .unwrap()
        .map(|row| row.unwrap())
        .filter_map(|(version, options)| {
            let options = options?;
            (options.get("SESSION_ID")? == &session.session_id().to_string())
                .then(|| (version, options.get("COMPRESSION").cloned()))
        })
        .collect();
    connections.sort();
    connections.dedup();
    connections
}

async fn exercise_statements(session: &Session, value_len: usize) {
    let ks = create_keyspace(session).await;
    session
        .ddl(format!(
            "CREATE TABLE {ks}.t (pk int, ck int, v text, PRIMARY KEY (pk, ck))"
        ))
        .await
        .unwrap();
    let value = "v".repeat(value_len);

    // Unprepared, prepared and batched writes.
    session
        .query_unpaged(
            format!("INSERT INTO {ks}.t (pk, ck, v) VALUES (0, 0, ?)"),
            (&value,),
        )
        .await
        .unwrap();
    let insert = session
        .prepare(format!("INSERT INTO {ks}.t (pk, ck, v) VALUES (?, ?, ?)"))
        .await
        .unwrap();
    for ck in 1..10 {
        session
            .execute_unpaged(&insert, (0, ck, &value))
            .await
            .unwrap();
    }
    let mut batch = Batch::default();
    batch.append_statement(insert.clone());
    batch.append_statement(insert.clone());
    session
        .batch(&batch, ((0, 10, &value), (0, 11, &value)))
        .await
        .unwrap();

    // Prepared reads, one page and several pages.
    let mut select = session
        .prepare(format!("SELECT ck, v FROM {ks}.t WHERE pk = ?"))
        .await
        .unwrap();
    let rows: Vec<(i32, String)> = session
        .execute_unpaged(&select, (0,))
        .await
        .unwrap()
        .into_rows_result()
        .unwrap()
        .rows()
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(rows.len(), 12);
    assert!(rows.iter().all(|(_, v)| *v == value));

    select.set_page_size(5);
    let mut pager = session
        .execute_iter(select, (0,))
        .await
        .unwrap()
        .rows_stream::<(i32, String)>()
        .unwrap();
    let mut paged = 0;
    while let Some(row) = futures::StreamExt::next(&mut pager).await {
        assert_eq!(row.unwrap().1, value);
        paged += 1;
    }
    assert_eq!(paged, 12);

    session.ddl(format!("DROP KEYSPACE {ks}")).await.unwrap();
}

#[tokio::test]
#[cfg_attr(not(cassandra_tests), ignore)]
async fn test_v5_statements() {
    setup_tracing();
    let session = create_session(ProtocolVersionPolicy::V5, None).await;
    assert_eq!(server_side_connections(&session).await, [(5, None)]);
    exercise_statements(&session, 100).await;
    // Larger than a segment: split on the way in and out.
    exercise_statements(&session, 300_000).await;
}

#[tokio::test]
#[cfg_attr(not(cassandra_tests), ignore)]
async fn test_v5_lz4() {
    setup_tracing();
    let session = create_session(ProtocolVersionPolicy::V5, Some(Compression::Lz4)).await;
    assert_eq!(
        server_side_connections(&session).await,
        [(5, Some("lz4".to_owned()))]
    );
    exercise_statements(&session, 100).await;
    // Larger than a segment: split on the way in and out, and compressible.
    exercise_statements(&session, 300_000).await;
}

#[tokio::test]
#[cfg_attr(not(cassandra_tests), ignore)]
async fn test_v5_highest_policy_negotiates_v5() {
    setup_tracing();
    let session = create_session(ProtocolVersionPolicy::Highest, None).await;
    assert_eq!(server_side_connections(&session).await, [(5, None)]);
}

#[tokio::test]
#[cfg_attr(not(cassandra_tests), ignore)]
async fn test_v5_snappy_uses_v4_with_highest_policy() {
    setup_tracing();
    let session = create_session(ProtocolVersionPolicy::Highest, Some(Compression::Snappy)).await;
    assert_eq!(
        server_side_connections(&session).await,
        [(4, Some("snappy".to_owned()))]
    );
}

/// A prepared statement executed after its table gained a column: the server
/// reports the new result metadata with METADATA_CHANGED, and the statement
/// keeps it.
#[tokio::test]
#[cfg_attr(not(cassandra_tests), ignore)]
async fn test_v5_result_metadata_changed() {
    setup_tracing();
    let session = create_session(ProtocolVersionPolicy::V5, None).await;
    let ks = create_keyspace(&session).await;
    session
        .ddl(format!("CREATE TABLE {ks}.t (pk int PRIMARY KEY, a int)"))
        .await
        .unwrap();
    session
        .query_unpaged(format!("INSERT INTO {ks}.t (pk, a) VALUES (1, 10)"), &[])
        .await
        .unwrap();
    let query = format!("SELECT * FROM {ks}.t WHERE pk = 1");
    let select = session.prepare(query.as_str()).await.unwrap();
    session.execute_unpaged(&select, &[]).await.unwrap();

    session
        .ddl(format!("ALTER TABLE {ks}.t ADD b int"))
        .await
        .unwrap();
    session
        .query_unpaged(format!("UPDATE {ks}.t SET b = 20 WHERE pk = 1"), &[])
        .await
        .unwrap();
    // ALTER TABLE drops the statement from the server's cache. Preparing it again
    // puts it back with the new result metadata, while `select` still has the
    // id of the old one.
    session.prepare(query.as_str()).await.unwrap();

    for _ in 0..2 {
        let row = session
            .execute_unpaged(&select, &[])
            .await
            .unwrap()
            .into_rows_result()
            .unwrap()
            .single_row::<(i32, i32, i32)>()
            .unwrap();
        assert_eq!(row, (1, 10, 20));
    }
    assert_eq!(select.get_current_result_set_col_specs().get().len(), 3);

    session.ddl(format!("DROP KEYSPACE {ks}")).await.unwrap();
}
