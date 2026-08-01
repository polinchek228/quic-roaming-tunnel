use std::sync::atomic::Ordering;
use std::time::Duration;

use quic_roaming_tunnel::client::{self, ClientParams};
use quic_roaming_tunnel::server::{Server, ServerParams};

fn server_params() -> ServerParams {
    ServerParams {
        bind: "127.0.0.1:0".parse().unwrap(),
        instance: "test".into(),
        idle_timeout: Duration::from_secs(20),
        cid_lifetime: None,
        ack_every: 32,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stream_survives_socket_change() {
    let server = Server::bind(&server_params()).unwrap();
    let addr = server.local_addr;
    let cert = server.cert.clone();
    let metrics = server.metrics.clone();
    let accept = server.spawn();

    let frames = 8_000;
    let report = client::run(ClientParams {
        server: addr,
        server_name: "localhost".into(),
        roots: vec![cert],
        bind: "127.0.0.1:0".parse().unwrap(),
        rebind: None,
        frames,
        payload: 1200,
        migrate_after: Some(frames / 2),
        gap: Duration::from_micros(50),
        idle_timeout: Duration::from_secs(20),
    })
    .await
    .expect("client run");

    accept.abort();

    assert!(report.migrated(), "client kept the same local socket");
    assert_eq!(report.migrated_at, Some(frames / 2));
    assert!(report.acks > 0, "no acks came back");

    assert!(
        metrics.migrations.load(Ordering::Relaxed) >= 1,
        "server never observed a validated path change"
    );
    assert_eq!(
        metrics.frames.load(Ordering::Relaxed),
        frames,
        "frames were lost across the handover"
    );
    assert_eq!(metrics.seq_gaps.load(Ordering::Relaxed), 0, "sequence gap");
    assert_eq!(metrics.resets.load(Ordering::Relaxed), 0, "connection reset");
    assert_eq!(metrics.stream_errors.load(Ordering::Relaxed), 0, "stream error");
    assert_eq!(metrics.handshake_failures.load(Ordering::Relaxed), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_handovers_keep_one_session() {
    let server = Server::bind(&server_params()).unwrap();
    let addr = server.local_addr;
    let cert = server.cert.clone();
    let metrics = server.metrics.clone();
    let accept = server.spawn();

    for _ in 0..3 {
        let frames = 2_000;
        client::run(ClientParams {
            server: addr,
            server_name: "localhost".into(),
            roots: vec![cert.clone()],
            bind: "127.0.0.1:0".parse().unwrap(),
            rebind: None,
            frames,
            payload: 512,
            migrate_after: Some(frames / 2),
            gap: Duration::from_micros(50),
            idle_timeout: Duration::from_secs(20),
        })
        .await
        .expect("client run");
    }

    accept.abort();

    assert_eq!(metrics.accepted.load(Ordering::Relaxed), 3);
    assert_eq!(metrics.migrations.load(Ordering::Relaxed), 3);
    assert_eq!(metrics.resets.load(Ordering::Relaxed), 0);
    assert_eq!(metrics.seq_gaps.load(Ordering::Relaxed), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn untrusted_certificate_is_rejected() {
    let server = Server::bind(&server_params()).unwrap();
    let addr = server.local_addr;
    let accept = server.spawn();

    let foreign = quic_roaming_tunnel::tls::self_signed(&["localhost"]).unwrap();
    let result = client::run(ClientParams {
        server: addr,
        server_name: "localhost".into(),
        roots: vec![foreign.leaf()],
        bind: "127.0.0.1:0".parse().unwrap(),
        rebind: None,
        frames: 10,
        payload: 64,
        migrate_after: None,
        gap: Duration::ZERO,
        idle_timeout: Duration::from_secs(5),
    })
    .await;

    accept.abort();
    assert!(result.is_err(), "handshake should fail against an unknown CA");
}
