use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use quinn::{
    Connection, ConnectionError, Endpoint, EndpointConfig, IdleTimeout, RecvStream, SendStream,
    TokioRuntime, TransportConfig, VarInt,
};
use rustls::pki_types::CertificateDer;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::cid::RoutableCidGenerator;
use crate::tls::{self, SelfSigned};
use crate::wire::{read_frame, write_frame, Frame};

#[derive(Debug, Clone)]
pub struct ServerParams {
    pub bind: SocketAddr,
    pub instance: String,
    pub idle_timeout: Duration,
    pub cid_lifetime: Option<Duration>,
    pub ack_every: u64,
}

impl Default for ServerParams {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:4433".parse().unwrap(),
            instance: "edge-1".into(),
            idle_timeout: Duration::from_secs(30),
            cid_lifetime: None,
            ack_every: 64,
        }
    }
}

#[derive(Default, Debug)]
pub struct Metrics {
    pub accepted: AtomicU64,
    pub handshake_failures: AtomicU64,
    pub streams: AtomicU64,
    pub frames: AtomicU64,
    pub bytes: AtomicU64,
    pub seq_gaps: AtomicU64,
    pub migrations: AtomicU64,
    pub resets: AtomicU64,
    pub stream_errors: AtomicU64,
    paths: Mutex<Vec<PathChange>>,
}

#[derive(Debug, Clone, Copy)]
pub struct PathChange {
    pub from: SocketAddr,
    pub to: SocketAddr,
    pub frames_seen: u64,
}

impl Metrics {
    pub fn path_changes(&self) -> Vec<PathChange> {
        self.paths.lock().unwrap().clone()
    }

    fn record_path(&self, change: PathChange) {
        self.migrations.fetch_add(1, Ordering::Relaxed);
        self.paths.lock().unwrap().push(change);
    }
}

pub struct Server {
    pub endpoint: Endpoint,
    pub local_addr: SocketAddr,
    pub cert: CertificateDer<'static>,
    pub metrics: Arc<Metrics>,
    ack_every: u64,
}

impl Server {
    pub fn bind(params: &ServerParams) -> Result<Self> {
        crate::install_crypto_provider();

        let certs: SelfSigned = tls::self_signed(&["localhost", "127.0.0.1"])?;
        let leaf = certs.leaf();

        let mut server_config = quinn::ServerConfig::with_crypto(tls::server_crypto(&certs)?);
        server_config.migration(true);

        let mut transport = TransportConfig::default();
        transport.max_idle_timeout(Some(IdleTimeout::try_from(params.idle_timeout)?));
        transport.keep_alive_interval(Some(Duration::from_secs(1)));
        transport.max_concurrent_bidi_streams(VarInt::from_u32(64));
        transport.max_concurrent_uni_streams(VarInt::from_u32(64));
        server_config.transport_config(Arc::new(transport));

        let mut generator = RoutableCidGenerator::new(crate::cid::tag_from_name(&params.instance));
        if let Some(lifetime) = params.cid_lifetime {
            generator = generator.with_lifetime(lifetime);
        }
        let mut endpoint_config = EndpointConfig::default();
        endpoint_config.cid_generator(move || Box::new(generator));

        let socket = std::net::UdpSocket::bind(params.bind)
            .with_context(|| format!("binding {}", params.bind))?;
        let endpoint = Endpoint::new(
            endpoint_config,
            Some(server_config),
            socket,
            Arc::new(TokioRuntime),
        )?;
        let local_addr = endpoint.local_addr()?;

        Ok(Self {
            endpoint,
            local_addr,
            cert: leaf,
            metrics: Arc::new(Metrics::default()),
            ack_every: params.ack_every,
        })
    }

    pub fn spawn(&self) -> JoinHandle<()> {
        tokio::spawn(accept_loop(
            self.endpoint.clone(),
            self.metrics.clone(),
            self.ack_every,
        ))
    }

    pub async fn run(self) {
        accept_loop(self.endpoint, self.metrics, self.ack_every).await
    }
}

async fn accept_loop(endpoint: Endpoint, metrics: Arc<Metrics>, ack_every: u64) {
    while let Some(incoming) = endpoint.accept().await {
        let metrics = metrics.clone();
        tokio::spawn(async move {
            let conn = match incoming.await {
                Ok(conn) => conn,
                Err(e) => {
                    metrics.handshake_failures.fetch_add(1, Ordering::Relaxed);
                    warn!(error = %e, "handshake failed");
                    return;
                }
            };

            metrics.accepted.fetch_add(1, Ordering::Relaxed);
            info!(
                peer = %conn.remote_address(),
                cid = %hex(&conn.stable_id().to_be_bytes()),
                "session established"
            );

            let watcher = tokio::spawn(watch_path(conn.clone(), metrics.clone()));
            serve(conn, metrics, ack_every).await;
            watcher.abort();
        });
    }
}

async fn watch_path(conn: Connection, metrics: Arc<Metrics>) {
    let mut current = conn.remote_address();
    let mut ticker = tokio::time::interval(Duration::from_millis(10));

    loop {
        ticker.tick().await;
        if conn.close_reason().is_some() {
            return;
        }
        let observed = conn.remote_address();
        if observed == current {
            continue;
        }

        let frames_seen = metrics.frames.load(Ordering::Relaxed);
        metrics.record_path(PathChange {
            from: current,
            to: observed,
            frames_seen,
        });
        info!(
            from = %current,
            to = %observed,
            frames_seen,
            rtt_ms = conn.stats().path.rtt.as_secs_f64() * 1e3,
            "path validated, session retained"
        );
        current = observed;
    }
}

async fn serve(conn: Connection, metrics: Arc<Metrics>, ack_every: u64) {
    loop {
        match conn.accept_bi().await {
            Ok((tx, rx)) => {
                let metrics = metrics.clone();
                tokio::spawn(async move {
                    if let Err(e) = pump(tx, rx, &metrics, ack_every).await {
                        metrics.stream_errors.fetch_add(1, Ordering::Relaxed);
                        warn!(error = %e, "stream aborted");
                    }
                });
            }
            Err(ConnectionError::ApplicationClosed(_)) | Err(ConnectionError::LocallyClosed) => {
                debug!(peer = %conn.remote_address(), "session closed cleanly");
                return;
            }
            Err(ConnectionError::Reset) => {
                metrics.resets.fetch_add(1, Ordering::Relaxed);
                warn!(peer = %conn.remote_address(), "connection reset");
                return;
            }
            Err(e) => {
                metrics.stream_errors.fetch_add(1, Ordering::Relaxed);
                warn!(error = %e, "session ended");
                return;
            }
        }
    }
}

async fn pump(
    mut tx: SendStream,
    mut rx: RecvStream,
    metrics: &Metrics,
    ack_every: u64,
) -> Result<()> {
    metrics.streams.fetch_add(1, Ordering::Relaxed);
    let mut expected = 0u64;

    while let Some(frame) = read_frame(&mut rx).await? {
        match frame {
            Frame::Data { seq, payload } => {
                if seq != expected {
                    metrics.seq_gaps.fetch_add(1, Ordering::Relaxed);
                    warn!(expected, got = seq, "sequence gap");
                }
                expected = seq + 1;
                metrics.frames.fetch_add(1, Ordering::Relaxed);
                metrics
                    .bytes
                    .fetch_add(payload.len() as u64, Ordering::Relaxed);

                if ack_every != 0 && seq % ack_every == 0 {
                    write_frame(&mut tx, &Frame::Ack { seq }).await?;
                }
            }
            Frame::Fin { seq } => {
                write_frame(&mut tx, &Frame::Ack { seq }).await?;
                tx.finish()?;
                return Ok(());
            }
            Frame::Ack { .. } => {}
        }
    }

    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
