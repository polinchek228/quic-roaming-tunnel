use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use quinn::{Endpoint, EndpointConfig, IdleTimeout, RecvStream, TokioRuntime, TransportConfig};
use rustls::pki_types::CertificateDer;
use tracing::{info, warn};

use crate::tls;
use crate::wire::{payload_pattern, read_frame, write_frame, Frame};

#[derive(Debug, Clone)]
pub struct ClientParams {
    pub server: SocketAddr,
    pub server_name: String,
    pub roots: Vec<CertificateDer<'static>>,
    pub bind: SocketAddr,
    pub rebind: Option<SocketAddr>,
    pub frames: u64,
    pub payload: usize,
    pub migrate_after: Option<u64>,
    pub gap: Duration,
    pub idle_timeout: Duration,
}

impl Default for ClientParams {
    fn default() -> Self {
        Self {
            server: "127.0.0.1:4433".parse().unwrap(),
            server_name: "localhost".into(),
            roots: Vec::new(),
            bind: "127.0.0.1:0".parse().unwrap(),
            rebind: None,
            frames: 4000,
            payload: 1024,
            migrate_after: Some(2000),
            gap: Duration::from_micros(200),
            idle_timeout: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Report {
    pub sent: u64,
    pub bytes: u64,
    pub acks: u64,
    pub local_before: SocketAddr,
    pub local_after: SocketAddr,
    pub migrated_at: Option<u64>,
    pub rtt_before: Duration,
    pub rtt_after: Duration,
    pub elapsed: Duration,
}

impl Report {
    pub fn migrated(&self) -> bool {
        self.local_before != self.local_after
    }
}

pub async fn run(params: ClientParams) -> Result<Report> {
    crate::install_crypto_provider();

    let mut client_config = quinn::ClientConfig::new(tls::client_crypto(&params.roots)?);
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(IdleTimeout::try_from(params.idle_timeout)?));
    transport.keep_alive_interval(Some(Duration::from_secs(1)));
    client_config.transport_config(Arc::new(transport));

    let socket = std::net::UdpSocket::bind(params.bind)
        .with_context(|| format!("binding {}", params.bind))?;
    let mut endpoint =
        Endpoint::new(EndpointConfig::default(), None, socket, Arc::new(TokioRuntime))?;
    endpoint.set_default_client_config(client_config);

    let local_before = endpoint.local_addr()?;
    let conn = endpoint
        .connect(params.server, &params.server_name)?
        .await
        .context("handshake")?;

    info!(
        local = %local_before,
        server = %params.server,
        "TLS 1.3 session up"
    );

    let (mut tx, rx) = conn.open_bi().await?;
    let acks = Arc::new(AtomicU64::new(0));
    let reader = tokio::spawn(drain_acks(rx, acks.clone()));

    let payload = payload_pattern(params.payload);
    let started = Instant::now();
    let mut deadline = started;
    let mut local_after = local_before;
    let mut rtt_before = Duration::ZERO;
    let mut migrated_at = None;

    for seq in 0..params.frames {
        if params.migrate_after == Some(seq) {
            rtt_before = conn.stats().path.rtt;
            local_after = rebind(&endpoint, local_before, params.rebind)?;
            migrated_at = Some(seq);
            info!(
                from = %local_before,
                to = %local_after,
                seq,
                "local socket swapped mid-stream"
            );
        }

        write_frame(
            &mut tx,
            &Frame::Data {
                seq,
                payload: payload.clone(),
            },
        )
        .await
        .with_context(|| format!("writing frame {seq}"))?;

        deadline += params.gap;
        let now = Instant::now();
        if deadline > now {
            tokio::time::sleep(deadline - now).await;
        } else if seq % 256 == 0 {
            tokio::task::yield_now().await;
        }
    }

    write_frame(
        &mut tx,
        &Frame::Fin {
            seq: params.frames,
        },
    )
    .await?;
    tx.finish()?;
    tx.stopped().await.ok();

    let rtt_after = conn.stats().path.rtt;
    let elapsed = started.elapsed();

    match tokio::time::timeout(Duration::from_secs(5), reader).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(e))) => warn!(error = %e, "ack stream ended with error"),
        Ok(Err(e)) => warn!(error = %e, "ack reader panicked"),
        Err(_) => warn!("ack reader did not finish in time"),
    }

    conn.close(0u32.into(), b"done");
    endpoint.wait_idle().await;

    Ok(Report {
        sent: params.frames,
        bytes: params.frames * params.payload as u64,
        acks: acks.load(Ordering::Relaxed),
        local_before,
        local_after,
        migrated_at,
        rtt_before,
        rtt_after,
        elapsed,
    })
}

fn rebind(
    endpoint: &Endpoint,
    previous: SocketAddr,
    target: Option<SocketAddr>,
) -> Result<SocketAddr> {
    let target = target.unwrap_or_else(|| SocketAddr::new(previous.ip(), 0));
    let socket = match std::net::UdpSocket::bind(target) {
        Ok(s) => s,
        Err(e) if target.ip() != previous.ip() => {
            warn!(%target, error = %e, "falling back to a new port on the current IP");
            std::net::UdpSocket::bind(SocketAddr::new(previous.ip(), 0))?
        }
        Err(e) => return Err(e).context(format!("binding {target}")),
    };

    endpoint.rebind(socket).context("rebinding endpoint")?;
    let now = endpoint.local_addr()?;
    anyhow::ensure!(now != previous, "rebind produced the same 4-tuple");
    Ok(now)
}

async fn drain_acks(mut rx: RecvStream, acks: Arc<AtomicU64>) -> Result<()> {
    while let Some(frame) = read_frame(&mut rx).await? {
        if matches!(frame, Frame::Ack { .. }) {
            acks.fetch_add(1, Ordering::Relaxed);
        }
    }
    Ok(())
}

pub fn loopback_alias(last_octet: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::from([127, 0, 0, last_octet]), port)
}
