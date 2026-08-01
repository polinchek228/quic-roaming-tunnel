use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::Result;
use clap::Parser;
use quic_roaming_tunnel::server::{Server, ServerParams};

#[derive(Parser)]
#[command(name = "qrt-server", about = "QUIC roaming tunnel server")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:4433")]
    listen: SocketAddr,

    #[arg(
        long,
        default_value = "edge-1",
        help = "Instance name; seeds the routing tag embedded in every issued CID"
    )]
    instance: String,

    #[arg(
        long,
        default_value = "server.der",
        help = "Where to write the self-signed leaf certificate for the client to trust"
    )]
    cert_out: PathBuf,

    #[arg(long, default_value_t = 30)]
    idle_timeout_secs: u64,

    #[arg(long, default_value_t = 64)]
    ack_every: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    quic_roaming_tunnel::init_tracing("info");

    let server = Server::bind(&ServerParams {
        bind: args.listen,
        instance: args.instance.clone(),
        idle_timeout: Duration::from_secs(args.idle_timeout_secs),
        cid_lifetime: None,
        ack_every: args.ack_every,
    })?;

    std::fs::write(&args.cert_out, server.cert.as_ref())?;

    let metrics = server.metrics.clone();
    let local = server.local_addr;
    let accept = server.spawn();

    tracing::info!(
        %local,
        instance = %args.instance,
        cert = %args.cert_out.display(),
        "listening"
    );

    tokio::signal::ctrl_c().await?;
    accept.abort();

    println!(
        "sessions={} streams={} frames={} bytes={} migrations={} gaps={} resets={}",
        metrics.accepted.load(Ordering::Relaxed),
        metrics.streams.load(Ordering::Relaxed),
        metrics.frames.load(Ordering::Relaxed),
        metrics.bytes.load(Ordering::Relaxed),
        metrics.migrations.load(Ordering::Relaxed),
        metrics.seq_gaps.load(Ordering::Relaxed),
        metrics.resets.load(Ordering::Relaxed),
    );
    Ok(())
}
