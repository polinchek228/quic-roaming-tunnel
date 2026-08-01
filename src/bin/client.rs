use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Result;
use clap::Parser;
use quic_roaming_tunnel::client::{self, ClientParams};
use rustls::pki_types::CertificateDer;

#[derive(Parser)]
#[command(name = "qrt-client", about = "QUIC roaming tunnel client")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:4433")]
    server: SocketAddr,

    #[arg(long, default_value = "localhost")]
    server_name: String,

    #[arg(long, default_value = "server.der")]
    cert: PathBuf,

    #[arg(long, default_value = "127.0.0.1:0")]
    bind: SocketAddr,

    #[arg(
        long,
        help = "Local address to move to mid-stream; defaults to a new ephemeral port on the current IP"
    )]
    rebind: Option<SocketAddr>,

    #[arg(long, default_value_t = 20_000)]
    frames: u64,

    #[arg(long, default_value_t = 1200)]
    payload: usize,

    #[arg(long, default_value_t = 10_000)]
    migrate_after: u64,

    #[arg(long, default_value_t = 100)]
    gap_us: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    quic_roaming_tunnel::init_tracing("info");

    let cert = CertificateDer::from(std::fs::read(&args.cert)?);

    let report = client::run(ClientParams {
        server: args.server,
        server_name: args.server_name,
        roots: vec![cert],
        bind: args.bind,
        rebind: args.rebind,
        frames: args.frames,
        payload: args.payload,
        migrate_after: Some(args.migrate_after),
        gap: Duration::from_micros(args.gap_us),
        idle_timeout: Duration::from_secs(30),
    })
    .await?;

    println!("sent      {} frames / {} bytes", report.sent, report.bytes);
    println!("acks      {}", report.acks);
    println!("path      {} -> {}", report.local_before, report.local_after);
    println!(
        "migrated  at seq {:?} (rtt {:.2} ms -> {:.2} ms)",
        report.migrated_at,
        report.rtt_before.as_secs_f64() * 1e3,
        report.rtt_after.as_secs_f64() * 1e3
    );
    println!("elapsed   {:.2} s", report.elapsed.as_secs_f64());
    Ok(())
}
