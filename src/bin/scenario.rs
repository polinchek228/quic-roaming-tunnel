use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::Result;
use clap::Parser;
use quic_roaming_tunnel::client::{self, ClientParams};
use quic_roaming_tunnel::server::{Server, ServerParams};

#[derive(Parser)]
#[command(name = "qrt-scenario", about = "Roaming validation scenario")]
struct Args {
    #[arg(long, default_value_t = 20_000)]
    frames: u64,

    #[arg(long, default_value_t = 1200)]
    payload: usize,

    #[arg(long, default_value_t = 10_000)]
    migrate_after: u64,

    #[arg(long, default_value_t = 100)]
    gap_us: u64,

    #[arg(
        long,
        help = "Try to move onto 127.0.0.<octet> instead of only changing the port"
    )]
    alias_octet: Option<u8>,
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("scenario failed: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<bool> {
    quic_roaming_tunnel::init_tracing("info");

    let server = Server::bind(&ServerParams {
        bind: "127.0.0.1:0".parse()?,
        instance: "scenario".into(),
        idle_timeout: Duration::from_secs(30),
        cid_lifetime: None,
        ack_every: 64,
    })?;

    let addr = server.local_addr;
    let cert = server.cert.clone();
    let metrics = server.metrics.clone();
    let accept = server.spawn();

    let args = Args::parse();
    let report = client::run(ClientParams {
        server: addr,
        server_name: "localhost".into(),
        roots: vec![cert],
        bind: "127.0.0.1:0".parse()?,
        rebind: args.alias_octet.map(|o| client::loopback_alias(o, 0)),
        frames: args.frames,
        payload: args.payload,
        migrate_after: Some(args.migrate_after),
        gap: Duration::from_micros(args.gap_us),
        idle_timeout: Duration::from_secs(30),
    })
    .await?;

    accept.abort();

    let received = metrics.frames.load(Ordering::Relaxed);
    let gaps = metrics.seq_gaps.load(Ordering::Relaxed);
    let resets = metrics.resets.load(Ordering::Relaxed);
    let errors = metrics.stream_errors.load(Ordering::Relaxed);
    let migrations = metrics.migrations.load(Ordering::Relaxed);

    println!();
    println!("server   {addr}");
    println!("client   {} -> {}", report.local_before, report.local_after);
    println!("sent     {} frames", report.sent);
    println!("received {received} frames");
    println!("acks     {}", report.acks);
    println!(
        "rtt      {:.2} ms -> {:.2} ms",
        report.rtt_before.as_secs_f64() * 1e3,
        report.rtt_after.as_secs_f64() * 1e3
    );
    println!("elapsed  {:.2} s", report.elapsed.as_secs_f64());
    println!();

    for change in metrics.path_changes() {
        println!(
            "path     {} -> {} after {} frames",
            change.from, change.to, change.frames_seen
        );
    }
    println!();

    let checks = [
        ("client changed its 4-tuple", report.migrated()),
        ("server validated the new path", migrations >= 1),
        ("all frames arrived", received == report.sent),
        ("no sequence gaps", gaps == 0),
        ("no connection reset", resets == 0),
        ("no stream errors", errors == 0),
        ("acks flowed back", report.acks > 0),
    ];

    let mut ok = true;
    for (name, passed) in checks {
        println!("[{}] {name}", if passed { "pass" } else { "FAIL" });
        ok &= passed;
    }

    Ok(ok)
}
