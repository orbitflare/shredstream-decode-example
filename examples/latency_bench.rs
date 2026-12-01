//! Logs a timestamped line per decoded instruction, to compare two builds
//! fed the same UDP stream.
//!
//! Usage: cargo run --release --example latency_bench -- 0.0.0.0:9002 > candidate.tsv

use shredstream_decoder_example::ShredPipeline;
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "warn".to_string()))
        .with_writer(std::io::stderr)
        .init();

    let bind = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "0.0.0.0:9001".to_string());

    let mut pipeline = ShredPipeline::new(bind).on_instruction(Box::new(|inst| {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let stdout = std::io::stdout();
        let mut lock = stdout.lock();
        let _ = writeln!(lock, "{ns}\t{}\t{}", inst.signature, inst.slot);
    }));

    pipeline.run().await
}
