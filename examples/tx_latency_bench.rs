//! Logs `<unix_ns>\t<first signature>\t<slot>` for every decoded transaction,
//! to compare decoders fed the same UDP stream.
//!
//! Usage: cargo run --release --example tx_latency_bench -- 0.0.0.0:9001 > ours.tsv

use shredstream_decoder_example::ShredPipeline;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// (unix ns, first signature, slot)
type Record = (u128, [u8; 64], u64);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "warn".to_string()))
        .with_writer(std::io::stderr)
        .init();

    let bind = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "0.0.0.0:9001".to_string());

    // The hot path only appends to a buffer; a writer thread drains it.
    let buffer: Arc<Mutex<Vec<Record>>> = Arc::new(Mutex::new(Vec::with_capacity(1 << 16)));
    let drain = buffer.clone();
    std::thread::spawn(move || {
        let mut out = std::io::BufWriter::new(std::io::stdout().lock());
        let mut batch = Vec::with_capacity(1 << 16);
        loop {
            std::thread::sleep(Duration::from_millis(5));
            std::mem::swap(&mut batch, &mut *drain.lock().unwrap());
            for (ns, sig, slot) in batch.drain(..) {
                let sig = bs58::encode(&sig).into_string();
                let _ = writeln!(out, "{ns}\t{sig}\t{slot}");
            }
            let _ = out.flush();
        }
    });

    let mut pipeline =
        ShredPipeline::new(bind.clone()).on_transaction(Box::new(move |slot, tx| {
            let ns = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            buffer.lock().unwrap().push((ns, tx.signature, slot));
        }));

    eprintln!("ours: listening on {bind}");
    pipeline.run().await
}
