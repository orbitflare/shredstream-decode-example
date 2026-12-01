pub mod udp_listener;

use crate::decoder::DecoderRegistry;
use crate::entry::ParsedTx;
use crate::fec::recovery::spawn_recovery_worker;
use crate::fec::FecTracker;
use crate::shred::{parse_shred, ParsedShred};
use crate::types::{DecodedInstruction, Dex, InstructionKind, ShredInfo};
use std::time::{Duration, Instant};
use udp_listener::{UdpShredListener, MAX_SHRED_SIZE};

/// How long the receive loop busy-polls after a packet before parking.
/// Waking a parked thread costs more than decoding a burst.
const DEFAULT_RECV_SPIN: Duration = Duration::from_millis(100);

/// Longest park, so recovered shreds never wait for the next packet.
const PARK_TIMEOUT: Duration = Duration::from_millis(1);

pub type ShredCallback = Box<dyn Fn(&ParsedShred) + Send + Sync>;
pub type InstructionCallback = Box<dyn Fn(&DecodedInstruction) + Send + Sync>;
pub type TransactionCallback = Box<dyn Fn(u64, &ParsedTx) + Send + Sync>;

type InstructionSink<'a> = &'a mut dyn FnMut(&ShredPipeline, DecodedInstruction);

pub struct ShredPipeline {
    bind_addr: String,
    decoder_registry: DecoderRegistry,
    fec_tracker: FecTracker,
    recv_spin: Duration,
    dex_filter: Option<Vec<Dex>>,
    kind_filter: Option<Vec<InstructionKind>>,
    on_shred: Option<ShredCallback>,
    on_instruction: Option<InstructionCallback>,
    on_transaction: Option<TransactionCallback>,
}

impl ShredPipeline {
    pub fn new(bind_addr: String) -> Self {
        Self {
            bind_addr,
            decoder_registry: DecoderRegistry::new(),
            fec_tracker: FecTracker::new(100),
            recv_spin: DEFAULT_RECV_SPIN,
            dex_filter: None,
            kind_filter: None,
            on_shred: None,
            on_instruction: None,
            on_transaction: None,
        }
    }

    pub fn with_dex_filter(mut self, dexes: Vec<Dex>) -> Self {
        self.dex_filter = Some(dexes);
        self
    }

    pub fn with_kind_filter(mut self, kinds: Vec<InstructionKind>) -> Self {
        self.kind_filter = Some(kinds);
        self
    }

    /// Busy-poll window after each packet. Zero parks at once: idle CPU, more latency.
    pub fn with_recv_spin(mut self, spin: Duration) -> Self {
        self.recv_spin = spin;
        self
    }

    pub fn on_shred(mut self, cb: ShredCallback) -> Self {
        self.on_shred = Some(cb);
        self
    }

    pub fn on_instruction(mut self, cb: InstructionCallback) -> Self {
        self.on_instruction = Some(cb);
        self
    }

    /// Called once per decoded transaction (any version, any program).
    pub fn on_transaction(mut self, cb: TransactionCallback) -> Self {
        self.on_transaction = Some(cb);
        self
    }

    /// Run one raw packet through the pipeline. `txs` is reused scratch space.
    fn process_packet(
        &mut self,
        raw: &[u8],
        txs: &mut Vec<ParsedTx>,
        emit: Option<InstructionSink>,
    ) {
        let Some(parsed) = parse_shred(raw) else {
            tracing::debug!(len = raw.len(), "Failed to parse shred");
            return;
        };

        tracing::debug!(
            slot = parsed.slot(), index = parsed.index(),
            is_data = parsed.is_data(), fec_set = parsed.fec_set_index(),
            variant = ?parsed.common().variant,
            "Parsed shred"
        );

        if let Some(cb) = &self.on_shred {
            cb(&parsed);
        }

        let slot = parsed.slot();
        txs.clear();
        self.fec_tracker.ingest(parsed, txs);
        self.dispatch(slot, txs, emit);
    }

    /// Fire the transaction callbacks, then decode instructions into `emit`.
    fn dispatch(&self, slot: u64, txs: &[ParsedTx], emit: Option<InstructionSink>) {
        if let Some(cb) = &self.on_transaction {
            for tx in txs.iter() {
                cb(slot, tx);
            }
        }

        let Some(emit) = emit else { return };
        for tx in txs.iter() {
            if tx.num_signatures == 0 {
                continue;
            }
            for inst in self.decoder_registry.decode_transaction(
                &tx.account_keys,
                &tx.instructions,
                &tx.signature,
                slot,
            ) {
                emit(self, inst);
            }
        }
    }

    fn matches_filters(&self, inst: &DecodedInstruction) -> bool {
        if let Some(ref f) = self.dex_filter {
            if !f.contains(&inst.dex) {
                return false;
            }
        }
        if let Some(ref f) = self.kind_filter {
            if !f.contains(&inst.kind) {
                return false;
            }
        }
        true
    }

    /// Receive and decode until the socket fails. The loop blocks, so on a
    /// multi-threaded runtime it runs via `block_in_place`.
    pub async fn run(&mut self) -> anyhow::Result<()> {
        use tokio::runtime::{Handle, RuntimeFlavor};
        if Handle::current().runtime_flavor() == RuntimeFlavor::MultiThread {
            tokio::task::block_in_place(|| self.run_blocking())
        } else {
            self.run_blocking()
        }
    }

    /// Receive and decode on this thread, with no queue between socket and
    /// decoder. Only FEC recovery runs on a worker.
    pub fn run_blocking(&mut self) -> anyhow::Result<()> {
        let listener = UdpShredListener::bind(&self.bind_addr)?;
        tracing::info!(bind = %self.bind_addr, "ShredPipeline started");

        let (recovery_jobs, recovered) = spawn_recovery_worker(self.recv_spin);
        self.fec_tracker.offload_recovery(recovery_jobs);

        let mut buf = [0u8; MAX_SHRED_SIZE];
        let mut txs = Vec::new();
        let mut shred_count: u64 = 0;
        let mut instruction_count: u64 = 0;
        // Instruction decoding is skipped when nothing consumes its output.
        let decode = self.on_instruction.is_some();

        let mut idle_since: Option<Instant> = None;

        loop {
            let mut emit = |this: &Self, inst: DecodedInstruction| {
                if !this.matches_filters(&inst) {
                    return;
                }
                instruction_count += 1;
                if let Some(cb) = &this.on_instruction {
                    cb(&inst);
                }
            };

            while let Ok(rec) = recovered.try_recv() {
                txs.clear();
                self.fec_tracker
                    .apply_recovered(rec.slot, rec.shreds, &mut txs);
                self.dispatch(rec.slot, &txs, decode.then_some(&mut emit));
            }

            let len = match listener.try_recv(&mut buf) {
                Ok(Some(len)) => len,
                Ok(None) => {
                    let since = *idle_since.get_or_insert_with(Instant::now);
                    if since.elapsed() < self.recv_spin {
                        std::hint::spin_loop();
                    } else if let Err(e) = listener.wait_readable(PARK_TIMEOUT) {
                        tracing::error!(error = %e, "UDP poll failed");
                        anyhow::bail!("UDP listener stopped");
                    }
                    continue;
                }
                Err(e) => {
                    tracing::error!(error = %e, "UDP recv failed");
                    anyhow::bail!("UDP listener stopped");
                }
            };
            idle_since = None;
            shred_count += 1;

            self.process_packet(&buf[..len], &mut txs, decode.then_some(&mut emit));

            if shred_count.is_multiple_of(10_000) {
                tracing::info!(
                    shreds = shred_count,
                    instructions = instruction_count,
                    active_fec_sets = self.fec_tracker.active_sets(),
                    active_slots = self.fec_tracker.active_slots(),
                    "Pipeline stats"
                );
            }
        }
    }

    pub fn process_raw(&mut self, raw: &[u8]) -> Vec<DecodedInstruction> {
        let mut results = Vec::new();
        self.process_packet(
            raw,
            &mut Vec::new(),
            Some(&mut |_, inst| results.push(inst)),
        );
        results
    }

    /// `process_raw` without instruction decoding.
    pub fn process_raw_transactions(&mut self, raw: &[u8]) {
        self.process_packet(raw, &mut Vec::new(), None);
    }

    pub fn parse_shred_info(raw: &[u8]) -> Option<ShredInfo> {
        parse_shred(raw).map(|s| s.info())
    }
}
