pub mod fec_set;
pub mod recovery;
pub mod reed_solomon;
pub mod slot_assembler;

use crate::entry::ParsedTx;
use crate::shred::ParsedShred;
use fec_set::{FecSet, RecoveredShred};
use recovery::RecoveryJob;
use slot_assembler::SlotAssembler;
use std::collections::{HashMap, HashSet};
use std::sync::mpsc::Sender;

pub struct FecTracker {
    sets: HashMap<(u64, u32), FecSet>,
    completed: HashSet<(u64, u32)>,
    slots: HashMap<u64, SlotAssembler>,
    completed_slots: HashSet<u64>,
    max_slot: u64,
    eviction_threshold: u64,
    /// When set, recoveries are handed to a worker instead of run inline.
    recovery_offload: Option<Sender<RecoveryJob>>,
}

impl FecTracker {
    pub fn new(eviction_threshold: u64) -> Self {
        Self {
            sets: HashMap::new(),
            completed: HashSet::new(),
            slots: HashMap::new(),
            completed_slots: HashSet::new(),
            max_slot: 0,
            eviction_threshold,
            recovery_offload: None,
        }
    }

    /// Send FEC sets needing recovery to `jobs`; results come back via `apply_recovered`.
    pub fn offload_recovery(&mut self, jobs: Sender<RecoveryJob>) {
        self.recovery_offload = Some(jobs);
    }

    /// Ingest one shred, appending completed transactions to `out`.
    /// Returns true if the slot is complete.
    pub fn ingest(&mut self, shred: ParsedShred, out: &mut Vec<ParsedTx>) -> bool {
        let slot = shred.slot();
        let fec_idx = shred.fec_set_index();
        let key = (slot, fec_idx);

        if slot > self.max_slot {
            self.max_slot = slot;
            self.evict_stale();
        }

        if self.completed_slots.contains(&slot) {
            return false;
        }

        let variant = shred.common().variant;

        let set_complete = match shred {
            ParsedShred::Data { .. } => {
                self.slots
                    .entry(slot)
                    .or_insert_with(|| SlotAssembler::new(slot))
                    .insert(shred.index(), shred.flags(), shred.payload(), out);

                let ParsedShred::Data { common, raw, .. } = shred else {
                    unreachable!()
                };
                !self.completed.contains(&key)
                    && self
                        .sets
                        .entry(key)
                        .or_insert_with(|| FecSet::new(slot, fec_idx))
                        .insert_data(variant, common.index, raw)
            }
            ParsedShred::Coding { coding, raw, .. } => {
                !self.completed.contains(&key)
                    && self
                        .sets
                        .entry(key)
                        .or_insert_with(|| FecSet::new(slot, fec_idx))
                        .insert_coding(variant, &coding, raw)
            }
        };

        if set_complete {
            self.backfill_completed_set(key, out);
        }
        self.finish_slot_if_complete(slot)
    }

    /// Like `ingest`, for shreds rebuilt by the recovery worker.
    pub fn apply_recovered(
        &mut self,
        slot: u64,
        shreds: Vec<RecoveredShred>,
        out: &mut Vec<ParsedTx>,
    ) -> bool {
        if self.completed_slots.contains(&slot) || slot + self.eviction_threshold < self.max_slot {
            return false;
        }
        let asm = self
            .slots
            .entry(slot)
            .or_insert_with(|| SlotAssembler::new(slot));
        for s in shreds {
            asm.insert(s.index, s.flags, &s.payload, out);
        }
        self.finish_slot_if_complete(slot)
    }

    fn finish_slot_if_complete(&mut self, slot: u64) -> bool {
        let slot_complete = self.slots.get(&slot).is_some_and(|asm| asm.is_complete());
        if slot_complete {
            let asm = self.slots.remove(&slot).unwrap();
            self.completed_slots.insert(slot);
            self.sets.retain(|&(s, _), _| s != slot);
            tracing::debug!(slot, batches = asm.batches_emitted(), "Slot complete");
        }
        slot_complete
    }

    fn backfill_completed_set(&mut self, key: (u64, u32), out: &mut Vec<ParsedTx>) {
        self.completed.insert(key);
        let Some(mut set) = self.sets.remove(&key) else {
            return;
        };
        if set.has_all_data() {
            return;
        }
        if let Some(jobs) = &self.recovery_offload {
            let _ = jobs.send(RecoveryJob { slot: key.0, set });
            return;
        }
        match set.reassemble() {
            Ok(shreds) => {
                self.apply_recovered(key.0, shreds, out);
            }
            Err(e) => {
                tracing::warn!(slot = key.0, fec_idx = key.1, error = %e, "FEC reassembly failed");
            }
        }
    }

    fn evict_stale(&mut self) {
        if self.max_slot < self.eviction_threshold {
            return;
        }
        let cutoff = self.max_slot - self.eviction_threshold;
        self.sets.retain(|&(slot, _), _| slot >= cutoff);
        self.completed.retain(|&(slot, _)| slot >= cutoff);
        self.slots.retain(|&slot, _| slot >= cutoff);
        self.completed_slots.retain(|&slot| slot >= cutoff);
    }

    pub fn active_sets(&self) -> usize {
        self.sets.len()
    }

    pub fn active_slots(&self) -> usize {
        self.slots.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shred::common_header::{CommonHeader, ShredVariant};
    use crate::shred::data_header::{
        DataHeader, DATA_PAYLOAD_OFFSET, FLAG_DATA_COMPLETE_SHRED, FLAG_LAST_SHRED_IN_SLOT,
    };

    /// A batch with one entry holding one minimal legacy tx signed `[tag; 64]`.
    fn batch(tag: u8) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&1u64.to_le_bytes()); // entry count
        b.extend_from_slice(&0u64.to_le_bytes()); // num_hashes
        b.extend_from_slice(&[0; 32]); // hash
        b.extend_from_slice(&1u64.to_le_bytes()); // tx count
        b.push(1); // signatures
        b.extend_from_slice(&[tag; 64]);
        b.extend_from_slice(&[1, 0, 0]); // message header
        b.push(1); // account keys
        b.extend_from_slice(&[tag; 32]);
        b.extend_from_slice(&[0; 32]); // recent blockhash
        b.push(0); // instructions
        b
    }

    fn data_shred(
        slot: u64,
        index: u32,
        fec_set_index: u32,
        flags: u8,
        payload: &[u8],
    ) -> ParsedShred {
        let mut raw = vec![0u8; DATA_PAYLOAD_OFFSET];
        raw.extend_from_slice(payload);
        ParsedShred::Data {
            common: CommonHeader {
                signature: [0; 64],
                variant: ShredVariant::MerkleData {
                    proof_size: 0,
                    chained: false,
                    resigned: false,
                },
                slot,
                index,
                version: 0,
                fec_set_index,
            },
            data: DataHeader {
                parent_offset: 0,
                flags,
                size: raw.len() as u16,
            },
            raw,
        }
    }

    #[test]
    fn tx_emits_before_batch_and_fec_set_complete() {
        let mut tracker = FecTracker::new(100);
        let mut out = Vec::new();

        assert!(!tracker.ingest(data_shred(5, 0, 0, 0, &batch(0xa)), &mut out));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].signature, [0xa; 64]);

        assert!(!tracker.ingest(data_shred(5, 1, 0, FLAG_DATA_COMPLETE_SHRED, &[]), &mut out));
        assert_eq!(out.len(), 1);
        assert_eq!(tracker.active_sets(), 1);
    }

    #[test]
    fn last_shred_completes_slot() {
        let mut tracker = FecTracker::new(100);
        let mut out = Vec::new();

        tracker.ingest(
            data_shred(5, 0, 0, FLAG_DATA_COMPLETE_SHRED, &batch(0xa)),
            &mut out,
        );
        assert!(tracker.ingest(
            data_shred(5, 1, 0, FLAG_LAST_SHRED_IN_SLOT, &batch(0xb)),
            &mut out
        ));
        assert_eq!(out.len(), 2);
        assert_eq!(tracker.active_slots(), 0);
        assert_eq!(tracker.active_sets(), 0);

        assert!(!tracker.ingest(
            data_shred(5, 1, 0, FLAG_LAST_SHRED_IN_SLOT, &batch(0xb)),
            &mut out
        ));
        assert_eq!(out.len(), 2);
    }
}
