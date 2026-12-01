use crate::entry::{EntryStream, ParsedTx};
use crate::shred::data_header::{is_data_complete, is_last_in_slot};
use std::collections::BTreeMap;

/// Max entry count accepted for a batch found after a missing boundary.
const MAX_ORPHAN_ENTRIES: u64 = 10_000;

/// Decodes one entry batch as its shreds arrive; `next` is the shred it needs.
#[derive(Debug)]
struct BatchStream {
    next: u32,
    parser: EntryStream,
}

/// Turns a slot's data shreds into transactions, each yielded as soon as the
/// shred holding its last byte arrives. A missing shred only holds back its
/// own batch: `DATA_COMPLETE_SHRED` marks where the next one starts.
#[derive(Debug)]
pub struct SlotAssembler {
    pub slot: u64,
    /// Shreds received ahead of the stream that will consume them.
    pending: BTreeMap<u32, (u8, Vec<u8>)>,
    /// One bit per shred index already fed to a stream.
    consumed: Vec<u64>,
    consumed_count: u32,
    streams: Vec<BatchStream>,
    last_index: Option<u32>,
    batches_emitted: usize,
}

impl SlotAssembler {
    pub fn new(slot: u64) -> Self {
        Self {
            slot,
            pending: BTreeMap::new(),
            consumed: Vec::new(),
            consumed_count: 0,
            streams: vec![BatchStream {
                next: 0,
                parser: EntryStream::new(),
            }],
            last_index: None,
            batches_emitted: 0,
        }
    }

    /// Insert a data shred, appending the transactions it completes to `out`.
    pub fn insert(&mut self, index: u32, flags: u8, payload: &[u8], out: &mut Vec<ParsedTx>) {
        if self.is_consumed(index) || self.pending.contains_key(&index) {
            return;
        }
        if is_last_in_slot(flags) {
            self.last_index = Some(index);
        }

        if let Some(i) = self.streams.iter().position(|s| s.next == index) {
            let batch_ended = self.feed(i, flags, payload, out);
            self.advance(i, batch_ended, out);
        } else {
            self.pending.insert(index, (flags, payload.to_vec()));
            if is_data_complete(flags) && !is_last_in_slot(flags) {
                self.start_stream(index + 1, out);
            }
            self.try_orphan_batch(index, out);
        }
    }

    /// The run around `index` follows a missing shred. If that shred ended a
    /// batch, the run is a whole batch: decode it, accepting only an exact parse.
    fn try_orphan_batch(&mut self, index: u32, out: &mut Vec<ParsedTx>) {
        let mut start = index;
        while start > 0 && self.pending.contains_key(&(start - 1)) {
            start -= 1;
        }
        let mut end = start;
        loop {
            match self.pending.get(&end) {
                Some((flags, _)) if is_data_complete(*flags) => break,
                Some(_) => end += 1,
                None => return,
            }
        }

        // Cheap rejection before parsing: a batch starts with its entry count.
        let first = &self.pending[&start].1;
        let plausible = first.get(..8).is_some_and(|b| {
            (1..=MAX_ORPHAN_ENTRIES).contains(&u64::from_le_bytes(b.try_into().unwrap()))
        });
        if !plausible {
            return;
        }

        let mut parser = EntryStream::new();
        let mut txs = Vec::new();
        for i in start..=end {
            parser.push(&self.pending[&i].1, &mut txs);
        }
        if !parser.is_complete() {
            return;
        }

        out.append(&mut txs);
        for i in start..=end {
            self.pending.remove(&i);
            self.mark_consumed(i);
        }
        self.batches_emitted += 1;
    }

    fn start_stream(&mut self, at: u32, out: &mut Vec<ParsedTx>) {
        if self.is_consumed(at) || self.streams.iter().any(|s| s.next == at) {
            return;
        }
        self.streams.push(BatchStream {
            next: at,
            parser: EntryStream::new(),
        });
        self.advance(self.streams.len() - 1, false, out);
    }

    /// Feed one shred to stream `i`. Returns true if it ended a batch.
    fn feed(&mut self, i: usize, flags: u8, payload: &[u8], out: &mut Vec<ParsedTx>) -> bool {
        let stream = &mut self.streams[i];
        stream.parser.push(payload, out);
        let index = stream.next;
        stream.next += 1;

        self.mark_consumed(index);

        let batch_ended = is_data_complete(flags);
        if batch_ended {
            self.streams[i].parser.reset();
            self.batches_emitted += 1;
        }
        batch_ended
    }

    /// Feed stream `i` from `pending` until a gap. A finished stream moves on to
    /// the next batch unless another stream already has it.
    fn advance(&mut self, i: usize, mut batch_ended: bool, out: &mut Vec<ParsedTx>) {
        loop {
            let next = self.streams[i].next;
            if batch_ended
                && (self.is_consumed(next)
                    || self
                        .streams
                        .iter()
                        .enumerate()
                        .any(|(j, s)| j != i && s.next == next))
            {
                self.streams.swap_remove(i);
                return;
            }
            let Some((flags, payload)) = self.pending.remove(&next) else {
                return;
            };
            batch_ended = self.feed(i, flags, &payload, out);
        }
    }

    fn mark_consumed(&mut self, index: u32) {
        let word = (index / 64) as usize;
        if word >= self.consumed.len() {
            self.consumed.resize(word + 1, 0);
        }
        self.consumed[word] |= 1 << (index % 64);
        self.consumed_count += 1;
    }

    fn is_consumed(&self, index: u32) -> bool {
        self.consumed
            .get((index / 64) as usize)
            .is_some_and(|w| w & (1 << (index % 64)) != 0)
    }

    pub fn is_complete(&self) -> bool {
        matches!(self.last_index, Some(last) if self.consumed_count == last + 1)
    }

    pub fn batches_emitted(&self) -> usize {
        self.batches_emitted
    }

    pub fn pending_shreds(&self) -> usize {
        self.pending.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shred::data_header::{FLAG_DATA_COMPLETE_SHRED, FLAG_LAST_SHRED_IN_SLOT};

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

    fn tags(txs: &[ParsedTx]) -> Vec<u8> {
        txs.iter().map(|t| t.signature[0]).collect()
    }

    #[test]
    fn tx_yielded_before_batch_completes() {
        let mut asm = SlotAssembler::new(1);
        let mut out = Vec::new();
        let mut bytes = batch(0xa);
        let tx_end = bytes.len();
        bytes.extend_from_slice(&[0; 8]); // padding carried by the batch tail

        asm.insert(0, 0, &bytes[..tx_end], &mut out);
        assert_eq!(tags(&out), vec![0xa]);
        assert_eq!(asm.batches_emitted(), 0);

        asm.insert(1, FLAG_DATA_COMPLETE_SHRED, &bytes[tx_end..], &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(asm.batches_emitted(), 1);
    }

    #[test]
    fn batch_spanning_out_of_order_shreds() {
        let mut asm = SlotAssembler::new(1);
        let mut out = Vec::new();
        let bytes = batch(0xa);
        let (head, tail) = bytes.split_at(60);

        asm.insert(1, FLAG_DATA_COMPLETE_SHRED, tail, &mut out);
        assert!(out.is_empty());

        asm.insert(0, 0, head, &mut out);
        assert_eq!(tags(&out), vec![0xa]);
        assert!(!asm.is_complete());
        assert_eq!(asm.pending_shreds(), 0);
    }

    #[test]
    fn multiple_batches_and_slot_completion() {
        let mut asm = SlotAssembler::new(1);
        let mut out = Vec::new();
        let second = batch(0xb);
        let (head, tail) = second.split_at(60);

        asm.insert(0, FLAG_DATA_COMPLETE_SHRED, &batch(0xa), &mut out);
        asm.insert(1, 0, head, &mut out);
        asm.insert(2, FLAG_LAST_SHRED_IN_SLOT, tail, &mut out);
        assert_eq!(tags(&out), vec![0xa, 0xb]);
        assert!(asm.is_complete());
        assert_eq!(asm.batches_emitted(), 2);
    }

    #[test]
    fn tick_reference_bits_are_not_boundaries() {
        let mut asm = SlotAssembler::new(1);
        let mut out = Vec::new();
        let bytes = batch(0xa);
        let (head, tail) = bytes.split_at(60);

        asm.insert(0, 0x02, head, &mut out);
        assert!(out.is_empty());
        assert_eq!(asm.batches_emitted(), 0);

        asm.insert(1, 0x02 | FLAG_LAST_SHRED_IN_SLOT, tail, &mut out);
        assert_eq!(tags(&out), vec![0xa]);
        assert!(asm.is_complete());
    }

    #[test]
    fn duplicate_and_stale_inserts_ignored() {
        let mut asm = SlotAssembler::new(1);
        let mut out = Vec::new();
        asm.insert(0, FLAG_DATA_COMPLETE_SHRED, &batch(0xa), &mut out);
        asm.insert(0, FLAG_DATA_COMPLETE_SHRED, &batch(0xff), &mut out);
        assert_eq!(tags(&out), vec![0xa]);

        asm.insert(2, 0, &batch(0xc), &mut out);
        asm.insert(2, 0, &batch(0xff), &mut out);
        assert_eq!(asm.pending_shreds(), 1);
    }

    #[test]
    fn batches_after_a_gap_decode_without_waiting_for_it() {
        let mut asm = SlotAssembler::new(1);
        let mut out = Vec::new();
        let first = batch(0xa);
        let (head, tail) = first.split_at(60);

        // Shred 0 never arrives; shred 1 closes its batch.
        asm.insert(1, FLAG_DATA_COMPLETE_SHRED, tail, &mut out);
        asm.insert(2, FLAG_DATA_COMPLETE_SHRED, &batch(0xb), &mut out);
        asm.insert(3, FLAG_LAST_SHRED_IN_SLOT, &batch(0xc), &mut out);
        assert_eq!(tags(&out), vec![0xb, 0xc]);
        assert!(!asm.is_complete());

        // The gap filled late (e.g. by FEC): only its own batch is yielded.
        asm.insert(0, 0, head, &mut out);
        assert_eq!(tags(&out), vec![0xb, 0xc, 0xa]);
        assert!(asm.is_complete());
        assert_eq!(asm.pending_shreds(), 0);
    }

    #[test]
    fn batch_after_a_lost_boundary_is_decoded() {
        let mut asm = SlotAssembler::new(1);
        let mut out = Vec::new();
        let second = batch(0xb);
        let (head, tail) = second.split_at(60);

        // Shred 0 (a whole batch) is lost for good; batches end in zero padding.
        asm.insert(
            2,
            FLAG_DATA_COMPLETE_SHRED,
            &[tail, &[0; 16]].concat(),
            &mut out,
        );
        assert!(out.is_empty());
        asm.insert(1, 0, head, &mut out);
        assert_eq!(tags(&out), vec![0xb]);
        assert_eq!(asm.pending_shreds(), 0);

        asm.insert(3, FLAG_LAST_SHRED_IN_SLOT, &batch(0xc), &mut out);
        assert_eq!(tags(&out), vec![0xb, 0xc]);

        // The boundary turning up late repeats nothing.
        asm.insert(0, FLAG_DATA_COMPLETE_SHRED, &batch(0xa), &mut out);
        assert_eq!(tags(&out), vec![0xb, 0xc, 0xa]);
        assert!(asm.is_complete());
    }

    #[test]
    fn run_starting_mid_batch_is_not_decoded() {
        let mut asm = SlotAssembler::new(1);
        let mut out = Vec::new();
        let first = batch(0xa);
        let (head, tail) = first.split_at(8);

        // `tail` starts mid-batch: zeros that look like a count but don't parse.
        asm.insert(1, FLAG_DATA_COMPLETE_SHRED, tail, &mut out);
        assert!(out.is_empty());
        assert_eq!(asm.pending_shreds(), 1);

        asm.insert(0, 0, head, &mut out);
        assert_eq!(tags(&out), vec![0xa]);
    }

    #[test]
    fn late_boundary_does_not_repeat_a_decoded_batch() {
        let mut asm = SlotAssembler::new(1);
        let mut out = Vec::new();

        // Shred 0 missing; batch 2 arrives before boundary shred 1.
        asm.insert(2, FLAG_DATA_COMPLETE_SHRED, &batch(0xb), &mut out);
        assert_eq!(tags(&out), vec![0xb]);
        asm.insert(1, FLAG_DATA_COMPLETE_SHRED, &[0; 4], &mut out);
        assert_eq!(tags(&out), vec![0xb]);
    }
}
