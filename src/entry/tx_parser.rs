//! Transaction parser for entry batches: legacy, V0 (prefix `0x80`) and V1
//! (prefix `0x81`, SIMD-0385) in one pass. Legacy and V0 start with a
//! signature count below 0x80, V1 with its version byte.

use solana_sdk::pubkey::Pubkey;

pub const MESSAGE_VERSION_PREFIX: u8 = 0x80;
pub const V0_PREFIX: u8 = 0x80;
pub const V1_PREFIX: u8 = 0x81;

/// V1 config mask bits (SIMD-0385). The two priority-fee bits go together
/// and carry a u64; the others carry a u32.
const V1_MASK_PRIORITY_FEE: u32 = 0b11;
const V1_MASK_COMPUTE_UNIT_LIMIT: u32 = 0b100;
const V1_MASK_LOADED_ACCOUNTS_DATA_SIZE: u32 = 0b1000;
const V1_MASK_HEAP_SIZE: u32 = 0b1_0000;
const V1_MASK_KNOWN: u32 = V1_MASK_PRIORITY_FEE
    | V1_MASK_COMPUTE_UNIT_LIMIT
    | V1_MASK_LOADED_ACCOUNTS_DATA_SIZE
    | V1_MASK_HEAP_SIZE;

const MAX_ENTRY_COUNT: u64 = 100_000;
const MAX_TX_PER_ENTRY: u64 = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxVersion {
    Legacy,
    V0,
    V1,
}

#[derive(Debug, Clone)]
pub struct ParsedTx {
    /// First signature (all zeros when the transaction carries none).
    pub signature: [u8; 64],
    pub num_signatures: usize,
    pub version: TxVersion,
    /// Static account keys (legacy/V0) or addresses (V1).
    pub account_keys: Vec<Pubkey>,
    /// (program_id_index, account_indices, data) per instruction.
    pub instructions: Vec<(u8, Vec<u8>, Vec<u8>)>,
}

#[derive(Debug, Default)]
pub struct ParsedEntries {
    pub entry_count: usize,
    pub transactions: Vec<ParsedTx>,
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    /// Set when a read ran past the end: the input is incomplete, not malformed.
    truncated: bool,
}

impl<'a> Reader<'a> {
    #[inline]
    fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            truncated: false,
        }
    }

    #[inline]
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let Some(s) = self.buf.get(self.pos..end) else {
            self.truncated = true;
            return None;
        };
        self.pos = end;
        Some(s)
    }

    #[inline]
    fn peek_u8(&mut self) -> Option<u8> {
        let b = self.buf.get(self.pos).copied();
        self.truncated |= b.is_none();
        b
    }

    #[inline]
    fn u8(&mut self) -> Option<u8> {
        let Some(b) = self.buf.get(self.pos).copied() else {
            self.truncated = true;
            return None;
        };
        self.pos += 1;
        Some(b)
    }

    #[inline]
    fn u16_le(&mut self) -> Option<u16> {
        self.take(2).map(|s| u16::from_le_bytes([s[0], s[1]]))
    }

    #[inline]
    fn u32_le(&mut self) -> Option<u32> {
        self.take(4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    #[inline]
    fn u64_le(&mut self) -> Option<u64> {
        self.take(8)
            .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
    }

    /// Solana `short_vec` length: 7 bits per byte, at most 3 bytes, fits a u16.
    #[inline]
    fn short_u16(&mut self) -> Option<usize> {
        let mut val: u32 = 0;
        for i in 0..3 {
            let b = self.u8()?;
            val |= ((b & 0x7f) as u32) << (7 * i);
            if b & 0x80 == 0 {
                if val > u16::MAX as u32 {
                    return None;
                }
                return Some(val as usize);
            }
        }
        None
    }
}

#[inline]
fn keys_from_bytes(raw: &[u8], count: usize) -> Vec<Pubkey> {
    let mut keys = Vec::with_capacity(count);
    keys.extend(
        raw.as_chunks::<32>()
            .0
            .iter()
            .map(|k| Pubkey::new_from_array(*k)),
    );
    keys
}

fn parse_legacy_or_v0(r: &mut Reader<'_>) -> Option<ParsedTx> {
    let num_signatures = r.short_u16()?;
    let sig_bytes = r.take(num_signatures.checked_mul(64)?)?;
    let mut signature = [0u8; 64];
    if num_signatures > 0 {
        signature.copy_from_slice(&sig_bytes[..64]);
    }

    let first = r.u8()?;
    let (version, _num_required) = if first & MESSAGE_VERSION_PREFIX != 0 {
        if first != V0_PREFIX {
            return None;
        }
        (TxVersion::V0, r.u8()?)
    } else {
        (TxVersion::Legacy, first)
    };
    let _readonly_signed = r.u8()?;
    let _readonly_unsigned = r.u8()?;

    let num_keys = r.short_u16()?;
    let key_bytes = r.take(num_keys.checked_mul(32)?)?;
    let account_keys = keys_from_bytes(key_bytes, num_keys);

    let _recent_blockhash = r.take(32)?;

    let num_instructions = r.short_u16()?;
    let mut instructions = Vec::with_capacity(num_instructions);
    for _ in 0..num_instructions {
        let program_id_index = r.u8()?;
        let num_accounts = r.short_u16()?;
        let accounts = r.take(num_accounts)?.to_vec();
        let data_len = r.short_u16()?;
        let data = r.take(data_len)?.to_vec();
        instructions.push((program_id_index, accounts, data));
    }

    if version == TxVersion::V0 {
        let num_lookups = r.short_u16()?;
        for _ in 0..num_lookups {
            let _table_key = r.take(32)?;
            let num_writable = r.short_u16()?;
            r.take(num_writable)?;
            let num_readonly = r.short_u16()?;
            r.take(num_readonly)?;
        }
    }

    Some(ParsedTx {
        signature,
        num_signatures,
        version,
        account_keys,
        instructions,
    })
}

fn parse_v1(r: &mut Reader<'_>) -> Option<ParsedTx> {
    let prefix = r.u8()?;
    if prefix != V1_PREFIX {
        return None;
    }

    let num_required_signatures = r.u8()? as usize;
    let _readonly_signed = r.u8()?;
    let _readonly_unsigned = r.u8()?;

    let mask = r.u32_le()?;
    if mask & !V1_MASK_KNOWN != 0 {
        return None;
    }
    let fee_bits = mask & V1_MASK_PRIORITY_FEE;
    if fee_bits != 0 && fee_bits != V1_MASK_PRIORITY_FEE {
        return None;
    }

    let _lifetime_specifier = r.take(32)?;
    let num_instructions = r.u8()? as usize;
    let num_keys = r.u8()? as usize;

    let key_bytes = r.take(num_keys.checked_mul(32)?)?;
    let account_keys = keys_from_bytes(key_bytes, num_keys);

    let mut config_len = 0usize;
    if fee_bits == V1_MASK_PRIORITY_FEE {
        config_len += 8;
    }
    if mask & V1_MASK_COMPUTE_UNIT_LIMIT != 0 {
        config_len += 4;
    }
    if mask & V1_MASK_LOADED_ACCOUNTS_DATA_SIZE != 0 {
        config_len += 4;
    }
    if mask & V1_MASK_HEAP_SIZE != 0 {
        config_len += 4;
    }
    r.take(config_len)?;

    // Instruction headers come before any instruction payload bytes.
    let mut headers = Vec::with_capacity(num_instructions);
    for _ in 0..num_instructions {
        let program_id_index = r.u8()?;
        let num_accounts = r.u8()? as usize;
        let data_len = r.u16_le()? as usize;
        headers.push((program_id_index, num_accounts, data_len));
    }

    let mut instructions = Vec::with_capacity(num_instructions);
    for (program_id_index, num_accounts, data_len) in headers {
        let accounts = r.take(num_accounts)?.to_vec();
        let data = r.take(data_len)?.to_vec();
        instructions.push((program_id_index, accounts, data));
    }

    // V1 signatures trail the message, fixed-length, no prefix.
    let sig_bytes = r.take(num_required_signatures.checked_mul(64)?)?;
    let mut signature = [0u8; 64];
    if num_required_signatures > 0 {
        signature.copy_from_slice(&sig_bytes[..64]);
    }

    Some(ParsedTx {
        signature,
        num_signatures: num_required_signatures,
        version: TxVersion::V1,
        account_keys,
        instructions,
    })
}

#[inline]
fn parse_transaction(r: &mut Reader<'_>) -> Option<ParsedTx> {
    let first = r.peek_u8()?;
    if first & MESSAGE_VERSION_PREFIX != 0 {
        parse_v1(r)
    } else {
        parse_legacy_or_v0(r)
    }
}

/// Parse one serialized transaction from the front of `data`, returning the
/// transaction and the number of bytes consumed.
pub fn parse_single_transaction(data: &[u8]) -> Option<(ParsedTx, usize)> {
    let mut r = Reader::new(data);
    let tx = parse_transaction(&mut r)?;
    Some((tx, r.pos))
}

/// Parse an entry batch (`Vec<Entry>`, bincode fixint) into its transactions.
/// A malformed transaction stops parsing; earlier ones are kept.
pub fn parse_entries(data: &[u8]) -> ParsedEntries {
    let mut out = ParsedEntries::default();
    let mut r = Reader::new(data);

    let Some(entry_count) = r.u64_le() else {
        return out;
    };
    if entry_count > MAX_ENTRY_COUNT {
        return out;
    }

    'entries: for _ in 0..entry_count {
        let Some(_num_hashes) = r.u64_le() else { break };
        let Some(_hash) = r.take(32) else { break };
        let Some(tx_count) = r.u64_le() else { break };
        if tx_count > MAX_TX_PER_ENTRY {
            break;
        }
        for _ in 0..tx_count {
            match parse_transaction(&mut r) {
                Some(tx) => out.transactions.push(tx),
                None => break 'entries,
            }
        }
        out.entry_count += 1;
    }

    out
}

const ENTRY_HEADER_SIZE: usize = 8 + 32 + 8; // num_hashes, hash, tx count

/// Parses one entry batch as it arrives shred by shred, yielding each
/// transaction once its last byte is in.
#[derive(Debug, Default)]
pub struct EntryStream {
    buf: Vec<u8>,
    pos: usize,
    /// Entries left in the batch; `None` until the entry count is read.
    entries_left: Option<u64>,
    /// Transactions left in the current entry; `None` until its header is read.
    txs_left: Option<u64>,
    /// A malformed batch stops yielding until the next `reset`.
    failed: bool,
}

impl EntryStream {
    pub fn new() -> Self {
        Self::default()
    }

    /// Start a new batch, keeping the buffer allocation.
    pub fn reset(&mut self) {
        self.buf.clear();
        self.pos = 0;
        self.entries_left = None;
        self.txs_left = None;
        self.failed = false;
    }

    /// True once every entry is parsed and only zero padding follows.
    pub fn is_complete(&self) -> bool {
        !self.failed && self.entries_left == Some(0) && self.buf[self.pos..].iter().all(|&b| b == 0)
    }

    pub fn push(&mut self, payload: &[u8], out: &mut Vec<ParsedTx>) {
        if self.failed {
            return;
        }
        self.buf.extend_from_slice(payload);

        loop {
            let entries_left = match self.entries_left {
                Some(n) => n,
                None => {
                    let Some(bytes) = self.buf.get(self.pos..self.pos + 8) else {
                        return;
                    };
                    let count = u64::from_le_bytes(bytes.try_into().unwrap());
                    if count > MAX_ENTRY_COUNT {
                        self.failed = true;
                        return;
                    }
                    self.pos += 8;
                    self.entries_left = Some(count);
                    count
                }
            };
            if entries_left == 0 {
                return;
            }

            let mut txs_left = match self.txs_left {
                Some(n) => n,
                None => {
                    let Some(header) = self.buf.get(self.pos..self.pos + ENTRY_HEADER_SIZE) else {
                        return;
                    };
                    let count = u64::from_le_bytes(header[40..48].try_into().unwrap());
                    if count > MAX_TX_PER_ENTRY {
                        self.failed = true;
                        return;
                    }
                    self.pos += ENTRY_HEADER_SIZE;
                    self.txs_left = Some(count);
                    count
                }
            };

            while txs_left > 0 {
                let mut r = Reader::new(&self.buf[self.pos..]);
                match parse_transaction(&mut r) {
                    Some(tx) => {
                        self.pos += r.pos;
                        txs_left -= 1;
                        self.txs_left = Some(txs_left);
                        out.push(tx);
                    }
                    None => {
                        // Truncated: the rest arrives with a later shred.
                        self.failed = !r.truncated;
                        return;
                    }
                }
            }

            self.entries_left = Some(entries_left - 1);
            self.txs_left = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bincode::Options;
    use solana_sdk::instruction::CompiledInstruction;
    use solana_sdk::message::v0::{self, MessageAddressTableLookup};
    use solana_sdk::message::{Message as LegacyMessage, MessageHeader, VersionedMessage};
    use solana_sdk::signature::Signature;
    use solana_sdk::transaction::VersionedTransaction;

    fn key(byte: u8) -> Pubkey {
        Pubkey::new_from_array([byte; 32])
    }

    fn legacy_tx() -> VersionedTransaction {
        VersionedTransaction {
            signatures: vec![Signature::from([7u8; 64])],
            message: VersionedMessage::Legacy(LegacyMessage {
                header: MessageHeader {
                    num_required_signatures: 1,
                    num_readonly_signed_accounts: 0,
                    num_readonly_unsigned_accounts: 1,
                },
                account_keys: vec![key(1), key(2), key(3)],
                recent_blockhash: solana_sdk::hash::Hash::new_from_array([9u8; 32]),
                instructions: vec![CompiledInstruction {
                    program_id_index: 2,
                    accounts: vec![0, 1],
                    data: vec![0xde, 0xad, 0xbe, 0xef],
                }],
            }),
        }
    }

    fn v0_tx() -> VersionedTransaction {
        VersionedTransaction {
            signatures: vec![Signature::from([8u8; 64])],
            message: VersionedMessage::V0(v0::Message {
                header: MessageHeader {
                    num_required_signatures: 1,
                    num_readonly_signed_accounts: 0,
                    num_readonly_unsigned_accounts: 1,
                },
                account_keys: vec![key(4), key(5)],
                recent_blockhash: solana_sdk::hash::Hash::new_from_array([9u8; 32]),
                instructions: vec![CompiledInstruction {
                    program_id_index: 1,
                    accounts: vec![0, 2, 3],
                    data: vec![1, 2, 3],
                }],
                address_table_lookups: vec![MessageAddressTableLookup {
                    account_key: key(6),
                    writable_indexes: vec![0, 1],
                    readonly_indexes: vec![2],
                }],
            }),
        }
    }

    /// V1 transaction bytes per SIMD-0385.
    fn v1_tx_bytes() -> Vec<u8> {
        // MessageHeader: num_required_signatures, num_readonly_signed,
        // num_readonly_unsigned
        let mut b = vec![V1_PREFIX, 1, 0, 1];
        // config mask: priority fee (0b11) + compute unit limit (0b100)
        b.extend_from_slice(&(V1_MASK_PRIORITY_FEE | V1_MASK_COMPUTE_UNIT_LIMIT).to_le_bytes());
        // lifetime specifier
        b.extend_from_slice(&[0xaa; 32]);
        b.push(2); // num_instructions
        b.push(3); // num_addresses
                   // addresses
        b.extend_from_slice(&[0x11; 32]);
        b.extend_from_slice(&[0x22; 32]);
        b.extend_from_slice(&[0x33; 32]);
        // config values: fee u64, cu limit u32
        b.extend_from_slice(&50_000u64.to_le_bytes());
        b.extend_from_slice(&200_000u32.to_le_bytes());
        // instruction headers: (program_id_index, num_accounts, data_len u16)
        b.extend_from_slice(&[2, 2]);
        b.extend_from_slice(&3u16.to_le_bytes());
        b.extend_from_slice(&[1, 1]);
        b.extend_from_slice(&5u16.to_le_bytes());
        // instruction payloads: accounts then data, per instruction
        b.extend_from_slice(&[0, 1]); // ix0 accounts
        b.extend_from_slice(&[9, 8, 7]); // ix0 data
        b.extend_from_slice(&[0]); // ix1 accounts
        b.extend_from_slice(&[5, 4, 3, 2, 1]); // ix1 data
                                               // signatures (num_required_signatures x 64)
        b.extend_from_slice(&[0x42; 64]);
        b
    }

    fn serialize_tx(tx: &VersionedTransaction) -> Vec<u8> {
        bincode::options()
            .with_fixint_encoding()
            .serialize(tx)
            .unwrap()
    }

    fn entry_bytes(num_hashes: u64, tx_blobs: &[Vec<u8>]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&num_hashes.to_le_bytes());
        b.extend_from_slice(&[0x55; 32]); // hash
        b.extend_from_slice(&(tx_blobs.len() as u64).to_le_bytes());
        for blob in tx_blobs {
            b.extend_from_slice(blob);
        }
        b
    }

    fn batch_bytes(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&(entries.len() as u64).to_le_bytes());
        for e in entries {
            b.extend_from_slice(e);
        }
        b
    }

    #[test]
    fn parses_legacy_roundtrip() {
        let tx = legacy_tx();
        let (parsed, consumed) = parse_single_transaction(&serialize_tx(&tx)).unwrap();
        assert_eq!(consumed, serialize_tx(&tx).len());
        assert_eq!(parsed.version, TxVersion::Legacy);
        assert_eq!(parsed.num_signatures, 1);
        assert_eq!(parsed.signature, [7u8; 64]);
        assert_eq!(parsed.account_keys, vec![key(1), key(2), key(3)]);
        assert_eq!(
            parsed.instructions,
            vec![(2u8, vec![0, 1], vec![0xde, 0xad, 0xbe, 0xef])]
        );
    }

    #[test]
    fn parses_v0_roundtrip() {
        let tx = v0_tx();
        let bytes = serialize_tx(&tx);
        let (parsed, consumed) = parse_single_transaction(&bytes).unwrap();
        assert_eq!(consumed, bytes.len());
        assert_eq!(parsed.version, TxVersion::V0);
        assert_eq!(parsed.signature, [8u8; 64]);
        assert_eq!(parsed.account_keys, vec![key(4), key(5)]);
        assert_eq!(
            parsed.instructions,
            vec![(1u8, vec![0, 2, 3], vec![1, 2, 3])]
        );
    }

    #[test]
    fn parses_v1() {
        let bytes = v1_tx_bytes();
        let (parsed, consumed) = parse_single_transaction(&bytes).unwrap();
        assert_eq!(consumed, bytes.len());
        assert_eq!(parsed.version, TxVersion::V1);
        assert_eq!(parsed.num_signatures, 1);
        assert_eq!(parsed.signature, [0x42; 64]);
        assert_eq!(
            parsed.account_keys,
            vec![
                Pubkey::new_from_array([0x11; 32]),
                Pubkey::new_from_array([0x22; 32]),
                Pubkey::new_from_array([0x33; 32]),
            ]
        );
        assert_eq!(
            parsed.instructions,
            vec![
                (2u8, vec![0, 1], vec![9, 8, 7]),
                (1u8, vec![0], vec![5, 4, 3, 2, 1]),
            ]
        );
    }

    #[test]
    fn rejects_v1_unknown_mask_bits() {
        let mut bytes = v1_tx_bytes();
        bytes[4] |= 0b10_0000; // set an unknown mask bit (mask at offset 4..8)
        assert!(parse_single_transaction(&bytes).is_none());
    }

    #[test]
    fn rejects_v1_partial_priority_fee_bits() {
        let mut bytes = v1_tx_bytes();
        bytes[4] = (bytes[4] & !0b11) | 0b01; // partial fee bit pair
        assert!(parse_single_transaction(&bytes).is_none());
    }

    #[test]
    fn parses_mixed_batch_with_all_versions() {
        let e1 = entry_bytes(3, &[serialize_tx(&legacy_tx()), serialize_tx(&v0_tx())]);
        let e2 = entry_bytes(1, &[v1_tx_bytes()]);
        let batch = batch_bytes(&[e1, e2]);

        let parsed = parse_entries(&batch);
        assert_eq!(parsed.entry_count, 2);
        assert_eq!(parsed.transactions.len(), 3);
        assert_eq!(parsed.transactions[0].version, TxVersion::Legacy);
        assert_eq!(parsed.transactions[1].version, TxVersion::V0);
        assert_eq!(parsed.transactions[2].version, TxVersion::V1);
        assert_eq!(parsed.transactions[2].signature, [0x42; 64]);
    }

    #[test]
    fn truncated_batch_keeps_parsed_prefix() {
        let e1 = entry_bytes(3, &[serialize_tx(&legacy_tx())]);
        let e2 = entry_bytes(1, &[v1_tx_bytes()]);
        let mut batch = batch_bytes(&[e1, e2]);
        batch.truncate(batch.len() - 10); // cut into the V1 tx

        let parsed = parse_entries(&batch);
        assert_eq!(parsed.transactions.len(), 1);
        assert_eq!(parsed.transactions[0].version, TxVersion::Legacy);
    }

    #[test]
    fn stream_yields_each_tx_once_its_last_byte_arrives() {
        let e1 = entry_bytes(3, &[serialize_tx(&legacy_tx()), serialize_tx(&v0_tx())]);
        let e2 = entry_bytes(1, &[v1_tx_bytes()]);
        let batch = batch_bytes(&[e1, e2]);
        let expected = parse_entries(&batch).transactions;

        // Every split point, including mid-header and mid-transaction.
        for chunk in [1usize, 7, 48, 100, batch.len()] {
            let mut stream = EntryStream::new();
            let mut out = Vec::new();
            let mut fed = 0;
            for piece in batch.chunks(chunk) {
                stream.push(piece, &mut out);
                fed += piece.len();
                let complete = parse_entries(&batch[..fed]).transactions.len();
                assert_eq!(out.len(), complete, "chunk={chunk} fed={fed}");
            }
            assert_eq!(out.len(), expected.len());
            for (a, b) in out.iter().zip(expected.iter()) {
                assert_eq!(a.signature, b.signature);
                assert_eq!(a.version, b.version);
            }
        }
    }

    #[test]
    fn stream_stops_on_malformed_tx_until_reset() {
        let mut bad = v1_tx_bytes();
        bad[4] |= 0b10_0000; // unknown V1 mask bit
        let batch = batch_bytes(&[entry_bytes(1, &[serialize_tx(&legacy_tx()), bad])]);

        let mut stream = EntryStream::new();
        let mut out = Vec::new();
        stream.push(&batch, &mut out);
        stream.push(&batch, &mut out);
        assert_eq!(out.len(), 1);

        stream.reset();
        stream.push(&batch_bytes(&[entry_bytes(1, &[v1_tx_bytes()])]), &mut out);
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn matches_bincode_deserializer_on_legacy_batch() {
        // bincode and this parser must agree on pre-V1 data.
        let e1 = entry_bytes(3, &[serialize_tx(&legacy_tx()), serialize_tx(&v0_tx())]);
        let batch = batch_bytes(&[e1]);

        let old = super::super::deserialize_entries(&batch);
        let new = parse_entries(&batch);
        assert_eq!(old.len(), new.entry_count);
        let old_txs: usize = old.iter().map(|e| e.transactions.len()).sum();
        assert_eq!(old_txs, new.transactions.len());
        for (o, n) in old
            .iter()
            .flat_map(|e| e.transactions.iter())
            .zip(new.transactions.iter())
        {
            assert_eq!(o.signatures[0].as_ref(), &n.signature[..]);
            assert_eq!(o.message.static_account_keys(), &n.account_keys[..]);
        }
    }
}
