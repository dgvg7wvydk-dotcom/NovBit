use super::*;

use crate::quantum::{
    HybridPublicKey,
    HybridSignature,
    PUBLIC_KEY_SIZE,
    QUANTUM_SIGNATURE_SIZE,
};

use crate::quantum_transaction::{
    Transaction,
    SignedTransaction,
};

use crate::quantum_replay::{
    Authorization,
    SignedAuthorization,
};

use sha2::{Digest, Sha256};

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

const MAGIC: &[u8] =
    b"NOVBIT-CONSENSUS-ARCHIVE-V1";

pub(crate) const MAX_ARCHIVE_BYTES: usize =
    64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ArchiveAnchor {
    pub chain_id: Id,
    pub checkpoint: Id,
    pub timestamp: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TrustedReference {
    pub height: u64,
    pub tip: Id,
    pub total_work: u128,
}

fn digest(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

struct Reader<'a> {
    bytes: &'a [u8],
    cursor: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, cursor: 0 }
    }

    fn take(
        &mut self,
        count: usize,
    ) -> Result<&'a [u8], &'static str> {
        let end = self.cursor
            .checked_add(count)
            .ok_or("archive offset overflow")?;

        let result = self.bytes
            .get(self.cursor..end)
            .ok_or("truncated archive")?;

        self.cursor = end;

        Ok(result)
    }

    fn array<const N: usize>(
        &mut self,
    ) -> Result<[u8; N], &'static str> {
        self.take(N)?
            .try_into()
            .map_err(|_| "invalid archive field")
    }

    fn u64(&mut self) -> Result<u64, &'static str> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, &'static str> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u128(&mut self) -> Result<u128, &'static str> {
        Ok(u128::from_le_bytes(self.array()?))
    }

    fn id(&mut self) -> Result<Id, &'static str> {
        self.array()
    }

    fn finished(&self) -> bool {
        self.cursor == self.bytes.len()
    }
}

fn encode_entry(
    out: &mut Vec<u8>,
    entry: &BlockEntry,
) -> Result<(), &'static str> {
    let tx = &entry.transaction.transaction;

    let signed = &entry.transaction.authorization;
    let auth = &signed.authorization;

    tx.canonical_bytes()?;
    auth.canonical_bytes()?;

    out.extend_from_slice(&tx.chain_id);
    out.extend_from_slice(&tx.sender);
    out.extend_from_slice(&tx.recipient);

    put_u64(out, tx.amount);
    put_u64(out, tx.fee);
    put_u64(out, tx.nonce);
    put_u64(out, tx.valid_from);
    put_u64(out, tx.expires_at);

    out.extend_from_slice(&auth.owner);
    out.extend_from_slice(&auth.intent);

    put_u64(out, auth.nonce);
    put_u64(out, auth.valid_from);
    put_u64(out, auth.expires_at);

    out.extend_from_slice(&entry.public.classical);
    out.extend_from_slice(&entry.public.quantum);

    out.extend_from_slice(&signed.signature.classical);
    out.extend_from_slice(&signed.signature.quantum);

    Ok(())
}

fn decode_entry(
    r: &mut Reader<'_>,
) -> Result<BlockEntry, &'static str> {
    let transaction = Transaction {
        network: NETWORK.to_vec(),
        version: VERSION,
        chain_id: r.id()?,
        sender: r.id()?,
        recipient: r.id()?,
        amount: r.u64()?,
        fee: r.u64()?,
        nonce: r.u64()?,
        valid_from: r.u64()?,
        expires_at: r.u64()?,
    };

    let authorization = Authorization {
        network: NETWORK.to_vec(),
        version: VERSION,
        owner: r.id()?,
        intent: r.id()?,
        nonce: r.u64()?,
        valid_from: r.u64()?,
        expires_at: r.u64()?,
    };

    let public = HybridPublicKey {
        classical: r.array::<32>()?,
        quantum: r.array::<PUBLIC_KEY_SIZE>()?,
    };

    let signature = HybridSignature {
        classical: r.array::<64>()?,
        quantum: r.array::<QUANTUM_SIGNATURE_SIZE>()?,
    };

    transaction.canonical_bytes()?;
    authorization.canonical_bytes()?;

    Ok(BlockEntry {
        transaction: SignedTransaction {
            transaction,
            authorization: SignedAuthorization {
                authorization,
                signature,
            },
        },
        public,
    })
}

fn encode_block(
    out: &mut Vec<u8>,
    entry: &MinedBlock,
) -> Result<(), &'static str> {
    let block = &entry.block;

    block.canonical_bytes()?;

    if block.calculate_hash()? != block.hash {
        return Err("invalid archived block hash");
    }

    out.extend_from_slice(&block.chain_id);
    put_u64(out, block.height);
    out.extend_from_slice(&block.previous);
    put_u64(out, block.timestamp);

    out.extend_from_slice(&block.state_root);
    out.extend_from_slice(&block.hash);

    out.extend_from_slice(&entry.miner);
    put_u64(out, entry.coinbase);

    out.extend_from_slice(&entry.work.chain_id);
    out.extend_from_slice(&entry.work.block_id);

    put_u32(out, entry.work.bits);
    put_u64(out, entry.work.nonce);

    put_u64(out, block.entries.len() as u64);

    for tx in &block.entries {
        encode_entry(out, tx)?;
    }

    Ok(())
}

fn decode_block(
    r: &mut Reader<'_>,
) -> Result<MinedBlock, &'static str> {
    let chain_id = r.id()?;
    let height = r.u64()?;
    let previous = r.id()?;
    let timestamp = r.u64()?;

    let state_root = r.id()?;
    let hash = r.id()?;

    let miner = r.id()?;
    let coinbase = r.u64()?;

    let work = WorkHeader {
        chain_id: r.id()?,
        block_id: r.id()?,
        bits: r.u32()?,
        nonce: r.u64()?,
    };

    let count = usize::try_from(r.u64()?)
        .map_err(|_| "invalid transaction count")?;

    if count > crate::quantum_block::MAX_TRANSACTIONS {
        return Err("too many archived transactions");
    }

    let mut entries = Vec::with_capacity(count);

    for _ in 0..count {
        entries.push(decode_entry(r)?);
    }

    let block = QuantumBlock {
        network: NETWORK.to_vec(),
        version: VERSION,
        chain_id,
        height,
        previous,
        timestamp,
        entries,
        state_root,
        hash,
    };

    if block.calculate_hash()? != hash {
        return Err("archived block hash mismatch");
    }

    Ok(MinedBlock {
        block,
        miner,
        coinbase,
        work,
    })
}

pub(crate) fn reference(
    chain: &ActiveChain,
) -> TrustedReference {
    TrustedReference {
        height: chain.height(),
        tip: chain.tip(),
        total_work: chain.total_work(),
    }
}

pub(crate) fn encode(
    chain: &ActiveChain,
    anchor: ArchiveAnchor,
    now: u64,
) -> Result<Vec<u8>, &'static str> {
    if !chain.invariant() {
        return Err("invalid active chain");
    }

    let selector = ChainSelector::experimental(
        anchor.chain_id,
        anchor.checkpoint,
        anchor.timestamp,
    )?;

    if selector != chain.selector {
        return Err("archive anchor mismatch");
    }

    let validated = selector.validate(
        &chain.blocks, now
    )?;

    if validated != chain.active {
        return Err("archive state mismatch");
    }

    let mut out = MAGIC.to_vec();

    out.extend_from_slice(&anchor.chain_id);
    out.extend_from_slice(&anchor.checkpoint);

    put_u64(&mut out, anchor.timestamp);
    put_u64(&mut out, chain.height());

    out.extend_from_slice(&chain.tip());
    out.extend_from_slice(
        &chain.total_work().to_le_bytes()
    );

    put_u64(&mut out, chain.issued());

    put_u64(&mut out, chain.blocks.len() as u64);

    for block in &chain.blocks {
        encode_block(&mut out, block)?;

        if out.len() > MAX_ARCHIVE_BYTES - 32 {
            return Err("archive too large");
        }
    }

    let checksum = digest(&out);
    out.extend_from_slice(&checksum);

    Ok(out)
}

pub(crate) fn decode(
    bytes: &[u8],
    expected: ArchiveAnchor,
    now: u64,
) -> Result<ActiveChain, &'static str> {
    if bytes.len() > MAX_ARCHIVE_BYTES ||
       bytes.len() < MAGIC.len() + 32 {
        return Err("invalid archive size");
    }

    let end = bytes.len() - 32;
    let body = &bytes[..end];

    if digest(body).as_slice() != &bytes[end..] {
        return Err("archive checksum mismatch");
    }

    let mut r = Reader::new(body);

    if r.take(MAGIC.len())? != MAGIC {
        return Err("unsupported archive format");
    }

    let anchor = ArchiveAnchor {
        chain_id: r.id()?,
        checkpoint: r.id()?,
        timestamp: r.u64()?,
    };

    if anchor != expected {
        return Err("unexpected archive anchor");
    }

    let height = r.u64()?;
    let tip = r.id()?;
    let total_work = r.u128()?;
    let issued = r.u64()?;

    let count = usize::try_from(r.u64()?)
        .map_err(|_| "invalid block count")?;

    if count > MAX_BRANCH_BLOCKS ||
       height != count as u64 {
        return Err("invalid archive height");
    }

    let mut blocks = Vec::with_capacity(count);

    for _ in 0..count {
        blocks.push(decode_block(&mut r)?);
    }

    if !r.finished() {
        return Err("unexpected archive data");
    }

    let selector = ChainSelector::experimental(
        expected.chain_id,
        expected.checkpoint,
        expected.timestamp,
    )?;

    // Reconstruct consensus from the trusted anchor.
    // Never trust stored balances or work claims.
    let active = selector.validate(&blocks, now)?;

    let chain = ActiveChain {
        selector,
        blocks,
        active,
    };

    if !chain.invariant() ||
       chain.height() != height ||
       chain.tip() != tip ||
       chain.total_work() != total_work ||
       chain.issued() != issued {
        return Err("reconstructed consensus mismatch");
    }

    Ok(chain)
}

pub(crate) fn decode_checked(
    bytes: &[u8],
    anchor: ArchiveAnchor,
    trusted: TrustedReference,
    now: u64,
) -> Result<ActiveChain, &'static str> {
    let chain = decode(bytes, anchor, now)?;

    if reference(&chain) != trusted {
        return Err("trusted reference mismatch");
    }

    Ok(chain)
}

// Immutable generations: never overwrite an archive.
// An incomplete generation must not be trusted.
pub(crate) fn save_new(
    path: &Path,
    chain: &ActiveChain,
    anchor: ArchiveAnchor,
    now: u64,
) -> Result<(), &'static str> {
    let bytes = encode(chain, anchor, now)?;

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| "cannot create archive")?;

    file.write_all(&bytes)
        .map_err(|_| "archive write failure")?;

    file.sync_all()
        .map_err(|_| "archive synchronization failure")?;

    Ok(())
}

fn read_archive(
    path: &Path,
) -> Result<Vec<u8>, &'static str> {
    let file = File::open(path)
        .map_err(|_| "cannot open archive")?;

    let mut bytes = Vec::new();

    file.take((MAX_ARCHIVE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "archive read failure")?;

    if bytes.len() > MAX_ARCHIVE_BYTES {
        return Err("archive too large");
    }

    Ok(bytes)
}

pub(crate) fn load(
    path: &Path,
    anchor: ArchiveAnchor,
    now: u64,
) -> Result<ActiveChain, &'static str> {
    let bytes = read_archive(path)?;

    decode(&bytes, anchor, now)
}

pub(crate) fn load_checked(
    path: &Path,
    anchor: ArchiveAnchor,
    trusted: TrustedReference,
    now: u64,
) -> Result<ActiveChain, &'static str> {
    let bytes = read_archive(path)?;

    decode_checked(&bytes, anchor, trusted, now)
}

#[cfg(test)]
mod consensus_archive_tests {
    use super::*;

    use crate::quantum::{
        generate_keys,
        key_id,
        HybridPublicKey,
        HybridSecretKey,
    };

    use crate::quantum_transaction::sign_transaction;
    use crate::quantum_money::UNIT;
    use crate::quantum_mining::mining_header;
    use crate::quantum_pow::{search, MAX_ATTEMPTS};

    use std::sync::atomic::{
        AtomicBool,
        AtomicU64,
        Ordering,
    };

    use std::path::PathBuf;

    const CHAIN: Id = [42; 32];
    const CHECKPOINT: Id = [99; 32];
    const A: Id = [8; 32];
    const B: Id = [9; 32];
    const R: Id = [7; 32];

    const START: u64 = 100_000;
    const NOW: u64 = 1_000_000;

    static TEMP_ID: AtomicU64 = AtomicU64::new(0);

    fn anchor() -> ArchiveAnchor {
        ArchiveAnchor {
            chain_id: CHAIN,
            checkpoint: CHECKPOINT,
            timestamp: START,
        }
    }

    fn fresh() -> ActiveChain {
        ActiveChain::experimental(
            CHAIN, CHECKPOINT, START
        ).unwrap()
    }

    fn timestamp(h: u64) -> u64 {
        START + h * 600
    }

    fn mine(
        block: &QuantumBlock,
        miner: Id,
        coinbase: u64,
        bits: u32,
    ) -> WorkHeader {
        let header = mining_header(
            block, &miner, coinbase, bits
        ).unwrap();

        search(
            &header,
            MAX_ATTEMPTS,
            &AtomicBool::new(false),
        ).unwrap().unwrap()
    }

    fn branch(
        count: u64,
        interval: u64,
        miner: Id,
    ) -> Vec<MinedBlock> {
        let mut state = fresh().selector.anchor;
        let mut blocks = Vec::new();

        for h in 1..=count {
            let time = START + h * interval;

            let (block, coinbase) =
                state.build(miner, vec![], time).unwrap();

            let work = mine(
                &block, miner, coinbase, state.next_bits()
            );

            state.apply(
                &block, miner, coinbase, &work, NOW
            ).unwrap();

            blocks.push(MinedBlock {
                block, miner, coinbase, work,
            });
        }

        blocks
    }

    fn activate(blocks: &[MinedBlock]) -> ActiveChain {
        let mut chain = fresh();
        chain.consider(blocks, NOW).unwrap();
        chain
    }

    fn populated(count: u64) -> ActiveChain {
        activate(&branch(count, 600, A))
    }

    fn extend(
        blocks: &mut Vec<MinedBlock>,
        miner: Id,
        entries: Vec<BlockEntry>,
        time: u64,
    ) {
        let selector = fresh().selector;

        let mut state =
            selector.validate(blocks, NOW).unwrap().state;

        let (block, coinbase) =
            state.build(miner, entries, time).unwrap();

        let work = mine(
            &block, miner, coinbase, state.next_bits()
        );

        state.apply(
            &block, miner, coinbase, &work, NOW
        ).unwrap();

        blocks.push(MinedBlock {
            block, miner, coinbase, work,
        });
    }

    fn payment(
        p: &HybridPublicKey,
        k: &HybridSecretKey,
        amount: u64,
        fee: u64,
        nonce: u64,
        h: u64,
    ) -> BlockEntry {
        let time = timestamp(h);

        BlockEntry {
            transaction: sign_transaction(
                Transaction {
                    network: NETWORK.to_vec(),
                    version: VERSION,
                    chain_id: CHAIN,
                    sender: key_id(p),
                    recipient: R,
                    amount,
                    fee,
                    nonce,
                    valid_from: time - 1,
                    expires_at: time + 600,
                },
                p,
                k,
            ).unwrap(),
            public: p.clone(),
        }
    }

    fn funded() -> (
        Vec<MinedBlock>,
        HybridPublicKey,
        HybridSecretKey,
    ) {
        let (p, k) = generate_keys().unwrap();

        let mut state = fresh().selector.anchor;
        let mut blocks = Vec::new();

        for h in 1..=100 {
            let miner =
                if h == 1 { key_id(&p) } else { A };

            let (block, coinbase) =
                state.build(
                    miner, vec![], timestamp(h)
                ).unwrap();

            let work = mine(
                &block, miner, coinbase, state.next_bits()
            );

            state.apply(
                &block, miner, coinbase, &work, NOW
            ).unwrap();

            blocks.push(MinedBlock {
                block, miner, coinbase, work,
            });
        }

        (blocks, p, k)
    }

    fn paid() -> (ActiveChain, Id) {
        let (mut blocks, p, k) = funded();

        let entry = payment(
            &p, &k, 10 * UNIT, UNIT, 1, 101
        );

        extend(
            &mut blocks, A, vec![entry], timestamp(101)
        );

        (activate(&blocks), key_id(&p))
    }

    fn roundtrip(chain: &ActiveChain) -> ActiveChain {
        let bytes = encode(chain, anchor(), NOW).unwrap();
        decode(&bytes, anchor(), NOW).unwrap()
    }

    fn assert_same(a: &ActiveChain, b: &ActiveChain) {
        assert_eq!(a.active, b.active);
        assert_eq!(a.selector, b.selector);
        assert_eq!(reference(a), reference(b));
        assert_eq!(a.issued(), b.issued());

        assert_eq!(
            block_ids(&a.blocks).unwrap(),
            block_ids(&b.blocks).unwrap(),
        );

        assert!(a.invariant());
        assert!(b.invariant());
    }

    fn reseal(bytes: &mut Vec<u8>) {
        let end = bytes.len() - 32;
        bytes.truncate(end);

        let checksum = digest(bytes);
        bytes.extend_from_slice(&checksum);
    }

    fn archive(count: u64) -> Vec<u8> {
        encode(&populated(count), anchor(), NOW).unwrap()
    }

    // Header layout:
    // magic + chain + checkpoint + timestamp
    // + height + tip + work + issued + block count.

    fn height_offset() -> usize {
        MAGIC.len() + 32 + 32 + 8
    }

    fn first_block_offset() -> usize {
        height_offset() + 8 + 32 + 16 + 8 + 8
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            loop {
                let id = TEMP_ID.fetch_add(
                    1, Ordering::Relaxed
                );

                let path = std::env::temp_dir().join(
                    format!(
                        "novbit-archive-7g-{}-{}",
                        std::process::id(),
                        id,
                    )
                );

                match std::fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(e) if e.kind() ==
                        std::io::ErrorKind::AlreadyExists =>
                    {
                        continue;
                    }
                    Err(e) => panic!("temp directory: {}", e),
                }
            }
        }

        fn file(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    // GROUP 1: ENCODING AND DECODING

    #[test]
    fn archive7g_01_empty_roundtrip() {
        let original = fresh();
        let restored = roundtrip(&original);

        assert_same(&original, &restored);
        assert_eq!(restored.height(), 0);
    }

    #[test]
    fn archive7g_02_single_block() {
        let original = populated(1);
        assert_same(&original, &roundtrip(&original));
    }

    #[test]
    fn archive7g_03_multiple_blocks() {
        let original = populated(20);
        assert_same(&original, &roundtrip(&original));
    }

    #[test]
    fn archive7g_04_deterministic_encoding() {
        let chain = populated(5);

        assert_eq!(
            encode(&chain, anchor(), NOW).unwrap(),
            encode(&chain, anchor(), NOW).unwrap(),
        );
    }

    #[test]
    fn archive7g_05_canonical_roundtrip() {
        let bytes = archive(6);
        let chain = decode(&bytes, anchor(), NOW).unwrap();

        assert_eq!(
            bytes,
            encode(&chain, anchor(), NOW).unwrap(),
        );
    }

    #[test]
    fn archive7g_06_signed_payment_roundtrip() {
        let (chain, _) = paid();
        let restored = roundtrip(&chain);

        assert_same(&chain, &restored);

        let original =
            &chain.blocks.last().unwrap().block.entries[0];

        let decoded =
            &restored.blocks.last().unwrap().block.entries[0];

        assert_eq!(
            original.transaction.transaction.id().unwrap(),
            decoded.transaction.transaction.id().unwrap(),
        );

        assert_eq!(
            original.transaction.authorization.signature.classical,
            decoded.transaction.authorization.signature.classical,
        );

        assert_eq!(
            original.transaction.authorization.signature.quantum,
            decoded.transaction.authorization.signature.quantum,
        );
    }

    #[test]
    fn archive7g_07_wrong_anchor() {
        let bytes = archive(2);
        let mut wrong = anchor();
        wrong.chain_id = [77; 32];

        assert!(decode(&bytes, wrong, NOW).is_err());
    }

    #[test]
    fn archive7g_08_wrong_checkpoint() {
        let bytes = archive(2);
        let mut wrong = anchor();
        wrong.checkpoint = [55; 32];

        assert!(decode(&bytes, wrong, NOW).is_err());
    }

    // GROUP 2: CONSENSUS RECONSTRUCTION

    #[test]
    fn archive7g_09_height_and_tip() {
        let chain = populated(12);
        let restored = roundtrip(&chain);

        assert_eq!(restored.height(), 12);
        assert_eq!(restored.tip(), chain.tip());
    }

    #[test]
    fn archive7g_10_cumulative_work() {
        let chain = activate(&branch(11, 100, A));
        let restored = roundtrip(&chain);

        assert_eq!(restored.total_work(), 3072);
        assert_eq!(
            restored.total_work(), chain.total_work()
        );
    }

    #[test]
    fn archive7g_11_monetary_supply() {
        let restored = roundtrip(&populated(20));

        assert_eq!(restored.issued(), 1000 * UNIT);
        assert!(restored.invariant());
    }

    #[test]
    fn archive7g_12_sender_balance() {
        let (chain, owner) = paid();
        let restored = roundtrip(&chain);

        assert_eq!(restored.balance(&owner), 39 * UNIT);
    }

    #[test]
    fn archive7g_13_recipient_balance() {
        let (chain, _) = paid();
        let restored = roundtrip(&chain);

        assert_eq!(restored.balance(&R), 10 * UNIT);
    }

    #[test]
    fn archive7g_14_fee_conservation() {
        let (chain, owner) = paid();
        let restored = roundtrip(&chain);

        assert_eq!(restored.balance(&A), 5001 * UNIT);

        assert_eq!(
            restored.balance(&owner)
                + restored.balance(&A)
                + restored.balance(&R),
            restored.issued(),
        );

        assert_eq!(restored.issued(), 5050 * UNIT);
    }

    #[test]
    fn archive7g_15_nonce_restoration() {
        let (chain, owner) = paid();
        let restored = roundtrip(&chain);

        assert_eq!(restored.last_nonce(&owner), 1);
    }

    #[test]
    fn archive7g_16_maturity_restoration() {
        let restored = roundtrip(&populated(101));

        assert_eq!(restored.available(&A), Ok(50 * UNIT));
        assert_eq!(restored.balance(&A), 5050 * UNIT);
    }

    // GROUP 3: CORRUPTION AND FORGERY

    #[test]
    fn archive7g_17_corrupted_checksum() {
        let mut bytes = archive(3);
        let end = bytes.len() - 1;
        bytes[end] ^= 1;

        assert!(decode(&bytes, anchor(), NOW).is_err());
    }

    #[test]
    fn archive7g_18_truncated_archive() {
        let mut bytes = archive(3);
        bytes.truncate(bytes.len() / 2);

        assert!(decode(&bytes, anchor(), NOW).is_err());
    }

    #[test]
    fn archive7g_19_wrong_magic_resealed() {
        let mut bytes = archive(2);
        bytes[0] ^= 1;
        reseal(&mut bytes);

        assert!(decode(&bytes, anchor(), NOW).is_err());
    }

    #[test]
    fn archive7g_20_forged_height_resealed() {
        let mut bytes = archive(3);
        let offset = height_offset();

        bytes[offset..offset + 8]
            .copy_from_slice(&999u64.to_le_bytes());

        reseal(&mut bytes);

        assert!(decode(&bytes, anchor(), NOW).is_err());
    }

    #[test]
    fn archive7g_21_forged_work_resealed() {
        let mut bytes = archive(3);
        let offset = height_offset() + 8 + 32;

        bytes[offset..offset + 16]
            .copy_from_slice(&u128::MAX.to_le_bytes());

        reseal(&mut bytes);

        assert!(decode(&bytes, anchor(), NOW).is_err());
    }

    #[test]
    fn archive7g_22_forged_supply_resealed() {
        let mut bytes = archive(3);
        let offset = height_offset() + 8 + 32 + 16;

        bytes[offset..offset + 8]
            .copy_from_slice(&u64::MAX.to_le_bytes());

        reseal(&mut bytes);

        assert!(decode(&bytes, anchor(), NOW).is_err());
    }

    #[test]
    fn archive7g_23_forged_reward_resealed() {
        let mut bytes = archive(3);

        let offset =
            first_block_offset()
            + 32 + 8 + 32 + 8 + 32 + 32 + 32;

        bytes[offset..offset + 8]
            .copy_from_slice(&(500 * UNIT).to_le_bytes());

        reseal(&mut bytes);

        assert!(decode(&bytes, anchor(), NOW).is_err());
    }

    #[test]
    fn archive7g_24_forged_signature_resealed() {
        let (chain, _) = paid();

        let mut bytes =
            encode(&chain, anchor(), NOW).unwrap();

        // Last transaction's quantum signature is
        // immediately before the archive checksum.

        let offset =
            bytes.len() - 32 - QUANTUM_SIGNATURE_SIZE;

        bytes[offset] ^= 1;
        reseal(&mut bytes);

        assert!(decode(&bytes, anchor(), NOW).is_err());
    }

    // GROUP 4: DISK STORAGE AND RECOVERY

    #[test]
    fn archive7g_25_disk_roundtrip() {
        let dir = TempDir::new();
        let path = dir.file("generation-1.bin");

        let chain = populated(4);

        save_new(&path, &chain, anchor(), NOW).unwrap();

        let restored = load(&path, anchor(), NOW).unwrap();

        assert_same(&chain, &restored);
    }

    #[test]
    fn archive7g_26_missing_file() {
        let dir = TempDir::new();

        assert!(
            load(
                &dir.file("missing.bin"),
                anchor(),
                NOW,
            ).is_err()
        );
    }

    #[test]
    fn archive7g_27_no_overwrite() {
        let dir = TempDir::new();
        let path = dir.file("generation.bin");

        let old = populated(2);
        let new = populated(3);

        save_new(&path, &old, anchor(), NOW).unwrap();

        let before = std::fs::read(&path).unwrap();

        assert!(
            save_new(&path, &new, anchor(), NOW).is_err()
        );

        assert_eq!(
            before, std::fs::read(&path).unwrap()
        );
    }

    #[test]
    fn archive7g_28_missing_parent() {
        let dir = TempDir::new();

        let path =
            dir.file("missing-directory").join("archive.bin");

        assert!(
            save_new(
                &path, &populated(2), anchor(), NOW
            ).is_err()
        );
    }

    #[test]
    fn archive7g_29_interrupted_generation() {
        let dir = TempDir::new();

        let old_path = dir.file("generation-1.bin");
        let bad_path = dir.file("generation-2.bin");

        let old = populated(2);

        save_new(&old_path, &old, anchor(), NOW).unwrap();

        let bytes = archive(3);

        std::fs::write(
            &bad_path,
            &bytes[..bytes.len() / 2],
        ).unwrap();

        assert!(load(&bad_path, anchor(), NOW).is_err());

        let restored =
            load(&old_path, anchor(), NOW).unwrap();

        assert_same(&old, &restored);
    }

    #[test]
    fn archive7g_30_disk_corruption() {
        let dir = TempDir::new();
        let path = dir.file("corrupted.bin");

        let mut bytes = archive(4);
        bytes[10] ^= 1;

        std::fs::write(&path, bytes).unwrap();

        assert!(load(&path, anchor(), NOW).is_err());
    }

    #[test]
    fn archive7g_31_oversized_file() {
        let dir = TempDir::new();
        let path = dir.file("oversized.bin");

        let file = std::fs::File::create(&path).unwrap();

        file.set_len(
            MAX_ARCHIVE_BYTES as u64 + 1
        ).unwrap();

        drop(file);

        assert!(load(&path, anchor(), NOW).is_err());
    }

    #[test]
    fn archive7g_32_trusted_disk_reference() {
        let dir = TempDir::new();
        let path = dir.file("trusted.bin");

        let chain = populated(4);

        save_new(&path, &chain, anchor(), NOW).unwrap();

        let restored = load_checked(
            &path,
            anchor(),
            reference(&chain),
            NOW,
        ).unwrap();

        assert_same(&chain, &restored);
    }

    // GROUP 5: REORGANIZATION AND RESTART

    #[test]
    fn archive7g_33_reorganization_roundtrip() {
        let mut chain = populated(3);
        let challenger = branch(4, 600, B);

        assert!(
            chain.consider(&challenger, NOW).unwrap().changed
        );

        let restored = roundtrip(&chain);

        assert_same(&chain, &restored);
        assert_eq!(restored.balance(&A), 0);
        assert_eq!(restored.balance(&B), 200 * UNIT);
    }

    #[test]
    fn archive7g_34_shorter_heavier_branch() {
        let mut chain = activate(&branch(12, 1500, A));

        let challenger = branch(11, 100, B);

        assert!(
            chain.consider(&challenger, NOW).unwrap().changed
        );

        let restored = roundtrip(&chain);

        assert_eq!(restored.height(), 11);
        assert_eq!(restored.total_work(), 3072);
        assert_same(&chain, &restored);
    }

    #[test]
    fn archive7g_35_removed_payment_after_restart() {
        let (chain, owner) = paid();

        let mut challenger = chain.blocks[..100].to_vec();

        extend(
            &mut challenger, B, vec![], timestamp(101)
        );

        extend(
            &mut challenger, B, vec![], timestamp(102)
        );

        let mut active = chain;

        let result =
            active.consider(&challenger, NOW).unwrap();

        assert!(result.changed);
        assert_eq!(result.removed_transactions.len(), 1);

        let restored = roundtrip(&active);

        assert_eq!(restored.balance(&R), 0);
        assert_eq!(restored.balance(&owner), 50 * UNIT);
        assert_eq!(restored.last_nonce(&owner), 0);
    }

    #[test]
    fn archive7g_36_rollback_reference_rejected() {
        let old = populated(2);
        let new = populated(3);

        let bytes = encode(&old, anchor(), NOW).unwrap();

        assert!(
            decode_checked(
                &bytes,
                anchor(),
                reference(&new),
                NOW,
            ).is_err()
        );
    }

    #[test]
    fn archive7g_37_wrong_tip_reference() {
        let chain = populated(3);

        let bytes = encode(&chain, anchor(), NOW).unwrap();

        let mut trusted = reference(&chain);
        trusted.tip[0] ^= 1;

        assert!(
            decode_checked(
                &bytes, anchor(), trusted, NOW
            ).is_err()
        );
    }

    #[test]
    fn archive7g_38_continue_after_restart() {
        let chain = populated(3);
        let mut restored = roundtrip(&chain);

        let mut blocks = restored.blocks.clone();

        extend(
            &mut blocks, B, vec![], timestamp(4)
        );

        assert!(
            restored.consider(&blocks, NOW).unwrap().changed
        );

        assert_eq!(restored.height(), 4);
        assert_eq!(restored.issued(), 200 * UNIT);
        assert!(restored.invariant());
    }

    #[test]
    fn archive7g_39_successive_disk_generations() {
        let dir = TempDir::new();

        let path1 = dir.file("generation-1.bin");
        let path2 = dir.file("generation-2.bin");

        let mut chain = populated(3);

        save_new(&path1, &chain, anchor(), NOW).unwrap();

        let challenger = branch(4, 600, B);

        chain.consider(&challenger, NOW).unwrap();

        save_new(&path2, &chain, anchor(), NOW).unwrap();

        let trusted = reference(&chain);

        assert!(
            load_checked(
                &path1, anchor(), trusted, NOW
            ).is_err()
        );

        let restored = load_checked(
            &path2, anchor(), trusted, NOW
        ).unwrap();

        assert_same(&chain, &restored);

        assert_eq!(
            load(&path1, anchor(), NOW).unwrap().height(),
            3,
        );
    }

    #[test]
    fn archive7g_40_deterministic_reorganized_state() {
        let challenger = branch(5, 600, B);

        let mut reorganized = populated(4);

        reorganized.consider(&challenger, NOW).unwrap();

        let direct = activate(&challenger);

        let restored = roundtrip(&reorganized);

        assert_same(&direct, &restored);

        assert_eq!(
            encode(&direct, anchor(), NOW).unwrap(),
            encode(&restored, anchor(), NOW).unwrap(),
        );
    }
}


#[path = "quantum_consensus_store.rs"]
pub(crate) mod quantum_consensus_store;
