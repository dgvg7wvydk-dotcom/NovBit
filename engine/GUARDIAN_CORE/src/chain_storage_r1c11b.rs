use novbit_bulletproofs::difficulty::Work320;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use novbit_bulletproofs::block::Block;

use novbit_bulletproofs::consensus::ConsensusState;

use novbit_bulletproofs::block_codec_r1c11a::{
    encode_block,
    decode_block,
    MAX_ENCODED_BLOCK,
};

use crate::chain_reorganization_r1c10::
    ReorganizableChain;

const MAGIC: &[u8; 8] = b"NOVBSTO1";
const FOOTER: &[u8; 8] = b"NOVBEND1";
// v1 used narrow work; v2 used legacy difficulty. Neither is v3.
const FORMAT_VERSION: u8 = 3;
const IDENTITY_BYTES: usize = 8 + 32 + 40;
const FOOTER_BYTES: usize = 8 + IDENTITY_BYTES;


pub const MAX_BLOCKS: usize = 1024;

pub const MAX_SNAPSHOT: usize =
    64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageError {
    Io,
    Format,
    Version,
    Truncated,
    Trailing,
    Limit,
    Codec,
    Consensus,
    WrongBase,
    WrongTip,
    WrongHeight,
    WrongWork,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotIdentity {
    pub height: u64,
    pub tip: [u8; 32],
    pub work: Work320,
}

pub struct RestoredChain {
    pub chain: ReorganizableChain,
    pub blocks: Vec<Block>,
}

fn identity(
    state: &ConsensusState,
) -> SnapshotIdentity {

    SnapshotIdentity {
        height: state.height(),
        tip: state.tip(),
        work: state.work(),
    }
}

fn write_identity(
    out: &mut Vec<u8>,
    id: SnapshotIdentity,
) {

    out.extend_from_slice(
        &id.height.to_le_bytes()
    );

    out.extend_from_slice(&id.tip);

    out.extend_from_slice(
        &id.work.to_be_bytes()
    );
}

fn check_identity(
    expected: SnapshotIdentity,
    actual: SnapshotIdentity,
) -> Result<(), StorageError> {

    if expected.height != actual.height {
        return Err(StorageError::WrongHeight);
    }

    if expected.tip != actual.tip {
        return Err(StorageError::WrongTip);
    }

    if expected.work != actual.work {
        return Err(StorageError::WrongWork);
    }

    Ok(())
}

pub fn encode_snapshot(
    base: &ConsensusState,
    blocks: &[Block],
    now: u64,
) -> Result<Vec<u8>, StorageError> {

    if blocks.len() > MAX_BLOCKS {
        return Err(StorageError::Limit);
    }

    let mut state = base.clone();

    let mut out = Vec::new();

    out.extend_from_slice(MAGIC);
    out.push(FORMAT_VERSION);

    write_identity(
        &mut out, identity(base),
    );

    out.extend_from_slice(
        &(blocks.len() as u32).to_le_bytes()
    );

    for block in blocks {

        state.apply_block(block, now)
            .map_err(
                |_| StorageError::Consensus
            )?;

        let encoded = encode_block(block)
            .map_err(
                |_| StorageError::Codec
            )?;

        let next_size = out.len()
            .checked_add(4)
            .and_then(
                |n| n.checked_add(encoded.len())
            )
            .and_then(
                |n| n.checked_add(FOOTER_BYTES)
            )
            .ok_or(StorageError::Limit)?;

        if next_size > MAX_SNAPSHOT {
            return Err(StorageError::Limit);
        }

        out.extend_from_slice(
            &(encoded.len() as u32).to_le_bytes()
        );

        out.extend_from_slice(&encoded);
    }

    out.extend_from_slice(FOOTER);

    write_identity(
        &mut out, identity(&state),
    );

    Ok(out)
}

struct Reader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {

    fn take(
        &mut self,
        count: usize,
    ) -> Result<&'a [u8], StorageError> {

        let end = self.offset
            .checked_add(count)
            .ok_or(StorageError::Limit)?;

        let bytes = self.data
            .get(self.offset..end)
            .ok_or(StorageError::Truncated)?;

        self.offset = end;

        Ok(bytes)
    }

    fn array<const N: usize>(
        &mut self,
    ) -> Result<[u8; N], StorageError> {

        self.take(N)?
            .try_into()
            .map_err(
                |_| StorageError::Truncated
            )
    }

    fn u32(&mut self)
        -> Result<u32, StorageError> {

        Ok(u32::from_le_bytes(self.array()?))
    }

    fn identity(
        &mut self,
    ) -> Result<SnapshotIdentity, StorageError> {

        Ok(SnapshotIdentity {
            height: u64::from_le_bytes(
                self.array()?
            ),
            tip: self.array()?,
            work: Work320::from_be_bytes(
                self.array()?
            ),
        })
    }
}

pub fn decode_snapshot(
    base: &ConsensusState,
    data: &[u8],
    now: u64,
    expected: Option<SnapshotIdentity>,
) -> Result<RestoredChain, StorageError> {

    if data.len() > MAX_SNAPSHOT {
        return Err(StorageError::Limit);
    }

    let mut r = Reader {
        data,
        offset: 0,
    };

    if r.take(8)? != MAGIC {
        return Err(StorageError::Format);
    }

    if r.array::<1>()?[0] != FORMAT_VERSION {
        return Err(StorageError::Version);
    }

    if r.identity()? != identity(base) {
        return Err(StorageError::WrongBase);
    }

    let count = r.u32()? as usize;

    if count > MAX_BLOCKS {
        return Err(StorageError::Limit);
    }

    let mut chain = ReorganizableChain::new(
        base.clone(),
        MAX_BLOCKS,
    ).map_err(
        |_| StorageError::Consensus
    )?;

    let mut blocks = Vec::with_capacity(count);

    for _ in 0..count {

        let length = r.u32()? as usize;

        if length == 0 ||
            length > MAX_ENCODED_BLOCK {

            return Err(StorageError::Limit);
        }

        let block = decode_block(
            r.take(length)?
        ).map_err(
            |_| StorageError::Codec
        )?;

        chain.append(&block, now)
            .map_err(
                |_| StorageError::Consensus
            )?;

        blocks.push(block);
    }

    if r.take(8)? != FOOTER {
        return Err(StorageError::Format);
    }

    let recorded = r.identity()?;

    if r.offset != data.len() {
        return Err(StorageError::Trailing);
    }

    let actual = identity(chain.state());

    check_identity(recorded, actual)?;

    if let Some(expected) = expected {
        check_identity(expected, actual)?;
    }

    Ok(RestoredChain {
        chain,
        blocks,
    })
}

// A generation is never overwritten.
// A failed write may leave an incomplete file.
// Such a file must fail complete decoding.

pub fn save_new(
    path: &Path,
    base: &ConsensusState,
    blocks: &[Block],
    now: u64,
) -> Result<SnapshotIdentity, StorageError> {

    let data = encode_snapshot(
        base, blocks, now,
    )?;

    let restored = decode_snapshot(
        base, &data, now, None,
    )?;

    let id = identity(
        restored.chain.state()
    );

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| StorageError::Io)?;

    file.write_all(&data)
        .map_err(|_| StorageError::Io)?;

    file.sync_all()
        .map_err(|_| StorageError::Io)?;

    drop(file);

    let checked = load(
        path, base, now, Some(id),
    )?;

    check_identity(
        id,
        identity(checked.chain.state()),
    )?;

    Ok(id)
}

pub fn load(
    path: &Path,
    base: &ConsensusState,
    now: u64,
    expected: Option<SnapshotIdentity>,
) -> Result<RestoredChain, StorageError> {

    let file = File::open(path)
        .map_err(|_| StorageError::Io)?;

    let metadata = file.metadata()
        .map_err(|_| StorageError::Io)?;

    if !metadata.is_file() {
        return Err(StorageError::Io);
    }

    if metadata.len() > MAX_SNAPSHOT as u64 {
        return Err(StorageError::Limit);
    }

    let mut data = Vec::new();

    file.take(MAX_SNAPSHOT as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| StorageError::Io)?;

    decode_snapshot(
        base, &data, now, expected,
    )
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::attach_checkpoint;

    use novbit_bulletproofs::block::Coinbase;

    use novbit_bulletproofs::consensus::valid_work;

    use novbit_bulletproofs::crypto::{
        create_output,
        generate_key,
        public_key,
        random_blinding,
    };

    use novbit_bulletproofs::money::{
        reward, UNIT,
    };

    use novbit_quantum_privacy_experiment::
        chain_anchor_r1c06::{
            prepare_checkpoint,
            PublicCheckpoint,
            PrivateOpening,
        };

    use novbit_quantum_privacy_experiment::
        secure_anchor_r1c04::TrustedState;

    use novbit_quantum_privacy_experiment::
        persistent_replay_r1c::Anchor;

    use std::fs;

    use std::path::PathBuf;

    use std::sync::atomic::{
        AtomicU64,
        Ordering,
    };

    const NOW: u64 = 200_000;

    static NEXT: AtomicU64 =
        AtomicU64::new(0);

    struct TestDirectory(PathBuf);

    impl TestDirectory {

        fn new() -> Self {

            let counter = NEXT.fetch_add(
                1, Ordering::Relaxed,
            );

            let time = std::time::SystemTime::now()
                .duration_since(
                    std::time::UNIX_EPOCH
                ).unwrap().as_nanos();

            let path = std::env::temp_dir()
                .join(format!(
                    "novbit-storage-{}-{}-{}",
                    std::process::id(),
                    time,
                    counter
                ));

            fs::create_dir(&path).unwrap();

            Self(path)
        }

        fn file(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TestDirectory {

        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn base() -> ConsensusState {

        ConsensusState::experimental_reference(
            [93; 32], 100_000,
        ).unwrap()
    }

    fn checkpoint() -> (
        PublicCheckpoint,
        PrivateOpening,
    ) {

        prepare_checkpoint(
            [7; 32],
            TrustedState {
                registry: [9; 32],
                anchor: Anchor {
                    generation: 1,
                    digest: [8; 32],
                },
            },
        ).unwrap()
    }

    fn mine(block: &mut Block) {

        block.seal().unwrap();

        for nonce in 0..1_000_000u64 {

            block.nonce = nonce;

            block.hash =
                block.calculate_hash().unwrap();

            if valid_work(&block.hash, block.bits) {
                return;
            }
        }

        panic!("mining limit");
    }

    fn branch(
        count: usize,
        cp: Option<&PublicCheckpoint>,
    ) -> Vec<Block> {

        let mut state = base();
        let mut blocks = Vec::new();

        for i in 0..count {

            let mut block = Block::new(
                state.height() + 1,
                state.tip(),
                state.timestamp() + 600,
                state.next_bits(),
            );

            let key = generate_key();
            let blind = random_blinding();

            block.coinbase = Some(Coinbase {
                id: [0; 32],
                output: create_output(
                    public_key(&key),
                    reward(block.height),
                    &blind,
                ).unwrap(),
                range_proof: novbit_bulletproofs::crypto::prove_range(&[(reward(block.height), &blind)]).unwrap(),
                blinding: blind.to_bytes(),
            });

            block.enable_anchors().unwrap();

            if i == 0 {

                if let Some(cp) = cp {

                    attach_checkpoint(
                        &mut block, cp,
                    ).unwrap();
                }
            }

            mine(&mut block);

            state.apply_block(
                &block, NOW,
            ).unwrap();

            blocks.push(block);
        }

        blocks
    }

    #[test]
    fn storage_01_empty_chain() {

        let bytes = encode_snapshot(
            &base(), &[], NOW,
        ).unwrap();

        let restored = decode_snapshot(
            &base(), &bytes, NOW, None,
        ).unwrap();

        assert_eq!(
            restored.chain.state(),
            &base()
        );

        assert!(restored.blocks.is_empty());
    }

    #[test]
    fn storage_02_disk_roundtrip() {

        let dir = TestDirectory::new();
        let path = dir.file("generation-1.bin");

        let blocks = branch(2, None);

        let id = save_new(
            &path, &base(), &blocks, NOW,
        ).unwrap();

        let restored = load(
            &path, &base(), NOW, Some(id),
        ).unwrap();

        assert_eq!(
            restored.chain.state().tip(),
            blocks[1].hash
        );

        assert_eq!(
            restored.chain.state().issued(),
            4750 * UNIT
        );

        assert_eq!(restored.blocks.len(), 2);
    }

    #[test]
    fn storage_03_consensus_identical() {

        let blocks = branch(3, None);
        let mut independent = base();

        for block in &blocks {

            independent.apply_block(
                block, NOW,
            ).unwrap();
        }

        let bytes = encode_snapshot(
            &base(), &blocks, NOW,
        ).unwrap();

        let restored = decode_snapshot(
            &base(), &bytes, NOW, None,
        ).unwrap();

        assert_eq!(
            restored.chain.state(),
            &independent
        );
    }

    #[test]
    fn storage_04_proof_restored() {

        let dir = TestDirectory::new();
        let path = dir.file("proof.bin");

        let (cp, _) = checkpoint();

        let blocks = branch(3, Some(&cp));

        let id = save_new(
            &path, &base(), &blocks, NOW,
        ).unwrap();

        let restored = load(
            &path, &base(), NOW, Some(id),
        ).unwrap();

        let proof = restored.chain.prove(
            blocks[0].height, &cp,
        ).unwrap();

        assert_eq!(
            restored.chain.verify(
                &proof, &cp, 3,
            ).unwrap().confirmations,
            3
        );
    }

    #[test]
    fn storage_05_private_proof_restored() {

        let (cp, opening) = checkpoint();

        let blocks = branch(2, Some(&cp));

        let bytes = encode_snapshot(
            &base(), &blocks, NOW,
        ).unwrap();

        let restored = decode_snapshot(
            &base(), &bytes, NOW, None,
        ).unwrap();

        let proof = restored.chain.prove(
            blocks[0].height, &cp,
        ).unwrap();

        assert!(
            restored.chain.verify_private(
                &proof,
                &[7; 32],
                &cp,
                &opening,
                2,
            ).is_ok()
        );
    }

    #[test]
    fn storage_06_no_overwrite() {

        let dir = TestDirectory::new();
        let path = dir.file("immutable.bin");

        save_new(
            &path, &base(), &branch(1, None), NOW,
        ).unwrap();

        let before = fs::read(&path).unwrap();

        assert_eq!(
            save_new(
                &path,
                &base(),
                &branch(2, None),
                NOW,
            ),
            Err(StorageError::Io)
        );

        assert_eq!(
            fs::read(&path).unwrap(),
            before
        );
    }

    #[test]
    fn storage_07_wrong_base() {

        let bytes = encode_snapshot(
            &base(), &branch(1, None), NOW,
        ).unwrap();

        let wrong =
            ConsensusState::experimental_reference(
                [92; 32], 100_000,
            ).unwrap();

        assert!(matches!(
            decode_snapshot(
                &wrong, &bytes, NOW, None,
            ),
            Err(StorageError::WrongBase)
        ));
    }

    #[test]
    fn storage_08_wrong_magic() {

        let mut bytes = encode_snapshot(
            &base(), &[], NOW,
        ).unwrap();

        bytes[0] ^= 1;

        assert!(matches!(
            decode_snapshot(
                &base(), &bytes, NOW, None,
            ),
            Err(StorageError::Format)
        ));
    }

    #[test]
    fn storage_09_wrong_version() {

        let mut bytes = encode_snapshot(
            &base(), &[], NOW,
        ).unwrap();

        bytes[8] = 255;

        assert!(matches!(
            decode_snapshot(
                &base(), &bytes, NOW, None,
            ),
            Err(StorageError::Version)
        ));
    }

    #[test]
    fn storage_10_truncated_snapshot() {

        let mut bytes = encode_snapshot(
            &base(), &branch(1, None), NOW,
        ).unwrap();

        bytes.pop();

        assert!(matches!(
            decode_snapshot(
                &base(), &bytes, NOW, None,
            ),
            Err(StorageError::Truncated)
        ));
    }

    #[test]
    fn storage_11_trailing_bytes() {

        let mut bytes = encode_snapshot(
            &base(), &[], NOW,
        ).unwrap();

        bytes.push(0);

        assert!(matches!(
            decode_snapshot(
                &base(), &bytes, NOW, None,
            ),
            Err(StorageError::Trailing)
        ));
    }

    #[test]
    fn storage_12_invalid_count() {

        let mut bytes = encode_snapshot(
            &base(), &[], NOW,
        ).unwrap();

        bytes[89..93].copy_from_slice(
            &u32::MAX.to_le_bytes()
        );

        assert!(matches!(
            decode_snapshot(
                &base(), &bytes, NOW, None,
            ),
            Err(StorageError::Limit)
        ));
    }

    #[test]
    fn storage_13_invalid_block_length() {

        let mut bytes = encode_snapshot(
            &base(), &branch(1, None), NOW,
        ).unwrap();

        bytes[93..97].copy_from_slice(
            &u32::MAX.to_le_bytes()
        );

        assert!(matches!(
            decode_snapshot(
                &base(), &bytes, NOW, None,
            ),
            Err(StorageError::Limit)
        ));
    }

    #[test]
    fn storage_14_corrupted_block() {

        let mut bytes = encode_snapshot(
            &base(), &branch(1, None), NOW,
        ).unwrap();

        bytes[97] ^= 1;

        assert!(matches!(
            decode_snapshot(
                &base(), &bytes, NOW, None,
            ),
            Err(StorageError::Codec)
        ));
    }

    #[test]
    fn storage_15_wrong_recorded_work() {

        let mut bytes = encode_snapshot(
            &base(), &branch(1, None), NOW,
        ).unwrap();

        let last = bytes.len() - 1;

        bytes[last] ^= 1;

        assert!(matches!(
            decode_snapshot(
                &base(), &bytes, NOW, None,
            ),
            Err(StorageError::WrongWork)
        ));
    }

    #[test]
    fn storage_v3_rejects_high_work_corruption_and_legacy_versions() {
        let mut bytes = encode_snapshot(&base(), &branch(1, None), NOW).unwrap();
        assert_eq!(bytes[8], FORMAT_VERSION);
        assert!(decode_snapshot(&base(), &bytes, NOW, None).is_ok());
        // The high 192 bits must participate in the comparison.
        let high = bytes.len() - 40;
        bytes[high] ^= 0x80;
        assert!(matches!(decode_snapshot(&base(), &bytes, NOW, None),
            Err(StorageError::WrongWork)));
        bytes[high] ^= 0x80;
        for version in [1, 2] {
            bytes[8] = version;
            assert!(matches!(decode_snapshot(&base(), &bytes, NOW, None),
                Err(StorageError::Version)));
        }
    }

    #[test]
    fn storage_16_invalid_branch_not_written() {

        let dir = TestDirectory::new();
        let path = dir.file("invalid.bin");

        let mut blocks = branch(2, None);

        blocks[1].previous = [99; 32];

        mine(&mut blocks[1]);

        assert_eq!(
            save_new(
                &path, &base(), &blocks, NOW,
            ),
            Err(StorageError::Consensus)
        );

        assert!(!path.exists());
    }

    #[test]
    fn storage_17_reorganization_saved() {

        let dir = TestDirectory::new();

        let old_path = dir.file("generation-1.bin");
        let new_path = dir.file("generation-2.bin");

        let (cp, _) = checkpoint();

        let old = branch(1, Some(&cp));

        let old_id = save_new(
            &old_path, &base(), &old, NOW,
        ).unwrap();

        let mut restored = load(
            &old_path, &base(), NOW, Some(old_id),
        ).unwrap();

        let proof = restored.chain.prove(
            old[0].height, &cp,
        ).unwrap();

        let alternative = branch(2, None);

        restored.chain.consider_branch(
            &alternative, NOW,
        ).unwrap();

        let new_id = save_new(
            &new_path,
            &base(),
            &alternative,
            NOW,
        ).unwrap();

        assert_eq!(
            new_id.tip,
            restored.chain.state().tip()
        );

        let reopened = load(
            &new_path,
            &base(),
            NOW,
            Some(new_id),
        ).unwrap();

        assert!(
            reopened.chain.verify(
                &proof, &cp, 1,
            ).is_err()
        );

        assert!(old_path.exists());
    }

    #[test]
    fn storage_18_expected_tip_rejects_old_generation() {

        let old = branch(1, None);
        let new = branch(2, None);

        let old_bytes = encode_snapshot(
            &base(), &old, NOW,
        ).unwrap();

        let new_bytes = encode_snapshot(
            &base(), &new, NOW,
        ).unwrap();

        let restored = decode_snapshot(
            &base(), &new_bytes, NOW, None,
        ).unwrap();

        let expected = identity(
            restored.chain.state()
        );

        assert!(matches!(
            decode_snapshot(
                &base(),
                &old_bytes,
                NOW,
                Some(expected),
            ),
            Err(StorageError::WrongHeight)
        ));
    }

    #[test]
    fn storage_19_incomplete_file_rejected() {

        let dir = TestDirectory::new();

        let path = dir.file("partial.bin");

        let bytes = encode_snapshot(
            &base(), &branch(1, None), NOW,
        ).unwrap();

        fs::write(
            &path, &bytes[..bytes.len() / 2],
        ).unwrap();

        assert!(
            load(
                &path, &base(), NOW, None,
            ).is_err()
        );
    }

    #[test]
    fn storage_20_append_after_restart() {

        let blocks = branch(3, None);

        let bytes = encode_snapshot(
            &base(), &blocks[..2], NOW,
        ).unwrap();

        let mut restored = decode_snapshot(
            &base(), &bytes, NOW, None,
        ).unwrap();

        restored.chain.append(
            &blocks[2], NOW,
        ).unwrap();

        assert_eq!(
            restored.chain.state().tip(),
            blocks[2].hash
        );

        assert_eq!(
            restored.chain.state().issued(),
            4800 * UNIT
        );
    }
}