use sha2::{Digest, Sha256};
use crate::quantum_block::QuantumBlock;
use crate::quantum_replay::Id;
use crate::quantum_money::MAX_SUPPLY;
use crate::quantum_pow::{
    WorkHeader, valid_bits, verify_work
};

const DOMAIN: &[u8] =
    b"NOVBIT-QUANTUM-MINING-BINDING-V1";

pub fn mining_id(
    block: &QuantumBlock,
    miner: &Id,
    coinbase: u64,
    bits: u32,
) -> Result<Id, &'static str> {

    if *miner == [0; 32] {
        return Err("invalid miner");
    }

    if coinbase > MAX_SUPPLY {
        return Err("invalid coinbase");
    }

    if !valid_bits(bits) {
        return Err("invalid difficulty");
    }

    let canonical = block.canonical_bytes()?;

    if block.calculate_hash()? != block.hash {
        return Err("invalid block hash");
    }

    let mut hash = Sha256::new();

    hash.update(DOMAIN);
    hash.update((canonical.len() as u64).to_le_bytes());
    hash.update(&canonical);
    hash.update(miner);
    hash.update(coinbase.to_le_bytes());
    hash.update(bits.to_le_bytes());

    Ok(hash.finalize().into())
}

pub fn mining_header(
    block: &QuantumBlock,
    miner: &Id,
    coinbase: u64,
    bits: u32,
) -> Result<WorkHeader, &'static str> {

    Ok(WorkHeader {
        chain_id: block.chain_id,
        block_id: mining_id(
            block, miner, coinbase, bits
        )?,
        bits,
        nonce: 0,
    })
}

pub fn verify_binding(
    block: &QuantumBlock,
    miner: &Id,
    coinbase: u64,
    expected_bits: u32,
    work: &WorkHeader,
) -> bool {

    let id = match mining_id(
        block, miner, coinbase, expected_bits
    ) {
        Ok(value) => value,
        Err(_) => return false,
    };

    verify_work(
        work,
        &block.chain_id,
        &id,
        expected_bits,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quantum_replay::{NETWORK, VERSION};
    use crate::quantum_pow::{search, MAX_ATTEMPTS};
    use crate::quantum_money::INITIAL_REWARD;
    use std::sync::atomic::AtomicBool;

    const MINER: Id = [8; 32];
    const BITS: u32 = 8;
    const REWARD: u64 = INITIAL_REWARD;

    fn fixture() -> QuantumBlock {
        let mut block = QuantumBlock {
            network: NETWORK.to_vec(),
            version: VERSION,
            chain_id: [42; 32],
            height: 1,
            previous: [99; 32],
            timestamp: 100_600,
            entries: vec![],
            state_root: [7; 32],
            hash: [0; 32],
        };

        block.seal().unwrap();
        block
    }

    fn mined(block: &QuantumBlock) -> WorkHeader {
        let header = mining_header(
            block, &MINER, REWARD, BITS
        ).unwrap();

        search(
            &header,
            MAX_ATTEMPTS,
            &AtomicBool::new(false),
        ).unwrap().unwrap()
    }

    #[test]
    fn mining_01_deterministic_identifier() {
        let b = fixture();

        assert_eq!(
            mining_id(&b, &MINER, REWARD, BITS),
            mining_id(&b, &MINER, REWARD, BITS)
        );
    }

    #[test]
    fn mining_02_valid_work() {
        let b = fixture();
        let work = mined(&b);

        assert!(verify_binding(
            &b, &MINER, REWARD, BITS, &work
        ));
    }

    #[test]
    fn mining_03_modified_miner() {
        let b = fixture();
        let work = mined(&b);

        assert!(!verify_binding(
            &b, &[9; 32], REWARD, BITS, &work
        ));
    }

    #[test]
    fn mining_04_modified_reward() {
        let b = fixture();
        let work = mined(&b);

        assert!(!verify_binding(
            &b, &MINER, REWARD + 1, BITS, &work
        ));
    }

    #[test]
    fn mining_05_modified_difficulty() {
        let b = fixture();
        let work = mined(&b);

        assert!(!verify_binding(
            &b, &MINER, REWARD, BITS + 1, &work
        ));
    }

    #[test]
    fn mining_06_modified_previous() {
        let mut b = fixture();
        let work = mined(&b);

        b.previous[0] ^= 1;
        b.seal().unwrap();

        assert!(!verify_binding(
            &b, &MINER, REWARD, BITS, &work
        ));
    }

    #[test]
    fn mining_07_modified_state_root() {
        let mut b = fixture();
        let work = mined(&b);

        b.state_root[0] ^= 1;
        b.seal().unwrap();

        assert!(!verify_binding(
            &b, &MINER, REWARD, BITS, &work
        ));
    }

    #[test]
    fn mining_08_modified_chain() {
        let mut b = fixture();
        let work = mined(&b);

        b.chain_id[0] ^= 1;
        b.seal().unwrap();

        assert!(!verify_binding(
            &b, &MINER, REWARD, BITS, &work
        ));
    }

    #[test]
    fn mining_09_invalid_parameters() {
        let b = fixture();

        assert!(mining_id(
            &b, &[0; 32], REWARD, BITS
        ).is_err());

        assert!(mining_id(
            &b, &MINER, MAX_SUPPLY + 1, BITS
        ).is_err());

        assert!(mining_id(
            &b, &MINER, REWARD, 0
        ).is_err());
    }

    #[test]
    fn mining_10_invalid_block_hash() {
        let mut b = fixture();
        let work = mined(&b);

        b.hash[0] ^= 1;

        assert!(!verify_binding(
            &b, &MINER, REWARD, BITS, &work
        ));
    }
}
