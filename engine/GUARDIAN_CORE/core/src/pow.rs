
use std::sync::atomic::{
    AtomicBool,
    Ordering,
};

use std::time::{
    Duration,
    Instant,
};

use crate::block::{Block, BlockHeader, hash_header_bytes};
use crate::difficulty::{valid_compact_bits, within_pow_limit, Target256};

use crate::consensus::{
    valid_work,
    EXPERIMENTAL_BITS,
};

pub const MAX_BATCH_ATTEMPTS: u64 =
    10_000_000;

pub const MAX_BATCH_SECONDS: u64 =
    60;

#[derive(Clone, Copy, Debug)]
pub struct MiningConfig {

    pub max_attempts: u64,

    pub max_duration: Duration,
}

impl MiningConfig {

    pub fn validate(
        &self
    ) -> Result<(), &'static str> {

        if self.max_attempts == 0
            || self.max_attempts > MAX_BATCH_ATTEMPTS
        {
            return Err("invalid attempt limit");
        }

        if self.max_duration.is_zero()
            || self.max_duration >
                Duration::from_secs(MAX_BATCH_SECONDS)
        {
            return Err("invalid duration limit");
        }

        Ok(())
    }
}

impl Default for MiningConfig {

    fn default() -> Self {

        Self {

            max_attempts: 100_000,

            max_duration: Duration::from_secs(5),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MiningStatus {

    Found,

    Cancelled,

    AttemptLimit,

    TimeLimit,

    NonceExhausted,
}

#[derive(Clone, Debug)]
pub struct MiningReport {

    pub status: MiningStatus,

    pub attempts: u64,

    pub elapsed: Duration,

    pub next_nonce: Option<u64>,

    pub block: Option<Block>,
}

impl MiningReport {

    pub fn hashes_per_second(&self) -> f64 {

        let seconds = self.elapsed.as_secs_f64();

        if seconds == 0.0 {

            return 0.0;
        }

        self.attempts as f64 / seconds
    }
}

fn report(
    status: MiningStatus,
    attempts: u64,
    start: Instant,
    next_nonce: Option<u64>,
    block: Option<Block>
) -> MiningReport {

    MiningReport {

        status,

        attempts,

        elapsed: start.elapsed(),

        next_nonce,

        block,
    }
}

pub fn verify_mined_block(
    block: &Block
) -> Result<(), &'static str> {
    verify_mined_block_at(block, EXPERIMENTAL_BITS)
}

pub fn verify_mined_block_at(
    block: &Block,
    expected_bits: u32
) -> Result<(), &'static str> {

    // Auxiliary validator: same POW limit as the consensus (A1 review).
    if !within_pow_limit(expected_bits)
        || block.bits != expected_bits {

        return Err("incorrect experimental difficulty");
    }

    block.verify_integrity()?;

    if !valid_work(&block.hash, block.bits) {

        return Err("insufficient proof of work");
    }

    Ok(())
}

pub fn mine(
    template: &Block,
    config: MiningConfig,
    stop: &AtomicBool
) -> Result<MiningReport, &'static str> {

    mine_at(template, EXPERIMENTAL_BITS, config, stop)
}

pub fn mine_at(
    template: &Block,
    expected_bits: u32,
    config: MiningConfig,
    stop: &AtomicBool
) -> Result<MiningReport, &'static str> {

    config.validate()?;

    template.validate_structure()?;

    if !valid_compact_bits(expected_bits)
        || template.bits != expected_bits {

        return Err("incorrect experimental difficulty");
    }

    let start = Instant::now();

    let mut attempts = 0u64;

    let mut nonce = template.nonce;

    if stop.load(Ordering::Acquire) {

        return Ok(report(
            MiningStatus::Cancelled,
            0,
            start,
            Some(nonce),
            None
        ));
    }

    let mut candidate = template.clone();

    candidate.seal()?;

    // Step 2: only the fixed 128-byte header is hashed per attempt; the
    // Merkle root is computed once, so the cost no longer depends on the body.
    let mut header = candidate.header()?.to_bytes();

    let target = Target256::from_compact(expected_bits)?;

    loop {

        if stop.load(Ordering::Acquire) {

            return Ok(report(
                MiningStatus::Cancelled,
                attempts,
                start,
                Some(nonce),
                None
            ));
        }

        if start.elapsed() >= config.max_duration {

            return Ok(report(
                MiningStatus::TimeLimit,
                attempts,
                start,
                Some(nonce),
                None
            ));
        }

        if attempts >= config.max_attempts {

            return Ok(report(
                MiningStatus::AttemptLimit,
                attempts,
                start,
                Some(nonce),
                None
            ));
        }

        header[BlockHeader::NONCE_OFFSET..].copy_from_slice(&nonce.to_le_bytes());

        let hash = hash_header_bytes(&header);

        attempts += 1;

        // Plain target test: mine_at can also build deliberately invalid
        // (too easy) blocks for adversarial tests; consensus rejects them.
        if target.accepts(&hash) {

            candidate.nonce = nonce;

            candidate.hash = hash;

            candidate.verify_integrity()?;

            return Ok(report(
                MiningStatus::Found,
                attempts,
                start,
                nonce.checked_add(1),
                Some(candidate)
            ));
        }

        match nonce.checked_add(1) {

            Some(next) => nonce = next,

            None => {

                return Ok(report(
                    MiningStatus::NonceExhausted,
                    attempts,
                    start,
                    None,
                    None
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[cfg(not(feature = "hybride01"))]
    use crate::block::Coinbase;

    use crate::consensus::ConsensusState;

    #[cfg(not(feature = "hybride01"))]
    use crate::crypto::{
        create_output,
        generate_key,
        public_key,
        random_blinding,
    };

    use crate::money::{
        reward,
        UNIT,
    };

    fn template() -> Block {

        Block::new(
            94,
            [93; 32],
            100_600,
            EXPERIMENTAL_BITS
        )
    }

    fn rewarded_template() -> Block {

        let mut block = template();

        #[cfg(feature = "hybride01")]
        { let h = block.height; crate::hybride01::recompense(&mut block, [7; 32], reward(h)); }
        #[cfg(not(feature = "hybride01"))]
        {
        let key = generate_key();

        let blind = random_blinding();

        block.coinbase = Some(Coinbase {

            id: [0; 32],

            output: create_output(
                public_key(&key),
                reward(block.height),
                &blind
            ).unwrap(),

            range_proof: crate::crypto::prove_range(&[(reward(block.height), &blind)]).unwrap(),
            blinding: blind.to_bytes(),
        });
        }

        block
    }

    fn config(attempts: u64) -> MiningConfig {

        MiningConfig {

            max_attempts: attempts,

            max_duration: Duration::from_secs(10),
        }
    }

    fn nonwinning_template() -> Block {

        let mut block = template();

        block.seal().unwrap();

        while valid_work(
            &block.hash,
            block.bits
        ) {

            block.nonce += 1;

            block.hash =
                block.calculate_hash().unwrap();
        }

        block
    }

    fn mined() -> Block {

        mine(
            &template(),
            config(100_000),
            &AtomicBool::new(false)
        ).unwrap().block.unwrap()
    }

    #[test]
    fn pow_default_config_valid() {

        assert!(
            MiningConfig::default().validate().is_ok()
        );
    }

    #[test]
    fn pow_zero_attempts_rejected() {

        assert!(config(0).validate().is_err());
    }

    #[test]
    fn pow_excessive_attempts_rejected() {

        assert!(
            config(MAX_BATCH_ATTEMPTS + 1)
                .validate().is_err()
        );
    }

    #[test]
    fn pow_maximum_attempts_allowed() {

        assert!(
            config(MAX_BATCH_ATTEMPTS)
                .validate().is_ok()
        );
    }

    #[test]
    fn pow_zero_duration_rejected() {

        let mut cfg = config(100);

        cfg.max_duration = Duration::ZERO;

        assert!(cfg.validate().is_err());
    }

    #[test]
    fn pow_excessive_duration_rejected() {

        let mut cfg = config(100);

        cfg.max_duration =
            Duration::from_secs(61);

        assert!(cfg.validate().is_err());
    }

    #[test]
    fn pow_valid_work_found() {

        let result = mine(
            &template(),
            config(100_000),
            &AtomicBool::new(false)
        ).unwrap();

        assert_eq!(
            result.status,
            MiningStatus::Found
        );

        assert!(result.block.is_some());
    }

    #[test]
    fn pow_mined_block_integrity() {

        assert!(
            verify_mined_block(&mined()).is_ok()
        );
    }

    #[test]
    fn pow_real_sha256_work() {

        let block = mined();

        assert_eq!(block.hash[0], 0);

        assert_eq!(
            block.hash,
            block.calculate_hash().unwrap()
        );
    }

    #[test]
    fn pow_original_template_unchanged() {

        let block = rewarded_template();

        let before = block.canonical_bytes().unwrap();

        let old_hash = block.hash;

        mine(
            &block,
            config(100_000),
            &AtomicBool::new(false)
        ).unwrap();

        assert_eq!(
            block.canonical_bytes().unwrap(),
            before
        );

        assert_eq!(block.hash, old_hash);
    }

    #[test]
    fn pow_cancelled_before_start() {

        let result = mine(
            &template(),
            config(100_000),
            &AtomicBool::new(true)
        ).unwrap();

        assert_eq!(
            result.status,
            MiningStatus::Cancelled
        );

        assert_eq!(result.attempts, 0);

        assert!(result.block.is_none());
    }

    #[test]
    fn pow_cancelled_nonce_preserved() {

        let mut block = template();

        block.nonce = 1234;

        let result = mine(
            &block,
            config(100),
            &AtomicBool::new(true)
        ).unwrap();

        assert_eq!(
            result.next_nonce,
            Some(1234)
        );
    }

    #[test]
    fn pow_attempt_limit() {

        let result = mine(
            &nonwinning_template(),
            config(1),
            &AtomicBool::new(false)
        ).unwrap();

        assert_eq!(
            result.status,
            MiningStatus::AttemptLimit
        );

        assert_eq!(result.attempts, 1);

        assert!(result.block.is_none());
    }

    #[test]
    fn pow_resume_nonce() {

        let block = nonwinning_template();

        let result = mine(
            &block,
            config(1),
            &AtomicBool::new(false)
        ).unwrap();

        assert_eq!(
            result.next_nonce,
            Some(block.nonce + 1)
        );
    }

    #[test]
    fn pow_resume_mining() {

        let mut block = nonwinning_template();

        let first = mine(
            &block,
            config(1),
            &AtomicBool::new(false)
        ).unwrap();

        block.nonce = first.next_nonce.unwrap();

        let second = mine(
            &block,
            config(100_000),
            &AtomicBool::new(false)
        ).unwrap();

        assert_eq!(
            second.status,
            MiningStatus::Found
        );
    }

    #[test]
    fn pow_nonce_overflow_protected() {

        let mut block = template();

        block.nonce = u64::MAX;

        block.seal().unwrap();

        while valid_work(
            &block.hash,
            block.bits
        ) {

            block.timestamp += 1;

            block.seal().unwrap();
        }

        let result = mine(
            &block,
            config(10),
            &AtomicBool::new(false)
        ).unwrap();

        assert_eq!(
            result.status,
            MiningStatus::NonceExhausted
        );

        assert_eq!(result.attempts, 1);

        assert!(result.next_nonce.is_none());
    }

    #[test]
    fn pow_wrong_difficulty_rejected() {

        let mut block = template();

        block.bits = 1;

        assert!(
            mine(
                &block,
                config(100),
                &AtomicBool::new(false)
            ).is_err()
        );
    }

    #[test]
    fn pow_invalid_structure_rejected() {

        let mut block = template();

        block.height = 0;

        assert!(
            mine(
                &block,
                config(100),
                &AtomicBool::new(false)
            ).is_err()
        );
    }

    #[test]
    fn pow_forged_hash_rejected() {

        let mut block = mined();

        block.hash[31] ^= 1;

        assert!(
            verify_mined_block(&block).is_err()
        );
    }

    #[test]
    fn pow_modified_nonce_rejected() {

        let mut block = mined();

        block.nonce += 1;

        assert!(
            verify_mined_block(&block).is_err()
        );
    }

    #[test]
    fn pow_modified_parent_rejected() {

        let mut block = mined();

        block.previous[0] ^= 1;

        assert!(
            verify_mined_block(&block).is_err()
        );
    }

    #[test]
    fn pow_coinbase_preserved() {

        let mut block = rewarded_template();

        block.seal().unwrap();

        let expected =
            block.coinbase.as_ref().unwrap().id;

        let result = mine(
            &block,
            config(100_000),
            &AtomicBool::new(false)
        ).unwrap();

        let found = result.block.unwrap();

        assert_eq!(
            found.coinbase.as_ref().unwrap().id,
            expected
        );

        assert!(
            found.verify_coinbase(50 * UNIT).is_ok()
        );
    }

    #[test]
    fn pow_consensus_accepts_mined_block() {

        let mut state =
            ConsensusState::experimental_reference(
                [93; 32],
                100_000
            ).unwrap();

        let result = mine(
            &rewarded_template(),
            config(100_000),
            &AtomicBool::new(false)
        ).unwrap();

        let block = result.block.unwrap();

        state.apply_block(
            &block,
            block.timestamp
        ).unwrap();

        assert_eq!(state.height(), 94);

        assert_eq!(state.issued(), 4700 * UNIT);

        assert_eq!(state.work(), crate::difficulty::Work320::from_u128(256));
    }

    #[test]
    fn pow_zero_elapsed_safe() {

        let result = MiningReport {

            status: MiningStatus::Cancelled,

            attempts: 0,

            elapsed: Duration::ZERO,

            next_nonce: Some(0),

            block: None,
        };

        assert_eq!(
            result.hashes_per_second(),
            0.0
        );
    }

    #[test]
    fn pow_hashrate_calculation() {

        let result = MiningReport {

            status: MiningStatus::AttemptLimit,

            attempts: 2000,

            elapsed: Duration::from_secs(2),

            next_nonce: Some(2000),

            block: None,
        };

        assert_eq!(
            result.hashes_per_second(),
            1000.0
        );
    }

    #[test]
    fn pow_performance_report() {

        let block = rewarded_template();

        let result = mine(
            &block,
            config(100_000),
            &AtomicBool::new(false)
        ).unwrap();

        assert_eq!(
            result.status,
            MiningStatus::Found
        );

        println!("NOVBIT EXPERIMENTAL MINER");

        println!(
            "Compact difficulty: {:#010x}",
            block.bits
        );

        println!(
            "Attempts: {}",
            result.attempts
        );

        println!(
            "Elapsed: {:?}",
            result.elapsed
        );

        println!(
            "Hashrate: {:.2} H/s",
            result.hashes_per_second()
        );

        println!("Mining: OK");

        println!("Historical funds: NOT USED");

        println!("Mobile thermal protection: NOT TESTED");
    }
}



pub fn mine_for_consensus(
    template: &Block,
    state: &crate::consensus::ConsensusState,
    config: MiningConfig,
    stop: &AtomicBool
) -> Result<MiningReport, &'static str> {

    if Some(template.height) != state.height().checked_add(1) {
        return Err("incorrect height");
    }

    if template.previous != state.tip() {
        return Err("incorrect previous block");
    }

    if template.timestamp <= state.timestamp() {
        return Err("non increasing timestamp");
    }

    mine_at(
        template,
        state.next_bits(),
        config,
        stop
    )
}
