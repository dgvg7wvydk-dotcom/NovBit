use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};

pub type Id = [u8; 32];

pub const MIN_BITS: u32 = 1;
pub const MAX_BITS: u32 = 32;
pub const INITIAL_BITS: u32 = 8;
pub const MAX_ATTEMPTS: u64 = 100_000;

const DOMAIN: &[u8] =
    b"NOVBIT-QUANTUM-POW-EXPERIMENTAL-V1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkHeader {
    pub chain_id: Id,
    pub block_id: Id,
    pub bits: u32,
    pub nonce: u64,
}

pub fn valid_bits(bits: u32) -> bool {
    (MIN_BITS..=MAX_BITS).contains(&bits)
}

pub fn leading_zero_bits(hash: &Id) -> u32 {
    let mut total = 0;

    for byte in hash {
        total += byte.leading_zeros();

        if *byte != 0 {
            break;
        }
    }

    total
}

pub fn meets_target(hash: &Id, bits: u32) -> bool {
    valid_bits(bits) && leading_zero_bits(hash) >= bits
}

pub fn expected_work(bits: u32)
    -> Result<u128, &'static str>
{
    if !valid_bits(bits) {
        return Err("invalid difficulty");
    }

    Ok(1u128 << bits)
}

pub fn cumulative_work(current: u128, bits: u32)
    -> Result<u128, &'static str>
{
    current.checked_add(expected_work(bits)?)
        .ok_or("work overflow")
}

impl WorkHeader {
    pub fn hash(&self) -> Result<Id, &'static str> {

        if self.chain_id == [0; 32] {
            return Err("invalid chain");
        }

        if self.block_id == [0; 32] {
            return Err("invalid block");
        }

        if !valid_bits(self.bits) {
            return Err("invalid difficulty");
        }

        let mut h = Sha256::new();

        h.update(DOMAIN);
        h.update(self.chain_id);
        h.update(self.block_id);
        h.update(self.bits.to_le_bytes());
        h.update(self.nonce.to_le_bytes());

        Ok(h.finalize().into())
    }
}

pub fn verify_work(
    header: &WorkHeader,
    chain: &Id,
    block: &Id,
    expected_bits: u32,
) -> bool {

    if &header.chain_id != chain ||
       &header.block_id != block ||
       header.bits != expected_bits {
        return false;
    }

    match header.hash() {
        Ok(hash) => meets_target(&hash, expected_bits),
        Err(_) => false,
    }
}

pub fn search(
    header: &WorkHeader,
    attempts: u64,
    cancelled: &AtomicBool,
) -> Result<Option<WorkHeader>, &'static str> {

    if attempts == 0 || attempts > MAX_ATTEMPTS {
        return Err("invalid attempt limit");
    }

    header.hash()?;

    let mut candidate = header.clone();

    for _ in 0..attempts {

        if cancelled.load(Ordering::Relaxed) {
            return Ok(None);
        }

        if meets_target(&candidate.hash()?, candidate.bits) {
            return Ok(Some(candidate));
        }

        match candidate.nonce.checked_add(1) {
            Some(next) => candidate.nonce = next,
            None => return Ok(None),
        }
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> WorkHeader {
        WorkHeader {
            chain_id: [42; 32],
            block_id: [7; 32],
            bits: INITIAL_BITS,
            nonce: 0,
        }
    }

    fn mined() -> WorkHeader {
        search(
            &fixture(),
            MAX_ATTEMPTS,
            &AtomicBool::new(false),
        ).unwrap().unwrap()
    }

    #[test]
    fn pow_01_zero_hash() {
        assert_eq!(leading_zero_bits(&[0; 32]), 256);
    }

    #[test]
    fn pow_02_full_hash() {
        assert_eq!(leading_zero_bits(&[255; 32]), 0);
    }

    #[test]
    fn pow_03_partial_byte() {
        let mut h = [255; 32];
        h[0] = 1;
        assert_eq!(leading_zero_bits(&h), 7);
    }

    #[test]
    fn pow_04_multiple_bytes() {
        let mut h = [255; 32];
        h[0] = 0;
        h[1] = 1;
        assert_eq!(leading_zero_bits(&h), 15);
    }

    #[test]
    fn pow_05_minimum_bits() {
        assert!(valid_bits(MIN_BITS));
    }

    #[test]
    fn pow_06_maximum_bits() {
        assert!(valid_bits(MAX_BITS));
    }

    #[test]
    fn pow_07_zero_bits() {
        assert!(!valid_bits(0));
    }

    #[test]
    fn pow_08_excessive_bits() {
        assert!(!valid_bits(MAX_BITS + 1));
    }

    #[test]
    fn pow_09_target_boundary() {
        let mut h = [255; 32];
        h[0] = 0;
        assert!(meets_target(&h, 8));
        assert!(!meets_target(&h, 9));
    }

    #[test]
    fn pow_10_invalid_target() {
        assert!(!meets_target(&[0; 32], 0));
    }

    #[test]
    fn pow_11_expected_work() {
        assert_eq!(expected_work(8).unwrap(), 256);
    }

    #[test]
    fn pow_12_maximum_work() {
        assert_eq!(
            expected_work(32).unwrap(),
            4_294_967_296
        );
    }

    #[test]
    fn pow_13_invalid_work() {
        assert!(expected_work(33).is_err());
    }

    #[test]
    fn pow_14_cumulative_work() {
        assert_eq!(cumulative_work(256, 8).unwrap(), 512);
    }

    #[test]
    fn pow_15_work_overflow() {
        assert!(cumulative_work(u128::MAX, 8).is_err());
    }

    #[test]
    fn pow_16_deterministic_hash() {
        let h = fixture();
        assert_eq!(
            h.hash().unwrap(),
            h.clone().hash().unwrap()
        );
    }

    #[test]
    fn pow_17_nonce_binding() {
        let h = fixture();
        let mut other = h.clone();
        other.nonce += 1;
        assert_ne!(h.hash().unwrap(), other.hash().unwrap());
    }

    #[test]
    fn pow_18_chain_binding() {
        let h = fixture();
        let mut other = h.clone();
        other.chain_id[0] ^= 1;
        assert_ne!(h.hash().unwrap(), other.hash().unwrap());
    }

    #[test]
    fn pow_19_block_binding() {
        let h = fixture();
        let mut other = h.clone();
        other.block_id[0] ^= 1;
        assert_ne!(h.hash().unwrap(), other.hash().unwrap());
    }

    #[test]
    fn pow_20_difficulty_binding() {
        let h = fixture();
        let mut other = h.clone();
        other.bits += 1;
        assert_ne!(h.hash().unwrap(), other.hash().unwrap());
    }

    #[test]
    fn pow_21_invalid_chain() {
        let mut h = fixture();
        h.chain_id = [0; 32];
        assert!(h.hash().is_err());
    }

    #[test]
    fn pow_22_invalid_block() {
        let mut h = fixture();
        h.block_id = [0; 32];
        assert!(h.hash().is_err());
    }

    #[test]
    fn pow_23_valid_mining() {
        let h = mined();

        assert!(verify_work(
            &h, &[42; 32], &[7; 32], INITIAL_BITS
        ));
    }

    #[test]
    fn pow_24_wrong_chain() {
        assert!(!verify_work(
            &mined(), &[43; 32], &[7; 32], INITIAL_BITS
        ));
    }

    #[test]
    fn pow_25_wrong_block() {
        assert!(!verify_work(
            &mined(), &[42; 32], &[8; 32], INITIAL_BITS
        ));
    }

    #[test]
    fn pow_26_wrong_difficulty() {
        assert!(!verify_work(
            &mined(), &[42; 32], &[7; 32], INITIAL_BITS + 1
        ));
    }

    #[test]
    fn pow_27_cancelled_search() {
        assert!(search(
            &fixture(), 100, &AtomicBool::new(true)
        ).unwrap().is_none());
    }

    #[test]
    fn pow_28_attempt_limits() {
        let stop = AtomicBool::new(false);

        assert!(search(&fixture(), 0, &stop).is_err());

        assert!(search(
            &fixture(), MAX_ATTEMPTS + 1, &stop
        ).is_err());
    }

    #[test]
    fn pow_29_nonce_boundary() {
        let mut h = fixture();
        h.nonce = u64::MAX;

        let result = search(
            &h, 2, &AtomicBool::new(false)
        ).unwrap();

        if let Some(found) = result {
            assert_eq!(found.nonce, u64::MAX);
            assert!(meets_target(
                &found.hash().unwrap(), found.bits
            ));
        } else {
            assert!(!meets_target(
                &h.hash().unwrap(), h.bits
            ));
        }
    }

    #[test]
    fn pow_30_performance() {
        let start = std::time::Instant::now();
        let h = mined();

        println!("Experimental mining: {:?}", start.elapsed());
        println!("Valid nonce: {}", h.nonce);

        let start = std::time::Instant::now();

        assert!(verify_work(
            &h, &[42; 32], &[7; 32], INITIAL_BITS
        ));

        println!("Work verification: {:?}", start.elapsed());
        println!("Historical funds: NOT USED");
        println!("Experimental proof of work: OK");
    }
}