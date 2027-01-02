use crate::quantum_pow::{
    valid_bits,
    expected_work,
    MIN_BITS,
    MAX_BITS,
    INITIAL_BITS,
};

pub const TARGET_SECONDS: u64 = 600;
pub const ADJUST_INTERVAL: u64 = 10;
pub const TARGET_WINDOW: u64 =
    TARGET_SECONDS * ADJUST_INTERVAL;

pub const MAX_FUTURE_SECONDS: u64 = 120;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DifficultyState {
    height: u64,
    bits: u32,
    last_timestamp: u64,
    window_start: u64,
    window_blocks: u64,
    total_work: u128,
}

pub fn adjusted_bits(
    bits: u32,
    elapsed: u64,
) -> Result<u32, &'static str> {

    if !valid_bits(bits) {
        return Err("invalid difficulty");
    }

    if elapsed == 0 {
        return Err("invalid elapsed time");
    }

    if elapsed <= TARGET_WINDOW / 2 {
        return Ok(
            bits.saturating_add(1).min(MAX_BITS)
        );
    }

    if elapsed >= TARGET_WINDOW * 2 {
        return Ok(
            bits.saturating_sub(1).max(MIN_BITS)
        );
    }

    Ok(bits)
}

impl DifficultyState {

    pub fn new(
        checkpoint_height: u64,
        timestamp: u64,
        bits: u32,
    ) -> Result<Self, &'static str> {

        if timestamp == 0 {
            return Err("invalid timestamp");
        }

        if !valid_bits(bits) {
            return Err("invalid difficulty");
        }

        Ok(Self {
            height: checkpoint_height,
            bits,
            last_timestamp: timestamp,
            window_start: timestamp,
            window_blocks: 0,
            total_work: 0,
        })
    }

    pub fn experimental(
        timestamp: u64,
    ) -> Result<Self, &'static str> {
        Self::new(0, timestamp, INITIAL_BITS)
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn next_bits(&self) -> u32 {
        self.bits
    }

    pub fn timestamp(&self) -> u64 {
        self.last_timestamp
    }

    pub fn window_blocks(&self) -> u64 {
        self.window_blocks
    }

    pub fn total_work(&self) -> u128 {
        self.total_work
    }

    pub fn accept(
        &mut self,
        height: u64,
        timestamp: u64,
        bits: u32,
        now: u64,
    ) -> Result<(), &'static str> {

        let next_height = self.height
            .checked_add(1)
            .ok_or("height overflow")?;

        if height != next_height {
            return Err("invalid height");
        }

        if bits != self.bits || !valid_bits(bits) {
            return Err("unexpected difficulty");
        }

        if timestamp <= self.last_timestamp {
            return Err("non increasing timestamp");
        }

        if now == 0 {
            return Err("invalid reference time");
        }

        if timestamp > now.saturating_add(
            MAX_FUTURE_SECONDS
        ) {
            return Err("future timestamp");
        }

        let mut candidate = self.clone();

        candidate.total_work = candidate.total_work
            .checked_add(expected_work(bits)?)
            .ok_or("work overflow")?;

        candidate.height = height;
        candidate.last_timestamp = timestamp;

        candidate.window_blocks = candidate.window_blocks
            .checked_add(1)
            .ok_or("window overflow")?;

        if candidate.window_blocks == ADJUST_INTERVAL {

            let elapsed = timestamp
                .checked_sub(candidate.window_start)
                .ok_or("invalid window")?;

            candidate.bits = adjusted_bits(
                candidate.bits,
                elapsed,
            )?;

            candidate.window_start = timestamp;
            candidate.window_blocks = 0;
        }

        *self = candidate;

        Ok(())
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    const START: u64 = 100_000;

    fn fixture() -> DifficultyState {
        DifficultyState::experimental(START).unwrap()
    }

    fn advance(
        state: &mut DifficultyState,
        count: u64,
        interval: u64,
    ) {
        for _ in 0..count {

            let height = state.height() + 1;
            let timestamp = state.timestamp() + interval;
            let bits = state.next_bits();

            state.accept(
                height,
                timestamp,
                bits,
                timestamp,
            ).unwrap();
        }
    }

    #[test]
    fn difficulty_01_initial() {
        let s = fixture();
        assert_eq!(s.height(), 0);
        assert_eq!(s.next_bits(), 8);
        assert_eq!(s.total_work(), 0);
    }

    #[test]
    fn difficulty_02_zero_timestamp() {
        assert!(DifficultyState::experimental(0).is_err());
    }

    #[test]
    fn difficulty_03_zero_bits() {
        assert!(DifficultyState::new(0, START, 0).is_err());
    }

    #[test]
    fn difficulty_04_excessive_bits() {
        assert!(DifficultyState::new(
            0, START, MAX_BITS + 1
        ).is_err());
    }

    #[test]
    fn difficulty_05_target() {
        assert_eq!(TARGET_WINDOW, 6000);
    }

    #[test]
    fn difficulty_06_fast_window() {
        assert_eq!(adjusted_bits(8, 3000).unwrap(), 9);
    }

    #[test]
    fn difficulty_07_normal_window() {
        assert_eq!(adjusted_bits(8, 6000).unwrap(), 8);
    }

    #[test]
    fn difficulty_08_slow_window() {
        assert_eq!(adjusted_bits(8, 12000).unwrap(), 7);
    }

    #[test]
    fn difficulty_09_fast_boundary() {
        assert_eq!(adjusted_bits(8, 3001).unwrap(), 8);
    }

    #[test]
    fn difficulty_10_slow_boundary() {
        assert_eq!(adjusted_bits(8, 11999).unwrap(), 8);
    }

    #[test]
    fn difficulty_11_upper_limit() {
        assert_eq!(
            adjusted_bits(MAX_BITS, 1).unwrap(),
            MAX_BITS
        );
    }

    #[test]
    fn difficulty_12_lower_limit() {
        assert_eq!(
            adjusted_bits(MIN_BITS, 12000).unwrap(),
            MIN_BITS
        );
    }

    #[test]
    fn difficulty_13_zero_elapsed() {
        assert!(adjusted_bits(8, 0).is_err());
    }

    #[test]
    fn difficulty_14_invalid_adjustment() {
        assert!(adjusted_bits(0, 6000).is_err());
    }

    #[test]
    fn difficulty_15_first_block() {
        let mut s = fixture();
        advance(&mut s, 1, 600);
        assert_eq!(s.height(), 1);
        assert_eq!(s.window_blocks(), 1);
        assert_eq!(s.total_work(), 256);
    }

    #[test]
    fn difficulty_16_no_early_adjustment() {
        let mut s = fixture();
        advance(&mut s, 9, 1);
        assert_eq!(s.next_bits(), 8);
    }

    #[test]
    fn difficulty_17_fast_adjustment() {
        let mut s = fixture();
        advance(&mut s, 10, 300);
        assert_eq!(s.next_bits(), 9);
        assert_eq!(s.window_blocks(), 0);
    }

    #[test]
    fn difficulty_18_slow_adjustment() {
        let mut s = fixture();
        advance(&mut s, 10, 1200);
        assert_eq!(s.next_bits(), 7);
    }

    #[test]
    fn difficulty_19_stable_adjustment() {
        let mut s = fixture();
        advance(&mut s, 10, 600);
        assert_eq!(s.next_bits(), 8);
    }

    #[test]
    fn difficulty_20_multiple_windows() {
        let mut s = fixture();
        advance(&mut s, 20, 100);
        assert_eq!(s.next_bits(), 10);
        assert_eq!(s.total_work(), 7680);
    }

    #[test]
    fn difficulty_21_wrong_height() {
        let mut s = fixture();
        let old = s.clone();

        assert!(s.accept(
            2, START + 600, 8, START + 600
        ).is_err());

        assert_eq!(s, old);
    }

    #[test]
    fn difficulty_22_wrong_bits() {
        let mut s = fixture();
        let old = s.clone();

        assert!(s.accept(
            1, START + 600, 7, START + 600
        ).is_err());

        assert_eq!(s, old);
    }

    #[test]
    fn difficulty_23_equal_timestamp() {
        let mut s = fixture();
        let old = s.clone();

        assert!(s.accept(
            1, START, 8, START
        ).is_err());

        assert_eq!(s, old);
    }

    #[test]
    fn difficulty_24_old_timestamp() {
        let mut s = fixture();

        assert!(s.accept(
            1, START - 1, 8, START
        ).is_err());
    }

    #[test]
    fn difficulty_25_future_timestamp() {
        let mut s = fixture();
        let old = s.clone();

        assert!(s.accept(
            1, START + 121, 8, START
        ).is_err());

        assert_eq!(s, old);
    }

    #[test]
    fn difficulty_26_future_boundary() {
        let mut s = fixture();

        assert!(s.accept(
            1, START + 120, 8, START
        ).is_ok());
    }

    #[test]
    fn difficulty_27_zero_reference_time() {
        let mut s = fixture();

        assert!(s.accept(
            1, START + 1, 8, 0
        ).is_err());
    }

    #[test]
    fn difficulty_28_height_overflow() {
        let mut s = DifficultyState::new(
            u64::MAX, START, 8
        ).unwrap();

        let old = s.clone();

        assert!(s.accept(
            0, START + 1, 8, START + 1
        ).is_err());

        assert_eq!(s, old);
    }

    #[test]
    fn difficulty_29_work_overflow() {
        let mut s = fixture();
        s.total_work = u128::MAX;

        let old = s.clone();

        assert!(s.accept(
            1, START + 1, 8, START + 1
        ).is_err());

        assert_eq!(s, old);
    }

    #[test]
    fn difficulty_30_next_window_bits() {
        let mut s = fixture();
        advance(&mut s, 10, 300);

        let old = s.clone();

        assert!(s.accept(
            11,
            s.timestamp() + 600,
            8,
            s.timestamp() + 600,
        ).is_err());

        assert_eq!(s, old);

        advance(&mut s, 1, 600);

        assert_eq!(s.total_work(), 3072);
    }

    #[test]
    fn difficulty_31_maximum_window() {
        let mut s = DifficultyState::new(
            0, START, MAX_BITS
        ).unwrap();

        advance(&mut s, 10, 1);

        assert_eq!(s.next_bits(), MAX_BITS);
    }

    #[test]
    fn difficulty_32_minimum_window() {
        let mut s = DifficultyState::new(
            0, START, MIN_BITS
        ).unwrap();

        advance(&mut s, 10, 1200);

        assert_eq!(s.next_bits(), MIN_BITS);
    }

    #[test]
    fn difficulty_33_deterministic_state() {
        let mut a = fixture();
        let mut b = fixture();

        advance(&mut a, 30, 200);
        advance(&mut b, 30, 200);

        assert_eq!(a, b);
    }

    #[test]
    fn difficulty_34_window_reset() {
        let mut s = fixture();

        advance(&mut s, 10, 300);
        advance(&mut s, 10, 600);

        assert_eq!(s.next_bits(), 9);
        assert_eq!(s.window_blocks(), 0);
    }

    #[test]
    fn difficulty_35_checkpoint() {
        let mut s = DifficultyState::new(
            93, START, 8
        ).unwrap();

        advance(&mut s, 10, 600);

        assert_eq!(s.height(), 103);
        assert_eq!(s.next_bits(), 8);
    }

    #[test]
    fn difficulty_36_performance() {
        let mut s = fixture();
        let start = std::time::Instant::now();

        advance(&mut s, 1000, 600);

        assert_eq!(s.height(), 1000);
        assert_eq!(s.next_bits(), 8);
        assert_eq!(s.total_work(), 256000);

        println!(
            "1000 difficulty updates: {:?}",
            start.elapsed()
        );

        println!("Dynamic difficulty: OK");
        println!("Historical funds: NOT USED");
        println!("Consensus integration: PENDING");
    }
}