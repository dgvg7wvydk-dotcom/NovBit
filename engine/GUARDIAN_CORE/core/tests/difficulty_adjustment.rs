
const TARGET_SECONDS: u64 = 600;
const ADJUST_INTERVAL: u64 = 10;
const MIN_BITS: u32 = 1;
const MAX_BITS: u32 = 16;
const MAX_FUTURE_SECONDS: u64 = 120;

fn next_difficulty(
    current: u32,
    elapsed: u64
) -> Result<u32, &'static str> {

    if !(MIN_BITS..=MAX_BITS).contains(&current) {
        return Err("Invalid difficulty");
    }

    if elapsed == 0 {
        return Err("Invalid elapsed time");
    }

    let target = TARGET_SECONDS * ADJUST_INTERVAL;

    if elapsed <= target / 2 {
        Ok(current.saturating_add(1).min(MAX_BITS))
    } else if elapsed >= target * 2 {
        Ok(current.saturating_sub(1).max(MIN_BITS))
    } else {
        Ok(current)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DifficultyState {
    height: u64,
    bits: u32,
    last_time: u64,
    window_start: u64,
    blocks: u64,
}

impl DifficultyState {

    fn new(height: u64, bits: u32, time: u64)
        -> Result<Self, &'static str>
    {
        if !(MIN_BITS..=MAX_BITS).contains(&bits) {
            return Err("Invalid difficulty");
        }

        if time == 0 {
            return Err("Invalid timestamp");
        }

        Ok(Self {
            height,
            bits,
            last_time: time,
            window_start: time,
            blocks: 0,
        })
    }

    fn accept(
        &mut self,
        height: u64,
        timestamp: u64,
        claimed_bits: u32,
        now: u64
    ) -> Result<(), &'static str> {

        let mut candidate = self.clone();

        if self.height.checked_add(1) != Some(height) {
            return Err("Invalid height");
        }

        if claimed_bits != self.bits {
            return Err("Wrong difficulty");
        }

        if timestamp <= self.last_time {
            return Err("Non-increasing timestamp");
        }

        if timestamp > now.saturating_add(MAX_FUTURE_SECONDS) {
            return Err("Future timestamp");
        }

        candidate.height = height;
        candidate.last_time = timestamp;
        candidate.blocks += 1;

        if candidate.blocks == ADJUST_INTERVAL {

            let elapsed = timestamp
                .checked_sub(candidate.window_start)
                .ok_or("Invalid window")?;

            candidate.bits = next_difficulty(
                candidate.bits,
                elapsed
            )?;

            candidate.window_start = timestamp;
            candidate.blocks = 0;
        }

        *self = candidate;

        Ok(())
    }
}

fn fixture() -> DifficultyState {
    DifficultyState::new(93, 8, 100_000).unwrap()
}

fn advance(
    state: &mut DifficultyState,
    count: u64,
    seconds: u64
) {
    for _ in 0..count {

        let height = state.height + 1;
        let time = state.last_time + seconds;
        let bits = state.bits;

        state.accept(
            height, time, bits, time
        ).unwrap();
    }
}

#[test]
fn difficulty_normal_speed() {
    assert_eq!(next_difficulty(8, 6000), Ok(8));
}

#[test]
fn difficulty_fast_blocks() {
    assert_eq!(next_difficulty(8, 3000), Ok(9));
}

#[test]
fn difficulty_slow_blocks() {
    assert_eq!(next_difficulty(8, 12000), Ok(7));
}

#[test]
fn difficulty_upper_limit() {
    assert_eq!(next_difficulty(16, 1), Ok(16));
}

#[test]
fn difficulty_lower_limit() {
    assert_eq!(next_difficulty(1, 99999), Ok(1));
}

#[test]
fn difficulty_invalid_zero_bits() {
    assert!(next_difficulty(0, 6000).is_err());
}

#[test]
fn difficulty_invalid_excessive_bits() {
    assert!(next_difficulty(17, 6000).is_err());
}

#[test]
fn difficulty_zero_elapsed() {
    assert!(next_difficulty(8, 0).is_err());
}

#[test]
fn difficulty_extreme_elapsed() {
    assert_eq!(next_difficulty(8, u64::MAX), Ok(7));
}

#[test]
fn difficulty_no_excessive_increase() {
    assert_eq!(next_difficulty(8, 1), Ok(9));
}

#[test]
fn difficulty_no_excessive_decrease() {
    assert_eq!(next_difficulty(8, 999999), Ok(7));
}

#[test]
fn difficulty_threshold_fast() {
    assert_eq!(next_difficulty(8, 3001), Ok(8));
}

#[test]
fn difficulty_threshold_slow() {
    assert_eq!(next_difficulty(8, 11999), Ok(8));
}

#[test]
fn difficulty_before_adjustment() {
    let mut state = fixture();

    advance(&mut state, 9, 60);

    assert_eq!(state.bits, 8);
    assert_eq!(state.blocks, 9);
}

#[test]
fn difficulty_adjustment_at_ten() {
    let mut state = fixture();

    advance(&mut state, 10, 300);

    assert_eq!(state.bits, 9);
    assert_eq!(state.blocks, 0);
}

#[test]
fn difficulty_stable_network() {
    let mut state = fixture();

    advance(&mut state, 100, 600);

    assert_eq!(state.bits, 8);
    assert_eq!(state.height, 193);
}

#[test]
fn difficulty_increasing_hashrate() {
    let mut state = fixture();

    advance(&mut state, 30, 60);

    assert_eq!(state.bits, 11);
}

#[test]
fn difficulty_decreasing_hashrate() {
    let mut state = fixture();

    advance(&mut state, 30, 1800);

    assert_eq!(state.bits, 5);
}

#[test]
fn difficulty_wrong_claim_rejected() {
    let mut state = fixture();

    assert!(state.accept(
        94, 100600, 1, 100600
    ).is_err());
}

#[test]
fn difficulty_repeated_height_rejected() {
    let mut state = fixture();

    assert!(state.accept(
        93, 100600, 8, 100600
    ).is_err());
}

#[test]
fn difficulty_skipped_height_rejected() {
    let mut state = fixture();

    assert!(state.accept(
        95, 100600, 8, 100600
    ).is_err());
}

#[test]
fn difficulty_old_timestamp_rejected() {
    let mut state = fixture();

    assert!(state.accept(
        94, 99999, 8, 100600
    ).is_err());
}

#[test]
fn difficulty_equal_timestamp_rejected() {
    let mut state = fixture();

    assert!(state.accept(
        94, 100000, 8, 100600
    ).is_err());
}

#[test]
fn difficulty_future_timestamp_rejected() {
    let mut state = fixture();

    assert!(state.accept(
        94, 101000, 8, 100600
    ).is_err());
}

#[test]
fn difficulty_future_boundary_accepted() {
    let mut state = fixture();

    assert!(state.accept(
        94, 100720, 8, 100600
    ).is_ok());
}

#[test]
fn difficulty_atomic_rejection() {
    let mut state = fixture();
    let before = state.clone();

    assert!(state.accept(
        94, 99999, 8, 100600
    ).is_err());

    assert_eq!(state, before);
}

#[test]
fn difficulty_branch_isolation() {
    let mut first = fixture();
    let mut second = first.clone();

    advance(&mut first, 10, 300);
    advance(&mut second, 10, 1200);

    assert_eq!(first.bits, 9);
    assert_eq!(second.bits, 7);
}

#[test]
fn difficulty_new_window() {
    let mut state = fixture();

    advance(&mut state, 10, 300);

    assert_eq!(state.window_start, state.last_time);

    advance(&mut state, 10, 600);

    assert_eq!(state.bits, 9);
}

#[test]
fn difficulty_height_overflow() {
    let mut state = DifficultyState::new(
        u64::MAX, 8, 100000
    ).unwrap();

    assert!(state.accept(
        0, 100600, 8, 100600
    ).is_err());
}

#[test]
fn difficulty_old_bits_after_adjustment() {
    let mut state = fixture();

    advance(&mut state, 10, 300);

    let height = state.height + 1;
    let time = state.last_time + 600;

    assert!(state.accept(
        height, time, 8, time
    ).is_err());

    assert!(state.accept(
        height, time, 9, time
    ).is_ok());
}

#[test]
fn difficulty_simulation_report() {
    let mut state = fixture();

    println!("Initial difficulty: {}", state.bits);

    advance(&mut state, 10, 300);
    println!("Fast network: {}", state.bits);

    advance(&mut state, 10, 600);
    println!("Stable network: {}", state.bits);

    advance(&mut state, 10, 1200);
    println!("Slow network: {}", state.bits);

    assert_eq!(state.bits, 8);
}

