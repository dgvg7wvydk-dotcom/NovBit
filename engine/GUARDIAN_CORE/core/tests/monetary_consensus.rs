const UNIT: u64 = 100_000_000;
const MAX: u64 = 21_000_000 * UNIT;
const INITIAL_REWARD: u64 = 50 * UNIT;
const HALVING: u64 = 210_000;

const HISTORICAL_HEIGHT: u64 = 93;
const HISTORICAL_SUPPLY: u64 = 4650 * UNIT;

fn reward(height: u64) -> u64 {
    if height == 0 {
        return 0;
    }

    let halvings = height / HALVING;

    if halvings >= 64 {
        return 0;
    }

    INITIAL_REWARD >> halvings
}

fn theoretical_supply() -> u64 {
    let mut total = 0u64;
    let mut amount = INITIAL_REWARD;
    let mut period = 0u64;

    while amount > 0 {
        let blocks = if period == 0 {
            HALVING - 1
        } else {
            HALVING
        };

        total += amount * blocks;
        amount >>= 1;
        period += 1;
    }

    total
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MonetaryState {
    height: u64,
    issued: u64,
}

#[derive(Debug, PartialEq, Eq)]
enum MonetaryError {
    InvalidHeight,
    InvalidReward,
    InvalidFees,
    SupplyLimit,
    Overflow,
}

impl MonetaryState {

    fn historical() -> Self {
        Self {
            height: HISTORICAL_HEIGHT,
            issued: HISTORICAL_SUPPLY,
        }
    }

    // Fees must come from already validated transactions.
    fn apply_block(
        &mut self,
        height: u64,
        coinbase: u64,
        verified_fees: u64,
    ) -> Result<(), MonetaryError> {

        let next = self.height.checked_add(1)
            .ok_or(MonetaryError::Overflow)?;

        if height != next {
            return Err(MonetaryError::InvalidHeight);
        }

        if verified_fees > self.issued {
            return Err(MonetaryError::InvalidFees);
        }

        let subsidy = reward(height);

        let allowed = subsidy.checked_add(verified_fees)
            .ok_or(MonetaryError::Overflow)?;

        if coinbase != allowed {
            return Err(MonetaryError::InvalidReward);
        }

        let new_supply = self.issued.checked_add(subsidy)
            .ok_or(MonetaryError::Overflow)?;

        if new_supply > MAX {
            return Err(MonetaryError::SupplyLimit);
        }

        self.height = height;
        self.issued = new_supply;

        Ok(())
    }
}

#[test]
fn historical_height() {
    assert_eq!(MonetaryState::historical().height, 93);
}

#[test]
fn historical_supply() {
    assert_eq!(
        MonetaryState::historical().issued,
        4650 * UNIT
    );
}

#[test]
fn genesis_reward() {
    assert_eq!(reward(0), 0);
}

#[test]
fn initial_reward() {
    assert_eq!(reward(1), 50 * UNIT);
}

#[test]
fn activation_reward() {
    assert_eq!(reward(94), 50 * UNIT);
}

#[test]
fn before_halving() {
    assert_eq!(reward(209_999), 50 * UNIT);
}

#[test]
fn first_halving() {
    assert_eq!(reward(210_000), 25 * UNIT);
}

#[test]
fn second_halving() {
    assert_eq!(reward(420_000), 1_250_000_000);
}

#[test]
fn third_halving() {
    assert_eq!(reward(630_000), 625_000_000);
}

#[test]
fn final_positive_reward() {
    assert_eq!(reward(6_929_999), 1);
}

#[test]
fn final_zero_reward() {
    assert_eq!(reward(6_930_000), 0);
}

#[test]
fn extreme_height() {
    assert_eq!(reward(u64::MAX), 0);
}

#[test]
fn theoretical_supply_below_cap() {
    assert!(theoretical_supply() <= MAX);
}

#[test]
fn exact_theoretical_supply() {
    assert_eq!(
        theoretical_supply(),
        2_099_994_997_690_000
    );
}

#[test]
fn valid_new_block() {
    let mut s = MonetaryState::historical();

    assert!(s.apply_block(94, 50 * UNIT, 0).is_ok());

    assert_eq!(s.height, 94);
    assert_eq!(s.issued, 4700 * UNIT);
}

#[test]
fn excessive_coinbase() {
    let mut s = MonetaryState::historical();

    assert_eq!(
        s.apply_block(94, 51 * UNIT, 0),
        Err(MonetaryError::InvalidReward)
    );
}

#[test]
fn insufficient_coinbase() {
    let mut s = MonetaryState::historical();

    assert!(s.apply_block(94, 49 * UNIT, 0).is_err());
}

#[test]
fn fees_are_not_new_money() {
    let mut s = MonetaryState::historical();

    assert!(s.apply_block(94, 51 * UNIT, UNIT).is_ok());

    assert_eq!(s.issued, 4700 * UNIT);
}

#[test]
fn invalid_fee_total() {
    let mut s = MonetaryState::historical();

    assert_eq!(
        s.apply_block(94, 0, HISTORICAL_SUPPLY + 1),
        Err(MonetaryError::InvalidFees)
    );
}

#[test]
fn repeated_block() {
    let mut s = MonetaryState::historical();

    s.apply_block(94, 50 * UNIT, 0).unwrap();

    assert!(s.apply_block(94, 50 * UNIT, 0).is_err());
}

#[test]
fn skipped_height() {
    let mut s = MonetaryState::historical();

    assert!(s.apply_block(95, 50 * UNIT, 0).is_err());
}

#[test]
fn supply_limit_rejected() {
    let mut s = MonetaryState {
        height: 93,
        issued: MAX,
    };

    assert_eq!(
        s.apply_block(94, 50 * UNIT, 0),
        Err(MonetaryError::SupplyLimit)
    );
}

#[test]
fn atomic_rejection() {
    let mut s = MonetaryState::historical();
    let before = s.clone();

    assert!(s.apply_block(94, 100 * UNIT, 0).is_err());

    assert_eq!(s, before);
}

#[test]
fn multiple_blocks() {
    let mut s = MonetaryState::historical();

    for h in 94..=193 {
        s.apply_block(h, reward(h), 0).unwrap();
    }

    assert_eq!(s.height, 193);
    assert_eq!(s.issued, 9650 * UNIT);
}

#[test]
fn halving_transition() {
    let mut s = MonetaryState {
        height: 209_999,
        issued: 209_999 * INITIAL_REWARD,
    };

    assert!(s.apply_block(210_000, 25 * UNIT, 0).is_ok());
}

#[test]
fn no_subsidy_after_final_halving() {
    let mut s = MonetaryState {
        height: 6_929_999,
        issued: theoretical_supply(),
    };

    assert!(s.apply_block(6_930_000, 0, 0).is_ok());

    assert_eq!(s.issued, theoretical_supply());
}

#[test]
fn fees_after_final_halving() {
    let mut s = MonetaryState {
        height: 6_929_999,
        issued: theoretical_supply(),
    };

    assert!(s.apply_block(6_930_000, UNIT, UNIT).is_ok());

    assert_eq!(s.issued, theoretical_supply());
}

#[test]
fn height_overflow() {
    let mut s = MonetaryState {
        height: u64::MAX,
        issued: MAX,
    };

    assert_eq!(
        s.apply_block(0, 0, 0),
        Err(MonetaryError::Overflow)
    );
}

#[test]
fn monetary_report() {
    println!("Maximum supply units: {}", MAX);
    println!("Historical supply units: {}", HISTORICAL_SUPPLY);
    println!("Theoretical supply units: {}", theoretical_supply());
    println!(
        "Remaining theoretical issuance units: {}",
        theoretical_supply() - HISTORICAL_SUPPLY
    );
    println!("Activation height: 94");
    println!("Halving interval: {}", HALVING);
}
