pub const UNIT: u64 = 100_000_000;
pub const MAX_SUPPLY: u64 = 21_000_000 * UNIT;
pub const INITIAL_REWARD: u64 = 50 * UNIT;
pub const HALVING_INTERVAL: u64 = 210_000;
pub const COINBASE_MATURITY: u64 = 100;

pub const HISTORICAL_HEIGHT: u64 = 93;
pub const HISTORICAL_SUPPLY: u64 = 4650 * UNIT;
pub const ACTIVATION_HEIGHT: u64 = 94;

pub fn reward(height: u64) -> u64 {

    if height == 0 {
        return 0;
    }

    let halvings = height / HALVING_INTERVAL;

    if halvings >= 64 {
        return 0;
    }

    INITIAL_REWARD >> halvings
}

pub fn supply_at(height: u64) -> u64 {

    let mut total = 0u64;
    let mut remaining = height;

    let first = remaining.min(
        HALVING_INTERVAL - 1
    );

    total += first * INITIAL_REWARD;
    remaining -= first;

    for era in 1..64 {

        if remaining == 0 {
            break;
        }

        let amount = INITIAL_REWARD >> era;

        if amount == 0 {
            break;
        }

        let blocks = remaining.min(
            HALVING_INTERVAL
        );

        total += blocks * amount;
        remaining -= blocks;
    }

    total
}

pub fn theoretical_supply() -> u64 {
    supply_at(u64::MAX)
}

pub fn remaining_issuance(height: u64) -> u64 {
    theoretical_supply() - supply_at(height)
}

pub fn valid_amount(amount: u64) -> bool {
    amount > 0 && amount <= MAX_SUPPLY
}

pub fn valid_fee(fee: u64) -> bool {
    fee <= MAX_SUPPLY
}

pub fn is_mature(
    created_height: u64,
    spending_height: u64,
) -> bool {

    if created_height == 0 {
        return false;
    }

    spending_height
        .checked_sub(created_height)
        .is_some_and(|age| age >= COINBASE_MATURITY)
}

pub fn allowed_coinbase(
    height: u64,
    verified_fees: u64,
) -> Result<u64, &'static str> {

    if height == 0 {
        return Err("genesis cannot receive reward");
    }

    if !valid_fee(verified_fees) {
        return Err("invalid fees");
    }

    let total = reward(height)
        .checked_add(verified_fees)
        .ok_or("reward overflow")?;

    if total > MAX_SUPPLY {
        return Err("reward exceeds monetary limit");
    }

    Ok(total)
}

pub fn format_units(amount: u64) -> String {

    format!(
        "{}.{:08}",
        amount / UNIT,
        amount % UNIT
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonetaryState {
    height: u64,
    issued: u64,
}

impl MonetaryState {

    pub fn experimental_genesis() -> Self {

        Self {
            height: 0,
            issued: 0,
        }
    }

    pub fn historical_reference() -> Self {

        Self {
            height: HISTORICAL_HEIGHT,
            issued: HISTORICAL_SUPPLY,
        }
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn issued(&self) -> u64 {
        self.issued
    }

    pub fn invariant(&self) -> bool {

        self.issued <= MAX_SUPPLY
            && self.issued == supply_at(self.height)
    }

    pub fn apply_block(
        &mut self,
        height: u64,
        verified_fees: u64,
        claimed_coinbase: u64,
    ) -> Result<(), &'static str> {

        if !self.invariant() {
            return Err("invalid monetary state");
        }

        let next_height = self.height
            .checked_add(1)
            .ok_or("height overflow")?;

        if height != next_height {
            return Err("invalid height");
        }

        if verified_fees > self.issued {
            return Err("fees exceed existing supply");
        }

        let expected = allowed_coinbase(
            height,
            verified_fees,
        )?;

        if claimed_coinbase != expected {
            return Err("incorrect coinbase reward");
        }

        let next_supply = self.issued
            .checked_add(reward(height))
            .ok_or("supply overflow")?;

        if next_supply > MAX_SUPPLY {
            return Err("maximum supply exceeded");
        }

        if next_supply != supply_at(height) {
            return Err("incorrect monetary schedule");
        }

        self.height = height;
        self.issued = next_supply;

        Ok(())
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn money_01_unit() {
        assert_eq!(UNIT, 100_000_000);
    }

    #[test]
    fn money_02_maximum_supply() {
        assert_eq!(
            MAX_SUPPLY,
            2_100_000_000_000_000
        );
    }

    #[test]
    fn money_03_genesis_reward() {
        assert_eq!(reward(0), 0);
    }

    #[test]
    fn money_04_initial_reward() {
        assert_eq!(reward(1), 50 * UNIT);
    }

    #[test]
    fn money_05_before_halving() {
        assert_eq!(reward(209_999), 50 * UNIT);
    }

    #[test]
    fn money_06_first_halving() {
        assert_eq!(reward(210_000), 25 * UNIT);
    }

    #[test]
    fn money_07_second_halving() {
        assert_eq!(reward(420_000), 1_250_000_000);
    }

    #[test]
    fn money_08_third_halving() {
        assert_eq!(reward(630_000), 625_000_000);
    }

    #[test]
    fn money_09_last_reward() {
        assert_eq!(reward(6_929_999), 1);
    }

    #[test]
    fn money_10_end_of_issuance() {
        assert_eq!(reward(6_930_000), 0);
    }

    #[test]
    fn money_11_extreme_height() {
        assert_eq!(reward(u64::MAX), 0);
    }

    #[test]
    fn money_12_genesis_supply() {
        assert_eq!(supply_at(0), 0);
    }

    #[test]
    fn money_13_historical_supply() {
        assert_eq!(
            supply_at(93),
            HISTORICAL_SUPPLY
        );
    }

    #[test]
    fn money_14_activation_supply() {
        assert_eq!(supply_at(94), 4700 * UNIT);
    }

    #[test]
    fn money_15_first_era_supply() {
        assert_eq!(
            supply_at(209_999),
            209_999 * INITIAL_REWARD
        );
    }

    #[test]
    fn money_16_halving_supply() {
        assert_eq!(
            supply_at(210_000)
                - supply_at(209_999),
            25 * UNIT
        );
    }

    #[test]
    fn money_17_theoretical_supply() {
        assert_eq!(
            theoretical_supply(),
            2_099_994_997_690_000
        );
    }

    #[test]
    fn money_18_below_cap() {
        assert!(theoretical_supply() < MAX_SUPPLY);
    }

    #[test]
    fn money_19_remaining_issuance() {
        assert_eq!(
            remaining_issuance(93),
            2_099_529_997_690_000
        );
    }

    #[test]
    fn money_20_zero_remaining() {
        assert_eq!(
            remaining_issuance(u64::MAX),
            0
        );
    }

    #[test]
    fn money_21_valid_amount() {
        assert!(valid_amount(1));
        assert!(valid_amount(MAX_SUPPLY));
    }

    #[test]
    fn money_22_invalid_amount() {
        assert!(!valid_amount(0));
        assert!(!valid_amount(MAX_SUPPLY + 1));
    }

    #[test]
    fn money_23_fee_limits() {
        assert!(valid_fee(0));
        assert!(valid_fee(MAX_SUPPLY));
        assert!(!valid_fee(MAX_SUPPLY + 1));
    }

    #[test]
    fn money_24_immature_reward() {
        assert!(!is_mature(100, 199));
    }

    #[test]
    fn money_25_mature_reward() {
        assert!(is_mature(100, 200));
    }

    #[test]
    fn money_26_future_reward() {
        assert!(!is_mature(200, 100));
    }

    #[test]
    fn money_27_genesis_maturity() {
        assert!(!is_mature(0, 100));
    }

    #[test]
    fn money_28_extreme_maturity() {
        assert!(!is_mature(u64::MAX, 1));
        assert!(is_mature(u64::MAX - 100, u64::MAX));
    }

    #[test]
    fn money_29_reward_without_fees() {
        assert_eq!(
            allowed_coinbase(94, 0).unwrap(),
            50 * UNIT
        );
    }

    #[test]
    fn money_30_reward_with_fees() {
        assert_eq!(
            allowed_coinbase(94, UNIT).unwrap(),
            51 * UNIT
        );
    }

    #[test]
    fn money_31_genesis_coinbase() {
        assert!(allowed_coinbase(0, 0).is_err());
    }

    #[test]
    fn money_32_excessive_coinbase() {
        assert!(
            allowed_coinbase(94, MAX_SUPPLY).is_err()
        );
    }

    #[test]
    fn money_33_historical_reference() {

        let s = MonetaryState::historical_reference();

        assert_eq!(s.height(), 93);
        assert_eq!(s.issued(), 4650 * UNIT);
        assert!(s.invariant());
    }

    #[test]
    fn money_34_valid_transition() {

        let mut s = MonetaryState::historical_reference();

        s.apply_block(94, 0, 50 * UNIT).unwrap();

        assert_eq!(s.height(), 94);
        assert_eq!(s.issued(), 4700 * UNIT);
        assert!(s.invariant());
    }

    #[test]
    fn money_35_fees_not_new_money() {

        let mut s = MonetaryState::historical_reference();

        s.apply_block(
            94,
            UNIT,
            51 * UNIT
        ).unwrap();

        assert_eq!(s.issued(), 4700 * UNIT);
    }

    #[test]
    fn money_36_overreward_rejected() {

        let mut s = MonetaryState::historical_reference();
        let old = s.clone();

        assert!(
            s.apply_block(94, 0, 51 * UNIT).is_err()
        );

        assert_eq!(s, old);
    }

    #[test]
    fn money_37_underreward_rejected() {

        let mut s = MonetaryState::historical_reference();
        let old = s.clone();

        assert!(
            s.apply_block(94, 0, 49 * UNIT).is_err()
        );

        assert_eq!(s, old);
    }

    #[test]
    fn money_38_duplicate_height() {

        let mut s = MonetaryState::historical_reference();
        let old = s.clone();

        assert!(
            s.apply_block(93, 0, 50 * UNIT).is_err()
        );

        assert_eq!(s, old);
    }

    #[test]
    fn money_39_skipped_height() {

        let mut s = MonetaryState::historical_reference();
        let old = s.clone();

        assert!(
            s.apply_block(95, 0, 50 * UNIT).is_err()
        );

        assert_eq!(s, old);
    }

    #[test]
    fn money_40_excessive_fees() {

        let mut s = MonetaryState::historical_reference();
        let old = s.clone();

        assert!(
            s.apply_block(
                94,
                HISTORICAL_SUPPLY + 1,
                HISTORICAL_SUPPLY + 1 + INITIAL_REWARD,
            ).is_err()
        );

        assert_eq!(s, old);
    }

    #[test]
    fn money_41_invalid_state() {

        let mut s = MonetaryState {
            height: 93,
            issued: MAX_SUPPLY,
        };

        let old = s.clone();

        assert!(
            s.apply_block(94, 0, INITIAL_REWARD).is_err()
        );

        assert_eq!(s, old);
    }

    #[test]
    fn money_42_height_overflow() {

        let mut s = MonetaryState {
            height: u64::MAX,
            issued: theoretical_supply(),
        };

        let old = s.clone();

        assert!(s.apply_block(0, 0, 0).is_err());
        assert_eq!(s, old);
    }

    #[test]
    fn money_43_halving_transition() {

        let mut s = MonetaryState {
            height: 209_999,
            issued: supply_at(209_999),
        };

        s.apply_block(
            210_000,
            0,
            25 * UNIT
        ).unwrap();

        assert!(s.invariant());
    }

    #[test]
    fn money_44_after_final_reward() {

        let mut s = MonetaryState {
            height: 6_929_999,
            issued: theoretical_supply(),
        };

        s.apply_block(
            6_930_000,
            UNIT,
            UNIT
        ).unwrap();

        assert_eq!(s.issued(), theoretical_supply());
    }

    #[test]
    fn money_45_experimental_genesis() {

        let mut s = MonetaryState::experimental_genesis();

        assert!(s.invariant());

        s.apply_block(1, 0, INITIAL_REWARD).unwrap();

        assert_eq!(s.issued(), INITIAL_REWARD);
    }

    #[test]
    fn money_46_decimal_format() {

        assert_eq!(
            format_units(HISTORICAL_SUPPLY),
            "4650.00000000"
        );

        assert_eq!(
            format_units(1),
            "0.00000001"
        );
    }

    #[test]
    fn money_47_multiple_blocks() {

        let mut s = MonetaryState::historical_reference();

        for height in 94..=193 {

            s.apply_block(
                height,
                0,
                reward(height)
            ).unwrap();
        }

        assert_eq!(s.issued(), 9650 * UNIT);
        assert!(s.invariant());
    }

    #[test]
    fn money_48_deterministic_state() {

        let mut a = MonetaryState::historical_reference();
        let mut b = a.clone();

        for height in 94..=200 {

            a.apply_block(
                height, 0, reward(height)
            ).unwrap();

            b.apply_block(
                height, 0, reward(height)
            ).unwrap();
        }

        assert_eq!(a, b);
    }

    #[test]
    fn money_49_schedule_conservation() {

        for era in 1..64u64 {

            let height = era * HALVING_INTERVAL;

            assert_eq!(
                supply_at(height) - supply_at(height - 1),
                reward(height)
            );
        }
    }

    #[test]
    fn money_50_performance_report() {

        let start = std::time::Instant::now();

        let mut s = MonetaryState::experimental_genesis();

        for height in 1..=10_000 {

            s.apply_block(
                height,
                0,
                reward(height)
            ).unwrap();
        }

        assert_eq!(s.issued(), 500_000 * UNIT);
        assert!(s.invariant());

        println!(
            "10000 monetary updates: {:?}",
            start.elapsed()
        );

        println!(
            "Maximum supply: {} NOVBIT",
            format_units(MAX_SUPPLY)
        );

        println!(
            "Theoretical supply: {} NOVBIT",
            format_units(theoretical_supply())
        );

        println!(
            "Historical reference: {} NOVBIT",
            format_units(HISTORICAL_SUPPLY)
        );

        println!(
            "Remaining issuance: {} NOVBIT",
            format_units(remaining_issuance(93))
        );

        println!("Monetary rules: OK");
        println!("Historical wallet: NOT USED");
        println!("Consensus integration: PENDING");
    }
}