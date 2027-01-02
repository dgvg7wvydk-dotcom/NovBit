
pub const UNIT: u64 = 100_000_000;

pub const MAX_SUPPLY: u64 =
    21_000_000 * UNIT;

pub const INITIAL_REWARD: u64 =
    50 * UNIT;

pub const HALVING_INTERVAL: u64 =
    210_000;

pub const HISTORICAL_HEIGHT: u64 = 93;

pub const HISTORICAL_SUPPLY: u64 =
    4_650 * UNIT;

pub const ACTIVATION_HEIGHT: u64 = 94;

pub const COINBASE_MATURITY: u64 = 100;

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

    let mut subsidy = INITIAL_REWARD;

    let mut period = HALVING_INTERVAL - 1;

    while remaining > 0 && subsidy > 0 {

        let count = remaining.min(period);

        total += count * subsidy;

        remaining -= count;

        subsidy >>= 1;

        period = HALVING_INTERVAL;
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

pub fn format_units(amount: u64) -> String {

    format!(
        "{}.{:08}",
        amount / UNIT,
        amount % UNIT
    )
}

pub fn is_mature(
    created_height: u64,
    spending_height: u64
) -> bool {

    spending_height
        .checked_sub(created_height)
        .map(|age| age >= COINBASE_MATURITY)
        .unwrap_or(false)
}

pub fn allowed_coinbase(
    height: u64,
    verified_fees: u64
) -> Result<u64, &'static str> {

    if height == 0 {
        return Err("genesis cannot issue reward");
    }

    if !valid_fee(verified_fees) {
        return Err("invalid fees");
    }

    let amount = reward(height)
        .checked_add(verified_fees)
        .ok_or("reward overflow")?;

    if amount > MAX_SUPPLY {
        return Err("coinbase exceeds monetary cap");
    }

    Ok(amount)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonetaryState {

    height: u64,

    issued: u64,
}

impl MonetaryState {

    // Reference accounting state only.
    // This does not import historical funds.

    /// The issuance follows from the height alone. Used only to reopen a local snapshot.
    #[cfg(feature = "hybride01")]
    pub(crate) fn at_height(height: u64) -> Self { Self { height, issued: supply_at(height) } }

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

    pub fn remaining(&self) -> u64 {

        theoretical_supply() - self.issued
    }

    pub fn apply_block(
        &mut self,
        height: u64,
        coinbase_amount: u64,
        verified_fees: u64
    ) -> Result<(), &'static str> {

        let expected_height = self.height
            .checked_add(1)
            .ok_or("height overflow")?;

        if height != expected_height {
            return Err("incorrect block height");
        }

        if verified_fees > self.issued {
            return Err("fees exceed existing issuance");
        }

        let allowed = allowed_coinbase(
            height,
            verified_fees
        )?;

        if coinbase_amount != allowed {
            return Err("incorrect coinbase amount");
        }

        let issued = self.issued
            .checked_add(reward(height))
            .ok_or("issuance overflow")?;

        if issued > MAX_SUPPLY {
            return Err("maximum supply exceeded");
        }

        if issued != supply_at(height) {
            return Err("incorrect cumulative issuance");
        }

        // Mutation only after all checks.

        self.height = height;

        self.issued = issued;

        Ok(())
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn money_unit_precision() {

        assert_eq!(UNIT, 100_000_000);
    }

    #[test]
    fn money_maximum_supply() {

        assert_eq!(
            MAX_SUPPLY,
            2_100_000_000_000_000
        );
    }

    #[test]
    fn money_genesis_reward() {

        assert_eq!(reward(0), 0);
    }

    #[test]
    fn money_initial_reward() {

        assert_eq!(reward(1), 50 * UNIT);
    }

    #[test]
    fn money_activation_reward() {

        assert_eq!(
            reward(ACTIVATION_HEIGHT),
            50 * UNIT
        );
    }

    #[test]
    fn money_before_halving() {

        assert_eq!(
            reward(209_999),
            50 * UNIT
        );
    }

    #[test]
    fn money_first_halving() {

        assert_eq!(
            reward(210_000),
            25 * UNIT
        );
    }

    #[test]
    fn money_second_halving() {

        assert_eq!(
            reward(420_000),
            1_250_000_000
        );
    }

    #[test]
    fn money_third_halving() {

        assert_eq!(
            reward(630_000),
            625_000_000
        );
    }

    #[test]
    fn money_final_positive_reward() {

        assert_eq!(reward(6_929_999), 1);
    }

    #[test]
    fn money_final_zero_reward() {

        assert_eq!(reward(6_930_000), 0);
    }

    #[test]
    fn money_extreme_height() {

        assert_eq!(reward(u64::MAX), 0);
    }

    #[test]
    fn money_genesis_supply() {

        assert_eq!(supply_at(0), 0);
    }

    #[test]
    fn money_historical_supply() {

        assert_eq!(
            supply_at(93),
            4_650 * UNIT
        );
    }

    #[test]
    fn money_activation_supply() {

        assert_eq!(
            supply_at(94),
            4_700 * UNIT
        );
    }

    #[test]
    fn money_supply_halving_boundary() {

        assert_eq!(
            supply_at(210_000)
                - supply_at(209_999),
            25 * UNIT
        );
    }

    #[test]
    fn money_exact_theoretical_supply() {

        assert_eq!(
            theoretical_supply(),
            2_099_994_997_690_000
        );
    }

    #[test]
    fn money_theoretical_below_cap() {

        assert!(
            theoretical_supply() < MAX_SUPPLY
        );
    }

    #[test]
    fn money_remaining_historical() {

        assert_eq!(
            remaining_issuance(93),
            2_099_529_997_690_000
        );
    }

    #[test]
    fn money_remaining_after_final_halving() {

        assert_eq!(
            remaining_issuance(6_930_000),
            0
        );
    }

    #[test]
    fn money_zero_amount_rejected() {

        assert!(!valid_amount(0));
    }

    #[test]
    fn money_smallest_amount() {

        assert!(valid_amount(1));
    }

    #[test]
    fn money_excessive_amount_rejected() {

        assert!(!valid_amount(MAX_SUPPLY + 1));
    }

    #[test]
    fn money_format_smallest_unit() {

        assert_eq!(
            format_units(1),
            "0.00000001"
        );
    }

    #[test]
    fn money_format_historical_supply() {

        assert_eq!(
            format_units(HISTORICAL_SUPPLY),
            "4650.00000000"
        );
    }

    #[test]
    fn money_maturity_99_blocks() {

        assert!(!is_mature(94, 193));
    }

    #[test]
    fn money_maturity_100_blocks() {

        assert!(is_mature(94, 194));
    }

    #[test]
    fn money_maturity_future_height() {

        assert!(!is_mature(200, 100));
    }

    #[test]
    fn money_coinbase_with_fees() {

        assert_eq!(
            allowed_coinbase(94, UNIT),
            Ok(51 * UNIT)
        );
    }

    #[test]
    fn money_coinbase_after_final_halving() {

        assert_eq!(
            allowed_coinbase(6_930_000, UNIT),
            Ok(UNIT)
        );
    }

    #[test]
    fn money_genesis_coinbase_rejected() {

        assert!(
            allowed_coinbase(0, 0).is_err()
        );
    }

    #[test]
    fn money_excessive_coinbase_rejected() {

        assert!(
            allowed_coinbase(94, MAX_SUPPLY)
                .is_err()
        );
    }

    #[test]
    fn money_reference_state() {

        let state =
            MonetaryState::historical_reference();

        assert_eq!(state.height(), 93);

        assert_eq!(
            state.issued(),
            4_650 * UNIT
        );
    }

    #[test]
    fn money_valid_activation() {

        let mut state =
            MonetaryState::historical_reference();

        state.apply_block(
            94,
            50 * UNIT,
            0
        ).unwrap();

        assert_eq!(state.height(), 94);

        assert_eq!(
            state.issued(),
            4_700 * UNIT
        );
    }

    #[test]
    fn money_fees_not_new_issuance() {

        let mut state =
            MonetaryState::historical_reference();

        state.apply_block(
            94,
            51 * UNIT,
            UNIT
        ).unwrap();

        assert_eq!(
            state.issued(),
            4_700 * UNIT
        );
    }

    #[test]
    fn money_inflation_atomic_rejection() {

        let mut state =
            MonetaryState::historical_reference();

        let before = state.clone();

        assert!(
            state.apply_block(
                94,
                51 * UNIT,
                0
            ).is_err()
        );

        assert_eq!(state, before);
    }

    #[test]
    fn money_skipped_height_rejected() {

        let mut state =
            MonetaryState::historical_reference();

        let before = state.clone();

        assert!(
            state.apply_block(
                95,
                50 * UNIT,
                0
            ).is_err()
        );

        assert_eq!(state, before);
    }

    #[test]
    fn money_repeated_block_rejected() {

        let mut state =
            MonetaryState::historical_reference();

        state.apply_block(
            94,
            50 * UNIT,
            0
        ).unwrap();

        let before = state.clone();

        assert!(
            state.apply_block(
                94,
                50 * UNIT,
                0
            ).is_err()
        );

        assert_eq!(state, before);
    }

    #[test]
    fn money_multiple_blocks() {

        let mut state =
            MonetaryState::historical_reference();

        for height in 94..=193 {

            state.apply_block(
                height,
                reward(height),
                0
            ).unwrap();
        }

        assert_eq!(state.height(), 193);

        assert_eq!(
            state.issued(),
            9_650 * UNIT
        );
    }

    #[test]
    fn money_report() {

        println!(
            "Maximum supply: {} NOVBIT",
            format_units(MAX_SUPPLY)
        );

        println!(
            "Historical supply: {} NOVBIT",
            format_units(HISTORICAL_SUPPLY)
        );

        println!(
            "Theoretical supply: {} NOVBIT",
            format_units(theoretical_supply())
        );

        println!(
            "Remaining issuance: {} NOVBIT",
            format_units(
                remaining_issuance(HISTORICAL_HEIGHT)
            )
        );

        println!(
            "Activation height: {}",
            ACTIVATION_HEIGHT
        );

        println!(
            "Coinbase maturity: {} blocks",
            COINBASE_MATURITY
        );

        assert_eq!(
            supply_at(HISTORICAL_HEIGHT),
            HISTORICAL_SUPPLY
        );

        assert_eq!(
            MAX_SUPPLY,
            crate::transaction_intent::MAX_SUPPLY
        );
    }
}


// Laboratory only: never a production admission path for externally supplied state.
#[cfg(test)]
impl MonetaryState {
    pub(crate) fn restart_lab_from_parts(height: u64, issued: u64) -> Result<Self, &'static str> {
        if height < HISTORICAL_HEIGHT || issued > MAX_SUPPLY || issued != supply_at(height) {
            return Err("invalid checkpoint issuance");
        }
        Ok(Self { height, issued })
    }
}
