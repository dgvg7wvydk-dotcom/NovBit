
pub const TARGET_SECONDS: u64 = 600;

pub const ADJUST_INTERVAL: u64 = 10;

// Legacy parameters belong only to the isolated experimental engine.
pub const INITIAL_BITS: u32 = 8;
// Canonical compact target; initial expected work remains 256.
pub const INITIAL_COMPACT: u32 = 0x2000ffff;
// Easiest target the canonical chain may ever require (audit A1).
// Retargeting can never make proof of work easier than this limit.
pub const POW_LIMIT_COMPACT: u32 = INITIAL_COMPACT;

pub const MIN_BITS: u32 = 1;

pub const MAX_BITS: u32 = 32;

pub const MAX_FUTURE_SECONDS: u64 = 120;

pub const TARGET_WINDOW: u64 =
    TARGET_SECONDS * ADJUST_INTERVAL;

// Fixed-width PoW arithmetic. Big-endian bytes are also the SHA-256 digest
// order used by the legacy validator. No floats or platform-sized integers
// participate in the target or chainwork calculation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Target256([u8; 32]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Work320([u8; 40]);

impl Work320 {
    pub const ZERO: Self = Self([0; 40]);

    pub const fn from_be_bytes(bytes: [u8; 40]) -> Self {
        Self(bytes)
    }

    pub fn from_u128(value: u128) -> Self {
        let mut bytes = [0; 40];
        bytes[24..].copy_from_slice(&value.to_be_bytes());
        Self(bytes)
    }

    pub fn to_be_bytes(self) -> [u8; 40] {
        self.0
    }

    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        let mut bytes = self.0;
        let mut carry = 0u16;
        for i in (0..40).rev() {
            let sum = u16::from(bytes[i]) + u16::from(rhs.0[i]) + carry;
            bytes[i] = sum as u8;
            carry = sum >> 8;
        }
        if carry != 0 { None } else { Some(Self(bytes)) }
    }

    // Compatibility adapter only. Never truncate a value to the old format.
    pub fn try_u128(self) -> Option<u128> {
        if self.0[..24].iter().any(|&v| v != 0) {
            return None;
        }
        let mut bytes = [0; 16];
        bytes.copy_from_slice(&self.0[24..]);
        Some(u128::from_be_bytes(bytes))
    }
}

impl std::fmt::Display for Work320 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut n = self.0;
        if n == [0; 40] { return f.write_str("0"); }
        let mut digits = [b'0'; 97];
        let mut start = digits.len();
        while n != [0; 40] {
            start -= 1;
            digits[start] = b'0' + div_small(&mut n, 10) as u8;
        }
        f.write_str(std::str::from_utf8(&digits[start..]).map_err(|_| std::fmt::Error)?)
    }
}

fn wide_target(bytes: [u8; 32]) -> [u8; 40] {
    let mut wide = [0; 40];
    wide[8..].copy_from_slice(&bytes);
    wide
}

fn add_one(bytes: &mut [u8; 40]) -> bool {
    for b in bytes.iter_mut().rev() {
        let (next, carry) = b.overflowing_add(1);
        *b = next;
        if !carry { return true; }
    }
    false
}

fn mul_small(bytes: &mut [u8; 40], factor: u32) -> bool {
    let mut carry = 0u64;
    for b in bytes.iter_mut().rev() {
        let product = u64::from(*b) * u64::from(factor) + carry;
        *b = product as u8;
        carry = product >> 8;
    }
    carry == 0
}

fn div_small(bytes: &mut [u8; 40], divisor: u32) -> u32 {
    // All callers use non-zero consensus constants (4 or TARGET_WINDOW).
    let mut remainder = 0u64;
    for b in bytes.iter_mut() {
        let value = (remainder << 8) | u64::from(*b);
        *b = (value / u64::from(divisor)) as u8;
        remainder = value % u64::from(divisor);
    }
    remainder as u32
}

fn sub_wide(lhs: &mut [u8; 40], rhs: &[u8; 40]) -> bool {
    let mut borrow = 0i16;
    for i in (0..40).rev() {
        let value = i16::from(lhs[i]) - i16::from(rhs[i]) - borrow;
        lhs[i] = value as u8;
        borrow = if value < 0 { 1 } else { 0 };
    }
    borrow == 0
}

impl Target256 {
    pub fn to_be_bytes(self) -> [u8; 32] {
        self.0
    }

    // Preserve the historical leading-zero rule, including the zero target
    // for 256 leading bits. This is not a compact-format decoder.
    pub fn from_legacy_bits(bits: u32) -> Option<Self> {
        if !(1..=256).contains(&bits) { return None; }
        let mut bytes = [0xff; 32];
        let full = (bits / 8) as usize;
        bytes[..full].fill(0);
        let partial = bits % 8;
        if partial != 0 {
            bytes[full] = 0xffu8 >> partial;
        }
        Some(Self(bytes))
    }

    pub fn accepts(self, hash: &[u8; 32]) -> bool {
        hash <= &self.0
    }

    // Canonical positive compact encoding (base 256, 23-bit significand).
    // Reject negative, zero, overflow, and non-canonical representations.
    pub fn from_compact(compact: u32) -> Result<Self, &'static str> {
        let size = (compact >> 24) as usize;
        let mantissa = compact & 0x007fffff;
        if compact & 0x00800000 != 0 || mantissa == 0 || size == 0 || size > 33 {
            return Err("invalid compact target");
        }
        let mut bytes = [0u8; 32];
        if size <= 3 {
            let value = mantissa >> (8 * (3 - size));
            bytes[28..].copy_from_slice(&value.to_be_bytes());
        } else {
            for i in 0..3 {
                let b = (mantissa >> (8 * (2 - i))) as u8;
                let position = size - 3 + 2 - i;
                if position >= 32 {
                    if b != 0 { return Err("compact target overflow"); }
                } else {
                    bytes[31 - position] = b;
                }
            }
        }
        let target = Self(bytes);
        if target.to_compact()? != compact {
            return Err("non-canonical compact target");
        }
        Ok(target)
    }

    // Floor to the nearest representable positive compact target.
    pub fn to_compact(self) -> Result<u32, &'static str> {
        let first = self.0.iter().position(|&b| b != 0)
            .ok_or("zero target")?;
        let mut size = (32 - first) as u32;
        let mut mantissa = 0u32;
        for i in 0..3 {
            mantissa <<= 8;
            if first + i < 32 {
                mantissa |= u32::from(self.0[first + i]);
            }
        }
        if mantissa & 0x00800000 != 0 {
            mantissa >>= 8;
            size += 1;
        }
        Ok((size << 24) | mantissa)
    }

    // Exact floor(2^256 / (target + 1)), including a 257-bit numerator
    // and denominator when the target is the maximum 256-bit integer.
    pub fn work(self) -> Result<Work320, &'static str> {
        let mut divisor = wide_target(self.0);
        if !add_one(&mut divisor) { return Err("target overflow"); }
        let mut remainder = [0u8; 40];
        let mut quotient = [0u8; 40];
        for bit in (0..=256usize).rev() {
            let mut carry = if bit == 256 { 1u8 } else { 0u8 };
            for b in remainder.iter_mut().rev() {
                let next_carry = *b >> 7;
                *b = (*b << 1) | carry;
                carry = next_carry;
            }
            if carry != 0 { return Err("work remainder overflow"); }
            if remainder >= divisor {
                if !sub_wide(&mut remainder, &divisor) {
                    return Err("work remainder underflow");
                }
                quotient[39 - bit / 8] |= 1u8 << (bit % 8);
            }
        }
        Ok(Work320(quotient))
    }
}

// Quantization must not make the target smaller than ceil(old / 4).
// The next compact value is used only if flooring would violate that bound.
fn compact_at_or_above(target: Target256) -> Result<u32, &'static str> {
    let floor = target.to_compact()?;
    if Target256::from_compact(floor)? >= target {
        return Ok(floor);
    }
    let size = floor >> 24;
    let mantissa = floor & 0x007fffff;
    let next = if mantissa == 0x007fffff {
        ((size + 1) << 24) | 0x00008000
    } else {
        (size << 24) | (mantissa + 1)
    };
    Target256::from_compact(next)?;
    Ok(next)
}

/// Proportional retarget for the canonical compact protocol.
pub fn retarget_compact(current: u32, elapsed: u64) -> Result<u32, &'static str> {
    let old = Target256::from_compact(current)?;
    if elapsed == 0 { return Err("invalid elapsed time"); }
    let actual = elapsed.clamp(TARGET_WINDOW / 4, TARGET_WINDOW * 4);
    let mut scaled = wide_target(old.0);
    if !mul_small(&mut scaled, actual as u32) {
        return Err("retarget overflow");
    }
    div_small(&mut scaled, TARGET_WINDOW as u32);
    let mut lower = wide_target(old.0);
    if div_small(&mut lower, 4) != 0 && !add_one(&mut lower) {
        return Err("retarget lower bound overflow");
    }
    if scaled < lower { scaled = lower; }
    let mut bytes = [0xff; 32];
    if scaled[..8].iter().all(|&b| b == 0) {
        bytes.copy_from_slice(&scaled[8..]);
    }
    let mut lower_bytes = [0u8; 32];
    lower_bytes.copy_from_slice(&lower[8..]);
    let minimum = Target256(lower_bytes);
    let floor = Target256(bytes).to_compact()?;
    let result = if Target256::from_compact(floor)? < minimum {
        compact_at_or_above(minimum)?
    } else {
        floor
    };
    // These checks protect against accidental changes to rounding rules.
    let next = Target256::from_compact(result)?;
    let mut upper = wide_target(old.0);
    if !mul_small(&mut upper, 4) { return Err("retarget upper bound overflow"); }
    if next < minimum || wide_target(next.0) > upper {
        return Err("retarget out of bounds");
    }
    Ok(result)
}

/// PHASE1, laboratory rule (ASERT). Half-life: a schedule error of this many seconds halves or doubles the target.
#[cfg(feature = "hybride01")]
pub const ASERT_HALF_LIFE: u64 = 14_400;

/// Fixed reference of the ASERT rule: one block of the chain, chosen by the calendar, never by a miner.
#[cfg(feature = "hybride01")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AsertAnchor { pub height: u64, pub timestamp: u64, pub bits: u32 }

/// Target of the block after (`height`, `timestamp`): anchor target * 2^((elapsed - 600 * blocks) / half-life).
/// Integers only. The cubic below approximates 2^x on [0, 1) with an error under 0.013 % (published as aserti3).
/// Every block counts from the same anchor: no window to bias, no error that accumulates.
#[cfg(feature = "hybride01")]
pub fn asert_compact(anchor: &AsertAnchor, height: u64, timestamp: u64) -> Result<u32, &'static str> {
    if !within_pow_limit(anchor.bits) { return Err("invalid asert anchor"); }
    let blocks = height.checked_sub(anchor.height).ok_or("asert height before anchor")?;
    let late = i128::from(timestamp) - i128::from(anchor.timestamp) - i128::from(TARGET_SECONDS) * i128::from(blocks);
    let exponent = (late * 65_536).div_euclid(i128::from(ASERT_HALF_LIFE));
    let (shift, f) = (exponent.div_euclid(65_536), exponent.rem_euclid(65_536) as u128);
    let factor = 65_536 + ((195_766_423_245_049 * f + 971_821_376 * f * f + 5_127 * f * f * f + (1 << 47)) >> 48) as u32;
    let limit = Target256::from_compact(POW_LIMIT_COMPACT)?;
    let mut t = wide_target(Target256::from_compact(anchor.bits)?.0);
    if !mul_small(&mut t, factor) { return Err("asert overflow"); }
    let mut left = shift - 16;
    while left > 0 {
        if t[..8].iter().any(|b| *b != 0) { return Ok(POW_LIMIT_COMPACT); }
        if !mul_small(&mut t, 2) { return Err("asert overflow"); }
        left -= 1;
    }
    while left < 0 && t != [0; 40] {
        let step = (-left).min(24) as u32;
        div_small(&mut t, 1 << step);
        left += i128::from(step);
    }
    if t[..8].iter().any(|b| *b != 0) { return Ok(POW_LIMIT_COMPACT); }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&t[8..]);
    if bytes == [0; 32] { bytes[31] = 1; }
    let target = Target256(bytes);
    if target > limit { return Ok(POW_LIMIT_COMPACT); }
    target.to_compact()
}

pub fn valid_compact_bits(bits: u32) -> bool {
    Target256::from_compact(bits).is_ok()
}

/// Canonical compact target that is not easier than POW_LIMIT_COMPACT.
pub fn within_pow_limit(bits: u32) -> bool {
    match (Target256::from_compact(bits), Target256::from_compact(POW_LIMIT_COMPACT)) {
        (Ok(target), Ok(limit)) => target <= limit,
        _ => false,
    }
}

/// Proportional retarget clamped to the proof-of-work limit (audit A1).
pub fn retarget_compact_limited(current: u32, elapsed: u64) -> Result<u32, &'static str> {
    let next = retarget_compact(current, elapsed)?;
    if within_pow_limit(next) { Ok(next) } else { Ok(POW_LIMIT_COMPACT) }
}

// Explicit legacy-only verifier for the isolated historical engine.
// Never called by the canonical block consensus.
pub(crate) fn valid_legacy_work(hash: &[u8; 32], bits: u32) -> bool {
    Target256::from_legacy_bits(bits).is_some_and(|target| target.accepts(hash))
}

pub fn valid_bits(bits: u32) -> bool {

    (MIN_BITS..=MAX_BITS).contains(&bits)
}

pub fn expected_work(
    bits: u32
) -> Result<u128, &'static str> {

    if !valid_bits(bits) {

        return Err("invalid difficulty");
    }

    Target256::from_legacy_bits(bits)
        .ok_or("invalid difficulty")?
        .work()?
        .try_u128()
        .ok_or("legacy work overflow")
}

pub fn adjusted_bits(
    current: u32,
    elapsed: u64
) -> Result<u32, &'static str> {

    if !valid_bits(current) {

        return Err("invalid difficulty");
    }

    if elapsed == 0 {

        return Err("invalid elapsed time");
    }

    if elapsed <= TARGET_WINDOW / 2 {

        return Ok(
            current.saturating_add(1).min(MAX_BITS)
        );
    }

    if elapsed >= TARGET_WINDOW * 2 {

        return Ok(
            current.saturating_sub(1).max(MIN_BITS)
        );
    }

    Ok(current)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DifficultyFormat {
    Compact,
    Legacy,
}

impl DifficultyFormat {
    fn valid(self, bits: u32) -> bool {
        match self {
            Self::Compact => within_pow_limit(bits),
            Self::Legacy => valid_bits(bits),
        }
    }

    fn adjust(self, current: u32, elapsed: u64) -> Result<u32, &'static str> {
        match self {
            Self::Compact => retarget_compact_limited(current, elapsed),
            Self::Legacy => adjusted_bits(current, elapsed),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DifficultyState {

    format: DifficultyFormat,

    height: u64,

    bits: u32,

    last_timestamp: u64,

    window_start: u64,

    window_blocks: u64,

    /// First height judged by ASERT, from the calendar; `u64::MAX`: never.
    #[cfg(feature = "hybride01")]
    asert_from: u64,

    #[cfg(feature = "hybride01")]
    asert: Option<AsertAnchor>,
}

impl DifficultyState {

    pub fn new(
        height: u64,
        timestamp: u64,
        bits: u32
    ) -> Result<Self, &'static str> {

        Self::with_format(height, timestamp, bits, DifficultyFormat::Compact)
    }

    pub(crate) fn new_legacy(
        height: u64,
        timestamp: u64,
        bits: u32,
    ) -> Result<Self, &'static str> {
        Self::with_format(height, timestamp, bits, DifficultyFormat::Legacy)
    }

    fn with_format(
        height: u64,
        timestamp: u64,
        bits: u32,
        format: DifficultyFormat,
    ) -> Result<Self, &'static str> {
        if timestamp == 0 {

            return Err("invalid checkpoint timestamp");
        }

        if !format.valid(bits) {

            return Err("invalid checkpoint difficulty");
        }

        Ok(Self {

            format,

            height,

            bits,

            last_timestamp: timestamp,

            window_start: timestamp,

            window_blocks: 0,

            #[cfg(feature = "hybride01")]
            asert_from: u64::MAX,

            #[cfg(feature = "hybride01")]
            asert: None,
        })
    }

    #[cfg(feature = "hybride01")]
    pub fn with_asert_from(mut self, height: u64) -> Self { self.asert_from = height; self }
    #[cfg(feature = "hybride01")]
    pub fn asert_anchor(&self) -> Option<AsertAnchor> { self.asert }
    /// Reopens a local snapshot taken after ASERT started; the bits must be exactly those the rule gives.
    #[cfg(feature = "hybride01")]
    pub(crate) fn with_local_anchor(mut self, anchor: Option<AsertAnchor>, bits: u32) -> Result<Self, &'static str> {
        const E: &str = "invalid checkpoint difficulty state";
        match anchor {
            None if self.height + 1 < self.asert_from && self.bits == bits => {}
            Some(a) if a.height + 1 == self.asert_from.max(crate::money::HISTORICAL_HEIGHT + 2) && a.height <= self.height && a.timestamp <= self.last_timestamp && asert_compact(&a, self.height, self.last_timestamp)? == bits => { self.asert = Some(a); self.bits = bits; }
            _ => return Err(E),
        }
        Ok(self)
    }

    pub fn height(&self) -> u64 {

        self.height
    }

    pub fn next_bits(&self) -> u32 {

        self.bits
    }

    pub fn last_timestamp(&self) -> u64 {

        self.last_timestamp
    }

    pub fn window_start(&self) -> u64 {

        self.window_start
    }

    pub fn window_blocks(&self) -> u64 {

        self.window_blocks
    }

    pub fn accept(
        &mut self,
        height: u64,
        timestamp: u64,
        claimed_bits: u32,
        now: u64
    ) -> Result<(), &'static str> {

        let expected_height = self.height
            .checked_add(1)
            .ok_or("height overflow")?;

        if height != expected_height {

            return Err("incorrect height");
        }

        if !self.format.valid(claimed_bits)
            || claimed_bits != self.bits
        {

            return Err("incorrect difficulty");
        }

        if timestamp <= self.last_timestamp {

            return Err("non increasing timestamp");
        }

        if timestamp >
            now.saturating_add(MAX_FUTURE_SECONDS)
        {

            return Err("future timestamp");
        }

        let mut candidate = self.clone();

        candidate.height = height;

        candidate.last_timestamp = timestamp;

        candidate.window_blocks += 1;

        if candidate.window_blocks == ADJUST_INTERVAL {

            let elapsed = timestamp
                .checked_sub(candidate.window_start)
                .ok_or("invalid window")?;

            candidate.bits = candidate.format.adjust(
                candidate.bits,
                elapsed
            )?;

            candidate.window_start = timestamp;

            candidate.window_blocks = 0;
        }

        #[cfg(feature = "hybride01")]
        if height + 1 >= candidate.asert_from {
            // The block just before the first ASERT height becomes the reference, once and for all.
            let anchor = *candidate.asert.get_or_insert(AsertAnchor { height, timestamp, bits: candidate.bits });
            candidate.bits = asert_compact(&anchor, height, timestamp)?;
        }

        *self = candidate;

        Ok(())
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn compact_target_canonical_vectors() {
        let cases = [
            (0x01010000, 31usize, 1u8),
            (0x01120000, 31, 0x12),
            (0x02008000, 31, 0x80),
            (0x04123456, 28, 0x12),
            (0x2000ffff, 1, 0xff),
            (0x2100ffff, 0, 0xff),
        ];
        for (compact, index, first) in cases {
            let target = Target256::from_compact(compact).unwrap();
            assert_eq!(target.to_be_bytes()[index], first);
            assert_eq!(target.to_compact(), Ok(compact));
        }
        for invalid in [0, 0x01000000, 0x01123456, 0x04923456,
                        0x21010000, 0x22000001, 0x200000ff] {
            assert!(Target256::from_compact(invalid).is_err());
        }
    }

    #[test]
    fn compact_target_inclusive_boundary() {
        let target = Target256::from_compact(0x2000ffff).unwrap();
        let boundary = target.to_be_bytes();
        let mut above = boundary;
        above[31] += 1;
        assert!(target.accepts(&boundary));
        assert!(target.accepts(&[0; 32]));
        assert!(!target.accepts(&above));
    }

    #[test]
    fn compact_work_exact_and_wide_chainwork() {
        let target = Target256::from_compact(0x2000ffff).unwrap();
        assert_eq!(target.work().unwrap().try_u128(), Some(256));
        let target = Target256::from_compact(0x1d00ffff).unwrap();
        assert_eq!(target.work().unwrap().try_u128(), Some(4_295_032_833));
        let target = Target256::from_compact(0x01010000).unwrap();
        let hard = target.work().unwrap();
        let mut expected = [0; 40];
        expected[8] = 0x80; // 2^255
        assert_eq!(hard.to_be_bytes(), expected);
        assert_eq!(hard.try_u128(), None);
        let mut expected_sum = [0; 40];
        expected_sum[7] = 1; // 2^256
        assert_eq!(hard.checked_add(hard).unwrap().to_be_bytes(), expected_sum);
        assert_eq!(Work320([0xff; 40]).checked_add(hard), None);
        assert_eq!(Target256([0xff; 32]).work().unwrap().try_u128(), Some(1));
        assert_eq!(Target256::from_legacy_bits(256).unwrap().work().unwrap()
            .to_be_bytes(), expected_sum);
    }

    #[test]
    fn compact_retarget_proportional_and_bounds() {
        let initial = 0x2000ffff;
        for (elapsed, expected) in [(1, 0x1f3fffc0),
            (4500, 0x2000bfff), (6000, initial), (9000, 0x20017ffe),
            (u64::MAX, 0x2003fffc)] {
            assert_eq!(retarget_compact(initial, elapsed), Ok(expected));
        }
        // Floor rounding here would make the target less than old / 4.
        assert_eq!(retarget_compact(0x1e0fffff, 1), Ok(0x1e040000));
        assert_eq!(retarget_compact(0x01010000, 1), Ok(0x01010000));
        assert_eq!(retarget_compact(0x2100ffff, u64::MAX), Ok(0x2100ffff));
        assert!(retarget_compact(initial, 0).is_err());
        assert!(retarget_compact(0, 6000).is_err());
    }

    // Deterministic expected-duration simulation of production arithmetic.
    // No PoW or actual consensus-state transition is simulated here; those
    // require the subsequent compact-format integration.
    fn simulate_compact_power_shift(factor: f64) -> (f64, f64) {
        let mut compact = 0x1e0fffff;
        let baseline = Target256::from_compact(compact).unwrap()
            .work().unwrap().try_u128().unwrap() as f64;
        let mut all_seconds = 0u64;
        let mut tail_seconds = 0u64;
        for window in 0..200 {
            let work = Target256::from_compact(compact).unwrap()
                .work().unwrap().try_u128().unwrap() as f64;
            let seconds = (work * 600.0 / (baseline * factor))
                .round().max(1.0) as u64;
            let elapsed = seconds * ADJUST_INTERVAL;
            all_seconds += elapsed;
            if window >= 150 { tail_seconds += elapsed; }
            compact = retarget_compact(compact, elapsed).unwrap();
        }
        (all_seconds as f64 / 2000.0, tail_seconds as f64 / 500.0)
    }

    #[test]
    fn compact_power_increase_thousand_converges() {
        let (overall, tail) = simulate_compact_power_shift(1000.0);
        println!("overall={overall}, last 500 blocks={tail}");
        assert!((540.0..=660.0).contains(&tail));
    }

    #[test]
    fn compact_power_decrease_thousand_converges() {
        let (overall, tail) = simulate_compact_power_shift(0.001);
        println!("overall={overall}, last 500 blocks={tail}");
        assert!((540.0..=660.0).contains(&tail));
    }

    #[test]
    fn legacy_exact_work_compatibility() {
        for bits in MIN_BITS..=MAX_BITS {
            assert_eq!(expected_work(bits), Ok(1u128 << bits));
        }
        assert!(expected_work(MAX_BITS + 1).is_err());
    }

    fn state() -> DifficultyState {

        DifficultyState::new_legacy(
            93,
            100_000,
            INITIAL_BITS
        ).unwrap()
    }

    fn advance(
        state: &mut DifficultyState,
        count: u64,
        interval: u64
    ) {

        for _ in 0..count {

            let height = state.height() + 1;

            let timestamp =
                state.last_timestamp() + interval;

            let bits = state.next_bits();

            state.accept(
                height,
                timestamp,
                bits,
                timestamp
            ).unwrap();
        }
    }

    fn rejected(
        mut state: DifficultyState,
        height: u64,
        timestamp: u64,
        bits: u32,
        now: u64
    ) {

        let before = state.clone();

        assert!(
            state.accept(
                height,
                timestamp,
                bits,
                now
            ).is_err()
        );

        assert_eq!(state, before);
    }

    #[test]
    fn difficulty_01_target() {

        assert_eq!(TARGET_SECONDS, 600);

        assert_eq!(TARGET_WINDOW, 6000);
    }

    #[test]
    fn difficulty_02_initial_bits() {

        assert_eq!(state().next_bits(), 8);
    }

    #[test]
    fn difficulty_03_zero_bits() {

        assert!(!valid_bits(0));
    }

    #[test]
    fn difficulty_04_minimum_bits() {

        assert!(valid_bits(MIN_BITS));
    }

    #[test]
    fn difficulty_05_maximum_bits() {

        assert!(valid_bits(MAX_BITS));
    }

    #[test]
    fn difficulty_06_excessive_bits() {

        assert!(!valid_bits(MAX_BITS + 1));
    }

    #[test]
    fn difficulty_07_work_initial() {

        assert_eq!(expected_work(8).unwrap(), 256);
    }

    #[test]
    fn difficulty_08_work_doubles() {

        assert_eq!(
            expected_work(9).unwrap(),
            expected_work(8).unwrap() * 2
        );
    }

    #[test]
    fn difficulty_09_invalid_work() {

        assert!(expected_work(0).is_err());

        assert!(expected_work(256).is_err());
    }

    #[test]
    fn difficulty_10_zero_elapsed() {

        assert!(adjusted_bits(8, 0).is_err());
    }

    #[test]
    fn difficulty_11_invalid_current() {

        assert!(adjusted_bits(0, 6000).is_err());
    }

    #[test]
    fn difficulty_12_fast_window() {

        assert_eq!(adjusted_bits(8, 1000).unwrap(), 9);
    }

    #[test]
    fn difficulty_13_fast_boundary() {

        assert_eq!(adjusted_bits(8, 3000).unwrap(), 9);
    }

    #[test]
    fn difficulty_14_above_fast_boundary() {

        assert_eq!(adjusted_bits(8, 3001).unwrap(), 8);
    }

    #[test]
    fn difficulty_15_target_window() {

        assert_eq!(adjusted_bits(8, 6000).unwrap(), 8);
    }

    #[test]
    fn difficulty_16_below_slow_boundary() {

        assert_eq!(adjusted_bits(8, 11999).unwrap(), 8);
    }

    #[test]
    fn difficulty_17_slow_boundary() {

        assert_eq!(adjusted_bits(8, 12000).unwrap(), 7);
    }

    #[test]
    fn difficulty_18_slow_window() {

        assert_eq!(adjusted_bits(8, 60000).unwrap(), 7);
    }

    #[test]
    fn difficulty_19_upper_cap() {

        assert_eq!(
            adjusted_bits(MAX_BITS, 1).unwrap(),
            MAX_BITS
        );
    }

    #[test]
    fn difficulty_20_lower_cap() {

        assert_eq!(
            adjusted_bits(MIN_BITS, u64::MAX).unwrap(),
            MIN_BITS
        );
    }

    #[test]
    fn difficulty_21_maximum_one_bit_increase() {

        assert_eq!(adjusted_bits(8, 1).unwrap(), 9);
    }

    #[test]
    fn difficulty_22_maximum_one_bit_decrease() {

        assert_eq!(
            adjusted_bits(8, u64::MAX).unwrap(),
            7
        );
    }

    #[test]
    fn difficulty_23_checkpoint() {

        let s = state();

        assert_eq!(s.height(), 93);

        assert_eq!(s.window_blocks(), 0);

        assert_eq!(s.window_start(), 100000);
    }

    #[test]
    fn difficulty_24_invalid_checkpoint_time() {

        assert!(DifficultyState::new_legacy(93, 0, 8).is_err());
    }

    #[test]
    fn difficulty_25_invalid_checkpoint_bits() {

        assert!(
            DifficultyState::new_legacy(93, 100000, 0).is_err()
        );
    }

    #[test]
    fn difficulty_26_first_block() {

        let mut s = state();

        advance(&mut s, 1, 600);

        assert_eq!(s.height(), 94);

        assert_eq!(s.window_blocks(), 1);
    }

    #[test]
    fn difficulty_27_no_early_adjustment() {

        let mut s = state();

        advance(&mut s, 9, 60);

        assert_eq!(s.next_bits(), 8);

        assert_eq!(s.window_blocks(), 9);
    }

    #[test]
    fn difficulty_28_fast_adjustment() {

        let mut s = state();

        advance(&mut s, 10, 60);

        assert_eq!(s.next_bits(), 9);

        assert_eq!(s.height(), 103);
    }

    #[test]
    fn difficulty_29_slow_adjustment() {

        let mut s = state();

        advance(&mut s, 10, 1800);

        assert_eq!(s.next_bits(), 7);
    }

    #[test]
    fn difficulty_30_stable_adjustment() {

        let mut s = state();

        advance(&mut s, 10, 600);

        assert_eq!(s.next_bits(), 8);
    }

    #[test]
    fn difficulty_31_window_reset() {

        let mut s = state();

        advance(&mut s, 10, 600);

        assert_eq!(s.window_blocks(), 0);

        assert_eq!(
            s.window_start(),
            s.last_timestamp()
        );
    }

    #[test]
    fn difficulty_32_multiple_windows() {

        let mut s = state();

        advance(&mut s, 30, 60);

        assert_eq!(s.next_bits(), 11);
    }

    #[test]
    fn difficulty_33_recovery() {

        let mut s = state();

        advance(&mut s, 10, 60);

        advance(&mut s, 10, 1800);

        assert_eq!(s.next_bits(), 8);
    }

    #[test]
    fn difficulty_34_wrong_height() {

        rejected(state(), 95, 100600, 8, 100600);
    }

    #[test]
    fn difficulty_35_repeated_height() {

        rejected(state(), 93, 100600, 8, 100600);
    }

    #[test]
    fn difficulty_36_wrong_bits() {

        rejected(state(), 94, 100600, 7, 100600);
    }

    #[test]
    fn difficulty_37_excessive_claimed_bits() {

        rejected(state(), 94, 100600, 33, 100600);
    }

    #[test]
    fn difficulty_38_old_timestamp() {

        rejected(state(), 94, 99999, 8, 100600);
    }

    #[test]
    fn difficulty_39_equal_timestamp() {

        rejected(state(), 94, 100000, 8, 100600);
    }

    #[test]
    fn difficulty_40_future_timestamp() {

        rejected(state(), 94, 100721, 8, 100600);
    }

    #[test]
    fn difficulty_41_future_boundary() {

        let mut s = state();

        assert!(
            s.accept(94, 100720, 8, 100600).is_ok()
        );
    }

    #[test]
    fn difficulty_42_height_overflow() {

        let s = DifficultyState::new_legacy(
            u64::MAX,
            100000,
            8
        ).unwrap();

        rejected(s, 0, 100600, 8, 100600);
    }

    #[test]
    fn difficulty_43_old_bits_after_adjustment() {

        let mut s = state();

        advance(&mut s, 10, 60);

        let height = s.height() + 1;

        let time = s.last_timestamp() + 600;

        rejected(s, height, time, 8, time);
    }

    #[test]
    fn difficulty_44_new_bits_after_adjustment() {

        let mut s = state();

        advance(&mut s, 10, 60);

        let height = s.height() + 1;

        let time = s.last_timestamp() + 600;

        assert!(
            s.accept(height, time, 9, time).is_ok()
        );
    }

    #[test]
    fn difficulty_45_independent_states() {

        let mut a = state();

        let mut b = a.clone();

        advance(&mut a, 10, 60);

        advance(&mut b, 10, 1800);

        assert_eq!(a.next_bits(), 9);

        assert_eq!(b.next_bits(), 7);
    }

    #[test]
    fn difficulty_46_deterministic_rules() {

        let mut a = state();

        let mut b = state();

        for interval in [60, 600, 1800, 300, 1200] {

            advance(&mut a, 10, interval);

            advance(&mut b, 10, interval);
        }

        assert_eq!(a, b);
    }

    #[test]
    fn difficulty_47_exact_ten_intervals() {

        let mut s = state();

        advance(&mut s, 10, 301);

        assert_eq!(s.next_bits(), 8);
    }

    #[test]
    fn difficulty_48_maximum_state_cap() {

        let mut s = DifficultyState::new_legacy(
            93,
            100000,
            MAX_BITS
        ).unwrap();

        advance(&mut s, 20, 1);

        assert_eq!(s.next_bits(), MAX_BITS);
    }

    #[test]
    fn difficulty_49_minimum_state_cap() {

        let mut s = DifficultyState::new_legacy(
            93,
            100000,
            MIN_BITS
        ).unwrap();

        advance(&mut s, 20, 1800);

        assert_eq!(s.next_bits(), MIN_BITS);
    }

    #[test]
    fn difficulty_50_report() {

        let mut s = state();

        println!("NOVBIT DYNAMIC DIFFICULTY");

        println!("Target: {} seconds", TARGET_SECONDS);

        println!("Adjustment: {} blocks", ADJUST_INTERVAL);

        println!("Initial difficulty: {}", s.next_bits());

        advance(&mut s, 10, 60);

        assert_eq!(s.next_bits(), 9);

        println!("Fast network: {}", s.next_bits());

        advance(&mut s, 10, 600);

        assert_eq!(s.next_bits(), 9);

        println!("Stable network: {}", s.next_bits());

        advance(&mut s, 10, 1800);

        assert_eq!(s.next_bits(), 8);

        println!("Slow network: {}", s.next_bits());

        println!("Difficulty rules: OK");

        println!("Consensus integration: PENDING");

        println!("Historical funds: NOT USED");
    }
}



#[cfg(test)]
mod wide_chainwork_tests {
    use super::*;
    #[test]
    fn work320_carry_order_and_encoding() {
        let low = Work320::from_u128(u128::MAX);
        let high = low.checked_add(Work320::from_u128(1)).unwrap();
        let mut bytes = [0; 40];
        bytes[23] = 1;
        assert_eq!(high.to_be_bytes(), bytes);
        assert_eq!(Work320::from_be_bytes(bytes), high);
        assert!(high > low);
        assert_eq!(high.try_u128(), None);
        assert_eq!(high.to_string(), "340282366920938463463374607431768211456");
        assert_eq!(Work320::from_be_bytes([255; 40]).checked_add(Work320::from_u128(1)), None);
        assert_eq!(Work320::ZERO.to_string(), "0");
    }
}


#[cfg(test)]
mod compact_consensus_difficulty_tests {
    use super::*;

    #[test]
    fn compact_difficulty_no_legacy_cap_and_no_fallback() {
        let start = 0x1c00ffff; // about 2^40 work, already beyond old cap
        let mut s = DifficultyState::new(0, 100_000, start).unwrap();
        assert!(DifficultyState::new(0, 100_000, INITIAL_BITS).is_err());
        let before = s.clone();
        assert_eq!(s.accept(1, 100_001, INITIAL_BITS, 100_001), Err("incorrect difficulty"));
        assert_eq!(s, before);
        for h in 1..=10 {
            let time = 100_000 + h;
            s.accept(h, time, start, time).unwrap();
        }
        let next = Target256::from_compact(s.next_bits()).unwrap();
        assert!(next.work().unwrap() > Work320::from_u128(1u128 << 32));
        assert!(next < Target256::from_compact(start).unwrap());
    }

    // The production DifficultyState computes each next target; the timestamps
    // are deterministic expected durations, not real mined blocks. Start at a
    // feasible baseline for BOTH shocks (not the artificially easy bootstrap).
    fn simulate_shock(numerator: u128, denominator: u128) -> (u64, u64) {
        let start = 0x1e0fffff;
        let baseline = Target256::from_compact(start).unwrap().work().unwrap().try_u128().unwrap();
        let mut s = DifficultyState::new(0, 100_000, start).unwrap();
        let mut total = 0u64;
        let mut tail = 0u64;
        for height in 1..=2000 {
            let bits = s.next_bits();
            let work = Target256::from_compact(bits).unwrap().work().unwrap().try_u128().unwrap();
            let divisor = baseline * numerator;
            let seconds = ((work * 600 * denominator + divisor / 2) / divisor).max(1) as u64;
            let timestamp = s.last_timestamp() + seconds;
            s.accept(height, timestamp, bits, timestamp).unwrap();
            total += seconds;
            if height > 1500 { tail += seconds; }
        }
        (total, tail)
    }

    #[test]
    fn compact_difficulty_power_1000x_2000_blocks() {
        let (total, tail) = simulate_shock(1000, 1);
        println!("mean all={}, last500={}", total as f64 / 2000.0, tail as f64 / 500.0);
        assert!((540 * 500..=660 * 500).contains(&tail));
    }

    #[test]
    fn compact_difficulty_power_divided_1000_2000_blocks() {
        let (total, tail) = simulate_shock(1, 1000);
        println!("mean all={}, last500={}", total as f64 / 2000.0, tail as f64 / 500.0);
        assert!((540 * 500..=660 * 500).contains(&tail));
        // A 10-block retarget cannot undo the initial slow window. Do not
        // claim that the mean across ALL 2000 blocks meets the tolerance.
    }

    #[test]
    fn pow_limit_never_exceeded_by_retarget() {
        // A1: a long window can only bring the target back to the limit.
        for elapsed in [6000u64, 9000, 24_000, u64::MAX] {
            let next = retarget_compact_limited(POW_LIMIT_COMPACT, elapsed).unwrap();
            assert_eq!(next, POW_LIMIT_COMPACT);
        }
        // From a harder target, easing stops exactly at the limit.
        let harder = retarget_compact(POW_LIMIT_COMPACT, 1).unwrap();
        assert!(within_pow_limit(harder));
        assert_eq!(retarget_compact_limited(harder, u64::MAX).unwrap(), POW_LIMIT_COMPACT);
        // Unlimited arithmetic is unchanged.
        assert_eq!(retarget_compact(POW_LIMIT_COMPACT, u64::MAX), Ok(0x2003fffc));
    }

    #[test]
    fn pow_limit_rejected_in_state_and_by_accept() {
        assert!(DifficultyState::new(0, 100_000, 0x2001fffe).is_err());
        assert!(DifficultyState::new(0, 100_000, 0x2100ffff).is_err());
        let mut s = DifficultyState::new(0, 100_000, POW_LIMIT_COMPACT).unwrap();
        let before = s.clone();
        assert_eq!(s.accept(1, 100_600, 0x2001fffe, 100_600), Err("incorrect difficulty"));
        assert_eq!(s, before);
        // Ten very slow blocks keep the chain at the limit, never easier.
        for h in 1..=10 {
            let t = 100_000 + h * 100_000;
            s.accept(h, t, s.next_bits(), t).unwrap();
        }
        assert_eq!(s.next_bits(), POW_LIMIT_COMPACT);
    }

    #[test]
    fn pow_limit_divided_power_converges_without_dropping_below_limit() {
        // Same shock as compact_difficulty_power_divided_1000_2000_blocks,
        // checking every intermediate target against the limit.
        let start = 0x1e0fffff;
        let baseline = Target256::from_compact(start).unwrap().work().unwrap().try_u128().unwrap();
        let mut s = DifficultyState::new(0, 100_000, start).unwrap();
        for height in 1..=2000u64 {
            let bits = s.next_bits();
            assert!(within_pow_limit(bits));
            let work = Target256::from_compact(bits).unwrap().work().unwrap().try_u128().unwrap();
            let divisor = baseline;
            let seconds = ((work * 600 * 1000 + divisor / 2) / divisor).max(1) as u64;
            let t = s.last_timestamp() + seconds;
            s.accept(height, t, bits, t).unwrap();
        }
    }
}

// Laboratory only. State provenance still depends on an independently trusted anchor.
// Also reopens a snapshot this node wrote itself (M-09).
#[cfg(any(test, feature = "hybride01"))]
impl DifficultyState {
    pub(crate) fn restart_lab_from_parts(
        height: u64, bits: u32, last_timestamp: u64, window_start: u64, window_blocks: u64,
    ) -> Result<Self, &'static str> {
        let age = height.checked_sub(crate::money::HISTORICAL_HEIGHT)
            .ok_or("checkpoint before reference")?;
        if !within_pow_limit(bits)
            || last_timestamp == 0 || window_start == 0
            || window_blocks >= ADJUST_INTERVAL || age % ADJUST_INTERVAL != window_blocks
            || (window_blocks == 0 && window_start != last_timestamp)
            || (window_blocks != 0 && window_start >= last_timestamp)
            || (age < ADJUST_INTERVAL && bits != INITIAL_COMPACT)
        {
            return Err("invalid checkpoint difficulty state");
        }
        Ok(Self { format: DifficultyFormat::Compact, height, bits, last_timestamp, window_start, window_blocks,
            #[cfg(feature = "hybride01")] asert_from: u64::MAX, #[cfg(feature = "hybride01")] asert: None })
    }
}
