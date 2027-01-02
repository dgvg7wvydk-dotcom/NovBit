#![forbid(unsafe_code)]

use novbit_bulletproofs::difficulty::Work320;

pub type Id = [u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RiskLevel {
    Normal,
    Watch,
    Elevated,
    Severe,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShieldError {
    InvalidTip,
    InvalidHeight,
    InvalidWork,
    InvalidTransition,
    StaleObservation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettlementDecision {
    Allowed,
    InsufficientConfirmations,
    PaymentUnverified,
    StalePayment,
    Suspended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainObservation {
    pub previous_tip: Id,
    pub new_tip: Id,
    pub previous_height: u64,
    pub new_height: u64,
    pub common_height: u64,
    pub previous_work: Work320,
    pub new_work: Work320,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShieldSnapshot {
    pub tip: Id,
    pub height: u64,
    pub work: Work320,
    pub risk: RiskLevel,
    pub last_reorg_depth: u64,
    pub maximum_reorg_depth: u64,
    pub reorg_count: u64,
    pub suspended: bool,
}

#[derive(Clone)]
pub struct Shield51 {
    state: ShieldSnapshot,
}

impl Shield51 {
    pub fn new(
        tip: Id,
        height: u64,
        work: Work320,
    ) -> Result<Self, ShieldError> {
        if tip == [0; 32] {
            return Err(ShieldError::InvalidTip);
        }

        Ok(Self {
            state: ShieldSnapshot {
                tip,
                height,
                work,
                risk: RiskLevel::Normal,
                last_reorg_depth: 0,
                maximum_reorg_depth: 0,
                reorg_count: 0,
                suspended: false,
            },
        })
    }

    pub fn snapshot(&self) -> ShieldSnapshot {
        self.state
    }

    pub fn classify(depth: u64) -> RiskLevel {
        match depth {
            0 => RiskLevel::Normal,
            1 => RiskLevel::Watch,
            2..=3 => RiskLevel::Elevated,
            4..=5 => RiskLevel::Severe,
            _ => RiskLevel::Critical,
        }
    }

    pub fn required_confirmations(&self) -> Option<u64> {
        match self.state.risk {
            RiskLevel::Normal => Some(6),
            RiskLevel::Watch => Some(12),
            RiskLevel::Elevated => Some(24),
            RiskLevel::Severe => Some(48),
            RiskLevel::Critical => None,
        }
    }

    pub fn observe(
        &mut self,
        event: ChainObservation,
    ) -> Result<ShieldSnapshot, ShieldError> {
        let old = self.state;

        if event.previous_tip != old.tip
            || event.previous_height != old.height
            || event.previous_work != old.work
        {
            return Err(ShieldError::StaleObservation);
        }

        if event.new_tip == [0; 32]
            || event.new_tip == old.tip
        {
            return Err(ShieldError::InvalidTip);
        }

        if event.common_height > old.height
            || event.common_height >= event.new_height
        {
            return Err(ShieldError::InvalidHeight);
        }

        if event.new_work <= old.work {
            return Err(ShieldError::InvalidWork);
        }

        let depth = old.height - event.common_height;

        let count = if depth > 0 {
            old.reorg_count
                .checked_add(1)
                .ok_or(ShieldError::InvalidTransition)?
        } else {
            old.reorg_count
        };

        let risk = old.risk.max(Self::classify(depth));

        self.state = ShieldSnapshot {
            tip: event.new_tip,
            height: event.new_height,
            work: event.new_work,
            risk,
            last_reorg_depth: depth,
            maximum_reorg_depth:
                old.maximum_reorg_depth.max(depth),
            reorg_count: count,
            suspended:
                old.suspended || risk == RiskLevel::Critical,
        };

        Ok(self.state)
    }

    pub fn evaluate_payment(
        &self,
        verified: bool,
        verified_tip: Id,
        confirmations: u64,
    ) -> SettlementDecision {
        if self.state.suspended {
            return SettlementDecision::Suspended;
        }

        if !verified {
            return SettlementDecision::PaymentUnverified;
        }

        if verified_tip != self.state.tip {
            return SettlementDecision::StalePayment;
        }

        match self.required_confirmations() {
            Some(required) if confirmations >= required =>
                SettlementDecision::Allowed,

            Some(_) =>
                SettlementDecision::InsufficientConfirmations,

            None =>
                SettlementDecision::Suspended,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shield() -> Shield51 {
        Shield51::new([1; 32], 100, Work320::from_u128(1000)).unwrap()
    }

    fn event(depth: u64) -> ChainObservation {
        ChainObservation {
            previous_tip: [1; 32],
            new_tip: [2; 32],
            previous_height: 100,
            new_height: 101,
            common_height: 100 - depth,
            previous_work: Work320::from_u128(1000),
            new_work: Work320::from_u128(1100),
        }
    }

    #[test]
    fn shield_preserves_high_chainwork() {
        let mut wide = Work320::from_u128(1000).to_be_bytes();
        wide[23] = 1;
        let high = Work320::from_be_bytes(wide);
        let mut s = Shield51::new([1; 32], 100, high).unwrap();
        let mut e = event(0);
        // Same low bits, but not the same authenticated prior work.
        assert_eq!(s.observe(e), Err(ShieldError::StaleObservation));
        e.previous_work = high;
        assert_eq!(s.observe(e), Err(ShieldError::InvalidWork));
        e.new_work = high.checked_add(Work320::from_u128(1)).unwrap();
        assert_eq!(s.observe(e).unwrap().work, e.new_work);
    }

    #[test]
    fn sh51_01_zero_tip() {
        assert!(Shield51::new([0;32],100,Work320::from_u128(1000)).is_err());
    }

    #[test]
    fn sh51_02_normal() {
        assert_eq!(shield().snapshot().risk,RiskLevel::Normal);
    }

    #[test]
    fn sh51_03_normal_threshold() {
        assert_eq!(shield().required_confirmations(),Some(6));
    }

    #[test]
    fn sh51_04_extension() {
        let mut s=shield();
        assert_eq!(s.observe(event(0)).unwrap().reorg_count,0);
    }

    #[test]
    fn sh51_05_watch() {
        let mut s=shield();
        assert_eq!(s.observe(event(1)).unwrap().risk,RiskLevel::Watch);
    }

    #[test]
    fn sh51_06_elevated() {
        let mut s=shield();
        assert_eq!(s.observe(event(2)).unwrap().risk,RiskLevel::Elevated);
    }

    #[test]
    fn sh51_07_severe() {
        let mut s=shield();
        assert_eq!(s.observe(event(4)).unwrap().risk,RiskLevel::Severe);
    }

    #[test]
    fn sh51_08_critical() {
        let mut s=shield();
        assert!(s.observe(event(6)).unwrap().suspended);
    }

    #[test]
    fn sh51_09_lower_work() {
        let mut s=shield();
        let mut e=event(2);
        e.new_work=Work320::from_u128(999);
        assert_eq!(s.observe(e),Err(ShieldError::InvalidWork));
    }

    #[test]
    fn sh51_10_equal_work() {
        let mut s=shield();
        let mut e=event(2);
        e.new_work=Work320::from_u128(1000);
        assert!(s.observe(e).is_err());
    }

    #[test]
    fn sh51_11_stale_tip() {
        let mut s=shield();
        let mut e=event(2);
        e.previous_tip=[9;32];
        assert_eq!(s.observe(e),Err(ShieldError::StaleObservation));
    }

    #[test]
    fn sh51_12_invalid_height() {
        let mut s=shield();
        let mut e=event(2);
        e.common_height=102;
        assert!(s.observe(e).is_err());
    }

    #[test]
    fn sh51_13_atomic_rejection() {
        let mut s=shield();
        let before=s.snapshot();
        let mut e=event(2);
        e.new_tip=[0;32];
        assert!(s.observe(e).is_err());
        assert_eq!(s.snapshot(),before);
    }

    #[test]
    fn sh51_14_payment_allowed() {
        assert_eq!(
            shield().evaluate_payment(true,[1;32],6),
            SettlementDecision::Allowed
        );
    }

    #[test]
    fn sh51_15_insufficient_confirmations() {
        assert_eq!(
            shield().evaluate_payment(true,[1;32],5),
            SettlementDecision::InsufficientConfirmations
        );
    }

    #[test]
    fn sh51_16_unverified_payment() {
        assert_eq!(
            shield().evaluate_payment(false,[1;32],100),
            SettlementDecision::PaymentUnverified
        );
    }

    #[test]
    fn sh51_17_stale_payment() {
        assert_eq!(
            shield().evaluate_payment(true,[2;32],100),
            SettlementDecision::StalePayment
        );
    }

    #[test]
    fn sh51_18_adaptive_threshold() {
        let mut s=shield();
        s.observe(event(2)).unwrap();
        assert_eq!(s.required_confirmations(),Some(24));
    }

    #[test]
    fn sh51_19_suspended_payment() {
        let mut s=shield();
        s.observe(event(6)).unwrap();
        assert_eq!(
            s.evaluate_payment(true,[2;32],10000),
            SettlementDecision::Suspended
        );
    }

    #[test]
    fn sh51_20_preserve_alert() {
        let mut s=shield();
        s.observe(event(6)).unwrap();

        s.observe(ChainObservation {
            previous_tip:[2;32],
            new_tip:[3;32],
            previous_height:101,
            new_height:102,
            common_height:101,
            previous_work:Work320::from_u128(1100),
            new_work:Work320::from_u128(1200),
        }).unwrap();

        assert!(s.snapshot().suspended);
        assert_eq!(s.snapshot().risk,RiskLevel::Critical);
        assert_eq!(s.snapshot().maximum_reorg_depth,6);
        assert_eq!(s.snapshot().reorg_count,1);
    }
}