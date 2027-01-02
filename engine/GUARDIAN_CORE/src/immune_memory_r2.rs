#![forbid(unsafe_code)]

use novbit_bulletproofs::block::Block;
use novbit_bulletproofs::consensus::ConsensusState;

use crate::immune_consensus_r1::{
    ImmuneConsensus, ImmuneError,
};

use crate::shield51_r1::{
    RiskLevel, ShieldSnapshot, SettlementDecision,
};

use crate::payment_proof_pp1::{
    PaymentReceipt, verify_payment,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryError {
    Unavailable,
    InvalidState,
    StaleState,
    Consensus(ImmuneError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryState {
    pub generation: u64,
    pub risk: RiskLevel,
}

pub trait ImmuneMemory {
    fn load(&self) -> Result<MemoryState, MemoryError>;

    fn raise(
        &mut self,
        expected: MemoryState,
        risk: RiskLevel,
    ) -> Result<MemoryState, MemoryError>;
}

pub struct PersistentImmune<M: ImmuneMemory> {
    engine: ImmuneConsensus,
    base: ConsensusState,
    history: Vec<Block>,
    memory: M,
    remembered: MemoryState,
    faulted: bool,
}

impl<M: ImmuneMemory> PersistentImmune<M> {
    pub fn new(
        base: ConsensusState,
        capacity: usize,
        memory: M,
    ) -> Result<Self, MemoryError> {
        let remembered = memory.load()?;

        if remembered.generation == 0 {
            return Err(MemoryError::InvalidState);
        }

        let engine = ImmuneConsensus::new(
            base.clone(), capacity
        ).map_err(MemoryError::Consensus)?;

        Ok(Self {
            engine,
            base,
            history: Vec::new(),
            memory,
            remembered,
            faulted: false,
        })
    }

    pub fn state(&self) -> &ConsensusState {
        self.engine.state()
    }

    pub fn effective_risk(&self) -> RiskLevel {
        if self.faulted {
            return RiskLevel::Critical;
        }

        match self.memory.load() {
            Ok(current) if current == self.remembered => {
                current.risk.max(self.engine.defense().risk)
            }
            _ => RiskLevel::Critical,
        }
    }

    pub fn consider_branch(
        &mut self,
        candidate: &[Block],
        now: u64,
    ) -> Result<ShieldSnapshot, MemoryError> {
        if self.faulted {
            return Err(MemoryError::Unavailable);
        }

        match self.memory.load() {
            Ok(current) if current == self.remembered => {}
            _ => {
                self.faulted = true;
                return Err(MemoryError::StaleState);
            }
        }

        // Validate on an isolated in-memory candidate.
        let mut staged_engine = self.engine.clone();

        let snapshot = staged_engine
            .consider_branch(candidate, now)
            .map_err(MemoryError::Consensus)?;

        let staged_history = candidate.to_vec();

        let risk = snapshot.risk.max(self.remembered.risk);

        if risk > self.remembered.risk {
            let expected_generation = match
                self.remembered.generation.checked_add(1)
            {
                Some(value) => value,
                None => {
                    self.faulted = true;
                    return Err(MemoryError::InvalidState);
                }
            };

            match self.memory.raise(self.remembered, risk) {
                Ok(saved)
                    if saved.risk == risk
                    && saved.generation == expected_generation =>
                {
                    self.remembered = saved;
                }
                _ => {
                    self.faulted = true;
                    return Err(MemoryError::Unavailable);
                }
            }
        }

        // Confirm persistence before adopting the candidate.
        match self.memory.load() {
            Ok(current) if current == self.remembered => {}
            _ => {
                self.faulted = true;
                return Err(MemoryError::StaleState);
            }
        }

        self.engine = staged_engine;
        self.history = staged_history;

        let mut effective = snapshot;
        effective.risk = effective.risk.max(self.remembered.risk);
        effective.suspended = effective.risk == RiskLevel::Critical;

        Ok(effective)
    }

    pub fn evaluate_payment(
        &self,
        now: u64,
        receipt: &PaymentReceipt,
        expected_recipient: [u8;32],
        expected_amount: u64,
        opening: &[u8;32],
    ) -> SettlementDecision {

        let required = match self.effective_risk() {
            RiskLevel::Normal => 6,
            RiskLevel::Watch => 12,
            RiskLevel::Elevated => 24,
            RiskLevel::Severe => 48,
            RiskLevel::Critical => {
                return SettlementDecision::Suspended;
            }
        };

        let payment = verify_payment(
            &self.base,
            &self.history,
            now,
            self.engine.state().tip(),
            receipt,
            expected_recipient,
            expected_amount,
            1,
            opening,
        );

        match payment {
            Ok(p) if p.confirmations >= required => {
                let final_required = match self.effective_risk() {
                    RiskLevel::Normal => 6,
                    RiskLevel::Watch => 12,
                    RiskLevel::Elevated => 24,
                    RiskLevel::Severe => 48,
                    RiskLevel::Critical => {
                        return SettlementDecision::Suspended;
                    }
                };

                if p.confirmations < final_required {
                    SettlementDecision::InsufficientConfirmations
                } else {
                    SettlementDecision::Allowed
                }
            }
            Ok(_) => SettlementDecision::InsufficientConfirmations,
            Err(_) => SettlementDecision::PaymentUnverified,
        }
    }
}
#[cfg(test)]
mod r2a_tests {
    use super::*;
    use std::cell::Cell;
    use std::rc::Rc;

    #[derive(Clone)]
    struct TestMemory {
        state: Rc<Cell<MemoryState>>,
        unavailable: Rc<Cell<bool>>,
    }

    impl ImmuneMemory for TestMemory {
        fn load(&self) -> Result<MemoryState, MemoryError> {
            if self.unavailable.get() {
                Err(MemoryError::Unavailable)
            } else {
                Ok(self.state.get())
            }
        }

        fn raise(
            &mut self,
            expected: MemoryState,
            risk: RiskLevel,
        ) -> Result<MemoryState, MemoryError> {
            let old = self.load()?;

            if old != expected || risk <= old.risk {
                return Err(MemoryError::InvalidState);
            }

            let next = MemoryState {
                generation: old.generation.checked_add(1)
                    .ok_or(MemoryError::InvalidState)?,
                risk,
            };

            self.state.set(next);
            Ok(next)
        }
    }

    fn base() -> ConsensusState {
        ConsensusState::experimental_reference(
            [93u8;32], 100_000
        ).unwrap()
    }

    fn memory(risk: RiskLevel) -> TestMemory {
        TestMemory {
            state: Rc::new(Cell::new(MemoryState {
                generation: 1,
                risk,
            })),
            unavailable: Rc::new(Cell::new(false)),
        }
    }

    #[test]
    fn normal_memory_restored() {
        let engine = PersistentImmune::new(
            base(), 1024, memory(RiskLevel::Normal)
        ).unwrap();

        assert_eq!(engine.effective_risk(), RiskLevel::Normal);
    }

    #[test]
    fn critical_memory_restored() {
        let engine = PersistentImmune::new(
            base(), 1024, memory(RiskLevel::Critical)
        ).unwrap();

        assert_eq!(engine.effective_risk(), RiskLevel::Critical);
    }

    #[test]
    fn elevated_memory_restored() {
        let engine = PersistentImmune::new(
            base(), 1024, memory(RiskLevel::Elevated)
        ).unwrap();

        assert_eq!(engine.effective_risk(), RiskLevel::Elevated);
    }

    #[test]
    fn unavailable_memory_refuses_start() {
        let store = memory(RiskLevel::Normal);
        store.unavailable.set(true);

        assert!(PersistentImmune::new(
            base(), 1024, store
        ).is_err());
    }

    #[test]
    fn unavailable_memory_suspends() {
        let store = memory(RiskLevel::Normal);

        let engine = PersistentImmune::new(
            base(), 1024, store.clone()
        ).unwrap();

        store.unavailable.set(true);

        assert_eq!(engine.effective_risk(), RiskLevel::Critical);
    }

    #[test]
    fn unexpected_memory_change_suspends() {
        let store = memory(RiskLevel::Elevated);

        let engine = PersistentImmune::new(
            base(), 1024, store.clone()
        ).unwrap();

        store.state.set(MemoryState {
            generation: 1,
            risk: RiskLevel::Normal,
        });

        assert_eq!(engine.effective_risk(), RiskLevel::Critical);
    }

    #[test]
    fn invalid_branch_preserves_state() {
        let store = memory(RiskLevel::Normal);

        let mut engine = PersistentImmune::new(
            base(), 1024, store.clone()
        ).unwrap();

        let before = engine.state().clone();
        let saved = store.state.get();

        assert!(engine.consider_branch(&[], 1_000_000).is_err());
        assert_eq!(engine.state(), &before);
        assert_eq!(store.state.get(), saved);
    }

    #[test]
    fn memory_failure_latches_fault() {
        let store = memory(RiskLevel::Normal);

        let mut engine = PersistentImmune::new(
            base(), 1024, store.clone()
        ).unwrap();

        let before = engine.state().clone();

        store.unavailable.set(true);

        assert!(engine.consider_branch(&[], 1_000_000).is_err());

        store.unavailable.set(false);

        assert_eq!(engine.state(), &before);
        assert_eq!(engine.effective_risk(), RiskLevel::Critical);
    }
}