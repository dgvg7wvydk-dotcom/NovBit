#![forbid(unsafe_code)]

use novbit_bulletproofs::block::Block;
use novbit_bulletproofs::consensus::ConsensusState;

use crate::payment_proof_pp1::{
    PaymentReceipt, verify_payment,
};

use crate::shield51_r1::{
    Shield51, ShieldSnapshot,
    ChainObservation, SettlementDecision,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImmuneError {
    InvalidCapacity,
    InvalidBase,
    InvalidBranch,
    InsufficientWork,
    DefensiveFailure,
}

#[derive(Clone)]
pub struct ImmuneConsensus {
    base: ConsensusState,
    active: ConsensusState,
    history: Vec<Block>,
    shield: Shield51,
    capacity: usize,
}

impl ImmuneConsensus {
    pub fn new(
        base: ConsensusState,
        capacity: usize,
    ) -> Result<Self, ImmuneError> {
        if capacity == 0 || capacity > 1024 {
            return Err(ImmuneError::InvalidCapacity);
        }

        let shield = Shield51::new(
            base.tip(),
            base.height(),
            base.work(),
        ).map_err(|_| ImmuneError::InvalidBase)?;

        Ok(Self {
            active: base.clone(),
            base,
            history: Vec::new(),
            shield,
            capacity,
        })
    }

    pub fn state(&self) -> &ConsensusState {
        &self.active
    }

    pub fn defense(&self) -> ShieldSnapshot {
        self.shield.snapshot()
    }

    pub fn tracked_blocks(&self) -> usize {
        self.history.len()
    }

    pub fn consider_branch(
        &mut self,
        candidate: &[Block],
        now: u64,
    ) -> Result<ShieldSnapshot, ImmuneError> {
        if candidate.is_empty()
            || candidate.len() > self.capacity
        {
            return Err(ImmuneError::InvalidBranch);
        }

        // Every candidate block must pass consensus.
        let mut verified = self.base.clone();

        for block in candidate {
            verified.apply_block(block, now)
                .map_err(|_| ImmuneError::InvalidBranch)?;
        }

        if verified.work() <= self.active.work() {
            return Err(ImmuneError::InsufficientWork);
        }

        // Common ancestor is computed internally.
        let common = self.history.iter()
            .zip(candidate.iter())
            .take_while(|(a,b)| a.hash == b.hash)
            .count();

        let common_height = self.base.height()
            .checked_add(common as u64)
            .ok_or(ImmuneError::DefensiveFailure)?;

        let next_history = candidate.to_vec();

        let event = ChainObservation {
            previous_tip: self.active.tip(),
            new_tip: verified.tip(),
            previous_height: self.active.height(),
            new_height: verified.height(),
            common_height,
            previous_work: self.active.work(),
            new_work: verified.work(),
        };

        let result = self.shield.observe(event)
            .map_err(|_| ImmuneError::DefensiveFailure)?;

        self.active = verified;
        self.history = next_history;

        Ok(result)
    }

    // No caller-supplied confirmation count.
    // Payment evidence is verified against the active chain.
    pub fn evaluate_payment(
        &self,
        now: u64,
        receipt: &PaymentReceipt,
        expected_recipient: [u8;32],
        expected_amount: u64,
        opening: &[u8;32],
    ) -> SettlementDecision {
        let tip = self.active.tip();

        if self.shield.snapshot().suspended {
            return SettlementDecision::Suspended;
        }

        match verify_payment(
            &self.base,
            &self.history,
            now,
            tip,
            receipt,
            expected_recipient,
            expected_amount,
            1,
            opening,
        ) {
            Ok(payment) => self.shield.evaluate_payment(
                true,
                tip,
                payment.confirmations,
            ),

            Err(_) => SettlementDecision::PaymentUnverified,
        }
    }
}