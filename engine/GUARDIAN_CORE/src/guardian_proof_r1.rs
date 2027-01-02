#![forbid(unsafe_code)]

use novbit_bulletproofs::difficulty::Work320;
use sha2::{Digest,Sha256};
use crate::novbit_npt_01::VerifiedThreat;

pub type ProofId = [u8;32];

const DOMAIN: &[u8] =
    b"NOVBIT/GUARDIAN/PROOF/REORG/R1-WORK320-V2";

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum ProofError {
    InvalidNetwork,
    InvalidContext,
    StaleProof,
    InvalidWork,
    InvalidDepth,
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Severity {
    Normal,
    Watch,
    Elevated,
    Severe,
    Critical,
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Recommendation {
    Confirmations(u64),
    SuspendLocalSettlement,
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct LocalContext {
    pub network: ProofId,
    pub checkpoint: ProofId,
    pub active_tip: ProofId,
}

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct DefenseProof {
    identity: ProofId,
    network: ProofId,
    checkpoint: ProofId,
    previous_tip: ProofId,
    competing_tip: ProofId,
    common_height: u64,
    depth: u64,
    previous_work: Work320,
    competing_work: Work320,
    severity: Severity,
}

fn classify(depth: u64) -> Severity {

    match depth {
        0 => Severity::Normal,
        1 => Severity::Watch,
        2..=3 => Severity::Elevated,
        4..=5 => Severity::Severe,
        _ => Severity::Critical,
    }
}

fn recommendation(
    severity: Severity,
) -> Recommendation {

    match severity {

        Severity::Normal =>
            Recommendation::Confirmations(6),

        Severity::Watch =>
            Recommendation::Confirmations(12),

        Severity::Elevated =>
            Recommendation::Confirmations(24),

        Severity::Severe =>
            Recommendation::Confirmations(48),

        Severity::Critical =>
            Recommendation::SuspendLocalSettlement,
    }
}

impl DefenseProof {

    // The threat must originate from NPT verification.
    // The caller must bind the network identity to
    // the trusted local consensus state.

    pub fn from_verified(
        threat: &VerifiedThreat,
        local: LocalContext,
    ) -> Result<Self,ProofError> {

        Self::build(
            local,
            threat.checkpoint(),
            threat.previous_tip(),
            threat.competing_tip(),
            threat.common_height(),
            threat.depth(),
            threat.previous_work(),
            threat.competing_work(),
        )
    }

    fn build(
        local: LocalContext,
        checkpoint: ProofId,
        previous_tip: ProofId,
        competing_tip: ProofId,
        common_height: u64,
        depth: u64,
        previous_work: Work320,
        competing_work: Work320,
    ) -> Result<Self,ProofError> {

        if local.network == [0;32] {
            return Err(ProofError::InvalidNetwork);
        }

        if checkpoint == [0;32]
            || previous_tip == [0;32]
            || competing_tip == [0;32]
            || previous_tip == competing_tip
            || checkpoint != local.checkpoint
        {
            return Err(ProofError::InvalidContext);
        }

        if previous_tip != local.active_tip {
            return Err(ProofError::StaleProof);
        }

        if depth == 0 {
            return Err(ProofError::InvalidDepth);
        }

        if competing_work <= previous_work {
            return Err(ProofError::InvalidWork);
        }

        let mut hasher = Sha256::new();

        hasher.update(DOMAIN);
        hasher.update(local.network);
        hasher.update(checkpoint);
        hasher.update(previous_tip);
        hasher.update(competing_tip);
        hasher.update(common_height.to_le_bytes());
        hasher.update(depth.to_le_bytes());
        hasher.update(previous_work.to_be_bytes());
        hasher.update(competing_work.to_be_bytes());

        let identity: ProofId =
            hasher.finalize().into();

        Ok(Self {
            identity,
            network: local.network,
            checkpoint,
            previous_tip,
            competing_tip,
            common_height,
            depth,
            previous_work,
            competing_work,
            severity: classify(depth),
        })
    }

    pub fn identity(&self) -> ProofId {
        self.identity
    }

    pub fn network(&self) -> ProofId {
        self.network
    }

    pub fn checkpoint(&self) -> ProofId {
        self.checkpoint
    }

    pub fn previous_tip(&self) -> ProofId {
        self.previous_tip
    }

    pub fn competing_tip(&self) -> ProofId {
        self.competing_tip
    }

    pub fn common_height(&self) -> u64 {
        self.common_height
    }

    pub fn depth(&self) -> u64 {
        self.depth
    }

    pub fn previous_work(&self) -> Work320 {
        self.previous_work
    }

    pub fn competing_work(&self) -> Work320 {
        self.competing_work
    }

    pub fn severity(&self) -> Severity {
        self.severity
    }

    pub fn recommendation(
        &self,
        local: LocalContext,
    ) -> Result<Recommendation,ProofError> {

        if local.network != self.network
            || local.checkpoint != self.checkpoint
        {
            return Err(ProofError::InvalidContext);
        }

        if local.active_tip != self.previous_tip {
            return Err(ProofError::StaleProof);
        }

        Ok(recommendation(self.severity))
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    fn context() -> LocalContext {

        LocalContext {
            network: [11;32],
            checkpoint: [12;32],
            active_tip: [13;32],
        }
    }

    fn synthetic(
        depth: u64,
    ) -> Result<DefenseProof,ProofError> {

        DefenseProof::build(
            context(),
            [12;32],
            [13;32],
            [14;32],
            100,
            depth,
            Work320::from_u128(1000),
            Work320::from_u128(1200),
        )
    }

    #[test]
    fn deterministic_identity() {

        assert_eq!(
            synthetic(3).unwrap().identity(),
            synthetic(3).unwrap().identity()
        );
    }

    #[test]
    fn different_depth_changes_identity() {

        assert_ne!(
            synthetic(2).unwrap().identity(),
            synthetic(3).unwrap().identity()
        );
    }

    #[test]
    fn watch_level() {

        assert_eq!(
            synthetic(1).unwrap().severity(),
            Severity::Watch
        );
    }

    #[test]
    fn elevated_level() {

        for depth in 2..=3 {

            assert_eq!(
                synthetic(depth).unwrap().severity(),
                Severity::Elevated
            );
        }
    }

    #[test]
    fn severe_level() {

        for depth in 4..=5 {

            assert_eq!(
                synthetic(depth).unwrap().severity(),
                Severity::Severe
            );
        }
    }

    #[test]
    fn critical_level() {

        assert_eq!(
            synthetic(6).unwrap().severity(),
            Severity::Critical
        );
    }

    #[test]
    fn zero_depth_refused() {

        assert_eq!(
            synthetic(0),
            Err(ProofError::InvalidDepth)
        );
    }

    #[test]
    fn insufficient_work_refused() {

        assert_eq!(
            DefenseProof::build(
                context(),
                [12;32],
                [13;32],
                [14;32],
                100,3,Work320::from_u128(1000),Work320::from_u128(1000),
            ),
            Err(ProofError::InvalidWork)
        );
    }

    #[test]
    fn wrong_checkpoint_refused() {

        assert_eq!(
            DefenseProof::build(
                context(),
                [99;32],
                [13;32],
                [14;32],
                100,3,Work320::from_u128(1000),Work320::from_u128(1200),
            ),
            Err(ProofError::InvalidContext)
        );
    }

    #[test]
    fn same_tip_refused() {

        assert_eq!(
            DefenseProof::build(
                context(),
                [12;32],
                [13;32],
                [13;32],
                100,3,Work320::from_u128(1000),Work320::from_u128(1200),
            ),
            Err(ProofError::InvalidContext)
        );
    }

    #[test]
    fn empty_network_refused() {

        let mut local = context();

        local.network = [0;32];

        assert_eq!(
            DefenseProof::build(
                local,
                [12;32],
                [13;32],
                [14;32],
                100,3,Work320::from_u128(1000),Work320::from_u128(1200),
            ),
            Err(ProofError::InvalidNetwork)
        );
    }

    #[test]
    fn stale_tip_refused() {

        let mut local = context();

        local.active_tip = [99;32];

        assert_eq!(
            DefenseProof::build(
                local,
                [12;32],
                [13;32],
                [14;32],
                100,3,Work320::from_u128(1000),Work320::from_u128(1200),
            ),
            Err(ProofError::StaleProof)
        );
    }

    #[test]
    fn network_separation() {

        let mut local = context();

        local.network = [22;32];

        let other = DefenseProof::build(
            local,
            [12;32],
            [13;32],
            [14;32],
            100,3,Work320::from_u128(1000),Work320::from_u128(1200),
        ).unwrap();

        assert_ne!(
            other.identity(),
            synthetic(3).unwrap().identity()
        );
    }

    #[test]
    fn recommendation_thresholds() {

        assert_eq!(
            recommendation(Severity::Normal),
            Recommendation::Confirmations(6)
        );

        assert_eq!(
            synthetic(1).unwrap()
                .recommendation(context()),
            Ok(Recommendation::Confirmations(12))
        );

        assert_eq!(
            synthetic(3).unwrap()
                .recommendation(context()),
            Ok(Recommendation::Confirmations(24))
        );

        assert_eq!(
            synthetic(5).unwrap()
                .recommendation(context()),
            Ok(Recommendation::Confirmations(48))
        );
    }

    #[test]
    fn critical_local_suspension() {

        assert_eq!(
            synthetic(6).unwrap()
                .recommendation(context()),
            Ok(
                Recommendation::
                    SuspendLocalSettlement
            )
        );
    }

    #[test]
    fn old_proof_not_reused() {

        let proof = synthetic(6).unwrap();

        let mut local = context();

        local.active_tip = [88;32];

        assert_eq!(
            proof.recommendation(local),
            Err(ProofError::StaleProof)
        );
    }

    #[test]
    fn foreign_network_not_reused() {

        let proof = synthetic(3).unwrap();

        let mut local = context();

        local.network = [77;32];

        assert_eq!(
            proof.recommendation(local),
            Err(ProofError::InvalidContext)
        );
    }

    #[test]
    fn foreign_checkpoint_not_reused() {

        let proof = synthetic(3).unwrap();

        let mut local = context();

        local.checkpoint = [77;32];

        assert_eq!(
            proof.recommendation(local),
            Err(ProofError::InvalidContext)
        );
    }
}