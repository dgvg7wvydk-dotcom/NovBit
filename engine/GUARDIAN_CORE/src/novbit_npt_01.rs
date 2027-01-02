#![forbid(unsafe_code)]

use novbit_bulletproofs::difficulty::Work320;
use novbit_bulletproofs::block::Block;
use novbit_bulletproofs::consensus::ConsensusState;

use crate::shield51_r1::{Shield51, RiskLevel};

pub type Id = [u8;32];

pub const MAX_BRANCH_BLOCKS: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreatError {
    InvalidContext,
    EmptyBranch,
    Capacity,
    InvalidActiveChain,
    InvalidCandidate,
    ActiveStateMismatch,
    InsufficientWork,
    NoReorganization,
    Arithmetic,
}

pub struct ThreatEvidence {
    pub checkpoint: Id,
    pub observed_tip: Id,
    pub candidate: Vec<Block>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedThreat {
    checkpoint: Id,
    previous_tip: Id,
    competing_tip: Id,
    common_height: u64,
    depth: u64,
    previous_work: Work320,
    competing_work: Work320,
    risk: RiskLevel,
}

impl VerifiedThreat {
    pub fn checkpoint(&self) -> Id {
        self.checkpoint
    }

    pub fn previous_tip(&self) -> Id {
        self.previous_tip
    }

    pub fn competing_tip(&self) -> Id {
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

    pub fn risk(&self) -> RiskLevel {
        self.risk
    }
}

pub fn verify_threat(
    trusted_base: &ConsensusState,
    local_active: &ConsensusState,
    local_history: &[Block],
    evidence: &ThreatEvidence,
    now: u64,
) -> Result<VerifiedThreat, ThreatError> {

    // The local node supplies its own trusted context.
    // No remote peer may choose the trusted checkpoint.

    if evidence.checkpoint != trusted_base.tip()
        || evidence.observed_tip != local_active.tip()
        || evidence.checkpoint == [0u8;32]
    {
        return Err(ThreatError::InvalidContext);
    }

    if local_history.is_empty()
        || evidence.candidate.is_empty()
    {
        return Err(ThreatError::EmptyBranch);
    }

    if local_history.len() > MAX_BRANCH_BLOCKS
        || evidence.candidate.len() > MAX_BRANCH_BLOCKS
    {
        return Err(ThreatError::Capacity);
    }

    // Independently rebuild the locally accepted branch.

    let mut previous = trusted_base.clone();

    for block in local_history {
        previous.apply_block(block,now)
            .map_err(|_| ThreatError::InvalidActiveChain)?;
    }

    if &previous != local_active {
        return Err(ThreatError::ActiveStateMismatch);
    }

    // Independently verify the competing branch.
    // Proof of work, signatures, supply and other
    // consensus rules are checked by CORE.

    let mut competing = trusted_base.clone();

    for block in &evidence.candidate {
        competing.apply_block(block,now)
            .map_err(|_| ThreatError::InvalidCandidate)?;
    }

    if competing.work() <= previous.work() {
        return Err(ThreatError::InsufficientWork);
    }

    let common = local_history.iter()
        .zip(evidence.candidate.iter())
        .take_while(|(a,b)| a.hash == b.hash)
        .count();

    let common_count = u64::try_from(common)
        .map_err(|_| ThreatError::Arithmetic)?;

    let common_height = trusted_base.height()
        .checked_add(common_count)
        .ok_or(ThreatError::Arithmetic)?;

    let depth = previous.height()
        .checked_sub(common_height)
        .ok_or(ThreatError::Arithmetic)?;

    // An ordinary extension is not a threat.

    if depth == 0 {
        return Err(ThreatError::NoReorganization);
    }

    // Risk is derived locally, never supplied by a peer.

    let risk = Shield51::classify(depth);

    Ok(VerifiedThreat {
        checkpoint: trusted_base.tip(),
        previous_tip: previous.tip(),
        competing_tip: competing.tip(),
        common_height,
        depth,
        previous_work: previous.work(),
        competing_work: competing.work(),
        risk,
    })
}