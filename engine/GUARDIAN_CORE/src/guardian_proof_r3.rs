#![forbid(unsafe_code)]

use novbit_bulletproofs::block::Block;
use novbit_bulletproofs::consensus::ConsensusState;
use novbit_bulletproofs::transaction_intent::Id;

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum ContextError {
    InvalidReference,
    WrongParent,
    WrongHeight,
    HeightOverflow,
    InvalidClock,
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Assessment {
    ContextUnavailable(ContextError),
    ValidCandidate {
        checkpoint: Id,
        block: Id,
        height: u64,
    },
    RejectedByCore {
        checkpoint: Id,
        declared_hash: Id,
        height: u64,
    },
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Recommendation {
    RequestContext,
    ContinueNormalValidation,
    DoNotAcceptCandidate,
}

fn check_context(
    checkpoint: Id,
    base_height: u64,
    base_time: u64,
    parent: Id,
    candidate_height: u64,
    now: u64,
) -> Result<(),ContextError> {

    if checkpoint == [0;32] {
        return Err(ContextError::InvalidReference);
    }

    if now == 0 || now < base_time {
        return Err(ContextError::InvalidClock);
    }

    let expected = base_height.checked_add(1)
        .ok_or(ContextError::HeightOverflow)?;

    if parent != checkpoint {
        return Err(ContextError::WrongParent);
    }

    if candidate_height != expected {
        return Err(ContextError::WrongHeight);
    }

    Ok(())
}

pub fn inspect_candidate(
    base: &ConsensusState,
    block: &Block,
    now: u64,
) -> Assessment {

    if let Err(error) = check_context(
        base.tip(),
        base.height(),
        base.timestamp(),
        block.previous,
        block.height,
        now,
    ) {
        return Assessment::ContextUnavailable(error);
    }

    // The original consensus state remains unchanged.
    // CORE remains the only consensus authority.

    let mut candidate = base.clone();

    match candidate.apply_block(block,now) {

        Ok(_) => Assessment::ValidCandidate {
            checkpoint: base.tip(),
            block: block.hash,
            height: block.height,
        },

        Err(_) => Assessment::RejectedByCore {
            checkpoint: base.tip(),
            declared_hash: block.hash,
            height: block.height,
        },
    }
}

impl Assessment {

    pub fn recommendation(&self) -> Recommendation {

        match self {

            Self::ContextUnavailable(_) =>
                Recommendation::RequestContext,

            Self::ValidCandidate { .. } =>
                Recommendation::ContinueNormalValidation,

            Self::RejectedByCore { .. } =>
                Recommendation::DoNotAcceptCandidate,
        }
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn correct_context() {
        assert_eq!(
            check_context([1;32],93,100,[1;32],94,200),
            Ok(())
        );
    }

    #[test]
    fn zero_reference_refused() {
        assert_eq!(
            check_context([0;32],93,100,[0;32],94,200),
            Err(ContextError::InvalidReference)
        );
    }

    #[test]
    fn wrong_parent_refused() {
        assert_eq!(
            check_context([1;32],93,100,[2;32],94,200),
            Err(ContextError::WrongParent)
        );
    }

    #[test]
    fn zero_parent_refused() {
        assert_eq!(
            check_context([1;32],93,100,[0;32],94,200),
            Err(ContextError::WrongParent)
        );
    }

    #[test]
    fn old_height_refused() {
        assert_eq!(
            check_context([1;32],93,100,[1;32],93,200),
            Err(ContextError::WrongHeight)
        );
    }

    #[test]
    fn skipped_height_refused() {
        assert_eq!(
            check_context([1;32],93,100,[1;32],95,200),
            Err(ContextError::WrongHeight)
        );
    }

    #[test]
    fn overflow_refused() {
        assert_eq!(
            check_context(
                [1;32],u64::MAX,100,[1;32],0,200
            ),
            Err(ContextError::HeightOverflow)
        );
    }

    #[test]
    fn zero_clock_refused() {
        assert_eq!(
            check_context([1;32],93,100,[1;32],94,0),
            Err(ContextError::InvalidClock)
        );
    }

    #[test]
    fn clock_rollback_refused() {
        assert_eq!(
            check_context([1;32],93,100,[1;32],94,99),
            Err(ContextError::InvalidClock)
        );
    }

    #[test]
    fn equal_clock_allowed_for_core_review() {
        assert_eq!(
            check_context([1;32],93,100,[1;32],94,100),
            Ok(())
        );
    }

    #[test]
    fn context_error_requests_context() {

        let result = Assessment::ContextUnavailable(
            ContextError::WrongParent
        );

        assert_eq!(
            result.recommendation(),
            Recommendation::RequestContext
        );
    }

    #[test]
    fn valid_candidate_continues_normal_validation() {

        let result = Assessment::ValidCandidate {
            checkpoint: [1;32],
            block: [2;32],
            height: 94,
        };

        assert_eq!(
            result.recommendation(),
            Recommendation::ContinueNormalValidation
        );
    }

    #[test]
    fn rejected_candidate_not_accepted() {

        let result = Assessment::RejectedByCore {
            checkpoint: [1;32],
            declared_hash: [2;32],
            height: 94,
        };

        assert_eq!(
            result.recommendation(),
            Recommendation::DoNotAcceptCandidate
        );
    }

    fn base() -> ConsensusState {

        ConsensusState::experimental_reference(
            [93;32],100_000
        ).unwrap()
    }

    fn empty(state: &ConsensusState) -> Block {

        Block::new(
            state.height()+1,
            state.tip(),
            100_600,
            state.next_bits(),
        )
    }

    #[test]
    fn wrong_parent_candidate() {

        let state = base();
        let mut block = empty(&state);

        block.previous = [7;32];

        assert_eq!(
            inspect_candidate(&state,&block,100_600),
            Assessment::ContextUnavailable(
                ContextError::WrongParent
            )
        );
    }

    #[test]
    fn wrong_height_candidate() {

        let state = base();
        let mut block = empty(&state);

        block.height += 1;

        assert_eq!(
            inspect_candidate(&state,&block,100_600),
            Assessment::ContextUnavailable(
                ContextError::WrongHeight
            )
        );
    }

    #[test]
    fn malformed_candidate_rejected_by_core() {

        let state = base();
        let mut block = empty(&state);

        block.version = u32::MAX;

        assert!(matches!(
            inspect_candidate(&state,&block,100_600),
            Assessment::RejectedByCore { .. }
        ));
    }

    #[test]
    fn rejected_candidate_preserves_reference() {

        let state = base();
        let before = state.clone();
        let mut block = empty(&state);

        block.version = u32::MAX;

        inspect_candidate(&state,&block,100_600);

        assert_eq!(state,before);
    }

    #[test]
    fn malformed_candidate_not_authorized() {

        let state = base();
        let mut block = empty(&state);

        block.version = u32::MAX;

        assert_eq!(
            inspect_candidate(&state,&block,100_600)
                .recommendation(),
            Recommendation::DoNotAcceptCandidate
        );
    }
}