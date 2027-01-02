use std::collections::HashSet;
use curve25519_dalek::{
    ristretto::CompressedRistretto,
    traits::IsIdentity,
};

type SpendId = [u8; 32];

const MAX_INPUTS: usize = 64;

#[derive(Default, Clone)]
struct SpendRegistry {
    spent: HashSet<SpendId>,
}

#[derive(Debug, PartialEq, Eq)]
enum SpendError {
    Empty,
    TooMany,
    InvalidPoint,
    Duplicate,
    AlreadySpent,
}

impl SpendRegistry {

    fn check(&self, ids: &[SpendId]) -> Result<(), SpendError> {

        if ids.is_empty() {
            return Err(SpendError::Empty);
        }

        if ids.len() > MAX_INPUTS {
            return Err(SpendError::TooMany);
        }

        let mut local = HashSet::new();

        for id in ids {
            let point = CompressedRistretto(*id)
                .decompress()
                .ok_or(SpendError::InvalidPoint)?;

            if point.is_identity() {
                return Err(SpendError::InvalidPoint);
            }

            if !local.insert(*id) {
                return Err(SpendError::Duplicate);
            }

            if self.spent.contains(id) {
                return Err(SpendError::AlreadySpent);
            }
        }

        Ok(())
    }

    // Experimental registry only.
    // Authorization must be verified before calling this.
    fn apply(&mut self, ids: &[SpendId]) -> Result<(), SpendError> {
        self.check(ids)?;

        self.spent.extend(ids.iter().copied());

        Ok(())
    }

    fn count(&self) -> usize {
        self.spent.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::{
        constants::RISTRETTO_BASEPOINT_POINT,
        scalar::Scalar,
    };

    // Synthetic test identifiers, not real key images.
    fn id(n: u64) -> SpendId {
        (RISTRETTO_BASEPOINT_POINT * Scalar::from(n))
            .compress()
            .to_bytes()
    }

    #[test]
    fn first_spend_accepted() {
        let mut r = SpendRegistry::default();

        assert_eq!(r.apply(&[id(1)]), Ok(()));
        assert_eq!(r.count(), 1);
    }

    #[test]
    fn second_spend_rejected() {
        let mut r = SpendRegistry::default();

        r.apply(&[id(1)]).unwrap();

        assert_eq!(
            r.apply(&[id(1)]),
            Err(SpendError::AlreadySpent)
        );
    }

    #[test]
    fn independent_spends() {
        let mut r = SpendRegistry::default();

        r.apply(&[id(1)]).unwrap();
        r.apply(&[id(2)]).unwrap();

        assert_eq!(r.count(), 2);
    }

    #[test]
    fn duplicate_inside_transaction() {
        let mut r = SpendRegistry::default();

        assert_eq!(
            r.apply(&[id(1), id(1)]),
            Err(SpendError::Duplicate)
        );

        assert_eq!(r.count(), 0);
    }

    #[test]
    fn multiple_inputs() {
        let mut r = SpendRegistry::default();

        r.apply(&[id(1), id(2), id(3)]).unwrap();

        assert_eq!(r.count(), 3);
    }

    #[test]
    fn atomic_rejection() {
        let mut r = SpendRegistry::default();

        r.apply(&[id(1)]).unwrap();

        assert!(r.apply(&[id(2), id(1)]).is_err());

        assert_eq!(r.count(), 1);

        assert!(r.apply(&[id(2)]).is_ok());
    }

    #[test]
    fn invalid_point() {
        let mut r = SpendRegistry::default();

        assert_eq!(
            r.apply(&[[255u8; 32]]),
            Err(SpendError::InvalidPoint)
        );
    }

    #[test]
    fn identity_point() {
        let mut r = SpendRegistry::default();

        assert_eq!(
            r.apply(&[id(0)]),
            Err(SpendError::InvalidPoint)
        );
    }

    #[test]
    fn empty_transaction() {
        let mut r = SpendRegistry::default();

        assert_eq!(
            r.apply(&[]),
            Err(SpendError::Empty)
        );
    }

    #[test]
    fn excessive_inputs() {
        let mut r = SpendRegistry::default();

        let ids: Vec<_> = (1..=65).map(id).collect();

        assert_eq!(
            r.apply(&ids),
            Err(SpendError::TooMany)
        );

        assert_eq!(r.count(), 0);
    }

    #[test]
    fn maximum_inputs() {
        let mut r = SpendRegistry::default();

        let ids: Vec<_> = (1..=64).map(id).collect();

        assert!(r.apply(&ids).is_ok());

        assert_eq!(r.count(), 64);
    }

    #[test]
    fn check_does_not_modify_state() {
        let r = SpendRegistry::default();

        assert!(r.check(&[id(1)]).is_ok());

        assert_eq!(r.count(), 0);
    }

    #[test]
    fn simulated_block_conflict() {
        let mut r = SpendRegistry::default();
        let mut candidate = r.clone();

        candidate.apply(&[id(1)]).unwrap();

        assert!(candidate.apply(&[id(1)]).is_err());

        assert_eq!(r.count(), 0);

        assert!(r.apply(&[id(2)]).is_ok());
    }

    #[test]
    fn simulated_fork_isolation() {
        let mut main = SpendRegistry::default();

        main.apply(&[id(1)]).unwrap();

        let mut fork = main.clone();

        fork.apply(&[id(2)]).unwrap();

        assert_eq!(main.count(), 1);
        assert_eq!(fork.count(), 2);
    }

    #[test]
    fn registry_alone_does_not_prove_ownership() {
        let mut r = SpendRegistry::default();

        // A syntactically valid identifier is not
        // proof of ownership or authorization.
        assert!(r.apply(&[id(999)]).is_ok());
    }

    #[test]
    fn performance() {
        let mut r = SpendRegistry::default();

        let ids: Vec<_> = (1..=64).map(id).collect();

        let start = std::time::Instant::now();

        assert!(r.apply(&ids).is_ok());

        println!(
            "64 spend identifiers: {:?}",
            start.elapsed()
        );
    }
}
