#![forbid(unsafe_code)]

use std::collections::{BTreeMap,BTreeSet};

use ed25519_dalek::{Signature,VerifyingKey};

use crate::{
    Hash,
    Manifest,
    AuthenticatedManifest,
    digest,
};

pub const MAX_SIGNERS: usize = 32;

const RELEASE_DOMAIN: &[u8] =
    b"NOVBIT/GUARDIAN/TRUST/RELEASE/R3";

const POLICY_DOMAIN: &[u8] =
    b"NOVBIT/GUARDIAN/TRUST/POLICY/R3";

const ROTATION_DOMAIN: &[u8] =
    b"NOVBIT/GUARDIAN/TRUST/ROTATION/R3";

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum TrustError {
    Empty,
    Capacity,
    InvalidContext,
    InvalidEpoch,
    InvalidThreshold,
    InvalidKey,
    DuplicateKey,
    DuplicateSignature,
    UnknownSigner,
    InvalidSignature,
    InsufficientSignatures,
    Rollback,
    WrongPolicy,
    InvalidRotation,
    Arithmetic,
}

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Approval {
    pub signer: Hash,
    pub signature: [u8;64],
}

#[derive(Debug,Clone)]
pub struct TrustPolicy {
    context: Hash,
    epoch: u64,
    threshold: usize,
    keys: BTreeMap<Hash,VerifyingKey>,
}

impl TrustPolicy {
    pub fn new(
        context: Hash,
        epoch: u64,
        threshold: usize,
        keys: &[Hash],
    ) -> Result<Self,TrustError> {

        if context == [0;32] {
            return Err(TrustError::InvalidContext);
        }

        if epoch == 0 {
            return Err(TrustError::InvalidEpoch);
        }

        if keys.is_empty() {
            return Err(TrustError::Empty);
        }

        if keys.len() > MAX_SIGNERS {
            return Err(TrustError::Capacity);
        }

        if threshold == 0 || threshold > keys.len() {
            return Err(TrustError::InvalidThreshold);
        }

        let mut indexed = BTreeMap::new();

        for bytes in keys {

            let key = VerifyingKey::from_bytes(bytes)
                .map_err(|_| TrustError::InvalidKey)?;

            if key.is_weak() || key.to_bytes() != *bytes {
                return Err(TrustError::InvalidKey);
            }

            if indexed.insert(*bytes,key).is_some() {
                return Err(TrustError::DuplicateKey);
            }
        }

        Ok(Self {
            context,
            epoch,
            threshold,
            keys: indexed,
        })
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn threshold(&self) -> usize {
        self.threshold
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {

        let mut bytes = Vec::new();

        bytes.extend_from_slice(POLICY_DOMAIN);
        bytes.extend_from_slice(&self.context);
        bytes.extend_from_slice(&self.epoch.to_le_bytes());

        bytes.extend_from_slice(
            &(self.threshold as u32).to_le_bytes()
        );

        bytes.extend_from_slice(
            &(self.keys.len() as u32).to_le_bytes()
        );

        for key in self.keys.keys() {
            bytes.extend_from_slice(key);
        }

        bytes
    }

    pub fn fingerprint(&self) -> Hash {
        digest(&self.canonical_bytes())
    }

    fn verify_approvals(
        &self,
        message: &[u8],
        approvals: &[Approval],
    ) -> Result<(),TrustError> {

        if approvals.len() > MAX_SIGNERS {
            return Err(TrustError::Capacity);
        }

        let mut seen = BTreeSet::new();

        for approval in approvals {

            if !seen.insert(approval.signer) {
                return Err(TrustError::DuplicateSignature);
            }

            let key = self.keys.get(&approval.signer)
                .ok_or(TrustError::UnknownSigner)?;

            let signature =
                Signature::from_bytes(&approval.signature);

            key.verify_strict(message,&signature)
                .map_err(|_| TrustError::InvalidSignature)?;
        }

        if seen.len() < self.threshold {
            return Err(TrustError::InsufficientSignatures);
        }

        Ok(())
    }

    pub fn release_bytes(
        &self,
        manifest: &Manifest,
    ) -> Result<Vec<u8>,TrustError> {

        if manifest.context != self.context {
            return Err(TrustError::InvalidContext);
        }

        let mut bytes = Vec::new();

        bytes.extend_from_slice(RELEASE_DOMAIN);
        bytes.extend_from_slice(&self.fingerprint());

        bytes.extend_from_slice(
            &digest(&manifest.signing_bytes())
        );

        Ok(bytes)
    }

    pub fn rotation_bytes(
        &self,
        next: &TrustPolicy,
    ) -> Result<Vec<u8>,TrustError> {

        let expected = self.epoch.checked_add(1)
            .ok_or(TrustError::Arithmetic)?;

        if next.context != self.context
            || next.epoch != expected
        {
            return Err(TrustError::InvalidRotation);
        }

        let mut bytes = Vec::new();

        bytes.extend_from_slice(ROTATION_DOMAIN);
        bytes.extend_from_slice(&self.fingerprint());
        bytes.extend_from_slice(&next.fingerprint());

        Ok(bytes)
    }
}

pub struct TrustState {
    policy: TrustPolicy,
    minimum_version: u64,
    accepted_digest: Option<Hash>,
}

impl TrustState {
    pub fn new(
        policy: TrustPolicy,
        minimum_version: u64,
    ) -> Result<Self,TrustError> {

        if minimum_version == 0 {
            return Err(TrustError::Rollback);
        }

        Ok(Self {
            policy,
            minimum_version,
            accepted_digest: None,
        })
    }

    pub fn policy(&self) -> &TrustPolicy {
        &self.policy
    }

    pub fn minimum_version(&self) -> u64 {
        self.minimum_version
    }

    pub fn authenticate_release<'a>(
        &self,
        manifest: &'a Manifest,
        policy_id: Hash,
        approvals: &[Approval],
    ) -> Result<AuthenticatedManifest<'a>,TrustError> {

        if policy_id != self.policy.fingerprint() {
            return Err(TrustError::WrongPolicy);
        }

        if manifest.context != self.policy.context {
            return Err(TrustError::InvalidContext);
        }

        if manifest.version < self.minimum_version {
            return Err(TrustError::Rollback);
        }

        let identity = digest(&manifest.signing_bytes());

        if manifest.version == self.minimum_version {
            if let Some(previous) = self.accepted_digest {
                if previous != identity {
                    return Err(TrustError::Rollback);
                }
            }
        }

        let message = self.policy.release_bytes(manifest)?;

        self.policy.verify_approvals(
            &message,
            approvals,
        )?;

        Ok(AuthenticatedManifest {
            manifest,
        })
    }

    pub fn accept_release<'a>(
        &mut self,
        manifest: &'a Manifest,
        policy_id: Hash,
        approvals: &[Approval],
    ) -> Result<AuthenticatedManifest<'a>,TrustError> {

        let authenticated = self.authenticate_release(
            manifest,
            policy_id,
            approvals,
        )?;

        self.minimum_version = manifest.version;

        self.accepted_digest = Some(
            digest(&manifest.signing_bytes())
        );

        Ok(authenticated)
    }

    pub fn rotate(
        &mut self,
        next: TrustPolicy,
        old_approvals: &[Approval],
        new_approvals: &[Approval],
    ) -> Result<(),TrustError> {

        let message = self.policy.rotation_bytes(&next)?;

        self.policy.verify_approvals(
            &message,
            old_approvals,
        )?;

        next.verify_approvals(
            &message,
            new_approvals,
        )?;

        self.policy = next;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Component,FindingKind};
    use ed25519_dalek::{Signer,SigningKey};

    const CONTEXT: Hash = [31;32];

    fn key(n: u8) -> SigningKey {
        // Synthetic laboratory keys only.
        SigningKey::from_bytes(&[n;32])
    }

    fn public(n: u8) -> Hash {
        key(n).verifying_key().to_bytes()
    }

    fn approval(n: u8,message: &[u8]) -> Approval {
        Approval {
            signer: public(n),
            signature: key(n).sign(message).to_bytes(),
        }
    }

    fn policy() -> TrustPolicy {
        TrustPolicy::new(
            CONTEXT,1,2,
            &[public(17),public(18),public(19)]
        ).unwrap()
    }

    fn next_policy() -> TrustPolicy {
        TrustPolicy::new(
            CONTEXT,2,2,
            &[public(21),public(22),public(23)]
        ).unwrap()
    }

    fn manifest(version: u64,data: &[u8]) -> Manifest {
        Manifest::new(
            CONTEXT,version,
            &[Component {
                name: "core.bin".into(),
                digest: digest(data),
            }]
        ).unwrap()
    }

    fn state() -> TrustState {
        TrustState::new(policy(),1).unwrap()
    }

    fn approvals(
        p: &TrustPolicy,
        m: &Manifest,
    ) -> Vec<Approval> {
        let bytes = p.release_bytes(m).unwrap();

        vec![
            approval(17,&bytes),
            approval(18,&bytes),
        ]
    }

    #[test]
    fn valid_threshold() {
        let s = state();
        let m = manifest(1,b"original");
        let a = approvals(s.policy(),&m);

        assert!(s.authenticate_release(
            &m,s.policy().fingerprint(),&a
        ).is_ok());
    }

    #[test]
    fn insufficient_signatures() {
        let s = state();
        let m = manifest(1,b"original");
        let a = approvals(s.policy(),&m);

        assert!(matches!(
            s.authenticate_release(
                &m,s.policy().fingerprint(),&a[..1]
            ),
            Err(TrustError::InsufficientSignatures)
        ));
    }

    #[test]
    fn duplicate_signature_refused() {
        let s = state();
        let m = manifest(1,b"original");
        let a = approvals(s.policy(),&m);

        assert!(matches!(
            s.authenticate_release(
                &m,s.policy().fingerprint(),
                &[a[0].clone(),a[0].clone()]
            ),
            Err(TrustError::DuplicateSignature)
        ));
    }

    #[test]
    fn unknown_signer_refused() {
        let s = state();
        let m = manifest(1,b"original");
        let bytes = s.policy().release_bytes(&m).unwrap();

        let a = [
            approval(17,&bytes),
            approval(99,&bytes),
        ];

        assert!(matches!(
            s.authenticate_release(
                &m,s.policy().fingerprint(),&a
            ),
            Err(TrustError::UnknownSigner)
        ));
    }

    #[test]
    fn altered_signature_refused() {
        let s = state();
        let m = manifest(1,b"original");
        let mut a = approvals(s.policy(),&m);

        a[0].signature[0] ^= 1;

        assert!(matches!(
            s.authenticate_release(
                &m,s.policy().fingerprint(),&a
            ),
            Err(TrustError::InvalidSignature)
        ));
    }

    #[test]
    fn altered_manifest_refused() {
        let s = state();
        let m = manifest(1,b"original");
        let a = approvals(s.policy(),&m);
        let altered = manifest(1,b"changed");

        assert!(matches!(
            s.authenticate_release(
                &altered,s.policy().fingerprint(),&a
            ),
            Err(TrustError::InvalidSignature)
        ));
    }

    #[test]
    fn wrong_policy_refused() {
        let s = state();
        let m = manifest(1,b"original");
        let a = approvals(s.policy(),&m);

        assert!(matches!(
            s.authenticate_release(&m,[0;32],&a),
            Err(TrustError::WrongPolicy)
        ));
    }

    #[test]
    fn duplicate_key_refused() {
        assert!(matches!(
            TrustPolicy::new(
                CONTEXT,1,2,
                &[public(17),public(17)]
            ),
            Err(TrustError::DuplicateKey)
        ));
    }

    #[test]
    fn invalid_threshold_refused() {
        assert!(matches!(
            TrustPolicy::new(
                CONTEXT,1,3,
                &[public(17),public(18)]
            ),
            Err(TrustError::InvalidThreshold)
        ));
    }

    #[test]
    fn canonical_policy_order() {
        let p = policy();

        let other = TrustPolicy::new(
            CONTEXT,1,2,
            &[public(19),public(17),public(18)]
        ).unwrap();

        assert_eq!(
            p.fingerprint(),other.fingerprint()
        );
    }

    #[test]
    fn rollback_refused() {
        let mut s = state();
        let m = manifest(2,b"new");
        let a = approvals(s.policy(),&m);
        let id = s.policy().fingerprint();

        s.accept_release(&m,id,&a).unwrap();

        assert_eq!(s.minimum_version(),2);

        let old = manifest(1,b"old");
        let old_a = approvals(s.policy(),&old);

        assert!(matches!(
            s.authenticate_release(&old,id,&old_a),
            Err(TrustError::Rollback)
        ));
    }

    #[test]
    fn conflicting_same_version_refused() {
        let mut s = state();
        let first = manifest(2,b"first");
        let a = approvals(s.policy(),&first);
        let id = s.policy().fingerprint();

        s.accept_release(&first,id,&a).unwrap();

        let conflict = manifest(2,b"second");
        let b = approvals(s.policy(),&conflict);

        assert!(matches!(
            s.authenticate_release(&conflict,id,&b),
            Err(TrustError::Rollback)
        ));
    }

    #[test]
    fn invalid_release_preserves_state() {
        let mut s = state();
        let m = manifest(10,b"future");
        let id = s.policy().fingerprint();

        assert!(s.accept_release(&m,id,&[]).is_err());
        assert_eq!(s.minimum_version(),1);
    }

    #[test]
    fn valid_rotation() {
        let mut s = state();
        let next = next_policy();

        let bytes =
            s.policy().rotation_bytes(&next).unwrap();

        let old = [
            approval(17,&bytes),
            approval(18,&bytes),
        ];

        let new = [
            approval(21,&bytes),
            approval(22,&bytes),
        ];

        s.rotate(next,&old,&new).unwrap();

        assert_eq!(s.policy().epoch(),2);
    }

    #[test]
    fn incomplete_rotation_refused() {
        let mut s = state();
        let next = next_policy();
        let original = s.policy().fingerprint();

        let bytes =
            s.policy().rotation_bytes(&next).unwrap();

        let old = [
            approval(17,&bytes),
            approval(18,&bytes),
        ];

        let new = [approval(21,&bytes)];

        assert_eq!(
            s.rotate(next,&old,&new),
            Err(TrustError::InsufficientSignatures)
        );

        assert_eq!(s.policy().fingerprint(),original);
    }

    #[test]
    fn epoch_jump_refused() {
        let s = state();

        let next = TrustPolicy::new(
            CONTEXT,3,2,
            &[public(21),public(22)]
        ).unwrap();

        assert_eq!(
            s.policy().rotation_bytes(&next),
            Err(TrustError::InvalidRotation)
        );
    }

    #[test]
    fn old_policy_refused_after_rotation() {
        let mut s = state();
        let m = manifest(1,b"original");

        let old_id = s.policy().fingerprint();
        let old_release = approvals(s.policy(),&m);

        let next = next_policy();
        let bytes =
            s.policy().rotation_bytes(&next).unwrap();

        s.rotate(
            next,
            &[approval(17,&bytes),approval(18,&bytes)],
            &[approval(21,&bytes),approval(22,&bytes)],
        ).unwrap();

        assert!(matches!(
            s.authenticate_release(
                &m,old_id,&old_release
            ),
            Err(TrustError::WrongPolicy)
        ));
    }

    #[test]
    fn authenticated_integrity_report() {
        let s = state();
        let m = manifest(1,b"original");
        let a = approvals(s.policy(),&m);

        let verified = s.authenticate_release(
            &m,s.policy().fingerprint(),&a
        ).unwrap();

        let report = verified.inspect(
            &[Component {
                name: "core.bin".into(),
                digest: digest(b"modified"),
            }]
        ).unwrap();

        assert!(!report.is_clean());

        assert_eq!(
            report.findings()[0].kind,
            FindingKind::Modified
        );
    }
}