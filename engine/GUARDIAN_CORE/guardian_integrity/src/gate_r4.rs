#![forbid(unsafe_code)]

use std::path::Path;

use crate::{
    Hash,
    Manifest,
    Finding,
    digest,
};

use crate::disk_r2::{
    verify_disk,
    DiskError,
};

use crate::trust_r3::{
    Approval,
    TrustPolicy,
    TrustState,
    TrustError,
};

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct MemoryRecord {
    pub generation: u64,
    pub policy_id: Hash,
    pub policy_epoch: u64,
    pub minimum_version: u64,
    pub manifest_id: Option<Hash>,
}

impl MemoryRecord {
    pub fn valid(&self) -> bool {

        self.generation > 0
            && self.policy_id != [0;32]
            && self.policy_epoch > 0
            && self.minimum_version > 0
            && self.manifest_id != Some([0;32])
    }
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum MemoryError {
    Unavailable,
    InvalidRecord,
    Conflict,
    WriteFailed,
}

pub trait TrustMemory {

    fn load(
        &self,
    ) -> Result<MemoryRecord,MemoryError>;

    // A real backend must implement atomic comparison
    // and replacement, with durable commit.
    fn compare_and_store(
        &mut self,
        expected: MemoryRecord,
        next: MemoryRecord,
    ) -> Result<(),MemoryError>;
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Denial {
    Memory(MemoryError),
    Trust(TrustError),
    Disk(DiskError),
    PolicyMismatch,
    Rollback,
    ConflictingVersion,
    UnexpectedMemory,
    GenerationOverflow,
    Faulted,
}

#[derive(Debug)]
pub enum Decision {
    // This is a verification result, not an OS
    // execution permission or an executable handle.
    Verified {
        manifest_id: Hash,
        version: u64,
        generation: u64,
    },
    NonConforming(Vec<Finding>),
    Denied(Denial),
}

impl Decision {
    pub fn is_verified(&self) -> bool {
        matches!(self,Self::Verified { .. })
    }
}

pub struct IntegrityGate<M: TrustMemory> {
    policy: TrustPolicy,
    memory: M,
    remembered: MemoryRecord,
    faulted: bool,
}

impl<M: TrustMemory> IntegrityGate<M> {

    pub fn new(
        policy: TrustPolicy,
        memory: M,
    ) -> Result<Self,Denial> {

        let record = memory.load()
            .map_err(Denial::Memory)?;

        if !record.valid() {
            return Err(Denial::Memory(
                MemoryError::InvalidRecord
            ));
        }

        if record.policy_id != policy.fingerprint()
            || record.policy_epoch != policy.epoch()
        {
            return Err(Denial::PolicyMismatch);
        }

        Ok(Self {
            policy,
            memory,
            remembered: record,
            faulted: false,
        })
    }

    pub fn remembered(&self) -> MemoryRecord {
        self.remembered
    }

    pub fn faulted(&self) -> bool {
        self.faulted
    }

    fn fail(&mut self,reason: Denial) -> Decision {
        self.faulted = true;
        Decision::Denied(reason)
    }

    fn check_memory(
        &mut self,
    ) -> Result<(),Denial> {

        if self.faulted {
            return Err(Denial::Faulted);
        }

        match self.memory.load() {

            Ok(record)
                if record.valid()
                && record == self.remembered =>
            {
                Ok(())
            }

            Ok(_) => {
                self.faulted = true;
                Err(Denial::UnexpectedMemory)
            }

            Err(error) => {
                self.faulted = true;
                Err(Denial::Memory(error))
            }
        }
    }

    pub fn evaluate(
        &mut self,
        manifest: &Manifest,
        policy_id: Hash,
        approvals: &[Approval],
        root: &Path,
    ) -> Decision {

        if let Err(reason) = self.check_memory() {
            return Decision::Denied(reason);
        }

        if policy_id != self.remembered.policy_id {
            return Decision::Denied(
                Denial::PolicyMismatch
            );
        }

        if manifest.version <
            self.remembered.minimum_version
        {
            return Decision::Denied(Denial::Rollback);
        }

        let identity =
            digest(&manifest.signing_bytes());

        if manifest.version ==
            self.remembered.minimum_version
        {
            if let Some(previous) =
                self.remembered.manifest_id
            {
                if previous != identity {
                    return Decision::Denied(
                        Denial::ConflictingVersion
                    );
                }
            }
        }

        let trust = match TrustState::new(
            self.policy.clone(),
            self.remembered.minimum_version,
        ) {
            Ok(value) => value,
            Err(error) => {
                return Decision::Denied(
                    Denial::Trust(error)
                );
            }
        };

        let authenticated =
            match trust.authenticate_release(
                manifest,
                policy_id,
                approvals,
            ) {
                Ok(value) => value,
                Err(error) => {
                    return Decision::Denied(
                        Denial::Trust(error)
                    );
                }
            };

        let report = match verify_disk(
            &authenticated,root
        ) {
            Ok(value) => value,
            Err(error) => {
                return Decision::Denied(
                    Denial::Disk(error)
                );
            }
        };

        if !report.is_clean() {
            return Decision::NonConforming(
                report.findings().to_vec()
            );
        }

        if let Err(reason) = self.check_memory() {
            return Decision::Denied(reason);
        }

        let unchanged =
            self.remembered.minimum_version
                == manifest.version
            && self.remembered.manifest_id
                == Some(identity);

        if !unchanged {

            let generation =
                match self.remembered.generation
                    .checked_add(1)
                {
                    Some(value) => value,
                    None => {
                        return self.fail(
                            Denial::GenerationOverflow
                        );
                    }
                };

            let next = MemoryRecord {
                generation,
                policy_id,
                policy_epoch: self.policy.epoch(),
                minimum_version: manifest.version,
                manifest_id: Some(identity),
            };

            if let Err(error) =
                self.memory.compare_and_store(
                    self.remembered,next
                )
            {
                return self.fail(
                    Denial::Memory(error)
                );
            }

            match self.memory.load() {

                Ok(record) if record == next => {
                    self.remembered = next;
                }

                Ok(_) => {
                    return self.fail(
                        Denial::UnexpectedMemory
                    );
                }

                Err(error) => {
                    return self.fail(
                        Denial::Memory(error)
                    );
                }
            }
        }

        if let Err(reason) = self.check_memory() {
            return Decision::Denied(reason);
        }

        Decision::Verified {
            manifest_id: identity,
            version: manifest.version,
            generation: self.remembered.generation,
        }
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::{Component,FindingKind};

    use ed25519_dalek::{Signer,SigningKey};

    use std::cell::Cell;
    use std::rc::Rc;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64,Ordering};

    const CONTEXT: Hash = [31;32];

    static NEXT: AtomicU64 = AtomicU64::new(0);

    #[derive(Clone)]
    struct MockMemory {
        record: Rc<Cell<MemoryRecord>>,
        unavailable: Rc<Cell<bool>>,
        fail_write: Rc<Cell<bool>>,
        false_commit: Rc<Cell<bool>>,
    }

    impl TrustMemory for MockMemory {

        fn load(
            &self,
        ) -> Result<MemoryRecord,MemoryError> {

            if self.unavailable.get() {
                return Err(MemoryError::Unavailable);
            }

            Ok(self.record.get())
        }

        fn compare_and_store(
            &mut self,
            expected: MemoryRecord,
            next: MemoryRecord,
        ) -> Result<(),MemoryError> {

            if self.unavailable.get() {
                return Err(MemoryError::Unavailable);
            }

            if self.fail_write.get() {
                return Err(MemoryError::WriteFailed);
            }

            if self.record.get() != expected {
                return Err(MemoryError::Conflict);
            }

            if !self.false_commit.get() {
                self.record.set(next);
            }

            Ok(())
        }
    }

    struct Fixture(PathBuf);

    impl Fixture {
        fn new(data: &[u8]) -> Self {

            let path = std::env::temp_dir().join(
                format!(
                    "novbit_integrity_r4_{}_{}_{}",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(
                            std::time::UNIX_EPOCH
                        ).unwrap().as_nanos(),
                    NEXT.fetch_add(
                        1,Ordering::Relaxed
                    )
                )
            );

            fs::create_dir(&path).unwrap();

            fs::write(
                path.join("core.bin"),data
            ).unwrap();

            Self(path)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_file(
                self.0.join("core.bin")
            );

            let _ = fs::remove_file(
                self.0.join("unknown.bin")
            );

            let _ = fs::remove_dir(&self.0);
        }
    }

    fn key(n: u8) -> SigningKey {
        // Synthetic laboratory keys only.
        SigningKey::from_bytes(&[n;32])
    }

    fn policy() -> TrustPolicy {
        TrustPolicy::new(
            CONTEXT,1,2,
            &[
                key(17).verifying_key().to_bytes(),
                key(18).verifying_key().to_bytes(),
                key(19).verifying_key().to_bytes(),
            ]
        ).unwrap()
    }

    fn memory() -> MockMemory {

        let p = policy();

        MockMemory {
            record: Rc::new(Cell::new(
                MemoryRecord {
                    generation: 1,
                    policy_id: p.fingerprint(),
                    policy_epoch: p.epoch(),
                    minimum_version: 1,
                    manifest_id: None,
                }
            )),
            unavailable: Rc::new(Cell::new(false)),
            fail_write: Rc::new(Cell::new(false)),
            false_commit: Rc::new(Cell::new(false)),
        }
    }

    fn manifest(
        version: u64,
        data: &[u8],
    ) -> Manifest {

        Manifest::new(
            CONTEXT,version,
            &[Component {
                name: "core.bin".into(),
                digest: digest(data),
            }]
        ).unwrap()
    }

    fn approvals(m: &Manifest) -> Vec<Approval> {

        let bytes = policy()
            .release_bytes(m).unwrap();

        [17u8,18u8].iter().map(|n| {

            let k = key(*n);

            Approval {
                signer: k.verifying_key().to_bytes(),
                signature: k.sign(&bytes).to_bytes(),
            }
        }).collect()
    }

    fn evaluate(
        gate: &mut IntegrityGate<MockMemory>,
        m: &Manifest,
        fixture: &Fixture,
    ) -> Decision {

        gate.evaluate(
            m,
            policy().fingerprint(),
            &approvals(m),
            &fixture.0,
        )
    }

    #[test]
    fn valid_release_committed() {

        let fixture = Fixture::new(b"original");
        let store = memory();

        let mut gate = IntegrityGate::new(
            policy(),store.clone()
        ).unwrap();

        let m = manifest(2,b"original");

        assert!(evaluate(
            &mut gate,&m,&fixture
        ).is_verified());

        assert_eq!(store.record.get().generation,2);
        assert_eq!(
            store.record.get().minimum_version,2
        );
    }

    #[test]
    fn unchanged_release_no_extra_write() {

        let fixture = Fixture::new(b"original");

        let mut gate = IntegrityGate::new(
            policy(),memory()
        ).unwrap();

        let m = manifest(1,b"original");

        assert!(evaluate(
            &mut gate,&m,&fixture
        ).is_verified());

        let first = gate.remembered();

        assert!(evaluate(
            &mut gate,&m,&fixture
        ).is_verified());

        assert_eq!(gate.remembered(),first);
    }

    #[test]
    fn modified_file_denied() {

        let fixture = Fixture::new(b"changed");
        let store = memory();

        let mut gate = IntegrityGate::new(
            policy(),store.clone()
        ).unwrap();

        let m = manifest(2,b"original");

        match evaluate(&mut gate,&m,&fixture) {

            Decision::NonConforming(findings) => {
                assert_eq!(
                    findings[0].kind,
                    FindingKind::Modified
                );
            }

            _ => panic!("MODIFIED FILE NOT REFUSED"),
        }

        assert_eq!(store.record.get().generation,1);
    }

    #[test]
    fn missing_file_denied() {

        let fixture = Fixture::new(b"original");

        fs::remove_file(
            fixture.0.join("core.bin")
        ).unwrap();

        let mut gate = IntegrityGate::new(
            policy(),memory()
        ).unwrap();

        let m = manifest(1,b"original");

        match evaluate(&mut gate,&m,&fixture) {

            Decision::NonConforming(findings) => {
                assert_eq!(
                    findings[0].kind,
                    FindingKind::Missing
                );
            }

            _ => panic!("MISSING FILE NOT REFUSED"),
        }
    }

    #[test]
    fn unknown_file_denied() {

        let fixture = Fixture::new(b"original");

        fs::write(
            fixture.0.join("unknown.bin"),b"unknown"
        ).unwrap();

        let mut gate = IntegrityGate::new(
            policy(),memory()
        ).unwrap();

        let m = manifest(1,b"original");

        match evaluate(&mut gate,&m,&fixture) {

            Decision::NonConforming(findings) => {
                assert_eq!(
                    findings[0].kind,
                    FindingKind::Unknown
                );
            }

            _ => panic!("UNKNOWN FILE NOT REFUSED"),
        }
    }

    #[test]
    fn invalid_signature_denied() {

        let fixture = Fixture::new(b"original");

        let mut gate = IntegrityGate::new(
            policy(),memory()
        ).unwrap();

        let m = manifest(1,b"original");
        let mut a = approvals(&m);

        a[0].signature[0] ^= 1;

        assert!(matches!(
            gate.evaluate(
                &m,
                policy().fingerprint(),
                &a,
                &fixture.0,
            ),
            Decision::Denied(
                Denial::Trust(
                    TrustError::InvalidSignature
                )
            )
        ));
    }

    #[test]
    fn insufficient_signatures_denied() {

        let fixture = Fixture::new(b"original");

        let mut gate = IntegrityGate::new(
            policy(),memory()
        ).unwrap();

        let m = manifest(1,b"original");
        let a = approvals(&m);

        assert!(matches!(
            gate.evaluate(
                &m,
                policy().fingerprint(),
                &a[..1],
                &fixture.0,
            ),
            Decision::Denied(
                Denial::Trust(
                    TrustError::InsufficientSignatures
                )
            )
        ));
    }

    #[test]
    fn unavailable_memory_at_start() {

        let store = memory();
        store.unavailable.set(true);

        assert!(matches!(
            IntegrityGate::new(policy(),store),
            Err(Denial::Memory(
                MemoryError::Unavailable
            ))
        ));
    }

    #[test]
    fn unavailable_memory_latches_fault() {

        let fixture = Fixture::new(b"original");
        let store = memory();

        let mut gate = IntegrityGate::new(
            policy(),store.clone()
        ).unwrap();

        store.unavailable.set(true);

        let m = manifest(1,b"original");

        assert!(matches!(
            evaluate(&mut gate,&m,&fixture),
            Decision::Denied(
                Denial::Memory(
                    MemoryError::Unavailable
                )
            )
        ));

        store.unavailable.set(false);

        assert!(gate.faulted());

        assert!(matches!(
            evaluate(&mut gate,&m,&fixture),
            Decision::Denied(Denial::Faulted)
        ));
    }

    #[test]
    fn write_failure_denies_release() {

        let fixture = Fixture::new(b"original");
        let store = memory();

        let mut gate = IntegrityGate::new(
            policy(),store.clone()
        ).unwrap();

        store.fail_write.set(true);

        let m = manifest(2,b"original");

        assert!(matches!(
            evaluate(&mut gate,&m,&fixture),
            Decision::Denied(
                Denial::Memory(
                    MemoryError::WriteFailed
                )
            )
        ));

        assert!(gate.faulted());
        assert_eq!(store.record.get().generation,1);
    }

    #[test]
    fn false_commit_detected() {

        let fixture = Fixture::new(b"original");
        let store = memory();

        let mut gate = IntegrityGate::new(
            policy(),store.clone()
        ).unwrap();

        store.false_commit.set(true);

        let m = manifest(2,b"original");

        assert!(matches!(
            evaluate(&mut gate,&m,&fixture),
            Decision::Denied(
                Denial::UnexpectedMemory
            )
        ));

        assert!(gate.faulted());
    }

    #[test]
    fn unexpected_memory_change_denied() {

        let fixture = Fixture::new(b"original");
        let store = memory();

        let mut gate = IntegrityGate::new(
            policy(),store.clone()
        ).unwrap();

        let mut changed = store.record.get();

        changed.generation += 1;

        store.record.set(changed);

        let m = manifest(1,b"original");

        assert!(matches!(
            evaluate(&mut gate,&m,&fixture),
            Decision::Denied(
                Denial::UnexpectedMemory
            )
        ));
    }

    #[test]
    fn rollback_after_gate_recreation() {

        let fixture = Fixture::new(b"original");
        let store = memory();

        {
            let mut gate = IntegrityGate::new(
                policy(),store.clone()
            ).unwrap();

            let m = manifest(3,b"original");

            assert!(evaluate(
                &mut gate,&m,&fixture
            ).is_verified());
        }

        let mut restored = IntegrityGate::new(
            policy(),store
        ).unwrap();

        let old = manifest(2,b"original");

        assert!(matches!(
            evaluate(&mut restored,&old,&fixture),
            Decision::Denied(Denial::Rollback)
        ));
    }

    #[test]
    fn same_version_conflict_after_recreation() {

        let fixture = Fixture::new(b"original");
        let store = memory();

        {
            let mut gate = IntegrityGate::new(
                policy(),store.clone()
            ).unwrap();

            let m = manifest(2,b"original");

            assert!(evaluate(
                &mut gate,&m,&fixture
            ).is_verified());
        }

        let mut restored = IntegrityGate::new(
            policy(),store
        ).unwrap();

        let conflict = manifest(2,b"changed");

        assert!(matches!(
            evaluate(
                &mut restored,&conflict,&fixture
            ),
            Decision::Denied(
                Denial::ConflictingVersion
            )
        ));
    }

    #[test]
    fn policy_mismatch_at_start() {

        let store = memory();
        let mut record = store.record.get();

        record.policy_id = [99;32];

        store.record.set(record);

        assert!(matches!(
            IntegrityGate::new(policy(),store),
            Err(Denial::PolicyMismatch)
        ));
    }

    #[test]
    fn invalid_record_refused() {

        let store = memory();
        let mut record = store.record.get();

        record.generation = 0;

        store.record.set(record);

        assert!(matches!(
            IntegrityGate::new(policy(),store),
            Err(Denial::Memory(
                MemoryError::InvalidRecord
            ))
        ));
    }

    #[test]
    fn generation_overflow_refused() {

        let fixture = Fixture::new(b"original");
        let store = memory();
        let mut record = store.record.get();

        record.generation = u64::MAX;

        store.record.set(record);

        let mut gate = IntegrityGate::new(
            policy(),store
        ).unwrap();

        let m = manifest(2,b"original");

        assert!(matches!(
            evaluate(&mut gate,&m,&fixture),
            Decision::Denied(
                Denial::GenerationOverflow
            )
        ));
    }

    #[test]
    fn disk_error_denies_release() {

        let mut gate = IntegrityGate::new(
            policy(),memory()
        ).unwrap();

        let m = manifest(1,b"original");

        assert!(matches!(
            gate.evaluate(
                &m,
                policy().fingerprint(),
                &approvals(&m),
                Path::new("relative"),
            ),
            Decision::Denied(
                Denial::Disk(
                    DiskError::InvalidRoot
                )
            )
        ));
    }
}