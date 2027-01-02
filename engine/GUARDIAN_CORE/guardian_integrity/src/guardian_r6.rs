#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::Path;

use crate::{
    Hash,
    Manifest,
    Component,
    MAX_COMPONENTS,
    MAX_NAME,
};

use crate::trust_r3::{
    Approval,
    TrustPolicy,
    MAX_SIGNERS,
};

use crate::gate_r4::{
    TrustMemory,
    MemoryRecord,
    MemoryError,
    IntegrityGate,
    Decision,
    Denial,
};

use crate::memory_r5::JournalMemory;

const MAGIC: &[u8;8] = b"NOVBGR06";

pub const MAX_PACKAGE: usize = 2 * 1024 * 1024;

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum PackageError {
    Format,
    Capacity,
    InvalidManifest,
    DuplicateSigner,
    NonCanonical,
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {

    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes,offset: 0 }
    }

    fn take(
        &mut self,
        size: usize,
    ) -> Result<&'a [u8],PackageError> {

        let end = self.offset.checked_add(size)
            .ok_or(PackageError::Capacity)?;

        let result = self.bytes
            .get(self.offset..end)
            .ok_or(PackageError::Format)?;

        self.offset = end;

        Ok(result)
    }

    fn u16(&mut self) -> Result<u16,PackageError> {

        let mut bytes = [0;2];
        bytes.copy_from_slice(self.take(2)?);

        Ok(u16::from_le_bytes(bytes))
    }

    fn u32(&mut self) -> Result<u32,PackageError> {

        let mut bytes = [0;4];
        bytes.copy_from_slice(self.take(4)?);

        Ok(u32::from_le_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64,PackageError> {

        let mut bytes = [0;8];
        bytes.copy_from_slice(self.take(8)?);

        Ok(u64::from_le_bytes(bytes))
    }

    fn hash(&mut self) -> Result<Hash,PackageError> {

        let mut bytes = [0;32];
        bytes.copy_from_slice(self.take(32)?);

        Ok(bytes)
    }

    fn finished(&self) -> bool {
        self.offset == self.bytes.len()
    }
}

pub struct SignedPackage {
    manifest: Manifest,
    policy_id: Hash,
    approvals: Vec<Approval>,
}

impl SignedPackage {

    pub fn new(
        manifest: Manifest,
        policy_id: Hash,
        mut approvals: Vec<Approval>,
    ) -> Result<Self,PackageError> {

        if policy_id == [0;32] {
            return Err(PackageError::Format);
        }

        if approvals.is_empty()
            || approvals.len() > MAX_SIGNERS
        {
            return Err(PackageError::Capacity);
        }

        let mut seen = BTreeSet::new();

        for approval in &approvals {

            if !seen.insert(approval.signer) {
                return Err(
                    PackageError::DuplicateSigner
                );
            }
        }

        approvals.sort_by_key(|a| a.signer);

        Ok(Self {
            manifest,
            policy_id,
            approvals,
        })
    }

    pub fn encode(
        &self,
    ) -> Result<Vec<u8>,PackageError> {

        let mut bytes = Vec::new();

        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&self.policy_id);

        bytes.extend_from_slice(
            &self.manifest.context
        );

        bytes.extend_from_slice(
            &self.manifest.version.to_le_bytes()
        );

        bytes.extend_from_slice(
            &(self.manifest.entries.len() as u32)
                .to_le_bytes()
        );

        for (name,hash) in &self.manifest.entries {

            bytes.extend_from_slice(
                &(name.len() as u16).to_le_bytes()
            );

            bytes.extend_from_slice(name.as_bytes());
            bytes.extend_from_slice(hash);
        }

        bytes.extend_from_slice(
            &(self.approvals.len() as u16)
                .to_le_bytes()
        );

        for approval in &self.approvals {

            bytes.extend_from_slice(
                &approval.signer
            );

            bytes.extend_from_slice(
                &approval.signature
            );
        }

        if bytes.len() > MAX_PACKAGE {
            return Err(PackageError::Capacity);
        }

        Ok(bytes)
    }

    pub fn decode(
        bytes: &[u8],
    ) -> Result<Self,PackageError> {

        if bytes.len() > MAX_PACKAGE {
            return Err(PackageError::Capacity);
        }

        let mut reader = Reader::new(bytes);

        if reader.take(8)? != MAGIC {
            return Err(PackageError::Format);
        }

        let policy_id = reader.hash()?;
        let context = reader.hash()?;
        let version = reader.u64()?;
        let count = reader.u32()? as usize;

        if count == 0 || count > MAX_COMPONENTS {
            return Err(PackageError::Capacity);
        }

        let mut components = Vec::with_capacity(count);

        for _ in 0..count {

            let length = reader.u16()? as usize;

            if length == 0 || length > MAX_NAME {
                return Err(PackageError::Format);
            }

            let name = std::str::from_utf8(
                reader.take(length)?
            ).map_err(
                |_| PackageError::Format
            )?.to_owned();

            let digest = reader.hash()?;

            components.push(Component {
                name,
                digest,
            });
        }

        let manifest = Manifest::new(
            context,version,&components
        ).map_err(
            |_| PackageError::InvalidManifest
        )?;

        let count = reader.u16()? as usize;

        if count == 0 || count > MAX_SIGNERS {
            return Err(PackageError::Capacity);
        }

        let mut approvals = Vec::with_capacity(count);

        for _ in 0..count {

            let signer = reader.hash()?;
            let mut signature = [0;64];

            signature.copy_from_slice(
                reader.take(64)?
            );

            approvals.push(Approval {
                signer,
                signature,
            });
        }

        if !reader.finished() {
            return Err(PackageError::Format);
        }

        let package = Self::new(
            manifest,policy_id,approvals
        )?;

        if package.encode()?.as_slice() != bytes {
            return Err(PackageError::NonCanonical);
        }

        Ok(package)
    }
}

// The implementation must be independently protected.
// A second ordinary file is not a trusted anchor.
pub trait IndependentAnchor {

    fn load(
        &self,
    ) -> Result<MemoryRecord,MemoryError>;

    fn advance(
        &mut self,
        expected: MemoryRecord,
        next: MemoryRecord,
    ) -> Result<(),MemoryError>;
}

pub struct AnchoredMemory<
    M: TrustMemory,
    A: IndependentAnchor,
> {
    journal: M,
    anchor: A,
    faulted: bool,
}

impl<M: TrustMemory,A: IndependentAnchor>
    AnchoredMemory<M,A>
{
    pub fn new(
        journal: M,
        anchor: A,
    ) -> Result<Self,MemoryError> {

        let memory = Self {
            journal,
            anchor,
            faulted: false,
        };

        memory.load()?;

        Ok(memory)
    }
}

impl<M: TrustMemory,A: IndependentAnchor>
    TrustMemory for AnchoredMemory<M,A>
{
    fn load(
        &self,
    ) -> Result<MemoryRecord,MemoryError> {

        if self.faulted {
            return Err(MemoryError::Unavailable);
        }

        let journal = self.journal.load()?;
        let anchor = self.anchor.load()?;

        if !journal.valid()
            || !anchor.valid()
            || journal != anchor
        {
            return Err(MemoryError::Conflict);
        }

        Ok(journal)
    }

    fn compare_and_store(
        &mut self,
        expected: MemoryRecord,
        next: MemoryRecord,
    ) -> Result<(),MemoryError> {

        if self.load()? != expected {
            return Err(MemoryError::Conflict);
        }

        if !next.valid()
            || expected.generation.checked_add(1)
                != Some(next.generation)
            || next.minimum_version
                < expected.minimum_version
            || next.policy_id != expected.policy_id
            || next.policy_epoch != expected.policy_epoch
            || next.manifest_id.is_none()
        {
            return Err(MemoryError::InvalidRecord);
        }

        if next.minimum_version
            == expected.minimum_version
        {
            if let Some(identity) = expected.manifest_id {

                if next.manifest_id != Some(identity) {
                    return Err(MemoryError::Conflict);
                }
            }
        }

        // Any partial commit causes a fail-closed state.
        self.faulted = true;

        self.journal.compare_and_store(
            expected,next
        )?;

        if self.journal.load()? != next {
            return Err(MemoryError::Conflict);
        }

        self.anchor.advance(expected,next)?;

        if self.anchor.load()? != next
            || self.journal.load()? != next
        {
            return Err(MemoryError::Conflict);
        }

        self.faulted = false;

        Ok(())
    }
}

#[derive(Debug)]
pub enum GuardianResult {
    InvalidPackage(PackageError),
    Integrity(Decision),
}

impl GuardianResult {

    pub fn is_verified(&self) -> bool {

        match self {

            Self::Integrity(decision) =>
                decision.is_verified(),

            Self::InvalidPackage(_) => false,
        }
    }
}

pub struct Guardian<
    M: TrustMemory,
    A: IndependentAnchor,
> {
    gate: IntegrityGate<AnchoredMemory<M,A>>,
}

pub type PersistentGuardian<A> =
    Guardian<JournalMemory,A>;

impl<M: TrustMemory,A: IndependentAnchor>
    Guardian<M,A>
{
    pub fn new(
        policy: TrustPolicy,
        journal: M,
        anchor: A,
    ) -> Result<Self,Denial> {

        let memory = AnchoredMemory::new(
            journal,anchor
        ).map_err(Denial::Memory)?;

        let gate = IntegrityGate::new(
            policy,memory
        )?;

        Ok(Self { gate })
    }

    pub fn verify(
        &mut self,
        package_bytes: &[u8],
        component_root: &Path,
    ) -> GuardianResult {

        let package =
            match SignedPackage::decode(package_bytes) {

                Ok(value) => value,

                Err(error) => {
                    return GuardianResult::
                        InvalidPackage(error);
                }
            };

        GuardianResult::Integrity(
            self.gate.evaluate(
                &package.manifest,
                package.policy_id,
                &package.approvals,
                component_root,
            )
        )
    }

    pub fn remembered(&self) -> MemoryRecord {
        self.gate.remembered()
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::digest;

    use ed25519_dalek::{
        Signer,SigningKey
    };

    use std::cell::Cell;
    use std::rc::Rc;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{
        AtomicU64,Ordering
    };

    const CONTEXT: Hash = [31;32];

    static NEXT: AtomicU64 = AtomicU64::new(0);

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
            ],
        ).unwrap()
    }

    fn manifest(version: u64) -> Manifest {

        Manifest::new(
            CONTEXT,version,
            &[Component {
                name: "core.bin".into(),
                digest: digest(b"original"),
            }],
        ).unwrap()
    }

    fn package(version: u64) -> SignedPackage {

        let p = policy();
        let m = manifest(version);

        let message = p.release_bytes(&m).unwrap();

        let approvals = [17u8,18u8]
            .iter().map(|n| {

                let k = key(*n);

                Approval {
                    signer: k.verifying_key().to_bytes(),
                    signature: k.sign(&message).to_bytes(),
                }
            }).collect();

        SignedPackage::new(
            m,p.fingerprint(),approvals
        ).unwrap()
    }

    fn initial() -> MemoryRecord {

        MemoryRecord {
            generation: 1,
            policy_id: policy().fingerprint(),
            policy_epoch: 1,
            minimum_version: 1,
            manifest_id: None,
        }
    }

    fn next() -> MemoryRecord {

        let mut record = initial();

        record.generation = 2;
        record.minimum_version = 2;
        record.manifest_id = Some([42;32]);

        record
    }

    #[derive(Clone)]
    struct MockStore {
        record: Rc<Cell<MemoryRecord>>,
        fail: Rc<Cell<bool>>,
    }

    impl MockStore {

        fn new(record: MemoryRecord) -> Self {

            Self {
                record: Rc::new(Cell::new(record)),
                fail: Rc::new(Cell::new(false)),
            }
        }

        fn read(
            &self,
        ) -> Result<MemoryRecord,MemoryError> {

            if self.fail.get() {
                return Err(MemoryError::Unavailable);
            }

            Ok(self.record.get())
        }

        fn write(
            &self,
            expected: MemoryRecord,
            next: MemoryRecord,
        ) -> Result<(),MemoryError> {

            if self.read()? != expected {
                return Err(MemoryError::Conflict);
            }

            self.record.set(next);

            Ok(())
        }
    }

    impl TrustMemory for MockStore {

        fn load(
            &self,
        ) -> Result<MemoryRecord,MemoryError> {

            self.read()
        }

        fn compare_and_store(
            &mut self,
            expected: MemoryRecord,
            next: MemoryRecord,
        ) -> Result<(),MemoryError> {

            self.write(expected,next)
        }
    }

    impl IndependentAnchor for MockStore {

        fn load(
            &self,
        ) -> Result<MemoryRecord,MemoryError> {

            self.read()
        }

        fn advance(
            &mut self,
            expected: MemoryRecord,
            next: MemoryRecord,
        ) -> Result<(),MemoryError> {

            self.write(expected,next)
        }
    }

    struct Fixture(PathBuf);

    impl Fixture {

        fn new() -> Self {

            let path = std::env::temp_dir().join(
                format!(
                    "novbit_guardian_r6_{}_{}_{}",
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
                path.join("core.bin"),b"original"
            ).unwrap();

            Self(path)
        }
    }

    impl Drop for Fixture {

        fn drop(&mut self) {

            let _ = fs::remove_file(
                self.0.join("core.bin")
            );

            let _ = fs::remove_dir(&self.0);
        }
    }

    #[test]
    fn package_roundtrip() {

        let bytes = package(1).encode().unwrap();

        let decoded =
            SignedPackage::decode(&bytes).unwrap();

        assert_eq!(
            decoded.encode().unwrap(),bytes
        );
    }

    #[test]
    fn truncated_package_refused() {

        let bytes = package(1).encode().unwrap();

        assert!(SignedPackage::decode(
            &bytes[..bytes.len()-1]
        ).is_err());
    }

    #[test]
    fn trailing_bytes_refused() {

        let mut bytes = package(1).encode().unwrap();

        bytes.push(0);

        assert!(SignedPackage::decode(
            &bytes
        ).is_err());
    }

    #[test]
    fn oversized_package_refused() {

        let bytes = vec![0;MAX_PACKAGE+1];

        assert!(matches!(
            SignedPackage::decode(&bytes),
            Err(PackageError::Capacity)
        ));
    }

    #[test]
    fn invalid_magic_refused() {

        let mut bytes = package(1).encode().unwrap();

        bytes[0] ^= 1;

        assert!(SignedPackage::decode(
            &bytes
        ).is_err());
    }

    #[test]
    fn excessive_components_refused() {

        let mut bytes = package(1).encode().unwrap();

        bytes[80..84].copy_from_slice(
            &u32::MAX.to_le_bytes()
        );

        assert!(matches!(
            SignedPackage::decode(&bytes),
            Err(PackageError::Capacity)
        ));
    }

    #[test]
    fn duplicate_signer_refused() {

        let p = package(1);

        let a = p.approvals[0].clone();

        assert!(matches!(
            SignedPackage::new(
                manifest(1),
                policy().fingerprint(),
                vec![a.clone(),a],
            ),
            Err(PackageError::DuplicateSigner)
        ));
    }

    #[test]
    fn noncanonical_signer_order_refused() {

        let mut bytes = package(1).encode().unwrap();

        let start = bytes.len()-192;

        let first = bytes[start..start+96].to_vec();
        let second = bytes[start+96..].to_vec();

        bytes[start..start+96]
            .copy_from_slice(&second);

        bytes[start+96..]
            .copy_from_slice(&first);

        assert!(matches!(
            SignedPackage::decode(&bytes),
            Err(PackageError::NonCanonical)
        ));
    }

    #[test]
    fn anchor_mismatch_refused() {

        let journal = MockStore::new(initial());
        let anchor = MockStore::new(next());

        assert!(matches!(
            AnchoredMemory::new(journal,anchor),
            Err(MemoryError::Conflict)
        ));
    }

    #[test]
    fn matching_anchor_commit() {

        let journal = MockStore::new(initial());
        let anchor = MockStore::new(initial());

        let mut memory = AnchoredMemory::new(
            journal.clone(),anchor.clone()
        ).unwrap();

        memory.compare_and_store(
            initial(),next()
        ).unwrap();

        assert_eq!(journal.record.get(),next());
        assert_eq!(anchor.record.get(),next());
    }

    #[test]
    fn journal_suffix_rollback_detected() {

        let journal = MockStore::new(initial());
        let anchor = MockStore::new(initial());

        {
            let mut memory = AnchoredMemory::new(
                journal.clone(),anchor.clone()
            ).unwrap();

            memory.compare_and_store(
                initial(),next()
            ).unwrap();
        }

        journal.record.set(initial());

        assert!(matches!(
            AnchoredMemory::new(journal,anchor),
            Err(MemoryError::Conflict)
        ));
    }

    #[test]
    fn unavailable_anchor_refused() {

        let journal = MockStore::new(initial());
        let anchor = MockStore::new(initial());

        anchor.fail.set(true);

        assert!(matches!(
            AnchoredMemory::new(journal,anchor),
            Err(MemoryError::Unavailable)
        ));
    }

    #[test]
    fn partial_commit_refused_on_reopen() {

        let journal = MockStore::new(next());
        let anchor = MockStore::new(initial());

        assert!(matches!(
            AnchoredMemory::new(journal,anchor),
            Err(MemoryError::Conflict)
        ));
    }

    #[test]
    fn unified_verification() {

        let fixture = Fixture::new();

        let mut guardian = Guardian::new(
            policy(),
            MockStore::new(initial()),
            MockStore::new(initial()),
        ).unwrap();

        let bytes = package(2).encode().unwrap();

        assert!(guardian.verify(
            &bytes,&fixture.0
        ).is_verified());

        assert_eq!(
            guardian.remembered().minimum_version,2
        );
    }

    #[test]
    fn unified_modified_file_refused() {

        let fixture = Fixture::new();

        fs::write(
            fixture.0.join("core.bin"),
            b"modified"
        ).unwrap();

        let mut guardian = Guardian::new(
            policy(),
            MockStore::new(initial()),
            MockStore::new(initial()),
        ).unwrap();

        let bytes = package(2).encode().unwrap();

        assert!(!guardian.verify(
            &bytes,&fixture.0
        ).is_verified());

        assert_eq!(
            guardian.remembered().generation,1
        );
    }

    #[test]
    fn unified_forged_signature_refused() {

        let fixture = Fixture::new();

        let mut guardian = Guardian::new(
            policy(),
            MockStore::new(initial()),
            MockStore::new(initial()),
        ).unwrap();

        let mut bytes = package(2).encode().unwrap();

        let last = bytes.len()-1;

        bytes[last] ^= 1;

        assert!(!guardian.verify(
            &bytes,&fixture.0
        ).is_verified());
    }

    #[test]
    fn unified_old_release_refused() {

        let fixture = Fixture::new();

        let mut guardian = Guardian::new(
            policy(),
            MockStore::new(initial()),
            MockStore::new(initial()),
        ).unwrap();

        let newer = package(3).encode().unwrap();
        let older = package(2).encode().unwrap();

        assert!(guardian.verify(
            &newer,&fixture.0
        ).is_verified());

        assert!(!guardian.verify(
            &older,&fixture.0
        ).is_verified());
    }

    #[test]
    fn unified_invalid_package_refused() {

        let mut guardian = Guardian::new(
            policy(),
            MockStore::new(initial()),
            MockStore::new(initial()),
        ).unwrap();

        assert!(matches!(
            guardian.verify(
                b"invalid",
                Path::new("unused")
            ),
            GuardianResult::InvalidPackage(_)
        ));
    }
}