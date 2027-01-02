#![forbid(unsafe_code)]

// RUSTSEC-2026-0620: experimental builds must use the serial backend.
// Cargo environment overrides can replace the workspace's rustflags.
#[cfg(not(all(
    curve25519_dalek_backend = "serial",
    not(curve25519_dalek_backend = "simd"),
    not(curve25519_dalek_backend = "fiat"),
    not(curve25519_dalek_backend = "avx512"),
    not(curve25519_dalek_backend = "unstable_avx512")
)))]
compile_error!("NOVBIT_CRYPTO_LOCK_CL1: SERIAL_REQUIRED");

#[cfg(novbit_production)]
compile_error!("NOVBIT_CRYPTO_LOCK_CL1: PRODUCTION_FORBIDDEN");

use std::collections::BTreeMap;
use sha2::{Digest, Sha256};
use ed25519_dalek::{Signature, VerifyingKey};

pub type Hash = [u8; 32];

pub const MAX_COMPONENTS: usize = 4096;
pub const MAX_NAME: usize = 240;

const DOMAIN: &[u8] =
    b"NOVBIT/GUARDIAN/INTEGRITY/R1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegrityError {
    Empty,
    Capacity,
    InvalidName,
    Duplicate,
    InvalidVersion,
    WrongContext,
    InvalidSignature,
    InvalidKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    pub name: String,
    pub digest: Hash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingKind {
    Modified,
    Missing,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub name: String,
    pub kind: FindingKind,
}

pub fn digest(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}

fn valid_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_NAME {
        return false;
    }

    name.split('/').all(|part| {
        if part.is_empty()
            || part == "."
            || part == ".."
            || part.ends_with('.')
        {
            return false;
        }

        if !part.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'_' | b'-' | b'.')
        }) {
            return false;
        }

        let stem = part.split('.').next().unwrap_or("");

        !matches!(
            stem,
            "con" | "prn" | "aux" | "nul"
            | "com1" | "com2" | "com3"
            | "com4" | "com5" | "com6"
            | "com7" | "com8" | "com9"
            | "lpt1" | "lpt2" | "lpt3"
            | "lpt4" | "lpt5" | "lpt6"
            | "lpt7" | "lpt8" | "lpt9"
        )
    })
}

fn index(
    entries: &[Component],
) -> Result<BTreeMap<String, Hash>, IntegrityError> {

    if entries.len() > MAX_COMPONENTS {
        return Err(IntegrityError::Capacity);
    }

    let mut result = BTreeMap::new();

    for entry in entries {
        if !valid_name(&entry.name) {
            return Err(IntegrityError::InvalidName);
        }

        if result.insert(
            entry.name.clone(),
            entry.digest
        ).is_some() {
            return Err(IntegrityError::Duplicate);
        }
    }

    Ok(result)
}

pub struct Manifest {
    context: Hash,
    version: u64,
    entries: BTreeMap<String, Hash>,
}

impl Manifest {
    pub fn new(
        context: Hash,
        version: u64,
        entries: &[Component],
    ) -> Result<Self, IntegrityError> {

        if context == [0; 32] {
            return Err(IntegrityError::WrongContext);
        }

        if version == 0 {
            return Err(IntegrityError::InvalidVersion);
        }

        if entries.is_empty() {
            return Err(IntegrityError::Empty);
        }

        Ok(Self {
            context,
            version,
            entries: index(entries)?,
        })
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();

        bytes.extend_from_slice(DOMAIN);
        bytes.extend_from_slice(&self.context);
        bytes.extend_from_slice(
            &self.version.to_le_bytes()
        );
        bytes.extend_from_slice(
            &(self.entries.len() as u32).to_le_bytes()
        );

        for (name, hash) in &self.entries {
            bytes.extend_from_slice(
                &(name.len() as u16).to_le_bytes()
            );
            bytes.extend_from_slice(name.as_bytes());
            bytes.extend_from_slice(hash);
        }

        bytes
    }

    pub fn authenticate(
        &self,
        trusted_key: &VerifyingKey,
        expected_context: Hash,
        minimum_version: u64,
        signature: &[u8; 64],
    ) -> Result<AuthenticatedManifest<'_>, IntegrityError> {

        if self.context != expected_context {
            return Err(IntegrityError::WrongContext);
        }

        if self.version < minimum_version {
            return Err(IntegrityError::InvalidVersion);
        }

        if trusted_key.is_weak() {
            return Err(IntegrityError::InvalidKey);
        }

        let signature = Signature::from_bytes(signature);

        trusted_key.verify_strict(
            &self.signing_bytes(),
            &signature,
        ).map_err(|_| IntegrityError::InvalidSignature)?;

        Ok(AuthenticatedManifest {
            manifest: self,
        })
    }
}

pub struct AuthenticatedManifest<'a> {
    manifest: &'a Manifest,
}

pub struct IntegrityReport {
    findings: Vec<Finding>,
}

impl IntegrityReport {
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }
}

impl AuthenticatedManifest<'_> {
    pub fn inspect(
        &self,
        observed: &[Component],
    ) -> Result<IntegrityReport, IntegrityError> {

        let observed = index(observed)?;
        let mut findings = Vec::new();

        for (name, expected) in &self.manifest.entries {
            let kind = match observed.get(name) {
                None => Some(FindingKind::Missing),
                Some(actual) if actual != expected =>
                    Some(FindingKind::Modified),
                _ => None,
            };

            if let Some(kind) = kind {
                findings.push(Finding {
                    name: name.clone(),
                    kind,
                });
            }
        }

        for name in observed.keys() {
            if !self.manifest.entries.contains_key(name) {
                findings.push(Finding {
                    name: name.clone(),
                    kind: FindingKind::Unknown,
                });
            }
        }

        Ok(IntegrityReport { findings })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    const CONTEXT: Hash = [31; 32];

    fn component(name: &str, data: &[u8]) -> Component {
        Component {
            name: name.into(),
            digest: digest(data),
        }
    }

    fn key() -> SigningKey {
        // Synthetic laboratory key. Never for production.
        SigningKey::from_bytes(&[17; 32])
    }

    fn manifest() -> Manifest {
        Manifest::new(
            CONTEXT,
            1,
            &[component("core.rs", b"original")],
        ).unwrap()
    }

    #[test]
    fn sha256_reference() {
        assert_eq!(
            digest(b"abc"),
            [
                0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,
                0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
                0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,
                0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad,
            ]
        );
    }

    #[test]
    fn authentic_component() {
        let m = manifest();
        let k = key();
        let sig = k.sign(&m.signing_bytes()).to_bytes();

        let a = m.authenticate(
            &k.verifying_key(), CONTEXT, 1, &sig
        ).unwrap();

        assert!(a.inspect(
            &[component("core.rs", b"original")]
        ).unwrap().is_clean());
    }

    #[test]
    fn modified_component() {
        let m = manifest();
        let k = key();
        let sig = k.sign(&m.signing_bytes()).to_bytes();

        let a = m.authenticate(
            &k.verifying_key(), CONTEXT, 1, &sig
        ).unwrap();

        let report = a.inspect(
            &[component("core.rs", b"changed")]
        ).unwrap();

        assert!(!report.is_clean());
        assert_eq!(
            report.findings()[0].kind,
            FindingKind::Modified
        );
    }

    #[test]
    fn missing_component() {
        let m = manifest();
        let k = key();
        let sig = k.sign(&m.signing_bytes()).to_bytes();

        let a = m.authenticate(
            &k.verifying_key(), CONTEXT, 1, &sig
        ).unwrap();

        assert_eq!(
            a.inspect(&[]).unwrap().findings()[0].kind,
            FindingKind::Missing
        );
    }

    #[test]
    fn unknown_component() {
        let m = manifest();
        let k = key();
        let sig = k.sign(&m.signing_bytes()).to_bytes();

        let a = m.authenticate(
            &k.verifying_key(), CONTEXT, 1, &sig
        ).unwrap();

        let report = a.inspect(&[
            component("core.rs", b"original"),
            component("unknown.rs", b"unknown"),
        ]).unwrap();

        assert_eq!(
            report.findings()[0].kind,
            FindingKind::Unknown
        );
    }

    #[test]
    fn forged_signature() {
        let m = manifest();

        assert!(matches!(
            m.authenticate(
                &key().verifying_key(),
                CONTEXT, 1, &[0; 64]
            ),
            Err(IntegrityError::InvalidSignature)
        ));
    }

    #[test]
    fn wrong_signer() {
        let m = manifest();
        let sig = key().sign(&m.signing_bytes()).to_bytes();
        let other = SigningKey::from_bytes(&[18; 32]);

        assert!(matches!(
            m.authenticate(
                &other.verifying_key(), CONTEXT, 1, &sig
            ),
            Err(IntegrityError::InvalidSignature)
        ));
    }

    #[test]
    fn foreign_context() {
        let m = manifest();
        let k = key();
        let sig = k.sign(&m.signing_bytes()).to_bytes();

        assert!(matches!(
            m.authenticate(
                &k.verifying_key(), [32; 32], 1, &sig
            ),
            Err(IntegrityError::WrongContext)
        ));
    }

    #[test]
    fn old_version_refused() {
        let m = manifest();
        let k = key();
        let sig = k.sign(&m.signing_bytes()).to_bytes();

        assert!(matches!(
            m.authenticate(
                &k.verifying_key(), CONTEXT, 2, &sig
            ),
            Err(IntegrityError::InvalidVersion)
        ));
    }

    #[test]
    fn duplicate_refused() {
        let c = component("core.rs", b"original");

        assert!(matches!(
            Manifest::new(CONTEXT, 1, &[c.clone(), c]),
            Err(IntegrityError::Duplicate)
        ));
    }

    #[test]
    fn invalid_paths_refused() {
        for name in [
            "../core.rs",
            "/core.rs",
            "C:/core.rs",
            "src//core.rs",
            "src/./core.rs",
            "src\\core.rs",
            "core.rs:stream",
            "CORE.rs",
            "con.txt",
            "aux",
            "core.",
        ] {
            assert!(matches!(
                Manifest::new(
                    CONTEXT, 1,
                    &[component(name, b"data")]
                ),
                Err(IntegrityError::InvalidName)
            ));
        }
    }

    #[test]
    fn capacity_enforced() {
        let entries = vec![
            component("core.rs", b"data");
            MAX_COMPONENTS + 1
        ];

        assert!(matches!(
            Manifest::new(CONTEXT, 1, &entries),
            Err(IntegrityError::Capacity)
        ));
    }

    #[test]
    fn empty_manifest_refused() {
        assert!(matches!(
            Manifest::new(CONTEXT, 1, &[]),
            Err(IntegrityError::Empty)
        ));
    }

    #[test]
    fn canonical_order() {
        let a = component("a.rs", b"a");
        let b = component("b.rs", b"b");

        let first = Manifest::new(
            CONTEXT, 1, &[a.clone(), b.clone()]
        ).unwrap();

        let second = Manifest::new(
            CONTEXT, 1, &[b, a]
        ).unwrap();

        assert_eq!(
            first.signing_bytes(),
            second.signing_bytes()
        );
    }

    #[test]
    fn altered_manifest_refused() {
        let m = manifest();
        let k = key();
        let sig = k.sign(&m.signing_bytes()).to_bytes();

        let altered = Manifest::new(
            CONTEXT, 1,
            &[component("core.rs", b"changed")]
        ).unwrap();

        assert!(matches!(
            altered.authenticate(
                &k.verifying_key(), CONTEXT, 1, &sig
            ),
            Err(IntegrityError::InvalidSignature)
        ));
    }
}

pub mod disk_r2;

pub mod trust_r3;

pub mod gate_r4;

pub mod memory_r5;

pub mod guardian_r6;
