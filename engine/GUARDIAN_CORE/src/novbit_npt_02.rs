#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use ed25519_dalek::{
    Signature, Signer, SigningKey, VerifyingKey,
};

use sha2::{Digest, Sha256};

pub type Id = [u8;32];

pub const MAX_PAYLOAD: usize = 1_048_576;
pub const MAX_REPLAY_ENTRIES: usize = 4096;
pub const MAX_LIFETIME: u64 = 120;
pub const MAX_CLOCK_SKEW: u64 = 10;

const MAGIC: &[u8;8] = b"NOVBNPT2";
const VERSION: u8 = 1;
const DOMAIN: &[u8] = b"NOVBIT/NPT/TRANSPORT/R1";
const PAYLOAD_DOMAIN: &[u8] = b"NOVBIT/NPT/PAYLOAD/R1";

pub const HEADER_SIZE: usize = 189;
pub const SIGNATURE_SIZE: usize = 64;
pub const FRAME_SIZE: usize = HEADER_SIZE + SIGNATURE_SIZE;

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum TransportError {
    Format,
    Context,
    Capacity,
    Payload,
    Identity,
    Signature,
    Expired,
    Future,
    Lifetime,
    Replay,
    ReplayCapacity,
    ClockRollback,
}

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Announcement {
    network: Id,
    checkpoint: Id,
    observed_tip: Id,
    sender: Id,
    payload_digest: Id,
    payload_size: u32,
    created: u64,
    expires: u64,
    signature: [u8;64],
}

pub fn payload_digest(payload: &[u8]) -> Id {
    let mut hash = Sha256::new();

    hash.update(PAYLOAD_DOMAIN);
    hash.update((payload.len() as u64).to_le_bytes());
    hash.update(payload);

    hash.finalize().into()
}

fn validate_payload(payload: &[u8])
    -> Result<(),TransportError>
{
    if payload.is_empty() {
        return Err(TransportError::Payload);
    }

    if payload.len() > MAX_PAYLOAD {
        return Err(TransportError::Capacity);
    }

    Ok(())
}

impl Announcement {
    fn header(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER_SIZE);

        bytes.extend_from_slice(MAGIC);
        bytes.push(VERSION);

        bytes.extend_from_slice(&self.network);
        bytes.extend_from_slice(&self.checkpoint);
        bytes.extend_from_slice(&self.observed_tip);
        bytes.extend_from_slice(&self.sender);
        bytes.extend_from_slice(&self.payload_digest);

        bytes.extend_from_slice(
            &self.payload_size.to_le_bytes()
        );

        bytes.extend_from_slice(
            &self.created.to_le_bytes()
        );

        bytes.extend_from_slice(
            &self.expires.to_le_bytes()
        );

        bytes
    }

    fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();

        bytes.extend_from_slice(DOMAIN);
        bytes.extend_from_slice(&self.header());

        bytes
    }

    pub fn create(
        key: &SigningKey,
        network: Id,
        checkpoint: Id,
        observed_tip: Id,
        payload: &[u8],
        created: u64,
        expires: u64,
    ) -> Result<Self,TransportError> {

        validate_payload(payload)?;

        if network == [0;32]
            || checkpoint == [0;32]
            || observed_tip == [0;32]
        {
            return Err(TransportError::Context);
        }

        let lifetime = expires.checked_sub(created)
            .ok_or(TransportError::Lifetime)?;

        if lifetime == 0 || lifetime > MAX_LIFETIME {
            return Err(TransportError::Lifetime);
        }

        let mut message = Self {
            network,
            checkpoint,
            observed_tip,
            sender: key.verifying_key().to_bytes(),
            payload_digest: payload_digest(payload),
            payload_size: payload.len() as u32,
            created,
            expires,
            signature: [0;64],
        };

        message.signature = key.sign(
            &message.signing_bytes()
        ).to_bytes();

        Ok(message)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = self.header();

        bytes.extend_from_slice(&self.signature);

        bytes
    }

    pub fn decode(bytes: &[u8])
        -> Result<Self,TransportError>
    {
        if bytes.len() != FRAME_SIZE {
            return Err(TransportError::Format);
        }

        if &bytes[..8] != MAGIC || bytes[8] != VERSION {
            return Err(TransportError::Format);
        }

        let read_id = |start: usize| -> Id {
            bytes[start..start+32]
                .try_into().unwrap()
        };

        let message = Self {
            network: read_id(9),
            checkpoint: read_id(41),
            observed_tip: read_id(73),
            sender: read_id(105),
            payload_digest: read_id(137),

            payload_size: u32::from_le_bytes(
                bytes[169..173].try_into().unwrap()
            ),

            created: u64::from_le_bytes(
                bytes[173..181].try_into().unwrap()
            ),

            expires: u64::from_le_bytes(
                bytes[181..189].try_into().unwrap()
            ),

            signature: bytes[189..253]
                .try_into().unwrap(),
        };

        if message.payload_size == 0 {
            return Err(TransportError::Payload);
        }

        if message.payload_size as usize > MAX_PAYLOAD {
            return Err(TransportError::Capacity);
        }

        Ok(message)
    }

    pub fn sender(&self) -> Id {
        self.sender
    }

    pub fn verify(
        &self,
        expected_network: Id,
        expected_checkpoint: Id,
        expected_tip: Id,
        payload: &[u8],
        now: u64,
    ) -> Result<(),TransportError> {

        validate_payload(payload)?;

        if self.network != expected_network
            || self.checkpoint != expected_checkpoint
            || self.observed_tip != expected_tip
            || self.network == [0;32]
            || self.checkpoint == [0;32]
            || self.observed_tip == [0;32]
        {
            return Err(TransportError::Context);
        }

        let lifetime = self.expires
            .checked_sub(self.created)
            .ok_or(TransportError::Lifetime)?;

        if lifetime == 0 || lifetime > MAX_LIFETIME {
            return Err(TransportError::Lifetime);
        }

        if self.created > now.saturating_add(MAX_CLOCK_SKEW) {
            return Err(TransportError::Future);
        }

        if now >= self.expires {
            return Err(TransportError::Expired);
        }

        if self.payload_size as usize != payload.len()
            || self.payload_digest != payload_digest(payload)
        {
            return Err(TransportError::Payload);
        }

        let key = VerifyingKey::from_bytes(&self.sender)
            .map_err(|_| TransportError::Identity)?;

        let signature = Signature::from_bytes(
            &self.signature
        );

        key.verify_strict(
            &self.signing_bytes(),
            &signature,
        ).map_err(|_| TransportError::Signature)?;

        Ok(())
    }

    // Content identity deliberately excludes the sender
    // and timestamps, to detect re-signed duplicates.

    pub fn evidence_id(&self) -> Id {
        let mut hash = Sha256::new();

        hash.update(b"NOVBIT/NPT/EVIDENCE-ID/R1");
        hash.update(self.network);
        hash.update(self.checkpoint);
        hash.update(self.observed_tip);
        hash.update(self.payload_digest);

        hash.finalize().into()
    }
}

pub struct ReplayGuard {
    entries: BTreeMap<Id,u64>,
    capacity: usize,
    last_now: u64,
}

impl ReplayGuard {
    pub fn new(capacity: usize)
        -> Result<Self,TransportError>
    {
        if capacity == 0 || capacity > MAX_REPLAY_ENTRIES {
            return Err(TransportError::Capacity);
        }

        Ok(Self {
            entries: BTreeMap::new(),
            capacity,
            last_now: 0,
        })
    }

    pub fn admit(
        &mut self,
        message: &Announcement,
        network: Id,
        checkpoint: Id,
        tip: Id,
        payload: &[u8],
        now: u64,
    ) -> Result<Id,TransportError> {

        if now < self.last_now {
            return Err(TransportError::ClockRollback);
        }

        message.verify(
            network,checkpoint,tip,payload,now
        )?;

        self.last_now = now;

        self.entries.retain(
            |_,expires| *expires > now
        );

        let id = message.evidence_id();

        if self.entries.contains_key(&id) {
            return Err(TransportError::Replay);
        }

        if self.entries.len() >= self.capacity {
            return Err(TransportError::ReplayCapacity);
        }

        let retention = now
            .saturating_add(MAX_LIFETIME)
            .saturating_add(MAX_CLOCK_SKEW);

        self.entries.insert(id,retention);

        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NETWORK: Id = [1;32];
    const CHECKPOINT: Id = [2;32];
    const TIP: Id = [3;32];

    const NOW: u64 = 1000;
    const DATA: &[u8] = b"NOVBIT synthetic evidence";

    // Fixed keys are exclusively for laboratory tests.

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7;32])
    }

    fn message() -> Announcement {
        Announcement::create(
            &key(),NETWORK,CHECKPOINT,TIP,
            DATA,NOW,NOW+60
        ).unwrap()
    }

    fn verify(m: &Announcement,payload: &[u8],now: u64)
        -> Result<(),TransportError>
    {
        m.verify(NETWORK,CHECKPOINT,TIP,payload,now)
    }

    #[test]
    fn valid_signature() {
        assert_eq!(verify(&message(),DATA,NOW),Ok(()));
    }

    #[test]
    fn canonical_roundtrip() {
        let m = message();
        let bytes = m.encode();

        assert_eq!(bytes.len(),253);

        let decoded = Announcement::decode(&bytes).unwrap();

        assert_eq!(m,decoded);
        assert_eq!(decoded.encode(),bytes);
        assert_eq!(verify(&decoded,DATA,NOW),Ok(()));
    }

    #[test]
    fn modified_payload() {
        assert_eq!(
            verify(&message(),b"modified",NOW),
            Err(TransportError::Payload)
        );
    }

    #[test]
    fn modified_signature() {
        let mut m = message();
        m.signature[0] ^= 1;

        assert_eq!(
            verify(&m,DATA,NOW),
            Err(TransportError::Signature)
        );
    }

    #[test]
    fn substituted_sender() {
        let mut m = message();

        m.sender = SigningKey::from_bytes(&[8;32])
            .verifying_key().to_bytes();

        assert_eq!(
            verify(&m,DATA,NOW),
            Err(TransportError::Signature)
        );
    }

    #[test]
    fn wrong_network() {
        assert_eq!(
            message().verify(
                [9;32],CHECKPOINT,TIP,DATA,NOW
            ),
            Err(TransportError::Context)
        );
    }

    #[test]
    fn wrong_checkpoint() {
        assert_eq!(
            message().verify(
                NETWORK,[9;32],TIP,DATA,NOW
            ),
            Err(TransportError::Context)
        );
    }

    #[test]
    fn wrong_tip() {
        assert_eq!(
            message().verify(
                NETWORK,CHECKPOINT,[9;32],DATA,NOW
            ),
            Err(TransportError::Context)
        );
    }

    #[test]
    fn expired_message() {
        assert_eq!(
            verify(&message(),DATA,NOW+60),
            Err(TransportError::Expired)
        );
    }

    #[test]
    fn future_message() {
        assert_eq!(
            verify(&message(),DATA,NOW-11),
            Err(TransportError::Future)
        );
    }

    #[test]
    fn excessive_lifetime() {
        assert_eq!(
            Announcement::create(
                &key(),NETWORK,CHECKPOINT,TIP,
                DATA,NOW,NOW+121
            ),
            Err(TransportError::Lifetime)
        );
    }

    #[test]
    fn empty_payload() {
        assert_eq!(
            Announcement::create(
                &key(),NETWORK,CHECKPOINT,TIP,
                b"",NOW,NOW+60
            ),
            Err(TransportError::Payload)
        );
    }

    #[test]
    fn oversized_payload() {
        let data = vec![0u8;MAX_PAYLOAD+1];

        assert_eq!(
            Announcement::create(
                &key(),NETWORK,CHECKPOINT,TIP,
                &data,NOW,NOW+60
            ),
            Err(TransportError::Capacity)
        );
    }

    #[test]
    fn malformed_frame() {
        let bytes = message().encode();

        for length in 0..FRAME_SIZE {
            assert_eq!(
                Announcement::decode(&bytes[..length]),
                Err(TransportError::Format)
            );
        }

        let mut extra = bytes;
        extra.push(0);

        assert_eq!(
            Announcement::decode(&extra),
            Err(TransportError::Format)
        );
    }

    #[test]
    fn unknown_version() {
        let mut bytes = message().encode();
        bytes[8] = 2;

        assert_eq!(
            Announcement::decode(&bytes),
            Err(TransportError::Format)
        );
    }

    #[test]
    fn oversized_declared_payload() {
        let mut bytes = message().encode();

        bytes[169..173].copy_from_slice(
            &((MAX_PAYLOAD+1) as u32).to_le_bytes()
        );

        assert_eq!(
            Announcement::decode(&bytes),
            Err(TransportError::Capacity)
        );
    }

    #[test]
    fn exact_replay() {
        let mut guard = ReplayGuard::new(8).unwrap();
        let m = message();

        assert!(guard.admit(
            &m,NETWORK,CHECKPOINT,TIP,DATA,NOW
        ).is_ok());

        assert_eq!(
            guard.admit(
                &m,NETWORK,CHECKPOINT,TIP,DATA,NOW
            ),
            Err(TransportError::Replay)
        );
    }

    #[test]
    fn resigned_replay() {
        let mut guard = ReplayGuard::new(8).unwrap();

        let first = message();

        let second = Announcement::create(
            &SigningKey::from_bytes(&[8;32]),
            NETWORK,CHECKPOINT,TIP,
            DATA,NOW+1,NOW+61
        ).unwrap();

        assert_ne!(first.sender(),second.sender());

        assert_eq!(
            first.evidence_id(),second.evidence_id()
        );

        assert!(guard.admit(
            &first,NETWORK,CHECKPOINT,TIP,DATA,NOW
        ).is_ok());

        assert_eq!(
            guard.admit(
                &second,NETWORK,CHECKPOINT,TIP,DATA,NOW+1
            ),
            Err(TransportError::Replay)
        );
    }

    #[test]
    fn replay_capacity() {
        let mut guard = ReplayGuard::new(1).unwrap();

        assert!(guard.admit(
            &message(),NETWORK,CHECKPOINT,TIP,DATA,NOW
        ).is_ok());

        let other = Announcement::create(
            &key(),NETWORK,CHECKPOINT,TIP,
            b"other",NOW,NOW+60
        ).unwrap();

        assert_eq!(
            guard.admit(
                &other,NETWORK,CHECKPOINT,TIP,b"other",NOW
            ),
            Err(TransportError::ReplayCapacity)
        );
    }

    #[test]
    fn invalid_signature_does_not_poison_cache() {
        let mut guard = ReplayGuard::new(1).unwrap();

        let mut bad = message();
        bad.signature[0] ^= 1;

        assert!(guard.admit(
            &bad,NETWORK,CHECKPOINT,TIP,DATA,NOW
        ).is_err());

        assert!(guard.admit(
            &message(),NETWORK,CHECKPOINT,TIP,DATA,NOW
        ).is_ok());
    }

    #[test]
    fn clock_rollback() {
        let mut guard = ReplayGuard::new(8).unwrap();

        assert!(guard.admit(
            &message(),NETWORK,CHECKPOINT,TIP,DATA,NOW
        ).is_ok());

        assert_eq!(
            guard.admit(
                &message(),NETWORK,CHECKPOINT,TIP,DATA,NOW-1
            ),
            Err(TransportError::ClockRollback)
        );
    }

    #[test]
    fn expired_cache_entry_released() {
        let mut guard = ReplayGuard::new(1).unwrap();

        assert!(guard.admit(
            &message(),NETWORK,CHECKPOINT,TIP,DATA,NOW
        ).is_ok());

        let later = NOW+131;

        let other = Announcement::create(
            &key(),NETWORK,CHECKPOINT,TIP,
            b"other",later,later+60
        ).unwrap();

        assert!(guard.admit(
            &other,NETWORK,CHECKPOINT,TIP,b"other",later
        ).is_ok());
    }
}