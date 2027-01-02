#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;

use novbit_bulletproofs::block::Block;
use novbit_bulletproofs::consensus::ConsensusState;

use novbit_bulletproofs::block_codec_r1c11a::{
    encode_block,decode_block,
};

use crate::novbit_npt_01::{
    ThreatEvidence,
    ThreatError,
    VerifiedThreat,
    verify_threat,
    MAX_BRANCH_BLOCKS,
};

use crate::novbit_npt_02::{
    Announcement,
    TransportError,
    MAX_PAYLOAD,
    FRAME_SIZE,
    MAX_REPLAY_ENTRIES,
    MAX_LIFETIME,
    MAX_CLOCK_SKEW,
};

pub type Id = [u8;32];

const MAGIC: &[u8;8] = b"NOVBNPT3";
const VERSION: u8 = 1;

pub const MAX_PACKET: usize =
    FRAME_SIZE + MAX_PAYLOAD;

const HEADER: usize = 13;

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum EvidenceError {
    Format,
    Capacity,
    BlockCodec,
    NonCanonical,
    Transport(TransportError),
    Threat(ThreatError),
    Replay,
    ReplayCapacity,
    ClockRollback,
}

pub fn encode_evidence(
    blocks: &[Block],
) -> Result<Vec<u8>,EvidenceError> {

    if blocks.is_empty() {
        return Err(EvidenceError::Format);
    }

    if blocks.len() > MAX_BRANCH_BLOCKS {
        return Err(EvidenceError::Capacity);
    }

    let mut output = Vec::new();

    output.extend_from_slice(MAGIC);
    output.push(VERSION);

    output.extend_from_slice(
        &(blocks.len() as u32).to_le_bytes()
    );

    for block in blocks {
        let bytes = encode_block(block)
            .map_err(|_| EvidenceError::BlockCodec)?;

        if bytes.is_empty() {
            return Err(EvidenceError::BlockCodec);
        }

        let total = output.len()
            .checked_add(4)
            .and_then(|n| n.checked_add(bytes.len()))
            .ok_or(EvidenceError::Capacity)?;

        if total > MAX_PAYLOAD {
            return Err(EvidenceError::Capacity);
        }

        output.extend_from_slice(
            &(bytes.len() as u32).to_le_bytes()
        );

        output.extend_from_slice(&bytes);
    }

    Ok(output)
}

pub fn decode_evidence(
    input: &[u8],
) -> Result<Vec<Block>,EvidenceError> {

    if input.len() > MAX_PAYLOAD {
        return Err(EvidenceError::Capacity);
    }

    if input.len() < HEADER {
        return Err(EvidenceError::Format);
    }

    if &input[..8] != MAGIC || input[8] != VERSION {
        return Err(EvidenceError::Format);
    }

    let count = u32::from_le_bytes(
        input[9..13].try_into().unwrap()
    ) as usize;

    if count == 0 {
        return Err(EvidenceError::Format);
    }

    if count > MAX_BRANCH_BLOCKS {
        return Err(EvidenceError::Capacity);
    }

    if count > (input.len()-HEADER)/5 {
        return Err(EvidenceError::Format);
    }

    let mut cursor = HEADER;

    let mut blocks = Vec::with_capacity(count);

    for _ in 0..count {

        let end = cursor.checked_add(4)
            .ok_or(EvidenceError::Format)?;

        let length_bytes = input.get(cursor..end)
            .ok_or(EvidenceError::Format)?;

        let length = u32::from_le_bytes(
            length_bytes.try_into().unwrap()
        ) as usize;

        if length == 0 {
            return Err(EvidenceError::Format);
        }

        cursor = end;

        let end = cursor.checked_add(length)
            .ok_or(EvidenceError::Format)?;

        let encoded = input.get(cursor..end)
            .ok_or(EvidenceError::Format)?;

        let block = decode_block(encoded)
            .map_err(|_| EvidenceError::BlockCodec)?;

        let canonical = encode_block(&block)
            .map_err(|_| EvidenceError::BlockCodec)?;

        if canonical.as_slice() != encoded {
            return Err(EvidenceError::NonCanonical);
        }

        blocks.push(block);
        cursor = end;
    }

    if cursor != input.len() {
        return Err(EvidenceError::Format);
    }

    Ok(blocks)
}

pub fn sign_payload(
    key: &SigningKey,
    network: Id,
    checkpoint: Id,
    observed_tip: Id,
    payload: &[u8],
    created: u64,
    expires: u64,
) -> Result<Vec<u8>,EvidenceError> {

    let announcement = Announcement::create(
        key,
        network,
        checkpoint,
        observed_tip,
        payload,
        created,
        expires,
    ).map_err(EvidenceError::Transport)?;

    let mut packet = announcement.encode();

    packet.extend_from_slice(payload);

    Ok(packet)
}

pub fn create_packet(
    key: &SigningKey,
    network: Id,
    checkpoint: Id,
    observed_tip: Id,
    blocks: &[Block],
    created: u64,
    expires: u64,
) -> Result<Vec<u8>,EvidenceError> {

    let payload = encode_evidence(blocks)?;

    sign_payload(
        key,
        network,
        checkpoint,
        observed_tip,
        &payload,
        created,
        expires,
    )
}

pub struct EvidenceReceiver {
    network: Id,
    entries: BTreeMap<Id,u64>,
    capacity: usize,
    last_now: u64,
}

impl EvidenceReceiver {

    pub fn new(
        network: Id,
        capacity: usize,
    ) -> Result<Self,EvidenceError> {

        if network == [0;32] {
            return Err(EvidenceError::Format);
        }

        if capacity == 0
            || capacity > MAX_REPLAY_ENTRIES
        {
            return Err(EvidenceError::Capacity);
        }

        Ok(Self {
            network,
            entries: BTreeMap::new(),
            capacity,
            last_now: 0,
        })
    }

    pub fn cached(&self) -> usize {
        self.entries.len()
    }

    pub fn receive(
        &mut self,
        packet: &[u8],
        trusted_base: &ConsensusState,
        local_active: &ConsensusState,
        local_history: &[Block],
        now: u64,
    ) -> Result<VerifiedThreat,EvidenceError> {

        if now < self.last_now {
            return Err(EvidenceError::ClockRollback);
        }

        if packet.len() > MAX_PACKET {
            return Err(EvidenceError::Capacity);
        }

        if packet.len() <= FRAME_SIZE {
            return Err(EvidenceError::Format);
        }

        let announcement = Announcement::decode(
            &packet[..FRAME_SIZE]
        ).map_err(EvidenceError::Transport)?;

        let payload = &packet[FRAME_SIZE..];

        // Authenticate before decoding any blocks.

        announcement.verify(
            self.network,
            trusted_base.tip(),
            local_active.tip(),
            payload,
            now,
        ).map_err(EvidenceError::Transport)?;

        self.last_now = now;

        self.entries.retain(
            |_,expires| *expires > now
        );

        let id = announcement.evidence_id();

        // Reject known duplicates before expensive
        // block and consensus verification.

        if self.entries.contains_key(&id) {
            return Err(EvidenceError::Replay);
        }

        if self.entries.len() >= self.capacity {
            return Err(EvidenceError::ReplayCapacity);
        }

        let blocks = decode_evidence(payload)?;

        let evidence = ThreatEvidence {
            checkpoint: trusted_base.tip(),
            observed_tip: local_active.tip(),
            candidate: blocks,
        };

        let verified = verify_threat(
            trusted_base,
            local_active,
            local_history,
            &evidence,
            now,
        ).map_err(EvidenceError::Threat)?;

        // Invalid signed evidence cannot consume
        // a slot in the accepted evidence cache.

        let retention = now
            .saturating_add(MAX_LIFETIME)
            .saturating_add(MAX_CLOCK_SKEW);

        self.entries.insert(id,retention);

        Ok(verified)
    }
}