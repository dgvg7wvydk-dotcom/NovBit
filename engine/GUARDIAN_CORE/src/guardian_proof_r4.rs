#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use sha2::{Digest,Sha256};

pub type Id = [u8;32];

pub const MAX_PACKET: usize = 1_048_829;
pub const MAX_PEERS: usize = 256;
pub const MAX_RECENT: usize = 4096;

pub const WINDOW_SECONDS: u64 = 60;
pub const REPLAY_SECONDS: u64 = 130;

pub const GLOBAL_LIMIT: u32 = 100;
pub const PEER_LIMIT: u32 = 10;

pub const GLOBAL_BYTES: usize = 16 * 1024 * 1024;
pub const PEER_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Refusal {
    EmptyPacket,
    OversizedPacket,
    InvalidPeer,
    ClockRollback,
    GlobalBudget,
    PeerBudget,
    GlobalByteBudget,
    PeerByteBudget,
    PeerCapacity,
    ReplayCapacity,
    DuplicatePacket,
    Arithmetic,
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Admission {
    Inspect { packet_id: Id },
    Refused(Refusal),
}

#[derive(Debug,Clone,Copy,Default)]
struct Budget {
    count: u32,
    bytes: usize,
}

pub struct AlertGate {
    last_now: u64,
    window: u64,
    global: Budget,
    peers: BTreeMap<Id,Budget>,
    recent: BTreeMap<Id,u64>,
}

fn packet_identity(packet: &[u8]) -> Id {

    let mut hash = Sha256::new();

    hash.update(b"NOVBIT/GUARDIAN/PROOF/FILTER/R4");
    hash.update((packet.len() as u64).to_le_bytes());
    hash.update(packet);

    hash.finalize().into()
}

impl AlertGate {

    pub fn new(now: u64) -> Self {

        Self {
            last_now: now,
            window: now / WINDOW_SECONDS,
            global: Budget::default(),
            peers: BTreeMap::new(),
            recent: BTreeMap::new(),
        }
    }

    pub fn recent_count(&self) -> usize {
        self.recent.len()
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    pub fn admitted_count(&self) -> u32 {
        self.global.count
    }

    pub fn admit(
        &mut self,
        peer: Id,
        packet: &[u8],
        now: u64,
    ) -> Admission {

        match self.check(peer,packet,now) {

            Ok(packet_id) =>
                Admission::Inspect { packet_id },

            Err(reason) =>
                Admission::Refused(reason),
        }
    }

    fn check(
        &mut self,
        peer: Id,
        packet: &[u8],
        now: u64,
    ) -> Result<Id,Refusal> {

        if now < self.last_now {
            return Err(Refusal::ClockRollback);
        }

        self.last_now = now;

        let window = now / WINDOW_SECONDS;

        if window != self.window {

            self.window = window;
            self.global = Budget::default();
            self.peers.clear();
        }

        if peer == [0;32] {
            return Err(Refusal::InvalidPeer);
        }

        if packet.is_empty() {
            return Err(Refusal::EmptyPacket);
        }

        if packet.len() > MAX_PACKET {
            return Err(Refusal::OversizedPacket);
        }

        if self.global.count >= GLOBAL_LIMIT {
            return Err(Refusal::GlobalBudget);
        }

        let global_bytes = self.global.bytes
            .checked_add(packet.len())
            .ok_or(Refusal::Arithmetic)?;

        if global_bytes > GLOBAL_BYTES {
            return Err(Refusal::GlobalByteBudget);
        }

        if !self.peers.contains_key(&peer)
            && self.peers.len() >= MAX_PEERS
        {
            return Err(Refusal::PeerCapacity);
        }

        let old = self.peers.get(&peer)
            .copied()
            .unwrap_or_default();

        if old.count >= PEER_LIMIT {
            return Err(Refusal::PeerBudget);
        }

        let peer_bytes = old.bytes
            .checked_add(packet.len())
            .ok_or(Refusal::Arithmetic)?;

        if peer_bytes > PEER_BYTES {
            return Err(Refusal::PeerByteBudget);
        }

        // Charge the budget before hashing.
        // Repeated packets also consume resources.

        self.global.count += 1;
        self.global.bytes = global_bytes;

        self.peers.insert(peer,Budget {
            count: old.count + 1,
            bytes: peer_bytes,
        });

        self.recent.retain(|_,expiry| *expiry > now);

        let identity = packet_identity(packet);

        if self.recent.contains_key(&identity) {
            return Err(Refusal::DuplicatePacket);
        }

        if self.recent.len() >= MAX_RECENT {
            return Err(Refusal::ReplayCapacity);
        }

        let expiry = now.checked_add(REPLAY_SECONDS)
            .ok_or(Refusal::Arithmetic)?;

        self.recent.insert(identity,expiry);

        // Admission is not evidence verification.
        // It must never authorize a payment or sanction.

        Ok(identity)
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    fn accepted(value: Admission) -> bool {
        matches!(value,Admission::Inspect { .. })
    }

    #[test]
    fn first_packet_admitted() {

        let mut gate = AlertGate::new(0);

        assert!(accepted(gate.admit([1;32],b"a",0)));
    }

    #[test]
    fn empty_packet_refused() {

        let mut gate = AlertGate::new(0);

        assert_eq!(
            gate.admit([1;32],b"",0),
            Admission::Refused(Refusal::EmptyPacket)
        );
    }

    #[test]
    fn oversized_packet_refused() {

        let mut gate = AlertGate::new(0);
        let packet = vec![1;MAX_PACKET+1];

        assert_eq!(
            gate.admit([1;32],&packet,0),
            Admission::Refused(Refusal::OversizedPacket)
        );
    }

    #[test]
    fn zero_peer_refused() {

        let mut gate = AlertGate::new(0);

        assert_eq!(
            gate.admit([0;32],b"a",0),
            Admission::Refused(Refusal::InvalidPeer)
        );
    }

    #[test]
    fn clock_rollback_refused() {

        let mut gate = AlertGate::new(100);

        assert_eq!(
            gate.admit([1;32],b"a",99),
            Admission::Refused(Refusal::ClockRollback)
        );
    }

    #[test]
    fn duplicate_packet_refused() {

        let mut gate = AlertGate::new(0);

        assert!(accepted(gate.admit([1;32],b"a",0)));

        assert_eq!(
            gate.admit([1;32],b"a",1),
            Admission::Refused(Refusal::DuplicatePacket)
        );
    }

    #[test]
    fn duplicate_across_peers_refused() {

        let mut gate = AlertGate::new(0);

        gate.admit([1;32],b"a",0);

        assert_eq!(
            gate.admit([2;32],b"a",1),
            Admission::Refused(Refusal::DuplicatePacket)
        );
    }

    #[test]
    fn duplicates_consume_budget() {

        let mut gate = AlertGate::new(0);

        gate.admit([1;32],b"a",0);
        gate.admit([1;32],b"a",1);

        assert_eq!(gate.admitted_count(),2);
    }

    #[test]
    fn peer_limit_enforced() {

        let mut gate = AlertGate::new(0);

        for i in 0..PEER_LIMIT {

            assert!(accepted(gate.admit(
                [1;32],&i.to_le_bytes(),0
            )));
        }

        assert_eq!(
            gate.admit([1;32],b"extra",0),
            Admission::Refused(Refusal::PeerBudget)
        );
    }

    #[test]
    fn global_limit_enforced() {

        let mut gate = AlertGate::new(0);

        for i in 0..GLOBAL_LIMIT {

            assert!(accepted(gate.admit(
                [(i+1) as u8;32],
                &i.to_le_bytes(),
                0
            )));
        }

        assert_eq!(
            gate.admit([201;32],b"extra",0),
            Admission::Refused(Refusal::GlobalBudget)
        );
    }

    #[test]
    fn peer_byte_limit_enforced() {

        let mut gate = AlertGate::new(0);

        let a = vec![1;MAX_PACKET];
        let b = vec![2;MAX_PACKET];

        assert!(accepted(gate.admit([1;32],&a,0)));

        assert_eq!(
            gate.admit([1;32],&b,0),
            Admission::Refused(Refusal::PeerByteBudget)
        );
    }

    #[test]
    fn global_byte_limit_enforced() {

        let mut gate = AlertGate::new(0);

        for i in 1..=15u8 {

            let packet = vec![i;MAX_PACKET];

            assert!(accepted(gate.admit(
                [i;32],&packet,0
            )));
        }

        let packet = vec![16;MAX_PACKET];

        assert_eq!(
            gate.admit([16;32],&packet,0),
            Admission::Refused(Refusal::GlobalByteBudget)
        );
    }

    #[test]
    fn new_window_resets_budget() {

        let mut gate = AlertGate::new(0);

        gate.admit([1;32],b"a",0);

        assert!(accepted(gate.admit(
            [2;32],b"b",WINDOW_SECONDS
        )));

        assert_eq!(gate.admitted_count(),1);
        assert_eq!(gate.peer_count(),1);
    }

    #[test]
    fn replay_survives_window_reset() {

        let mut gate = AlertGate::new(0);

        gate.admit([1;32],b"a",0);

        assert_eq!(
            gate.admit([2;32],b"a",60),
            Admission::Refused(Refusal::DuplicatePacket)
        );
    }

    #[test]
    fn expired_packet_can_be_reconsidered() {

        let mut gate = AlertGate::new(0);

        gate.admit([1;32],b"a",0);

        assert!(accepted(gate.admit(
            [2;32],b"a",REPLAY_SECONDS
        )));
    }

    #[test]
    fn expired_entries_removed() {

        let mut gate = AlertGate::new(0);

        gate.admit([1;32],b"a",0);
        gate.admit([2;32],b"b",130);

        assert_eq!(gate.recent_count(),1);
    }

    #[test]
    fn identity_is_deterministic() {

        assert_eq!(
            packet_identity(b"proof"),
            packet_identity(b"proof")
        );
    }

    #[test]
    fn changed_packet_changes_identity() {

        assert_ne!(
            packet_identity(b"proof-a"),
            packet_identity(b"proof-b")
        );
    }

    #[test]
    fn expiry_overflow_refused() {

        let mut gate = AlertGate::new(u64::MAX);

        assert_eq!(
            gate.admit([1;32],b"a",u64::MAX),
            Admission::Refused(Refusal::Arithmetic)
        );
    }

    #[test]
    fn invalid_packet_not_cached() {

        let mut gate = AlertGate::new(0);

        gate.admit([1;32],b"",0);

        assert_eq!(gate.recent_count(),0);
    }
}