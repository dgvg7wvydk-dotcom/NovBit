
use std::collections::HashMap;
use crate::difficulty::{
    DifficultyState,
    INITIAL_COMPACT,
    Work320,
    Target256,
};

use crate::block::Block;

use crate::ledger::{Ledger, StoredOutput};

use crate::money::{
    MonetaryState,
    allowed_coinbase,
    is_mature,
};

use crate::transaction_intent::Id;

pub const MAX_FUTURE_SECONDS: u64 = 120;

// Compact target used by the canonical experimental chain.

pub const EXPERIMENTAL_BITS: u32 = INITIAL_COMPACT;

pub fn leading_zero_bits(hash: &Id) -> u32 {

    let mut total = 0;

    for byte in hash {

        total += byte.leading_zeros();

        if *byte != 0 {
            break;
        }
    }

    total
}

// A hash is valid work only for a canonical target that is not easier than
// POW_LIMIT_COMPACT. Every auxiliary validator that calls this function is
// therefore bound by the same limit as ConsensusState::apply_block.
pub fn valid_work(
    hash: &Id,
    bits: u32
) -> bool {

    crate::difficulty::within_pow_limit(bits)
        && Target256::from_compact(bits)
            .is_ok_and(|target| target.accepts(hash))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsensusState {

    monetary: MonetaryState,

    ledger: Ledger,

    coinbase_heights: HashMap<Id, u64>,

    tip: Id,

    timestamp: u64,

    work: Work320,
    difficulty: DifficultyState,
}

impl ConsensusState {

    // Experimental accounting reference only.
    // Historical balances are NOT imported.

    pub fn experimental_reference(
        checkpoint: Id,
        timestamp: u64
    ) -> Result<Self, &'static str> {

        if checkpoint == [0; 32] {
            return Err("invalid checkpoint");
        }

        if timestamp == 0 {
            return Err("invalid checkpoint timestamp");
        }

        Ok(Self {

            monetary:
                MonetaryState::historical_reference(),

            ledger: Ledger::new(),

            coinbase_heights: HashMap::new(),

            tip: checkpoint,

            timestamp,

            work: Work320::ZERO,
            #[cfg(not(feature = "hybride01"))]
            difficulty: DifficultyState::new(
                crate::money::HISTORICAL_HEIGHT,
                timestamp,
                INITIAL_COMPACT
            )?,
            #[cfg(feature = "hybride01")]
            difficulty: DifficultyState::new(
                crate::money::HISTORICAL_HEIGHT,
                timestamp,
                INITIAL_COMPACT
            )?.with_asert_from(crate::mises_a_niveau::debut_asert()),
        })
    }

    pub fn height(&self) -> u64 {
        self.monetary.height()
    }

    pub fn issued(&self) -> u64 {
        self.monetary.issued()
    }

    pub fn tip(&self) -> Id {
        self.tip
    }

    pub fn timestamp(&self) -> u64 {
        self.timestamp
    }

    pub fn work(&self) -> Work320 {
        self.work
    }

    pub fn next_bits(&self) -> u32 {
        self.difficulty.next_bits()
    }

    pub fn difficulty_state(&self) -> &DifficultyState {
        &self.difficulty
    }

    /// Read-only creation height for an unspent coinbase output.
    pub fn coinbase_created_height(&self, id: &Id) -> Option<u64> {
        self.coinbase_heights.get(id).copied()
    }

    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    /// Same rules and same result as before M-08. The state is changed in place and put back exactly on refusal.
    pub fn apply_block(
        &mut self,
        block: &Block,
        now: u64
    ) -> Result<(), &'static str> {
        self.apply_block_undo(block, now).map(|_| ())
    }

    /// Cost proportional to the block, never to the number of coins. The receipt can cancel this block, once, while it is the tip.
    pub fn apply_block_undo(
        &mut self,
        block: &Block,
        now: u64
    ) -> Result<BlockUndo, &'static str> {

        let expected_height = self.height()
            .checked_add(1)
            .ok_or("height overflow")?;

        if block.height != expected_height {
            return Err("incorrect height");
        }

        if block.previous != self.tip {
            return Err("incorrect previous block");
        }

        if block.timestamp <= self.timestamp {
            return Err("non increasing timestamp");
        }

        if block.timestamp >
            now.saturating_add(MAX_FUTURE_SECONDS)
        {
            return Err("future timestamp");
        }

        if block.bits != self.next_bits() {
            return Err("incorrect difficulty");
        }

        if !valid_work(&block.hash, block.bits) {
            return Err("insufficient proof of work");
        }

        block.verify_integrity()?;

        // Rejected blocks leave the state exactly as it was: every event is reversed.
        let before = self.small();
        let mut events = Vec::new();

        if let Err(why) = self.execute(block, now, &mut events) {
            self.reverse(&before, &events);
            return Err(why);
        }

        Ok(BlockUndo { before, after: self.small(), events })
    }

    fn small(&self) -> Small {
        Small { monetary: self.monetary.clone(), tip: self.tip, timestamp: self.timestamp, work: self.work, difficulty: self.difficulty.clone() }
    }

    fn set_small(&mut self, s: &Small) {
        self.monetary = s.monetary.clone();
        self.tip = s.tip;
        self.timestamp = s.timestamp;
        self.work = s.work;
        self.difficulty = s.difficulty.clone();
    }

    fn reverse(&mut self, before: &Small, events: &[Event]) {
        for e in events.iter().rev() {
            match e {
                Event::Created(o, _) => { self.ledger.undo_create(&o.id); self.coinbase_heights.remove(&o.id); }
                Event::Spent(o, height) => { if let Some(h) = height { self.coinbase_heights.insert(o.id, *h); } self.ledger.undo_spend(o.clone()); }
            }
        }
        self.set_small(before);
    }

    /// Cancels the tip block. Refused if this receipt is not the one of the current tip.
    pub fn undo_block(&mut self, u: &BlockUndo) -> Result<(), &'static str> {
        if self.tip != u.after.tip || self.height() != u.after.monetary.height() { return Err("undo receipt of another block"); }
        self.reverse(&u.before, &u.events);
        Ok(())
    }

    /// Puts back a block cancelled by `undo_block`, already fully validated by this process.
    pub fn redo_block(&mut self, u: &BlockUndo) -> Result<(), &'static str> {
        if self.tip != u.before.tip || self.height() != u.before.monetary.height() { return Err("undo receipt of another block"); }
        for e in &u.events {
            match e {
                Event::Created(o, height) => { if let Some(h) = height { self.coinbase_heights.insert(o.id, *h); } self.ledger.redo_create(o.clone()); }
                Event::Spent(o, _) => { self.ledger.redo_spend(&o.id); self.coinbase_heights.remove(&o.id); }
            }
        }
        self.set_small(&u.after);
        Ok(())
    }

    fn execute(
        &mut self,
        block: &Block,
        now: u64,
        events: &mut Vec<Event>
    ) -> Result<(), &'static str> {

        self.difficulty.accept(
            block.height,
            block.timestamp,
            block.bits,
            now
        )?;

        let mut verified_fees = 0u64;

        for tx in &block.transactions {

            for id in &tx.intent.inputs {

                if let Some(created) =
                    self.coinbase_heights.get(id)
                {
                    if !is_mature(
                        *created,
                        block.height
                    ) {
                        return Err("immature coinbase");
                    }
                }
            }

            let spent: Vec<Event> = tx.intent.inputs.iter()
                .filter_map(|id| self.ledger.get(id).map(|o| Event::Spent(o.clone(), self.coinbase_heights.get(id).copied())))
                .collect();

            // Atomic for one transaction: nothing changed if it fails.
            self.ledger.apply(tx)?;

            events.extend(spent);
            events.extend(tx.output_ids.iter().filter_map(|id| self.ledger.get(id).map(|o| Event::Created(o.clone(), None))));

            verified_fees = verified_fees
                .checked_add(tx.intent.fee)
                .ok_or("fee overflow")?;

            for id in &tx.intent.inputs {

                self.coinbase_heights.remove(id);
            }
        }

        let allowed = allowed_coinbase(
            block.height,
            verified_fees
        )?;

        let verified = block.verified_coinbase(allowed)?;

        self.monetary.apply_block(
            block.height,
            allowed,
            verified_fees
        )?;

        if let (Some(coinbase), Some(verified)) = (&block.coinbase, verified) {

            self.ledger.insert_validated_coinbase(verified)?;

            self.coinbase_heights.insert(
                coinbase.id,
                block.height
            );

            if let Some(o) = self.ledger.get(&coinbase.id) {
                events.push(Event::Created(o.clone(), Some(block.height)));
            }
        }

        let block_work = Target256::from_compact(block.bits)?
            .work()?;

        self.work = self.work
            .checked_add(block_work)
            .ok_or("cumulative work overflow")?;

        self.tip = block.hash;

        self.timestamp = block.timestamp;

        Ok(())
    }
}

#[derive(Clone, Debug)]
enum Event { Created(StoredOutput, Option<u64>), Spent(StoredOutput, Option<u64>) }
#[derive(Clone, Debug)]
struct Small { monetary: MonetaryState, tip: Id, timestamp: u64, work: Work320, difficulty: DifficultyState }
/// Everything one accepted block changed, in order. Private fields: only `apply_block_undo` builds it.
#[derive(Clone, Debug)]
pub struct BlockUndo { before: Small, after: Small, events: Vec<Event> }

/// M-09. Local copy of a state this node validated itself. It proves integrity, NOT origin: never accept one from the network.
#[cfg(feature = "hybride01")]
impl ConsensusState {
    pub fn export_snapshot(&self) -> Vec<u8> {
        let mut v = b"NOVBSNP2".to_vec();
        v.extend(crate::block::network_id(crate::transaction_intent::NETWORK));
        v.extend(self.height().to_le_bytes()); v.extend(self.tip); v.extend(self.timestamp.to_le_bytes()); v.extend(self.work.to_be_bytes());
        v.extend(self.difficulty.next_bits().to_le_bytes()); v.extend(self.difficulty.window_start().to_le_bytes()); v.extend(self.difficulty.window_blocks().to_le_bytes());
        let a = self.difficulty.asert_anchor(); for x in [a.map_or(0, |a| a.height), a.map_or(0, |a| a.timestamp), a.map_or(0, |a| u64::from(a.bits))] { v.extend(x.to_le_bytes()); }
        let mut o: Vec<&StoredOutput> = self.ledger.unspent_outputs().collect(); o.sort_unstable_by_key(|o| o.id);
        v.extend((o.len() as u64).to_le_bytes());
        for o in o { v.extend(o.id); v.extend(o.output.owner); v.extend(o.output.value_bytes()); v.extend(self.coinbase_heights.get(&o.id).copied().unwrap_or(0).to_le_bytes()); }
        let h = crate::crypto::sha256(&v); v.extend(h); v
    }

    /// `unassigned`: money issued before the base and held by no output. The public sum must match the issuance exactly.
    pub fn import_snapshot(b: &[u8], unassigned: u64) -> Result<Self, &'static str> {
        const E: &str = "invalid local snapshot"; const LINE: usize = 32 + 32 + 9 + 8;
        fn n(b: &[u8], i: &mut usize) -> Result<u64, &'static str> { let x = b.get(*i..*i + 8).ok_or(E)?; *i += 8; Ok(u64::from_le_bytes(x.try_into().map_err(|_| E)?)) }
        fn id(b: &[u8], i: &mut usize) -> Result<Id, &'static str> { let x = b.get(*i..*i + 32).ok_or(E)?; *i += 32; x.try_into().map_err(|_| E) }
        let (v, sum) = b.split_at_checked(b.len().checked_sub(32).ok_or(E)?).ok_or(E)?;
        if crate::crypto::sha256(v) != sum || !v.starts_with(b"NOVBSNP2") { return Err(E); }
        let mut i = 8; if id(v, &mut i)? != crate::block::network_id(crate::transaction_intent::NETWORK) { return Err(E); }
        let height = n(v, &mut i)?; let tip = id(v, &mut i)?; let timestamp = n(v, &mut i)?;
        let work = Work320::from_be_bytes(v.get(i..i + 40).ok_or(E)?.try_into().map_err(|_| E)?); i += 40;
        let bits = u32::from_le_bytes(v.get(i..i + 4).ok_or(E)?.try_into().map_err(|_| E)?); i += 4;
        let (start, blocks) = (n(v, &mut i)?, n(v, &mut i)?); let (ah, at, ab) = (n(v, &mut i)?, n(v, &mut i)?, n(v, &mut i)?); let count = n(v, &mut i)?;
        if height < crate::money::HISTORICAL_HEIGHT || tip == [0; 32] || start == 0 || start > timestamp || blocks >= crate::difficulty::ADJUST_INTERVAL || (v.len() - i) as u64 != count.checked_mul(LINE as u64).ok_or(E)? { return Err(E); }
        // After ASERT started, the window bits are no longer those of the next block: check the window alone, then the anchor.
        let anchor = if ah == 0 && at == 0 && ab == 0 { None } else { Some(crate::difficulty::AsertAnchor { height: ah, timestamp: at, bits: u32::try_from(ab).map_err(|_| E)? }) };
        let difficulty = DifficultyState::restart_lab_from_parts(height, if height - crate::money::HISTORICAL_HEIGHT < crate::difficulty::ADJUST_INTERVAL { INITIAL_COMPACT } else { bits }, timestamp, start, blocks)?
            .with_asert_from(crate::mises_a_niveau::debut_asert()).with_local_anchor(anchor, bits)?;
        let (mut ledger, mut coinbase_heights, mut total, mut last) = (Ledger::new(), HashMap::new(), 0u128, [0u8; 32]);
        for _ in 0..count {
            let o = id(v, &mut i)?; let owner = id(v, &mut i)?; let genre = v[i]; i += 1; let amount = n(v, &mut i)?; let h = n(v, &mut i)?;
            if o <= last || owner == [0; 32] || genre != crate::transaction_intent::GENRE_SIMPLE || !crate::money::valid_amount(amount) || h > height { return Err(E); }
            last = o; total += u128::from(amount); if h > 0 { coinbase_heights.insert(o, h); }
            ledger.redo_create(StoredOutput { id: o, output: crate::transaction_intent::IntentOutput { genre, owner, amount } });
        }
        let monetary = MonetaryState::at_height(height);
        if total + u128::from(unassigned) != u128::from(monetary.issued()) { return Err("snapshot money differs from issuance"); }
        Ok(Self { monetary, ledger, coinbase_heights, tip, timestamp, work, difficulty })
    }
}

#[cfg(all(test, not(feature = "hybride01")))]
mod tests {

    use super::*;

    use crate::block::Coinbase;

    use crate::crypto::{
        create_output,
        generate_key,
        public_key,
        random_blinding,
    };

    use crate::money::{
        UNIT,
        HISTORICAL_SUPPLY,
        reward,
    };

    use crate::transaction::SignedTransaction;

    use crate::transaction_intent::{
        TransactionIntent,
        NETWORK,
        VERSION,
    };

    fn reference() -> ConsensusState {

        ConsensusState::experimental_reference(
            [93; 32],
            100_000
        ).unwrap()
    }

    fn mine(block: &mut Block) {

        block.seal().unwrap();

        for nonce in 0..1_000_000u64 {

            block.nonce = nonce;

            block.hash =
                block.calculate_hash().unwrap();

            // Plain target test (not valid_work): this helper must also be
            // able to build deliberately too-easy blocks, which consensus
            // then rejects (consensus_wrong_difficulty).
            if Target256::from_compact(block.bits)
                .is_ok_and(|t| t.accepts(&block.hash))
            {
                return;
            }
        }

        panic!("test mining limit reached");
    }

    fn fixture(
        state: &ConsensusState
    ) -> Block {

        let mut block = Block::new(
            state.height() + 1,
            state.tip(),
            state.timestamp() + 600,
            state.next_bits()
        );

        let key = generate_key();

        let blind = random_blinding();

        block.coinbase = Some(Coinbase {

            id: [0; 32],

            output: create_output(
                public_key(&key),
                reward(block.height),
                &blind
            ).unwrap(),

            range_proof: crate::crypto::prove_range(&[(reward(block.height), &blind)]).unwrap(),
            blinding: blind.to_bytes(),
        });

        mine(&mut block);

        block
    }

    fn rejected(
        mut state: ConsensusState,
        block: &Block,
        now: u64
    ) {

        let before = state.clone();

        assert!(
            state.apply_block(block, now).is_err()
        );

        assert_eq!(state, before);
    }

    #[test]
    fn consensus_reference_height() {

        assert_eq!(reference().height(), 93);
    }

    #[test]
    fn consensus_reference_supply() {

        assert_eq!(
            reference().issued(),
            HISTORICAL_SUPPLY
        );
    }

    #[test]
    fn consensus_no_historical_import() {

        assert_eq!(
            reference().ledger().unspent_count(),
            0
        );
    }

    #[test]
    fn consensus_invalid_checkpoint() {

        assert!(
            ConsensusState::experimental_reference(
                [0; 32], 100
            ).is_err()
        );
    }

    #[test]
    fn consensus_invalid_reference_time() {

        assert!(
            ConsensusState::experimental_reference(
                [93; 32], 0
            ).is_err()
        );
    }

    #[test]
    fn consensus_zero_hash_bits() {

        assert_eq!(
            leading_zero_bits(&[0; 32]),
            256
        );
    }

    #[test]
    fn consensus_full_hash_bits() {

        assert_eq!(
            leading_zero_bits(&[255; 32]),
            0
        );
    }

    #[test]
    fn consensus_partial_hash_bits() {

        let mut hash = [255; 32];

        hash[0] = 0;

        hash[1] = 15;

        assert_eq!(
            leading_zero_bits(&hash),
            12
        );
    }

    #[test]
    fn consensus_invalid_work_bits() {

        assert!(!valid_work(&[0; 32], 0));

        assert!(!valid_work(&[0; 32], 257));
    }

    #[test]
    fn consensus_valid_block() {

        let mut state = reference();

        let block = fixture(&state);

        state.apply_block(
            &block,
            block.timestamp
        ).unwrap();

        assert_eq!(state.height(), 94);

        assert_eq!(state.tip(), block.hash);
    }

    #[test]
    fn consensus_valid_issuance() {

        let mut state = reference();

        let block = fixture(&state);

        state.apply_block(
            &block,
            block.timestamp
        ).unwrap();

        assert_eq!(
            state.issued(),
            4700 * UNIT
        );
    }

    #[test]
    fn consensus_coinbase_registered() {

        let mut state = reference();

        let block = fixture(&state);

        state.apply_block(
            &block,
            block.timestamp
        ).unwrap();

        let id = block.coinbase.unwrap().id;

        assert!(state.ledger().contains(&id));

        assert_eq!(
            state.coinbase_heights.get(&id),
            Some(&94)
        );
    }

    #[test]
    fn consensus_work_accumulated() {

        let mut state = reference();

        let block = fixture(&state);

        state.apply_block(
            &block,
            block.timestamp
        ).unwrap();

        assert_eq!(state.work(), Work320::from_u128(256));
    }

    #[test]
    fn consensus_wrong_height() {

        let state = reference();

        let mut block = fixture(&state);

        block.height += 1;

        mine(&mut block);

        rejected(state, &block, block.timestamp);
    }

    #[test]
    fn consensus_wrong_parent() {

        let state = reference();

        let mut block = fixture(&state);

        block.previous = [92; 32];

        mine(&mut block);

        rejected(state, &block, block.timestamp);
    }

    #[test]
    fn consensus_old_timestamp() {

        let state = reference();

        let mut block = fixture(&state);

        block.timestamp = state.timestamp();

        mine(&mut block);

        rejected(state, &block, block.timestamp);
    }

    #[test]
    fn consensus_future_timestamp() {

        let state = reference();

        let block = fixture(&state);

        rejected(
            state,
            &block,
            block.timestamp - 121
        );
    }

    #[test]
    fn consensus_future_boundary() {

        let mut state = reference();

        let block = fixture(&state);

        assert!(
            state.apply_block(
                &block,
                block.timestamp - 120
            ).is_ok()
        );
    }

    #[test]
    fn consensus_wrong_difficulty() {

        let state = reference();

        let mut block = fixture(&state);

        block.bits = 0x2001fffe; // valid compact target, wrong for this height

        mine(&mut block);

        rejected(state, &block, block.timestamp);
    }

    #[test]
    fn consensus_insufficient_work() {

        let state = reference();

        let mut block = fixture(&state);

        block.hash = [255; 32];

        rejected(state, &block, block.timestamp);
    }

    #[test]
    fn consensus_forged_hash() {

        let state = reference();

        let mut block = fixture(&state);

        block.hash[31] ^= 1;

        rejected(state, &block, block.timestamp);
    }

    #[test]
    fn consensus_missing_coinbase() {

        let state = reference();

        let mut block = fixture(&state);

        block.coinbase = None;

        mine(&mut block);

        rejected(state, &block, block.timestamp);
    }

    #[test]
    fn consensus_excessive_coinbase() {

        let state = reference();

        let mut block = fixture(&state);

        let key = generate_key();

        let blind = random_blinding();

        block.coinbase = Some(Coinbase {

            id: [0; 32],

            output: create_output(
                public_key(&key),
                51 * UNIT,
                &blind
            ).unwrap(),

            range_proof: crate::crypto::prove_range(&[(51 * UNIT, &blind)]).unwrap(),
            blinding: blind.to_bytes(),
        });

        mine(&mut block);

        rejected(state, &block, block.timestamp);
    }

    #[test]
    fn consensus_invalid_coinbase_proof() {

        let state = reference();

        let mut block = fixture(&state);

        #[cfg(not(feature = "preuves_agregees"))]
        { block.coinbase.as_mut().unwrap().output.lower_proof[100] ^= 1; }
        #[cfg(feature = "preuves_agregees")]
        { block.coinbase.as_mut().unwrap().range_proof[100] ^= 1; }

        mine(&mut block);

        rejected(state, &block, block.timestamp);
    }

    #[test]
    fn consensus_replayed_block() {

        let mut state = reference();

        let block = fixture(&state);

        state.apply_block(
            &block,
            block.timestamp
        ).unwrap();

        rejected(state, &block, block.timestamp);
    }

    #[test]
    fn consensus_two_blocks() {

        let mut state = reference();

        for _ in 0..2 {

            let block = fixture(&state);

            state.apply_block(
                &block,
                block.timestamp
            ).unwrap();
        }

        assert_eq!(state.height(), 95);

        assert_eq!(
            state.issued(),
            4750 * UNIT
        );

        assert_eq!(state.work(), Work320::from_u128(512));

        assert_eq!(
            state.ledger().unspent_count(),
            2
        );
    }

    #[test]
    fn consensus_missing_transaction_input() {

        let state = reference();

        let mut block = fixture(&state);

        let key = generate_key();

        let blind = random_blinding();

        let intent = TransactionIntent {

            network: NETWORK.to_vec(),

            version: VERSION,

            inputs: vec![[7; 32]],

            outputs: vec![
                create_output(
                    public_key(&key),
                    UNIT,
                    &blind
                ).unwrap()
            ],

            range_proof: crate::crypto::prove_range(&[(UNIT, &blind)]).unwrap(),
            fee: 0,
        };

        let mut tx =
            SignedTransaction::new(intent).unwrap();

        tx.sign(&[&key]).unwrap();

        block.transactions.push(tx);

        mine(&mut block);

        rejected(state, &block, block.timestamp);
    }

    #[test]
    fn consensus_immature_reward_rejected() {

        let mut state = reference();

        let key = generate_key();

        let blind = random_blinding();

        let mut first = fixture(&state);

        first.coinbase = Some(Coinbase {

            id: [0; 32],

            output: create_output(
                public_key(&key),
                50 * UNIT,
                &blind
            ).unwrap(),

            range_proof: crate::crypto::prove_range(&[(50 * UNIT, &blind)]).unwrap(),
            blinding: blind.to_bytes(),
        });

        mine(&mut first);

        state.apply_block(
            &first,
            first.timestamp
        ).unwrap();

        let id = first.coinbase.unwrap().id;

        let receiver = generate_key();

        let intent = TransactionIntent {

            network: NETWORK.to_vec(),

            version: VERSION,

            inputs: vec![id],

            outputs: vec![
                create_output(
                    public_key(&receiver),
                    50 * UNIT,
                    &blind
                ).unwrap()
            ],

            range_proof: crate::crypto::prove_range(&[(50 * UNIT, &blind)]).unwrap(),
            fee: 0,
        };

        let mut tx =
            SignedTransaction::new(intent).unwrap();

        tx.sign(&[&key]).unwrap();

        let mut second = fixture(&state);

        second.transactions.push(tx);

        mine(&mut second);

        let before = state.clone();

        assert_eq!(
            state.apply_block(
                &second,
                second.timestamp
            ),
            Err("immature coinbase")
        );

        assert_eq!(state, before);
    }

    // ----- Step 2: fixed header, Merkle root, header-only mining -----

    fn spend_block(state: &ConsensusState, count: usize) -> Block {
        // Structurally valid signed transactions (inputs are not spendable:
        // these blocks test commitment and integrity, not the ledger).
        let mut block = fixture(state);
        for i in 0..count {
            let owner = generate_key();
            let blind = random_blinding();
            let intent = TransactionIntent {
                network: NETWORK.to_vec(),
                version: VERSION,
                inputs: vec![[i as u8 + 1; 32]],
                outputs: vec![create_output(public_key(&generate_key()), UNIT, &blind).unwrap()],
                range_proof: crate::crypto::prove_range(&[(UNIT, &blind)]).unwrap(),
                fee: 0,
            };
            let mut tx = SignedTransaction::new(intent).unwrap();
            tx.sign(&[&owner]).unwrap();
            block.transactions.push(tx);
        }
        mine(&mut block);
        block
    }

    #[test]
    fn step2_header_is_fixed_and_hash_is_header_hash() {
        let state = reference();
        for count in [0usize, 1, 3, 8] {
            let block = spend_block(&state, count);
            let header = block.header().unwrap();
            let bytes = header.to_bytes();
            assert_eq!(bytes.len(), crate::block::HEADER_SIZE);
            assert_eq!(crate::block::BlockHeader::from_bytes(&bytes), header);
            assert_eq!(block.hash, header.hash());
            assert_eq!(header.merkle_root, block.merkle_root().unwrap());
            assert_eq!(header.network_id, crate::block::network_id(NETWORK));
            assert_eq!(block.merkle_leaves().unwrap().len(), count + 2);
        }
    }

    #[test]
    fn step2_merkle_odd_count_and_domains() {
        use crate::block::{merkle_leaf, merkle_root_of};
        let (a, b, c) = (merkle_leaf(b'T', b"a"), merkle_leaf(b'T', b"b"), merkle_leaf(b'T', b"c"));
        // No CVE-2012-2459 style duplicate-last ambiguity.
        assert_ne!(merkle_root_of(&[a, b, c]), merkle_root_of(&[a, b, c, c]));
        assert_ne!(merkle_root_of(&[a, b]), merkle_root_of(&[b, a]));
        assert_ne!(merkle_root_of(&[a]), merkle_root_of(&[a, a]));
        assert_ne!(merkle_root_of(&[]), merkle_root_of(&[a]));
        // Leaf tags are separated.
        assert_ne!(merkle_leaf(b'T', b"x"), merkle_leaf(b'C', b"x"));
        // An inner node presented as a single leaf does not give the same root.
        let mut node = [0u8; 65];
        node[0] = 1; node[1..33].copy_from_slice(&a); node[33..].copy_from_slice(&b);
        let as_leaf = crate::crypto::sha256(&node);
        assert_ne!(merkle_root_of(&[as_leaf]), merkle_root_of(&[a, b]));
    }

    #[test]
    fn step2_any_change_after_mining_rejected_by_apply_block() {
        use ed25519_dalek::Signature;
        let state = reference();
        let block = spend_block(&state, 3);
        let now = block.timestamp;
        let mut forgeries: Vec<(&str, Block)> = Vec::new();

        let mut f = block.clone();
        let mut sig = f.transactions[1].signatures[0].to_bytes();
        sig[0] ^= 1;
        f.transactions[1].signatures[0] = Signature::from_bytes(&sig);
        forgeries.push(("signature", f));

        let mut f = block.clone();
        #[cfg(not(feature = "preuves_agregees"))]
        { f.transactions[2].intent.outputs[0].lower_proof[10] ^= 1; }
        #[cfg(feature = "preuves_agregees")]
        { f.transactions[2].intent.range_proof[10] ^= 1; }
        forgeries.push(("range proof", f));

        let mut f = block.clone();
        f.transactions[0].intent.fee = 1;
        forgeries.push(("fee", f));

        let mut f = block.clone();
        f.transactions.pop();
        forgeries.push(("removed transaction", f));

        let mut f = block.clone();
        f.transactions.swap(0, 1);
        forgeries.push(("reordered transactions", f));

        let mut f = block.clone();
        let extra = spend_block(&state, 1).transactions.remove(0);
        f.transactions.push(extra);
        forgeries.push(("added transaction", f));

        let mut f = block.clone();
        f.coinbase.as_mut().unwrap().output.commitment[5] ^= 1;
        forgeries.push(("reward commitment", f));

        let mut f = block.clone();
        f.coinbase.as_mut().unwrap().blinding = random_blinding().to_bytes();
        forgeries.push(("reward blinding", f));

        let mut f = block.clone();
        f.coinbase = None;
        forgeries.push(("removed reward", f));

        let mut f = block.clone();
        f.enable_anchors().unwrap();
        f.add_anchor([7; 32]).unwrap();
        forgeries.push(("added anchor", f));

        let mut f = block.clone();
        f.nonce ^= 1;
        forgeries.push(("nonce", f));

        for (what, forged) in &forgeries {
            let mut s = state.clone();
            let before = s.clone();
            let result = s.apply_block(forged, now);
            assert!(result.is_err(), "{what} accepted");
            assert_eq!(s, before, "{what} mutated the state");
        }
        // Signature, blinding and nonce keep a valid structure: the header hash catches them.
        let mut s = state.clone();
        assert_eq!(s.apply_block(&forgeries[0].1, now), Err("invalid block hash"));
        assert_eq!(s.apply_block(&forgeries[7].1, now), Err("invalid block hash"));
        assert!(matches!(s.apply_block(&forgeries[10].1, now),
            Err("invalid block hash") | Err("insufficient proof of work")));
        // The authentic block passes the header and Merkle checks; it is then
        // refused only by the ledger (its inputs do not exist).
        let mut s = state.clone();
        let result = s.apply_block(&block, now);
        assert!(result.is_err());
        assert_ne!(result, Err("invalid block hash"));
        assert_ne!(result, Err("insufficient proof of work"));
        println!("authentic block refused by the ledger: {result:?}");
    }

    #[test]
    fn step2_header_only_mining_cost_independent_of_body() {
        use crate::pow::{mine_at, MiningConfig, MiningStatus};
        use std::sync::atomic::AtomicBool;
        use std::time::Duration;
        let state = reference();
        let hard = 0x01010000; // target 1: never found, every attempt is measured
        let attempts = 200_000;
        let cfg = MiningConfig { max_attempts: attempts, max_duration: Duration::from_secs(60) };
        let mut rate = Vec::new();
        for count in [0usize, crate::block::MAX_TRANSACTIONS] {
            let mut block = spend_block(&state, count);
            block.bits = hard;
            let size = block.canonical_bytes().unwrap().len();
            let report = mine_at(&block, hard, cfg, &AtomicBool::new(false)).unwrap();
            assert!(matches!(report.status, MiningStatus::AttemptLimit));
            assert_eq!(report.attempts, attempts);
            // Reference: the former per-attempt cost, hashing the whole block.
            let full = block.canonical_bytes().unwrap();
            let t = std::time::Instant::now();
            for n in 0..2_000u64 {
                let mut data = full.clone();
                data.extend_from_slice(&n.to_le_bytes());
                std::hint::black_box(crate::crypto::sha256(&data));
            }
            let old = t.elapsed().as_secs_f64() / 2_000.0;
            let new = report.elapsed.as_secs_f64() / attempts as f64;
            println!("{count:2} tx, {size:7} bytes: header {:.0} ns/attempt, whole block {:.0} ns/attempt",
                new * 1e9, old * 1e9);
            rate.push((new, old));
        }
        let (empty, full) = (rate[0].0, rate[1].0);
        // Header mining must not depend on the body (generous bound for noisy machines).
        assert!(full < empty * 3.0 + 2e-7, "header cost grew with the body");
        // And it must be much cheaper than hashing a full block per attempt.
        assert!(rate[1].1 > full * 10.0, "header mining not faster than whole-block hashing");
    }

    #[test]
    fn consensus_report() {

        let mut state = reference();

        let block = fixture(&state);

        let start = std::time::Instant::now();

        state.apply_block(
            &block,
            block.timestamp
        ).unwrap();

        println!(
            "Consensus validation: {:?}",
            start.elapsed()
        );

        println!("Height: {}", state.height());

        println!(
            "Issued NOVBIT: {}",
            crate::money::format_units(
                state.issued()
            )
        );

        println!("Proof of work: OK");

        println!("Coinbase registration: OK");

        println!("Historical migration: NOT PERFORMED");

        println!("Experimental consensus: OK");
    }

    // Etat mur et bloc a deux transactions reelles, la seconde depensant une sortie de la premiere.
    fn counted_fixture() -> (ConsensusState, Block) {
        let mut state = reference();
        let (key, next) = (generate_key(), generate_key());
        let blind = random_blinding();
        let mut first = fixture(&state);
        first.coinbase = Some(Coinbase {
            id: [0; 32],
            output: create_output(public_key(&key), 50 * UNIT, &blind).unwrap(),
            range_proof: crate::crypto::prove_range(&[(50 * UNIT, &blind)]).unwrap(),
            blinding: blind.to_bytes(),
        });
        mine(&mut first);
        state.apply_block(&first, first.timestamp).unwrap();
        for _ in 1..100 {
            let b = fixture(&state);
            state.apply_block(&b, b.timestamp).unwrap();
        }
        let pay = |signer: &ed25519_dalek::SigningKey, input, outs: &[(&ed25519_dalek::SigningKey, u64, curve25519_dalek::scalar::Scalar)]| {
            let open: Vec<_> = outs.iter().map(|(_, a, b)| (*a, b)).collect();
            let mut tx = SignedTransaction::new(TransactionIntent {
                network: NETWORK.to_vec(), version: VERSION, inputs: vec![input],
                outputs: outs.iter().map(|(k, a, b)| create_output(public_key(k), *a, b).unwrap()).collect(),
                range_proof: crate::crypto::prove_range(&open).unwrap(), fee: 0,
            }).unwrap();
            tx.sign(&[signer]).unwrap();
            tx
        };
        let (a, b) = (random_blinding(), random_blinding());
        let t1 = pay(&key, first.coinbase.unwrap().id, &[(&next, 20 * UNIT, a), (&next, 20 * UNIT, b), (&next, 10 * UNIT, blind - a - b)]);
        let t2 = pay(&next, t1.output_ids[0], &[(&key, 20 * UNIT, a)]);
        let mut block = fixture(&state);
        block.transactions = vec![t1, t2];
        mine(&mut block);
        (state, block)
    }

    // B-04 : `apply_block` verifie chaque transaction UNE fois et le coinbase UNE fois, rien de plus.
    #[test]
    fn each_range_proof_is_verified_exactly_once() {
        use crate::transaction::VERIFY_CALLS;
        let calls = |state: &ConsensusState, block: &Block| {
            let mut s = state.clone();
            VERIFY_CALLS.with(|c| c.borrow_mut().clear());
            s.apply_block(block, block.timestamp).unwrap();
            VERIFY_CALLS.with(|c| c.borrow().clone())
        };
        let (state, block) = counted_fixture();
        let mut expected: Vec<usize> = block.transactions.iter().map(|t| t.intent.outputs.len()).collect();
        assert!(!expected.is_empty());
        expected.push(1);
        assert_eq!(calls(&state, &block), expected);
        #[cfg(feature = "preuves_agregees")]
        {
            let units: usize = expected.iter().map(|k| crate::agreg01::party_count(*k).unwrap()).sum();
            assert_eq!(units, crate::block::check_proof_budget(
                block.transactions.iter().map(|t| t.intent.outputs.len()), true).unwrap());
        }
    }
}

#[cfg(test)]
mod dynamic_tests {

    use super::*;
    #[cfg(not(feature = "hybride01"))]
    use crate::block::Coinbase;
    #[cfg(not(feature = "hybride01"))]
    use crate::crypto::{
        create_output, generate_key,
        public_key, random_blinding,
    };
    use crate::money::reward;
    use crate::pow::{
        mine_for_consensus, mine_at,
        MiningConfig, verify_mined_block_at,
    };
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    fn reference() -> ConsensusState {
        ConsensusState::experimental_reference(
            [93; 32], 100_000
        ).unwrap()
    }

    fn config() -> MiningConfig {
        MiningConfig {
            max_attempts: 1_000_000,
            max_duration: Duration::from_secs(30),
        }
    }

    fn template(
        state: &ConsensusState,
        interval: u64,
        bits: u32
    ) -> Block {

        let mut block = Block::new(
            state.height() + 1,
            state.tip(),
            state.timestamp() + interval,
            bits
        );

        #[cfg(feature = "hybride01")]
        { let h = block.height; crate::hybride01::recompense(&mut block, [7; 32], reward(h)); }
        #[cfg(not(feature = "hybride01"))]
        {
        let key = generate_key();
        let blind = random_blinding();

        block.coinbase = Some(Coinbase {
            id: [0; 32],
            output: create_output(
                public_key(&key),
                reward(block.height),
                &blind
            ).unwrap(),
            range_proof: crate::crypto::prove_range(&[(reward(block.height), &blind)]).unwrap(),
            blinding: blind.to_bytes(),
        });
        }

        block
    }

    fn advance(
        state: &mut ConsensusState,
        count: usize,
        interval: u64
    ) {

        for _ in 0..count {

            let candidate = template(
                state,
                interval,
                state.next_bits()
            );

            let block = mine_for_consensus(
                &candidate,
                state,
                config(),
                &AtomicBool::new(false)
            ).unwrap().block.unwrap();

            state.apply_block(
                &block, block.timestamp
            ).unwrap();
            assert_eq!(state.issued(), crate::money::supply_at(state.height()));
        }
    }

    #[test]
    fn dynamic_initial_state() {

        let state = reference();

        assert_eq!(state.next_bits(), INITIAL_COMPACT);
        assert_eq!(state.work(), Work320::from_u128(0));
        assert_eq!(
            state.difficulty_state().height(),
            state.height()
        );
    }

    #[test]
    fn dynamic_fast_window_and_work() {

        let mut state = reference();

        advance(&mut state, 10, 100);

        assert_eq!(state.height(), 103);
        assert_eq!(state.next_bits(), 0x1f3fffc0);
        assert_eq!(state.work(), Work320::from_u128(2560));

        advance(&mut state, 1, 100);

        assert_eq!(state.height(), 104);
        assert_eq!(state.work(), Work320::from_u128(3584));

        println!("Compact difficulty: 2000ffff -> 1f3fffc0");
        println!("Cumulative work: {}", state.work());
    }

    #[test]
    fn dynamic_stable_window() {

        let mut state = reference();

        advance(&mut state, 10, 600);

        assert_eq!(state.next_bits(), INITIAL_COMPACT);
        assert_eq!(state.work(), Work320::from_u128(2560));
    }

    #[test]
    fn dynamic_slow_window() {

        let mut state = reference();

        advance(&mut state, 10, 1200);

        // A1: the initial target is the proof-of-work limit; a slow window
        // cannot make it easier (previously 0x2001fffe, work 128).
        assert_eq!(state.next_bits(), INITIAL_COMPACT);

        advance(&mut state, 1, 1200);

        assert_eq!(state.work(), Work320::from_u128(2816));

        println!("Compact difficulty: 2000ffff stays at POW limit");
    }

    // A very slow timestamp window is still governed by the existing rule.
    // These are artificially spaced block timestamps, not elapsed mining time.
    #[test]
    fn dynamic_extreme_slow_windows_and_supply() {
        let mut state = reference();
        let initial_height = state.height();
        // Adapted for A1 (POW limit = INITIAL_COMPACT): in 1C these windows eased
        // the target to 0x2003fffc .. 0x2100ffff; under A1 it never goes easier.
        for expected in [INITIAL_COMPACT; 4] {
            advance(&mut state, 10, 600_000);
            assert_eq!(state.next_bits(), expected);
            assert_eq!(state.issued(), crate::money::supply_at(state.height()));
        }
        assert_eq!(state.height(), initial_height + 40);
        let before_work = state.work();
        advance(&mut state, 10, 600_000);
        assert_eq!(state.next_bits(), INITIAL_COMPACT);
        // 10 blocks of work 256 each (1C: work 1 each at 0x2100ffff).
        assert_eq!(state.work(), before_work.checked_add(Work320::from_u128(2560)).unwrap());
        assert_eq!(state.issued(), crate::money::supply_at(state.height()));
    }

    #[test]
    fn dynamic_early_easier_target_rejected_after_slow_timestamp() {
        let mut state = reference();
        advance(&mut state, 9, 600_000);
        assert_eq!(state.next_bits(), INITIAL_COMPACT);
        // A genuinely mined easier block cannot bypass the 10-block rule.
        let easier = 0x2003fffc;
        let candidate = template(&state, 600_000, easier);
        let block = mine_at(&candidate, easier, config(), &AtomicBool::new(false))
            .unwrap().block.unwrap();
        let before = state.clone();
        assert_eq!(state.apply_block(&block, block.timestamp), Err("incorrect difficulty"));
        assert_eq!(state, before);
        advance(&mut state, 1, 600_000);
        // Adapted for A1: after the 10th slow block the target stays at the
        // POW limit (1C: eased to 0x2003fffc); the easier block is still refused.
        assert_eq!(state.next_bits(), INITIAL_COMPACT);
        let candidate = template(&state, 600_000, easier);
        let block = mine_at(&candidate, easier, config(), &AtomicBool::new(false))
            .unwrap().block.unwrap();
        let before = state.clone();
        assert_eq!(state.apply_block(&block, block.timestamp), Err("incorrect difficulty"));
        assert_eq!(state, before);
        advance(&mut state, 1, 600_000);
        assert_eq!(state.issued(), crate::money::supply_at(state.height()));
    }

    #[test]
    fn pow_limit_easier_block_rejected_by_apply_block() {
        // A1 through the real path: after a very slow window the expected
        // target stays at the limit; an authentic block mined with an easier
        // target is refused and the state is unchanged.
        let mut state = reference();
        advance(&mut state, 10, 100_000);
        assert_eq!(state.next_bits(), INITIAL_COMPACT);
        let easier = 0x2001fffe;
        let candidate = template(&state, 600, easier);
        let block = mine_at(
            &candidate, easier, config(), &AtomicBool::new(false)
        ).unwrap().block.unwrap();
        let before = state.clone();
        assert_eq!(state.apply_block(&block, block.timestamp), Err("incorrect difficulty"));
        assert_eq!(state, before);
        assert_eq!(state.issued(), crate::money::supply_at(state.height()));
    }

    #[test]
    fn dynamic_old_difficulty_rejected() {

        let mut state = reference();

        advance(&mut state, 10, 100);

        let candidate = template(&state, 100, INITIAL_COMPACT);

        assert!(
            mine_for_consensus(
                &candidate,
                &state,
                config(),
                &AtomicBool::new(false)
            ).is_err()
        );

        let block = mine_at(
            &candidate,
            INITIAL_COMPACT,
            config(),
            &AtomicBool::new(false)
        ).unwrap().block.unwrap();

        let before = state.clone();

        assert_eq!(
            state.apply_block(
                &block, block.timestamp
            ),
            Err("incorrect difficulty")
        );

        assert_eq!(state, before);
    }

    #[test]
    fn compact_consensus_rejects_legacy_and_malformed_targets_atomically() {
        let mut state = reference();
        let candidate = template(&state, 600, state.next_bits());
        let block = mine_for_consensus(
            &candidate, &state, config(), &AtomicBool::new(false)
        ).unwrap().block.unwrap();
        let before = state.clone();
        for bad in [8, 0, 0x2080ffff, 0x22010000, 0x210000ff] {
            let mut forged = block.clone();
            forged.bits = bad;
            assert_eq!(state.apply_block(&forged, forged.timestamp), Err("incorrect difficulty"));
            assert_eq!(state, before);
        }
        state.apply_block(&block, block.timestamp).unwrap();
        assert_eq!(state.issued(), crate::money::supply_at(state.height()));
    }

    #[test]
    fn dynamic_exact_target_validation_through_apply_block() {
        let mut state = reference();
        let candidate = template(&state, 600, state.next_bits());
        let block = mine_for_consensus(
            &candidate, &state, config(), &AtomicBool::new(false)
        ).unwrap().block.unwrap();
        let target = Target256::from_compact(state.next_bits()).unwrap();
        let expected = target.work().unwrap();
        let mut forged = block.clone();
        let mut above = target.to_be_bytes();
        // The initial compact target has zero low bytes: exact boundary + 1.
        above[31] = 1;
        forged.hash = above;
        let before = state.clone();
        assert_eq!(state.apply_block(&forged, forged.timestamp),
                   Err("insufficient proof of work"));
        assert_eq!(state, before);
        forged.hash = target.to_be_bytes();
        assert!(valid_work(&forged.hash, forged.bits));
        // A qualifying hash must still be the authentic hash of the block.
        // If mining ever matches the exact boundary, change the nonce first.
        if forged.hash == block.hash { forged.nonce ^= 1; }
        assert_eq!(state.apply_block(&forged, forged.timestamp),
                   Err("invalid block hash"));
        assert_eq!(state, before);
        state.apply_block(&block, block.timestamp).unwrap();
        assert_eq!(state.work(), expected);
        assert_eq!(state.issued(), crate::money::supply_at(state.height()));
    }

    #[test]
    fn apply_block_wide_work_carry_and_atomic_overflow() {
        let mut state = reference();
        let candidate = template(&state, 600, state.next_bits());
        let block = mine_for_consensus(
            &candidate, &state, config(), &AtomicBool::new(false)
        ).unwrap().block.unwrap();

        // White-box fixture: emulate accumulated work near the old 128-bit
        // boundary, not a historically reachable chain under the legacy cap.
        // Validation and state commit still run through the production method.
        state.work = Work320::from_u128(u128::MAX - 255);
        state.apply_block(&block, block.timestamp).unwrap();
        let mut exact = [0; 40];
        exact[23] = 1;
        assert_eq!(state.work(), Work320::from_be_bytes(exact));
        assert_eq!(state.issued(), crate::money::supply_at(state.height()));

        let mut state = reference();
        state.work = Work320::from_be_bytes([255; 40]);
        let before = state.clone();
        assert_eq!(state.apply_block(&block, block.timestamp),
                   Err("cumulative work overflow"));
        assert_eq!(state, before);
    }

    // ----- Phase 1: hashrate x1000 / /1000 and timestamp rules, through apply_block -----

    fn heavy_config() -> MiningConfig {
        // Expected 2^18 attempts per block at x1024; the production batch maximum
        // (10M attempts) makes a failure probability of about e^-38.
        MiningConfig { max_attempts: crate::pow::MAX_BATCH_ATTEMPTS, max_duration: Duration::from_secs(crate::pow::MAX_BATCH_SECONDS) }
    }

    fn advance_with(state: &mut ConsensusState, count: usize, interval: u64, cfg: MiningConfig) {
        for _ in 0..count {
            let candidate = template(state, interval, state.next_bits());
            let block = mine_for_consensus(&candidate, state, cfg, &AtomicBool::new(false))
                .unwrap().block.unwrap();
            state.apply_block(&block, block.timestamp).unwrap();
            assert_eq!(state.issued(), crate::money::supply_at(state.height()));
        }
    }

    fn block_work(bits: u32) -> Work320 {
        Target256::from_compact(bits).unwrap().work().unwrap()
    }

    // Hashrate x1000 then /1000. Timestamps are whole seconds and strictly
    // increasing, so the fastest representable chain is one block per second
    // (x600 versus the 600 s target); each 10-block window is clamped to x4.
    // Five fast windows raise the work per block from 256 to 256 * 4^5 = 262144
    // (x1024). Then blocks arrive 1000 times slower than the target at that
    // difficulty; each window divides work by 4 until the POW limit, never below.
    #[test]
    fn phase1_hashrate_x1000_then_div1000_through_apply_block() {
        // Compact encoding floors the target, so a x4 step gives work in
        // [4, 4.001] times the previous one, and /4 gives [0.249, 0.25].
        let w = |bits: u32| block_work(bits).try_u128().unwrap();
        let mut state = reference();
        assert_eq!(w(state.next_bits()), 256);
        for _ in 0..5 {
            let before = state.work();
            let bits = state.next_bits();
            advance_with(&mut state, 10, 1, heavy_config());
            // The whole window was mined at the target announced before it.
            assert_eq!(state.work(), before.checked_add(Work320::from_u128(w(bits) * 10)).unwrap());
            let (old, new) = (w(bits), w(state.next_bits()));
            assert!(new >= old * 4 && new * 1000 <= old * 4001, "x4 step {old} -> {new}");
        }
        let peak = w(state.next_bits());
        assert!((262_144..=263_000).contains(&peak), "peak work {peak}");
        for _ in 0..5 {
            let before = state.work();
            let bits = state.next_bits();
            advance_with(&mut state, 10, 600_000, heavy_config());
            assert_eq!(state.work(), before.checked_add(Work320::from_u128(w(bits) * 10)).unwrap());
            let (old, new) = (w(bits), w(state.next_bits()));
            assert!(new >= 256, "never easier than the POW limit");
            assert!(new == 256 || (new * 4 <= old && new * 4010 >= old * 1000), "/4 step {old} -> {new}");
        }
        assert_eq!(state.next_bits(), INITIAL_COMPACT);
        assert_eq!(state.height(), crate::money::HISTORICAL_HEIGHT + 100);
        assert_eq!(state.issued(), crate::money::supply_at(state.height()));
        assert!(state.issued() <= crate::money::MAX_SUPPLY);
    }

    #[test]
    fn phase1_future_timestamp_boundary_through_apply_block() {
        let mut state = reference();
        let now = state.timestamp() + 600;
        // Exactly now + MAX_FUTURE_SECONDS is accepted ...
        let ok = mine_for_consensus(&template(&state, 600 + MAX_FUTURE_SECONDS, state.next_bits()),
            &state, config(), &AtomicBool::new(false)).unwrap().block.unwrap();
        // ... one second more is refused, atomically.
        let late = mine_for_consensus(&template(&state, 600 + MAX_FUTURE_SECONDS + 1, state.next_bits()),
            &state, config(), &AtomicBool::new(false)).unwrap().block.unwrap();
        let before = state.clone();
        assert_eq!(state.apply_block(&late, now), Err("future timestamp"));
        assert_eq!(state, before);
        // The same block becomes valid once the local clock has caught up.
        let mut other = state.clone();
        other.apply_block(&late, now + 1).unwrap();
        state.apply_block(&ok, now).unwrap();
        assert_eq!(state.timestamp(), now + MAX_FUTURE_SECONDS);
        assert_eq!(state.issued(), crate::money::supply_at(state.height()));
    }

    #[test]
    fn phase1_equal_or_older_timestamp_rejected_through_apply_block() {
        let mut state = reference();
        advance(&mut state, 3, 600);
        let parent = state.timestamp();
        let before = state.clone();
        for ts in [parent, parent - 1, 1] {
            let mut candidate = template(&state, 600, state.next_bits());
            candidate.timestamp = ts;
            // Mine directly at the target: mine_for_consensus would refuse the template.
            let block = mine_at(&candidate, state.next_bits(), config(), &AtomicBool::new(false))
                .unwrap().block.unwrap();
            assert_eq!(state.apply_block(&block, parent + 600), Err("non increasing timestamp"));
            assert_eq!(state, before);
        }
        // A forged timestamp on an otherwise valid block breaks its hash.
        let good = mine_for_consensus(&template(&state, 600, state.next_bits()),
            &state, config(), &AtomicBool::new(false)).unwrap().block.unwrap();
        let mut forged = good.clone();
        forged.timestamp += 1;
        let result = state.apply_block(&forged, parent + 600);
        assert!(result == Err("invalid block hash") || result == Err("insufficient proof of work"));
        assert_eq!(state, before);
        state.apply_block(&good, parent + 600).unwrap();
    }

    // Time-warp resistance: the retarget measures the time between the last
    // block of the previous window and the last block of this one. Timestamps
    // inside a window have no effect, and a pushed window end is paid back by
    // the next window, whose start is that same pushed timestamp.
    #[test]
    fn phase1_intermediate_timestamps_do_not_change_retarget() {
        let mut a = reference();
        let mut b = reference();
        advance(&mut a, 10, 1);          // raise difficulty first (x4)
        advance(&mut b, 10, 1);
        assert_eq!(a.next_bits(), b.next_bits());
        let start = a.timestamp();
        // a: regular spacing; b: nine blocks pushed as early as possible, same end.
        advance(&mut a, 9, 100);
        advance(&mut b, 9, 1);
        let end = start + 1000;
        for state in [&mut a, &mut b] {
            let interval = end - state.timestamp();
            advance(state, 1, interval);
            assert_eq!(state.timestamp(), end);
        }
        assert_eq!(a.next_bits(), b.next_bits());
        assert_eq!(a.work(), b.work());
        assert_eq!(a.issued(), b.issued());
    }

    #[test]
    fn phase1_pushed_window_end_is_compensated_by_next_window() {
        let mut honest = reference();
        let mut pushed = reference();
        advance(&mut honest, 10, 1);
        advance(&mut pushed, 10, 1);
        advance(&mut honest, 20, 1);     // reach a difficulty above the limit
        advance(&mut pushed, 20, 1);
        let base = honest.timestamp();
        // Window k: honest ends at base+3000, the attacker pushes the end by the
        // maximum future allowance (the honest nodes accept it).
        advance(&mut honest, 9, 300);
        advance(&mut pushed, 9, 300);
        advance(&mut honest, 1, 300);
        advance(&mut pushed, 1, 300 + MAX_FUTURE_SECONDS);
        let eased = pushed.next_bits();
        assert!(Target256::from_compact(eased).unwrap() >= Target256::from_compact(honest.next_bits()).unwrap());
        // Window k+1 ends at the same real time for both chains.
        let end = base + 6000;
        for state in [&mut honest, &mut pushed] {
            advance(state, 9, 300);
            let interval = end - state.timestamp();
            advance(state, 1, interval);
        }
        // Over the two windows the measured time is identical (6000 s).
        let h = Target256::from_compact(honest.next_bits()).unwrap();
        let p = Target256::from_compact(pushed.next_bits()).unwrap();
        // 3120 s then 2880 s versus 3000 s twice: the push gains nothing.
        assert!(p <= h, "pushed chain must not end easier than the honest one");
        assert_eq!(honest.timestamp(), pushed.timestamp());
        println!("honest {:08x} pushed {:08x} eased-once {:08x}", honest.next_bits(), pushed.next_bits(), eased);
    }

    #[test]
    fn dynamic_two_nodes_agree() {

        let mut first = reference();

        advance(&mut first, 10, 100);

        let mut second = first.clone();

        let candidate = template(
            &first, 600, first.next_bits()
        );

        let block = mine_for_consensus(
            &candidate,
            &first,
            config(),
            &AtomicBool::new(false)
        ).unwrap().block.unwrap();

        assert!(
            verify_mined_block_at(&block, first.next_bits()).is_ok()
        );

        assert!(
            verify_mined_block_at(&block, INITIAL_COMPACT).is_err()
        );

        first.apply_block(
            &block, block.timestamp
        ).unwrap();

        second.apply_block(
            &block, block.timestamp
        ).unwrap();

        assert_eq!(first, second);

        println!("Independent consensus states: OK");
        println!("Historical funds: NOT USED");
    }
}

// Full-state restart experiment. No production restore entry point.
#[cfg(all(test, not(feature = "hybride01")))]
mod restart_checkpoint_candidate;
