#![forbid(unsafe_code)]

use novbit_core_bridge::payment_proof_pp1::PaymentReceipt;
use novbit_core_bridge::payment_proof_pp2::{
    encrypt_receipt, VerifiedReceiptReceiver,
};
use novbit_quantum_privacy_experiment::{
    generate_recipient,
    hybrid_crypto::generate_keys,
    protocol_security_8b5e::{
        ProtocolContext, recipient_fingerprint,
    },
    payment_transport_pp2::TransportError,
};

use std::fs;
use std::path::Path;

use novbit_bulletproofs::block::{
    Block, Coinbase,
};

use novbit_bulletproofs::consensus::{
    ConsensusState, valid_work,
};

use novbit_bulletproofs::crypto::{
    create_output,
    generate_key,
    public_key,
    random_blinding,
    verify_opening,
};

use novbit_bulletproofs::transaction::{
    SignedTransaction,
};

use novbit_bulletproofs::transaction_intent::{
    TransactionIntent,
    NETWORK,
    VERSION,
};

use novbit_bulletproofs::money::{
    reward, UNIT,
};

use novbit_bulletproofs::block_codec_r1c11a::{
    encode_block, decode_block,
};

use novbit_core_bridge::chain_storage_r1c11b::{
    load,
    save_new,
    SnapshotIdentity,
};

const NOW: u64 = 1_000_000;
const PAYMENT: u64 = 30 * UNIT;
const CHANGE: u64 = 19 * UNIT;
const FEE: u64 = UNIT;

fn base() -> ConsensusState {

    ConsensusState::experimental_reference(
        [93; 32],
        100_000,
    ).unwrap()
}

fn mine(block: &mut Block) {

    block.seal().unwrap();

    for nonce in 0..2_000_000u64 {

        block.nonce = nonce;
        block.hash = block.calculate_hash().unwrap();

        if valid_work(&block.hash, block.bits) {
            return;
        }
    }

    panic!("MINING LIMIT");
}

fn next_block(
    state: &ConsensusState,
    transactions: Vec<SignedTransaction>,
) -> Block {

    let mut block = Block::new(
        state.height() + 1,
        state.tip(),
        state.timestamp() + 600,
        state.next_bits(),
    );

    block.enable_anchors().unwrap();

    let fees: u64 = transactions.iter()
        .map(|tx| tx.intent.fee)
        .sum();

    block.transactions = transactions;

    let miner = generate_key();
    let blind = random_blinding();

    block.coinbase = Some(Coinbase {
        id: [0; 32],
        output: create_output(
            public_key(&miner),
            reward(block.height) + fees,
            &blind,
        ).unwrap(),
        range_proof: novbit_bulletproofs::crypto::prove_range(&[(reward(block.height) + fees, &blind)]).unwrap(),
        blinding: blind.to_bytes(),
    });

    mine(&mut block);

    block
}

fn write_chain(directory: &Path) {

    let mut state = base();
    let mut blocks = Vec::new();

    let owner = generate_key();
    let recipient = generate_key();

    let owner_public = public_key(&owner);
    let recipient_public = public_key(&recipient);

    let input_blind = random_blinding();
    let payment_blind = random_blinding();
    let change_blind = input_blind - payment_blind;

    let mut first = Block::new(
        state.height() + 1,
        state.tip(),
        state.timestamp() + 600,
        state.next_bits(),
    );

    first.enable_anchors().unwrap();

    first.coinbase = Some(Coinbase {
        id: [0; 32],
        output: create_output(
            owner_public,
            50 * UNIT,
            &input_blind,
        ).unwrap(),
        range_proof: novbit_bulletproofs::crypto::prove_range(&[(50 * UNIT, &input_blind)]).unwrap(),
        blinding: input_blind.to_bytes(),
    });

    mine(&mut first);

    let input_id =
        first.coinbase.as_ref().unwrap().id;

    state.apply_block(&first, NOW).unwrap();

    blocks.push(first);

    assert!(state.ledger().contains(&input_id));

    println!("CHECK_01_INITIAL_FUNDS_OK");

    let payment_output = create_output(
        recipient_public,
        PAYMENT,
        &payment_blind,
    ).unwrap();

    let change_output = create_output(
        owner_public,
        CHANGE,
        &change_blind,
    ).unwrap();

    assert!(verify_opening(
        &payment_output.commitment,
        PAYMENT,
        &payment_blind,
    ));

    assert!(verify_opening(
        &change_output.commitment,
        CHANGE,
        &change_blind,
    ));

    assert_eq!(
        PAYMENT + CHANGE + FEE,
        50 * UNIT,
    );

    let intent = TransactionIntent {
        network: NETWORK.to_vec(),
        version: VERSION,
        inputs: vec![input_id],
        outputs: vec![
            payment_output.clone(),
            change_output.clone(),
        ],
        range_proof: novbit_bulletproofs::crypto::prove_range(&[(PAYMENT, &payment_blind), (CHANGE, &change_blind)]).unwrap(),
        fee: FEE,
    };

    let mut tx =
        SignedTransaction::new(intent).unwrap();

    tx.sign(&[&owner]).unwrap();

    let payment_id = tx.output_ids[0];
    let change_id = tx.output_ids[1];

    println!("CHECK_02_SIGNED_TRANSFER_OK");

    // Spending immediately must fail.

    let early = next_block(
        &state,
        vec![tx.clone()],
    );

    let before = state.clone();

    let early_error =
        state.apply_block(&early, NOW)
            .expect_err("immature spend accepted");

    assert_eq!(state, before);

    println!("EARLY_REJECTION : {}", early_error);
    println!("CHECK_03_IMMATURE_SPEND_REJECTED");

    // First reward: height 94.
    // Spend at height 194, exactly 100 blocks later.

    while state.height() < 193 {

        let block = next_block(
            &state,
            Vec::new(),
        );

        state.apply_block(
            &block, NOW,
        ).unwrap();

        blocks.push(block);
    }

    assert_eq!(blocks.len(), 100);
    assert_eq!(state.height(), 193);

    // Wrong owner signature must fail.

    let mut unauthorized = tx.clone();

    unauthorized.sign(
        &[&recipient]
    ).unwrap();

    let wrong = next_block(
        &state,
        vec![unauthorized],
    );

    let before = state.clone();

    assert!(
        state.apply_block(
            &wrong, NOW,
        ).is_err()
    );

    assert_eq!(state, before);

    println!("CHECK_04_WRONG_SIGNATURE_REJECTED");

    // The genuine mature transaction.

    let payment_block = next_block(
        &state,
        vec![tx.clone()],
    );

    assert_eq!(payment_block.height, 194);

    state.apply_block(
        &payment_block, NOW,
    ).unwrap();

    assert!(!state.ledger().contains(&input_id));

    assert!(state.ledger().was_created(&input_id));

    assert_eq!(
        &state.ledger().get(
            &payment_id
        ).unwrap().output,
        &payment_output,
    );

    assert_eq!(
        &state.ledger().get(
            &change_id
        ).unwrap().output,
        &change_output,
    );

    println!("CHECK_05_MATURE_TRANSFER_ACCEPTED");

    assert_eq!(
        state.issued(),
        9700 * UNIT,
    );

    payment_block.verify_coinbase(
        reward(payment_block.height) + FEE,
    ).unwrap();

    println!("CHECK_06_FEES_AND_SUPPLY_OK");

    let encoded = encode_block(
        &payment_block
    ).unwrap();

    let decoded = decode_block(
        &encoded
    ).unwrap();

    assert_eq!(
        encode_block(&decoded).unwrap(),
        encoded,
    );

    assert_eq!(
        decoded.transactions.len(),
        1,
    );

    assert_eq!(
        decoded.transactions[0].intent,
        tx.intent,
    );

    assert_eq!(
        decoded.transactions[0].output_ids,
        tx.output_ids,
    );

    assert_eq!(
        decoded.transactions[0].signatures[0].to_bytes(),
        tx.signatures[0].to_bytes(),
    );

    println!("CHECK_07_TRANSACTION_CODEC_OK");

    blocks.push(payment_block);

    // PP2-R1: experimental keys only.
    let (sender_public, sender_secret) =
        generate_keys().unwrap();

    let (receiver_public, receiver_secret) =
        generate_recipient().unwrap();

    let (wrong_public, wrong_secret) =
        generate_recipient().unwrap();

    let (wrong_sender, _) =
        generate_keys().unwrap();

    let receipt = PaymentReceipt {
        chain_id: base().tip(),
        block_hash: blocks.last().unwrap().hash,
        height: 194,
        output_id: payment_id,
        recipient: recipient_public,
        amount: PAYMENT,
    };

    let opening = payment_blind.to_bytes();

    let context = ProtocolContext {
        network: base().tip(),
        transaction: payment_id,
        message_id: [72u8; 32],
        recipient: recipient_fingerprint(
            &base().tip(),
            &receiver_public,
        ),
    };

    let envelope = encrypt_receipt(
        &sender_public,
        &sender_secret,
        &receiver_public,
        &context,
        &receipt,
        &opening,
    ).unwrap();

    assert!(!envelope.is_empty());

    println!("PP2_CHECK_01_ENCRYPTED_RECEIPT");

    let second_envelope = encrypt_receipt(
        &sender_public,
        &sender_secret,
        &receiver_public,
        &context,
        &receipt,
        &opening,
    ).unwrap();

    assert_ne!(envelope, second_envelope);

    println!("PP2_CHECK_02_RANDOMIZED_ENCRYPTION");

    let mut receiver =
        VerifiedReceiptReceiver::new(8).unwrap();

    // All rejected messages must preserve replay state.

    let mut tampered = envelope.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;

    assert!(receiver.accept(
        &receiver_secret,
        &receiver_public,
        &sender_public,
        &context,
        &tampered,
        &base(),
        &blocks,
        NOW,
        state.tip(),
        recipient_public,
        PAYMENT,
        1,
    ).is_err());

    assert_eq!(receiver.len(), 0);

    println!("PP2_CHECK_03_TAMPERING_REJECTED");

    assert!(receiver.accept(
        &wrong_secret,
        &wrong_public,
        &sender_public,
        &context,
        &envelope,
        &base(),
        &blocks,
        NOW,
        state.tip(),
        recipient_public,
        PAYMENT,
        1,
    ).is_err());

    assert_eq!(receiver.len(), 0);

    println!("PP2_CHECK_04_WRONG_RECIPIENT");

    assert!(receiver.accept(
        &wrong_secret,
        &receiver_public,
        &sender_public,
        &context,
        &envelope,
        &base(),
        &blocks,
        NOW,
        state.tip(),
        recipient_public,
        PAYMENT,
        1,
    ).is_err());

    assert_eq!(receiver.len(), 0);

    println!("PP2_CHECK_05_WRONG_SECRET");

    assert!(receiver.accept(
        &receiver_secret,
        &receiver_public,
        &wrong_sender,
        &context,
        &envelope,
        &base(),
        &blocks,
        NOW,
        state.tip(),
        recipient_public,
        PAYMENT,
        1,
    ).is_err());

    assert_eq!(receiver.len(), 0);

    println!("PP2_CHECK_06_WRONG_SENDER");

    let wrong_context = ProtocolContext {
        network: context.network,
        transaction: context.transaction,
        message_id: [73u8; 32],
        recipient: context.recipient,
    };

    assert!(receiver.accept(
        &receiver_secret,
        &receiver_public,
        &sender_public,
        &wrong_context,
        &envelope,
        &base(),
        &blocks,
        NOW,
        state.tip(),
        recipient_public,
        PAYMENT,
        1,
    ).is_err());

    assert_eq!(receiver.len(), 0);

    println!("PP2_CHECK_07_WRONG_MESSAGE_ID");

    assert!(receiver.accept(
        &receiver_secret,
        &receiver_public,
        &sender_public,
        &context,
        &envelope,
        &base(),
        &blocks,
        NOW,
        state.tip(),
        recipient_public,
        PAYMENT + 1,
        1,
    ).is_err());

    assert_eq!(receiver.len(), 0);

    println!("PP2_CHECK_08_WRONG_AMOUNT");

    assert!(receiver.accept(
        &receiver_secret,
        &receiver_public,
        &sender_public,
        &context,
        &envelope,
        &base(),
        &blocks,
        NOW,
        state.tip(),
        recipient_public,
        PAYMENT,
        2,
    ).is_err());

    assert_eq!(receiver.len(), 0);

    println!("PP2_CHECK_09_INSUFFICIENT_CONFIRMATIONS");

    let forged_envelope = encrypt_receipt(
        &sender_public,
        &sender_secret,
        &receiver_public,
        &context,
        &receipt,
        &[0u8; 32],
    ).unwrap();

    assert!(matches!(
        receiver.accept(
            &receiver_secret,
            &receiver_public,
            &sender_public,
            &context,
            &forged_envelope,
            &base(),
            &blocks,
            NOW,
            state.tip(),
            recipient_public,
            PAYMENT,
            1,
        ),
        Err(TransportError::InvalidPayment)
    ));

    assert_eq!(receiver.len(), 0);

    println!("PP2_CHECK_10_SIGNED_INVALID_OPENING");

    assert!(receiver.accept(
        &receiver_secret,
        &receiver_public,
        &sender_public,
        &context,
        &envelope,
        &base(),
        &blocks,
        NOW,
        [99u8; 32],
        recipient_public,
        PAYMENT,
        1,
    ).is_err());

    assert_eq!(receiver.len(), 0);

    println!("PP2_CHECK_11_WRONG_CHAIN_TIP");

    // Persist only the encrypted receipt.

    fs::write(
        directory.join("payment_receipt_pp2.enc"),
        &envelope,
    ).unwrap();

    let restored_envelope = fs::read(
        directory.join("payment_receipt_pp2.enc"),
    ).unwrap();

    assert_eq!(restored_envelope, envelope);

    println!("PP2_CHECK_12_ENCRYPTED_DISK_ROUNDTRIP");

    let verified = receiver.accept(
        &receiver_secret,
        &receiver_public,
        &sender_public,
        &context,
        &restored_envelope,
        &base(),
        &blocks,
        NOW,
        state.tip(),
        recipient_public,
        PAYMENT,
        1,
    ).unwrap();

    assert_eq!(verified.receipt.amount, PAYMENT);
    assert_eq!(verified.receipt.output_id, payment_id);
    assert_eq!(verified.confirmations, 1);
    assert!(verified.currently_unspent);
    assert_eq!(receiver.len(), 1);

    println!("PP2_CHECK_13_VALID_PAYMENT");

    {
        use novbit_core_bridge::immune_consensus_r1::{
            ImmuneConsensus, ImmuneError,
        };

        use novbit_core_bridge::shield51_r1::{
            RiskLevel, SettlementDecision,
        };

        use std::time::Instant;

        let started = Instant::now();

        assert!(ImmuneConsensus::new(base(),0).is_err());
        assert!(ImmuneConsensus::new(base(),1025).is_err());

        let mut immune =
            ImmuneConsensus::new(base(),1024).unwrap();

        println!("IMS_CHECK_01_CAPACITY");

        assert_eq!(
            immune.consider_branch(&[],NOW),
            Err(ImmuneError::InvalidBranch)
        );

        println!("IMS_CHECK_02_EMPTY_BRANCH_REFUSED");

        let normal = immune.consider_branch(
            &blocks,NOW
        ).unwrap();

        assert_eq!(normal.risk,RiskLevel::Normal);
        assert_eq!(normal.last_reorg_depth,0);
        assert_eq!(immune.state().tip(),state.tip());
        assert_eq!(immune.tracked_blocks(),blocks.len());

        println!("IMS_CHECK_03_VERIFIED_CONSENSUS");

        assert_eq!(
            immune.evaluate_payment(
                NOW,
                &receipt,
                receipt.recipient,
                receipt.amount,
                &opening,
            ),
            SettlementDecision::InsufficientConfirmations
        );

        println!("IMS_CHECK_04_ADAPTIVE_PAYMENT_GATE");

        assert_eq!(
            immune.evaluate_payment(
                NOW,
                &receipt,
                receipt.recipient,
                receipt.amount,
                &[0u8;32],
            ),
            SettlementDecision::PaymentUnverified
        );

        println!("IMS_CHECK_05_INVALID_PROOF_REFUSED");

        let original = immune.defense();

        assert_eq!(
            immune.consider_branch(&blocks,NOW),
            Err(ImmuneError::InsufficientWork)
        );

        assert_eq!(immune.defense(),original);

        println!("IMS_CHECK_06_EQUAL_WORK_REFUSED");

        assert_eq!(
            immune.consider_branch(
                &blocks[..blocks.len()-1],NOW
            ),
            Err(ImmuneError::InsufficientWork)
        );

        assert_eq!(immune.defense(),original);

        println!("IMS_CHECK_07_LOWER_WORK_REFUSED");

        let mut invalid = blocks.clone();
        invalid.last_mut().unwrap().hash = [0;32];

        assert_eq!(
            immune.consider_branch(&invalid,NOW),
            Err(ImmuneError::InvalidBranch)
        );

        assert_eq!(immune.defense(),original);
        assert_eq!(immune.state().tip(),state.tip());

        println!("IMS_CHECK_08_INVALID_BLOCK_ATOMIC");

        // Synthetic fork: replace the last six blocks.
        assert!(blocks.len() > 6);

        let prefix_len = blocks.len()-6;
        let mut alternative = blocks[..prefix_len].to_vec();
        let mut alternative_state = base();

        for block in &alternative {
            alternative_state.apply_block(block,NOW).unwrap();
        }

        for _ in 0..8 {
            let block = next_block(
                &alternative_state,Vec::new()
            );

            alternative_state.apply_block(
                &block,NOW
            ).unwrap();

            alternative.push(block);
        }

        assert!(
            alternative_state.work() > immune.state().work()
        );

        assert_ne!(
            alternative[prefix_len].hash,
            blocks[prefix_len].hash
        );

        println!("IMS_CHECK_09_SYNTHETIC_FORK");

        {
            use ed25519_dalek::SigningKey;

            use novbit_core_bridge::novbit_npt_03::{
                encode_evidence,
                decode_evidence,
                create_packet,
                sign_payload,
                EvidenceReceiver,
                EvidenceError,
                MAX_PACKET,
            };

            use novbit_core_bridge::novbit_npt_02::{
                TransportError,
                FRAME_SIZE,
                MAX_PAYLOAD,
            };

            use novbit_core_bridge::novbit_npt_01::{
                ThreatError,
            };

            use novbit_core_bridge::shield51_r1::{
                RiskLevel,
            };

            let trusted = base();

            let network = [31u8;32];

            // Laboratory keys only.

            let key_a = SigningKey::from_bytes(&[17;32]);
            let key_b = SigningKey::from_bytes(&[18;32]);

            let original_state = state.clone();

            let payload = encode_evidence(
                &alternative
            ).unwrap();

            let decoded = decode_evidence(
                &payload
            ).unwrap();

            assert_eq!(
                decoded.len(),alternative.len()
            );

            assert_eq!(
                encode_evidence(&decoded).unwrap(),
                payload
            );

            println!("NPT3_CHECK_01_CANONICAL_BLOCKS");

            let packet = create_packet(
                &key_a,
                network,
                trusted.tip(),
                state.tip(),
                &alternative,
                NOW,
                NOW+60,
            ).unwrap();

            assert_eq!(
                packet.len(),
                FRAME_SIZE+payload.len()
            );

            println!("NPT3_CHECK_02_SIGNED_PACKET");

            let mut receiver = EvidenceReceiver::new(
                network,8
            ).unwrap();

            let proof = receiver.receive(
                &packet,
                &trusted,
                &state,
                &blocks,
                NOW,
            ).unwrap();

            assert_eq!(proof.depth(),6);
            assert_eq!(proof.risk(),RiskLevel::Critical);

            assert_eq!(
                proof.competing_tip(),
                alternative_state.tip()
            );

            println!("NPT3_CHECK_03_VERIFIED_THREAT");

            assert_eq!(receiver.cached(),1);

            assert_eq!(
                receiver.receive(
                    &packet,&trusted,&state,&blocks,NOW
                ),
                Err(EvidenceError::Replay)
            );

            println!("NPT3_CHECK_04_EXACT_REPLAY");

            let resigned = create_packet(
                &key_b,
                network,
                trusted.tip(),
                state.tip(),
                &alternative,
                NOW+1,
                NOW+61,
            ).unwrap();

            assert_eq!(
                receiver.receive(
                    &resigned,&trusted,&state,&blocks,NOW+1
                ),
                Err(EvidenceError::Replay)
            );

            println!("NPT3_CHECK_05_RESIGNED_REPLAY");

            let mut tampered = packet.clone();

            let last = tampered.len()-1;
            tampered[last] ^= 1;

            assert_eq!(
                receiver.receive(
                    &tampered,&trusted,&state,&blocks,NOW+1
                ),
                Err(EvidenceError::Transport(
                    TransportError::Payload
                ))
            );

            println!("NPT3_CHECK_06_TAMPERED_PAYLOAD");

            let mut bad_signature = packet.clone();
            bad_signature[189] ^= 1;

            assert_eq!(
                receiver.receive(
                    &bad_signature,
                    &trusted,&state,&blocks,NOW+1
                ),
                Err(EvidenceError::Transport(
                    TransportError::Signature
                ))
            );

            println!("NPT3_CHECK_07_BAD_SIGNATURE");

            let foreign = create_packet(
                &key_a,
                [32u8;32],
                trusted.tip(),
                state.tip(),
                &alternative,
                NOW,
                NOW+60,
            ).unwrap();

            assert_eq!(
                receiver.receive(
                    &foreign,&trusted,&state,&blocks,NOW+1
                ),
                Err(EvidenceError::Transport(
                    TransportError::Context
                ))
            );

            println!("NPT3_CHECK_08_FOREIGN_NETWORK");

            let malformed = sign_payload(
                &key_a,
                network,
                trusted.tip(),
                state.tip(),
                b"invalid evidence",
                NOW,
                NOW+60,
            ).unwrap();

            assert_eq!(
                receiver.receive(
                    &malformed,&trusted,&state,&blocks,NOW+1
                ),
                Err(EvidenceError::Format)
            );

            assert_eq!(receiver.cached(),1);

            println!("NPT3_CHECK_09_SIGNED_MALFORMED_PROOF");

            let equal_work = create_packet(
                &key_a,
                network,
                trusted.tip(),
                state.tip(),
                &blocks,
                NOW,
                NOW+60,
            ).unwrap();

            assert_eq!(
                receiver.receive(
                    &equal_work,&trusted,&state,&blocks,NOW+1
                ),
                Err(EvidenceError::Threat(
                    ThreatError::InsufficientWork
                ))
            );

            assert_eq!(receiver.cached(),1);

            println!("NPT3_CHECK_10_SIGNED_FALSE_THREAT");

            let mut extension = blocks.clone();

            extension.push(
                next_block(&state,Vec::new())
            );

            let normal = create_packet(
                &key_a,
                network,
                trusted.tip(),
                state.tip(),
                &extension,
                NOW,
                NOW+60,
            ).unwrap();

            assert_eq!(
                receiver.receive(
                    &normal,&trusted,&state,&blocks,NOW+1
                ),
                Err(EvidenceError::Threat(
                    ThreatError::NoReorganization
                ))
            );

            println!("NPT3_CHECK_11_NORMAL_EXTENSION");

            let oversized = vec![0u8;MAX_PACKET+1];

            assert_eq!(
                receiver.receive(
                    &oversized,&trusted,&state,&blocks,NOW+1
                ),
                Err(EvidenceError::Capacity)
            );

            assert!(payload.len() <= MAX_PAYLOAD);

            println!("NPT3_CHECK_12_PACKET_LIMIT");

            let mut excessive = payload.clone();

            excessive[9..13].copy_from_slice(
                &1025u32.to_le_bytes()
            );

            assert!(matches!(
                decode_evidence(&excessive),
                Err(EvidenceError::Capacity)
            ));

            println!("NPT3_CHECK_13_BLOCK_COUNT_LIMIT");

            let mut truncated = payload.clone();
            truncated.pop();

            assert!(
                decode_evidence(&truncated).is_err()
            );

            let mut trailing = payload.clone();
            trailing.push(0);

            assert!(matches!(
                decode_evidence(&trailing),
                Err(EvidenceError::Format)
            ));

            println!("NPT3_CHECK_14_STRICT_DECODING");

            assert_eq!(
                receiver.receive(
                    &packet,&trusted,&state,&blocks,NOW+60
                ),
                Err(EvidenceError::Transport(
                    TransportError::Expired
                ))
            );

            println!("NPT3_CHECK_15_EXPIRED_PACKET");

            let mut clean = EvidenceReceiver::new(
                network,1
            ).unwrap();

            assert!(
                clean.receive(
                    &malformed,&trusted,&state,&blocks,NOW
                ).is_err()
            );

            assert!(
                clean.receive(
                    &equal_work,&trusted,&state,&blocks,NOW
                ).is_err()
            );

            assert_eq!(clean.cached(),0);

            assert!(
                clean.receive(
                    &packet,&trusted,&state,&blocks,NOW
                ).is_ok()
            );

            assert_eq!(clean.cached(),1);

            println!("NPT3_CHECK_16_CACHE_NOT_POISONED");

            assert_eq!(state,original_state);

            println!("NPT3_CHECK_17_LOCAL_STATE_PRESERVED");

            println!(
                "NPT3_PAYLOAD_BYTES={}",
                payload.len()
            );

            println!(
                "NPT3_PACKET_BYTES={}",
                packet.len()
            );

            println!(
                "NPT3_BLOCKS={}",
                alternative.len()
            );

            println!("NOVBIT_NPT_03_FUNCTIONAL_OK");
        }

        let critical = immune.consider_branch(
            &alternative,NOW
        ).unwrap();

        assert_eq!(critical.last_reorg_depth,6);
        assert_eq!(critical.risk,RiskLevel::Critical);
        assert!(critical.suspended);
        assert_eq!(
            immune.state(),
            &alternative_state
        );

        println!("IMS_CHECK_10_AUTOMATIC_CRITICAL_DEFENSE");

        assert_eq!(
            immune.evaluate_payment(
                NOW,
                &receipt,
                receipt.recipient,
                receipt.amount,
                &opening,
            ),
            SettlementDecision::Suspended
        );

        println!("IMS_CHECK_11_SETTLEMENT_SUSPENDED");

        let next = next_block(
            &alternative_state,Vec::new()
        );

        alternative_state.apply_block(&next,NOW).unwrap();
        alternative.push(next);

        let after = immune.consider_branch(
            &alternative,NOW
        ).unwrap();

        assert!(after.suspended);
        assert_eq!(after.risk,RiskLevel::Critical);
        assert_eq!(after.maximum_reorg_depth,6);
        assert_eq!(after.last_reorg_depth,0);

        println!("IMS_CHECK_12_ALERT_PRESERVED");

        println!(
            "SENTINEL_SCENARIO_ELAPSED_US={}",
            started.elapsed().as_micros()
        );

        println!("IMMUNE_SENTINEL_R1_FUNCTIONAL_OK");
    }


    {
        use novbit_core_bridge::
            payment_consensus_pp4_r2::{
                PaymentConsensus,
                BranchDecision,
            };

        use novbit_core_bridge::
            payment_reorg_pp4::ChainPaymentStatus;

        use novbit_quantum_privacy_experiment::
            secure_payment_record_pp2_r3a::
                RegistryKey;

        use novbit_quantum_privacy_experiment::
            secure_payment_registry_pp2_r3b::
                SecurePaymentRegistry;

        let mut coordinator = PaymentConsensus::new(
            base(),
            1024,
            &receipt,
            1,
        ).unwrap();

        assert!(coordinator.settlement_suspended());

        let result = coordinator.consider_branch(
            &blocks,
            NOW,
            &receipt,
            &opening,
        ).unwrap();

        assert_eq!(
            result,
            BranchDecision::PaymentRevalidated
        );

        assert_eq!(
            coordinator.snapshot().status,
            ChainPaymentStatus::Confirmed
        );

        assert!(!coordinator.settlement_suspended());

        println!("PP4R2_CHECK_01_ACTIVE_PAYMENT");

        let original_tip = coordinator.state().tip();
        let original_work = coordinator.state().work();

        let mut registry = SecurePaymentRegistry::create(
            &directory.join("secure_consensus.bin"),
            RegistryKey::generate().unwrap(),
            receipt.chain_id,
            [80u8; 32],
        ).unwrap();

        let anchor = coordinator.record_confirmed(
            &mut registry
        ).unwrap();

        assert_eq!(registry.len().unwrap(), 1);
        assert!(coordinator.snapshot().recorded);

        println!("PP4R2_CHECK_02_PAYMENT_RECORDED");

        let previous = coordinator.snapshot();

        // Equal-work candidate must not replace
        // the currently accepted chain.

        assert!(coordinator.consider_branch(
            &blocks,
            NOW,
            &receipt,
            &opening,
        ).is_err());

        assert_eq!(
            coordinator.snapshot(),
            previous
        );

        assert_eq!(
            coordinator.state().tip(),
            original_tip
        );

        println!("PP4R2_CHECK_03_EQUAL_WORK_REFUSED");

        let prefix = &blocks[..blocks.len() - 1];

        assert!(coordinator.consider_branch(
            prefix,
            NOW,
            &receipt,
            &opening,
        ).is_err());

        assert_eq!(
            coordinator.snapshot(),
            previous
        );

        println!("PP4R2_CHECK_04_LOWER_WORK_REFUSED");

        // Construct a valid competing laboratory
        // branch from the common ancestor.

        let mut alternative = prefix.to_vec();
        let mut alternative_state = base();

        for block in &alternative {
            alternative_state.apply_block(
                block, NOW
            ).unwrap();
        }

        // Use the existing laboratory block builder.
        // No real blockchain or wallet is accessed.

        for _ in 0..3 {
            let block = next_block(
                &alternative_state,
                Vec::new(),
            );

            alternative_state.apply_block(
                &block, NOW
            ).unwrap();

            alternative.push(block);
        }

        assert!(
            alternative_state.work() > original_work
        );

        assert_ne!(
            alternative_state.tip(),
            original_tip
        );

        println!("PP4R2_CHECK_05_COMPETING_BRANCH_VALID");

        // Corrupt a copy and ensure the consensus
        // refuses it without changing payment state.

        let mut invalid = alternative.clone();

        invalid.last_mut().unwrap().hash = [0u8; 32];

        assert!(coordinator.consider_branch(
            &invalid,
            NOW,
            &receipt,
            &opening,
        ).is_err());

        assert_eq!(
            coordinator.snapshot(),
            previous
        );

        assert_eq!(
            coordinator.state().tip(),
            original_tip
        );

        println!("PP4R2_CHECK_06_INVALID_BRANCH_REFUSED");

        let result = coordinator.consider_branch(
            &alternative,
            NOW,
            &receipt,
            &opening,
        ).unwrap();

        assert_eq!(
            coordinator.state().tip(),
            alternative_state.tip()
        );

        assert_eq!(
            result,
            BranchDecision::PaymentReviewRequired
        );

        println!("PP4R2_CHECK_07_SUPERIOR_WORK_SELECTED");

        assert!(
            coordinator.settlement_suspended()
        );

        assert_eq!(
            coordinator.snapshot().status,
            ChainPaymentStatus::ReviewRequired
        );

        assert_eq!(
            coordinator.snapshot().confirmations,
            0
        );

        println!("PP4R2_CHECK_08_SETTLEMENT_SUSPENDED");

        assert!(coordinator.snapshot().recorded);

        assert_eq!(
            registry.len().unwrap(),
            1
        );

        assert_eq!(
            registry.anchor().unwrap(),
            anchor
        );

        println!("PP4R2_CHECK_09_REGISTRY_PRESERVED");

        assert!(coordinator.record_confirmed(
            &mut registry
        ).is_err());

        assert_eq!(
            registry.anchor().unwrap(),
            anchor
        );

        println!("PP4R2_CHECK_10_UNSAFE_RECORD_REFUSED");

        assert!(coordinator.consider_branch(
            &blocks,
            NOW,
            &receipt,
            &opening,
        ).is_err());

        assert!(coordinator.settlement_suspended());

        println!("PP4R2_CHECK_11_OLD_BRANCH_REFUSED");

        assert_eq!(
            coordinator.state(),
            &alternative_state
        );

        println!("PP4R2_CHECK_12_CONSENSUS_STATE_IDENTICAL");
        println!("PP4R2_FUNCTIONAL_OK");
    }


    {
        use novbit_core_bridge::payment_reorg_pp4::{
            ReorgPaymentTracker,
            ChainPaymentStatus,
        };

        let mut tracker = ReorgPaymentTracker::new(
            receipt.chain_id,
            receipt.output_id,
            receipt.recipient,
            receipt.amount,
            1,
        ).unwrap();

        tracker.revalidate(
            &base(),
            &blocks,
            NOW,
            state.tip(),
            &receipt,
            &opening,
        ).unwrap();

        assert_eq!(
            tracker.snapshot().status,
            ChainPaymentStatus::Confirmed
        );

        println!("PP4_CHECK_01_VALID_PAYMENT");

        // Reconstruct the verified common prefix.
        // The last block contains the payment.

        let prefix = &blocks[..blocks.len() - 1];

        let mut prefix_state = base();

        for block in prefix {
            prefix_state.apply_block(
                block, NOW
            ).unwrap();
        }

        // Revalidation against a chain prefix
        // where the payment is absent.

        assert!(tracker.revalidate(
            &base(),
            prefix,
            NOW,
            prefix_state.tip(),
            &receipt,
            &opening,
        ).is_err());

        assert_eq!(
            tracker.snapshot().status,
            ChainPaymentStatus::ReviewRequired
        );

        assert_eq!(
            tracker.snapshot().confirmations,
            0
        );

        println!("PP4_CHECK_02_ABSENT_PAYMENT_SUSPENDED");

        // Restore the verified chain containing
        // the original payment.

        tracker.revalidate(
            &base(),
            &blocks,
            NOW,
            state.tip(),
            &receipt,
            &opening,
        ).unwrap();

        assert_eq!(
            tracker.snapshot().status,
            ChainPaymentStatus::Confirmed
        );

        println!("PP4_CHECK_03_PAYMENT_REVALIDATED");

        // An incorrect opening must invalidate
        // confidence rather than preserve a stale
        // confirmed state.

        assert!(tracker.revalidate(
            &base(),
            &blocks,
            NOW,
            state.tip(),
            &receipt,
            &[0u8; 32],
        ).is_err());

        assert_eq!(
            tracker.snapshot().status,
            ChainPaymentStatus::ReviewRequired
        );

        println!("PP4_CHECK_04_INVALID_PROOF_SUSPENDED");

        tracker.revalidate(
            &base(),
            &blocks,
            NOW,
            state.tip(),
            &receipt,
            &opening,
        ).unwrap();

        use novbit_quantum_privacy_experiment::
            secure_payment_record_pp2_r3a::RegistryKey;

        use novbit_quantum_privacy_experiment::
            secure_payment_registry_pp2_r3b::
                SecurePaymentRegistry;

        let mut registry = SecurePaymentRegistry::create(
            &directory.join("secure_reorg.bin"),
            RegistryKey::generate().unwrap(),
            receipt.chain_id,
            [79u8; 32],
        ).unwrap();

        let anchor = tracker.record_confirmed(
            &mut registry
        ).unwrap();

        assert_eq!(registry.len().unwrap(), 1);
        assert!(tracker.snapshot().recorded);

        println!("PP4_CHECK_05_SECURE_RECORD");

        assert!(tracker.revalidate(
            &base(),
            prefix,
            NOW,
            prefix_state.tip(),
            &receipt,
            &opening,
        ).is_err());

        assert!(tracker.snapshot().recorded);

        assert_eq!(
            tracker.snapshot().status,
            ChainPaymentStatus::ReviewRequired
        );

        assert_eq!(registry.len().unwrap(), 1);

        println!("PP4_CHECK_06_RECORD_PRESERVED");

        tracker.revalidate(
            &base(),
            &blocks,
            NOW,
            state.tip(),
            &receipt,
            &opening,
        ).unwrap();

        assert!(tracker.snapshot().recorded);

        assert!(tracker.record_confirmed(
            &mut registry
        ).is_err());

        assert_eq!(registry.len().unwrap(), 1);
        assert_eq!(registry.anchor().unwrap(), anchor);

        println!("PP4_CHECK_07_DOUBLE_RECORD_REFUSED");
        println!("PP4_FUNCTIONAL_OK");
    }


    {
        use novbit_core_bridge::
            private_notification_pp3_r2::{
                PrivatePaymentReceiver,
                PrivateNotificationError,
            };

        use novbit_core_bridge::
            payment_notification_pp3::{
                PaymentTracker,
                PaymentStatus,
                Audience,
            };

        use novbit_quantum_privacy_experiment::
            secure_payment_record_pp2_r3a::
                RegistryKey;

        use novbit_quantum_privacy_experiment::
            secure_payment_registry_pp2_r3b::
                SecurePaymentRegistry;

        let mut sender_tracker = PaymentTracker::new(
            receipt.chain_id,
            receipt.output_id,
            receipt.recipient,
            receipt.amount,
            1,
        ).unwrap();

        let mut private_receiver =
            PrivatePaymentReceiver::new(
                receipt.chain_id,
                receipt.output_id,
                receipt.recipient,
                receipt.amount,
                1,
                16,
            ).unwrap();

        assert_eq!(
            sender_tracker.status(),
            PaymentStatus::Detected
        );

        assert_eq!(
            private_receiver.status(),
            PaymentStatus::Detected
        );

        println!("PP3_R3_CHECK_01_INITIAL_STATES");

        // Refuse altered encrypted receipts.

        assert!(private_receiver.receive(
            &receiver_secret,
            &receiver_public,
            &sender_public,
            &context,
            &tampered,
            &base(),
            &blocks,
            NOW,
            state.tip(),
        ).is_err());

        assert_eq!(
            private_receiver.status(),
            PaymentStatus::Detected
        );

        println!("PP3_R3_CHECK_02_TAMPERING_REFUSED");

        // Refuse an unauthorized transport key.

        assert!(private_receiver.receive(
            &wrong_secret,
            &wrong_public,
            &sender_public,
            &context,
            &envelope,
            &base(),
            &blocks,
            NOW,
            state.tip(),
        ).is_err());

        println!("PP3_R3_CHECK_03_WRONG_RECIPIENT_REFUSED");

        // Refuse an unexpected sender.

        assert!(private_receiver.receive(
            &receiver_secret,
            &receiver_public,
            &wrong_sender,
            &context,
            &envelope,
            &base(),
            &blocks,
            NOW,
            state.tip(),
        ).is_err());

        println!("PP3_R3_CHECK_04_WRONG_SENDER_REFUSED");

        // Refuse a signed receipt with an invalid opening.

        assert!(private_receiver.receive(
            &receiver_secret,
            &receiver_public,
            &sender_public,
            &context,
            &forged_envelope,
            &base(),
            &blocks,
            NOW,
            state.tip(),
        ).is_err());

        assert_eq!(
            private_receiver.status(),
            PaymentStatus::Detected
        );

        println!("PP3_R3_CHECK_05_FALSE_PROOF_REFUSED");

        // Sender independently verifies the payment.

        sender_tracker.verify_on_chain(
            &base(),
            &blocks,
            NOW,
            state.tip(),
            &receipt,
            &opening,
        ).unwrap();

        let sent = sender_tracker.notification(
            Audience::Sender
        );

        assert_eq!(sent.status, PaymentStatus::Confirmed);
        assert_eq!(sent.audience, Audience::Sender);
        assert_eq!(sent.amount, PAYMENT);
        assert_eq!(sent.confirmations, 1);

        println!("PP3_R3_CHECK_06_SENDER_CONFIRMED");

        // Recipient decrypts and verifies the actual receipt.

        let received = private_receiver.receive(
            &receiver_secret,
            &receiver_public,
            &sender_public,
            &context,
            &restored_envelope,
            &base(),
            &blocks,
            NOW,
            state.tip(),
        ).unwrap();

        assert_eq!(
            received.status,
            PaymentStatus::Confirmed
        );

        assert_eq!(
            received.audience,
            Audience::Recipient
        );

        assert_eq!(received.amount, PAYMENT);
        assert_eq!(received.confirmations, 1);

        println!("PP3_R3_CHECK_07_RECIPIENT_CONFIRMED");

        assert_eq!(sent.output_id, received.output_id);
        assert_eq!(sent.amount, received.amount);
        assert_eq!(
            sent.confirmations,
            received.confirmations
        );

        println!("PP3_R3_CHECK_08_NOTIFICATIONS_MATCH");

        let revision = received.revision;

        // Refuse replay of the exact encrypted message.

        assert!(matches!(
            private_receiver.receive(
                &receiver_secret,
                &receiver_public,
                &sender_public,
                &context,
                &envelope,
                &base(),
                &blocks,
                NOW,
                state.tip(),
            ),
            Err(PrivateNotificationError::Transport(
                TransportError::Replay
            ))
        ));

        assert_eq!(
            private_receiver.recipient_notification().revision,
            revision
        );

        println!("PP3_R3_CHECK_09_REPLAY_REFUSED");

        // Refuse replay after randomized encryption.

        assert!(matches!(
            private_receiver.receive(
                &receiver_secret,
                &receiver_public,
                &sender_public,
                &context,
                &second_envelope,
                &base(),
                &blocks,
                NOW,
                state.tip(),
            ),
            Err(PrivateNotificationError::Transport(
                TransportError::Replay
            ))
        ));

        println!("PP3_R3_CHECK_10_REENCRYPTED_REPLAY_REFUSED");

        // Experimental encrypted registry.
        // The temporary key is not exported or persisted.

        let key = RegistryKey::generate().unwrap();

        let registry_path =
            directory.join("secure_notifications.bin");

        let mut registry = SecurePaymentRegistry::create(
            &registry_path,
            key,
            receipt.chain_id,
            [78u8; 32],
        ).unwrap();

        assert_eq!(registry.len().unwrap(), 0);

        let anchor = private_receiver.record(
            &mut registry
        ).unwrap();

        assert_eq!(anchor.generation, 2);
        assert_eq!(registry.len().unwrap(), 1);

        assert!(
            registry.contains(
                &receipt.output_id
            ).unwrap()
        );

        assert_eq!(
            private_receiver.status(),
            PaymentStatus::Recorded
        );

        println!("PP3_R3_CHECK_11_ENCRYPTED_RECORD");

        assert!(private_receiver.record(
            &mut registry
        ).is_err());

        assert_eq!(registry.len().unwrap(), 1);
        assert_eq!(registry.anchor().unwrap(), anchor);

        println!("PP3_R3_CHECK_12_DUPLICATE_RECORD_REFUSED");

        drop(registry);

        let stored = fs::read(&registry_path).unwrap();

        assert_eq!(stored.len(), 275);

        assert!(!stored.windows(32).any(
            |window| window == &receipt.output_id[..]
        ));

        assert!(!stored.windows(32).any(
            |window| window == &receipt.recipient[..]
        ));

        println!("PP3_R3_CHECK_13_ENCRYPTED_IDENTITIES");

        // A different message ID must not create
        // another registry entry for the same payment.
        // This is handled by the existing registry API.

        assert!(!directory.join(
            "payment_registry.bin"
        ).exists());

        println!("PP3_R3_CHECK_14_NO_LEGACY_REGISTRY");

        // Simulated tip change: invalidate confidence,
        // without claiming a real reorganization occurred.

        let mut changed_tip = state.tip();
        changed_tip[0] ^= 1;

        assert_ne!(changed_tip, [0u8; 32]);

        assert!(private_receiver.observe_tip(
            changed_tip
        ).unwrap());

        assert!(sender_tracker.observe_tip_change(
            changed_tip
        ).unwrap());

        assert_eq!(
            private_receiver.status(),
            PaymentStatus::ReviewRequired
        );

        assert_eq!(
            sender_tracker.status(),
            PaymentStatus::ReviewRequired
        );

        assert_eq!(
            private_receiver.recipient_notification().confirmations,
            0
        );

        println!("PP3_R3_CHECK_15_REVIEW_REQUIRED");

        println!("NOVBIT_SENDER_PAYMENT : -30 NOVBIT");
        println!("NOVBIT_RECIPIENT_PAYMENT : +30 NOVBIT");
        println!("NOVBIT_PAYMENT_PROOF : VERIFIED");
        println!("NOVBIT_REGISTRY : ENCRYPTED");
        println!("PP3_R3_FUNCTIONAL_OK");
    }


    assert!(matches!(
        receiver.accept(
            &receiver_secret,
            &receiver_public,
            &sender_public,
            &context,
            &envelope,
            &base(),
            &blocks,
            NOW,
            state.tip(),
            recipient_public,
            PAYMENT,
            1,
        ),
        Err(TransportError::Replay)
    ));

    println!("PP2_CHECK_14_EXACT_REPLAY");

    assert!(matches!(
        receiver.accept(
            &receiver_secret,
            &receiver_public,
            &sender_public,
            &context,
            &second_envelope,
            &base(),
            &blocks,
            NOW,
            state.tip(),
            recipient_public,
            PAYMENT,
            1,
        ),
        Err(TransportError::Replay)
    ));

    assert_eq!(receiver.len(), 1);

    println!("PP2_CHECK_15_REENCRYPTED_REPLAY");

    assert!(!directory.join(
        "experimental_opening.bin"
    ).exists());

    assert!(!directory.join(
        "payment_receipt.bin"
    ).exists());

    println!("PP2_CHECK_16_NO_PLAINTEXT_RECEIPT_FILE");
    println!("PP2_FUNCTIONAL_OK");


    let identity = save_new(
        &directory.join("chain.bin"),
        &base(),
        &blocks,
        NOW,
    ).unwrap();

    let restored = load(
        &directory.join("chain.bin"),
        &base(),
        NOW,
        Some(identity),
    ).unwrap();

    assert_eq!(
        restored.chain.state(),
        &state,
    );

    println!("CHECK_08_STATE_ROUNDTRIP_OK");

    let mut reference = Vec::new();

    reference.extend_from_slice(
        &identity.height.to_le_bytes()
    );

    reference.extend_from_slice(
        &identity.tip
    );

    reference.extend_from_slice(
        &identity.work.to_be_bytes()
    );

    reference.extend_from_slice(
        &input_id
    );

    reference.extend_from_slice(
        &payment_id
    );

    reference.extend_from_slice(
        &change_id
    );

    reference.extend_from_slice(
        &owner_public
    );

    reference.extend_from_slice(
        &recipient_public
    );

    fs::write(
        directory.join("reference.bin"),
        reference,
    ).unwrap();

    println!("WRITER PID : {}", std::process::id());
    println!("BLOCKS : {}", blocks.len());
    println!("PAYMENT : 30 NOVBIT");
    println!("CHANGE : 19 NOVBIT");
    println!("FEE : 1 NOVBIT");
    println!("WRITER_OK");
}

fn read_chain(directory: &Path) {

    let reference = fs::read(
        directory.join("reference.bin")
    ).unwrap();

    assert_eq!(reference.len(), 240);

    let expected = SnapshotIdentity {
        height: u64::from_le_bytes(
            reference[0..8].try_into().unwrap()
        ),
        tip: reference[8..40].try_into().unwrap(),
        work: novbit_bulletproofs::difficulty::Work320::from_be_bytes(
            reference[40..80].try_into().unwrap()
        ),
    };

    let input_id: [u8; 32] =
        reference[80..112].try_into().unwrap();

    let payment_id: [u8; 32] =
        reference[112..144].try_into().unwrap();

    let change_id: [u8; 32] =
        reference[144..176].try_into().unwrap();

    let owner: [u8; 32] =
        reference[176..208].try_into().unwrap();

    let recipient: [u8; 32] =
        reference[208..240].try_into().unwrap();

    let restored = load(
        &directory.join("chain.bin"),
        &base(),
        NOW,
        Some(expected),
    ).unwrap();

    assert_eq!(restored.blocks.len(), 101);

    let state = restored.chain.state();

    assert_eq!(state.height(), 194);
    assert_eq!(state.issued(), 9700 * UNIT);

    println!("CHECK_09_RESTART_IDENTITY_OK");

    let last = restored.blocks.last().unwrap();

    assert_eq!(last.transactions.len(), 1);

    let tx = &last.transactions[0];

    assert_eq!(tx.intent.inputs, vec![input_id]);

    assert_eq!(
        tx.output_ids,
        vec![payment_id, change_id],
    );

    assert_eq!(tx.intent.fee, FEE);

    assert_eq!(
        tx.intent.outputs[0].owner,
        recipient,
    );

    assert_eq!(
        tx.intent.outputs[1].owner,
        owner,
    );

    println!("CHECK_10_RESTORED_TRANSACTION_OK");

    assert!(!state.ledger().contains(&input_id));

    assert!(state.ledger().was_created(&input_id));

    println!("CHECK_11_SPENT_INPUT_PRESERVED");

    assert_eq!(
        &state.ledger().get(
            &payment_id
        ).unwrap().output,
        &tx.intent.outputs[0],
    );

    assert_eq!(
        &state.ledger().get(
            &change_id
        ).unwrap().output,
        &tx.intent.outputs[1],
    );

    println!("CHECK_12_RECIPIENT_AND_CHANGE_OK");

    // Re-mine the original transaction in a new
    // block extending the restored chain.

    let replay = next_block(
        state,
        vec![tx.clone()],
    );

    assert_eq!(replay.height, 195);
    assert_eq!(replay.previous, state.tip());

    assert!(valid_work(
        &replay.hash,
        replay.bits,
    ));

    let mut candidate = state.clone();

    let error = candidate.apply_block(
        &replay, NOW,
    ).expect_err("double spend accepted");

    assert_eq!(&candidate, state);

    println!("DOUBLE_SPEND_REJECTION : {}", error);
    println!("CHECK_13_DOUBLE_SPEND_REJECTED");

    // Continue the valid chain after rejection.

    let next = next_block(
        state,
        Vec::new(),
    );

    candidate.apply_block(
        &next, NOW,
    ).unwrap();

    assert_eq!(candidate.height(), 195);
    assert_eq!(candidate.issued(), 9750 * UNIT);

    assert!(candidate.ledger().contains(
        &payment_id
    ));

    assert!(candidate.ledger().contains(
        &change_id
    ));

    println!("CHECK_14_CONSENSUS_RESUMED");

    let mut blocks = restored.blocks.clone();

    blocks.push(next);

    let new_identity = save_new(
        &directory.join("chain_next.bin"),
        &base(),
        &blocks,
        NOW,
    ).unwrap();

    let next_restored = load(
        &directory.join("chain_next.bin"),
        &base(),
        NOW,
        Some(new_identity),
    ).unwrap();

    assert_eq!(
        next_restored.chain.state(),
        &candidate,
    );

    assert_eq!(
        next_restored.blocks.len(),
        102,
    );

    println!("CHECK_15_SUCCESSOR_PERSISTED");

    println!("READER PID : {}", std::process::id());
    println!("READER_OK");
}

fn main() {

    let args: Vec<String> =
        std::env::args().collect();

    assert_eq!(args.len(), 3);

    let directory = Path::new(&args[2]);

    match args[1].as_str() {

        "write" => write_chain(directory),

        "read" => read_chain(directory),

        _ => panic!("INVALID MODE"),
    }
}