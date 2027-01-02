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
        use novbit_core_bridge::
            private_notification_pp3_r2::
                PrivatePaymentReceiver;

        use novbit_core_bridge::
            payment_notification_pp3::{
                PaymentStatus,
                Audience,
            };

        let notification_receiver =
            PrivatePaymentReceiver::new(
                verified.receipt.chain_id,
                verified.receipt.output_id,
                verified.receipt.recipient,
                verified.receipt.amount,
                1,
                16,
            ).expect("notification receiver");

        let notification =
            notification_receiver
                .recipient_notification();

        assert_eq!(
            notification.status,
            PaymentStatus::Detected
        );

        assert_eq!(
            notification.audience,
            Audience::Recipient
        );

        assert_eq!(
            notification.confirmations,
            0
        );

        println!("PP3_R2_RECEIVER_INITIALIZED");
        println!("PP3_R2_NO_FALSE_CONFIRMATION");
    }

    {
        use novbit_quantum_privacy_experiment::
            secure_payment_record_pp2_r3a::RegistryKey;

        use novbit_quantum_privacy_experiment::
            secure_payment_registry_pp2_r3b::{
                SecurePaymentRegistry,
                SecureRegistryError,
            };

        use std::io::Read;

        let mut input = std::io::stdin().lock();

        let key = RegistryKey::read_binary_key(
            &mut input
        ).expect("R6B_KEY_IMPORT_FAILED");

        let mut extra = [0u8; 1];

        assert_eq!(
            input.read(&mut extra).unwrap(), 0
        );

        let path = directory.join("secure_payments.bin");

        let mut registry = SecurePaymentRegistry::create(
            &path,
            key,
            verified.receipt.chain_id,
            [77u8; 32],
        ).expect("R6B_REGISTRY_CREATE_FAILED");

        let initial = registry.anchor().unwrap();

        let initial_hex: String = initial.digest.iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>().join("");

        println!("R6B_INITIAL_DIGEST={}", initial_hex);

        assert_eq!(initial.generation, 1);
        assert_eq!(registry.len().unwrap(), 0);

        let next = registry.record(
            verified.receipt.output_id,
            verified.receipt.recipient,
        ).expect("R6B_PAYMENT_RECORD_FAILED");

        assert_eq!(next.generation, 2);
        assert_eq!(registry.len().unwrap(), 1);

        assert!(registry.contains(
            &verified.receipt.output_id
        ).unwrap());

        assert!(matches!(
            registry.record(
                verified.receipt.output_id,
                verified.receipt.recipient,
            ),
            Err(SecureRegistryError::Duplicate)
        ));

        assert_eq!(registry.anchor().unwrap(), next);

        let next_hex: String = next.digest.iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>().join("");

        println!("R6B_FINAL_DIGEST={}", next_hex);

        println!("R6B_VERIFIED_PAYMENT_RECORDED");
        println!("R6B_DUPLICATE_REFUSED");

        drop(registry);

        // Le premier enregistrement chiffre est
        // le marqueur initial du registre R3B.

        let bytes = fs::read(&path).unwrap();

        assert_eq!(bytes.len(), 73 + 2 * 101);

        fs::write(
            directory.join("secure_payments_initial.bin"),
            &bytes[..73 + 101],
        ).unwrap();

        println!("R6B_INITIAL_SNAPSHOT_SAVED");
    }


    {
        use novbit_core_bridge::payment_registry_pp2_r2::{
            PaymentRegistry, RegistryError,
        };

        let path = directory.join("payment_registry.bin");

        let mut registry =
            PaymentRegistry::create(&path).unwrap();

        registry.record_verified(&verified).unwrap();

        assert_eq!(registry.len(), 1);

        println!("R2_CHECK_01_VERIFIED_PAYMENT_RECORDED");

        assert_eq!(
            registry.record_verified(&verified),
            Err(RegistryError::Duplicate)
        );

        println!("R2_CHECK_02_DUPLICATE_REJECTED");

        // A new authenticated message ID must not
        // cause the same output to be counted twice.

        let new_context = ProtocolContext {
            network: context.network,
            transaction: context.transaction,
            message_id: [74u8; 32],
            recipient: context.recipient,
        };

        let new_envelope = encrypt_receipt(
            &sender_public,
            &sender_secret,
            &receiver_public,
            &new_context,
            &receipt,
            &opening,
        ).unwrap();

        let mut fresh_receiver =
            VerifiedReceiptReceiver::new(8).unwrap();

        let same_payment = fresh_receiver.accept(
            &receiver_secret,
            &receiver_public,
            &sender_public,
            &new_context,
            &new_envelope,
            &base(),
            &blocks,
            NOW,
            state.tip(),
            recipient_public,
            PAYMENT,
            1,
        ).unwrap();

        assert_eq!(
            registry.record_verified(&same_payment),
            Err(RegistryError::Duplicate)
        );

        assert_eq!(registry.len(), 1);

        println!("R2_CHECK_03_NEW_MESSAGE_DUPLICATE_REJECTED");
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

    {
        use novbit_core_bridge::payment_registry_pp2_r2::
            PaymentRegistry;

        let registry = PaymentRegistry::open(
            &directory.join("payment_registry.bin")
        ).unwrap();

        assert_eq!(registry.len(), 1);

        println!("R2_CHECK_04_REGISTRY_RESTORED");

        let reference = fs::read(
            directory.join("reference.bin")
        ).unwrap();

        assert_eq!(reference.len(), 240);

        let payment_id: [u8; 32] =
            reference[112..144].try_into().unwrap();

        assert!(registry.contains(
            base().tip(),
            payment_id,
        ).unwrap());

        println!("R2_CHECK_05_PAYMENT_RECOGNIZED_AFTER_RESTART");

        assert!(!registry.contains(
            base().tip(),
            [0xA5u8; 32],
        ).unwrap());

        println!("R2_CHECK_06_UNKNOWN_PAYMENT_NOT_RECORDED");
    }


    {
        use novbit_quantum_privacy_experiment::
            secure_payment_record_pp2_r3a::RegistryKey;

        use novbit_quantum_privacy_experiment::
            secure_payment_registry_pp2_r3b::{
                SecurePaymentRegistry,
                SecureRegistryError,
                RegistryAnchor,
            };

        use std::io::Read;

        let mut input = std::io::stdin().lock();

        let key = RegistryKey::read_binary_key(
            &mut input
        ).expect("R6B_KEY_RECOVERY_FAILED");

        let mut anchor_bytes = [0u8; 40];

        input.read_exact(
            &mut anchor_bytes
        ).expect("R6B_ANCHOR_INPUT_FAILED");

        let mut extra = [0u8; 1];

        assert_eq!(
            input.read(&mut extra).unwrap(), 0
        );

        let generation = u64::from_le_bytes(
            anchor_bytes[..8].try_into().unwrap()
        );

        let digest: [u8; 32] =
            anchor_bytes[8..].try_into().unwrap();

        let expected = RegistryAnchor {
            generation,
            digest,
        };

        assert_eq!(expected.generation, 2);

        let path = directory.join("secure_payments.bin");

        let mut registry = match SecurePaymentRegistry::open(
            &path,
            key,
            base().tip(),
            [77u8; 32],
            Some(expected),
        ) {
            Ok(registry) => registry,
            Err(SecureRegistryError::AnchorMismatch) => {
                eprintln!("R6B_ROLLBACK_REFUSED");
                std::process::exit(41);
            }
            Err(error) => {
                panic!("R6B_REGISTRY_OPEN_FAILED: {:?}", error);
            }
        };

        let reference = fs::read(
            directory.join("reference.bin")
        ).unwrap();

        assert_eq!(reference.len(), 240);

        let output: [u8; 32] =
            reference[112..144].try_into().unwrap();

        let recipient: [u8; 32] =
            reference[208..240].try_into().unwrap();

        assert_eq!(registry.len().unwrap(), 1);

        assert!(registry.contains(&output).unwrap());

        assert!(matches!(
            registry.record(output, recipient),
            Err(SecureRegistryError::Duplicate)
        ));

        assert_eq!(
            registry.anchor().unwrap(),
            expected
        );

        println!("R6B_PAYMENT_RECOVERED");
        println!("R6B_PERSISTENT_DUPLICATE_REFUSED");
        println!("R6B_EXPECTED_ANCHOR_VERIFIED");
    }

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