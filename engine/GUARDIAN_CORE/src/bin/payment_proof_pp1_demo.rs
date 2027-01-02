#![forbid(unsafe_code)]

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

use novbit_core_bridge::payment_proof_pp1::{PaymentReceipt, PaymentError, verify_payment};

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

    let receipt = PaymentReceipt {
        chain_id: base().tip(),
        block_hash: blocks.last().unwrap().hash,
        height: 194,
        output_id: payment_id,
        recipient: recipient_public,
        amount: PAYMENT,
    };

    let opening = payment_blind.to_bytes();

    let verified = verify_payment(
        &base(),
        &blocks,
        NOW,
        state.tip(),
        &receipt,
        recipient_public,
        PAYMENT,
        1,
        &opening,
    ).unwrap();

    assert_eq!(verified.confirmations, 1);
    assert!(verified.currently_unspent);

    println!("PP_CHECK_01_VALID_PAYMENT");

    let encoded_receipt = receipt.encode().unwrap();

    assert_eq!(
        PaymentReceipt::decode(
            &encoded_receipt
        ).unwrap(),
        receipt,
    );

    println!("PP_CHECK_02_RECEIPT_CODEC");

    let mut forged = receipt.clone();

    forged.amount += UNIT;

    assert_eq!(
        verify_payment(
            &base(), &blocks, NOW,
            state.tip(), &forged,
            recipient_public, PAYMENT + UNIT,
            1, &opening,
        ),
        Err(PaymentError::InvalidOpening),
    );

    println!("PP_CHECK_03_FALSE_AMOUNT_REJECTED");

    assert_eq!(
        verify_payment(
            &base(), &blocks, NOW,
            state.tip(), &receipt,
            owner_public, PAYMENT,
            1, &opening,
        ),
        Err(PaymentError::WrongRecipient),
    );

    println!("PP_CHECK_04_WRONG_RECIPIENT_REJECTED");

    let mut forged = receipt.clone();

    forged.block_hash[0] ^= 1;

    assert_eq!(
        verify_payment(
            &base(), &blocks, NOW,
            state.tip(), &forged,
            recipient_public, PAYMENT,
            1, &opening,
        ),
        Err(PaymentError::WrongBlock),
    );

    println!("PP_CHECK_05_FALSE_BLOCK_REJECTED");

    let mut forged = receipt.clone();

    forged.output_id[0] ^= 1;

    assert_eq!(
        verify_payment(
            &base(), &blocks, NOW,
            state.tip(), &forged,
            recipient_public, PAYMENT,
            1, &opening,
        ),
        Err(PaymentError::MissingPayment),
    );

    println!("PP_CHECK_06_FALSE_OUTPUT_REJECTED");

    assert_eq!(
        verify_payment(
            &base(), &blocks, NOW,
            state.tip(), &receipt,
            recipient_public, PAYMENT,
            2, &opening,
        ),
        Err(
            PaymentError::InsufficientConfirmations
        ),
    );

    println!("PP_CHECK_07_CONFIRMATIONS_ENFORCED");

    assert_eq!(
        verify_payment(
            &base(), &blocks, NOW,
            state.tip(), &receipt,
            recipient_public, PAYMENT,
            1, &random_blinding().to_bytes(),
        ),
        Err(PaymentError::InvalidOpening),
    );

    println!("PP_CHECK_08_WRONG_OPENING_REJECTED");

    let mut forged = receipt.clone();

    forged.chain_id[0] ^= 1;

    assert_eq!(
        verify_payment(
            &base(), &blocks, NOW,
            state.tip(), &forged,
            recipient_public, PAYMENT,
            1, &opening,
        ),
        Err(PaymentError::WrongNetwork),
    );

    println!("PP_CHECK_09_WRONG_CHAIN_REJECTED");

    assert_eq!(
        verify_payment(
            &base(), &blocks, NOW,
            [0; 32], &receipt,
            recipient_public, PAYMENT,
            1, &opening,
        ),
        Err(PaymentError::InvalidChain),
    );

    println!("PP_CHECK_10_WRONG_TIP_REJECTED");

    fs::write(
        directory.join("payment_receipt.bin"),
        encoded_receipt,
    ).unwrap();

    // Experimental selective disclosure only.
    // Never use this plaintext file for real funds.

    fs::write(
        directory.join("experimental_opening.bin"),
        opening,
    ).unwrap();

    println!("PAYMENT_PROOF_WRITER_OK");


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

    let receipt = PaymentReceipt::decode(
        &fs::read(
            directory.join("payment_receipt.bin")
        ).unwrap()
    ).unwrap();

    let opening: [u8; 32] = fs::read(
        directory.join("experimental_opening.bin")
    ).unwrap().try_into().unwrap();

    let verified = verify_payment(
        &base(),
        &restored.blocks,
        NOW,
        state.tip(),
        &receipt,
        recipient,
        PAYMENT,
        1,
        &opening,
    ).unwrap();

    assert_eq!(verified.confirmations, 1);

    println!("PP_CHECK_11_RESTART_PROOF_VALID");

    let verified = verify_payment(
        &base(),
        &next_restored.blocks,
        NOW,
        candidate.tip(),
        &receipt,
        recipient,
        PAYMENT,
        2,
        &opening,
    ).unwrap();

    assert_eq!(verified.confirmations, 2);

    println!("PP_CHECK_12_CONFIRMATIONS_UPDATED");

    println!("PAYMENT_PROOF_READER_OK");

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