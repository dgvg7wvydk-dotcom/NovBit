#![forbid(unsafe_code)]

use std::path::Path;
use std::fs;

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
};

use novbit_bulletproofs::money::{
    reward, UNIT,
};

use novbit_bulletproofs::block_codec_r1c11a::{
    encode_block, decode_block,
};

use novbit_core_bridge::chain_storage_r1c11b::{
    load, save_new,
};

const NOW: u64 = 1_000_000;
const BLOCK_COUNT: usize = 101;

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

fn create_chain() -> Vec<Block> {

    let mut state = base();
    let mut blocks = Vec::new();

    for _ in 0..BLOCK_COUNT {

        let key = generate_key();
        let blind = random_blinding();

        let mut block = Block::new(
            state.height() + 1,
            state.tip(),
            state.timestamp() + 600,
            state.next_bits(),
        );

        block.enable_anchors().unwrap();

        block.coinbase = Some(Coinbase {
            id: [0; 32],
            output: create_output(
                public_key(&key),
                reward(block.height),
                &blind,
            ).unwrap(),
            range_proof: novbit_bulletproofs::crypto::prove_range(&[(reward(block.height), &blind)]).unwrap(),
            blinding: blind.to_bytes(),
        });

        mine(&mut block);

        state.apply_block(
            &block, NOW,
        ).unwrap();

        blocks.push(block);
    }

    blocks
}

fn write_chain(directory: &Path) {

    let blocks = create_chain();

    assert_eq!(blocks.len(), BLOCK_COUNT);

    let path = directory.join("chain.bin");

    let id = save_new(
        &path,
        &base(),
        &blocks,
        NOW,
    ).unwrap();

    assert_eq!(id.height, 194);

    let restored = load(
        &path,
        &base(),
        NOW,
        Some(id),
    ).unwrap();

    assert_eq!(
        restored.blocks.len(),
        BLOCK_COUNT
    );

    assert_eq!(
        restored.chain.state().issued(),
        9700 * UNIT
    );

    let mut reference = Vec::new();

    reference.extend_from_slice(
        &id.height.to_le_bytes()
    );

    reference.extend_from_slice(
        &id.tip
    );

    reference.extend_from_slice(
        &id.work.to_be_bytes()
    );

    fs::write(
        directory.join("reference.bin"),
        reference,
    ).unwrap();

    println!("WRITER PID : {}", std::process::id());
    println!("BLOCKS WRITTEN : {}", blocks.len());
    println!("HEIGHT : {}", id.height);
    println!("WORK : {}", id.work);
    println!("WRITER_OK");
}

fn read_chain(directory: &Path) {

    let reference = fs::read(
        directory.join("reference.bin")
    ).unwrap();

    assert_eq!(reference.len(), 80);

    let restored = load(
        &directory.join("chain.bin"),
        &base(),
        NOW,
        None,
    ).unwrap();

    let state = restored.chain.state();

    assert_eq!(
        state.height().to_le_bytes().as_slice(),
        &reference[..8]
    );

    assert_eq!(
        state.tip().as_slice(),
        &reference[8..40]
    );

    assert_eq!(
        state.work().to_be_bytes().as_slice(),
        &reference[40..80]
    );

    println!("CHECK_01_IDENTITY_OK");

    assert_eq!(
        restored.blocks.len(),
        BLOCK_COUNT
    );

    println!("CHECK_02_BLOCK_COUNT_OK");

    assert_eq!(
        state.issued(),
        9700 * UNIT
    );

    println!("CHECK_03_SUPPLY_OK");

    let mut replayed = base();

    for block in &restored.blocks {

        let bytes = encode_block(block).unwrap();
        let decoded = decode_block(&bytes).unwrap();

        assert_eq!(
            encode_block(&decoded).unwrap(),
            bytes
        );

        replayed.apply_block(
            &decoded, NOW,
        ).unwrap();
    }

    assert_eq!(&replayed, state);

    println!("CHECK_04_FULL_REPLAY_OK");

    let mut duplicate = replayed.clone();

    let last = restored.blocks.last().unwrap();

    assert!(
        duplicate.apply_block(
            last, NOW,
        ).is_err()
    );

    assert_eq!(duplicate, replayed);

    println!("CHECK_05_DUPLICATE_BLOCK_REJECTED");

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