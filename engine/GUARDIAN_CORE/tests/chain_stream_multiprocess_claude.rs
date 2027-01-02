//! Claude — collisions MULTIPROCESSUS (et non multi-fils) sur publish_snapshot_checked (candidat 05).
//! Le test parent relance ce même exécutable en 8 processus enfants qui publient la même génération.
#![cfg(unix)]
use novbit_bulletproofs::block::{Block, Coinbase};
use novbit_bulletproofs::consensus::{valid_work, ConsensusState};
use novbit_bulletproofs::crypto::{create_output, generate_key, public_key, random_blinding};
use novbit_bulletproofs::money::reward;
use novbit_core_bridge::chain_block_journal_candidate::Checkpoint;
use novbit_core_bridge::chain_stream_candidate::*;
use std::path::PathBuf;
use std::process::Command;

const NOW: u64 = u64::MAX / 2;
fn base() -> ConsensusState { ConsensusState::experimental_reference([96; 32], 100_000).unwrap() }
fn mine(st: &ConsensusState) -> Block {
    let mut b = Block::new(st.height() + 1, st.tip(), st.timestamp() + 600, st.next_bits());
    let k = generate_key(); let bl = random_blinding();
    b.coinbase = Some(Coinbase { id: [0; 32], output: create_output(public_key(&k), reward(b.height), &bl).unwrap(), range_proof: novbit_bulletproofs::crypto::prove_range(&[(reward(b.height), &bl)]).unwrap(), blinding: bl.to_bytes() });
    b.seal().unwrap();
    for n in 0..10_000_000u64 { b.nonce = n; b.hash = b.calculate_hash().unwrap(); if valid_work(&b.hash, b.bits) { return b; } }
    panic!()
}
fn limits() -> SnapshotLimits { SnapshotLimits { blocks: 4, bytes: 1 << 24 } }

/// Rôle enfant : publie la génération 1 dans NOVBIT_MP_DIR ; code 0 = gagné, 10 = GenerationExists, 20 = autre.
#[test]
fn child_entry() {
    let Ok(dir) = std::env::var("NOVBIT_MP_DIR") else { return };
    let b = base(); let mut st = b.clone(); let mut blocks = vec![];
    for _ in 0..2 { let x = mine(&st); st.apply_block(&x, NOW).unwrap(); blocks.push(x); }
    std::fs::write(PathBuf::from(&dir).join(format!("expected-{}", std::process::id())), format!("{}", hex(&st.tip()))).unwrap();
    while !PathBuf::from(&dir).join("GO").exists() { std::thread::yield_now(); }  // départ simultané
    let code = match publish_snapshot_checked(std::path::Path::new(&dir), 1, &b, &blocks, NOW, limits(), Checkpoint::from_state(&st)) {
        Ok(_) => 0, Err(StreamError::GenerationExists) => 10, Err(e) => { eprintln!("{e:?}"); 20 }
    };
    std::process::exit(code);
}
fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

#[test]
fn mp01_eight_processes_same_generation_exactly_one_wins_no_pending_left() {
    if std::env::var("NOVBIT_MP_DIR").is_ok() { return; }
    for round in 0..5 {
        let dir = std::env::temp_dir().join(format!("novbit-mp-{}-{round}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let foreign = dir.join("snapshot-foreign.pending"); std::fs::write(&foreign, b"foreign").unwrap();
        let exe = std::env::current_exe().unwrap();
        let kids: Vec<_> = (0..8).map(|_| Command::new(&exe).args(["--exact", "child_entry", "--nocapture"])
            .env("NOVBIT_MP_DIR", &dir).spawn().unwrap()).collect();
        while std::fs::read_dir(&dir).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with("expected-")).count() < 8 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        std::fs::write(dir.join("GO"), b"").unwrap();
        let codes: Vec<i32> = kids.into_iter().map(|k| k.wait_with_output().unwrap().status.code().unwrap_or(-1)).collect();
        assert_eq!(codes.iter().filter(|c| **c == 0).count(), 1, "tour {round} : {codes:?}");
        assert!(codes.iter().all(|c| *c == 0 || *c == 10), "tour {round} : {codes:?}");
        // Le fichier publié est valide et égal à l'état d'UN des enfants.
        let tips: Vec<String> = std::fs::read_dir(&dir).unwrap().filter_map(|e| { let e = e.unwrap();
            e.file_name().to_string_lossy().starts_with("expected-").then(|| std::fs::read_to_string(e.path()).unwrap()) }).collect();
        let b = base();
        let got = tips.iter().filter(|t| {
            let tip: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&t[2 * i..2 * i + 2], 16).unwrap()).collect();
            recover_snapshot_checked(&dir, 1, &b, NOW, limits(), Checkpoint { height: b.height() + 2, tip: tip.try_into().unwrap() }).is_ok()
        }).count();
        assert_eq!(got, 1, "tour {round}");
        let pend: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".pending")).collect();
        assert_eq!(pend, vec!["snapshot-foreign.pending".to_string()], "tour {round} : seul le pending étranger subsiste");
        assert_eq!(std::fs::read(&foreign).unwrap(), b"foreign");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// Rôle enfant : publie des générations successives jusqu'à être tué (SIGKILL).
#[test]
fn crash_child_entry() {
    let Ok(dir) = std::env::var("NOVBIT_CRASH_DIR") else { return };
    let b = base(); let mut st = b.clone(); let mut blocks = vec![];
    for _ in 0..3 { let x = mine(&st); st.apply_block(&x, NOW).unwrap(); blocks.push(x); }
    let start: u64 = std::env::var("NOVBIT_CRASH_GEN").unwrap().parse().unwrap();
    for g in start.. {
        let _ = publish_snapshot_checked(std::path::Path::new(&dir), g, &b, &blocks, NOW, limits(), Checkpoint::from_state(&b));
    }
}

#[test]
fn kill01_sigkill_during_publication_never_leaves_a_corrupt_published_generation() {
    if std::env::var("NOVBIT_CRASH_DIR").is_ok() || std::env::var("NOVBIT_MP_DIR").is_ok() { return; }
    let dir = std::env::temp_dir().join(format!("novbit-kill-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let exe = std::env::current_exe().unwrap();
    let mut seed = 0x9e3779b97f4a7c15u64;
    let mut next_gen = 1u64;
    let b = base();
    let (mut published, mut leftovers) = (0usize, 0usize);
    for _ in 0..30 {
        let mut k = Command::new(&exe).args(["--exact", "crash_child_entry", "--nocapture"])
            .env("NOVBIT_CRASH_DIR", &dir).env("NOVBIT_CRASH_GEN", next_gen.to_string()).spawn().unwrap();
        seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
        std::thread::sleep(std::time::Duration::from_millis(300 + seed % 900));
        k.kill().unwrap(); k.wait().unwrap();                       // coupure brutale, sans nettoyage
        for e in std::fs::read_dir(&dir).unwrap() {
            let n = e.unwrap().file_name().to_string_lossy().into_owned();
            if let Some(g) = n.strip_prefix("snapshot-").and_then(|r| r.strip_suffix(".novb")) {
                let g: u64 = g.parse().unwrap();
                // Toute génération publiée est complète et valide.
                assert!(recover_snapshot_checked(&dir, g, &b, NOW, limits(), Checkpoint::from_state(&b)).is_ok(), "génération {g} corrompue");
                next_gen = next_gen.max(g + 1);
            }
        }
    }
    for e in std::fs::read_dir(&dir).unwrap() {
        let n = e.unwrap().file_name().to_string_lossy().into_owned();
        if n.ends_with(".novb") { published += 1 } else if n.ends_with(".pending") { leftovers += 1 }
    }
    eprintln!("kill01 : {published} générations publiées valides, {leftovers} fichiers .pending laissés par les coupures");
    assert!(published > 0);
    std::fs::remove_dir_all(&dir).unwrap();
}
