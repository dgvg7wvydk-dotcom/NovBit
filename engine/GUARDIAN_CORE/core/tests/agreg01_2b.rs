//! AGREG01 etape 2b : preuve unique par transaction, budget, codec, vrai consensus.
//! B01 a B03 portent la fixture 2a de l'auditeur aux nouvelles structures. Cles synthetiques.
#![cfg(feature = "preuves_agregees")]
#![cfg(not(feature = "hybride01"))] // ecrit pour les montants caches ; le profil HYBRIDE01 a ses propres tests
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::SigningKey;
use novbit_bulletproofs::{
    agreg01,
    block::{check_proof_budget, Block, Coinbase, ANCHOR_BLOCK_VERSION, MAX_BLOCK_PROOF_PARTIES, MAX_TRANSACTIONS},
    block_codec_r1c11a::{decode_block, encode_block, CodecError},
    consensus::{valid_work, ConsensusState},
    crypto::{create_output, generate_key, prove_range, public_key, random_blinding},
    money::{reward, UNIT},
    transaction::{verify_outputs, ResolvedInput, SignedTransaction},
    transaction_intent::{Id, IntentOutput, TransactionIntent, NETWORK, VERSION},
};
use std::sync::OnceLock;

fn sk(n: u8) -> SigningKey { SigningKey::from_bytes(&[n; 32]) }
fn pk(n: u8) -> Id { sk(n).verifying_key().to_bytes() }
fn sc(n: u64) -> Scalar { Scalar::from(n) }

/// Transaction signee par sk(17), une entree [21;32], sorties (proprietaire, montant, masque).
fn signed(outs: &[(Id, u64, Scalar)]) -> (SignedTransaction, [ResolvedInput; 1]) {
    let id = [21; 32];
    let open: Vec<(u64, &Scalar)> = outs.iter().map(|(_, a, b)| (*a, b)).collect();
    let mut tx = SignedTransaction::new(TransactionIntent {
        network: NETWORK.to_vec(), version: VERSION, inputs: vec![id],
        outputs: outs.iter().map(|(o, a, b)| create_output(*o, *a, b).unwrap()).collect(),
        range_proof: prove_range(&open).unwrap(), fee: 0,
    }).unwrap();
    tx.sign(&[&sk(17)]).unwrap();
    (tx, [ResolvedInput { id, owner: pk(17) }])
}
fn resign(tx: &mut SignedTransaction) {
    tx.output_ids = tx.intent.output_ids().unwrap();
    tx.sign(&[&sk(17)]).unwrap();
}

#[test]
fn b01_autre_preuve_valide_memes_engagements_ancienne_signature_refusee() {
    for k in [1usize, 2, 3] {
        let outs: Vec<_> = (0..k).map(|i| (pk(19 + i as u8), 37 + i as u64, sc(7 + i as u64))).collect();
        let (mut tx, resolved) = signed(&outs);
        tx.verify(&resolved).unwrap();
        let old = tx.clone();
        let open: Vec<(u64, &Scalar)> = outs.iter().map(|(_, a, b)| (*a, b)).collect();
        let new = prove_range(&open).unwrap();
        assert_ne!(new, old.intent.range_proof);
        verify_outputs(&tx.intent.outputs, &new).unwrap(); // seconde preuve reellement valide
        tx.intent.range_proof = new;
        assert_ne!(tx.intent.intent_id().unwrap(), old.intent.intent_id().unwrap());
        assert_eq!(tx.verify(&resolved), Err("incorrect output identifiers"));
        tx.output_ids = tx.intent.output_ids().unwrap();
        assert_ne!(tx.output_ids, old.output_ids);
        assert_eq!(tx.verify(&resolved), Err("invalid signature")); // point central de B01
        tx.sign(&[&sk(17)]).unwrap();
        tx.verify(&resolved).unwrap();
    }
}
#[test]
fn b02_preuve_valide_n_autorise_pas_une_cle_faible() {
    let (mut tx, resolved) = signed(&[(pk(19), 37, sc(7)), (pk(20), 5, sc(8))]);
    tx.intent.outputs[1].owner = [0; 32];
    tx.intent.outputs[1].owner[0] = 1; // identite Ed25519 : faible, octets non nuls
    resign(&mut tx);
    let c: Vec<Id> = tx.intent.outputs.iter().map(|o| o.commitment).collect();
    agreg01::verify(&c, &tx.intent.range_proof, NETWORK).unwrap(); // la preuve reste valide
    assert_eq!(tx.verify(&resolved), Err("weak owner key"));
}
#[test]
fn b03_anciens_champs_de_preuve_par_sortie_refuses() {
    let (tx, resolved) = signed(&[(pk(19), 37, sc(7))]);
    assert_eq!(tx.intent.range_proof.len(), 736);
    assert!(tx.intent.outputs[0].lower_proof.is_empty() && tx.intent.outputs[0].upper_proof.is_empty());
    let mut a = tx.clone(); a.intent.outputs[0].upper_proof.push(0);
    assert_eq!(a.verify(&resolved), Err("invalid upper proof size"));
    // Format 2a : la meme preuve deplacee dans la sortie.
    let mut b = tx.clone(); b.intent.outputs[0].lower_proof = std::mem::take(&mut b.intent.range_proof);
    assert_eq!(b.verify(&resolved), Err("invalid lower proof size"));
    let mut c = tx.clone(); c.intent.outputs[0].lower_proof = c.intent.range_proof.clone();
    assert_eq!(c.verify(&resolved), Err("invalid lower proof size"));
    for old in [3u32, 4, 5, 7] { let mut d = tx.clone(); d.intent.version = old; assert_eq!(d.verify(&resolved), Err("invalid version")); }
}
#[test]
fn preuve_mauvaise_retiree_tronquee_ou_sorties_inversees_refusees_meme_resignees() {
    let (tx, resolved) = signed(&[(pk(19), 37, sc(7)), (pk(20), 5, sc(8))]);
    let mut t = tx.clone(); t.intent.outputs.swap(0, 1); resign(&mut t);
    assert_eq!(t.verify(&resolved), Err("aggregated proof rejected"));
    let mut t = tx.clone(); t.intent.range_proof[200] ^= 1; resign(&mut t);
    assert!(t.verify(&resolved).is_err());
    let mut t = tx.clone(); t.intent.outputs[0].commitment = create_output(pk(19), 38, &sc(7)).unwrap().commitment; resign(&mut t);
    assert_eq!(t.verify(&resolved), Err("aggregated proof rejected"));
    let mut t = tx.clone(); t.intent.outputs.pop();
    assert_eq!(t.verify(&resolved), Err("invalid range proof size"));
    let mut t = tx.clone(); t.intent.outputs.push(t.intent.outputs[0].clone());
    assert_eq!(t.verify(&resolved), Err("invalid range proof size"));
    for n in [0usize, 768, 832, 1600] {
        let mut t = tx.clone(); t.intent.range_proof.resize(n, 0);
        assert_eq!(t.verify(&resolved), Err("invalid range proof size"));
    }
    // Proprietaire change : preuve toujours valide, seule la signature protege.
    let mut t = tx.clone(); t.intent.outputs[0].owner = pk(33); t.output_ids = t.intent.output_ids().unwrap();
    assert_eq!(t.verify(&resolved), Err("invalid signature"));
}
#[test]
fn preuve_d_un_autre_profil_refusee_dans_les_deux_sens() {
    use novbit_bulletproofs::testnet_profile_domaine01 as p;
    let d01 = p::wire_network(p::INSTANCE_A);
    for foreign in [d01.as_slice(), b"NOVBIT-V3.1-EXPERIMENTAL"] {
        let (mut tx, resolved) = signed(&[(pk(19), 37, sc(7))]);
        let c = [tx.intent.outputs[0].commitment];
        assert!(agreg01::verify(&c, &tx.intent.range_proof, foreign).is_err());
        tx.intent.range_proof = agreg01::prove(&[37], &[sc(7)], foreign).unwrap().0;
        agreg01::verify(&c, &tx.intent.range_proof, foreign).unwrap();
        resign(&mut tx);
        assert_eq!(tx.verify(&resolved), Err("aggregated proof rejected"));
        tx.intent.network = foreign.to_vec();
        assert_eq!(tx.verify(&resolved), Err("invalid network"));
        let mut b = Block::new(94, [93; 32], 100_600, 0x2000ffff);
        b.network = foreign.to_vec(); // bloc sans transaction
        assert_eq!(b.validate_structure(), Err("invalid block network"));
    }
}

// ---------- vrai consensus ----------
fn mine(b: &mut Block) {
    b.seal().unwrap();
    for n in 0..1_000_000u64 {
        b.nonce = n; b.hash = b.calculate_hash().unwrap();
        if valid_work(&b.hash, b.bits) { return; }
    }
    panic!("minage borne");
}
fn template(s: &ConsensusState, owner: Id, blind: &Scalar, txs: Vec<SignedTransaction>) -> Block {
    let mut b = Block::new(s.height() + 1, s.tip(), s.timestamp() + 600, s.next_bits());
    let amount = reward(b.height) + txs.iter().map(|t| t.intent.fee).sum::<u64>();
    b.transactions = txs;
    b.coinbase = Some(Coinbase { id: [0; 32], output: create_output(owner, amount, blind).unwrap(),
        range_proof: prove_range(&[(amount, blind)]).unwrap(), blinding: blind.to_bytes() });
    b
}
fn reference() -> ConsensusState { ConsensusState::experimental_reference([93; 32], 100_000).unwrap() }
fn pay(key: &SigningKey, input: Id, outs: &[(Id, u64, Scalar)], fee: u64) -> SignedTransaction {
    let open: Vec<(u64, &Scalar)> = outs.iter().map(|(_, a, b)| (*a, b)).collect();
    let mut tx = SignedTransaction::new(TransactionIntent { network: NETWORK.to_vec(), version: VERSION, inputs: vec![input],
        outputs: outs.iter().map(|(o, a, b)| create_output(*o, *a, b).unwrap()).collect(),
        range_proof: prove_range(&open).unwrap(), fee }).unwrap();
    tx.sign(&[key]).unwrap(); tx
}
struct Chain { blocks: Vec<Block>, mature: ConsensusState, first: Id, blind: Scalar }
fn chain() -> &'static Chain {
    static C: OnceLock<Chain> = OnceLock::new();
    C.get_or_init(|| {
        let mut s = reference(); let blind = sc(4242); let mut blocks = Vec::new();
        for i in 0..100 {
            let (o, r) = if i == 0 { (pk(17), blind) } else { (public_key(&generate_key()), random_blinding()) };
            let mut b = template(&s, o, &r, vec![]); mine(&mut b);
            s.apply_block(&b, b.timestamp).unwrap(); blocks.push(b);
        }
        Chain { first: blocks[0].coinbase.as_ref().unwrap().id, blocks, mature: s, blind }
    })
}
fn first_spend() -> SignedTransaction {
    let c = chain();
    pay(&sk(17), c.first, &[(pk(30), 30 * UNIT, sc(5)), (pk(31), 15 * UNIT, sc(6)), (pk(32), 5 * UNIT - 9, c.blind - sc(11))], 9)
}
#[test]
fn bloc_reel_depense_partielle_puis_rejeu_et_reorganisation() {
    let c = chain(); let mut s = c.mature.clone();
    let tx = first_spend(); let ids = tx.output_ids.clone();
    let mut b1 = template(&s, pk(40), &sc(3), vec![tx.clone()]); mine(&mut b1);
    s.apply_block(&b1, b1.timestamp).unwrap();
    for id in &ids {
        let o = &s.ledger().get(id).unwrap().output;
        assert!(o.lower_proof.is_empty() && o.upper_proof.is_empty()); // aucune preuve par UTXO
    }
    // Depense de la SEULE sortie 1 ; les sorties 0 et 2 de la meme preuve restent depensables ensuite.
    let t2 = pay(&sk(31), ids[1], &[(pk(33), 15 * UNIT, sc(6))], 0);
    let mut b2 = template(&s, pk(41), &sc(3), vec![t2]); mine(&mut b2);
    s.apply_block(&b2, b2.timestamp).unwrap();
    assert!(s.ledger().contains(&ids[0]) && !s.ledger().contains(&ids[1]) && s.ledger().contains(&ids[2]));
    let t3 = pay(&sk(30), ids[0], &[(pk(34), 30 * UNIT, sc(5))], 0);
    let mut b3 = template(&s, pk(42), &sc(3), vec![t3]); mine(&mut b3);
    s.apply_block(&b3, b3.timestamp).unwrap();
    // Double depense apres coup : refusee sans mutation.
    let mut again = template(&s, pk(43), &sc(3), vec![tx]); mine(&mut again);
    let before = s.clone();
    assert_eq!(s.apply_block(&again, again.timestamp), Err("missing or spent input"));
    assert_eq!(s, before);
    // Rejeu depuis les OCTETS du codec : etat strictement identique.
    let mut r = reference();
    for b in c.blocks.iter().chain([&b1, &b2, &b3]) {
        let d = decode_block(&encode_block(b).unwrap()).unwrap();
        r.apply_block(&d, d.timestamp).unwrap();
    }
    assert_eq!(r, s);
    // Branche concurrente depuis l'etat mur : la meme entree redevient depensable autrement.
    let mut alt = c.mature.clone();
    let other = pay(&sk(17), c.first, &[(pk(50), 50 * UNIT, c.blind)], 0);
    let mut a1 = template(&alt, pk(44), &sc(3), vec![other]); mine(&mut a1);
    alt.apply_block(&a1, a1.timestamp).unwrap();
    assert!(!alt.ledger().was_created(&ids[0]));
    assert_eq!(alt.issued(), c.mature.issued() + 50 * UNIT);
}
#[test]
fn fraudes_dans_un_bloc_reel_refusees_sans_mutation() {
    let c = chain(); let tx = first_spend();
    let run = |t: SignedTransaction| {
        let mut b = template(&c.mature, pk(40), &sc(3), vec![t]); mine(&mut b);
        let mut s = c.mature.clone(); let r = s.apply_block(&b, b.timestamp);
        if r.is_err() { assert_eq!(s, c.mature); } r
    };
    run(tx.clone()).unwrap();
    // Inflation : montants 31+15+5 avec preuve VALIDE pour ces montants.
    let bad = pay(&sk(17), c.first, &[(pk(30), 31 * UNIT, sc(5)), (pk(31), 15 * UNIT, sc(6)), (pk(32), 5 * UNIT - 9, c.blind - sc(11))], 9);
    assert_eq!(run(bad), Err("monetary conservation failed"));
    // Preuve d'une autre transaction de meme taille, tout le reste re-signe correctement.
    let mut bad = tx.clone();
    bad.intent.range_proof = prove_range(&[(1, &sc(1)), (2, &sc(2)), (3, &sc(3))]).unwrap(); resign(&mut bad);
    assert_eq!(run(bad), Err("aggregated proof rejected"));
    // Vol : signature d'une autre cle.
    let mut bad = tx.clone(); bad.sign(&[&sk(99)]).unwrap();
    assert_eq!(run(bad), Err("invalid signature"));
    // Coinbase : preuve valide d'un autre engagement, puis montant gonfle avec sa preuve valide.
    let mut b = template(&c.mature, pk(40), &sc(3), vec![]);
    b.coinbase.as_mut().unwrap().range_proof = prove_range(&[(1, &sc(3))]).unwrap(); mine(&mut b);
    assert_eq!(c.mature.clone().apply_block(&b, b.timestamp), Err("aggregated proof rejected"));
    let mut b = template(&c.mature, pk(40), &sc(3), vec![]);
    let cb = b.coinbase.as_mut().unwrap();
    cb.output = create_output(pk(40), 51 * UNIT, &sc(3)).unwrap(); cb.range_proof = prove_range(&[(51 * UNIT, &sc(3))]).unwrap();
    mine(&mut b);
    assert_eq!(c.mature.clone().apply_block(&b, b.timestamp), Err("incorrect coinbase amount"));
    // Coinbase immature : age 99.
    let mut s = reference(); for x in &c.blocks[..99] { s.apply_block(x, x.timestamp).unwrap(); }
    let mut b = template(&s, pk(40), &sc(3), vec![tx]); mine(&mut b);
    assert_eq!(s.apply_block(&b, b.timestamp), Err("immature coinbase"));
}

// ---------- budget (B-04) ----------
fn dummy(n: u16, k: usize) -> SignedTransaction {
    let mut input = [9; 32]; input[..2].copy_from_slice(&n.to_le_bytes());
    let mut tx = SignedTransaction::new(TransactionIntent { network: NETWORK.to_vec(), version: VERSION, inputs: vec![input],
        outputs: vec![IntentOutput { owner: [3; 32], commitment: [4; 32], lower_proof: vec![], upper_proof: vec![] }; k],
        range_proof: vec![5; agreg01::proof_size(k).unwrap()], fee: 0 }).unwrap();
    tx.sign(&[&sk(17)]).unwrap(); tx
}
#[test]
fn budget_somme_des_paliers_moins_un_exact_plus_un() {
    let sum = |v: &[usize], cb| check_proof_budget(v.iter().copied(), cb);
    assert_eq!(sum(&[], false), Ok(0)); assert_eq!(sum(&[], true), Ok(2));
    assert_eq!(sum(&[1, 2, 3, 33], true), Ok(2 + 2 + 4 + 8 + 128)); // paliers, pas 2k
    let mut v = vec![64; 31]; v.extend([32, 16, 8, 4, 2, 1]);
    assert_eq!(MAX_BLOCK_PROOF_PARTIES, 4096);
    // Tout palier est pair : 4095 et 4097 sont inatteignables, les voisins reels sont 4094 et 4098.
    assert_eq!(sum(&v, false), Ok(4094)); assert_eq!(sum(&v, true), Ok(4096));
    v.push(1);
    assert_eq!(sum(&v, false), Ok(4096)); assert_eq!(sum(&v, true), Err("block proof budget exceeded"));
    assert_eq!(sum(&[64; 32], false), Ok(4096)); assert_eq!(sum(&[64; 32], true), Err("block proof budget exceeded"));
    assert_eq!(sum(&[0], false), Err("invalid output count")); assert_eq!(sum(&[65], false), Err("invalid output count"));
}
#[test]
fn budget_dans_le_bloc_avant_tout_calcul_couteux() {
    assert_eq!(MAX_TRANSACTIONS, 64);
    let mut ks = vec![64; 31]; ks.extend([32, 16, 8, 4, 2, 1]);
    let mut b = template(&reference(), pk(40), &sc(3), vec![]);
    b.transactions = ks.iter().enumerate().map(|(i, k)| dummy(i as u16, *k)).collect();
    b.validate_structure().unwrap(); // exact : 4096
    // Le controle passe AVANT les identifiants de sorties : ils sont faux ici et ne sont jamais lus.
    let mut over = b.clone(); over.transactions.push(dummy(99, 1));
    for t in &mut over.transactions { t.output_ids.clear(); t.signatures.clear(); }
    assert_eq!(over.validate_structure(), Err("block proof budget exceeded"));
    assert_eq!(over.seal(), Err("block proof budget exceeded")); // le mineur obeit a la meme regle
    // Refus par le vrai consensus, etat intact.
    let mut s = reference(); let mut late = over.clone();
    late.hash = [0; 32]; // travail suffisant quelle que soit la cible
    assert_eq!(s.apply_block(&late, late.timestamp), Err("block proof budget exceeded"));
    assert_eq!(s, reference());
}
/// B-04 : 37 vraies depenses (31x64 sorties, puis 32, 16, 8, 4, 2, 1), somme des paliers 4 094 + 2 = 4 096.
struct Plafond { avant: ConsensusState, bloc: Block, de_trop: SignedTransaction }
fn plafond() -> &'static Plafond {
    static P: OnceLock<Plafond> = OnceLock::new();
    P.get_or_init(|| {
        let c = chain(); let mut s = c.mature.clone();
        // Eventail : 64 sorties mures d'un seul coup, toutes a sk(17).
        let mut outs = Vec::new(); let mut rest = c.blind;
        for i in 0..64 { let b = if i == 63 { rest } else { random_blinding() }; rest -= b; outs.push((pk(17), 50 * UNIT / 64, b)); }
        let fan = pay(&sk(17), c.first, &outs, 0); let ids = fan.output_ids.clone();
        let mut b = template(&s, pk(40), &sc(3), vec![fan]); mine(&mut b); s.apply_block(&b, b.timestamp).unwrap();
        let spend = |i: usize, k: usize| {
            let (total, mut rest) = (outs[i].1, outs[i].2); let mut v = Vec::new();
            for j in 0..k {
                let last = j + 1 == k; let b = if last { rest } else { random_blinding() }; rest -= b;
                v.push((pk(50), if last { total - (total / k as u64) * (k as u64 - 1) } else { total / k as u64 }, b));
            }
            pay(&sk(17), ids[i], &v, 0)
        };
        let mut ks = vec![64usize; 31]; ks.extend([32, 16, 8, 4, 2, 1]);
        let txs = ks.iter().enumerate().map(|(i, k)| spend(i, *k)).collect();
        let mut bloc = template(&s, pk(41), &sc(3), txs); mine(&mut bloc);
        Plafond { avant: s, bloc, de_trop: spend(37, 1) }
    })
}
#[test]
fn bloc_reel_au_plafond_accepte_et_au_dela_refuse() {
    let p = plafond();
    let parties = |b: &Block| b.transactions.iter().map(|t| agreg01::party_count(t.intent.outputs.len()).unwrap()).sum::<usize>() + 2;
    assert_eq!((p.bloc.transactions.len(), parties(&p.bloc)), (37, 4096));
    let octets = encode_block(&p.bloc).unwrap();
    assert_eq!(octets.len(), 245_626);
    let relu = decode_block(&octets).unwrap();
    let mut s = p.avant.clone(); s.apply_block(&relu, relu.timestamp).unwrap();
    assert_eq!(s.ledger().unspent_count(), p.avant.ledger().unspent_count() - 37 + (31 * 64 + 63) + 1);
    // Une depense de plus, elle-meme VALIDE seule dans un bloc : 4 098, refus sans mutation.
    let mut seul = template(&p.avant, pk(41), &sc(3), vec![p.de_trop.clone()]); mine(&mut seul);
    p.avant.clone().apply_block(&seul, seul.timestamp).unwrap();
    let mut trop = p.bloc.clone(); trop.transactions.push(p.de_trop.clone());
    assert_eq!(parties(&trop), 4098);
    assert_eq!(trop.seal(), Err("block proof budget exceeded"));
    trop.hash = [0; 32]; // travail suffisant : seul le budget peut refuser
    let mut s = p.avant.clone();
    assert_eq!(s.apply_block(&trop, trop.timestamp), Err("block proof budget exceeded"));
    assert_eq!(s, p.avant);
    // Codec : meme bloc avec cette transaction inseree dans les octets, compteur 38.
    let net = 9 + 128 + 4 + NETWORK.len(); let un = encode_block(&seul).unwrap();
    let tx = &un[net + 4..net + 4 + 1046];
    let fin = octets.len() - (4 + 1 + 32 + 64 + 4 + 736 + 32); // ancres (0) puis coinbase
    assert_eq!(&octets[fin..fin + 5], &[0, 0, 0, 0, 1]);
    let mut f = octets[..net].to_vec(); f.extend_from_slice(&38u32.to_le_bytes());
    f.extend_from_slice(&octets[net + 4..fin]); f.extend_from_slice(tx);
    // La 38e transaction epuise le budget (4 096) ; le coinbase est refuse SUR SON OCTET DE PRESENCE.
    let jusqu_aux_ancres = [f.as_slice(), &[0; 4]].concat();
    assert!(matches!(decode_block(&jusqu_aux_ancres), Err(CodecError::Truncated)));
    assert!(matches!(decode_block(&[jusqu_aux_ancres.as_slice(), &[1]].concat()), Err(CodecError::Limit)));
    assert!(matches!(decode_block(&[f.as_slice(), &octets[fin..]].concat()), Err(CodecError::Limit)));
    // Temoin : au plafond exact, le meme arret apres l'octet de presence n'est qu'une troncature.
    assert!(matches!(decode_block(&octets[..fin + 5]), Err(CodecError::Truncated)));
}
#[test]
fn codec_refuse_budget_longueurs_et_formats_etrangers_avant_lecture() {
    let mut b = template(&reference(), pk(40), &sc(3), vec![dummy(1, 2)]); mine(&mut b);
    let good = encode_block(&b).unwrap();
    let d = decode_block(&good).unwrap();
    assert_eq!(d.canonical_bytes().unwrap(), b.canonical_bytes().unwrap());
    assert_eq!(&good[..9], b"NOVBAGR1\x04");
    for (magic, v) in [(b"NOVBCOD1", 3u8), (b"NOVBCOD1", 4), (b"NOVBAGR1", 3)] {
        let mut f = good.clone(); f[..8].copy_from_slice(magic); f[8] = v; assert!(decode_block(&f).is_err());
    }
    let net = 9 + 128 + 4 + NETWORK.len();
    let outs = net + 4 + 4 + NETWORK.len() + 4 + 4 + 32; // nb tx, reseau, version, entrees
    assert_eq!(&good[outs..outs + 4], &2u32.to_le_bytes());
    for k in [0u32, 65, u32::MAX] { // nombre de sorties hors bornes : refuse sur les 4 octets annonces
        let mut f = good[..outs + 4].to_vec(); f[outs..].copy_from_slice(&k.to_le_bytes());
        assert!(matches!(decode_block(&f), Err(CodecError::Limit)), "{k}");
    }
    let plen = outs + 4 + 2 * 64;
    assert_eq!(&good[plen..plen + 4], &800u32.to_le_bytes());
    for n in [0u32, 736, 799, 801, 1120, 65536, u32::MAX] {
        let mut f = good.clone(); f[plen..plen + 4].copy_from_slice(&n.to_le_bytes());
        assert!(matches!(decode_block(&f), Err(CodecError::Format)), "{n}");
    }
    for i in 9 + 128..good.len() { let mut f = good.clone(); f[i] ^= 0x40; assert!(decode_block(&f).is_err(), "octet {i}"); }
    // 33 transactions annoncant 64 sorties : la 33e depasse le budget des son compteur, flux coupe juste apres.
    let one = { let mut x = template(&reference(), pk(40), &sc(3), vec![dummy(1, 64)]); x.seal().unwrap(); encode_block(&x).unwrap() };
    let start = net + 4; let size = 4 + NETWORK.len() + 4 + 4 + 32 + 4 + 64 * 64 + 4 + 1120 + 8 + 4 + 64 * 32 + 4 + 64;
    let tx = &one[start..start + size];
    let mut f = one[..net].to_vec(); f.extend_from_slice(&33u32.to_le_bytes());
    for _ in 0..32 { f.extend_from_slice(tx); }
    f.extend_from_slice(&tx[..4 + NETWORK.len() + 4 + 4 + 32 + 4]);
    assert!(matches!(decode_block(&f), Err(CodecError::Limit)));
    f.truncate(f.len() - 4); // sans ce compteur : simple troncature, donc le refus precedent est bien le budget
    assert!(matches!(decode_block(&f), Err(CodecError::Truncated)));
}
#[test]
fn versions_de_bloc_disjointes_des_autres_profils() {
    assert_eq!((VERSION, ANCHOR_BLOCK_VERSION), (6, 7)); // D01 : 3 et 4 ; 2a : 4 et 5
    let b = template(&reference(), pk(40), &sc(3), vec![]);
    for v in (0..12u32).filter(|v| *v != 6 && *v != 7) { let mut x = b.clone(); x.version = v; assert_eq!(x.validate_structure(), Err("invalid block version")); }
    let mut a = b.clone(); a.enable_anchors().unwrap(); a.add_anchor([11; 32]).unwrap(); mine(&mut a);
    reference().apply_block(&decode_block(&encode_block(&a).unwrap()).unwrap(), a.timestamp).unwrap();
    // Un bloc ancre 7 ne peut pas etre relu comme bloc normal 6.
    let mut x = a.clone(); x.version = VERSION; assert_eq!(x.validate_structure(), Err("anchors forbidden in legacy block"));
}

/// Mesures B-04 du VRAI bloc a 4 096, a lancer seules : --release -- --ignored --nocapture --test-threads=1
#[test]
#[ignore]
fn mesure_bloc_reel_au_plafond() {
    use std::time::Instant;
    let p = plafond(); let octets = encode_block(&p.bloc).unwrap();
    let mut s = p.avant.clone(); s.apply_block(&p.bloc, p.bloc.timestamp).unwrap(); // generateurs deja construits
    for essai in 1..=3 {
        let t = Instant::now(); let e = encode_block(&p.bloc).unwrap(); let enc = t.elapsed(); assert_eq!(e, octets);
        let t = Instant::now(); let d = decode_block(&octets).unwrap(); let dec = t.elapsed();
        let mut s = p.avant.clone(); let t = Instant::now(); s.apply_block(&d, d.timestamp).unwrap(); let app = t.elapsed();
        let t = Instant::now();
        for tx in &p.bloc.transactions { verify_outputs(&tx.intent.outputs, &tx.intent.range_proof).unwrap(); }
        let cb = p.bloc.coinbase.as_ref().unwrap(); verify_outputs(std::slice::from_ref(&cb.output), &cb.range_proof).unwrap();
        println!("MESURE essai={essai} octets={} encodage={enc:?} decodage={dec:?} apply_block={app:?} dont_preuves_seules={:?}", octets.len(), t.elapsed());
    }
}
