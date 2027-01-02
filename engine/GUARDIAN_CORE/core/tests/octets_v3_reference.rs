//! AGREG01 2b : octets, identifiants et hachages des profils SANS preuve agregee, identiques a la
//! base DOMAINE01 acceptee. Les constantes ont ete produites par ce meme test compile sur D01.
#![cfg(not(feature = "preuves_agregees"))]
#![cfg(not(feature = "hybride01"))] // ecrit pour les montants caches ; le profil HYBRIDE01 a ses propres tests
use ed25519_dalek::SigningKey;
use novbit_bulletproofs::{
    block::{Block, Coinbase}, block_codec_r1c11a::encode_block, crypto::sha256,
    difficulty::INITIAL_COMPACT, transaction::SignedTransaction,
    transaction_intent::{IntentOutput, TransactionIntent, NETWORK, VERSION},
};

fn out(n: u8) -> IntentOutput {
    IntentOutput { owner: [n; 32], commitment: [n + 1; 32], lower_proof: vec![n + 2; 672], upper_proof: vec![n + 3; 672] }
}
fn hashes() -> Vec<String> {
    let key = SigningKey::from_bytes(&[17; 32]);
    let mut tx = SignedTransaction::new(TransactionIntent {
        network: NETWORK.to_vec(), version: VERSION, inputs: vec![[1; 32], [2; 32]],
        outputs: vec![out(3), out(9)],
        range_proof: Vec::new(),
        fee: 100,
    }).unwrap();
    tx.sign(&[&key, &key]).unwrap();
    let mut blind = [0u8; 32]; blind[0] = 5;
    let mut all = vec![sha256(&tx.intent.canonical_bytes().unwrap()), tx.intent.intent_id().unwrap(),
        tx.output_ids[0], tx.output_ids[1], sha256(&tx.signing_bytes().unwrap()), sha256(&tx.signatures[0].to_bytes())];
    for anchored in [false, true] {
        let mut b = Block::new(94, [7; 32], 200_000, INITIAL_COMPACT);
        b.transactions.push(tx.clone());
        b.coinbase = Some(Coinbase { id: [0; 32], output: out(20),
            range_proof: Vec::new(),
            blinding: blind });
        if anchored { b.enable_anchors().unwrap(); b.add_anchor([11; 32]).unwrap(); }
        b.seal().unwrap();
        all.extend([b.hash, b.coinbase.as_ref().unwrap().id, b.merkle_root().unwrap(),
            sha256(&b.canonical_bytes().unwrap()), sha256(&encode_block(&b).unwrap())]);
    }
    all.iter().map(|h| h.iter().map(|x| format!("{x:02x}")).collect()).collect()
}
#[test]
fn octets_v3_identiques_a_la_base_d01() {
    let got = hashes();
    if std::env::var_os("NOVBIT_IMPRIME_OCTETS").is_some() { for h in &got { println!("OCTETS \"{h}\","); } return; }
    let expected: &[&str] = if cfg!(feature = "testnet_prive") { &[
        "361e356a3e5e1a94259113f2411f7a4ea6f1774984229fcf3bfb11a8cc99f1a2",
        "361e356a3e5e1a94259113f2411f7a4ea6f1774984229fcf3bfb11a8cc99f1a2",
        "25919829c56f844152b2ac225dfec000f40079f721c814df36591f6810b12921",
        "be0d61afd0cfba4c49094bbc4e1b781cad0d07aeb95b2c76d3de552b81ab472f",
        "eafdafb067a395fcb06620cab27fb6388159a0513d936497af8a3080c35e1f11",
        "f3cf4d994566df18ac7bea541097122320cbfd1f47c08af3be39a5124863e880",
        "69e5be1a24d2c36f5551a45159859f0bbd7dd71f4a927c4f3f5710a22125d4b8",
        "5acbc544dd60c9f1c20cc8a84e9b5bc36249577b3feb41ae9ae86aa7e8911b70",
        "a6be40f8749bfe470ef8707f016be9bf32644a3ff046e1dcd765b5feb05b3c13",
        "fd9f34900342529c8efa60a2b328992aa1a0f9a163f8930b7d01a8eef06307a3",
        "20e5e175b167c1400f20d303b5fae848e52a476d6a016fc484288684c6d1c9ee",
        "0fb7935e2c7a3d6e21b7a9ad861846c13718307b1d3bd2c575eadf1c1b8528d3",
        "40526b01d95d6937abc3e13bc19485d555f36138c53bd4d06ebaf12d59f810aa",
        "ca435485ab0fd783c504bd36f2e94aaf9a7f914eb15c080c790b4ef40564de58",
        "4bf01cc0ad1571dfa44b7a542537a8f17ca357561adfe1392a304d1aaeafc3c8",
        "f4497a7205654bc1321922701884c3838247251733c66fd5d0c6340ace4b73fc",
    ] } else { &[
        "56fd550a82d57824e854367b4715ec2152c38b3e888d3d1339fff4fde16cd673",
        "56fd550a82d57824e854367b4715ec2152c38b3e888d3d1339fff4fde16cd673",
        "1c044b79aa9ef3ed0792354289b4a394d9407b0df1fc3011a07877aac0a3b4bd",
        "c2fa80d4142fde2f138fff41f5c7857c62771fbf1d5691d59996e1281afad44e",
        "32e4ee23c4294f74d46431e173fc703a79a81a27f97e003052744b096de6021b",
        "7655132870af9f03abc0508b39045dc3969483028ebceaeca74ab920543682ff",
        "40cedda8ea6ed66d8a71d3f30a1bb41cdcb160e1c7337938f1fca6912bf1aae0",
        "a0c2aeccf564903fc3d55132516700a75f708023979eb3b74b47510255b0494e",
        "01b2c24c9b4db08eed24b7d6874f0635aeffb0ffc84a954d30ac330c6c2ab6d6",
        "31bc0fdb3b66e2783f3c4f861f240a445c0575cbb1d2c0a1043bf6949a34a876",
        "2d6ea6d527c729d7a83b1c3bb68107914f0f590ffc1172d2d0724d0eccaf6edd",
        "19287d248f57834bdfdef14b22b10595df6b3a2c0cc1f605729e888b629782cc",
        "907e7eccba52f1ff1755602b69393e36436c1b07a0d3b7850bcf5935178e0a0b",
        "74b6a4856f3244d9656a0e20b5355075373d905b40b76fa4d5e558ad50dcf806",
        "bd30e0e7da48e1b37b68cd9d3cb39ae302e7b4567b91a2f8acd3a914959f730c",
        "35c556a68ba8f567dac7f762a0ccd8da41e386bcd8a97ea272d42a74001b93ee",
    ] };
    assert_eq!(got, expected);
}
