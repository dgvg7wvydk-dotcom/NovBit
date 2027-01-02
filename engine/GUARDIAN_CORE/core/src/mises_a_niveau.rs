//! Coordinated protocol upgrades. One table, compiled in the program, the same for everybody: from height H, these rules.
//! - A block must carry exactly the version of its height. An old node therefore stops at H with a clear reason, instead of following another chain.
//! - Rules are only ever ADDED at a future height. The past is always judged with the rules of its own time: replaying the chain needs every line.
//! - Coins are never touched by an upgrade. Output type 1 stays spendable for ever with its own rule.
//! - No vote, no local option, no message can change this table: only a new published program, installed before H.
use crate::transaction_intent::VERSION;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Regles {
    /// First height judged with this line.
    pub depuis: u64,
    /// Block version; `version + 1` is the same block with anchors.
    pub version: u32,
    /// Difficulty: false = window of 10 blocks, true = ASERT.
    pub asert: bool,
    pub nom: &'static str,
}

/// LABORATORY calendar. Height 2 000 is a rehearsal of an upgrade on the laboratory chain, not a decision for any public network.
pub const CALENDRIER: &[Regles] = &[
    Regles { depuis: 1, version: VERSION, asert: false, nom: "hybride01" },
    Regles { depuis: 2_000, version: VERSION + 2, asert: true, nom: "asert" },
];

/// Checked when compiling: heights and versions strictly increase, versions never collide with an anchored one, a rule once active stays.
const _: () = {
    assert!(CALENDRIER[0].depuis == 1);
    let mut i = 1;
    while i < CALENDRIER.len() {
        assert!(CALENDRIER[i].depuis > CALENDRIER[i - 1].depuis && CALENDRIER[i].version >= CALENDRIER[i - 1].version + 2);
        assert!(CALENDRIER[i].asert || !CALENDRIER[i - 1].asert);
        i += 1;
    }
};

pub fn regles(hauteur: u64) -> &'static Regles { CALENDRIER.iter().rev().find(|r| r.depuis <= hauteur).unwrap_or(&CALENDRIER[0]) }
pub fn suivante(hauteur: u64) -> Option<&'static Regles> { CALENDRIER.iter().find(|r| r.depuis > hauteur) }
/// First height judged by ASERT.
pub fn debut_asert() -> u64 { CALENDRIER.iter().find(|r| r.asert).map_or(u64::MAX, |r| r.depuis) }
/// Reason shown to the operator. A version above everything known means: this program is too old.
pub fn controler_version(hauteur: u64, version: u32) -> Result<(), &'static str> {
    let r = regles(hauteur);
    if version == r.version || version == r.version + 1 { return Ok(()); }
    if CALENDRIER.iter().all(|r| version > r.version + 1) { return Err("block of a newer protocol: update required"); }
    Err("invalid block version")
}
