use novbit_bulletproofs::difficulty::Work320;
use novbit_core_bridge::shield51_r1::*;

fn main() {
    let mut s=Shield51::new([1;32],100,Work320::from_u128(1000)).unwrap();

    assert_eq!(
        s.evaluate_payment(true,[1;32],6),
        SettlementDecision::Allowed
    );
    println!("SH51_CHECK_01_NORMAL_PAYMENT_ALLOWED");

    s.observe(ChainObservation {
        previous_tip:[1;32],
        new_tip:[2;32],
        previous_height:100,
        new_height:101,
        common_height:98,
        previous_work:Work320::from_u128(1000),
        new_work:Work320::from_u128(1100),
    }).unwrap();

    assert_eq!(s.required_confirmations(),Some(24));
    println!("SH51_CHECK_02_ADAPTIVE_CONFIRMATIONS");

    assert_eq!(
        s.evaluate_payment(true,[2;32],6),
        SettlementDecision::InsufficientConfirmations
    );
    println!("SH51_CHECK_03_UNSAFE_PAYMENT_REFUSED");

    assert_eq!(
        s.evaluate_payment(true,[2;32],24),
        SettlementDecision::Allowed
    );
    println!("SH51_CHECK_04_ADAPTIVE_PAYMENT_ALLOWED");

    s.observe(ChainObservation {
        previous_tip:[2;32],
        new_tip:[3;32],
        previous_height:101,
        new_height:102,
        common_height:95,
        previous_work:Work320::from_u128(1100),
        new_work:Work320::from_u128(1200),
    }).unwrap();

    assert_eq!(s.snapshot().risk,RiskLevel::Critical);
    println!("SH51_CHECK_05_CRITICAL_ALERT");

    assert_eq!(
        s.evaluate_payment(true,[3;32],10000),
        SettlementDecision::Suspended
    );
    println!("SH51_CHECK_06_SETTLEMENT_SUSPENDED");

    let before=s.snapshot();

    assert!(s.observe(ChainObservation {
        previous_tip:[3;32],
        new_tip:[4;32],
        previous_height:102,
        new_height:103,
        common_height:102,
        previous_work:Work320::from_u128(1200),
        new_work:Work320::from_u128(1199),
    }).is_err());

    assert_eq!(s.snapshot(),before);
    println!("SH51_CHECK_07_INVALID_OBSERVATION_REFUSED");

    s.observe(ChainObservation {
        previous_tip:[3;32],
        new_tip:[4;32],
        previous_height:102,
        new_height:103,
        common_height:102,
        previous_work:Work320::from_u128(1200),
        new_work:Work320::from_u128(1300),
    }).unwrap();

    assert!(s.snapshot().suspended);
    assert_eq!(s.snapshot().reorg_count,2);
    assert_eq!(s.snapshot().maximum_reorg_depth,6);

    println!("SH51_CHECK_08_ALERT_PRESERVED");
    println!("SH51_R1_FUNCTIONAL_OK");
}