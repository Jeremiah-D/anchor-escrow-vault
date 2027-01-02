//! AV-655: snapshot delivery readback — test matrix.
//!
//! The delivery terms (deadline, late-penalty rate, confirmed/late
//! stamps) were priced on-chain since AV-216/AV-639 but invisible
//! in `EscrowSnapshot`, so a keeper/indexer had to replay events or
//! read the account directly. The snapshot tail now carries
//! `delivery_deadline_at` / `late_delivery_penalty_bps` /
//! `delivery_confirmed` / `delivery_late` as raw fields (no derived
//! at-relative quantities), after `twap_gate`.

use escrow_state::Escrow;

const ALICE: [u8; 32] = [0xAA; 32]; // initializer
const BOB: [u8; 32] = [0xBB; 32]; // taker
const AMOUNT: u64 = 1_000_000;
const T0: u64 = 1_700_000_000;
const DEADLINE: u64 = T0 + 86_400;
const RATE_BPS: u16 = 250;

fn plain_funded() -> Escrow {
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, 0).unwrap();
    e.fund(ALICE, T0).unwrap();
    e
}

fn delivery_funded() -> Escrow {
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, 0)
        .unwrap()
        .with_delivery_deadline(DEADLINE)
        .unwrap()
        .with_late_delivery_penalty_bps(RATE_BPS)
        .unwrap();
    e.fund(ALICE, T0).unwrap();
    e
}

#[test]
fn unconfigured_snapshot_reads_null_zero_false_false() {
    let snap = plain_funded().snapshot(T0);
    assert_eq!(snap.delivery_deadline_at, None);
    assert_eq!(snap.late_delivery_penalty_bps, 0);
    assert!(!snap.delivery_confirmed);
    assert!(!snap.delivery_late);
    assert!(snap.to_json().contains(
        "\"delivery_deadline_at\":null,\"late_delivery_penalty_bps\":0,\
         \"delivery_confirmed\":false,\"delivery_late\":false,\"rent_payer\":null"
    ));
}

#[test]
fn configured_terms_read_back_exactly() {
    let snap = delivery_funded().snapshot(T0);
    assert_eq!(snap.delivery_deadline_at, Some(DEADLINE));
    assert_eq!(snap.late_delivery_penalty_bps, RATE_BPS);
    assert!(!snap.delivery_confirmed);
    assert!(!snap.delivery_late);
}

#[test]
fn on_time_confirmation_reads_confirmed_not_late() {
    let mut e = delivery_funded();
    // Exactly at the deadline is on time (strict-after rule).
    e.confirm_delivery_at(BOB, DEADLINE).unwrap();
    let snap = e.snapshot(DEADLINE);
    assert!(snap.delivery_confirmed);
    assert!(!snap.delivery_late);
    assert_eq!(snap.delivery_deadline_at, Some(DEADLINE));
}

#[test]
fn late_confirmation_stamps_late_and_keeps_rate() {
    let mut e = delivery_funded();
    e.confirm_delivery_at(BOB, DEADLINE + 1).unwrap();
    let snap = e.snapshot(DEADLINE + 1);
    assert!(snap.delivery_confirmed);
    assert!(snap.delivery_late);
    assert_eq!(snap.late_delivery_penalty_bps, RATE_BPS);
    assert!(snap
        .to_json()
        .contains("\"delivery_confirmed\":true,\"delivery_late\":true,\"rent_payer\":null"));
}

#[test]
fn amended_terms_read_live_values() {
    let mut e = delivery_funded();
    e.amend_delivery_deadline(ALICE, BOB, DEADLINE + 3_600)
        .unwrap();
    e.amend_late_delivery_penalty_bps(ALICE, BOB, 500).unwrap();
    let snap = e.snapshot(T0);
    assert_eq!(snap.delivery_deadline_at, Some(DEADLINE + 3_600));
    assert_eq!(snap.late_delivery_penalty_bps, 500);
    assert!(!snap.delivery_confirmed);
    assert!(!snap.delivery_late);
}

#[test]
fn json_fields_follow_twap_gate_in_order() {
    let json = delivery_funded().snapshot(T0).to_json();
    let tail = format!(
        "\"twap_gate\":null,\"delivery_deadline_at\":{DEADLINE},\
         \"late_delivery_penalty_bps\":{RATE_BPS},\
         \"delivery_confirmed\":false,\"delivery_late\":false,\"rent_payer\":null,\
         \"rent_recipient\":\"{}\",\"settlement_mint\":null,\
         \"settlement_mint_allowlist\":null,\"funding_start\":0,\"keeper_bounty_pool\":0,\"keeper_bounty_per_crank\":0,\"price_gate\":null,\"max_release_per_call\":0,\"credential_issuer\":null}}",
        "aa".repeat(32)
    );
    assert!(
        json.ends_with(&tail),
        "tail mismatch: ...{}",
        &json[json.len().saturating_sub(200)..]
    );
}

#[test]
fn snapshot_is_pure_read_and_byte_stable() {
    let mut e = delivery_funded();
    e.confirm_delivery_at(BOB, DEADLINE + 60).unwrap();
    let first = e.snapshot(DEADLINE + 60).to_json();
    let second = e.snapshot(DEADLINE + 60).to_json();
    assert_eq!(first, second);
    // The reads changed nothing on the escrow itself.
    assert_eq!(e.delivery_deadline_at(), Some(DEADLINE));
    assert_eq!(e.late_delivery_penalty_bps(), RATE_BPS);
    assert!(e.delivery_confirmed());
    assert!(e.delivery_late());
}
