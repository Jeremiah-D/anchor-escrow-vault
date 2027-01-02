//! AV-661: snapshot funding-window / keeper-bounty readback.
//!
//! The funding-open instant (`with_funding_start`, revised
//! pre-funding by the dual-signed `amend_funding_start`) and
//! the keeper bounty terms (`with_keeper_bounty`, revised by
//! `amend_keeper_bounty_per_crank` / `top_up_keeper_bounty`
//! and drawn down by `crank_expired`) were decided on-chain
//! but invisible in `EscrowSnapshot` — yet the keeper is the
//! bounty pool's consumer and the funding window is its
//! `fund` scheduling input. The snapshot tail now carries
//! `funding_start` / `keeper_bounty_pool` /
//! `keeper_bounty_per_crank` as raw fields after
//! `settlement_mint_allowlist`.

use escrow_state::Escrow;

const ALICE: [u8; 32] = [0xAA; 32]; // initializer
const BOB: [u8; 32] = [0xBB; 32]; // taker
const KEEPER: [u8; 32] = [0xCC; 32];
const AMOUNT: u64 = 1_000_000;
const T0: u64 = 1_700_000_000;
const START: u64 = T0 - 100;
const EXPIRES: u64 = T0 + 1_000;
const POOL: u64 = 50_000;
const PER_CRANK: u64 = 7_500;

fn configured_funded() -> Escrow {
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES)
        .unwrap()
        .with_funding_start(START)
        .unwrap()
        .with_keeper_bounty(POOL, PER_CRANK)
        .unwrap();
    e.fund(ALICE, T0).unwrap();
    e
}

#[test]
fn unconfigured_snapshot_reads_all_zero() {
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES).unwrap();
    e.fund(ALICE, T0).unwrap();
    let snap = e.snapshot(T0);
    assert_eq!(snap.funding_start, 0);
    assert_eq!(snap.keeper_bounty_pool, 0);
    assert_eq!(snap.keeper_bounty_per_crank, 0);
}

#[test]
fn configured_terms_read_back_exactly() {
    let snap = configured_funded().snapshot(T0);
    assert_eq!(snap.funding_start, START);
    assert_eq!(snap.keeper_bounty_pool, POOL);
    assert_eq!(snap.keeper_bounty_per_crank, PER_CRANK);
}

#[test]
fn amended_funding_start_reads_live_window_and_zero_clears() {
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES)
        .unwrap()
        .with_funding_start(START)
        .unwrap();
    e.amend_funding_start(ALICE, BOB, T0 + 500).unwrap();
    assert_eq!(e.snapshot(T0).funding_start, T0 + 500);
    // Clearing back to the no-window sentinel reads as 0.
    e.amend_funding_start(ALICE, BOB, 0).unwrap();
    assert_eq!(e.snapshot(T0).funding_start, 0);
}

#[test]
fn amended_per_crank_reads_live_and_pool_untouched() {
    let mut e = configured_funded();
    e.amend_keeper_bounty_per_crank(ALICE, BOB, 9_000).unwrap();
    let snap = e.snapshot(T0);
    assert_eq!(snap.keeper_bounty_per_crank, 9_000);
    assert_eq!(snap.keeper_bounty_pool, POOL);
    assert_eq!(snap.funding_start, START);
}

#[test]
fn topped_up_pool_reads_live_accumulation() {
    let mut e = configured_funded();
    e.top_up_keeper_bounty(KEEPER, 12_345).unwrap();
    let snap = e.snapshot(T0);
    assert_eq!(snap.keeper_bounty_pool, POOL + 12_345);
    assert_eq!(snap.keeper_bounty_per_crank, PER_CRANK);
}

#[test]
fn crank_payout_debits_pool_in_snapshot() {
    let mut e = configured_funded();
    let (_, _, _, bounty) = e.crank_expired(KEEPER, EXPIRES, None).unwrap();
    assert_eq!(bounty, PER_CRANK);
    let snap = e.snapshot(EXPIRES);
    assert_eq!(snap.keeper_bounty_pool, POOL - PER_CRANK);
    assert_eq!(snap.keeper_bounty_per_crank, PER_CRANK);
    assert_eq!(snap.funding_start, START);
}

#[test]
fn json_fields_follow_settlement_allowlist_in_order() {
    let json = configured_funded().snapshot(T0).to_json();
    let tail = format!(
        "\"settlement_mint_allowlist\":null,\"funding_start\":{START},\
         \"keeper_bounty_pool\":{POOL},\"keeper_bounty_per_crank\":{PER_CRANK},\"price_gate\":null,\"max_release_per_call\":0,\"credential_issuer\":null}}"
    );
    assert!(
        json.ends_with(&tail),
        "tail mismatch: ...{}",
        &json[json.len().saturating_sub(200)..]
    );
}

#[test]
fn snapshot_is_pure_read_and_byte_stable() {
    let e = configured_funded();
    let first = e.snapshot(T0);
    let second = e.snapshot(T0);
    assert_eq!(first.to_json(), second.to_json());
    // The pure read moved nothing: live getters agree after.
    assert_eq!(e.funding_start(), START);
    assert_eq!(e.keeper_bounty_pool(), POOL);
    assert_eq!(e.keeper_bounty_per_crank(), PER_CRANK);
}
