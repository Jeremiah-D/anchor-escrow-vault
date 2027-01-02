//! AV-664: snapshot per-call release-cap readback.
//!
//! `funding_start` and the keeper-bounty terms already rode
//! `EscrowSnapshot` (AV-661), but `max_release_per_call`
//! (`with_max_release_per_call`, revised by the dual-signed
//! `update_release_cap`) was invisible in the export — a
//! keeper could see `remaining`/`claimable` yet not the
//! per-call maximum, so sizing split payouts meant probing
//! for `ReleaseExceedsCap` (code 316). The snapshot tail now
//! carries `max_release_per_call` as a raw field after
//! `price_gate` (`0` = never configured, never null).

use escrow_state::{Escrow, EscrowError};

const ALICE: [u8; 32] = [0xAA; 32]; // initializer
const BOB: [u8; 32] = [0xBB; 32]; // taker
const AMOUNT: u64 = 1_000;
const T0: u64 = 1_700_000_000;
const EXPIRES: u64 = T0 + 1_000;
const CAP: u64 = 600;

fn capped_funded() -> Escrow {
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES)
        .unwrap()
        .with_max_release_per_call(CAP)
        .unwrap();
    e.fund(ALICE, T0).unwrap();
    e
}

#[test]
fn unconfigured_snapshot_reads_zero_and_json_zero() {
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES).unwrap();
    e.fund(ALICE, T0).unwrap();
    let snap = e.snapshot(T0);
    assert_eq!(snap.max_release_per_call, 0);
    assert!(
        snap.to_json()
            .ends_with("\"price_gate\":null,\"max_release_per_call\":0,\"credential_issuer\":null}"),
        "tail mismatch: ...{}",
        &snap.to_json()[snap.to_json().len().saturating_sub(120)..]
    );
}

#[test]
fn configured_cap_reads_back_exactly() {
    let snap = capped_funded().snapshot(T0);
    assert_eq!(snap.max_release_per_call, CAP);
    assert!(
        snap.to_json()
            .ends_with(&format!("\"max_release_per_call\":{CAP},\"credential_issuer\":null}}")),
        "tail mismatch"
    );
}

#[test]
fn dual_signed_update_reads_live_cap() {
    let mut e = capped_funded();
    e.update_release_cap(ALICE, BOB, 250).unwrap();
    assert_eq!(e.snapshot(T0).max_release_per_call, 250);
}

#[test]
fn zero_cap_install_refused_and_snapshot_stays_zero() {
    let e = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES).unwrap();
    assert_eq!(
        e.with_max_release_per_call(0).err(),
        Some(EscrowError::AmountMismatch)
    );
    let plain = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES).unwrap();
    assert_eq!(plain.snapshot(T0).max_release_per_call, 0);
}

#[test]
fn funded_install_refused_and_snapshot_unchanged() {
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES).unwrap();
    e.fund(ALICE, T0).unwrap();
    assert_eq!(
        e.with_max_release_per_call(CAP).err(),
        Some(EscrowError::InvalidStateTransition)
    );
    let mut plain = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES).unwrap();
    plain.fund(ALICE, T0).unwrap();
    assert_eq!(plain.snapshot(T0).max_release_per_call, 0);
}

#[test]
fn json_field_follows_price_gate_in_order() {
    let json = capped_funded().snapshot(T0).to_json();
    let price_pos = json.find("\"price_gate\":").unwrap();
    let cap_pos = json.find("\"max_release_per_call\":").unwrap();
    assert!(cap_pos > price_pos);
    assert!(json.ends_with(&format!(
        "\"price_gate\":null,\"max_release_per_call\":{CAP},\"credential_issuer\":null}}"
    )));
}

#[test]
fn snapshot_is_pure_read_and_byte_stable() {
    let e = capped_funded();
    let first = e.snapshot(T0);
    let second = e.snapshot(T0);
    assert_eq!(first.to_json(), second.to_json());
    assert_eq!(e.max_release_per_call(), CAP);
}

#[test]
fn snapshot_cap_matches_release_gate() {
    let mut e = capped_funded();
    let cap = e.snapshot(T0).max_release_per_call;
    // One unit over the snapshot cap refuses with code 316.
    assert_eq!(
        e.release(ALICE, T0 + 100, cap + 1, None, BOB),
        Err(EscrowError::ReleaseExceedsCap)
    );
    assert_eq!(EscrowError::ReleaseExceedsCap.code(), 316);
    // Exactly at the snapshot cap settles.
    assert_eq!(
        e.release(ALICE, T0 + 100, cap, None, BOB).unwrap(),
        (cap, 0)
    );
}
