//! AV-665: snapshot credential-gate issuer readback.
//!
//! `rent_payer` and `settlement_mint` already rode
//! `EscrowSnapshot` as `Option<[u8; 32]>` configuration
//! readbacks, but `credential_issuer` (`with_credential_gate`,
//! rotated by `rotate_credential_issuer`, removed by
//! `disable_credential_gate`) was absent — a keeper/indexer
//! could not tell from the snapshot whether release needs an
//! issuer credential, or whose, and had to probe on chain.
//! The snapshot tail now carries `credential_issuer` after
//! `max_release_per_call` (`None` / JSON `null` when no gate
//! is bound, the zero-key sentinel mapped away).

use escrow_state::{Escrow, EscrowError};

const ALICE: [u8; 32] = [0xAA; 32]; // initializer
const BOB: [u8; 32] = [0xBB; 32]; // taker
const ISSUER: [u8; 32] = [0xCD; 32];
const NEW_ISSUER: [u8; 32] = [0xEF; 32];
const PAYER: [u8; 32] = [0x99; 32];
const AMOUNT: u64 = 1_000;
const T0: u64 = 1_700_000_000;
const EXPIRES: u64 = T0 + 1_000;

fn gated_funded() -> Escrow {
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES)
        .unwrap()
        .with_credential_gate(ISSUER)
        .unwrap();
    e.fund(ALICE, T0).unwrap();
    e
}

#[test]
fn unbound_snapshot_reads_none_and_json_null() {
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES).unwrap();
    e.fund(ALICE, T0).unwrap();
    let snap = e.snapshot(T0);
    assert_eq!(snap.credential_issuer, None);
    assert!(
        snap.to_json()
            .ends_with("\"max_release_per_call\":0,\"credential_issuer\":null}"),
        "tail mismatch: ...{}",
        &snap.to_json()[snap.to_json().len().saturating_sub(120)..]
    );
}

#[test]
fn bound_issuer_reads_back_exactly_with_lowercase_hex() {
    let snap = gated_funded().snapshot(T0);
    assert_eq!(snap.credential_issuer, Some(ISSUER));
    let hex = "cd".repeat(32);
    assert_eq!(hex.len(), 64);
    assert!(
        snap.to_json()
            .ends_with(&format!("\"credential_issuer\":\"{hex}\"}}")),
        "tail mismatch"
    );
}

#[test]
fn dual_signed_rotation_reads_live_issuer() {
    let mut e = gated_funded();
    e.rotate_credential_issuer(ALICE, BOB, NEW_ISSUER).unwrap();
    assert_eq!(e.snapshot(T0).credential_issuer, Some(NEW_ISSUER));
}

#[test]
fn disable_returns_snapshot_to_none_and_null() {
    let mut e = gated_funded();
    e.disable_credential_gate(ALICE, BOB).unwrap();
    let snap = e.snapshot(T0);
    assert_eq!(snap.credential_issuer, None);
    assert!(snap.to_json().ends_with("\"credential_issuer\":null}"));
}

#[test]
fn zero_issuer_install_refused_and_snapshot_stays_null() {
    let e = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES).unwrap();
    assert_eq!(
        e.with_credential_gate([0u8; 32]).err(),
        Some(EscrowError::InvalidCredentialIssuer)
    );
    let plain = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES).unwrap();
    assert_eq!(plain.snapshot(T0).credential_issuer, None);
}

#[test]
fn json_field_follows_max_release_per_call_in_order() {
    let json = gated_funded().snapshot(T0).to_json();
    let cap_pos = json.find("\"max_release_per_call\":").unwrap();
    let issuer_pos = json.find("\"credential_issuer\":").unwrap();
    assert!(issuer_pos > cap_pos);
}

#[test]
fn snapshot_is_pure_read_and_byte_stable() {
    let e = gated_funded();
    let first = e.snapshot(T0);
    let second = e.snapshot(T0);
    assert_eq!(first.to_json(), second.to_json());
    assert_eq!(e.credential_issuer(), ISSUER);
}

#[test]
fn credential_and_rent_payer_coexist_without_interference() {
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES)
        .unwrap()
        .with_credential_gate(ISSUER)
        .unwrap()
        .with_rent_payer(PAYER)
        .unwrap();
    e.fund(ALICE, T0).unwrap();
    let snap = e.snapshot(T0);
    assert_eq!(snap.credential_issuer, Some(ISSUER));
    assert_eq!(snap.rent_payer, Some(PAYER));
}
