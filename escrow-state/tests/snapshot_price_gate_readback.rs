//! AV-663: snapshot spot price-gate readback.
//!
//! The TWAP gate terms already rode `EscrowSnapshot`
//! (`twap_gate`, AV-128), but the spot price gate
//! (`with_price_gate`, revised by the dual-signed
//! `amend_price_gate`) was invisible in the export — a
//! keeper/indexer could see the TWAP pricing input yet not
//! the direction / threshold / freshness bound
//! `release_price_gated` enforces. The snapshot tail now
//! carries `price_gate` as raw fields after
//! `keeper_bounty_per_crank`.

use escrow_state::{Escrow, EscrowError, PriceDirection, PriceGate};

const ALICE: [u8; 32] = [0xAA; 32]; // initializer
const BOB: [u8; 32] = [0xBB; 32]; // taker
const AMOUNT: u64 = 1_000_000;
const T0: u64 = 1_700_000_000;
const EXPIRES: u64 = T0 + 1_000;
const TARGET: u64 = 150_000_000;
const STALENESS: u64 = 120;

fn gate(direction: PriceDirection, target: u64, max_staleness_secs: u64) -> PriceGate {
    PriceGate {
        direction,
        target,
        max_staleness_secs,
    }
}

fn gated_funded() -> Escrow {
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES)
        .unwrap()
        .with_price_gate(gate(PriceDirection::AtOrAbove, TARGET, STALENESS))
        .unwrap();
    e.fund(ALICE, T0).unwrap();
    e
}

#[test]
fn unconfigured_snapshot_reads_none_and_json_null() {
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES).unwrap();
    e.fund(ALICE, T0).unwrap();
    let snap = e.snapshot(T0);
    assert_eq!(snap.price_gate, None);
    assert!(
        snap.to_json()
            .ends_with("\"keeper_bounty_per_crank\":0,\"price_gate\":null,\"max_release_per_call\":0,\"credential_issuer\":null}"),
        "tail mismatch: ...{}",
        &snap.to_json()[snap.to_json().len().saturating_sub(120)..]
    );
}

#[test]
fn at_or_above_gate_reads_back_exactly() {
    let snap = gated_funded().snapshot(T0);
    assert_eq!(snap.price_gate, Some((0, TARGET, STALENESS)));
}

#[test]
fn at_or_below_direction_encodes_as_one() {
    let e = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES)
        .unwrap()
        .with_price_gate(gate(PriceDirection::AtOrBelow, TARGET, STALENESS))
        .unwrap();
    assert_eq!(e.snapshot(T0).price_gate, Some((1, TARGET, STALENESS)));
}

#[test]
fn amended_gate_reads_live_terms() {
    let mut e = gated_funded();
    e.amend_price_gate(
        ALICE,
        BOB,
        gate(PriceDirection::AtOrBelow, TARGET + 1, STALENESS + 1),
    )
    .unwrap();
    assert_eq!(
        e.snapshot(T0).price_gate,
        Some((1, TARGET + 1, STALENESS + 1))
    );
}

#[test]
fn price_and_twap_gates_coexist_without_interference() {
    let e = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES)
        .unwrap()
        .with_price_gate(gate(PriceDirection::AtOrAbove, TARGET, STALENESS))
        .unwrap()
        .with_twap_gate_and_staleness(100, TARGET, PriceDirection::AtOrBelow, STALENESS)
        .unwrap();
    let snap = e.snapshot(T0);
    assert_eq!(snap.price_gate, Some((0, TARGET, STALENESS)));
    assert_eq!(snap.twap_gate, Some((1, TARGET, 100, STALENESS)));
}

#[test]
fn json_object_follows_keeper_bounty_per_crank() {
    let json = gated_funded().snapshot(T0).to_json();
    let tail = format!(
        "\"keeper_bounty_per_crank\":0,\"price_gate\":\
         {{\"direction\":0,\"target\":{TARGET},\"max_staleness_secs\":{STALENESS}}},\"max_release_per_call\":0,\"credential_issuer\":null}}"
    );
    assert!(
        json.ends_with(&tail),
        "tail mismatch: ...{}",
        &json[json.len().saturating_sub(200)..]
    );
}

#[test]
fn snapshot_is_pure_read_and_byte_stable() {
    let e = gated_funded();
    let first = e.snapshot(T0);
    let second = e.snapshot(T0);
    assert_eq!(first.to_json(), second.to_json());
    // The pure read moved nothing: the live gate agrees after.
    let live = e.price_gate().unwrap();
    assert_eq!(live.direction, PriceDirection::AtOrAbove);
    assert_eq!(live.target, TARGET);
    assert_eq!(live.max_staleness_secs, STALENESS);
}

#[test]
fn zero_target_install_refused_and_snapshot_stays_null() {
    let e = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES).unwrap();
    let refused = e.with_price_gate(gate(PriceDirection::AtOrAbove, 0, STALENESS));
    assert_eq!(refused.err(), Some(EscrowError::InvalidPriceGate));
    // A fresh ungated escrow still exports null — the refused
    // install left no gate behind to read.
    let plain = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES).unwrap();
    assert_eq!(plain.snapshot(T0).price_gate, None);
}
