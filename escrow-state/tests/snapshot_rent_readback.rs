//! AV-656: snapshot rent readback — test matrix.
//!
//! The rent-exempt deposit's destination was decided on-chain
//! since AV-222/AV-255 (`with_rent_payer` / `amend_rent_payer`,
//! paid by `close_vault` via `rent_recipient()`) but invisible in
//! `EscrowSnapshot`, so a keeper/indexer could not see who the
//! deposit goes to on close without replaying events or reading
//! the account directly. The snapshot tail now carries
//! `rent_payer` / `rent_recipient` as raw fields after
//! `delivery_late`.

use escrow_state::Escrow;

const ALICE: [u8; 32] = [0xAA; 32]; // initializer
const BOB: [u8; 32] = [0xBB; 32]; // taker
const PAYER: [u8; 32] = [0xCC; 32];
const NEW_PAYER: [u8; 32] = [0xDD; 32];
const AMOUNT: u64 = 1_000_000;
const T0: u64 = 1_700_000_000;

fn plain_funded() -> Escrow {
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, 0).unwrap();
    e.fund(ALICE, T0).unwrap();
    e
}

fn payer_funded() -> Escrow {
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, 0)
        .unwrap()
        .with_rent_payer(PAYER)
        .unwrap();
    e.fund(ALICE, T0).unwrap();
    e
}

#[test]
fn unbound_snapshot_reads_null_payer_and_initializer_recipient() {
    let snap = plain_funded().snapshot(T0);
    assert_eq!(snap.rent_payer, None);
    assert_eq!(snap.rent_recipient, ALICE);
    assert!(snap.to_json().contains(
        "\"rent_payer\":null,\"rent_recipient\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"settlement_mint\":null,\"settlement_mint_allowlist\":null,\"funding_start\":0,\"keeper_bounty_pool\":0,\"keeper_bounty_per_crank\":0,\"price_gate\":null,\"max_release_per_call\":0,\"credential_issuer\":null}"
    ));
}

#[test]
fn bound_payer_reads_back_in_both_fields() {
    let snap = payer_funded().snapshot(T0);
    assert_eq!(snap.rent_payer, Some(PAYER));
    assert_eq!(snap.rent_recipient, PAYER);
}

#[test]
fn amended_payer_reads_live_value() {
    let mut e = payer_funded();
    e.amend_rent_payer(ALICE, BOB, NEW_PAYER).unwrap();
    let snap = e.snapshot(T0);
    assert_eq!(snap.rent_payer, Some(NEW_PAYER));
    assert_eq!(snap.rent_recipient, NEW_PAYER);
}

#[test]
fn first_binding_via_amendment_reads_back() {
    let mut e = plain_funded();
    e.amend_rent_payer(ALICE, BOB, PAYER).unwrap();
    let snap = e.snapshot(T0);
    assert_eq!(snap.rent_payer, Some(PAYER));
    assert_eq!(snap.rent_recipient, PAYER);
}

#[test]
fn json_fields_follow_delivery_late_in_order() {
    let json = payer_funded().snapshot(T0).to_json();
    let tail = format!(
        "\"delivery_late\":false,\"rent_payer\":\"{}\",\"rent_recipient\":\"{}\",\"settlement_mint\":null,\"settlement_mint_allowlist\":null,\"funding_start\":0,\"keeper_bounty_pool\":0,\"keeper_bounty_per_crank\":0,\"price_gate\":null,\"max_release_per_call\":0,\"credential_issuer\":null}}",
        "cc".repeat(32),
        "cc".repeat(32)
    );
    assert!(
        json.ends_with(&tail),
        "tail mismatch: ...{}",
        &json[json.len().saturating_sub(200)..]
    );
}

#[test]
fn json_hex_is_lowercase_64_chars() {
    let json = payer_funded().snapshot(T0).to_json();
    for field in ["rent_payer", "rent_recipient"] {
        let needle = format!("\"{field}\":\"");
        let start = json.find(&needle).unwrap() + needle.len();
        let hex = &json[start..start + 64];
        assert_eq!(hex.len(), 64);
        assert!(
            hex.chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
            "{field} hex not lowercase: {hex}"
        );
        assert_eq!(&json[start + 64..start + 65], "\"");
    }
}

#[test]
fn binding_survives_release_in_snapshot() {
    let mut e = payer_funded();
    e.release(ALICE, T0 + 1, AMOUNT, None, BOB).unwrap();
    let snap = e.snapshot(T0 + 1);
    assert_eq!(snap.rent_payer, Some(PAYER));
    assert_eq!(snap.rent_recipient, PAYER);
}

#[test]
fn snapshot_is_pure_read_and_byte_stable() {
    let e = payer_funded();
    let first = e.snapshot(T0).to_json();
    let second = e.snapshot(T0).to_json();
    assert_eq!(first, second);
    assert_eq!(e.rent_payer(), Some(PAYER));
    assert_eq!(e.rent_recipient(), PAYER);
}

#[test]
fn recipient_is_payer_or_initializer_invariant() {
    for e in [plain_funded(), payer_funded()] {
        let snap = e.snapshot(T0);
        assert_eq!(snap.rent_recipient, snap.rent_payer.unwrap_or(ALICE));
        assert_eq!(snap.rent_recipient, e.rent_recipient());
    }
}
