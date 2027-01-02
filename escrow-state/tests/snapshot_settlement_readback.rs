//! AV-658: snapshot settlement readback — test matrix.
//!
//! The settlement denomination was decided on-chain since
//! AV-217/AV-218 (`with_settlement_mint` /
//! `with_settlement_mint_allowlist`, revised post-funding by the
//! dual-signed `amend_settlement_mint` /
//! `update_settlement_mint_allowlist` and enforced by
//! `release_with_settlement_rate`) but invisible in
//! `EscrowSnapshot`, so a keeper/indexer could not see the
//! settlement currency or the admitted currency set without
//! replaying events or reading the account directly. The
//! snapshot tail now carries `settlement_mint` /
//! `settlement_mint_allowlist` as raw fields after
//! `rent_recipient`.

use escrow_state::Escrow;

const ALICE: [u8; 32] = [0xAA; 32]; // initializer
const BOB: [u8; 32] = [0xBB; 32]; // taker
const SETTLE: [u8; 32] = [0x44; 32];
const OTHER: [u8; 32] = [0x55; 32];
const THIRD: [u8; 32] = [0x66; 32];
const AMOUNT: u64 = 1_000_000;
const T0: u64 = 1_700_000_000;

fn plain_funded() -> Escrow {
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, 0).unwrap();
    e.fund(ALICE, T0).unwrap();
    e
}

fn bound_funded() -> Escrow {
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, 0)
        .unwrap()
        .with_settlement_mint(SETTLE)
        .unwrap()
        .with_settlement_mint_allowlist(&[SETTLE, OTHER])
        .unwrap();
    e.fund(ALICE, T0).unwrap();
    e
}

#[test]
fn unbound_snapshot_reads_both_null() {
    let snap = plain_funded().snapshot(T0);
    assert_eq!(snap.settlement_mint, None);
    assert_eq!(snap.settlement_mint_allowlist, None);
    assert!(snap.to_json().ends_with(
        "\"settlement_mint\":null,\"settlement_mint_allowlist\":null,\"funding_start\":0,\"keeper_bounty_pool\":0,\"keeper_bounty_per_crank\":0,\"price_gate\":null,\"max_release_per_call\":0,\"credential_issuer\":null}"
    ));
}

#[test]
fn bound_mint_and_allowlist_read_back_exactly() {
    let snap = bound_funded().snapshot(T0);
    assert_eq!(snap.settlement_mint, Some(SETTLE));
    assert_eq!(snap.settlement_mint_allowlist, Some(vec![SETTLE, OTHER]));
}

#[test]
fn mint_only_and_allowlist_only_read_back_orthogonally() {
    let mut mint_only = Escrow::initialize(ALICE, BOB, AMOUNT, 0)
        .unwrap()
        .with_settlement_mint(SETTLE)
        .unwrap();
    mint_only.fund(ALICE, T0).unwrap();
    let snap = mint_only.snapshot(T0);
    assert_eq!(snap.settlement_mint, Some(SETTLE));
    assert_eq!(snap.settlement_mint_allowlist, None);

    let mut list_only = Escrow::initialize(ALICE, BOB, AMOUNT, 0)
        .unwrap()
        .with_settlement_mint_allowlist(&[OTHER, THIRD])
        .unwrap();
    list_only.fund(ALICE, T0).unwrap();
    let snap = list_only.snapshot(T0);
    assert_eq!(snap.settlement_mint, None);
    assert_eq!(snap.settlement_mint_allowlist, Some(vec![OTHER, THIRD]));
}

#[test]
fn updated_allowlist_reads_live_value_and_empty_clears_to_null() {
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, 0)
        .unwrap()
        .with_dual_sig()
        .unwrap()
        .with_settlement_mint(SETTLE)
        .unwrap()
        .with_settlement_mint_allowlist(&[SETTLE, OTHER])
        .unwrap();
    // Dual-sig escrows fund only from Activated (both parties).
    e.activate(ALICE).unwrap();
    e.activate(BOB).unwrap();
    e.fund(ALICE, T0).unwrap();

    // Dual-signed revision: the snapshot reads the live list.
    e.update_settlement_mint_allowlist(ALICE, BOB, &[THIRD])
        .unwrap();
    let snap = e.snapshot(T0);
    assert_eq!(snap.settlement_mint, Some(SETTLE));
    assert_eq!(snap.settlement_mint_allowlist, Some(vec![THIRD]));

    // An empty table clears the restriction back to `None`
    // (the AV-157 empty-list convention), exported as `null`.
    e.update_settlement_mint_allowlist(ALICE, BOB, &[]).unwrap();
    let snap = e.snapshot(T0);
    assert_eq!(snap.settlement_mint_allowlist, None);
    assert!(snap
        .to_json()
        .ends_with("\"settlement_mint_allowlist\":null,\"funding_start\":0,\"keeper_bounty_pool\":0,\"keeper_bounty_per_crank\":0,\"price_gate\":null,\"max_release_per_call\":0,\"credential_issuer\":null}"));
}

#[test]
fn amended_settlement_mint_reads_live_value() {
    let mut e = bound_funded();
    e.amend_settlement_mint(ALICE, BOB, OTHER).unwrap();
    let snap = e.snapshot(T0);
    assert_eq!(snap.settlement_mint, Some(OTHER));
    // The allowlist is untouched by the mint amendment.
    assert_eq!(snap.settlement_mint_allowlist, Some(vec![SETTLE, OTHER]));
}

#[test]
fn eight_mint_boundary_allowlist_reads_back_complete() {
    let mints: Vec<[u8; 32]> = (0..8u8).map(|i| [0x10 + i; 32]).collect();
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, 0)
        .unwrap()
        .with_settlement_mint(mints[0])
        .unwrap()
        .with_settlement_mint_allowlist(&mints)
        .unwrap();
    e.fund(ALICE, T0).unwrap();
    let snap = e.snapshot(T0);
    assert_eq!(snap.settlement_mint_allowlist, Some(mints));
}

#[test]
fn json_fields_follow_rent_recipient_with_lowercase_hex() {
    let json = bound_funded().snapshot(T0).to_json();
    let tail = format!(
        "\"rent_recipient\":\"{}\",\"settlement_mint\":\"{}\",\
         \"settlement_mint_allowlist\":[\"{}\",\"{}\"],\"funding_start\":0,\"keeper_bounty_pool\":0,\"keeper_bounty_per_crank\":0,\"price_gate\":null,\"max_release_per_call\":0,\"credential_issuer\":null}}",
        "aa".repeat(32),
        "44".repeat(32),
        "44".repeat(32),
        "55".repeat(32)
    );
    assert!(
        json.ends_with(&tail),
        "tail mismatch: ...{}",
        &json[json.len().saturating_sub(320)..]
    );
    // Every exported mint hex is exactly 64 lowercase chars.
    for field in ["settlement_mint", "settlement_mint_allowlist"] {
        let needle = format!("\"{field}\":");
        let start = json.find(&needle).unwrap() + needle.len();
        let hex_start = json[start..].find('"').unwrap() + start + 1;
        let hex = &json[hex_start..hex_start + 64];
        assert_eq!(hex.len(), 64);
        assert!(
            hex.chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
            "{field} hex not lowercase: {hex}"
        );
        assert_eq!(&json[hex_start + 64..hex_start + 65], "\"");
    }
}

#[test]
fn snapshot_is_pure_read_and_byte_stable() {
    let e = bound_funded();
    let first = e.snapshot(T0).to_json();
    let second = e.snapshot(T0).to_json();
    assert_eq!(first, second);
    assert_eq!(e.settlement_mint(), Some(SETTLE));
    assert_eq!(
        e.settlement_mint_allowlist()
            .map(|list| list.as_slice().to_vec()),
        Some(vec![SETTLE, OTHER])
    );
}
