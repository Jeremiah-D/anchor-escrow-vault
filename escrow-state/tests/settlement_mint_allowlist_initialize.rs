//! AV-657: settlement-mint allowlist initial installation on
//! chain — `initialize_settlement_mint_allowlist(mints)` exposes
//! the AV-218 pure-logic builder
//! `Escrow::with_settlement_mint_allowlist` as an Anchor
//! instruction (vault mut + initializer Signer, following
//! `initialize_payout_allowlist` / `initialize_mint_allowlist`).
//! Until AV-657 the list could not be installed on chain before
//! funding, so the first list had to wait for the post-funding
//! dual-signed `update_settlement_mint_allowlist` — after the
//! taker had already funded without seeing the
//! settlement-currency constraint.
//!
//! The builder semantics pinned here are unchanged: installation
//! is `Uninitialized`-only, an empty list installs `None`
//! (allowlist off, the AV-157 convention), more than 8 entries,
//! a zero address, or a duplicate is
//! `InvalidSettlementMintAllowlist` (code 349) with nothing
//! written, installing after funding is
//! `InvalidStateTransition` (revising after funding is the
//! dual-signed update's job), and a paused escrow fails fast
//! (`Paused`). Configuration emits no indexer event.

use escrow_state::{
    settlement_rate_message, Escrow, EscrowError, EscrowState, SettlementRateAttestation,
    SigningKey,
};

fn init_key() -> SigningKey {
    SigningKey::from_seed([0x11; 32])
}

fn taker_key() -> SigningKey {
    SigningKey::from_seed([0x22; 32])
}

fn initializer() -> [u8; 32] {
    init_key().public_key()
}

fn taker() -> [u8; 32] {
    taker_key().public_key()
}

fn settle_mint() -> [u8; 32] {
    [0x44; 32]
}

fn other_mint() -> [u8; 32] {
    [0x55; 32]
}

fn unbound() -> Escrow {
    Escrow::initialize(initializer(), taker(), 1_000_000, 10_000).unwrap()
}

/// `n` distinct non-zero mints.
fn distinct_mints(n: usize) -> Vec<[u8; 32]> {
    (1..=n)
        .map(|i| {
            let mut m = [0u8; 32];
            m[0] = i as u8;
            m
        })
        .collect()
}

/// A dual-signed settlement-rate quote over the given terms.
fn quote(settle: [u8; 32]) -> SettlementRateAttestation {
    let mut attestation = SettlementRateAttestation {
        settle_mint: settle,
        numerator: 3,
        denominator: 2,
        expires_at: 2_000,
        initializer_signature: [0u8; 64],
        taker_signature: [0u8; 64],
    };
    let message = settlement_rate_message(&attestation);
    attestation.initializer_signature = init_key().sign(&message);
    attestation.taker_signature = taker_key().sign(&message);
    attestation
}

#[test]
fn install_two_mints_reads_back_exactly() {
    // AV-657: the successful install — bound while
    // Uninitialized, the list reads back exactly (order and
    // membership), and it survives funding.
    let mut e = unbound()
        .with_settlement_mint_allowlist(&[settle_mint(), other_mint()])
        .unwrap();
    assert_eq!(e.state(), EscrowState::Uninitialized);
    let list = e.settlement_mint_allowlist().unwrap();
    assert_eq!(list.as_slice(), &[settle_mint(), other_mint()]);
    assert!(list.contains(&settle_mint()));
    assert!(list.contains(&other_mint()));
    assert!(!list.contains(&[0x66; 32]));
    e.fund(initializer(), 100).unwrap();
    assert_eq!(e.state(), EscrowState::Funded);
    assert_eq!(
        e.settlement_mint_allowlist().unwrap().as_slice(),
        &[settle_mint(), other_mint()]
    );
}

#[test]
fn install_empty_list_is_none_off() {
    // AV-657: an empty install means allowlist off (`None`, the
    // AV-157 convention) — including clearing a list installed
    // earlier while still Uninitialized.
    let e = unbound().with_settlement_mint_allowlist(&[]).unwrap();
    assert_eq!(e.settlement_mint_allowlist(), None);
    let e = unbound()
        .with_settlement_mint_allowlist(&[settle_mint()])
        .unwrap()
        .with_settlement_mint_allowlist(&[])
        .unwrap();
    assert_eq!(e.settlement_mint_allowlist(), None);
}

#[test]
fn install_eight_mints_boundary_is_legal() {
    // AV-657: the 8-entry cap boundary installs cleanly.
    let mints = distinct_mints(8);
    let e = unbound().with_settlement_mint_allowlist(&mints).unwrap();
    assert_eq!(
        e.settlement_mint_allowlist().unwrap().as_slice(),
        &mints[..]
    );
}

#[test]
fn install_nine_mints_rejected_and_unwritten() {
    // AV-657: 9 entries is InvalidSettlementMintAllowlist
    // (code 349) and the refused install writes nothing — a
    // previously installed list survives untouched.
    let installed = unbound()
        .with_settlement_mint_allowlist(&[settle_mint()])
        .unwrap();
    assert_eq!(
        installed
            .clone()
            .with_settlement_mint_allowlist(&distinct_mints(9))
            .err(),
        Some(EscrowError::InvalidSettlementMintAllowlist)
    );
    assert_eq!(EscrowError::InvalidSettlementMintAllowlist.code(), 349);
    assert_eq!(
        installed.settlement_mint_allowlist().unwrap().as_slice(),
        &[settle_mint()]
    );
}

#[test]
fn install_zero_address_rejected() {
    // AV-657: a zero address anywhere in the list is refused.
    assert_eq!(
        unbound()
            .with_settlement_mint_allowlist(&[settle_mint(), [0u8; 32]])
            .err(),
        Some(EscrowError::InvalidSettlementMintAllowlist)
    );
}

#[test]
fn install_duplicate_rejected() {
    // AV-657: a repeated mint is refused — the policy must be
    // stated exactly.
    assert_eq!(
        unbound()
            .with_settlement_mint_allowlist(&[settle_mint(), other_mint(), settle_mint()])
            .err(),
        Some(EscrowError::InvalidSettlementMintAllowlist)
    );
}

#[test]
fn install_after_funding_rejected() {
    // AV-657: a live escrow cannot be re-configured through the
    // install path — revising after funding is the dual-signed
    // update's job.
    let mut e = unbound()
        .with_settlement_mint_allowlist(&[settle_mint()])
        .unwrap();
    e.fund(initializer(), 100).unwrap();
    assert_eq!(
        e.clone()
            .with_settlement_mint_allowlist(&[other_mint()])
            .err(),
        Some(EscrowError::InvalidStateTransition)
    );
    assert_eq!(
        e.settlement_mint_allowlist().unwrap().as_slice(),
        &[settle_mint()]
    );
}

#[test]
fn paused_install_fails_fast() {
    // AV-657: a paused escrow fails fast (Paused, code 124) —
    // the pause guard runs before the state and value gates,
    // and the refused install writes nothing.
    let mut e = unbound().with_pause_authority(initializer()).unwrap();
    e.pause(initializer(), None).unwrap();
    assert!(e.is_paused());
    assert_eq!(
        e.clone()
            .with_settlement_mint_allowlist(&[settle_mint()])
            .err(),
        Some(EscrowError::Paused)
    );
    assert_eq!(EscrowError::Paused.code(), 124);
    assert_eq!(e.settlement_mint_allowlist(), None);
}

#[test]
fn install_then_dual_signed_update_and_release_gate_reads_live_list() {
    // AV-657: the dead-surface revival — a list installed
    // pre-funding can be revised after funding under
    // dual-signature governance, and the settled-release gate
    // reads the live list: dropping the bound mint refuses the
    // next settled release, restoring it settles again.
    let mut e = unbound()
        .with_dual_sig()
        .unwrap()
        .with_settlement_mint(settle_mint())
        .unwrap()
        .with_settlement_mint_allowlist(&[settle_mint(), other_mint()])
        .unwrap();
    // Dual-sig escrows fund only from Activated (both parties).
    e.activate(initializer()).unwrap();
    e.activate(taker()).unwrap();
    e.fund(initializer(), 100).unwrap();

    // Dual-sig governance: the initializer alone cannot revise.
    assert_eq!(
        e.update_settlement_mint_allowlist(initializer(), initializer(), &[other_mint()]),
        Err(EscrowError::Unauthorized)
    );
    // Both parties together drop the bound mint from the list.
    e.update_settlement_mint_allowlist(initializer(), taker(), &[other_mint()])
        .unwrap();
    assert_eq!(
        e.settlement_mint_allowlist().unwrap().as_slice(),
        &[other_mint()]
    );
    // The release gate reads the live list: a perfectly signed
    // quote for the now-unlisted mint is refused, moving
    // nothing.
    assert_eq!(
        e.release_with_settlement_rate(
            initializer(),
            600,
            1_000,
            None,
            taker(),
            &quote(settle_mint())
        ),
        Err(EscrowError::SettlementMintNotAllowlisted)
    );
    assert_eq!(e.released_amount(), 0);
    assert_eq!(e.state(), EscrowState::Funded);

    // Restoring the mint under the same governance settles.
    e.update_settlement_mint_allowlist(initializer(), taker(), &[settle_mint()])
        .unwrap();
    let settled = e
        .release_with_settlement_rate(
            initializer(),
            600,
            1_000,
            None,
            taker(),
            &quote(settle_mint()),
        )
        .unwrap();
    assert_eq!((settled.payout, settled.fee), (1_500, 0));
    assert_eq!(e.released_amount(), 1_000);
}
