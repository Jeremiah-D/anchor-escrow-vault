//! AV-652: rent-payer initial binding on chain —
//! `initialize_rent_payer(payer)` exposes the AV-222 pure-logic
//! builder `Escrow::with_rent_payer` as an Anchor instruction
//! (vault mut + initializer Signer, following
//! `initialize_settlement_mint`). Until AV-652 the payer could
//! not be bound on chain before funding, so the first binding
//! had to wait for the post-funding dual-signed amendment —
//! after the taker had already funded without knowing the
//! close-time rent destination.
//!
//! The builder semantics pinned here are unchanged: binding is
//! `Uninitialized`-only (re-binding while still uninitialized
//! is last-wins), the zero payer is `InvalidRentPayer`
//! (code 352), installing after funding is
//! `InvalidStateTransition` (revising a bound payer after
//! funding is `amend_rent_payer`'s dual-signed job), a paused
//! escrow fails fast (`Paused`), and with no payer bound the
//! initializer reclaims the rent. Configuration emits no
//! indexer event.

use escrow_state::{Escrow, EscrowError, EscrowState, IndexedEscrow};

fn initializer() -> [u8; 32] {
    [7u8; 32]
}

fn taker() -> [u8; 32] {
    [9u8; 32]
}

fn payer() -> [u8; 32] {
    [21u8; 32]
}

fn other_payer() -> [u8; 32] {
    [22u8; 32]
}

fn vault() -> [u8; 32] {
    [3u8; 32]
}

fn unbound() -> Escrow {
    Escrow::initialize(initializer(), taker(), 1_000, 10_000).unwrap()
}

#[test]
fn install_pre_funding_binds_payer_and_reads_back() {
    // AV-652: the successful install — bound while
    // Uninitialized, the payer and the close-time recipient
    // read back live, and the binding survives funding.
    let mut e = unbound().with_rent_payer(payer()).unwrap();
    assert_eq!(e.state(), EscrowState::Uninitialized);
    assert_eq!(e.rent_payer(), Some(payer()));
    assert_eq!(e.rent_recipient(), payer());
    e.fund(initializer(), 100).unwrap();
    assert_eq!(e.state(), EscrowState::Funded);
    assert_eq!(e.rent_payer(), Some(payer()));
    assert_eq!(e.rent_recipient(), payer());
}

#[test]
fn rebind_while_uninitialized_is_last_wins() {
    // AV-652: still Uninitialized, a second install replaces
    // the first — the destination is only fixed once funding
    // starts.
    let e = unbound()
        .with_rent_payer(payer())
        .unwrap()
        .with_rent_payer(other_payer())
        .unwrap();
    assert_eq!(e.rent_payer(), Some(other_payer()));
    assert_eq!(e.rent_recipient(), other_payer());
}

#[test]
fn zero_payer_is_rejected_and_stays_unbound() {
    // AV-652: zero is the unbound sentinel — binding it would
    // leave the close with nowhere to send the rent.
    let e = unbound();
    assert_eq!(e.rent_payer(), None);
    assert_eq!(
        e.with_rent_payer([0u8; 32]).err(),
        Some(EscrowError::InvalidRentPayer)
    );
    assert_eq!(EscrowError::InvalidRentPayer.code(), 352);
    assert_eq!(e.rent_payer(), None, "still unbound");
    assert_eq!(e.rent_recipient(), initializer());
}

#[test]
fn install_after_funding_is_rejected() {
    // AV-652: no post-funding installation here — a live
    // escrow's rent destination is never rewritten by the
    // initializer alone, and the region stays unbound after
    // the refused install.
    let mut e = unbound();
    e.fund(initializer(), 100).unwrap();
    assert_eq!(
        e.with_rent_payer(payer()).err(),
        Some(EscrowError::InvalidStateTransition)
    );
    assert_eq!(e.rent_payer(), None);
    assert_eq!(e.rent_recipient(), initializer());
}

#[test]
fn paused_install_fails_fast() {
    // AV-652: a paused escrow fails fast (Paused, code 124) —
    // the pause guard runs before the state and value gates,
    // and the refused install binds nothing.
    let mut e = unbound().with_pause_authority(initializer()).unwrap();
    e.pause(initializer(), None).unwrap();
    assert!(e.is_paused());
    assert_eq!(e.with_rent_payer(payer()).err(), Some(EscrowError::Paused));
    assert_eq!(EscrowError::Paused.code(), 124);
    assert_eq!(e.rent_payer(), None);
}

#[test]
fn amend_after_install_revises_the_payer() {
    // AV-652: once the payer is bound pre-funding, the
    // dual-signed post-funding revision (AV-255) moves it.
    let mut e = unbound().with_rent_payer(payer()).unwrap();
    e.fund(initializer(), 100).unwrap();
    e.amend_rent_payer(initializer(), taker(), other_payer())
        .unwrap();
    assert_eq!(e.rent_payer(), Some(other_payer()));
    assert_eq!(e.rent_recipient(), other_payer());
}

#[test]
fn unbound_default_is_initializer_reclaims() {
    // AV-652: no install, no change — the AV-34 default keeps
    // the initializer as the close-time recipient through
    // funding and release.
    let mut e = unbound();
    assert_eq!(e.rent_recipient(), initializer());
    e.fund(initializer(), 100).unwrap();
    assert_eq!(e.rent_recipient(), initializer());
    let (net, _fee) = e.release(initializer(), 200, 1_000, None, taker()).unwrap();
    assert_eq!(net, 1_000);
    assert_eq!(e.rent_payer(), None);
    assert_eq!(e.rent_recipient(), initializer());
}

#[test]
fn close_after_install_pays_the_bound_payer() {
    // AV-652: the destination fixed pre-funding is the one
    // the close reads — after a terminal release, close_vault
    // succeeds for the initializer and the recipient is the
    // bound payer, not the initializer.
    let mut e = unbound().with_rent_payer(payer()).unwrap();
    e.fund(initializer(), 100).unwrap();
    e.release(initializer(), 200, 1_000, None, taker()).unwrap();
    assert_eq!(e.rent_recipient(), payer());
    let reclaimed = e.close_vault(initializer()).unwrap();
    assert!(reclaimed > 0);
    assert_eq!(e.state(), EscrowState::Closed);
    assert_eq!(e.rent_recipient(), payer());
}

#[test]
fn configuration_emits_no_event() {
    // AV-652: the IndexedEscrow wrapper — pin the
    // configuration shape: binding the payer emits nothing.
    let indexed = IndexedEscrow::wrap(vault(), unbound());
    assert_eq!(indexed.event_count(), 0);
    let indexed = indexed.with_rent_payer(payer()).unwrap();
    assert_eq!(indexed.event_count(), 0, "configuration emits no event");
    assert_eq!(indexed.inner().rent_payer(), Some(payer()));
    assert_eq!(indexed.inner().rent_recipient(), payer());
}

#[test]
fn checked_in_idl_carries_instruction_with_pinned_discriminator() {
    // AV-652: the checked-in IDL carries the instruction with
    // discriminator sha256("global:initialize_rent_payer")[..8]
    // = [225, 73, 166, 180, 25, 245, 183, 96] and the single
    // payer publicKey arg.
    let idl = std::fs::read_to_string("../programs/escrow-vault/idl/escrow_vault.json")
        .expect("read checked-in IDL");
    assert!(
        idl.contains("\"name\": \"initialize_rent_payer\""),
        "checked-in IDL carries initialize_rent_payer"
    );
    assert!(
        idl.contains("[225, 73, 166, 180, 25, 245, 183, 96]"),
        "checked-in IDL pins the AV-652 discriminator"
    );
    assert!(
        idl.contains("{\"name\": \"payer\", \"type\": \"publicKey\"}"),
        "checked-in IDL carries the payer arg"
    );
}
