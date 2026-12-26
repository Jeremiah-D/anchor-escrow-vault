//! AV-631: settlement-mint initial binding on chain —
//! `initialize_settlement_mint(settle_mint)` exposes the AV-217
//! pure-logic builder `Escrow::with_settlement_mint` as an Anchor
//! instruction (vault mut + initializer Signer, following
//! `initialize_credential_gate`). Until AV-631 the mint could never
//! be bound on chain, so `release_with_settlement_rate` and
//! `amend_settlement_mint` were dead surface.
//!
//! The builder semantics pinned here are unchanged: binding is
//! `Uninitialized`-only, the zero mint is `InvalidMint` (code 112),
//! installing after funding is `InvalidStateTransition` (no
//! post-funding opt-in — `amend_settlement_mint` stays fail-closed
//! on a never-bound escrow, `SettlementMintNotBound`, code 346), a
//! paused escrow fails fast (`Paused`), the settlement-mint
//! allowlist does not gate the binding, and plain `release` is
//! unaffected. Configuration emits no indexer event.
//! Settlement-rate and allowlist semantics are untouched.

use escrow_state::{Escrow, EscrowError, EscrowState, IndexedEscrow};

fn initializer() -> [u8; 32] {
    [7u8; 32]
}

fn taker() -> [u8; 32] {
    [9u8; 32]
}

fn settle_mint() -> [u8; 32] {
    [21u8; 32]
}

fn other_mint() -> [u8; 32] {
    [22u8; 32]
}

fn vault() -> [u8; 32] {
    [3u8; 32]
}

fn unbound() -> Escrow {
    Escrow::initialize(initializer(), taker(), 1_000, 10_000).unwrap()
}

#[test]
fn install_pre_funding_binds_mint_and_reads_back() {
    // AV-631: the successful install — bound while Uninitialized,
    // the mint reads back live, and the binding survives funding.
    let mut e = unbound().with_settlement_mint(settle_mint()).unwrap();
    assert_eq!(e.state(), EscrowState::Uninitialized);
    assert_eq!(e.settlement_mint(), Some(settle_mint()));
    e.fund(initializer(), 100).unwrap();
    assert_eq!(e.state(), EscrowState::Funded);
    assert_eq!(e.settlement_mint(), Some(settle_mint()));
}

#[test]
fn zero_mint_is_rejected_and_stays_unbound() {
    // AV-631: zero is the unbound sentinel — binding it would
    // silently opt into nothing.
    let e = unbound();
    assert_eq!(e.settlement_mint(), None);
    assert_eq!(
        e.with_settlement_mint([0u8; 32]).err(),
        Some(EscrowError::InvalidMint)
    );
    assert_eq!(EscrowError::InvalidMint.code(), 112);
    assert_eq!(e.settlement_mint(), None, "still unbound");
}

#[test]
fn install_after_funding_is_rejected() {
    // AV-631: no post-funding installation path — a live escrow's
    // payout denomination is never rewritten mid-deal, and the
    // mint region stays unbound after the refused install.
    let mut e = unbound();
    e.fund(initializer(), 100).unwrap();
    assert_eq!(
        e.with_settlement_mint(settle_mint()).err(),
        Some(EscrowError::InvalidStateTransition)
    );
    assert_eq!(e.settlement_mint(), None);
}

#[test]
fn paused_install_fails_fast() {
    // AV-631: a paused escrow fails fast (Paused, code 124) —
    // the pause guard runs before the state and value gates, and
    // the refused install binds nothing.
    let mut e = unbound().with_pause_authority(initializer()).unwrap();
    e.pause(initializer(), None).unwrap();
    assert!(e.is_paused());
    assert_eq!(
        e.with_settlement_mint(settle_mint()).err(),
        Some(EscrowError::Paused)
    );
    assert_eq!(EscrowError::Paused.code(), 124);
    assert_eq!(e.settlement_mint(), None);
}

#[test]
fn amend_after_install_revises_the_mint() {
    // AV-631: the dead-surface revival — once the mint is bound
    // pre-funding, the dual-signed post-funding revision
    // (AV-317) can actually move it.
    let mut e = unbound().with_settlement_mint(settle_mint()).unwrap();
    e.fund(initializer(), 100).unwrap();
    e.amend_settlement_mint(initializer(), taker(), other_mint())
        .unwrap();
    assert_eq!(e.settlement_mint(), Some(other_mint()));
}

#[test]
fn amend_without_install_still_fails_closed() {
    // AV-631: the install does not weaken the amend gate — an
    // escrow that never bound a mint still refuses the revision
    // with SettlementMintNotBound (code 346).
    let mut e = unbound();
    e.fund(initializer(), 100).unwrap();
    assert_eq!(
        e.amend_settlement_mint(initializer(), taker(), settle_mint()),
        Err(EscrowError::SettlementMintNotBound)
    );
    assert_eq!(EscrowError::SettlementMintNotBound.code(), 346);
    assert_eq!(e.settlement_mint(), None);
}

#[test]
fn plain_release_is_unaffected_by_install() {
    // AV-631: binding a settlement mint does not gate the plain
    // release path — no conversion, no settlement mint to gate.
    let mut e = unbound().with_settlement_mint(settle_mint()).unwrap();
    e.fund(initializer(), 100).unwrap();
    let (net, _fee) = e
        .release(initializer(), 200, 1_000, None, taker())
        .unwrap();
    assert_eq!(net, 1_000);
    assert_eq!(e.settlement_mint(), Some(settle_mint()));
}

#[test]
fn allowlist_does_not_gate_install() {
    // AV-631: allowlist independence — a list that excludes the
    // bound mint does not refuse the binding (the release-time
    // gate stays the single enforcement point, AV-276), and the
    // install leaves the list itself untouched.
    let e = unbound()
        .with_settlement_mint_allowlist(&[other_mint()])
        .unwrap()
        .with_settlement_mint(settle_mint())
        .unwrap();
    assert_eq!(e.settlement_mint(), Some(settle_mint()));
    let list = e.settlement_mint_allowlist().expect("allowlist bound");
    assert!(list.contains(&other_mint()));
    assert!(!list.contains(&settle_mint()));
}

#[test]
fn configuration_emits_no_event() {
    // AV-631: the IndexedEscrow wrapper already exists — pin the
    // configuration shape: binding the mint emits nothing.
    let indexed = IndexedEscrow::wrap(vault(), unbound());
    assert_eq!(indexed.event_count(), 0);
    let indexed = indexed.with_settlement_mint(settle_mint()).unwrap();
    assert_eq!(indexed.event_count(), 0, "configuration emits no event");
    assert_eq!(indexed.inner().settlement_mint(), Some(settle_mint()));
}

#[test]
fn checked_in_idl_carries_instruction_with_pinned_discriminator() {
    // AV-631: the checked-in IDL carries the instruction with
    // discriminator sha256("global:initialize_settlement_mint")[..8]
    // = [112, 172, 90, 224, 132, 114, 86, 175] and the single
    // settle_mint publicKey arg.
    let idl = std::fs::read_to_string("../programs/escrow-vault/idl/escrow_vault.json")
        .expect("read checked-in IDL");
    assert!(
        idl.contains("\"name\": \"initialize_settlement_mint\""),
        "checked-in IDL carries initialize_settlement_mint"
    );
    assert!(
        idl.contains("[112, 172, 90, 224, 132, 114, 86, 175]"),
        "checked-in IDL pins the AV-631 discriminator"
    );
    assert!(
        idl.contains("{\"name\": \"settle_mint\", \"type\": \"publicKey\"}"),
        "checked-in IDL carries the settle_mint arg"
    );
}
