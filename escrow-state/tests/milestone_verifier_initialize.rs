//! AV-629: milestone-verifier initial binding on chain —
//! `initialize_milestone_verifier(verifier)` exposes the AV-210
//! pure-logic builder `Escrow::with_milestone_verifier` as an
//! Anchor instruction (vault mut + initializer Signer, following
//! `initialize_credential_gate`). Until AV-629 the gate could
//! never be installed on chain, so `release_milestone_verified`,
//! `rotate_milestone_verifier` and `disable_milestone_verifier`
//! were dead surface.
//!
//! The builder semantics pinned here are unchanged: binding is
//! `Uninitialized`-only, the zero verifier is
//! `InvalidMilestoneVerifier` (code 323), installing after
//! funding is `InvalidStateTransition` (no post-funding opt-in),
//! and once bound the plain `release_milestone` path refuses
//! with `MilestoneVerifierRequired` (code 324). Configuration
//! emits no indexer event. Attestation verification semantics
//! are untouched.

use escrow_state::{Escrow, EscrowError, EscrowState, IndexedEscrow, MilestonePlan};

fn initializer() -> [u8; 32] {
    [7u8; 32]
}

fn taker() -> [u8; 32] {
    [9u8; 32]
}

fn verifier() -> [u8; 32] {
    [21u8; 32]
}

fn vault() -> [u8; 32] {
    [3u8; 32]
}

fn ungated() -> Escrow {
    Escrow::initialize(initializer(), taker(), 1_000, 10_000)
        .unwrap()
        .with_milestones(MilestonePlan::new(&[400, 600]).unwrap())
        .unwrap()
}

fn confirm_both(e: &mut Escrow, index: u8) {
    e.confirm_milestone(initializer(), index).unwrap();
    e.confirm_milestone(taker(), index).unwrap();
}

#[test]
fn install_pre_funding_binds_verifier_and_plain_release_is_refused() {
    // AV-629: the successful install — bound while Uninitialized,
    // the verifier reads back live, and after funding and
    // dual-confirmation the plain milestone release path refuses
    // with MilestoneVerifierRequired (the gate cannot be
    // bypassed by not mentioning the verifier).
    let mut e = ungated().with_milestone_verifier(verifier()).unwrap();
    assert_eq!(e.state(), EscrowState::Uninitialized);
    assert_eq!(e.milestone_verifier(), verifier());
    e.fund(initializer(), 100).unwrap();
    assert_eq!(e.state(), EscrowState::Funded);
    confirm_both(&mut e, 0);
    assert_eq!(
        e.release_milestone(initializer(), 200, 0, None, taker()),
        Err(EscrowError::MilestoneVerifierRequired),
        "plain release_milestone is refused once the gate is bound"
    );
    assert_eq!(EscrowError::MilestoneVerifierRequired.code(), 324);
    assert_eq!(e.state(), EscrowState::Funded, "nothing settled");
    assert_eq!(e.released_amount(), 0, "no tranche settled");
}

#[test]
fn zero_verifier_is_rejected() {
    // AV-629: zero is the unbound sentinel — binding it would be
    // a gate that never opens.
    assert_eq!(
        ungated().with_milestone_verifier([0u8; 32]).err(),
        Some(EscrowError::InvalidMilestoneVerifier)
    );
    assert_eq!(EscrowError::InvalidMilestoneVerifier.code(), 323);
}

#[test]
fn install_after_funding_is_rejected() {
    // AV-629: no post-funding installation path — a live escrow's
    // payout rules are never rewritten mid-deal, and the
    // verifier region stays unbound after the refused install.
    let mut e = ungated();
    e.fund(initializer(), 100).unwrap();
    assert_eq!(
        e.with_milestone_verifier(verifier()).err(),
        Some(EscrowError::InvalidStateTransition)
    );
}

#[test]
fn configuration_emits_no_event() {
    // AV-629: the IndexedEscrow wrapper already exists — pin the
    // configuration shape: binding the gate emits nothing, and
    // the funded escrow still refuses the plain release.
    let indexed = IndexedEscrow::wrap(vault(), ungated());
    assert_eq!(indexed.event_count(), 0);
    let mut indexed = indexed.with_milestone_verifier(verifier()).unwrap();
    assert_eq!(indexed.event_count(), 0, "configuration emits no event");
    assert_eq!(indexed.inner().milestone_verifier(), verifier());
    indexed.fund(initializer(), 100).unwrap();
    assert_eq!(
        indexed.release_milestone(initializer(), 0, None, taker(), 200),
        Err(EscrowError::MilestoneVerifierRequired)
    );
}

#[test]
fn checked_in_idl_carries_instruction_with_pinned_discriminator() {
    // AV-629: the checked-in IDL carries the instruction with
    // discriminator
    // sha256("global:initialize_milestone_verifier")[..8]
    // = [118, 165, 223, 214, 193, 177, 226, 192] and the single
    // verifier publicKey arg.
    let idl = std::fs::read_to_string("../programs/escrow-vault/idl/escrow_vault.json")
        .expect("read checked-in IDL");
    assert!(
        idl.contains("\"name\": \"initialize_milestone_verifier\""),
        "checked-in IDL carries initialize_milestone_verifier"
    );
    assert!(
        idl.contains("[118, 165, 223, 214, 193, 177, 226, 192]"),
        "checked-in IDL pins the AV-629 discriminator"
    );
    assert!(
        idl.contains("{\"name\": \"verifier\", \"type\": \"publicKey\"}"),
        "checked-in IDL carries the verifier arg"
    );
}
