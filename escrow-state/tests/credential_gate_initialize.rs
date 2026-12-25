//! AV-628: credential-gate initial binding on chain —
//! `initialize_credential_gate(issuer)` exposes the AV-212
//! pure-logic builder `Escrow::with_credential_gate` as an Anchor
//! instruction (vault mut + initializer Signer, following
//! `initialize_dual_control`). Until AV-628 the gate could never
//! be installed on chain, so `release_with_credential`,
//! `rotate_credential_issuer` and `disable_credential_gate` were
//! dead surface.
//!
//! The builder semantics pinned here are unchanged: binding is
//! `Uninitialized`-only, the zero issuer is
//! `InvalidCredentialIssuer` (code 333), installing after funding
//! is `InvalidStateTransition` (no post-funding opt-in), and once
//! bound the plain `release` path refuses with
//! `CredentialGateRequired` (code 334). Configuration emits no
//! indexer event. Credential verification and revocation
//! semantics are untouched.

use escrow_state::{Escrow, EscrowError, EscrowState, IndexedEscrow};

fn initializer() -> [u8; 32] {
    [7u8; 32]
}

fn taker() -> [u8; 32] {
    [9u8; 32]
}

fn issuer() -> [u8; 32] {
    [21u8; 32]
}

fn vault() -> [u8; 32] {
    [3u8; 32]
}

fn ungated() -> Escrow {
    Escrow::initialize(initializer(), taker(), 1_000, 10_000).unwrap()
}

#[test]
fn install_pre_funding_binds_issuer_and_plain_release_is_refused() {
    // AV-628: the successful install — bound while Uninitialized,
    // the issuer reads back live, and after funding the plain
    // release path refuses with CredentialGateRequired (the gate
    // cannot be bypassed by not mentioning the credential).
    let mut e = ungated().with_credential_gate(issuer()).unwrap();
    assert_eq!(e.state(), EscrowState::Uninitialized);
    assert_eq!(e.credential_issuer(), issuer());
    e.fund(initializer(), 100).unwrap();
    assert_eq!(e.state(), EscrowState::Funded);
    assert_eq!(
        e.release(initializer(), 200, 1_000, None, taker()),
        Err(EscrowError::CredentialGateRequired),
        "plain release is refused once the gate is bound"
    );
    assert_eq!(EscrowError::CredentialGateRequired.code(), 334);
    assert_eq!(e.state(), EscrowState::Funded, "nothing settled");
}

#[test]
fn zero_issuer_is_rejected() {
    // AV-628: zero is the unbound sentinel — binding it would be a
    // gate that never opens.
    assert_eq!(
        ungated().with_credential_gate([0u8; 32]).err(),
        Some(EscrowError::InvalidCredentialIssuer)
    );
    assert_eq!(EscrowError::InvalidCredentialIssuer.code(), 333);
}

#[test]
fn install_after_funding_is_rejected() {
    // AV-628: no post-funding installation path — a live escrow's
    // payout rules are never rewritten mid-deal, and the issuer
    // region stays unbound after the refused install.
    let mut e = ungated();
    e.fund(initializer(), 100).unwrap();
    assert_eq!(
        e.with_credential_gate(issuer()).err(),
        Some(EscrowError::InvalidStateTransition)
    );
}

#[test]
fn configuration_emits_no_event() {
    // AV-628: the IndexedEscrow wrapper already exists — pin the
    // configuration shape: binding the gate emits nothing, and
    // the funded escrow still refuses the plain release.
    let indexed = IndexedEscrow::wrap(vault(), ungated());
    assert_eq!(indexed.event_count(), 0);
    let mut indexed = indexed.with_credential_gate(issuer()).unwrap();
    assert_eq!(indexed.event_count(), 0, "configuration emits no event");
    assert_eq!(indexed.inner().credential_issuer(), issuer());
    indexed.fund(initializer(), 100).unwrap();
    assert_eq!(
        indexed.release(initializer(), 1_000, None, taker(), 200),
        Err(EscrowError::CredentialGateRequired)
    );
}

#[test]
fn checked_in_idl_carries_instruction_with_pinned_discriminator() {
    // AV-628: the checked-in IDL carries the instruction with
    // discriminator sha256("global:initialize_credential_gate")[..8]
    // = [62, 174, 159, 187, 186, 111, 242, 74] and the single
    // issuer publicKey arg.
    let idl = std::fs::read_to_string("../programs/escrow-vault/idl/escrow_vault.json")
        .expect("read checked-in IDL");
    assert!(
        idl.contains("\"name\": \"initialize_credential_gate\""),
        "checked-in IDL carries initialize_credential_gate"
    );
    assert!(
        idl.contains("[62, 174, 159, 187, 186, 111, 242, 74]"),
        "checked-in IDL pins the AV-628 discriminator"
    );
    assert!(
        idl.contains("{\"name\": \"issuer\", \"type\": \"publicKey\"}"),
        "checked-in IDL carries the issuer arg"
    );
}
