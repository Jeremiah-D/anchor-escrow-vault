//! AV-660: the five delegation grant/renew/revoke program
//! handlers attribute their event to the caller.
//!
//! The `IndexedEscrow` wrappers for `delegate_authority`,
//! `delegate_authority_with_expiry`,
//! `delegate_authority_with_spend_cap`, `renew_delegation` and
//! `revoke_delegation` have always emitted with actor = the
//! granting / renewing / revoking party, and the spec
//! input_mappings declare the same actor — but the five Anchor
//! program handlers passed `caller: None` as the final
//! `emit_transition` argument, so an on-chain indexer could not
//! see who granted, renewed or revoked operator power. AV-659
//! had just attributed the three revision legs, leaving the
//! inversion that revising a grant was attributable while its
//! birth and death were not. AV-660 changes the final argument
//! of the five emits to `Some(ctx.accounts.caller.key())` (the
//! caller is a signer and the same key the pure logic is called
//! with; no new account). No pure-logic gate order, no-op or
//! `spent` semantics change, and no new event kind, error code
//! or instruction.
//!
//! `program.rs` is not part of the cargo package, so the handler
//! shape is pinned by source text (the AV-649/654/659
//! precedent); the wrapper tests pin the actor semantics the
//! program surface now mirrors.

use escrow_state::{
    Escrow, EscrowError, EscrowEventKind, EscrowState, IndexedEscrow, DELEGATION_SCOPE_RELEASE,
};

const ALICE: [u8; 32] = [0xAA; 32];
const BOB: [u8; 32] = [0xBB; 32];
const OPERATOR: [u8; 32] = [0x0D; 32];
const MALLORY: [u8; 32] = [0xEE; 32];
const VAULT: [u8; 32] = [0x99; 32];
const T0: u64 = 1_700_000_000;
const EXPIRES_AT: u64 = 1_900_000_000;
const CAP: u64 = 500_000;

fn fresh_indexed() -> IndexedEscrow {
    let e = Escrow::initialize(ALICE, BOB, 1_000_000, EXPIRES_AT).unwrap();
    IndexedEscrow::wrap(VAULT, e)
}

/// The last event is `kind`, `from == to == state`, zero
/// amounts, at `at`, with `actor` named in the event history
/// (first 8 key bytes, the AV-57 summary).
fn assert_attributed_event(
    indexed: &IndexedEscrow,
    kind: EscrowEventKind,
    state: EscrowState,
    actor: [u8; 32],
    at: u64,
) {
    let ev = indexed.events().last().expect("an event was emitted");
    assert_eq!(ev.kind, kind);
    assert_eq!((ev.from, ev.to), (state, state));
    assert_eq!(ev.amounts.payout, 0);
    assert_eq!(ev.amounts.fee, 0);
    assert_eq!(ev.amounts.refund, 0);
    assert_eq!(ev.amounts.penalty, 0);
    assert_eq!(ev.at, at);
    let history = indexed.inner().event_history();
    let last = history.last().expect("history records the event");
    assert_eq!(last.kind, kind);
    assert_eq!(last.at, at);
    let mut summary = [0u8; 8];
    summary.copy_from_slice(&actor[..8]);
    assert_eq!(last.actor, Some(summary), "actor = the acting party");
}

#[test]
fn program_handlers_attribute_the_caller() {
    let src = std::fs::read_to_string("../programs/escrow-vault/src/program.rs")
        .expect("program.rs readable from escrow-state package root");
    for (handler, kind) in [
        (
            "pub fn delegate_authority(",
            "escrow_state::EscrowEventKind::DelegationGranted",
        ),
        (
            "pub fn delegate_authority_with_expiry(",
            "escrow_state::EscrowEventKind::DelegationGranted",
        ),
        (
            "pub fn delegate_authority_with_spend_cap(",
            "escrow_state::EscrowEventKind::DelegationGranted",
        ),
        (
            "pub fn renew_delegation(",
            "escrow_state::EscrowEventKind::DelegationGranted",
        ),
        (
            "pub fn revoke_delegation(",
            "escrow_state::EscrowEventKind::DelegationRevoked",
        ),
    ] {
        let start = src.find(handler).expect("handler present");
        let rest = &src[start..];
        let end = rest[handler.len()..]
            .find("\n    pub fn ")
            .map(|i| i + handler.len())
            .unwrap_or(rest.len());
        let body = &rest[..end];
        assert!(
            body.contains("emit_transition(") && body.contains(kind),
            "{handler} emits {kind}"
        );
        assert_eq!(
            body.matches("Some(ctx.accounts.caller.key())").count(),
            1,
            "{handler} names the caller as actor exactly once"
        );
        // The attributed caller is the final emit argument: the
        // emit block closes right after it, with no bare `None`
        // tail argument left behind.
        let emit_at = body.find("emit_transition(").unwrap();
        let emit = &body[emit_at..];
        let caller_at = emit.find("Some(ctx.accounts.caller.key())").unwrap();
        let tail = &emit[caller_at..];
        assert!(
            tail.starts_with("Some(ctx.accounts.caller.key()),\n"),
            "{handler} caller argument is well-formed"
        );
        let close_at = tail.find(");").expect("emit closes");
        assert!(
            !tail[..close_at].contains("None"),
            "{handler} has no bare None after the caller argument"
        );
    }
}

#[test]
fn plain_grant_actor_is_the_initializer() {
    let mut indexed = fresh_indexed();
    let before = indexed.event_count();
    indexed
        .delegate_authority(ALICE, OPERATOR, DELEGATION_SCOPE_RELEASE, T0)
        .unwrap();
    assert_eq!(indexed.event_count(), before + 1);
    assert_attributed_event(
        &indexed,
        EscrowEventKind::DelegationGranted,
        EscrowState::Uninitialized,
        ALICE,
        T0,
    );
}

#[test]
fn expiry_grant_by_taker_actor_is_the_taker() {
    let mut indexed = fresh_indexed();
    let before = indexed.event_count();
    indexed
        .delegate_authority_with_expiry(BOB, OPERATOR, DELEGATION_SCOPE_RELEASE, T0 + 1_000, T0)
        .unwrap();
    assert_eq!(indexed.event_count(), before + 1);
    assert_attributed_event(
        &indexed,
        EscrowEventKind::DelegationGranted,
        EscrowState::Uninitialized,
        BOB,
        T0,
    );
}

#[test]
fn spend_cap_grant_by_taker_actor_is_the_taker() {
    let mut indexed = fresh_indexed();
    indexed.fund(ALICE, T0).unwrap();
    let before = indexed.event_count();
    indexed
        .delegate_authority_with_spend_cap(BOB, OPERATOR, DELEGATION_SCOPE_RELEASE, CAP, T0 + 1)
        .unwrap();
    assert_eq!(indexed.event_count(), before + 1);
    assert_attributed_event(
        &indexed,
        EscrowEventKind::DelegationGranted,
        EscrowState::Funded,
        BOB,
        T0 + 1,
    );
}

#[test]
fn renew_actor_is_the_renewing_party() {
    let mut indexed = fresh_indexed();
    indexed
        .delegate_authority_with_expiry(ALICE, OPERATOR, DELEGATION_SCOPE_RELEASE, T0 + 1_000, T0)
        .unwrap();
    let before = indexed.event_count();
    // The other party renews: attribution follows the caller,
    // not the original grantor.
    indexed.renew_delegation(BOB, T0 + 2_000, T0 + 1).unwrap();
    assert_eq!(indexed.event_count(), before + 1);
    assert_attributed_event(
        &indexed,
        EscrowEventKind::DelegationGranted,
        EscrowState::Uninitialized,
        BOB,
        T0 + 1,
    );
}

#[test]
fn revoke_actor_is_the_revoking_party_and_discriminants_hold() {
    assert_eq!(EscrowEventKind::DelegationGranted as u8, 53);
    assert_eq!(EscrowEventKind::DelegationRevoked as u8, 54);
    let mut indexed = fresh_indexed();
    indexed
        .delegate_authority(ALICE, OPERATOR, DELEGATION_SCOPE_RELEASE, T0)
        .unwrap();
    let before = indexed.event_count();
    // The taker revokes the initializer's grant.
    indexed.revoke_delegation(BOB, T0 + 1).unwrap();
    assert_eq!(indexed.event_count(), before + 1);
    assert_attributed_event(
        &indexed,
        EscrowEventKind::DelegationRevoked,
        EscrowState::Uninitialized,
        BOB,
        T0 + 1,
    );
    assert!(indexed.inner().delegation().is_none());
}

#[test]
fn identical_regrant_and_same_expiry_renewal_emit_nothing() {
    let mut indexed = fresh_indexed();
    indexed
        .delegate_authority_with_expiry(ALICE, OPERATOR, DELEGATION_SCOPE_RELEASE, T0 + 1_000, T0)
        .unwrap();
    let before = indexed.event_count();
    indexed
        .delegate_authority_with_expiry(BOB, OPERATOR, DELEGATION_SCOPE_RELEASE, T0 + 1_000, T0 + 1)
        .unwrap();
    indexed.renew_delegation(ALICE, T0 + 1_000, T0 + 2).unwrap();
    assert_eq!(
        indexed.event_count(),
        before,
        "no-op re-grant and same-expiry renewal emit nothing"
    );
}

#[test]
fn refused_grants_and_revocation_emit_nothing_and_revision_legs_hold() {
    let mut indexed = fresh_indexed();
    let before = indexed.event_count();
    assert_eq!(
        indexed.delegate_authority(MALLORY, OPERATOR, DELEGATION_SCOPE_RELEASE, T0),
        Err(EscrowError::Unauthorized),
        "a stranger cannot grant"
    );
    assert_eq!(
        indexed.delegate_authority(ALICE, [0u8; 32], DELEGATION_SCOPE_RELEASE, T0),
        Err(EscrowError::InvalidDelegation),
        "the zero delegate is refused"
    );
    assert_eq!(
        indexed.revoke_delegation(ALICE, T0),
        Err(EscrowError::InvalidDelegation),
        "revoking with no live grant is refused"
    );
    assert_eq!(indexed.event_count(), before, "refusals emit nothing");

    // The AV-659 revision legs still emit with attribution.
    indexed
        .delegate_authority_with_spend_cap(ALICE, OPERATOR, DELEGATION_SCOPE_RELEASE, CAP, T0)
        .unwrap();
    let before = indexed.event_count();
    indexed
        .amend_delegation_spend_cap(BOB, 800_000, T0 + 1)
        .unwrap();
    assert_eq!(indexed.event_count(), before + 1);
    assert_attributed_event(
        &indexed,
        EscrowEventKind::DelegationGranted,
        EscrowState::Uninitialized,
        BOB,
        T0 + 1,
    );
}
