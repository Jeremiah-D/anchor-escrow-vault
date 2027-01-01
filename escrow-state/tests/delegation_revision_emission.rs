//! AV-659: the three delegation revision legs emit
//! `DelegationGranted` on an actual change.
//!
//! Granting, renewing and revoking an operator delegation all
//! leave an indexer event, but the three revision legs —
//! `amend_delegation_spend_cap`, `amend_delegation_scopes` and
//! `rotate_delegation_delegate` — emitted nothing: swapping the
//! operator identity, widening its powers or raising its spend
//! bound were the only delegation governance actions with no
//! audit trail, so an indexer could not rebuild who changed the
//! operator's authority, or when. AV-659 adds the three
//! `IndexedEscrow` wrappers (mirroring `renew_delegation`:
//! before/after comparison, emit only on an actual change,
//! `from == to ==` the current state, amounts zero, actor = the
//! revising party, no-op and failure emit nothing) and the
//! matching change-only emission in the three program handlers,
//! reusing `DelegationGranted` (discriminant 53) — no new event
//! kind, error code or instruction. The pure-logic gate order,
//! no-op and `spent` semantics are untouched.
//!
//! `program.rs` is not part of the cargo package, so the handler
//! shape is pinned by source text (the AV-649 precedent).

use escrow_state::{
    Escrow, EscrowError, EscrowEventKind, EscrowState, IndexedEscrow, DELEGATION_SCOPE_CANCEL,
    DELEGATION_SCOPE_FUND, DELEGATION_SCOPE_RELEASE,
};

const ALICE: [u8; 32] = [0xAA; 32];
const BOB: [u8; 32] = [0xBB; 32];
const OPERATOR: [u8; 32] = [0x0D; 32];
const NEW_OPERATOR: [u8; 32] = [0x0E; 32];
const MALLORY: [u8; 32] = [0xEE; 32];
const VAULT: [u8; 32] = [0x99; 32];
const T0: u64 = 1_700_000_000;
const EXPIRES_AT: u64 = 1_900_000_000;
const CAP: u64 = 500_000;

fn funded_indexed() -> IndexedEscrow {
    let e = Escrow::initialize(ALICE, BOB, 1_000_000, EXPIRES_AT).unwrap();
    let mut indexed = IndexedEscrow::wrap(VAULT, e);
    indexed
        .delegate_authority_with_spend_cap(ALICE, OPERATOR, DELEGATION_SCOPE_RELEASE, CAP, T0)
        .unwrap();
    indexed.fund(ALICE, T0).unwrap();
    indexed
}

/// The last event is a change-only `DelegationGranted` in the
/// given state, at `at`, with zero amounts and `actor` named in
/// the event history (first 8 key bytes, the AV-57 summary).
fn assert_revision_event(indexed: &IndexedEscrow, state: EscrowState, actor: [u8; 32], at: u64) {
    let ev = indexed.events().last().expect("an event was emitted");
    assert_eq!(ev.kind, EscrowEventKind::DelegationGranted);
    assert_eq!((ev.from, ev.to), (state, state));
    assert_eq!(ev.amounts.payout, 0);
    assert_eq!(ev.amounts.fee, 0);
    assert_eq!(ev.amounts.refund, 0);
    assert_eq!(ev.amounts.penalty, 0);
    assert_eq!(ev.at, at);
    let history = indexed.inner().event_history();
    let last = history.last().expect("history records the event");
    assert_eq!(last.kind, EscrowEventKind::DelegationGranted);
    assert_eq!(last.at, at);
    let mut summary = [0u8; 8];
    summary.copy_from_slice(&actor[..8]);
    assert_eq!(last.actor, Some(summary), "actor = the revising party");
}

#[test]
fn spend_cap_revision_emits_delegation_granted() {
    let mut indexed = funded_indexed();
    let before = indexed.event_count();
    indexed
        .amend_delegation_spend_cap(BOB, 800_000, T0 + 10)
        .unwrap();
    assert_eq!(indexed.event_count(), before + 1);
    assert_revision_event(&indexed, EscrowState::Funded, BOB, T0 + 10);
    let grant = indexed.inner().delegation().unwrap();
    assert_eq!(grant.spend_cap(), 800_000);
    assert_eq!(grant.delegate(), OPERATOR, "only the cap moved");
    assert_eq!(grant.scopes(), DELEGATION_SCOPE_RELEASE);
}

#[test]
fn scopes_revision_emits_delegation_granted() {
    let mut indexed = funded_indexed();
    let before = indexed.event_count();
    let widened = DELEGATION_SCOPE_RELEASE | DELEGATION_SCOPE_CANCEL;
    indexed
        .amend_delegation_scopes(ALICE, widened, T0 + 20)
        .unwrap();
    assert_eq!(indexed.event_count(), before + 1);
    assert_revision_event(&indexed, EscrowState::Funded, ALICE, T0 + 20);
    let grant = indexed.inner().delegation().unwrap();
    assert_eq!(grant.scopes(), widened);
    assert_eq!(grant.spend_cap(), CAP, "only the scopes moved");
    assert_eq!(grant.delegate(), OPERATOR);
}

#[test]
fn delegate_rotation_emits_and_keeps_spent() {
    let mut indexed = funded_indexed();
    // The operator settles 100_000 under the live grant.
    indexed.release(OPERATOR, 100_000, None, BOB, T0).unwrap();
    assert_eq!(indexed.inner().delegation().unwrap().spent(), 100_000);
    let before = indexed.event_count();
    indexed
        .rotate_delegation_delegate(ALICE, NEW_OPERATOR, T0 + 30)
        .unwrap();
    assert_eq!(indexed.event_count(), before + 1);
    assert_revision_event(&indexed, EscrowState::Funded, ALICE, T0 + 30);
    let grant = indexed.inner().delegation().unwrap();
    assert_eq!(grant.delegate(), NEW_OPERATOR);
    assert_eq!(
        grant.spent(),
        100_000,
        "rotation never resets the settled volume"
    );
    assert_eq!(grant.spend_cap(), CAP);
    assert_eq!(grant.scopes(), DELEGATION_SCOPE_RELEASE);
}

#[test]
fn same_value_revisions_are_noops_and_emit_nothing() {
    let mut indexed = funded_indexed();
    let before = indexed.event_count();
    indexed
        .amend_delegation_spend_cap(ALICE, CAP, T0 + 1)
        .unwrap();
    indexed
        .amend_delegation_scopes(BOB, DELEGATION_SCOPE_RELEASE, T0 + 2)
        .unwrap();
    indexed
        .rotate_delegation_delegate(ALICE, OPERATOR, T0 + 3)
        .unwrap();
    assert_eq!(
        indexed.event_count(),
        before,
        "same-value revisions emit nothing"
    );
}

#[test]
fn refused_revisions_emit_nothing() {
    // No live grant: every leg refuses.
    let e = Escrow::initialize(ALICE, BOB, 1_000_000, EXPIRES_AT).unwrap();
    let mut bare = IndexedEscrow::wrap(VAULT, e);
    let before = bare.event_count();
    assert_eq!(
        bare.amend_delegation_spend_cap(ALICE, 1, T0),
        Err(EscrowError::InvalidDelegation)
    );
    assert_eq!(
        bare.amend_delegation_scopes(ALICE, DELEGATION_SCOPE_FUND, T0),
        Err(EscrowError::InvalidDelegation)
    );
    assert_eq!(
        bare.rotate_delegation_delegate(ALICE, NEW_OPERATOR, T0),
        Err(EscrowError::InvalidDelegation)
    );
    assert_eq!(bare.event_count(), before);

    // With a live grant and settled volume: zero delegate, bad
    // bitmaps, a cap below spent and a stranger all refuse and
    // emit nothing, leaving the grant untouched.
    let mut indexed = funded_indexed();
    indexed.release(OPERATOR, 100_000, None, BOB, T0).unwrap();
    let before = indexed.event_count();
    assert_eq!(
        indexed.rotate_delegation_delegate(ALICE, [0u8; 32], T0 + 1),
        Err(EscrowError::InvalidDelegation)
    );
    assert_eq!(
        indexed.amend_delegation_scopes(ALICE, 0, T0 + 1),
        Err(EscrowError::InvalidDelegation)
    );
    assert_eq!(
        indexed.amend_delegation_scopes(ALICE, 1 << 9, T0 + 1),
        Err(EscrowError::InvalidDelegation)
    );
    assert_eq!(
        indexed.amend_delegation_spend_cap(ALICE, 50_000, T0 + 1),
        Err(EscrowError::InvalidDelegation),
        "cap below live spent is fail-closed"
    );
    assert_eq!(
        indexed.amend_delegation_spend_cap(MALLORY, 900_000, T0 + 1),
        Err(EscrowError::Unauthorized)
    );
    assert_eq!(indexed.event_count(), before, "refusals emit nothing");
    let grant = indexed.inner().delegation().unwrap();
    assert_eq!(grant.delegate(), OPERATOR);
    assert_eq!(grant.scopes(), DELEGATION_SCOPE_RELEASE);
    assert_eq!(grant.spend_cap(), CAP);
    assert_eq!(grant.spent(), 100_000);
}

#[test]
fn grant_renew_revoke_emission_and_discriminant_unchanged() {
    // The reused event kind keeps its discriminant and name.
    assert_eq!(EscrowEventKind::DelegationGranted as u8, 53);
    assert_eq!(
        EscrowEventKind::DelegationGranted.name(),
        "delegation_granted"
    );
    assert_eq!(EscrowEventKind::DelegationRevoked as u8, 54);
    assert_eq!(
        EscrowEventKind::DelegationRevoked.name(),
        "delegation_revoked"
    );

    let e = Escrow::initialize(ALICE, BOB, 1_000_000, EXPIRES_AT).unwrap();
    let mut indexed = IndexedEscrow::wrap(VAULT, e);
    let before = indexed.event_count();
    indexed
        .delegate_authority_with_expiry(ALICE, OPERATOR, DELEGATION_SCOPE_RELEASE, T0 + 1_000, T0)
        .unwrap();
    assert_eq!(indexed.event_count(), before + 1, "grant still emits");
    indexed.renew_delegation(BOB, T0 + 2_000, T0 + 1).unwrap();
    assert_eq!(indexed.event_count(), before + 2, "renewal still emits");
    assert_revision_event(&indexed, EscrowState::Uninitialized, BOB, T0 + 1);
    indexed.revoke_delegation(ALICE, T0 + 2).unwrap();
    assert_eq!(indexed.event_count(), before + 3, "revocation still emits");
    assert_eq!(
        indexed.events().last().unwrap().kind,
        EscrowEventKind::DelegationRevoked
    );
}

#[test]
fn uninitialized_and_funded_revisions_share_the_shape() {
    // Uninitialized: from == to == Uninitialized.
    let e = Escrow::initialize(ALICE, BOB, 1_000_000, EXPIRES_AT).unwrap();
    let mut fresh = IndexedEscrow::wrap(VAULT, e);
    fresh
        .delegate_authority_with_spend_cap(ALICE, OPERATOR, DELEGATION_SCOPE_RELEASE, CAP, T0)
        .unwrap();
    let before = fresh.event_count();
    fresh
        .amend_delegation_spend_cap(BOB, 600_000, T0 + 5)
        .unwrap();
    assert_eq!(fresh.event_count(), before + 1);
    assert_revision_event(&fresh, EscrowState::Uninitialized, BOB, T0 + 5);

    // Funded: from == to == Funded, same kind/actor/amounts.
    let mut funded = funded_indexed();
    let before = funded.event_count();
    funded
        .rotate_delegation_delegate(BOB, NEW_OPERATOR, T0 + 6)
        .unwrap();
    assert_eq!(funded.event_count(), before + 1);
    assert_revision_event(&funded, EscrowState::Funded, BOB, T0 + 6);
}

#[test]
fn program_handlers_emit_on_change_only() {
    let src = std::fs::read_to_string("../programs/escrow-vault/src/program.rs")
        .expect("program.rs readable from escrow-state package root");
    for handler in [
        "pub fn amend_delegation_spend_cap(",
        "pub fn amend_delegation_scopes(",
        "pub fn rotate_delegation_delegate(",
    ] {
        let start = src.find(handler).expect("handler present");
        let rest = &src[start..];
        let end = rest[handler.len()..]
            .find("\n    pub fn ")
            .map(|i| i + handler.len())
            .unwrap_or(rest.len());
        let body = &rest[..end];
        assert!(
            body.contains("let before = escrow.delegation();"),
            "{handler} snapshots the grant before the transition"
        );
        assert!(
            body.contains("write_escrow(&mut ctx.accounts.vault, &escrow);"),
            "{handler} writes the escrow back"
        );
        assert!(
            body.contains("if escrow.delegation() != before {"),
            "{handler} emits only on an actual change"
        );
        assert!(
            body.contains("emit_transition(")
                && body.contains("escrow_state::EscrowEventKind::DelegationGranted"),
            "{handler} emits DelegationGranted"
        );
        assert!(
            body.contains("Some(ctx.accounts.caller.key())"),
            "{handler} names the revising party as actor"
        );
        let write_at = body.find("write_escrow").unwrap();
        let emit_at = body.find("emit_transition(").unwrap();
        assert!(write_at < emit_at, "{handler} emits after write_escrow");
    }
    // AV-660 (the separate item AV-659 deferred to) attributes
    // the renew handler's emit to the caller, like the three
    // revision legs above.
    let start = src.find("pub fn renew_delegation(").expect("renew present");
    let rest = &src[start..];
    let end = rest.find("\n    pub fn ").unwrap_or(rest.len());
    assert!(
        rest[..end].contains("Some(ctx.accounts.caller.key())"),
        "renew handler names the renewing party as actor (AV-660)"
    );
}
