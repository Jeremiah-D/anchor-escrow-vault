//! AV-645: milestone claim-deadline expiry persists on chain.
//!
//! The AV-225 pure logic expiry path is mutation-plus-error: a
//! vested tranche claimed strictly after its claim deadline is
//! marked skipped, its unclaimed remainder reroutes to the
//! refundable balance, and the call returns
//! `Err(MilestoneClaimExpired)`. `IndexedEscrow` catches that
//! error, emits `MilestoneClaimExpired`, and re-reports it. The
//! seven Anchor handlers, however, mapped the error straight
//! back with `.map_err(...)?` — the transaction aborted, Anchor
//! rolled the reroute back, `write_escrow` never ran, and the
//! in-order walk stayed wedged on the expired tranche forever
//! with no expiry event for indexers. The claim deadline
//! installed by AV-634 could only ever produce "always errors"
//! on chain.
//!
//! AV-645: every milestone release handler catches exactly
//! `MilestoneClaimExpired`, persists the skipped mutation via
//! `persist_milestone_claim_expired`, emits
//! `MilestoneClaimExpired` (payout/fee zero, refund = the
//! pre-call unclaimed remainder, caller = initializer, from ==
//! to), and returns zeros so the transaction lands. Gate,
//! attestation, and rate failures still propagate and write
//! nothing. No new instruction, error code, event kind, or
//! layout; the pure-logic `Err` channel is unchanged.
//!
//! `program.rs` is not part of the cargo package, so the handler
//! shape is pinned by source text (the AV-636/642 precedent);
//! the semantics run through the pure logic and the
//! `IndexedEscrow` wrapper the handlers mirror.

use escrow_state::{
    Escrow, EscrowError, EscrowEventKind, EscrowState, IndexedEscrow, MilestonePlan,
    PriceDirection, PriceGate, PriceQuote, ScriptedPriceFeed,
};

const ALICE: [u8; 32] = [0xAA; 32]; // initializer
const BOB: [u8; 32] = [0xBB; 32]; // taker
const VAULT: [u8; 32] = [0x33; 32];
const EXPIRES_AT: u64 = 1_800_000_000;
const FUND_AT: u64 = 1_700_000_000;
const DEADLINE: u64 = 1_750_000_000;

fn program_source() -> String {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = manifest
        .parent()
        .expect("escrow-state lives under the repo root")
        .join("programs/escrow-vault/src/program.rs");
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("program.rs readable at {}: {e}", path.display()))
}

/// The handler body slice: from its `pub fn` to the next
/// handler's `pub fn` (or end of file).
fn handler_slice<'a>(src: &'a str, name: &str) -> &'a str {
    let start = src
        .find(&format!("pub fn {name}("))
        .unwrap_or_else(|| panic!("handler {name} present"));
    let rest = &src[start + 1..];
    let end = rest
        .find("\n    pub fn ")
        .map_or(src.len(), |p| start + 1 + p);
    &src[start..end]
}

const SETTLED_HANDLERS: [&str; 4] = [
    "release_milestone_with_settlement_rate",
    "release_milestone_with_settlement_rate_oracle",
    "release_milestone_partial_with_settlement_rate_oracle",
    "release_milestone_partial_with_settlement_rate",
];
const PAYOUT_HANDLERS: [&str; 3] = [
    "release_milestone",
    "release_milestone_verified",
    "release_milestone_partial",
];

#[test]
fn all_seven_handlers_catch_expiry_persist_emit_and_return_zeros() {
    let src = program_source();
    for name in SETTLED_HANDLERS {
        let body = handler_slice(&src, name);
        assert!(
            body.contains("milestone_partial_remaining_at(index as usize)"),
            "{name} reads the unclaimed remainder before the call"
        );
        assert!(
            body.contains("Err(escrow_state::EscrowError::MilestoneClaimExpired) => {"),
            "{name} catches the expiry error"
        );
        assert!(
            body.contains("persist_milestone_claim_expired("),
            "{name} persists the expiry"
        );
        assert!(
            body.contains("return Ok((0, 0, 0));"),
            "{name} returns zero settle legs so the transaction lands"
        );
        assert!(
            body.contains("Err(e) => return Err(escrow_error(e)),"),
            "{name} still propagates every other error"
        );
    }
    for name in PAYOUT_HANDLERS {
        let body = handler_slice(&src, name);
        assert!(
            body.contains("milestone_partial_remaining_at(index as usize)"),
            "{name} reads the unclaimed remainder before the call"
        );
        assert!(
            body.contains("Err(escrow_state::EscrowError::MilestoneClaimExpired) => {"),
            "{name} catches the expiry error"
        );
        assert!(
            body.contains("persist_milestone_claim_expired("),
            "{name} persists the expiry"
        );
        assert!(
            body.contains("return Ok((0, 0));"),
            "{name} returns zero payout/fee so the transaction lands"
        );
        assert!(
            body.contains("Err(e) => return Err(escrow_error(e)),"),
            "{name} still propagates every other error"
        );
    }
    // Exactly the seven catches — no other handler swallows the
    // expiry error, and the helper is defined once.
    assert_eq!(
        src.matches("Err(escrow_state::EscrowError::MilestoneClaimExpired) => {")
            .count(),
        7
    );
    assert_eq!(
        src.matches("fn persist_milestone_claim_expired(").count(),
        1
    );
}

#[test]
fn persist_helper_writes_then_emits_expired_event() {
    let src = program_source();
    let start = src
        .find("fn persist_milestone_claim_expired(")
        .expect("helper present");
    let helper = &src[start..start + 1_600];
    let write_at = helper.find("write_escrow(vault, escrow);").expect("writes");
    let emit_at = helper.find("emit_transition(").expect("emits");
    assert!(
        write_at < emit_at,
        "the skipped mutation lands before the event"
    );
    assert!(helper.contains("escrow_state::EscrowEventKind::MilestoneClaimExpired"));
    assert!(helper.contains("refund,"));
    assert!(helper.contains("Some(caller)"));
    // The pre-AV-645 no-write-on-error shape is gone from the
    // partial handler's doc.
    assert!(!src.contains("no\n    /// write-on-error"));
}

/// Funded two-tranche escrow, tranche 0 deadline-armed and
/// dual-confirmed.
fn funded_confirmed() -> Escrow {
    let plan = MilestonePlan::new(&[400_000, 600_000]).unwrap();
    let mut e = Escrow::initialize(ALICE, BOB, 1_000_000, EXPIRES_AT)
        .unwrap()
        .with_milestones(plan)
        .unwrap()
        .with_milestone_claim_deadline(0, DEADLINE)
        .unwrap();
    e.fund(ALICE, FUND_AT).unwrap();
    e.confirm_milestone(ALICE, 0).unwrap();
    e.confirm_milestone(BOB, 0).unwrap();
    e
}

#[test]
fn expired_claim_reroutes_remainder_and_walk_continues() {
    let mut e = funded_confirmed();
    let err = e
        .release_milestone(ALICE, DEADLINE + 1, 0, None, BOB)
        .unwrap_err();
    assert_eq!(err, EscrowError::MilestoneClaimExpired);
    // The mutation the handler now persists: tranche 0 settled
    // as skipped, its amount in the refundable remainder.
    assert!(e.milestone_settled(0));
    assert_eq!(e.skipped_amount(), 400_000);
    assert_eq!(e.released_amount(), 0);
    assert_eq!(e.state(), EscrowState::Funded);
    // The walk moves on: tranche 1 confirms and releases.
    e.confirm_milestone(ALICE, 1).unwrap();
    e.confirm_milestone(BOB, 1).unwrap();
    let (payout, fee) = e
        .release_milestone(ALICE, DEADLINE + 2, 1, None, BOB)
        .unwrap();
    assert_eq!(payout + fee, 600_000);
    assert!(e.milestone_settled(1));
}

#[test]
fn claim_exactly_at_deadline_is_on_time() {
    let mut e = funded_confirmed();
    let (payout, fee) = e.release_milestone(ALICE, DEADLINE, 0, None, BOB).unwrap();
    assert_eq!(payout + fee, 400_000);
    assert_eq!(e.skipped_amount(), 0);
}

#[test]
fn unconfirmed_tranche_past_deadline_moves_nothing() {
    let plan = MilestonePlan::new(&[400_000, 600_000]).unwrap();
    let mut e = Escrow::initialize(ALICE, BOB, 1_000_000, EXPIRES_AT)
        .unwrap()
        .with_milestones(plan)
        .unwrap()
        .with_milestone_claim_deadline(0, DEADLINE)
        .unwrap();
    e.fund(ALICE, FUND_AT).unwrap();
    // No confirmations: expiry never fires on an unvested tranche.
    let err = e
        .release_milestone(ALICE, DEADLINE + 1, 0, None, BOB)
        .unwrap_err();
    assert_eq!(err, EscrowError::MilestoneNotConfirmed);
    assert!(!e.milestone_settled(0));
    assert_eq!(e.skipped_amount(), 0);
}

#[test]
fn partial_slice_then_expiry_returns_only_remainder() {
    let mut e = funded_confirmed();
    let (payout, fee) = e
        .release_milestone_partial(ALICE, DEADLINE - 10, 0, 150_000, None, BOB)
        .unwrap();
    assert_eq!(payout + fee, 150_000);
    assert_eq!(e.milestone_partial_remaining_at(0), Some(250_000));
    let err = e
        .release_milestone_partial(ALICE, DEADLINE + 1, 0, 10_000, None, BOB)
        .unwrap_err();
    assert_eq!(err, EscrowError::MilestoneClaimExpired);
    // Only the unclaimed remainder reroutes; the settled slice
    // stays paid. This remainder is the handler's refund leg.
    assert_eq!(e.skipped_amount(), 250_000);
    assert!(e.milestone_settled(0));
}

#[test]
fn indexed_expiry_event_carries_refund_caller_and_index() {
    let mut e = IndexedEscrow::wrap(VAULT, funded_confirmed());
    let err = e
        .release_milestone(ALICE, 0, None, BOB, DEADLINE + 1)
        .unwrap_err();
    assert_eq!(err, EscrowError::MilestoneClaimExpired);
    let event = e.events().last().expect("expiry event emitted");
    assert_eq!(event.kind, EscrowEventKind::MilestoneClaimExpired);
    assert_eq!(event.from, EscrowState::Funded);
    assert_eq!(event.to, EscrowState::Funded);
    assert_eq!(event.amounts.payout, 0);
    assert_eq!(event.amounts.fee, 0);
    assert_eq!(event.amounts.refund, 400_000);
    assert_eq!(event.caller, None);
    let history = e.event_history();
    assert_eq!(
        history.last().expect("history entry").actor,
        Some(ALICE[..8].try_into().unwrap())
    );
    assert_eq!(event.milestone_claim_expired, Some(0));
    assert_eq!(e.inner().skipped_amount(), 400_000);
}

#[test]
fn gate_failure_past_deadline_is_not_captured() {
    // A price-gated escrow whose gate is unsatisfied reports the
    // gate, not the expiry — the handler catch never sees
    // MilestoneClaimExpired, so nothing persists.
    let plan = MilestonePlan::new(&[400_000, 600_000]).unwrap();
    let mut e = Escrow::initialize(ALICE, BOB, 1_000_000, EXPIRES_AT)
        .unwrap()
        .with_milestones(plan)
        .unwrap()
        .with_milestone_claim_deadline(0, DEADLINE)
        .unwrap()
        .with_price_gate(PriceGate {
            direction: PriceDirection::AtOrAbove,
            target: 150_000_000,
            max_staleness_secs: 3_600,
        })
        .unwrap();
    e.fund(ALICE, FUND_AT).unwrap();
    e.confirm_milestone(ALICE, 0).unwrap();
    e.confirm_milestone(BOB, 0).unwrap();
    let feed = ScriptedPriceFeed::new(
        PriceQuote {
            price: 100_000_000,
            observed_at: DEADLINE + 1,
        },
        Vec::new(),
    );
    let err = e
        .release_milestone_price_gated(ALICE, DEADLINE + 1, 0, None, BOB, &feed)
        .unwrap_err();
    assert_eq!(err, EscrowError::PriceGateNotSatisfied);
    assert!(!e.milestone_settled(0));
    assert_eq!(e.skipped_amount(), 0);
}

#[test]
fn repeat_claim_on_expired_tranche_does_not_double_count() {
    let mut e = funded_confirmed();
    assert_eq!(
        e.release_milestone(ALICE, DEADLINE + 1, 0, None, BOB)
            .unwrap_err(),
        EscrowError::MilestoneClaimExpired
    );
    assert_eq!(e.skipped_amount(), 400_000);
    // The walk has moved past tranche 0; claiming it again is a
    // plain refusal and skipped does not accumulate twice.
    assert!(e
        .release_milestone(ALICE, DEADLINE + 2, 0, None, BOB)
        .is_err());
    assert_eq!(e.skipped_amount(), 400_000);
}

#[test]
fn expiry_error_and_event_codes_unchanged() {
    // No new error code or event kind: 355 / discriminant 90
    // ride exactly as AV-225 shipped them.
    assert_eq!(EscrowError::MilestoneClaimExpired.code(), 355);
    let mut e = IndexedEscrow::wrap(VAULT, funded_confirmed());
    let _ = e.release_milestone(ALICE, 0, None, BOB, DEADLINE + 1);
    let event = e.events().last().expect("expiry event emitted");
    assert_eq!(event.kind, EscrowEventKind::MilestoneClaimExpired);
    assert_eq!(event.amounts.refund, 400_000);
}
