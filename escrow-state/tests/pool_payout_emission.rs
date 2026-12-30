//! AV-653: insurance-pool payouts emit `PoolPaidOut`.
//!
//! `Escrow::pool_payout` moves neutral pool funds to an authorized
//! beneficiary, but it was the only fund exit with no event: the
//! slash inflow emits `Slashed` and the protocol-fee extraction
//! emits `FeeWithdrawn`, while the pool outflow had no
//! `IndexedEscrow` wrapper, no event kind, and a program handler
//! that emitted nothing — an indexer could not rebuild
//! `pool_payout_paid` per payout, and an arbiter / multisig drain
//! of pool funds left no audit trail naming its authorizer.
//! AV-653 appends `PoolPaidOut` (discriminant 185), adds the
//! wrapper (`from == to == Funded`, payout = the amount paid,
//! fee/refund zero, caller = the authorizing authority), and the
//! one emission in the handler after `write_escrow`. The
//! beneficiary stays a transient param, never an event field; a
//! refused payout emits nothing. No new instruction, error code
//! or layout.
//!
//! `program.rs` is not part of the cargo package, so the handler
//! shape is pinned by source text (the AV-649/651 precedent).

use escrow_state::{Escrow, EscrowError, EscrowEventKind, EscrowState, IndexedEscrow};

const ALICE: [u8; 32] = [0xAA; 32]; // initializer
const BOB: [u8; 32] = [0xBB; 32]; // taker (allowlisted beneficiary)
const CAROL: [u8; 32] = [0xCC; 32]; // arbiter
const BENEFICIARY: [u8; 32] = [0xD0; 32]; // not allowlisted
const PENALTY: [u8; 32] = [0xDD; 32];
const MULTISIG_PROGRAM: [u8; 32] = [0xE4; 32];
const MULTISIG_PDA: [u8; 32] = [0xE5; 32];
const MALLORY: [u8; 32] = [0xEE; 32];
const ID: [u8; 32] = [0xA1; 32];
const EXPIRES_AT: u64 = 1_800_000_000;
const T0: u64 = 1_700_000_000;
const DEADLINE: u64 = T0 + 86_400;
const WINDOW: u64 = 7 * 86_400;
const PAYOUT_AT: u64 = DEADLINE + WINDOW;
const AMOUNT: u64 = 1_000_000;
const SLASHED: u64 = 200_000;

/// A funded, pooled escrow whose slash already landed in the pool
/// (via the pure logic, before wrapping), ready to pay out once
/// the appeal window lapses.
fn pooled_slashed(opt_in: bool) -> Escrow {
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES_AT)
        .unwrap()
        .with_slash_terms(PENALTY, DEADLINE)
        .unwrap()
        .with_appeal_window(WINDOW)
        .unwrap()
        .with_arbiter(CAROL)
        .unwrap()
        .with_multisig_authority(MULTISIG_PROGRAM, MULTISIG_PDA, 2)
        .unwrap();
    if opt_in {
        e = e.with_insurance_pool().unwrap();
    }
    e.fund(ALICE, T0).unwrap();
    e.slash(ALICE, SLASHED, None, DEADLINE).unwrap();
    e
}

fn assert_pool_paid_out_shape(indexed: &IndexedEscrow, payout: u64, authority: [u8; 32]) {
    let ev = indexed.events().last().expect("an event was emitted");
    assert_eq!(ev.kind, EscrowEventKind::PoolPaidOut);
    assert_eq!(ev.kind as u8, 185, "appended discriminant");
    assert_eq!(ev.kind.name(), "pool_paid_out");
    assert_eq!((ev.from, ev.to), (EscrowState::Funded, EscrowState::Funded));
    assert_eq!(ev.amounts.payout, payout);
    assert_eq!(ev.amounts.fee, 0, "no fee is sliced from pool money");
    assert_eq!(ev.amounts.refund, 0);
    assert_eq!(ev.amounts.penalty, 0);
    assert_eq!(ev.caller, Some(authority), "the drain names its authorizer");
    assert_eq!(ev.at, PAYOUT_AT);
}

#[test]
fn arbiter_payout_emits_pool_paid_out_and_stream_rebuilds_counter() {
    let mut indexed = IndexedEscrow::wrap(ID, pooled_slashed(true));
    let before = indexed.event_count();
    let paid = indexed
        .pool_payout(CAROL, BOB, 50_000, None, PAYOUT_AT)
        .unwrap();
    assert_eq!(paid, 50_000);
    assert_eq!(indexed.event_count(), before + 1);
    assert_pool_paid_out_shape(&indexed, 50_000, CAROL);
    assert_eq!(indexed.inner().pool_payout_paid(), 50_000);
    assert_eq!(indexed.inner().pool_paid(), SLASHED - 50_000);
    assert_eq!(indexed.inner().state(), EscrowState::Funded);

    // Drain the rest: the Σ event payout is the audited
    // `pool_payout_paid` — the stream rebuilds the counter.
    let paid = indexed
        .pool_payout(CAROL, BOB, SLASHED - 50_000, None, PAYOUT_AT)
        .unwrap();
    assert_eq!(paid, SLASHED - 50_000);
    assert_pool_paid_out_shape(&indexed, SLASHED - 50_000, CAROL);
    let stream_total: u64 = indexed
        .events()
        .iter()
        .filter(|ev| ev.kind == EscrowEventKind::PoolPaidOut)
        .map(|ev| ev.amounts.payout)
        .sum();
    assert_eq!(stream_total, indexed.inner().pool_payout_paid());
    assert_eq!(indexed.inner().pool_paid(), 0);
    assert_eq!(
        indexed.inner().released_amount(),
        0,
        "pool money never rides released"
    );
}

#[test]
fn multisig_payout_caller_shape_matches_arbiter_leg() {
    let mut indexed = IndexedEscrow::wrap(ID, pooled_slashed(true));
    let before = indexed.event_count();
    let paid = indexed
        .pool_payout(MULTISIG_PDA, BOB, SLASHED, None, PAYOUT_AT)
        .unwrap();
    assert_eq!(paid, SLASHED);
    assert_eq!(indexed.event_count(), before + 1);
    assert_pool_paid_out_shape(&indexed, SLASHED, MULTISIG_PDA);
    assert_eq!(indexed.inner().pool_payout_paid(), SLASHED);
}

#[test]
fn refused_amounts_and_stranger_emit_nothing() {
    let mut indexed = IndexedEscrow::wrap(ID, pooled_slashed(true));
    let before = indexed.event_count();
    for (authority, amount) in [(CAROL, 0), (CAROL, SLASHED + 1), (MALLORY, 1), (ALICE, 1)] {
        assert_eq!(
            indexed.pool_payout(authority, BOB, amount, None, PAYOUT_AT),
            Err(EscrowError::InvalidPoolPayout),
            "authority {authority:?} amount {amount} must be refused"
        );
    }
    assert_eq!(indexed.event_count(), before, "failures emit nothing");
    assert_eq!(indexed.inner().pool_payout_paid(), 0);
    assert_eq!(indexed.inner().pool_paid(), SLASHED);
}

#[test]
fn not_opted_in_and_encumbered_payouts_emit_nothing() {
    // No pool opted in: refused even for the arbiter.
    let mut indexed = IndexedEscrow::wrap(ID, pooled_slashed(false));
    let before = indexed.event_count();
    assert_eq!(
        indexed.pool_payout(CAROL, BOB, 1, None, PAYOUT_AT),
        Err(EscrowError::InvalidPoolPayout)
    );
    assert_eq!(indexed.event_count(), before);

    // Encumbered: the pooled slash is still appealable one second
    // before the window lapses.
    let mut indexed = IndexedEscrow::wrap(ID, pooled_slashed(true));
    let before = indexed.event_count();
    assert_eq!(
        indexed.pool_payout(CAROL, BOB, 1, None, PAYOUT_AT - 1),
        Err(EscrowError::InvalidPoolPayout)
    );
    assert_eq!(indexed.event_count(), before);
    assert_eq!(indexed.inner().pool_payout_paid(), 0);
}

#[test]
fn beneficiary_gate_refusal_emits_nothing() {
    let mut indexed = IndexedEscrow::wrap(ID, pooled_slashed(true));
    let before = indexed.event_count();
    assert_eq!(
        indexed.pool_payout(CAROL, BENEFICIARY, 1, None, PAYOUT_AT),
        Err(EscrowError::PayoutNotAllowlisted),
        "the AV-49/96 recipient gate still binds the beneficiary"
    );
    assert_eq!(indexed.event_count(), before);
    assert_eq!(indexed.inner().pool_payout_paid(), 0);
}

#[test]
fn slash_inflow_event_does_not_regress() {
    // Slash through the wrapper first: the inflow event keeps its
    // shape (penalty leg, callerless), then the payout event
    // follows it in seq order.
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES_AT)
        .unwrap()
        .with_slash_terms(PENALTY, DEADLINE)
        .unwrap()
        .with_appeal_window(WINDOW)
        .unwrap()
        .with_arbiter(CAROL)
        .unwrap()
        .with_insurance_pool()
        .unwrap();
    e.fund(ALICE, T0).unwrap();
    let mut indexed = IndexedEscrow::wrap(ID, e);
    let slashed = indexed.slash(ALICE, SLASHED, None, DEADLINE).unwrap();
    assert_eq!(slashed, SLASHED);
    let ev = indexed.events().last().expect("slash emitted");
    assert_eq!(ev.kind, EscrowEventKind::Slashed);
    assert_eq!(ev.amounts.penalty, SLASHED);
    assert_eq!(ev.amounts.payout, 0);
    assert_eq!((ev.from, ev.to), (EscrowState::Funded, EscrowState::Funded));
    let slash_seq = ev.seq;

    indexed
        .pool_payout(CAROL, BOB, SLASHED, None, PAYOUT_AT)
        .unwrap();
    let ev = indexed.events().last().expect("payout emitted");
    assert_eq!(ev.kind, EscrowEventKind::PoolPaidOut);
    assert_eq!(ev.seq, slash_seq + 1, "inflow then outflow, in order");
}

#[test]
fn discriminants_0_to_184_unchanged_pool_paid_out_appended() {
    // Declaration-order discriminants: the append must not move
    // any existing kind (anchors across the range, incl. the
    // previous tail).
    assert_eq!(EscrowEventKind::Initialized as u8, 0);
    assert_eq!(EscrowEventKind::Slashed as u8, 42);
    assert_eq!(EscrowEventKind::FeeWithdrawn as u8, 85);
    assert_eq!(EscrowEventKind::InsurancePoolAmended as u8, 168);
    assert_eq!(EscrowEventKind::TieredQuorumDisabled as u8, 184);
    assert_eq!(EscrowEventKind::PoolPaidOut as u8, 185);
}

#[test]
fn program_handler_emits_pool_paid_out_after_write() {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = manifest
        .parent()
        .expect("escrow-state lives under the repo root")
        .join("programs/escrow-vault/src/program.rs");
    let src = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("program.rs readable at {}: {e}", path.display()));
    let start = src
        .find("pub fn pool_payout(")
        .expect("pool_payout handler present");
    let end = src[start..]
        .find("pub fn initialize_rent_sweep_grace(")
        .map(|i| start + i)
        .expect("next handler present");
    let handler = &src[start..end];
    assert_eq!(
        handler.matches("emit_transition(").count(),
        1,
        "exactly one emission in the handler"
    );
    assert!(
        handler.contains("escrow_state::EscrowEventKind::PoolPaidOut"),
        "handler emits PoolPaidOut"
    );
    assert!(
        handler.contains("Some(ctx.accounts.authority.key())"),
        "caller is the authorizing authority"
    );
    let write_at = handler.find("write_escrow(").expect("write present");
    let emit_at = handler.find("emit_transition(").expect("emit present");
    assert!(write_at < emit_at, "emission follows the write-back");
}
