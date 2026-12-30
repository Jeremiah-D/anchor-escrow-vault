//! AV-651: the plain funded-unit interest harvest emits `Claimed`,
//! like the settlement-rate legs already did.
//!
//! `Escrow::claim_interest` moves funds into `interest_paid`, but
//! it was the only interest path with no event: the dual-signed
//! and oracle-rated legs emit `Claimed` (`from == to == Funded`,
//! payout = the interest, zero fee leg), while the plain /
//! price-gated / TWAP-gated / slot-gated funded-unit entries had
//! no `IndexedEscrow` wrapper at all and the program handler
//! emitted nothing — an indexer could not rebuild `interest_paid`
//! from the event stream. AV-651 adds the four wrappers and the
//! one shared emission in the handler (all three routes), reusing
//! `Claimed` — no new event kind, error code or instruction. An
//! `Ok(0)` zero harvest still emits, mirroring the settlement
//! legs; a refused harvest emits nothing.
//!
//! `program.rs` is not part of the cargo package, so the handler
//! shape is pinned by source text (the AV-636/639 precedent).

use escrow_state::{
    link_chain, link_swap, Escrow, EscrowError, EscrowEventKind, EscrowState, IndexedEscrow,
    PriceDirection, PriceGate, PriceQuote, PriceSample, ScriptedPriceFeed, StaticPriceFeed,
    StaticSlotClock,
};

const ALICE: [u8; 32] = [0xAA; 32];
const BOB: [u8; 32] = [0xBB; 32];
const MALLORY: [u8; 32] = [0xEE; 32];
const ID_A: [u8; 32] = [0xA1; 32];
const ID_B: [u8; 32] = [0xB2; 32];
const ID_C: [u8; 32] = [0xC3; 32];
const FUND_AT: u64 = 1_700_000_000;
const YEAR: u64 = 31_536_000;
const CLAIM_AT: u64 = FUND_AT + YEAR;
const EXPIRES_AT: u64 = 2_000_000_000;
const SLOT: u64 = 100_000;

/// 1_000_000 principal at 500 bps, funded at `FUND_AT`, so one
/// year accrues exactly 50_000 of interest.
fn interest_escrow() -> Escrow {
    let mut e = Escrow::initialize(ALICE, BOB, 1_000_000, EXPIRES_AT)
        .unwrap()
        .with_interest(500)
        .unwrap();
    e.fund(ALICE, FUND_AT).unwrap();
    e
}

fn assert_claimed_shape(indexed: &IndexedEscrow, payout: u64, at: u64) {
    let ev = indexed.events().last().expect("an event was emitted");
    assert_eq!(ev.kind, EscrowEventKind::Claimed);
    assert_eq!((ev.from, ev.to), (EscrowState::Funded, EscrowState::Funded));
    assert_eq!(ev.amounts.payout, payout);
    assert_eq!(ev.amounts.fee, 0, "the yield leg rides fee-free");
    assert_eq!(ev.amounts.refund, 0);
    assert_eq!(ev.amounts.penalty, 0);
    assert_eq!(ev.at, at);
}

#[test]
fn plain_harvest_emits_claimed_and_payout_rebuilds_interest_paid() {
    let mut indexed = IndexedEscrow::wrap(ID_A, interest_escrow());
    let before = indexed.event_count();
    let paid = indexed.claim_interest(BOB, CLAIM_AT).unwrap();
    assert_eq!(paid, 50_000);
    assert_eq!(indexed.event_count(), before + 1);
    assert_claimed_shape(&indexed, 50_000, CLAIM_AT);
    assert_eq!(indexed.inner().interest_paid(), 50_000);
    assert_eq!(indexed.inner().released_amount(), 0);
    assert_eq!(indexed.inner().state(), EscrowState::Funded);

    // A second harvest a year later: the Σ event payout is the
    // audited `interest_paid` — the stream rebuilds the counter.
    let paid = indexed.claim_interest(BOB, CLAIM_AT + YEAR).unwrap();
    assert_eq!(paid, 50_000);
    assert_claimed_shape(&indexed, 50_000, CLAIM_AT + YEAR);
    let stream_total: u64 = indexed
        .events()
        .iter()
        .filter(|ev| ev.kind == EscrowEventKind::Claimed)
        .map(|ev| ev.amounts.payout)
        .sum();
    assert_eq!(stream_total, indexed.inner().interest_paid());
    assert_eq!(indexed.inner().released_amount(), 0);
}

#[test]
fn zero_harvest_still_emits() {
    // Configured but unearned: Ok(0), and the crank itself is the
    // observable — exactly like the settlement legs.
    let mut indexed = IndexedEscrow::wrap(ID_A, interest_escrow());
    let before = indexed.event_count();
    assert_eq!(indexed.claim_interest(BOB, FUND_AT).unwrap(), 0);
    assert_eq!(indexed.event_count(), before + 1);
    assert_claimed_shape(&indexed, 0, FUND_AT);
    assert_eq!(indexed.inner().interest_paid(), 0);
}

#[test]
fn refused_harvest_emits_nothing() {
    let mut indexed = IndexedEscrow::wrap(ID_A, interest_escrow());
    let before = indexed.event_count();
    assert_eq!(
        indexed.claim_interest(MALLORY, CLAIM_AT),
        Err(EscrowError::Unauthorized)
    );
    assert_eq!(
        indexed.claim_interest(ALICE, CLAIM_AT),
        Err(EscrowError::Unauthorized),
        "the initializer cannot pull the taker's yield"
    );
    assert_eq!(indexed.event_count(), before);
    assert_eq!(indexed.inner().interest_paid(), 0);

    // No rate configured is InterestNotEnabled, also eventless.
    let mut plain = Escrow::initialize(ALICE, BOB, 1_000_000, EXPIRES_AT).unwrap();
    plain.fund(ALICE, FUND_AT).unwrap();
    let mut indexed = IndexedEscrow::wrap(ID_A, plain);
    let before = indexed.event_count();
    assert_eq!(
        indexed.claim_interest(BOB, CLAIM_AT),
        Err(EscrowError::InterestNotEnabled)
    );
    assert_eq!(indexed.event_count(), before);
}

#[test]
fn price_gated_harvest_emits_same_shape_and_gate_failure_is_silent() {
    let mut e = Escrow::initialize(ALICE, BOB, 1_000_000, EXPIRES_AT)
        .unwrap()
        .with_interest(500)
        .unwrap()
        .with_price_gate(PriceGate {
            direction: PriceDirection::AtOrAbove,
            target: 100,
            max_staleness_secs: 60,
        })
        .unwrap();
    e.fund(ALICE, FUND_AT).unwrap();
    let mut indexed = IndexedEscrow::wrap(ID_A, e);
    let before = indexed.event_count();

    let dark = StaticPriceFeed::empty();
    assert_eq!(
        indexed.claim_interest_price_gated(BOB, CLAIM_AT, &dark),
        Err(EscrowError::PriceGateNotSatisfied)
    );
    assert_eq!(indexed.event_count(), before, "gate failure emits nothing");
    assert_eq!(indexed.inner().interest_paid(), 0);

    let feed = StaticPriceFeed::new(150, CLAIM_AT);
    assert_eq!(
        indexed
            .claim_interest_price_gated(BOB, CLAIM_AT, &feed)
            .unwrap(),
        50_000
    );
    assert_eq!(indexed.event_count(), before + 1);
    assert_claimed_shape(&indexed, 50_000, CLAIM_AT);
    assert_eq!(indexed.inner().interest_paid(), 50_000);
}

#[test]
fn twap_gated_harvest_emits_same_shape() {
    let mut e = Escrow::initialize(ALICE, BOB, 1_000_000, EXPIRES_AT)
        .unwrap()
        .with_interest(500)
        .unwrap()
        .with_twap_gate(100, 100, PriceDirection::AtOrAbove)
        .unwrap();
    e.fund(ALICE, FUND_AT).unwrap();
    let mut indexed = IndexedEscrow::wrap(ID_A, e);
    let before = indexed.event_count();
    let feed = ScriptedPriceFeed::new(
        PriceQuote {
            price: 150,
            observed_at: CLAIM_AT,
        },
        vec![PriceSample {
            slot: SLOT - 100,
            price: 150,
        }],
    );
    assert_eq!(
        indexed
            .claim_interest_twap_gated(BOB, CLAIM_AT, SLOT, &feed)
            .unwrap(),
        50_000
    );
    assert_eq!(indexed.event_count(), before + 1);
    assert_claimed_shape(&indexed, 50_000, CLAIM_AT);
    assert_eq!(indexed.inner().interest_paid(), 50_000);
}

#[test]
fn slot_gated_harvest_emits_only_once_unlocked() {
    let mut e = Escrow::initialize(ALICE, BOB, 1_000_000, EXPIRES_AT)
        .unwrap()
        .with_interest(500)
        .unwrap()
        .with_slot_timelock(1_000)
        .unwrap();
    e.fund_with_slot(ALICE, FUND_AT, SLOT).unwrap();
    let mut indexed = IndexedEscrow::wrap(ID_A, e);
    let before = indexed.event_count();

    let early = StaticSlotClock::new(SLOT + 999);
    assert_eq!(
        indexed.claim_interest_slot_gated(BOB, CLAIM_AT, &early),
        Err(EscrowError::TimelockNotReached)
    );
    assert_eq!(
        indexed.event_count(),
        before,
        "locked harvest emits nothing"
    );
    assert_eq!(indexed.inner().interest_paid(), 0);

    let unlocked = StaticSlotClock::new(SLOT + 1_000);
    assert_eq!(
        indexed
            .claim_interest_slot_gated(BOB, CLAIM_AT, &unlocked)
            .unwrap(),
        50_000
    );
    assert_eq!(indexed.event_count(), before + 1);
    assert_claimed_shape(&indexed, 50_000, CLAIM_AT);
}

#[test]
fn linked_escrows_still_refuse_and_emit_nothing() {
    // Chain-linked: the single-side harvest refusal is unchanged.
    let mut e = Escrow::initialize(ALICE, BOB, 1_000_000, EXPIRES_AT)
        .unwrap()
        .with_interest(500)
        .unwrap();
    link_chain(&mut e, ALICE, ID_A, ID_C).unwrap();
    e.fund(ALICE, FUND_AT).unwrap();
    let mut indexed = IndexedEscrow::wrap(ID_A, e);
    let before = indexed.event_count();
    assert_eq!(
        indexed.claim_interest(BOB, CLAIM_AT),
        Err(EscrowError::ChainLinkActive)
    );
    assert_eq!(indexed.event_count(), before);
    assert_eq!(indexed.inner().interest_paid(), 0);

    // Swap-linked: same, on the mirrored pair.
    let mut a = Escrow::initialize(ALICE, BOB, 1_000_000, EXPIRES_AT)
        .unwrap()
        .with_interest(500)
        .unwrap();
    let mut b = Escrow::initialize(BOB, ALICE, 500_000, EXPIRES_AT).unwrap();
    link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000_000, 500_000).unwrap();
    a.fund(ALICE, FUND_AT).unwrap();
    let mut indexed = IndexedEscrow::wrap(ID_A, a);
    let before = indexed.event_count();
    assert_eq!(
        indexed.claim_interest(BOB, CLAIM_AT),
        Err(EscrowError::SwapLinkActive)
    );
    assert_eq!(indexed.event_count(), before);
    assert_eq!(indexed.inner().interest_paid(), 0);
}

#[test]
fn program_handler_emits_once_after_write_escrow() {
    let src = std::fs::read_to_string("../programs/escrow-vault/src/program.rs")
        .expect("program.rs readable from escrow-state package root");
    let start = src
        .find("pub fn claim_interest(")
        .expect("claim_interest handler present");
    let rest = &src[start..];
    let end = rest.find("\n    pub fn ").unwrap_or(rest.len());
    let body = &rest[..end];

    // All three routes share the one emission, after the write.
    assert_eq!(body.matches("emit_transition(").count(), 1);
    let write = body
        .find("write_escrow(&mut ctx.accounts.vault, &escrow);")
        .expect("handler writes the escrow back");
    let emit = body.find("emit_transition(").expect("handler emits");
    assert!(write < emit, "emission follows write_escrow");
    assert!(body.contains("escrow_state::EscrowEventKind::Claimed"));
    // The funded-unit payout rides `payout`, fee leg zero.
    let emit_block = &body[emit..];
    assert!(emit_block
        .contains("\n            paid,\n            0,\n            0,\n            now,"));
    // No zero-harvest early return skips the emission.
    assert!(!body.contains("if paid == 0"));
}
