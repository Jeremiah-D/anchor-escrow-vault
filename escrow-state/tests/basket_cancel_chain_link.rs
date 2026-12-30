//! AV-650: basket cancel chain-link guard — the basket cancel
//! family (`cancel_basket`, `cancel_expired_basket`,
//! `cancel_basket_all`) was the last chain bypass: the basket
//! releases already refused a live chain link (AV-647), but the
//! cancels checked only the swap link and never cleared
//! `chain_link`, so a chain-linked basket A could refund every
//! leg to the initializer, leave downstream B unfunded, and emit
//! no `ChainBroken`.
//!
//! Now a *non-terminal* per-leg cancel (more than one unsettled
//! leg) refuses `ChainLinkActive` (code 353) right after the
//! swap-link refusal — the `cancel_partial` ordering — with no
//! state change and no event. Cancelling the last unsettled leg
//! and the atomic `cancel_basket_all` are terminal exits: they
//! clear `chain_link` (read back `None`) and the indexed layer
//! emits `ChainBroken` after `BasketCancelled` /
//! `BasketExpiredCancelled`. Unlinked baskets cancel exactly as
//! before, and a live swap link still refuses first. No new
//! instruction, event kind, or error code.

use escrow_state::{
    link_chain, link_swap, Escrow, EscrowError, EscrowEventKind, EscrowState, IndexedEscrow,
};

const ALICE: [u8; 32] = [0xAA; 32];
const BOB: [u8; 32] = [0xBB; 32];
const MINT_A: [u8; 32] = [0xA1; 32];
const MINT_B: [u8; 32] = [0xB2; 32];
const ID_A: [u8; 32] = [0xC1; 32];
const ID_B: [u8; 32] = [0xD2; 32];
const EXPIRES_AT: u64 = 1_800_000_000;
const T0: u64 = 1_700_000_000;

/// Chain-linked, funded basket A (ALICE -> BOB) with the given
/// legs; the downstream id is `ID_B`.
fn linked_basket(legs: &[([u8; 32], u64)]) -> Escrow {
    let mut a = Escrow::initialize(ALICE, BOB, 999, EXPIRES_AT)
        .unwrap()
        .with_basket(legs)
        .unwrap();
    link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
    a.fund(ALICE, T0).unwrap();
    a
}

fn leg_released(e: &Escrow) -> Vec<u64> {
    e.basket()
        .expect("basket present")
        .as_slice()
        .iter()
        .map(|l| l.released)
        .collect()
}

#[test]
fn non_terminal_cancel_basket_refuses_chain_linked_untouched() {
    let mut a = linked_basket(&[(MINT_A, 1_000), (MINT_B, 2_000)]);
    assert_eq!(
        a.cancel_basket(ALICE, Some(MINT_A), T0 + 10),
        Err(EscrowError::ChainLinkActive)
    );
    assert_eq!(EscrowError::ChainLinkActive.code(), 353);
    // Nothing moved: still Funded, no leg settled, link intact.
    assert_eq!(a.state(), EscrowState::Funded);
    assert_eq!(leg_released(&a), vec![0, 0]);
    assert_eq!(a.released_amount(), 0);
    assert_eq!(a.chain_link(), Some(ID_B));
}

#[test]
fn non_terminal_cancel_expired_basket_refuses_chain_linked_untouched() {
    let mut a = linked_basket(&[(MINT_A, 1_000), (MINT_B, 2_000)]);
    // Either party, after expiry: the chain refusal wins over the
    // leg lookup / expiry gate (swap -> chain ordering).
    assert_eq!(
        a.cancel_expired_basket(ALICE, EXPIRES_AT + 1, Some(MINT_A)),
        Err(EscrowError::ChainLinkActive)
    );
    assert_eq!(
        a.cancel_expired_basket(BOB, EXPIRES_AT + 1, Some(MINT_B)),
        Err(EscrowError::ChainLinkActive)
    );
    assert_eq!(a.state(), EscrowState::Funded);
    assert_eq!(leg_released(&a), vec![0, 0]);
    assert_eq!(a.released_amount(), 0);
    assert_eq!(a.chain_link(), Some(ID_B));
}

#[test]
fn terminal_leg_cancel_basket_clears_chain_link() {
    // A single-leg basket: cancelling its only leg is terminal.
    let mut a = linked_basket(&[(MINT_A, 1_000)]);
    let refunded = a.cancel_basket(ALICE, Some(MINT_A), T0 + 10).unwrap();
    assert_eq!(refunded, 1_000);
    assert_eq!(a.state(), EscrowState::Cancelled);
    assert_eq!(a.chain_link(), None, "terminal leg breaks the chain");
}

#[test]
fn terminal_leg_cancel_expired_basket_clears_chain_link() {
    let mut a = linked_basket(&[(MINT_A, 1_000)]);
    let (refund, penalty) = a
        .cancel_expired_basket(ALICE, EXPIRES_AT + 1, Some(MINT_A))
        .unwrap();
    assert_eq!((refund, penalty), (1_000, 0));
    assert_eq!(a.state(), EscrowState::Cancelled);
    assert_eq!(a.chain_link(), None, "terminal leg breaks the chain");
}

#[test]
fn cancel_basket_all_clears_chain_link() {
    // The all-legs cancel is always terminal: a live chain link
    // breaks instead of refusing, even with several legs open.
    let mut a = linked_basket(&[(MINT_A, 1_000), (MINT_B, 2_000)]);
    let settlement = a.cancel_basket_all(ALICE, T0 + 10).unwrap();
    assert_eq!(settlement.total_net(), 3_000);
    assert_eq!(a.state(), EscrowState::Cancelled);
    assert_eq!(leg_released(&a), vec![1_000, 2_000]);
    assert_eq!(a.chain_link(), None, "all-legs cancel breaks the chain");
}

#[test]
fn indexed_terminal_cancels_emit_chain_broken_after_basket_event() {
    // cancel_basket (terminal leg): BasketCancelled -> ChainBroken.
    let mut indexed = IndexedEscrow::wrap(ID_A, linked_basket(&[(MINT_A, 1_000)]));
    indexed.cancel_basket(ALICE, Some(MINT_A), T0 + 10).unwrap();
    let events = indexed.events();
    assert_eq!(events.len(), 2, "BasketCancelled then ChainBroken");
    assert_eq!(events[0].kind, EscrowEventKind::BasketCancelled);
    assert_eq!(
        (events[0].from, events[0].to),
        (EscrowState::Funded, EscrowState::Cancelled)
    );
    assert_eq!(events[0].amounts.refund, 1_000);
    let broken = &events[1];
    assert_eq!(broken.kind, EscrowEventKind::ChainBroken);
    assert_eq!(
        (broken.from, broken.to),
        (EscrowState::Cancelled, EscrowState::Cancelled),
        "from == to == terminal"
    );
    assert_eq!(broken.amounts.payout, 0);
    assert_eq!(broken.amounts.fee, 0);
    assert_eq!(broken.amounts.refund, 0);
    assert_eq!(broken.amounts.penalty, 0);
    assert_eq!(broken.at, T0 + 10);
    assert_eq!(indexed.inner().chain_link(), None);

    // cancel_expired_basket (terminal leg):
    // BasketExpiredCancelled -> ChainBroken.
    let mut indexed = IndexedEscrow::wrap(ID_A, linked_basket(&[(MINT_A, 1_000)]));
    indexed
        .cancel_expired_basket(BOB, EXPIRES_AT + 1, Some(MINT_A))
        .unwrap();
    let kinds: Vec<_> = indexed.events().iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        vec![
            EscrowEventKind::BasketExpiredCancelled,
            EscrowEventKind::ChainBroken
        ]
    );
    assert_eq!(indexed.inner().chain_link(), None);

    // cancel_basket_all (multi-leg): BasketCancelled (Σ refund)
    // -> ChainBroken.
    let mut indexed = IndexedEscrow::wrap(ID_A, linked_basket(&[(MINT_A, 1_000), (MINT_B, 2_000)]));
    indexed.cancel_basket_all(ALICE, T0 + 10).unwrap();
    let events = indexed.events();
    assert_eq!(events.len(), 2, "BasketCancelled then ChainBroken");
    assert_eq!(events[0].kind, EscrowEventKind::BasketCancelled);
    assert_eq!(events[0].amounts.refund, 3_000, "Σ refund");
    assert_eq!(events[1].kind, EscrowEventKind::ChainBroken);
    assert_eq!(indexed.inner().chain_link(), None);
}

#[test]
fn indexed_non_terminal_refusal_emits_nothing() {
    let mut indexed = IndexedEscrow::wrap(ID_A, linked_basket(&[(MINT_A, 1_000), (MINT_B, 2_000)]));
    assert_eq!(
        indexed.cancel_basket(ALICE, Some(MINT_A), T0 + 10),
        Err(EscrowError::ChainLinkActive)
    );
    assert_eq!(
        indexed.cancel_expired_basket(ALICE, EXPIRES_AT + 1, Some(MINT_A)),
        Err(EscrowError::ChainLinkActive)
    );
    assert!(indexed.events().is_empty(), "refusals emit nothing");
    assert_eq!(indexed.inner().state(), EscrowState::Funded);
    assert_eq!(indexed.inner().chain_link(), Some(ID_B), "link retained");
}

#[test]
fn unlinked_basket_cancels_unchanged_no_chain_broken() {
    // Per-leg cancels walk the table down exactly as before.
    let mut a = Escrow::initialize(ALICE, BOB, 999, EXPIRES_AT)
        .unwrap()
        .with_basket(&[(MINT_A, 1_000), (MINT_B, 2_000)])
        .unwrap();
    a.fund(ALICE, T0).unwrap();
    let mut indexed = IndexedEscrow::wrap(ID_A, a);
    assert_eq!(
        indexed.cancel_basket(ALICE, Some(MINT_A), T0 + 10),
        Ok(1_000)
    );
    assert_eq!(indexed.inner().state(), EscrowState::Funded);
    assert_eq!(
        indexed.cancel_basket(ALICE, Some(MINT_B), T0 + 20),
        Ok(2_000)
    );
    assert_eq!(indexed.inner().state(), EscrowState::Cancelled);
    let kinds: Vec<_> = indexed.events().iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        vec![
            EscrowEventKind::BasketCancelled,
            EscrowEventKind::BasketCancelled
        ],
        "no ChainBroken for an unlinked basket"
    );

    // All-legs cancel, unlinked: the single Σ event only.
    let mut a = Escrow::initialize(ALICE, BOB, 999, EXPIRES_AT)
        .unwrap()
        .with_basket(&[(MINT_A, 1_000), (MINT_B, 2_000)])
        .unwrap();
    a.fund(ALICE, T0).unwrap();
    let mut indexed = IndexedEscrow::wrap(ID_A, a);
    indexed.cancel_basket_all(ALICE, T0 + 10).unwrap();
    assert_eq!(indexed.events().len(), 1);
    assert_eq!(indexed.events()[0].kind, EscrowEventKind::BasketCancelled);
}

#[test]
fn swap_linked_basket_cancel_still_refuses_swap_first() {
    // Mirrored swap pair: A is the basket leg (Σ 3_000), B plain.
    let mut a = Escrow::initialize(ALICE, BOB, 999, EXPIRES_AT)
        .unwrap()
        .with_basket(&[(MINT_A, 1_000), (MINT_B, 2_000)])
        .unwrap();
    let mut b = Escrow::initialize(BOB, ALICE, 3_000, EXPIRES_AT).unwrap();
    link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 3_000, 3_000).unwrap();
    a.fund(ALICE, T0).unwrap();
    assert_eq!(
        a.cancel_basket(ALICE, Some(MINT_A), T0 + 10),
        Err(EscrowError::SwapLinkActive)
    );
    assert_eq!(
        a.cancel_expired_basket(ALICE, EXPIRES_AT + 1, Some(MINT_A)),
        Err(EscrowError::SwapLinkActive)
    );
    assert_eq!(
        a.cancel_basket_all(ALICE, T0 + 10).map(|_| ()),
        Err(EscrowError::SwapLinkActive)
    );
    assert_eq!(a.state(), EscrowState::Funded);
    assert_eq!(leg_released(&a), vec![0, 0]);
    assert_eq!(a.swap_link(), Some(ID_B), "swap link retained");

    // Even the terminal (single) leg refuses while swap-linked:
    // the swap check precedes any terminal allowance.
    let mut a = Escrow::initialize(ALICE, BOB, 999, EXPIRES_AT)
        .unwrap()
        .with_basket(&[(MINT_A, 1_000)])
        .unwrap();
    let mut b = Escrow::initialize(BOB, ALICE, 1_000, EXPIRES_AT).unwrap();
    link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 1_000).unwrap();
    a.fund(ALICE, T0).unwrap();
    assert_eq!(
        a.cancel_basket(ALICE, Some(MINT_A), T0 + 10),
        Err(EscrowError::SwapLinkActive)
    );
    assert_eq!(a.state(), EscrowState::Funded);
}
