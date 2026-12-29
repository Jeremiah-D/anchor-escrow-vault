//! AV-648: chain/swap link mutual exclusion — `link_swap` refuses
//! a chain-linked leg with `ChainLinkActive` (code 353), mirroring
//! `link_chain` refusing a live swap-linked A
//! (`require_no_live_swap_link`). Before AV-648 only one direction
//! was guarded: a chain-linked escrow could still `link_swap`, and
//! the double-linked result had no settlement exit at all —
//! `release_chain`'s dry run strips only the chain link and trips
//! the swap refusal, `release_swap`'s strips only the swap link
//! and trips the chain refusal — so funded value sat locked behind
//! two mutually blocking linkages, escapable only by terminal
//! chain-break / cancel. One escrow, one settlement linkage, in
//! both directions now.

use escrow_state::{
    link_chain, link_swap, release_chain, Escrow, EscrowError, EscrowEventKind, EscrowState,
    IndexedEscrow,
};

const ALICE: [u8; 32] = [0xAA; 32];
const BOB: [u8; 32] = [0xBB; 32];
const CAROL: [u8; 32] = [0xCC; 32];
const DAVE: [u8; 32] = [0xDD; 32];
const MALLORY: [u8; 32] = [0xEE; 32];
const ID_A: [u8; 32] = [0xA1; 32];
const ID_B: [u8; 32] = [0xB2; 32];
const ID_C: [u8; 32] = [0xC3; 32];
const EXPIRES_AT: u64 = 1_800_000_000;
const T0: u64 = 1_700_000_000;

/// A is ALICE→BOB of 1_000, B is BOB→ALICE of 500 — the mirrored
/// pair `link_swap` accepts.
fn pair() -> (Escrow, Escrow) {
    let a = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT).unwrap();
    let b = Escrow::initialize(BOB, ALICE, 500, EXPIRES_AT).unwrap();
    (a, b)
}

#[test]
fn chain_linked_left_leg_refuses_link_swap() {
    let (mut a, mut b) = pair();
    link_chain(&mut a, ALICE, ID_A, ID_C).unwrap();
    assert_eq!(
        link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500),
        Err(EscrowError::ChainLinkActive)
    );
    // Neither swap link was written; the chain link is untouched.
    assert_eq!(a.swap_link(), None);
    assert_eq!(b.swap_link(), None);
    assert_eq!(a.chain_link(), Some(ID_C));
}

#[test]
fn chain_linked_right_leg_refuses_link_swap() {
    let (mut a, mut b) = pair();
    // B chain-links downstream as its own upstream leg.
    link_chain(&mut b, BOB, ID_B, ID_C).unwrap();
    assert_eq!(
        link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500),
        Err(EscrowError::ChainLinkActive)
    );
    assert_eq!(a.swap_link(), None);
    assert_eq!(b.swap_link(), None);
    assert_eq!(b.chain_link(), Some(ID_C));
}

#[test]
fn swap_linked_still_refuses_link_chain() {
    // The pre-existing direction does not regress.
    let (mut a, mut b) = pair();
    link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500).unwrap();
    assert_eq!(
        link_chain(&mut a, ALICE, ID_A, ID_C),
        Err(EscrowError::SwapLinkActive)
    );
    assert_eq!(a.chain_link(), None);
}

#[test]
fn unlinked_pair_still_links() {
    let (mut a, mut b) = pair();
    link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500).unwrap();
    assert_eq!(a.swap_link(), Some(ID_B));
    assert_eq!(b.swap_link(), Some(ID_A));
}

#[test]
fn refused_link_swap_leaves_release_chain_diversion_intact() {
    // The refusal must not wound A: its chain settlement exit —
    // the whole point of the exclusion — still diverts downstream.
    let (mut a, mut b) = pair();
    let mut downstream = Escrow::initialize(CAROL, DAVE, 600, EXPIRES_AT)
        .unwrap()
        .with_partial_funding()
        .unwrap();
    link_chain(&mut a, ALICE, ID_A, ID_C).unwrap();
    assert_eq!(
        link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500),
        Err(EscrowError::ChainLinkActive)
    );
    a.fund(ALICE, T0).unwrap();
    let out = release_chain(&mut a, &mut downstream, ALICE, ID_A, ID_C, T0, 1_000, None, BOB)
        .unwrap();
    assert_eq!(out.downstream_funding, 600);
    assert_eq!(out.taker_payout, 400);
    assert_eq!(downstream.state(), EscrowState::Funded);
}

#[test]
fn pause_and_party_gates_still_answer_before_the_chain_check() {
    // Pause first: a paused chain-linked A hears Paused, not the
    // linkage verdict.
    let mut a = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT)
        .unwrap()
        .with_pause_authority(ALICE)
        .unwrap();
    let mut b = Escrow::initialize(BOB, ALICE, 500, EXPIRES_AT).unwrap();
    link_chain(&mut a, ALICE, ID_A, ID_C).unwrap();
    a.pause(ALICE, None).unwrap();
    assert_eq!(
        link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500),
        Err(EscrowError::Paused)
    );
    // Party gate next: a stranger hears Unauthorized even though
    // the linkage would also refuse.
    let (mut c, mut d) = pair();
    link_chain(&mut c, ALICE, ID_A, ID_C).unwrap();
    assert_eq!(
        link_swap(&mut c, &mut d, MALLORY, ID_A, ID_B, 1_000, 500),
        Err(EscrowError::Unauthorized)
    );
}

#[test]
fn chain_check_answers_before_ids_parties_and_amounts() {
    // Links-first order, mirroring link_chain: bad ids, non-mirrored
    // parties and wrong amounts all lose to the linkage verdict.
    let (mut a, mut b) = pair();
    link_chain(&mut a, ALICE, ID_A, ID_C).unwrap();
    assert_eq!(
        link_swap(&mut a, &mut b, ALICE, [0u8; 32], ID_B, 1_000, 500),
        Err(EscrowError::ChainLinkActive)
    );
    assert_eq!(
        link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 999, 500),
        Err(EscrowError::ChainLinkActive)
    );
    let mut same_direction = Escrow::initialize(ALICE, BOB, 500, EXPIRES_AT).unwrap();
    assert_eq!(
        link_swap(&mut a, &mut same_direction, ALICE, ID_A, ID_B, 1_000, 500),
        Err(EscrowError::ChainLinkActive)
    );
}

#[test]
fn indexed_refusal_emits_no_swap_linked_event() {
    // IndexedEscrow::link_swap_pair delegates to link_swap, so the
    // refusal inherits automatically and emits nothing on either leg.
    let (mut a, b) = pair();
    link_chain(&mut a, ALICE, ID_A, ID_C).unwrap();
    let mut indexed_a = IndexedEscrow::wrap(ID_A, a);
    let mut indexed_b = IndexedEscrow::wrap(ID_B, b);
    assert_eq!(
        IndexedEscrow::link_swap_pair(
            &mut indexed_a,
            &mut indexed_b,
            ALICE,
            ID_A,
            ID_B,
            1_000,
            500,
            T0,
        ),
        Err(EscrowError::ChainLinkActive)
    );
    assert!(indexed_a.events().is_empty());
    assert!(indexed_b.events().is_empty());
    assert!(
        !indexed_a
            .events()
            .iter()
            .any(|e| e.kind == EscrowEventKind::SwapLinked)
    );
}

#[test]
fn chain_link_active_code_is_353() {
    assert_eq!(EscrowError::ChainLinkActive.code(), 353);
}
