//! AV-647: chain-link guard parity — a live chain-linked
//! upstream A settles only through `release_chain`, so every
//! non-terminal single-side fund-moving path refuses with
//! `ChainLinkActive` (code 353) next to its existing swap-link
//! check. Before AV-647 only plain `release` consulted the
//! chain link: `claim`, `release_milestone`, `release_period`,
//! `release_split`, `release_payout_split`, `claim_interest`,
//! `cancel_partial`, `partial_refund`, `slash`, `split_escrow`,
//! `release_basket`, and `release_basket_all` checked only the
//! swap link, and `claim_share` checked neither — any of them
//! could drain A around the downstream diversion and leave B
//! unfunded with no event. Terminal paths still break the
//! chain (AV-646); basket cancel legs joined in AV-650
//! (non-terminal legs refuse, terminal legs break).

use escrow_state::{
    link_chain, link_swap, release_chain, Escrow, EscrowError, EscrowState, SplitConfig,
};

const ALICE: [u8; 32] = [0xAA; 32];
const BOB: [u8; 32] = [0xBB; 32];
const CAROL: [u8; 32] = [0xCC; 32];
const DAVE: [u8; 32] = [0xDD; 32];
const MINT: [u8; 32] = [0x77; 32];
const ID_A: [u8; 32] = [0xA1; 32];
const ID_B: [u8; 32] = [0xB2; 32];
const EXPIRES_AT: u64 = 1_800_000_000;
const T0: u64 = 1_700_000_000;

/// A is ALICE→BOB of 1_000, chain-linked to B and funded; B is
/// CAROL→DAVE of 1_500 with partial funding enabled.
fn linked_funded() -> (Escrow, Escrow) {
    let mut a = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT).unwrap();
    let b = Escrow::initialize(CAROL, DAVE, 1_500, EXPIRES_AT)
        .unwrap()
        .with_partial_funding()
        .unwrap();
    link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
    a.fund(ALICE, T0).unwrap();
    (a, b)
}

fn snapshot(e: &Escrow) -> (EscrowState, u64, u64, u64, Option<[u8; 32]>) {
    (
        e.state(),
        e.amount(),
        e.remaining_amount(),
        e.released_amount(),
        e.chain_link(),
    )
}

#[test]
fn pull_paths_refuse_chain_linked_and_leave_state_untouched() {
    let (mut a, _b) = linked_funded();
    let before = snapshot(&a);
    assert_eq!(
        a.claim(BOB, T0, None, BOB),
        Err(EscrowError::ChainLinkActive)
    );
    // The guard sits before the milestone-plan / schedule
    // lookups, so even an unconfigured plan answers the link
    // refusal rather than a config error.
    assert_eq!(
        a.release_milestone(ALICE, T0, 0, None, BOB),
        Err(EscrowError::ChainLinkActive)
    );
    assert_eq!(
        a.release_period(ALICE, T0, 0, None, BOB),
        Err(EscrowError::ChainLinkActive)
    );
    assert_eq!(a.claim_interest(BOB, T0), Err(EscrowError::ChainLinkActive));
    assert_eq!(snapshot(&a), before);
    assert_eq!(EscrowError::ChainLinkActive.code(), 353);
}

#[test]
fn split_and_basket_releases_refuse_chain_linked() {
    let (mut a, _b) = linked_funded();
    let before = snapshot(&a);
    assert_eq!(
        a.release_split(ALICE, T0, 1_000, None, &[(BOB, 10_000)]),
        Err(EscrowError::ChainLinkActive)
    );
    assert_eq!(
        a.release_payout_split(ALICE, T0, None),
        Err(EscrowError::ChainLinkActive)
    );
    assert_eq!(snapshot(&a), before);

    // Basket legs need the basket attached before linking.
    let mut basket = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT)
        .unwrap()
        .with_basket(&[(MINT, 1_000)])
        .unwrap();
    link_chain(&mut basket, ALICE, ID_A, ID_B).unwrap();
    basket.fund(ALICE, T0).unwrap();
    let before = snapshot(&basket);
    assert_eq!(
        basket.release_basket(ALICE, T0, Some(MINT)),
        Err(EscrowError::ChainLinkActive)
    );
    assert_eq!(
        basket.release_basket_all(ALICE, T0, BOB).map(|_| ()),
        Err(EscrowError::ChainLinkActive)
    );
    assert_eq!(snapshot(&basket), before);
}

#[test]
fn refund_slash_and_split_refuse_chain_linked() {
    let (mut a, _b) = linked_funded();
    let before = snapshot(&a);
    assert_eq!(
        a.cancel_partial(ALICE, 100, None, ALICE),
        Err(EscrowError::ChainLinkActive)
    );
    assert_eq!(
        a.partial_refund(ALICE, 100, None, ALICE),
        Err(EscrowError::ChainLinkActive)
    );
    assert_eq!(
        a.slash(ALICE, 100, None, T0),
        Err(EscrowError::ChainLinkActive)
    );
    assert_eq!(
        a.split_escrow(ALICE, BOB, &[600, 400], SplitConfig::default(), T0)
            .map(|_| ()),
        Err(EscrowError::ChainLinkActive)
    );
    assert_eq!(snapshot(&a), before);
}

#[test]
fn claim_share_refuses_both_linkages() {
    // Chain-linked roster escrow.
    let mut a = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT)
        .unwrap()
        .with_claimants(&[(BOB, 10_000)])
        .unwrap();
    link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
    a.fund(ALICE, T0).unwrap();
    let before = snapshot(&a);
    assert_eq!(
        a.claim_share(BOB, BOB, T0),
        Err(EscrowError::ChainLinkActive)
    );
    assert_eq!(snapshot(&a), before);

    // Swap-linked roster escrow (mirrored pair).
    let mut x = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT)
        .unwrap()
        .with_claimants(&[(BOB, 10_000)])
        .unwrap();
    let mut y = Escrow::initialize(BOB, ALICE, 1_000, EXPIRES_AT).unwrap();
    link_swap(&mut x, &mut y, ALICE, ID_A, ID_B, 1_000, 1_000).unwrap();
    x.fund(ALICE, T0).unwrap();
    assert_eq!(
        x.claim_share(BOB, BOB, T0),
        Err(EscrowError::SwapLinkActive)
    );
    assert_eq!(x.remaining_amount(), 1_000);
}

#[test]
fn unlinked_paths_behave_as_before() {
    let mut e = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT).unwrap();
    e.fund(ALICE, T0).unwrap();
    // No interest configured: the pre-existing config error,
    // not a link refusal.
    assert_eq!(
        e.claim_interest(BOB, T0),
        Err(EscrowError::InterestNotEnabled)
    );
    assert_eq!(e.cancel_partial(ALICE, 100, None, ALICE), Ok(100));
    assert_eq!(e.remaining_amount(), 900);

    let mut roster = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT)
        .unwrap()
        .with_claimants(&[(BOB, 10_000)])
        .unwrap();
    roster.fund(ALICE, T0).unwrap();
    assert_eq!(roster.claim_share(BOB, BOB, T0), Ok((1_000, 0)));
}

#[test]
fn release_chain_diversion_still_settles() {
    let (mut a, mut b) = linked_funded();
    let out = release_chain(&mut a, &mut b, ALICE, ID_A, ID_B, T0, 1_000, None, BOB).unwrap();
    assert_eq!(out.downstream_funding, 1_000);
    assert_eq!(out.taker_payout, 0);
    assert_eq!(b.funded_total(), 1_000);
    assert_eq!(a.state(), EscrowState::Released);
}

#[test]
fn terminal_cancel_still_breaks_the_chain() {
    let (mut a, _b) = linked_funded();
    a.cancel(ALICE, None, ALICE, T0).unwrap();
    assert_eq!(a.state(), EscrowState::Cancelled);
    assert_eq!(a.chain_link(), None);
}

#[test]
fn swap_linked_claim_still_refuses_swap_first() {
    let mut x = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT).unwrap();
    let mut y = Escrow::initialize(BOB, ALICE, 1_000, EXPIRES_AT).unwrap();
    link_swap(&mut x, &mut y, ALICE, ID_A, ID_B, 1_000, 1_000).unwrap();
    x.fund(ALICE, T0).unwrap();
    assert_eq!(
        x.claim(BOB, T0, None, BOB),
        Err(EscrowError::SwapLinkActive)
    );
    assert_eq!(x.remaining_amount(), 1_000);
}
