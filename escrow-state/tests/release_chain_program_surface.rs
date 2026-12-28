//! AV-644: funding-chain settlement on chain —
//! `release_chain(escrow_id_a, escrow_id_b, amount)` exposes the
//! AV-223 pure-logic `release_chain` as an Anchor instruction
//! (vault A + vault B mut, caller Signer, payout destination,
//! clock sysvar, leg A token account), the settlement exit for
//! the AV-643 on-chain link: until AV-644 a live-linked A could
//! not settle on chain at all — plain `release` is refused with
//! `ChainLinkActive` (code 353), so funds in A could only leave
//! by breaking the chain, and the diversion that seeds B was
//! unreachable.
//!
//! The handler mirrors `release_swap` routing: A's AV-116 slot
//! timelock first (`TimelockNotReached`, code 118, before any
//! oracle account is read), then the AV-602 TWAP gate
//! (`TwapGateNotSatisfied`, code 186) over the AV-603 price gate
//! (`PriceGateNotSatisfied`, code 175) over plain — oracle via
//! the first remaining account, `now` and the evaluation slot
//! from the clock sysvar. Only A is gated: B receives funding,
//! it does not release. Success writes both vaults, emits
//! `Released` on A (payout = the taker remainder) and, on a
//! non-zero diversion, `Funded` on B (from B's pre-call state
//! to its post-call state, mirroring `fund_partial`), and
//! returns the `ChainRelease` split
//! `(taker_payout, downstream_funding, downstream_funded_total)`.
//!
//! `program.rs` does not compile in this workspace, so the
//! handler / accounts / spec / IDL surface and the routing
//! order are pinned by source text (the AV-643 precedent); the
//! behavior cases run the pure logic the handler delegates to.

use escrow_state::{
    link_chain, release_chain, release_chain_price_gated, release_chain_slot_gated,
    release_chain_twap_gated, Escrow, EscrowError, EscrowState, PriceDirection, PriceGate,
    PriceQuote, PriceSample, ScriptedPriceFeed, StaticSlotClock,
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
const SLOT: u64 = 1_000_000;

/// A is ALICE→BOB of 1_000, chain-linked to B and funded; B is
/// CAROL→DAVE of `b_amount` with partial funding enabled.
fn linked_funded(b_amount: u64) -> (Escrow, Escrow) {
    let mut a = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT).unwrap();
    let b = Escrow::initialize(CAROL, DAVE, b_amount, EXPIRES_AT)
        .unwrap()
        .with_partial_funding()
        .unwrap();
    link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
    a.fund(ALICE, T0).unwrap();
    (a, b)
}

/// Constant-price feed whose history covers the full 100-slot
/// window ending at `SLOT`, quote fresh at `T0`.
fn twap_feed(price: u64) -> ScriptedPriceFeed {
    ScriptedPriceFeed::new(
        PriceQuote {
            price,
            observed_at: T0,
        },
        vec![PriceSample {
            slot: SLOT - 100,
            price,
        }],
    )
}

#[test]
fn program_surface_handler_routing_accounts_spec_and_idl_present() {
    // AV-644: the four surface pieces land together — handler
    // and accounts in program.rs, the spec entry in lib.rs, and
    // the checked-in IDL instruction with its pinned
    // discriminator (sha256("global:release_chain")[..8]).
    let program = std::fs::read_to_string("../programs/escrow-vault/src/program.rs")
        .expect("read program.rs");
    for needle in [
        "pub fn release_chain(",
        "ctx: Context<ReleaseChain>",
        "escrow_state::release_chain_twap_gated(",
        "escrow_state::release_chain_price_gated(",
        "escrow_state::release_chain(",
        "pub struct ReleaseChain<'info>",
        "pub vault_a: Account<'info, Vault>",
        "pub vault_b: Account<'info, Vault>",
        "pub caller: Signer<'info>",
        "pub payout_to: AccountInfo<'info>",
    ] {
        assert!(program.contains(needle), "program.rs carries {needle}");
    }

    // Routing order inside the handler body: slot check first
    // (before any oracle read), then TWAP, then price, then
    // plain; both vaults written; Released on A and the
    // diversion-gated Funded on B.
    let handler = program
        .split("pub fn release_chain(")
        .nth(1)
        .expect("release_chain handler")
        .split("pub fn release_swap(")
        .next()
        .expect("release_chain handler body");
    let pos = |needle: &str| {
        handler
            .find(needle)
            .unwrap_or_else(|| panic!("handler carries {needle}"))
    };
    assert!(
        pos("is_slot_unlock_eligible") < pos("read_oracle_history"),
        "slot check precedes any oracle read"
    );
    assert!(
        pos("release_chain_twap_gated") < pos("release_chain_price_gated"),
        "TWAP routes before price"
    );
    assert!(
        pos("release_chain_price_gated") < pos("escrow_state::release_chain("),
        "price routes before plain"
    );
    assert!(
        handler.contains("write_escrow(&mut ctx.accounts.vault_a, &escrow_a)"),
        "vault A is written"
    );
    assert!(
        handler.contains("write_escrow(&mut ctx.accounts.vault_b, &escrow_b)"),
        "vault B is written"
    );
    assert!(
        pos("EscrowEventKind::Released") < pos("EscrowEventKind::Funded"),
        "Released on A emits before Funded on B"
    );
    assert!(
        handler.contains("if outcome.downstream_funding > 0"),
        "Funded on B only on a non-zero diversion"
    );
    assert!(
        handler.contains("outcome.taker_payout"),
        "the ChainRelease split is returned"
    );

    let lib = std::fs::read_to_string("src/lib.rs").expect("read lib.rs");
    for needle in [
        "name: \"release_chain\"",
        "method: \"crate::release_chain\"",
        "sha256(\"global:release_chain\")[..8]",
    ] {
        assert!(lib.contains(needle), "spec carries {needle}");
    }

    let idl = std::fs::read_to_string("../programs/escrow-vault/idl/escrow_vault.json")
        .expect("read checked-in IDL");
    for needle in [
        "\"name\": \"release_chain\"",
        "[116, 171, 210, 166, 186, 48, 48, 196]",
        "{\"name\": \"amount\", \"type\": \"u64\"}",
    ] {
        assert!(idl.contains(needle), "checked-in IDL carries {needle}");
    }
}

#[test]
fn diversion_funds_b_exactly_and_b_stays_uninitialized_under_full() {
    // AV-644: B needs 1_500, A releases its full 1_000 — the
    // whole payout diverts, the taker remainder is zero, and B
    // stays Uninitialized (pending funding) at 1_000/1_500.
    let (mut a, mut b) = linked_funded(1_500);
    let out = release_chain(&mut a, &mut b, ALICE, ID_A, ID_B, T0, 1_000, None, BOB).unwrap();
    assert_eq!(out.downstream_funding, 1_000);
    assert_eq!(out.taker_payout, 0);
    assert_eq!(out.downstream_funded_total, 1_000);
    assert_eq!(out.downstream_state, EscrowState::Uninitialized);
    assert_eq!(b.funded_total(), 1_000);
    assert_eq!(b.state(), EscrowState::Uninitialized);
    assert_eq!(a.state(), EscrowState::Released);
    // The link persists as the audit trail after settlement.
    assert_eq!(a.chain_link(), Some(ID_B));
}

#[test]
fn diversion_exactly_fills_b_flips_funded_and_anchors_fund_at() {
    // AV-644: B pre-funded 500 of 600 at T0-100; A's release of
    // 400 diverts exactly the remaining 100, B flips to Funded,
    // and fund_at anchors at the completing call (T0), not at
    // the first installment.
    let (mut a, mut b) = linked_funded(600);
    b.fund_partial(CAROL, 500, T0 - 100).unwrap();
    assert_eq!(b.state(), EscrowState::Uninitialized);
    let out = release_chain(&mut a, &mut b, ALICE, ID_A, ID_B, T0, 400, None, BOB).unwrap();
    assert_eq!(out.downstream_funding, 100);
    assert_eq!(out.taker_payout, 300);
    assert_eq!(out.downstream_funded_total, 600);
    assert_eq!(out.downstream_state, EscrowState::Funded);
    assert_eq!(b.state(), EscrowState::Funded);
    assert_eq!(b.fund_at(), T0, "fund_at anchors at completion");
}

#[test]
fn full_or_terminal_b_takes_zero_and_taker_takes_all() {
    // AV-644: a B already full by its own installments takes
    // zero diversion; the whole payout follows A's normal path.
    let (mut a, mut b) = linked_funded(600);
    b.fund_partial(CAROL, 600, T0).unwrap();
    assert_eq!(b.state(), EscrowState::Funded);
    let out = release_chain(&mut a, &mut b, ALICE, ID_A, ID_B, T0, 1_000, None, BOB).unwrap();
    assert_eq!(out.downstream_funding, 0);
    assert_eq!(out.taker_payout, 1_000);
    assert_eq!(out.downstream_funded_total, 600);

    // A terminal B likewise takes zero.
    let (mut a2, mut b2) = linked_funded(600);
    b2.fund_partial(CAROL, 600, T0).unwrap();
    b2.cancel(CAROL, None, CAROL, T0).unwrap();
    assert!(b2.state().is_terminal());
    let out2 = release_chain(&mut a2, &mut b2, ALICE, ID_A, ID_B, T0, 1_000, None, BOB).unwrap();
    assert_eq!(out2.downstream_funding, 0);
    assert_eq!(out2.taker_payout, 1_000);
}

#[test]
fn non_partial_funding_b_refuses_whole_call_bit_identical() {
    // AV-644: B never opted into partial funding — the whole
    // call refuses with InvalidPartialFunding and both escrows
    // are bit-identical (dry-run atomicity: A releases nothing).
    let mut a = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT).unwrap();
    let mut b = Escrow::initialize(CAROL, DAVE, 600, EXPIRES_AT).unwrap();
    link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
    a.fund(ALICE, T0).unwrap();
    let (before_a, before_b) = (a, b);
    assert_eq!(
        release_chain(&mut a, &mut b, ALICE, ID_A, ID_B, T0, 1_000, None, BOB),
        Err(EscrowError::InvalidPartialFunding)
    );
    assert_eq!(a, before_a, "A released nothing");
    assert_eq!(b, before_b, "B took nothing");
}

#[test]
fn link_mismatch_and_stranger_answer_before_gate_verdict() {
    // AV-644 ordering pin: pause → party → link all answer
    // before A's market gate, so a stranger or a mismatched
    // link hears Unauthorized / InvalidChainLink, never a gate
    // verdict — even with the TWAP gate failing.
    let mut a = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT)
        .unwrap()
        .with_twap_gate(100, 100, PriceDirection::AtOrAbove)
        .unwrap();
    let mut b = Escrow::initialize(CAROL, DAVE, 600, EXPIRES_AT)
        .unwrap()
        .with_partial_funding()
        .unwrap();
    link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
    a.fund(ALICE, T0).unwrap();
    let below = twap_feed(99);
    let (before_a, before_b) = (a, b);
    assert_eq!(
        release_chain_twap_gated(
            &mut a, &mut b, MALLORY, ID_A, ID_B, T0, SLOT, 1_000, None, BOB, &below,
        ),
        Err(EscrowError::Unauthorized),
        "stranger hears Unauthorized, not the gate verdict"
    );
    assert_eq!(
        release_chain_twap_gated(
            &mut a, &mut b, ALICE, ID_A, ID_C, T0, SLOT, 1_000, None, BOB, &below,
        ),
        Err(EscrowError::InvalidChainLink),
        "mismatched link hears InvalidChainLink, not the gate verdict"
    );
    assert_eq!(a, before_a);
    assert_eq!(b, before_b);
}

#[test]
fn twap_gate_failure_leaves_both_untouched_and_retries() {
    // AV-644: A's window average below the floor is
    // TwapGateNotSatisfied (code 186) with both escrows
    // bit-identical and the link intact; the same release
    // retries once the average holds.
    let mut a = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT)
        .unwrap()
        .with_twap_gate(100, 100, PriceDirection::AtOrAbove)
        .unwrap();
    let mut b = Escrow::initialize(CAROL, DAVE, 600, EXPIRES_AT)
        .unwrap()
        .with_partial_funding()
        .unwrap();
    link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
    a.fund(ALICE, T0).unwrap();
    let (before_a, before_b) = (a, b);
    let below = twap_feed(99);
    assert_eq!(
        release_chain_twap_gated(
            &mut a, &mut b, ALICE, ID_A, ID_B, T0, SLOT, 1_000, None, BOB, &below,
        ),
        Err(EscrowError::TwapGateNotSatisfied)
    );
    assert_eq!(EscrowError::TwapGateNotSatisfied.code(), 186);
    assert_eq!(a, before_a, "A released nothing");
    assert_eq!(b, before_b, "B's funding leg never happened");
    assert_eq!(a.chain_link(), Some(ID_B), "link intact for retry");

    // A dark feed fails closed the same way.
    let dark = ScriptedPriceFeed::empty();
    assert_eq!(
        release_chain_twap_gated(
            &mut a, &mut b, ALICE, ID_A, ID_B, T0, SLOT, 1_000, None, BOB, &dark,
        ),
        Err(EscrowError::TwapGateNotSatisfied)
    );
    assert_eq!(a, before_a);
    assert_eq!(b, before_b);

    let at_floor = twap_feed(100);
    let out = release_chain_twap_gated(
        &mut a, &mut b, ALICE, ID_A, ID_B, T0, SLOT, 1_000, None, BOB, &at_floor,
    )
    .unwrap();
    assert_eq!(out.downstream_funding, 600);
    assert_eq!(out.taker_payout, 400);
    assert_eq!(b.state(), EscrowState::Funded);
}

#[test]
fn price_only_gate_failure_leaves_both_untouched_and_retries() {
    // AV-644: a price-only A's spot below the floor is
    // PriceGateNotSatisfied (code 175) with both escrows
    // bit-identical; the same release retries once the spot
    // holds.
    let mut a = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT)
        .unwrap()
        .with_price_gate(PriceGate {
            direction: PriceDirection::AtOrAbove,
            target: 100,
            max_staleness_secs: 300,
        })
        .unwrap();
    let mut b = Escrow::initialize(CAROL, DAVE, 600, EXPIRES_AT)
        .unwrap()
        .with_partial_funding()
        .unwrap();
    link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
    a.fund(ALICE, T0).unwrap();
    let (before_a, before_b) = (a, b);
    let below = ScriptedPriceFeed::new(
        PriceQuote {
            price: 99,
            observed_at: T0,
        },
        vec![],
    );
    assert_eq!(
        release_chain_price_gated(&mut a, &mut b, ALICE, ID_A, ID_B, T0, 1_000, None, BOB, &below),
        Err(EscrowError::PriceGateNotSatisfied)
    );
    assert_eq!(EscrowError::PriceGateNotSatisfied.code(), 175);
    assert_eq!(a, before_a, "A released nothing");
    assert_eq!(b, before_b, "B's funding leg never happened");
    assert_eq!(a.chain_link(), Some(ID_B), "link intact for retry");

    let at_floor = ScriptedPriceFeed::new(
        PriceQuote {
            price: 100,
            observed_at: T0,
        },
        vec![],
    );
    let out =
        release_chain_price_gated(&mut a, &mut b, ALICE, ID_A, ID_B, T0, 1_000, None, BOB, &at_floor)
            .unwrap();
    assert_eq!(out.downstream_funding, 600);
    assert_eq!(out.taker_payout, 400);
    assert_eq!(b.state(), EscrowState::Funded);
}

#[test]
fn slot_locked_a_refuses_before_oracle_verdict() {
    // AV-644: A funded at slot 100_000 with a 1_000-slot lock
    // (unlock 101_000) and a TWAP gate whose feed is dark — the
    // handler's slot-first routing answers TimelockNotReached
    // (code 118) without spending an oracle read, even though
    // the TWAP route alone would fail closed. Both escrows stay
    // bit-identical; at the unlock slot the chain settles.
    let mut a = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT)
        .unwrap()
        .with_slot_timelock(1_000)
        .unwrap()
        .with_twap_gate(100, 100, PriceDirection::AtOrAbove)
        .unwrap();
    let mut b = Escrow::initialize(CAROL, DAVE, 600, EXPIRES_AT)
        .unwrap()
        .with_partial_funding()
        .unwrap();
    link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
    a.fund_with_slot(ALICE, T0, 100_000).unwrap();
    assert!(!a.is_slot_unlock_eligible(100_999));
    let (before_a, before_b) = (a, b);

    // The TWAP route alone would refuse on the dark feed — the
    // slot verdict is what the handler surfaces first.
    let dark = ScriptedPriceFeed::empty();
    assert_eq!(
        release_chain_twap_gated(
            &mut a, &mut b, ALICE, ID_A, ID_B, T0, SLOT, 1_000, None, BOB, &dark,
        ),
        Err(EscrowError::TwapGateNotSatisfied)
    );
    assert_eq!(a, before_a);
    assert_eq!(b, before_b);

    let early = StaticSlotClock::new(100_999);
    assert_eq!(
        release_chain_slot_gated(&mut a, &mut b, ALICE, ID_A, ID_B, T0, 1_000, None, BOB, &early),
        Err(EscrowError::TimelockNotReached)
    );
    assert_eq!(EscrowError::TimelockNotReached.code(), 118);
    assert_eq!(a, before_a, "A released nothing");
    assert_eq!(b, before_b, "B's funding leg never happened");
    assert_eq!(a.chain_link(), Some(ID_B), "link intact for retry");

    let unlocked = StaticSlotClock::new(101_000);
    let out =
        release_chain_slot_gated(&mut a, &mut b, ALICE, ID_A, ID_B, T0, 1_000, None, BOB, &unlocked)
            .unwrap();
    assert_eq!(out.downstream_funding, 600);
    assert_eq!(out.taker_payout, 400);
    assert_eq!(b.state(), EscrowState::Funded);
}

#[test]
fn plain_release_on_live_linked_a_still_chain_link_active() {
    // AV-644: the single-side bypass stays sealed — a plain
    // release on a live-linked A is ChainLinkActive (code 353)
    // and moves nothing; only release_chain settles A.
    let (mut a, _b) = linked_funded(600);
    let before_a = a;
    assert_eq!(
        a.release(ALICE, T0, 1_000, None, BOB),
        Err(EscrowError::ChainLinkActive)
    );
    assert_eq!(EscrowError::ChainLinkActive.code(), 353);
    assert_eq!(a, before_a, "plain release moved nothing");
    assert_eq!(a.released_amount(), 0);
}
