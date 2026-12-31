//! AV-649: fleet batch release persists and announces on chain.
//!
//! Until AV-649 the Anchor `release_many` handler was the one
//! funds-moving handler that wrote nothing back: the three
//! routes (TWAP / price / plain) bound their per-leg detail to
//! `_detail` and dropped it, so a successful batch settled only
//! in memory — no vault account changed, no `Released` event
//! fired, and the same fleet could be settled again. The
//! handler now captures every leg's pre-call state, and on
//! success writes each settled leg back into its vault account
//! (`write_escrow_info` over `remaining_accounts[..legs.len()]`
//! only, so a trailing gate oracle account is never written)
//! and emits one `Released` event per leg in leg order through
//! the new `emit_transition_info` helper (`from` = captured
//! state, `to` = the leg's new state, `payout` = the leg's
//! gross amount from the detail, `fee` = the leg's protocol
//! fee, `refund` = 0, `at` = the clock read, `caller` = the
//! initializer, `evidence_defaulted` = false), mirroring
//! `IndexedEscrow::release_many`. A failed batch writes and
//! emits nothing; an empty batch writes and emits nothing. No
//! new instruction, event kind, error code, or layout — the
//! spec / IDL count pin (310) and the `release_many`
//! discriminator are unchanged, and the handler still returns
//! `()`.
//!
//! `program.rs` does not compile in this workspace, so the
//! handler surface is pinned by source text (the AV-646
//! precedent); the behavior cases run the pure logic and the
//! `IndexedEscrow` emission the handler mirrors, including the
//! price- and TWAP-routed batches, whose leg events must carry
//! exactly the plain batch's shape.

use escrow_state::{
    Escrow, EscrowError, EscrowEventKind, EscrowState, IndexedEscrow, PriceDirection, PriceGate,
    PriceQuote, PriceSample, ReleaseLeg, ScriptedPriceFeed, StaticPriceFeed,
};

const ALICE: [u8; 32] = [0xAA; 32];
const BOB: [u8; 32] = [0xBB; 32];
const CAROL: [u8; 32] = [0xCC; 32];
const EXPIRES_AT: u64 = 1_800_000_000;
const T0: u64 = 1_700_000_000;
const SLOT0: u64 = 10_000;

fn leg(amount: u64, payout_to: [u8; 32]) -> ReleaseLeg {
    ReleaseLeg { amount, payout_to }
}

/// Funded indexed escrow with a 250 bps protocol fee, so a
/// 400_000 leg prices fee 10_000 / net payout 390_000 exactly.
fn funded_indexed(taker: [u8; 32], amount: u64, escrow_id: [u8; 32]) -> IndexedEscrow {
    let mut e = IndexedEscrow::initialize(ALICE, taker, amount, EXPIRES_AT, escrow_id, T0)
        .unwrap()
        .with_protocol_fee(250)
        .unwrap();
    e.fund(ALICE, T0).unwrap();
    e
}

/// The last event of a wrapper, asserted to be the batch's
/// `Released` leg announcement.
fn released_leg(e: &IndexedEscrow) -> &escrow_state::EscrowEvent {
    let ev = e.events().last().expect("leg emitted an event");
    assert_eq!(ev.kind, EscrowEventKind::Released);
    ev
}

/// Extract one handler body: from its exact signature to the
/// next `pub fn` at the same indentation.
fn handler_body<'a>(program: &'a str, signature: &str) -> &'a str {
    let start = program
        .find(signature)
        .unwrap_or_else(|| panic!("handler {signature} present"));
    let rest = &program[start..];
    let end = rest[signature.len()..]
        .find("\n    pub fn ")
        .map(|i| i + signature.len())
        .unwrap_or(rest.len());
    &rest[..end]
}

#[test]
fn program_surface_handler_writes_back_and_emits_per_leg() {
    let program = std::fs::read_to_string("../programs/escrow-vault/src/program.rs")
        .expect("read program.rs");
    let body = handler_body(&program, "pub fn release_many(");
    // The dropped-detail shape is gone; the detail is consumed.
    assert!(!body.contains("_detail"), "no _detail discard remains");
    assert!(body.contains("let detail = if"), "detail is bound live");
    // from_state capture precedes routing/settlement.
    let capture = body
        .find("let from_states: Vec<u8> = escrows.iter().map(|e| e.state() as u8).collect();")
        .expect("from_states captured");
    let settle = body.find("let detail = if").expect("routing present");
    assert!(capture < settle, "capture before settlement");
    // Exactly one write-back and one emission, both inside the
    // post-settlement loop over the vault slice only — the
    // trailing gate oracle account is outside the slice and
    // can never be written or announced as a leg.
    assert_eq!(body.matches("write_escrow_info(").count(), 1);
    assert_eq!(body.matches("emit_transition_info(").count(), 1);
    let loop_at = body
        .find("for (i, info) in ctx.remaining_accounts[..legs.len()].iter().enumerate() {")
        .expect("write-back loop over the vault slice");
    assert!(settle < loop_at, "write-back only after settlement");
    let tail = &body[loop_at..];
    for needle in [
        "write_escrow_info(info, &escrows[i]);",
        "let (payout, fee) = detail[i];",
        "escrow_state::EscrowEventKind::Released,",
        "from_states[i],",
        "escrows[i].state() as u8,",
        "payout + fee,",
        "Some(ctx.accounts.initializer.key()),",
    ] {
        assert!(tail.contains(needle), "write-back loop carries {needle}");
    }
    // The routing still reads the oracle from the trailing
    // account — read-only, never part of the write slice.
    assert!(body.contains("read_oracle_history(&ctx.remaining_accounts[legs.len()..])"));
    assert!(body.contains("read_oracle_quote(&ctx.remaining_accounts[legs.len()..])"));
    // Helper defined exactly once, mirroring emit_transition:
    // seq from the persisted counter, reference and the
    // evidence-defaulted rule from the settled escrow object
    // (false for Released by construction).
    assert_eq!(program.matches("fn emit_transition_info(").count(), 1);
    assert_eq!(program.matches("fn read_event_seq_info(").count(), 1);
    let helper_at = program.find("fn emit_transition_info(").unwrap();
    let helper = &program[helper_at..helper_at + 1600];
    for needle in [
        "seq: read_event_seq_info(info),",
        "reference: escrow.reference(),",
        "escrow.evidence_defaulted(at)",
        "vault: info.key(),",
    ] {
        assert!(helper.contains(needle), "helper carries {needle}");
    }
    // No return value added: the signature still yields ().
    assert!(
        body.contains("mint: Option<Pubkey>,\n    ) -> Result<()> {"),
        "handler still returns ()"
    );
    // Spec + README sync; count pin and discriminator bytes
    // unchanged (the internal discriminator test pins the
    // bytes themselves).
    let lib = std::fs::read_to_string("src/lib.rs").expect("read lib.rs");
    assert!(lib.contains("AV-649: on success the handler writes every settled leg back"));
    assert!(lib.contains("assert_eq!(INSTRUCTIONS.len(), 310"));
    assert!(lib.contains("[0xd9, 0xb6, 0x39, 0x63, 0x9f, 0xa0, 0x1a, 0xa8]"));
    let readme = std::fs::read_to_string("../README.md").expect("read README");
    assert!(readme.contains("AV-649: the on-chain handler persists and announces"));
}

#[test]
fn indexed_three_legs_released_events_read_back_per_leg() {
    let mut escrows = vec![
        funded_indexed(BOB, 1_000_000, [0x01; 32]),
        funded_indexed(BOB, 600_000, [0x02; 32]),
        funded_indexed(CAROL, 300_000, [0x03; 32]),
    ];
    let legs = vec![leg(1_000_000, BOB), leg(250_000, BOB), leg(300_000, CAROL)];
    let detail = IndexedEscrow::release_many(&mut escrows, ALICE, &legs, None, T0 + 10).unwrap();
    // 250 bps per leg.
    assert_eq!(
        detail,
        vec![(975_000, 25_000), (243_750, 6_250), (292_500, 7_500)]
    );
    let expect_to = [
        EscrowState::Released,
        EscrowState::Funded,
        EscrowState::Released,
    ];
    for (i, e) in escrows.iter().enumerate() {
        let ev = released_leg(e);
        assert_eq!(ev.from, EscrowState::Funded, "leg {i} from");
        assert_eq!(ev.to, expect_to[i], "leg {i} to");
        // Released shape: payout is the leg's gross amount.
        assert_eq!(ev.amounts.payout, legs[i].amount, "leg {i} payout");
        assert_eq!(ev.amounts.fee, detail[i].1, "leg {i} fee");
        assert_eq!(ev.amounts.refund, 0, "leg {i} refund");
        assert_eq!(ev.at, T0 + 10, "leg {i} at");
        // The indexed event reserves `caller` for the crank
        // kinds (None here); the on-chain `Released` event
        // carries the initializer as caller — pinned in the
        // surface test above.
        assert_eq!(ev.caller, None, "leg {i} caller");
        assert!(!ev.evidence_defaulted, "leg {i} evidence_defaulted");
        // The persisted state the handler writes back agrees
        // with the announcement.
        assert_eq!(e.inner().state(), expect_to[i], "leg {i} state");
        assert_eq!(e.inner().released_amount(), legs[i].amount);
    }
    assert_eq!(escrows[1].inner().remaining_amount(), 350_000);
}

#[test]
fn single_leg_failure_zero_events_zero_mutation() {
    let mut escrows = vec![
        funded_indexed(BOB, 1_000_000, [0x01; 32]),
        funded_indexed(BOB, 1_000_000, [0x02; 32]),
        funded_indexed(BOB, 1_000_000, [0x03; 32]),
    ];
    let counts: Vec<usize> = escrows.iter().map(|e| e.events().len()).collect();
    let inners: Vec<Escrow> = escrows.iter().map(|e| *e.inner()).collect();
    // Middle leg over-releases: the whole batch is refused, so
    // the handler's write-back loop never runs for any leg.
    let legs = vec![leg(400_000, BOB), leg(1_000_001, BOB), leg(400_000, BOB)];
    assert_eq!(
        IndexedEscrow::release_many(&mut escrows, ALICE, &legs, None, T0 + 10),
        Err(EscrowError::ReleaseExceedsLocked)
    );
    for (i, e) in escrows.iter().enumerate() {
        assert_eq!(e.events().len(), counts[i], "leg {i} emitted nothing");
        assert_eq!(*e.inner(), inners[i], "leg {i} unmutated");
    }
}

/// The comparable shape of a leg announcement, route aside.
fn leg_shape(
    e: &IndexedEscrow,
) -> (
    EscrowEventKind,
    EscrowState,
    EscrowState,
    u64,
    u64,
    u64,
    u64,
    Option<[u8; 32]>,
    bool,
) {
    let ev = released_leg(e);
    (
        ev.kind,
        ev.from,
        ev.to,
        ev.amounts.payout,
        ev.amounts.fee,
        ev.amounts.refund,
        ev.at,
        ev.caller,
        ev.evidence_defaulted,
    )
}

#[test]
fn price_and_twap_route_leg_events_match_plain_shape() {
    // Plain reference batch: two legs, 250 bps fee.
    let mut plain = vec![
        funded_indexed(BOB, 1_000_000, [0x01; 32]),
        funded_indexed(CAROL, 600_000, [0x02; 32]),
    ];
    let legs = vec![leg(400_000, BOB), leg(600_000, CAROL)];
    let plain_detail =
        IndexedEscrow::release_many(&mut plain, ALICE, &legs, None, T0 + 10).unwrap();
    let plain_shapes: Vec<_> = plain.iter().map(leg_shape).collect();

    // Price-routed batch over identical amounts/fees.
    let price_leg = |taker: [u8; 32], amount: u64, direction: PriceDirection, target: u64| {
        let mut e = Escrow::initialize(ALICE, taker, amount, EXPIRES_AT)
            .unwrap()
            .with_price_gate(PriceGate {
                direction,
                target,
                max_staleness_secs: 300,
            })
            .unwrap()
            .with_protocol_fee(250)
            .unwrap();
        e.fund(ALICE, T0).unwrap();
        e
    };
    let mut priced = vec![
        IndexedEscrow::wrap(
            [0x01; 32],
            price_leg(BOB, 1_000_000, PriceDirection::AtOrAbove, 100_000),
        ),
        IndexedEscrow::wrap(
            [0x02; 32],
            price_leg(CAROL, 600_000, PriceDirection::AtOrBelow, 120_000),
        ),
    ];
    let feed = StaticPriceFeed::new(110_000, T0 + 10);
    let price_detail =
        IndexedEscrow::release_many_price_gated(&mut priced, ALICE, &legs, None, T0 + 10, &feed)
            .unwrap();
    assert_eq!(price_detail, plain_detail);
    assert_eq!(
        priced.iter().map(leg_shape).collect::<Vec<_>>(),
        plain_shapes,
        "price-route leg events carry the plain shape"
    );

    // TWAP-routed batch over identical amounts/fees: constant
    // history covering [SLOT0 - 100, SLOT0] makes the TWAP the
    // quoted price exactly.
    let twap_leg = |taker: [u8; 32], amount: u64, direction: PriceDirection, target: u64| {
        let mut e = Escrow::initialize(ALICE, taker, amount, EXPIRES_AT)
            .unwrap()
            .with_twap_gate(100, target, direction)
            .unwrap()
            .with_protocol_fee(250)
            .unwrap();
        e.fund(ALICE, T0).unwrap();
        e
    };
    let mut twapped = vec![
        IndexedEscrow::wrap(
            [0x01; 32],
            twap_leg(BOB, 1_000_000, PriceDirection::AtOrAbove, 100_000),
        ),
        IndexedEscrow::wrap(
            [0x02; 32],
            twap_leg(CAROL, 600_000, PriceDirection::AtOrBelow, 120_000),
        ),
    ];
    let feed = ScriptedPriceFeed::new(
        PriceQuote {
            price: 110_000,
            observed_at: T0 + 10,
        },
        vec![PriceSample {
            slot: SLOT0 - 100,
            price: 110_000,
        }],
    );
    let twap_detail = IndexedEscrow::release_many_twap_gated(
        &mut twapped,
        ALICE,
        &legs,
        None,
        T0 + 10,
        SLOT0,
        &feed,
    )
    .unwrap();
    assert_eq!(twap_detail, plain_detail);
    assert_eq!(
        twapped.iter().map(leg_shape).collect::<Vec<_>>(),
        plain_shapes,
        "TWAP-route leg events carry the plain shape"
    );
}

#[test]
fn empty_legs_zero_writes_zero_events() {
    // Pure logic: vacuous success, empty detail — the handler's
    // write-back loop iterates an empty vault slice, so zero
    // writes and zero emissions by construction.
    let mut escrows: Vec<IndexedEscrow> = vec![];
    let detail = IndexedEscrow::release_many(&mut escrows, ALICE, &[], None, T0 + 10).unwrap();
    assert!(detail.is_empty());
    assert!(escrows.is_empty());
    let mut bare: Vec<Escrow> = vec![];
    let detail = Escrow::release_many(&mut bare, ALICE, T0 + 10, &[], None).unwrap();
    assert!(detail.is_empty());
}

#[test]
fn detail_and_event_amounts_conserve() {
    let mut escrows = vec![
        funded_indexed(BOB, 1_000_000, [0x01; 32]),
        funded_indexed(BOB, 600_000, [0x02; 32]),
        funded_indexed(CAROL, 300_000, [0x03; 32]),
    ];
    let legs = vec![leg(1_000_000, BOB), leg(250_000, BOB), leg(300_000, CAROL)];
    let detail = IndexedEscrow::release_many(&mut escrows, ALICE, &legs, None, T0 + 10).unwrap();
    // Per leg: event payout == detail net + fee == leg gross,
    // event fee == detail fee; batch sums conserve.
    let mut event_payout = 0u64;
    let mut event_fee = 0u64;
    for (i, e) in escrows.iter().enumerate() {
        let ev = released_leg(e);
        assert_eq!(ev.amounts.payout, detail[i].0 + detail[i].1);
        assert_eq!(ev.amounts.payout, legs[i].amount);
        assert_eq!(ev.amounts.fee, detail[i].1);
        event_payout += ev.amounts.payout;
        event_fee += ev.amounts.fee;
    }
    assert_eq!(event_payout, legs.iter().map(|l| l.amount).sum::<u64>());
    assert_eq!(event_fee, detail.iter().map(|d| d.1).sum::<u64>());
    assert_eq!(
        event_payout - event_fee,
        detail.iter().map(|d| d.0).sum::<u64>(),
        "net payouts conserve against the gross announcements"
    );
}

#[test]
fn settled_fleet_cannot_settle_twice() {
    // The persistence point of AV-649: once the settled state
    // is what the vault accounts hold, replaying the same
    // batch against it fails instead of paying out again.
    let mut escrows = vec![
        funded_indexed(BOB, 1_000_000, [0x01; 32]),
        funded_indexed(CAROL, 600_000, [0x02; 32]),
    ];
    let legs = vec![leg(1_000_000, BOB), leg(600_000, CAROL)];
    IndexedEscrow::release_many(&mut escrows, ALICE, &legs, None, T0 + 10).unwrap();
    let counts: Vec<usize> = escrows.iter().map(|e| e.events().len()).collect();
    assert_eq!(
        IndexedEscrow::release_many(&mut escrows, ALICE, &legs, None, T0 + 20),
        Err(EscrowError::InvalidStateTransition)
    );
    for (i, e) in escrows.iter().enumerate() {
        assert_eq!(e.events().len(), counts[i], "replay emitted nothing");
        assert_eq!(e.inner().state(), EscrowState::Released);
    }
}

#[test]
fn discriminator_and_error_codes_unchanged() {
    // No new instruction: the handler signature and spec count
    // are pinned in the surface test; here the batch's error
    // surface keeps its codes (shape 208, gate codes 175/186).
    assert_eq!(EscrowError::LegsCountMismatch.code(), 208);
    assert_eq!(EscrowError::PriceGateNotSatisfied.code(), 175);
    assert_eq!(EscrowError::TwapGateNotSatisfied.code(), 186);
    let mut escrows = vec![funded_indexed(BOB, 1_000_000, [0x01; 32])];
    assert_eq!(
        IndexedEscrow::release_many(&mut escrows, ALICE, &[], None, T0 + 10),
        Err(EscrowError::LegsCountMismatch)
    );
}
