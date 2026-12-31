//! AV-646: terminal-path chain-broken emission on chain — the
//! ten terminal handlers (`cancel`, `mutual_cancel`,
//! `cancel_expired`, `crank_expired`, `claim_deadman` and its
//! two settlement-rate legs, `resolve`,
//! `submit_panel_judgment`, `trigger_default_judgment`) capture
//! `was_linked = escrow.chain_link().is_some()` before the
//! terminal call clears the link, and after writing the vault
//! and emitting their terminal event they emit `ChainBroken`
//! (discriminant 88) through the shared
//! `emit_chain_broken_if_linked` helper when the escrow was
//! linked. AV-650 extends the same capture-and-emit shape to
//! the three basket cancel handlers (`cancel_basket`,
//! `cancel_expired_basket`, `cancel_basket_all`), whose
//! successful linked cancels are terminal by construction
//! (non-terminal legs refuse `ChainLinkActive` in the core).
//! Until AV-646 a linked A that terminated on chain
//! emitted only `Cancelled` / `Settled`-family events: the
//! downstream B's expected funder never learned the chain had
//! broken, and AV-644's diversion semantics covered only the
//! successful settlement leg.
//!
//! The emission mirrors `IndexedEscrow::emit_chain_broken`:
//! `from == to ==` the terminal state, zero amounts, `at`
//! reusing the handler's clock read, `caller` = the terminal
//! actor's signer. An unlinked escrow emits nothing extra, a
//! failed terminal call emits nothing, a non-settling panel
//! vote emits nothing (only the settling vote clears the
//! link), and a successful `release_chain` never emits it —
//! the chain is consumed, not broken. No new instruction,
//! event kind, error code, or layout; the spec / IDL count
//! pin (310) is unchanged.
//!
//! `program.rs` does not compile in this workspace, so the
//! handler surface is pinned by source text (the AV-643/644
//! precedent); the behavior cases run the pure logic and the
//! `IndexedEscrow` emission the handlers delegate to.

use escrow_state::{
    link_chain, release_chain, Escrow, EscrowError, EscrowEventKind, EscrowState, IndexedEscrow,
    MutualCancelAgreement,
};

const ALICE: [u8; 32] = [0xAA; 32];
const BOB: [u8; 32] = [0xBB; 32];
const CAROL: [u8; 32] = [0xCC; 32];
const DAVE: [u8; 32] = [0xDD; 32];
const MALLORY: [u8; 32] = [0xEE; 32];
const ARBITER: [u8; 32] = [0x11; 32];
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
fn program_surface_handlers_capture_and_emit_after_terminal_event() {
    // AV-646: each terminal handler captures was_linked before
    // the call, emits its terminal event, then calls the shared
    // helper exactly once with its terminal actor; the helper
    // is defined exactly once and release_chain never calls it.
    // AV-650 adds the three basket cancel handlers (terminal leg
    // / all-legs), taking the capture count from ten to thirteen.
    let program = std::fs::read_to_string("../programs/escrow-vault/src/program.rs")
        .expect("read program.rs");
    assert_eq!(
        program.matches("fn emit_chain_broken_if_linked(").count(),
        1,
        "helper defined exactly once"
    );
    assert_eq!(
        program
            .matches("let was_linked = escrow.chain_link().is_some();")
            .count(),
        13,
        "thirteen handlers capture was_linked (AV-646 ten + AV-650 basket three)"
    );
    // Helper body pins: gated on was_linked, ChainBroken kind,
    // from == to == terminal state, zero amounts, caller Some.
    let helper = handler_body(&program, "fn emit_chain_broken_if_linked(");
    for needle in [
        "if was_linked {",
        "escrow_state::EscrowEventKind::ChainBroken",
        "terminal_state,\n            terminal_state,",
        "Some(caller)",
    ] {
        assert!(helper.contains(needle), "helper carries {needle}");
    }

    // (signature, terminal event kind, actor key expression)
    let cases = [
        ("pub fn cancel(ctx: Context<Cancel>)", "EscrowEventKind::Cancelled", "ctx.accounts.initializer.key()"),
        ("pub fn mutual_cancel(ctx: Context<MutualCancel>)", "EscrowEventKind::Cancelled", "ctx.accounts.initializer.key()"),
        ("pub fn cancel_expired(ctx: Context<CancelExpired>)", "EscrowEventKind::ExpiredCancelled", "ctx.accounts.authority.key()"),
        ("pub fn crank_expired(ctx: Context<CrankExpired>)", "EscrowEventKind::ExpiredCranked", "ctx.accounts.cranker.key()"),
        ("pub fn claim_deadman(ctx: Context<ClaimDeadman>)", "EscrowEventKind::DeadmanClaimed", "ctx.accounts.heir.key()"),
        ("pub fn claim_deadman_with_settlement_rate(\n        ctx: Context<ClaimDeadmanWithSettlementRate>,", "EscrowEventKind::DeadmanClaimed", "ctx.accounts.heir.key()"),
        ("pub fn claim_deadman_with_settlement_rate_oracle(", "EscrowEventKind::DeadmanClaimed", "ctx.accounts.heir.key()"),
        ("pub fn resolve(\n        ctx: Context<Resolve>,", "EscrowEventKind::Resolved", "ctx.accounts.arbiter.key()"),
        ("pub fn submit_panel_judgment(", "EscrowEventKind::PanelResolved", "ctx.accounts.member.key()"),
        ("pub fn trigger_default_judgment(", "EscrowEventKind::DefaultJudgment", "ctx.accounts.caller.key()"),
        // AV-650: basket cancel legs — a successful linked cancel
        // is terminal (non-terminal legs refuse in the core), so
        // the break emits after the basket event.
        ("pub fn cancel_basket(ctx: Context<CancelBasket>)", "EscrowEventKind::BasketCancelled", "ctx.accounts.initializer.key()"),
        ("pub fn cancel_expired_basket(ctx: Context<CancelExpiredBasket>)", "EscrowEventKind::BasketExpiredCancelled", "ctx.accounts.authority.key()"),
        ("pub fn cancel_basket_all(ctx: Context<CancelBasketAll>)", "EscrowEventKind::BasketCancelled", "ctx.accounts.initializer.key()"),
    ];
    for (signature, kind, actor) in cases {
        let body = handler_body(&program, signature);
        let pos = |needle: &str| {
            body.find(needle)
                .unwrap_or_else(|| panic!("{signature} carries {needle}"))
        };
        assert_eq!(
            body.matches("emit_chain_broken_if_linked(").count(),
            1,
            "{signature} calls the helper exactly once"
        );
        assert!(
            pos("let was_linked = escrow.chain_link().is_some();") < pos(kind),
            "{signature} captures was_linked before the terminal event"
        );
        assert!(
            pos(kind) < pos("emit_chain_broken_if_linked("),
            "{signature} emits ChainBroken after {kind}"
        );
        let call = &body[pos("emit_chain_broken_if_linked(")..];
        assert!(call.contains(actor), "{signature} actor is {actor}");
        assert!(
            call.contains("was_linked,"),
            "{signature} passes was_linked"
        );
    }
    // The panel helper call sits inside the settling branch:
    // a non-settling vote never reaches it.
    let panel = handler_body(&program, "pub fn submit_panel_judgment(");
    assert!(
        panel
            .find("if let Some((_payout, fee, _refund)) = settled {")
            .unwrap()
            < panel.find("emit_chain_broken_if_linked(").unwrap(),
        "panel break emits only on the settling vote"
    );
    // release_chain consumes the chain: no break emission.
    let release = handler_body(&program, "pub fn release_chain(");
    assert!(
        !release.contains("emit_chain_broken_if_linked"),
        "release_chain success leg emits no ChainBroken"
    );

    // Spec sync: the ten instructions' input_mapping notes
    // carry the AV-646 emission semantics; no new instruction.
    let lib = std::fs::read_to_string("src/lib.rs").expect("read lib.rs");
    assert_eq!(lib.matches("AV-646:").count(), 10, "ten spec notes");
    assert!(
        lib.contains("assert_eq!(INSTRUCTIONS.len(), 310"),
        "spec instruction count pin unchanged at 310"
    );
}

#[test]
fn cancel_clears_link_and_downstream_stays_unfunded() {
    // AV-646 pure leg: the terminal cancel clears chain_link
    // (read back None) and B is never funded by the break.
    let (mut a, b) = linked_funded();
    assert_eq!(a.chain_link(), Some(ID_B));
    a.cancel(ALICE, None, ALICE, T0 + 10).unwrap();
    assert_eq!(a.state(), EscrowState::Cancelled);
    assert_eq!(a.chain_link(), None, "terminal cancel breaks the chain");
    assert_eq!(
        b.funded_total(),
        0,
        "B receives nothing from a broken chain"
    );
    assert_eq!(b.state(), EscrowState::Uninitialized);
}

#[test]
fn mutual_cancel_clears_link() {
    let (mut a, _b) = linked_funded();
    a.mutual_cancel(MutualCancelAgreement::both(ALICE, BOB), None, T0 + 10)
        .unwrap();
    assert_eq!(a.state(), EscrowState::Cancelled);
    assert_eq!(a.chain_link(), None);
}

#[test]
fn expire_clears_link() {
    let (mut a, _b) = linked_funded();
    a.cancel_expired(ALICE, EXPIRES_AT + 1, None, ALICE)
        .unwrap();
    assert_eq!(a.state(), EscrowState::Cancelled);
    assert_eq!(a.chain_link(), None);
}

#[test]
fn resolve_clears_link() {
    let mut a = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT)
        .unwrap()
        .with_arbiter(ARBITER)
        .unwrap();
    link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
    a.fund(ALICE, T0).unwrap();
    a.escalate(ALICE, T0 + 10, 1_000, None, None, 0).unwrap();
    assert_eq!(a.chain_link(), Some(ID_B), "link survives the dispute");
    a.resolve(ARBITER, 400, T0 + 20, None, None, BOB).unwrap();
    assert_eq!(a.state(), EscrowState::Settled);
    assert_eq!(a.chain_link(), None);
}

#[test]
fn default_judgment_clears_link() {
    let mut a = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT)
        .unwrap()
        .with_arbiter(ARBITER)
        .unwrap()
        .with_arbitration_deadline(3_600, 400)
        .unwrap();
    a.confirm_default_judgment(BOB).unwrap();
    link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
    a.fund(ALICE, T0).unwrap();
    a.escalate(ALICE, T0 + 10, 1_000, None, None, 0).unwrap();
    a.trigger_default_judgment(ALICE, T0 + 10 + 3_600, None, BOB)
        .unwrap();
    assert_eq!(a.state(), EscrowState::Settled);
    assert_eq!(a.chain_link(), None);
}

#[test]
fn indexed_emit_chain_broken_fields_read_back() {
    // The handler sequence mirrored on the indexer layer:
    // capture was_linked, terminal cancel (Cancelled), then
    // emit_chain_broken — fields read back exactly.
    let (a, _b) = linked_funded();
    let mut indexed = IndexedEscrow::wrap(ID_A, a);
    let was_linked = indexed.inner().chain_link().is_some();
    assert!(was_linked);
    indexed.cancel(ALICE, None, ALICE, T0 + 10).unwrap();
    if was_linked {
        indexed.emit_chain_broken(ALICE, T0 + 10);
    }
    let events = indexed.events();
    assert_eq!(events.len(), 2, "Cancelled then ChainBroken");
    assert_eq!(events[0].kind, EscrowEventKind::Cancelled);
    let broken = &events[1];
    assert_eq!(broken.kind, EscrowEventKind::ChainBroken);
    assert_eq!(broken.from, EscrowState::Cancelled);
    assert_eq!(broken.to, EscrowState::Cancelled, "from == to == terminal");
    assert_eq!(broken.amounts.payout, 0);
    assert_eq!(broken.amounts.fee, 0);
    assert_eq!(broken.amounts.refund, 0);
    assert_eq!(broken.amounts.penalty, 0);
    assert_eq!(broken.at, T0 + 10, "at reuses the handler clock read");
    // The actor rides the history ring (push_event's actor leg);
    // on chain the helper carries it in emit_transition's
    // caller field instead. The event's own caller stays None,
    // exactly like IndexedEscrow::emit_chain_broken.
    assert_eq!(broken.caller, None);
    let history = indexed.event_history();
    let last = history.last().expect("history entry");
    assert_eq!(last.kind, EscrowEventKind::ChainBroken);
    assert_eq!(last.actor, Some([0xAA; 8]), "actor = terminal signer");
    assert_eq!(indexed.inner().chain_link(), None);
}

#[test]
fn unlinked_cancel_emits_no_chain_broken() {
    // Indexed对照: an escrow that never linked terminates with
    // Cancelled alone — the was_linked guard emits nothing.
    let mut a = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT).unwrap();
    a.fund(ALICE, T0).unwrap();
    let mut indexed = IndexedEscrow::wrap(ID_A, a);
    let was_linked = indexed.inner().chain_link().is_some();
    assert!(!was_linked);
    indexed.cancel(ALICE, None, ALICE, T0 + 10).unwrap();
    if was_linked {
        indexed.emit_chain_broken(ALICE, T0 + 10);
    }
    assert_eq!(indexed.events().len(), 1);
    assert!(
        indexed
            .events()
            .iter()
            .all(|e| e.kind != EscrowEventKind::ChainBroken),
        "no ChainBroken for an unlinked escrow"
    );
}

#[test]
fn release_chain_success_keeps_link_and_emits_no_break() {
    // The successful diversion consumes the chain: the link
    // persists as the audit trail (never cleared), so no
    // ChainBroken is due; B is funded by the diversion.
    let (mut a, mut b) = linked_funded();
    let out = release_chain(&mut a, &mut b, ALICE, ID_A, ID_B, T0 + 10, 1_000, None, BOB).unwrap();
    assert_eq!(out.downstream_funding, 1_000);
    assert_eq!(b.funded_total(), 1_000);
    assert_eq!(a.state(), EscrowState::Released);
    assert_eq!(a.chain_link(), Some(ID_B), "link persists after settlement");
}

#[test]
fn failed_terminal_call_keeps_link_and_emits_nothing() {
    // A stranger's cancel is refused before any state change:
    // the link stands and no ChainBroken (nor Cancelled) emits.
    let (a, _b) = linked_funded();
    let mut indexed = IndexedEscrow::wrap(ID_A, a);
    assert_eq!(
        indexed.cancel(MALLORY, None, MALLORY, T0 + 10),
        Err(EscrowError::Unauthorized)
    );
    assert_eq!(indexed.inner().state(), EscrowState::Funded);
    assert_eq!(indexed.inner().chain_link(), Some(ID_B), "link retained");
    assert!(indexed.events().is_empty(), "failure path emits nothing");
}

#[test]
fn chain_broken_discriminant_stays_88() {
    assert_eq!(EscrowEventKind::ChainBroken as u8, 88);
    assert_eq!(EscrowEventKind::ChainBroken.name(), "chain_broken");
}
