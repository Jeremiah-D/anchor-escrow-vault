//! AV-641: the plain and dual-signed interest-harvest legs honor
//! the AV-121 claim cooldown, like the oracle-rated leg.
//!
//! `with_claim_cooldown` defines a per-taker minimum slot distance
//! between claims, with `is_claim_cooldown_eligible` /
//! `record_claim_slot` as the single source of truth. The plain
//! claim legs and `claim_interest_with_settlement_rate_oracle`
//! both check the window and anchor it on success, but
//! `claim_interest` and `claim_interest_with_settlement_rate`
//! did neither — the same taker could bypass the window by
//! switching denomination, and a plain/dual-signed harvest never
//! anchored the window the oracle leg would have.
//!
//! The repair mirrors the oracle leg's ordering in both handlers:
//! read the Clock slot once, slot timelock first, then the
//! cooldown check (before the TWAP/price routing and, on the
//! dual-signed leg, before the attestation is assembled), and
//! `record_claim_slot(slot)` only after a successful settlement,
//! before `write_escrow`. No new instruction, error code, layout
//! or event kind.
//!
//! Note on layers: the pure `Escrow::claim_interest*` entry points
//! take no slot and do not enforce the cooldown themselves — the
//! gate lives in the Anchor handlers, exactly as on the oracle
//! leg. `program.rs` is not part of the cargo package, so the
//! handler shape is pinned by source text (the AV-636/639
//! precedent) and the semantics are exercised by replaying the
//! handler sequence (check -> settle -> anchor) over the pure
//! primitives.

use escrow_state::{
    settlement_rate_message, Escrow, EscrowError, EscrowState, SettlementRateAttestation,
    SigningKey, StaticSlotClock, VestingSchedule,
};

const FUND_AT: u64 = 1_700_000_000;
const YEAR: u64 = 31_536_000;
const CLAIM_AT: u64 = FUND_AT + YEAR;
const EXPIRES_AT: u64 = 2_000_000_000;
const COOLDOWN: u64 = 100;
const ANCHOR_SLOT: u64 = 50_000;

fn init_key() -> SigningKey {
    SigningKey::from_seed([0x11; 32])
}

fn taker_key() -> SigningKey {
    SigningKey::from_seed([0x22; 32])
}

fn initializer() -> [u8; 32] {
    init_key().public_key()
}

fn taker() -> [u8; 32] {
    taker_key().public_key()
}

fn settle_mint() -> [u8; 32] {
    [0x44; 32]
}

/// 1_000_000 principal at 500 bps, funded at `FUND_AT`, so one
/// year accrues exactly 50_000 of interest.
fn interest_escrow(cooldown: u64) -> Escrow {
    let mut e = Escrow::initialize(initializer(), taker(), 1_000_000, EXPIRES_AT)
        .unwrap()
        .with_interest(500)
        .unwrap()
        .with_settlement_mint(settle_mint())
        .unwrap()
        .with_claim_cooldown(cooldown)
        .unwrap();
    e.fund(initializer(), FUND_AT).unwrap();
    e
}

/// A dual-signed 3:2 quote, live past `CLAIM_AT`.
fn quote() -> SettlementRateAttestation {
    let mut attestation = SettlementRateAttestation {
        settle_mint: settle_mint(),
        numerator: 3,
        denominator: 2,
        expires_at: EXPIRES_AT,
        initializer_signature: [0u8; 64],
        taker_signature: [0u8; 64],
    };
    let message = settlement_rate_message(&attestation);
    attestation.initializer_signature = init_key().sign(&message);
    attestation.taker_signature = taker_key().sign(&message);
    attestation
}

/// The repaired `claim_interest` handler sequence: cooldown check
/// first (zero mutation on refusal), settle, anchor on success.
fn harvest_plain(e: &mut Escrow, slot: u64, now: u64) -> Result<u64, EscrowError> {
    if !e.is_claim_cooldown_eligible(slot) {
        return Err(EscrowError::InvalidClaimCooldown);
    }
    let paid = e.claim_interest(taker(), now)?;
    e.record_claim_slot(slot);
    Ok(paid)
}

/// The repaired dual-signed handler sequence: cooldown check
/// before the attestation is touched, settle, anchor on success.
fn harvest_settled(
    e: &mut Escrow,
    slot: u64,
    now: u64,
    attestation: &SettlementRateAttestation,
) -> Result<(u64, u64, u64), EscrowError> {
    if !e.is_claim_cooldown_eligible(slot) {
        return Err(EscrowError::InvalidClaimCooldown);
    }
    let settled = e.claim_interest_with_settlement_rate(taker(), now, attestation)?;
    e.record_claim_slot(slot);
    Ok((settled.payout, settled.fee, settled.penalty))
}

fn program_source() -> String {
    std::fs::read_to_string("../programs/escrow-vault/src/program.rs")
        .expect("program.rs readable from escrow-state package root")
}

/// The body of one handler: from its `pub fn` to the next handler.
fn handler_body<'a>(src: &'a str, name: &str) -> &'a str {
    let start = src
        .find(&format!("pub fn {name}("))
        .unwrap_or_else(|| panic!("handler {name} present"));
    let rest = &src[start + name.len()..];
    let end = rest.find("\n    pub fn ").unwrap_or(rest.len());
    &rest[..end]
}

fn pos(body: &str, needle: &str) -> usize {
    body.find(needle)
        .unwrap_or_else(|| panic!("handler contains {needle:?}"))
}

#[test]
fn both_handlers_check_and_anchor_after_the_slot_gate() {
    let src = program_source();
    for name in ["claim_interest", "claim_interest_with_settlement_rate"] {
        let body = handler_body(&src, name);
        // One Clock slot read feeds both gates.
        assert!(
            body.contains("let slot = Clock::get()?.slot;"),
            "{name} reads the Clock slot once"
        );
        let slot_gate = pos(body, "is_slot_unlock_eligible(slot)");
        let cooldown = pos(body, "if !escrow.is_claim_cooldown_eligible(slot)");
        let routing = pos(body, "escrow.twap_gate().is_some()");
        assert!(
            slot_gate < cooldown && cooldown < routing,
            "{name}: slot timelock, then cooldown, then TWAP/price routing"
        );
        assert!(
            body.contains("EscrowError::InvalidClaimCooldown"),
            "{name} refuses inside the window with InvalidClaimCooldown"
        );
        // Anchoring happens only on the success path, immediately
        // before the escrow is written back.
        let anchor = pos(body, "escrow.record_claim_slot(slot);");
        let write = pos(body, "write_escrow(&mut ctx.accounts.vault, &escrow);");
        assert!(
            routing < anchor && anchor < write,
            "{name}: settlement, then record_claim_slot, then write_escrow"
        );
        assert_eq!(
            body.matches("escrow.record_claim_slot(slot);").count(),
            1,
            "{name} anchors exactly once"
        );
    }
    // On the dual-signed leg the check precedes attestation
    // assembly, so a refused harvest cannot consume the quote.
    let body = handler_body(&src, "claim_interest_with_settlement_rate");
    assert!(
        pos(body, "is_claim_cooldown_eligible(slot)")
            < pos(
                body,
                "let attestation = escrow_state::SettlementRateAttestation"
            ),
        "cooldown check runs before the attestation is assembled"
    );
    assert_eq!(EscrowError::InvalidClaimCooldown.code(), 179);
}

#[test]
fn plain_harvest_inside_window_is_refused_untouched() {
    let mut e = interest_escrow(COOLDOWN);
    e.record_claim_slot(ANCHOR_SLOT);
    assert_eq!(
        harvest_plain(&mut e, ANCHOR_SLOT + COOLDOWN - 1, CLAIM_AT),
        Err(EscrowError::InvalidClaimCooldown)
    );
    // Zero mutation: nothing settled or taken, window not moved.
    assert_eq!(e.interest_paid(), 0);
    assert_eq!(e.last_claim_slot(), Some(ANCHOR_SLOT));
    assert_eq!(e.state(), EscrowState::Funded);
    // The full accrual is still there once the window ends.
    assert_eq!(
        harvest_plain(&mut e, ANCHOR_SLOT + COOLDOWN, CLAIM_AT).unwrap(),
        50_000
    );
    assert_eq!(e.interest_paid(), 50_000);
}

#[test]
fn dual_signed_harvest_inside_window_refuses_without_consuming_quote() {
    let mut e = interest_escrow(COOLDOWN);
    e.record_claim_slot(ANCHOR_SLOT);
    let attestation = quote();
    assert_eq!(
        harvest_settled(&mut e, ANCHOR_SLOT + 1, CLAIM_AT, &attestation),
        Err(EscrowError::InvalidClaimCooldown)
    );
    assert_eq!(e.interest_paid(), 0);
    assert_eq!(e.last_claim_slot(), Some(ANCHOR_SLOT));
    // The same attestation settles in full outside the window —
    // the refusal did not consume it.
    assert_eq!(
        harvest_settled(&mut e, ANCHOR_SLOT + COOLDOWN, CLAIM_AT, &attestation).unwrap(),
        (75_000, 0, 0)
    );
    assert_eq!(e.interest_paid(), 50_000);
}

#[test]
fn harvest_outside_window_succeeds_and_anchors() {
    let mut e = interest_escrow(COOLDOWN);
    e.record_claim_slot(ANCHOR_SLOT);
    let slot = ANCHOR_SLOT + COOLDOWN;
    assert_eq!(harvest_plain(&mut e, slot, CLAIM_AT).unwrap(), 50_000);
    assert_eq!(e.last_claim_slot(), Some(slot));
    assert_eq!(e.claim_cooldown_eligible_at(), Some(slot + COOLDOWN));
    assert!(!e.is_claim_cooldown_eligible(slot + COOLDOWN - 1));
    assert!(e.is_claim_cooldown_eligible(slot + COOLDOWN));
}

#[test]
fn harvest_anchor_blocks_principal_claim_inside_window() {
    // Vesting keeps the principal claim partial, so the escrow is
    // still Funded after the harvest.
    let mut e = Escrow::initialize(initializer(), taker(), 1_000_000, EXPIRES_AT)
        .unwrap()
        .with_interest(500)
        .unwrap()
        .with_claim_cooldown(COOLDOWN)
        .unwrap()
        .with_vesting(VestingSchedule::new(FUND_AT, FUND_AT + 2 * YEAR).unwrap())
        .unwrap();
    e.fund(initializer(), FUND_AT).unwrap();
    assert_eq!(
        harvest_plain(&mut e, ANCHOR_SLOT, CLAIM_AT).unwrap(),
        50_000
    );
    assert_eq!(e.last_claim_slot(), Some(ANCHOR_SLOT));
    // Cross-leg: the harvest's anchor blocks a principal claim
    // inside the window, untouched.
    let early = StaticSlotClock::new(ANCHOR_SLOT + COOLDOWN - 1);
    assert_eq!(
        e.claim_cooldown_gated(taker(), CLAIM_AT, None, taker(), &early),
        Err(EscrowError::InvalidClaimCooldown)
    );
    assert_eq!(e.released_amount(), 0);
    assert_eq!(e.state(), EscrowState::Funded);
    // Outside the window the principal claim proceeds.
    let at = StaticSlotClock::new(ANCHOR_SLOT + COOLDOWN);
    let (payout, fee) = e
        .claim_cooldown_gated(taker(), CLAIM_AT, None, taker(), &at)
        .unwrap();
    assert_eq!((payout, fee), (500_000, 0));
}

#[test]
fn principal_claim_anchor_blocks_harvest_inside_window() {
    let mut e = Escrow::initialize(initializer(), taker(), 1_000_000, EXPIRES_AT)
        .unwrap()
        .with_interest(500)
        .unwrap()
        .with_settlement_mint(settle_mint())
        .unwrap()
        .with_claim_cooldown(COOLDOWN)
        .unwrap()
        .with_vesting(VestingSchedule::new(FUND_AT, FUND_AT + 2 * YEAR).unwrap())
        .unwrap();
    e.fund(initializer(), FUND_AT).unwrap();
    let clock = StaticSlotClock::new(ANCHOR_SLOT);
    let (payout, fee) = e
        .claim_cooldown_gated(taker(), CLAIM_AT, None, taker(), &clock)
        .unwrap();
    // Half the principal vested, plus the year's accrued
    // interest folded into the claim payout.
    assert_eq!((payout, fee), (550_000, 0));
    assert_eq!(e.last_claim_slot(), Some(ANCHOR_SLOT));
    // Both harvest denominations are blocked inside the window.
    assert_eq!(
        harvest_plain(&mut e, ANCHOR_SLOT + 1, CLAIM_AT),
        Err(EscrowError::InvalidClaimCooldown)
    );
    assert_eq!(
        harvest_settled(&mut e, ANCHOR_SLOT + 1, CLAIM_AT, &quote()),
        Err(EscrowError::InvalidClaimCooldown)
    );
    // The claim already folded the first year's interest into
    // interest_paid; the refused harvests added nothing.
    assert_eq!(e.interest_paid(), 50_000);
    // And the harvest proceeds once the window ends, taking the
    // next year's accrual on the remaining 500_000 principal.
    assert_eq!(
        harvest_plain(&mut e, ANCHOR_SLOT + COOLDOWN, CLAIM_AT + YEAR).unwrap(),
        25_000
    );
    assert_eq!(e.interest_paid(), 75_000);
}

#[test]
fn zero_cooldown_leaves_both_legs_unchanged() {
    let mut e = interest_escrow(0);
    assert_eq!(e.claim_cooldown_slots(), 0);
    // Same slot, back to back: no window ever gates.
    assert_eq!(
        harvest_plain(&mut e, ANCHOR_SLOT, CLAIM_AT).unwrap(),
        50_000
    );
    assert_eq!(
        harvest_settled(&mut e, ANCHOR_SLOT, CLAIM_AT + YEAR, &quote()).unwrap(),
        (75_000, 0, 0)
    );
    assert_eq!(e.interest_paid(), 100_000);
    assert!(e.is_claim_cooldown_eligible(0));
    assert_eq!(e.claim_cooldown_eligible_at(), None);
}

#[test]
fn first_harvest_is_always_eligible() {
    let mut e = interest_escrow(COOLDOWN);
    assert_eq!(e.last_claim_slot(), None);
    assert!(e.is_claim_cooldown_eligible(0));
    assert_eq!(
        harvest_plain(&mut e, ANCHOR_SLOT, CLAIM_AT).unwrap(),
        50_000
    );
    assert_eq!(e.last_claim_slot(), Some(ANCHOR_SLOT));
    // The anchor now governs the next pull on either leg.
    assert_eq!(
        harvest_settled(&mut e, ANCHOR_SLOT + 1, CLAIM_AT + YEAR, &quote()),
        Err(EscrowError::InvalidClaimCooldown)
    );
}
