//! AV-638: mutual cancel on chain — `mutual_cancel()` exposes
//! the AV-219 pure-logic agreed exit `Escrow::mutual_cancel` as
//! an Anchor instruction (vault mut + initializer Signer +
//! taker Signer + vault token account, no `refund_to`), and
//! AV-638 adds the missing `IndexedEscrow::mutual_cancel`
//! wrapper. Until AV-638 both parties agreeing the deal was
//! off had no chain path: only the initializer's unilateral
//! `cancel` (the taker's leg and the agreement semantics
//! unreachable) or waiting for expiry.
//!
//! The transition semantics pinned here are unchanged: both
//! parties must sign (a missing party or a stranger key on
//! either side is `Unauthorized`, checked before the state
//! gate; an AV-104 operator satisfies neither side),
//! `Funded`-only (`Disputed` settles through `resolve`, not an
//! agreed exit), a paused escrow fails fast, the mint binding
//! is pinned like `cancel`, and settlement is the AV-148
//! bilateral unwind — the initializer's leg to the AV-23
//! refund policy destination, the taker's leg back to the
//! taker — with no AV-24 penalty. The wrapper emits
//! `Cancelled` with `amounts.refund` carrying the combined
//! unwind, the `cancel` shape.

use escrow_state::{
    Escrow, EscrowError, EscrowEventKind, EscrowState, IndexedEscrow, MutualCancelAgreement,
};

const INITIALIZER: [u8; 32] = [0xAA; 32];
const TAKER: [u8; 32] = [0xBB; 32];
const STRANGER: [u8; 32] = [0xCC; 32];
const REFUND_TO: [u8; 32] = [0xDD; 32];
const ARBITER: [u8; 32] = [0xEE; 32];
const MINT: [u8; 32] = [0x11; 32];
const OTHER_MINT: [u8; 32] = [0x22; 32];
const VAULT: [u8; 32] = [0x33; 32];
const EXPIRES_AT: u64 = 1_800_000_000;
const FUNDED_AT: u64 = EXPIRES_AT - 3_600;
const NOW: u64 = EXPIRES_AT - 1_800;

fn funded() -> IndexedEscrow {
    let mut e =
        IndexedEscrow::initialize(INITIALIZER, TAKER, 1_000_000, EXPIRES_AT, VAULT, FUNDED_AT - 60)
            .unwrap();
    e.fund(INITIALIZER, FUNDED_AT).unwrap();
    e
}

fn both() -> MutualCancelAgreement {
    MutualCancelAgreement::both(INITIALIZER, TAKER)
}

#[test]
fn both_signatures_cancel_and_emit_combined_refund() {
    let mut e = funded();
    let before = e.events().len();
    let (initializer_refund, taker_refund) = e.mutual_cancel(both(), None, NOW).unwrap();
    assert_eq!(e.inner().state(), EscrowState::Cancelled);
    // Plain single-funded escrow: the taker's leg is zero, so
    // the entire remainder returns to the initializer through
    // the AV-23 destination.
    assert_eq!(initializer_refund, 1_000_000);
    assert_eq!(taker_refund, 0);
    assert_eq!(e.events().len(), before + 1);
    let event = e.events().last().expect("Cancelled event");
    assert_eq!(event.kind, EscrowEventKind::Cancelled);
    assert_eq!(event.from, EscrowState::Funded);
    assert_eq!(event.to, EscrowState::Cancelled);
    assert_eq!(event.amounts.refund, initializer_refund + taker_refund);
    assert_eq!(event.amounts.penalty, 0);
    assert_eq!(event.at, NOW);
}

#[test]
fn missing_party_is_unauthorized_and_moves_nothing() {
    // One party alone is the unilateral cancel wearing a
    // mutual-cancel name: refused, not upgraded.
    let mut e = funded();
    let before = e.events().len();
    assert_eq!(
        e.mutual_cancel(
            MutualCancelAgreement::initializer_only(INITIALIZER),
            None,
            NOW
        ),
        Err(EscrowError::Unauthorized)
    );
    assert_eq!(
        e.mutual_cancel(MutualCancelAgreement::taker_only(TAKER), None, NOW),
        Err(EscrowError::Unauthorized)
    );
    assert_eq!(e.inner().state(), EscrowState::Funded);
    assert_eq!(e.events().len(), before, "a refusal emits nothing");
}

#[test]
fn stranger_on_either_side_is_unauthorized() {
    let mut e = funded();
    assert_eq!(
        e.mutual_cancel(MutualCancelAgreement::both(STRANGER, TAKER), None, NOW),
        Err(EscrowError::Unauthorized)
    );
    assert_eq!(
        e.mutual_cancel(MutualCancelAgreement::both(INITIALIZER, STRANGER), None, NOW),
        Err(EscrowError::Unauthorized)
    );
    // Swapped keys are strangers too: each key must be its own
    // party's, not merely a bound party's.
    assert_eq!(
        e.mutual_cancel(MutualCancelAgreement::both(TAKER, INITIALIZER), None, NOW),
        Err(EscrowError::Unauthorized)
    );
    assert_eq!(e.inner().state(), EscrowState::Funded);
}

#[test]
fn disputed_escrow_refuses_the_agreed_exit() {
    // A live dispute settles through `resolve`, not through an
    // agreed exit — even with both signatures.
    let mut inner = Escrow::initialize(INITIALIZER, TAKER, 1_000_000, EXPIRES_AT)
        .unwrap()
        .with_arbiter(ARBITER)
        .unwrap();
    inner.fund(INITIALIZER, FUNDED_AT).unwrap();
    inner
        .escalate(INITIALIZER, NOW, 1_000_000, None, None, 0)
        .unwrap();
    assert_eq!(inner.state(), EscrowState::Disputed);
    let mut e = IndexedEscrow::wrap(VAULT, inner);
    assert_eq!(
        e.mutual_cancel(both(), None, NOW),
        Err(EscrowError::InvalidStateTransition)
    );
    assert_eq!(e.inner().state(), EscrowState::Disputed);
    assert!(e.events().is_empty(), "a refusal emits nothing");
}

#[test]
fn non_funded_state_is_rejected_even_with_both_signatures() {
    let mut e =
        IndexedEscrow::initialize(INITIALIZER, TAKER, 1_000_000, EXPIRES_AT, VAULT, FUNDED_AT)
            .unwrap();
    assert_eq!(
        e.mutual_cancel(both(), None, NOW),
        Err(EscrowError::InvalidStateTransition)
    );
    assert_eq!(e.inner().state(), EscrowState::Uninitialized);
    // The agreement gate still runs first: a stranger on an
    // Uninitialized escrow learns nothing about the state.
    assert_eq!(
        e.mutual_cancel(MutualCancelAgreement::both(STRANGER, TAKER), None, NOW),
        Err(EscrowError::Unauthorized)
    );
}

#[test]
fn paused_escrow_fails_fast() {
    let mut e =
        IndexedEscrow::initialize(INITIALIZER, TAKER, 1_000_000, EXPIRES_AT, VAULT, FUNDED_AT - 60)
            .unwrap()
            .with_pause_authority(INITIALIZER)
            .unwrap();
    e.fund(INITIALIZER, FUNDED_AT).unwrap();
    e.pause(INITIALIZER, None, NOW).unwrap();
    assert_eq!(
        e.mutual_cancel(both(), None, NOW),
        Err(EscrowError::Paused)
    );
    assert_eq!(e.inner().state(), EscrowState::Funded);
}

#[test]
fn mint_mismatch_is_refused_like_cancel() {
    let mut inner = Escrow::initialize(INITIALIZER, TAKER, 1_000_000, EXPIRES_AT)
        .unwrap()
        .with_mint(MINT)
        .unwrap();
    inner.fund(INITIALIZER, FUNDED_AT).unwrap();
    let mut e = IndexedEscrow::wrap(VAULT, inner);
    assert_eq!(
        e.mutual_cancel(both(), Some(OTHER_MINT), NOW),
        Err(EscrowError::MintMismatch)
    );
    assert_eq!(e.inner().state(), EscrowState::Funded);
    // The bound mint settles.
    let (initializer_refund, taker_refund) = e.mutual_cancel(both(), Some(MINT), NOW).unwrap();
    assert_eq!(initializer_refund + taker_refund, 1_000_000);
    assert_eq!(e.inner().state(), EscrowState::Cancelled);
}

#[test]
fn bilateral_funding_returns_each_leg_home() {
    let mut e = funded();
    e.fund_taker(TAKER, 200_000, FUNDED_AT, FUNDED_AT).unwrap();
    let (initializer_refund, taker_refund) = e.mutual_cancel(both(), None, NOW).unwrap();
    // The taker's collateral is not confiscated by the
    // agreement — each party's leg returns along its own route.
    assert_eq!(initializer_refund, 1_000_000);
    assert_eq!(taker_refund, 200_000);
    let event = e.events().last().expect("Cancelled event");
    assert_eq!(event.amounts.refund, 1_200_000);
}

#[test]
fn partial_release_remainder_unwinds_exactly() {
    let mut e = funded();
    e.fund_taker(TAKER, 200_000, FUNDED_AT, FUNDED_AT).unwrap();
    let (payout, fee) = e
        .release(INITIALIZER, 300_000, None, TAKER, NOW)
        .unwrap();
    assert_eq!(payout + fee, 300_000);
    let remainder = e.inner().remaining_amount();
    let (initializer_refund, taker_refund) = e.mutual_cancel(both(), None, NOW).unwrap();
    assert_eq!(
        initializer_refund + taker_refund,
        remainder,
        "the legs conserve the post-release remainder"
    );
    assert_eq!(e.inner().state(), EscrowState::Cancelled);
}

#[test]
fn no_penalty_and_whitelisted_destination_is_the_av23_recipient() {
    // No AV-24 penalty: the penalty prices a taker-initiated
    // unilateral expiry exit, and a cancel both parties signed
    // is not griefing — the full remainder unwinds.
    let mut inner = Escrow::initialize(INITIALIZER, TAKER, 1_000_000, EXPIRES_AT)
        .unwrap()
        .with_refund_address(REFUND_TO)
        .unwrap();
    inner.fund(INITIALIZER, FUNDED_AT).unwrap();
    let mut e = IndexedEscrow::wrap(VAULT, inner);
    let (initializer_refund, taker_refund) = e.mutual_cancel(both(), None, NOW).unwrap();
    assert_eq!(initializer_refund, 1_000_000);
    assert_eq!(taker_refund, 0);
    // The initializer's leg is addressed to the AV-23 whitelist
    // destination, read from the vault — the call names no
    // destination of its own.
    assert_eq!(e.inner().refund_recipient(), REFUND_TO);
    let event = e.events().last().expect("Cancelled event");
    assert_eq!(event.amounts.penalty, 0);
}

#[test]
fn program_handler_and_accounts_are_wired() {
    // program.rs is not compiled by this crate's test suite, so
    // a source-text pin is the guard that the handler and its
    // accounts stay wired to the pure logic.
    let program = std::fs::read_to_string("../programs/escrow-vault/src/program.rs")
        .expect("read program.rs");
    assert!(
        program.contains("pub fn mutual_cancel(ctx: Context<MutualCancel>) -> Result<(u64, u64)>"),
        "handler returns the two refund legs"
    );
    assert!(
        program.contains("escrow_state::MutualCancelAgreement::both("),
        "handler carries both signer keys as the agreement"
    );
    let accounts_start = program
        .find("pub struct MutualCancel<'info>")
        .expect("MutualCancel accounts struct");
    let accounts = &program[accounts_start..accounts_start + 900];
    assert!(accounts.contains("pub initializer: Signer<'info>"));
    assert!(accounts.contains("pub taker: Signer<'info>"));
    assert!(accounts.contains("pub vault_token_account: AccountInfo<'info>"));
    assert!(
        !accounts.contains("refund_to"),
        "no caller-named refund destination account"
    );
}
