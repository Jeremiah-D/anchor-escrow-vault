//! AV-634: milestone tranche claim-deadline initial installation
//! on chain — `initialize_milestone_claim_deadline(tranche,
//! deadline_secs)` exposes the AV-225 pure-logic builder
//! `Escrow::with_milestone_claim_deadline` as an Anchor
//! instruction (vault mut + initializer Signer, following
//! `initialize_milestone_due_dates`). `initialize_milestones`
//! already installs the tranche plan on chain and AV-633 attaches
//! its due-date table, but until AV-634 no instruction could
//! attach a claim deadline, so the windows could only be added
//! after funding under dual-signature governance
//! (`amend_milestone_claim_deadline` is `Funded`-only and its doc
//! says the builder owns the initial set) — the taker funded with
//! no claim window fixed, against the builder's "claim windows
//! are fixed before any funds move" semantics. Call order:
//! `initialize_milestones` -> `initialize_milestone_claim_deadline`
//! (once per tranche) -> `fund`.
//!
//! The builder semantics pinned here are unchanged: installation
//! is `Uninitialized`-only (installing after funding is
//! `InvalidStateTransition` — no post-funding opt-in), a plan
//! must already be attached, the tranche must be in range, and a
//! zero deadline is refused (`InvalidMilestones`, code 110 —
//! zero is the "never attached" sentinel, unlike the amendment
//! where 0 clears the window), leaving the slot unwritten.
//! Installing writes only that tranche's slot — the plan
//! amounts, the due dates, and the other tranches' deadlines are
//! untouched. Configuration emits no indexer event.

use escrow_state::{Escrow, EscrowError, EscrowState, IndexedEscrow, MilestonePlan};

const EXPIRES_AT: u64 = 1_800_000_000;
const DEADLINE_0: u64 = 1_750_000_000;
const DEADLINE_1: u64 = 1_760_000_000;

fn initializer() -> [u8; 32] {
    [7u8; 32]
}

fn taker() -> [u8; 32] {
    [9u8; 32]
}

fn vault() -> [u8; 32] {
    [3u8; 32]
}

fn with_plan() -> Escrow {
    let plan = MilestonePlan::new(&[400_000, 600_000]).unwrap();
    Escrow::initialize(initializer(), taker(), 1_000_000, EXPIRES_AT)
        .unwrap()
        .with_milestones(plan)
        .unwrap()
}

#[test]
fn install_after_plan_sets_deadline_and_reads_back() {
    // AV-634: the successful install — one tranche's window fixed
    // while Uninitialized after the plan, read back, and the
    // window survives funding.
    let mut e = with_plan()
        .with_milestone_claim_deadline(0, DEADLINE_0)
        .unwrap();
    assert_eq!(e.state(), EscrowState::Uninitialized);
    assert_eq!(e.milestone_claim_deadline_at(0), Some(DEADLINE_0));
    e.fund(initializer(), EXPIRES_AT - 3_600).unwrap();
    assert_eq!(e.state(), EscrowState::Funded);
    assert_eq!(e.milestone_claim_deadline_at(0), Some(DEADLINE_0));
}

#[test]
fn tranches_install_independently() {
    // AV-634: per-tranche opt-in — installing one tranche's
    // window leaves the other unset, and a later call fixes the
    // second tranche without moving the first.
    let e = with_plan()
        .with_milestone_claim_deadline(1, DEADLINE_1)
        .unwrap();
    assert_eq!(e.milestone_claim_deadline_at(0), None);
    assert_eq!(e.milestone_claim_deadline_at(1), Some(DEADLINE_1));
    let e = e.with_milestone_claim_deadline(0, DEADLINE_0).unwrap();
    assert_eq!(e.milestone_claim_deadline_at(0), Some(DEADLINE_0));
    assert_eq!(e.milestone_claim_deadline_at(1), Some(DEADLINE_1));
}

#[test]
fn reinstall_same_tranche_last_wins() {
    // AV-634: the builder has no one-shot gate — while still
    // Uninitialized a second install on the same tranche
    // overwrites its window.
    let e = with_plan()
        .with_milestone_claim_deadline(0, DEADLINE_0)
        .unwrap()
        .with_milestone_claim_deadline(0, DEADLINE_0 + 100)
        .unwrap();
    assert_eq!(e.milestone_claim_deadline_at(0), Some(DEADLINE_0 + 100));
    assert_eq!(e.milestone_claim_deadline_at(1), None);
}

#[test]
fn install_without_plan_is_rejected() {
    // AV-634: the plan comes first — installing a claim deadline
    // on an escrow with no milestone plan is InvalidMilestones.
    let e = Escrow::initialize(initializer(), taker(), 1_000_000, EXPIRES_AT).unwrap();
    assert_eq!(
        e.with_milestone_claim_deadline(0, DEADLINE_0).unwrap_err(),
        EscrowError::InvalidMilestones
    );
}

#[test]
fn install_out_of_range_tranche_is_rejected_unwritten() {
    // AV-634: a tranche at or past the plan's count has no slot
    // to write — InvalidMilestones, table unwritten.
    let e = with_plan();
    assert_eq!(
        e.with_milestone_claim_deadline(2, DEADLINE_0).unwrap_err(),
        EscrowError::InvalidMilestones
    );
    let e = with_plan();
    assert_eq!(e.milestone_claim_deadline_at(0), None);
    assert_eq!(e.milestone_claim_deadline_at(1), None);
}

#[test]
fn install_zero_deadline_is_rejected_unwritten() {
    // AV-634: zero is the "never attached" sentinel — the
    // builder refuses it (unlike the post-funding amendment,
    // where 0 clears the window), leaving the slot unwritten.
    let e = with_plan();
    assert_eq!(
        e.with_milestone_claim_deadline(0, 0).unwrap_err(),
        EscrowError::InvalidMilestones
    );
    let e = with_plan();
    assert_eq!(e.milestone_claim_deadline_at(0), None);
}

#[test]
fn install_after_funding_is_rejected() {
    // AV-634: no post-funding installation — a claim window the
    // taker never funded under is never added mid-deal, even
    // when the plan is already attached.
    let mut e = with_plan();
    e.fund(initializer(), EXPIRES_AT - 3_600).unwrap();
    assert_eq!(
        e.with_milestone_claim_deadline(0, DEADLINE_0).unwrap_err(),
        EscrowError::InvalidStateTransition
    );
    assert_eq!(e.milestone_claim_deadline_at(0), None);
}

#[test]
fn amend_after_install_moves_and_clears_the_window() {
    // AV-634: the revival proof for the amend path — a window
    // installed pre-fund can be moved, then cleared, under
    // dual-signature governance after funding (the amendment's
    // zero-clears semantics are unchanged).
    let mut e = with_plan()
        .with_milestone_claim_deadline(0, DEADLINE_0)
        .unwrap();
    e.fund(initializer(), EXPIRES_AT - 3_600).unwrap();
    e.amend_milestone_claim_deadline(initializer(), taker(), 0, DEADLINE_0 + 1_000)
        .unwrap();
    assert_eq!(
        e.milestone_claim_deadline_at(0),
        Some(DEADLINE_0 + 1_000)
    );
    e.amend_milestone_claim_deadline(initializer(), taker(), 0, 0)
        .unwrap();
    assert_eq!(e.milestone_claim_deadline_at(0), None);
}

#[test]
fn expired_claim_is_rejected_and_amount_returns() {
    // AV-634: the on-chain reachability proof — a window fixed
    // before funding binds the claim gate: a vested tranche
    // claimed strictly after its deadline is
    // MilestoneClaimExpired and its amount returns to the
    // refundable remainder, while claiming exactly at the
    // deadline is on time.
    let mut e = with_plan()
        .with_milestone_claim_deadline(0, DEADLINE_0)
        .unwrap();
    e.fund(initializer(), EXPIRES_AT - 3_600).unwrap();
    e.confirm_milestone(initializer(), 0).unwrap();
    e.confirm_milestone(taker(), 0).unwrap();
    assert_eq!(
        e.release_milestone(initializer(), DEADLINE_0 + 1, 0, None, taker()),
        Err(EscrowError::MilestoneClaimExpired)
    );
    assert_eq!(e.skipped_amount(), 400_000, "the tranche amount returns");
    assert_eq!(e.released_amount(), 0);

    let mut on_time = with_plan()
        .with_milestone_claim_deadline(0, DEADLINE_0)
        .unwrap();
    on_time.fund(initializer(), EXPIRES_AT - 3_600).unwrap();
    on_time.confirm_milestone(initializer(), 0).unwrap();
    on_time.confirm_milestone(taker(), 0).unwrap();
    let (payout, _fee) = on_time
        .release_milestone(initializer(), DEADLINE_0, 0, None, taker())
        .unwrap();
    assert_eq!(payout, 400_000, "claiming at the deadline is on time");
}

#[test]
fn configuration_emits_no_event() {
    // AV-634: the IndexedEscrow wrapper already exists — pin the
    // no-event configuration contract the handler relies on.
    let indexed = IndexedEscrow::wrap(vault(), with_plan());
    assert_eq!(indexed.event_count(), 0);
    let indexed = indexed
        .with_milestone_claim_deadline(0, DEADLINE_0)
        .unwrap();
    assert_eq!(indexed.event_count(), 0, "configuration emits no event");
    assert_eq!(
        indexed.inner().milestone_claim_deadline_at(0),
        Some(DEADLINE_0)
    );
}

#[test]
fn checked_in_idl_carries_instruction_with_pinned_discriminator() {
    // AV-634: the checked-in IDL JSON carries the instruction
    // with the pinned discriminator and the tranche/deadline
    // args.
    // discriminator sha256("global:initialize_milestone_claim_deadline")[..8]
    let idl = std::fs::read_to_string("../programs/escrow-vault/idl/escrow_vault.json")
        .expect("read checked-in IDL");
    assert!(
        idl.contains("\"name\": \"initialize_milestone_claim_deadline\""),
        "checked-in IDL carries initialize_milestone_claim_deadline"
    );
    assert!(
        idl.contains("[40, 132, 10, 238, 3, 117, 45, 106]"),
        "checked-in IDL pins the AV-634 discriminator"
    );
    assert!(
        idl.contains("{\"name\": \"tranche\", \"type\": \"u8\"}"),
        "checked-in IDL carries the tranche arg"
    );
    assert!(
        idl.contains("{\"name\": \"deadline_secs\", \"type\": \"u64\"}"),
        "checked-in IDL carries the deadline_secs arg"
    );
}
