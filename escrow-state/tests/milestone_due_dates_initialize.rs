//! AV-633: milestone due-date table initial installation on
//! chain — `initialize_milestone_due_dates(due_at)` exposes the
//! AV-206 pure-logic builder `Escrow::with_milestone_due_dates`
//! as an Anchor instruction (vault mut + initializer Signer,
//! following `initialize_keeper_bounty`). `initialize_milestones`
//! already installs the tranche plan on chain, but until AV-633
//! no instruction could attach the deadline table, so
//! `amend_milestone_due_dates` and
//! `amend_milestone_late_penalty_bps` stayed fail-closed
//! (`InvalidMilestones`, code 110 — amendment never creates a
//! table mid-flight) for every on-chain escrow. Call order:
//! `initialize_milestones` -> `initialize_milestone_due_dates`
//! -> `fund`.
//!
//! The builder semantics pinned here are unchanged: installation
//! is `Uninitialized`-only (installing after funding is
//! `InvalidStateTransition` — no post-funding opt-in), a plan
//! must already be attached, the table length must equal the
//! tranche count, and the table must be strictly increasing with
//! no zero deadline (`InvalidMilestones`, code 110, leaving the
//! table unwritten). Installing writes the deadline table only —
//! tranche amounts and the late-penalty rate are untouched.
//! Configuration emits no indexer event.

use escrow_state::{Escrow, EscrowError, EscrowState, IndexedEscrow, MilestonePlan};

const EXPIRES_AT: u64 = 1_800_000_000;
const DUE_0: u64 = 1_750_000_000;
const DUE_1: u64 = 1_760_000_000;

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
fn install_after_plan_sets_table_and_reads_back() {
    // AV-633: the successful install — table set while
    // Uninitialized after the plan, read back per tranche, and
    // the table survives funding.
    let mut e = with_plan()
        .with_milestone_due_dates(&[DUE_0, DUE_1])
        .unwrap();
    assert_eq!(e.state(), EscrowState::Uninitialized);
    assert_eq!(e.milestone_due_at(0), Some(DUE_0));
    assert_eq!(e.milestone_due_at(1), Some(DUE_1));
    e.fund(initializer(), EXPIRES_AT - 3_600).unwrap();
    assert_eq!(e.state(), EscrowState::Funded);
    assert_eq!(e.milestone_due_at(0), Some(DUE_0));
    assert_eq!(e.milestone_due_at(1), Some(DUE_1));
}

#[test]
fn install_without_plan_is_rejected() {
    // AV-633: the plan comes first — installing a table on an
    // escrow with no milestone plan is InvalidMilestones.
    let e = Escrow::initialize(initializer(), taker(), 1_000_000, EXPIRES_AT).unwrap();
    assert_eq!(
        e.with_milestone_due_dates(&[DUE_0, DUE_1]).unwrap_err(),
        EscrowError::InvalidMilestones
    );
}

#[test]
fn install_with_wrong_length_is_rejected_unwritten() {
    // AV-633: the table length must equal the tranche count —
    // short and long tables are both refused, table unwritten.
    let short = with_plan();
    assert_eq!(
        short.with_milestone_due_dates(&[DUE_0]).unwrap_err(),
        EscrowError::InvalidMilestones
    );
    let long = with_plan();
    assert_eq!(
        long.with_milestone_due_dates(&[DUE_0, DUE_1, DUE_1 + 1])
            .unwrap_err(),
        EscrowError::InvalidMilestones
    );
    let e = with_plan();
    assert_eq!(e.milestone_due_at(0), None);
    assert_eq!(e.milestone_due_at(1), None);
}

#[test]
fn install_non_increasing_or_zero_is_rejected_unwritten() {
    // AV-633: a non-increasing table and a zero deadline (the
    // never-attached sentinel) are both InvalidMilestones, and a
    // rejected install leaves the table unwritten.
    let flat = with_plan();
    assert_eq!(
        flat.with_milestone_due_dates(&[DUE_0, DUE_0]).unwrap_err(),
        EscrowError::InvalidMilestones
    );
    let backwards = with_plan();
    assert_eq!(
        backwards
            .with_milestone_due_dates(&[DUE_1, DUE_0])
            .unwrap_err(),
        EscrowError::InvalidMilestones
    );
    let zero = with_plan();
    assert_eq!(
        zero.with_milestone_due_dates(&[0, DUE_1]).unwrap_err(),
        EscrowError::InvalidMilestones
    );
    let e = with_plan();
    assert_eq!(e.milestone_due_at(0), None);
    assert_eq!(e.milestone_due_at(1), None);
}

#[test]
fn reinstall_while_uninitialized_overwrites() {
    // AV-633: the builder has no one-shot gate — while still
    // Uninitialized a second install overwrites the table.
    let e = with_plan()
        .with_milestone_due_dates(&[DUE_0, DUE_1])
        .unwrap()
        .with_milestone_due_dates(&[DUE_0 + 100, DUE_1 + 100])
        .unwrap();
    assert_eq!(e.milestone_due_at(0), Some(DUE_0 + 100));
    assert_eq!(e.milestone_due_at(1), Some(DUE_1 + 100));
}

#[test]
fn install_after_funding_is_rejected() {
    // AV-633: no post-funding installation — a settlement
    // calendar the taker never funded under is never added
    // mid-deal, even when the plan is already attached.
    let mut e = with_plan();
    e.fund(initializer(), EXPIRES_AT - 3_600).unwrap();
    assert_eq!(
        e.with_milestone_due_dates(&[DUE_0, DUE_1]).unwrap_err(),
        EscrowError::InvalidStateTransition
    );
    assert_eq!(e.milestone_due_at(0), None);
}

#[test]
fn amend_after_install_moves_the_table() {
    // AV-633: the revival proof for the amend path — an escrow
    // that installed its table pre-fund can move it under
    // dual-signature governance after funding.
    let mut e = with_plan()
        .with_milestone_due_dates(&[DUE_0, DUE_1])
        .unwrap();
    e.fund(initializer(), EXPIRES_AT - 3_600).unwrap();
    e.amend_milestone_due_dates(
        initializer(),
        taker(),
        &[DUE_0 + 1_000, DUE_1 + 1_000],
        DUE_0 - 1_000,
    )
    .unwrap();
    assert_eq!(e.milestone_due_at(0), Some(DUE_0 + 1_000));
    assert_eq!(e.milestone_due_at(1), Some(DUE_1 + 1_000));
}

#[test]
fn amend_without_install_stays_fail_closed() {
    // AV-633: without the initial installation the amend path is
    // still refused — amendment never creates a table mid-flight.
    let mut e = with_plan();
    e.fund(initializer(), EXPIRES_AT - 3_600).unwrap();
    assert_eq!(
        e.amend_milestone_due_dates(initializer(), taker(), &[DUE_0, DUE_1], DUE_0 - 1_000),
        Err(EscrowError::InvalidMilestones)
    );
    assert_eq!(e.milestone_due_at(0), None);
}

#[test]
fn install_does_not_touch_amounts_or_penalty_rate() {
    // AV-633: installing writes the deadline table only — the
    // tranche amounts and the late-penalty rate are untouched.
    let e = with_plan()
        .with_late_penalty_bps(250)
        .unwrap()
        .with_milestone_due_dates(&[DUE_0, DUE_1])
        .unwrap();
    let plan = e.milestone_plan().expect("plan attached");
    assert_eq!(plan.amount_at(0), Some(400_000));
    assert_eq!(plan.amount_at(1), Some(600_000));
    assert_eq!(e.milestone_late_penalty_bps(), 250);
    assert_eq!(e.amount(), 1_000_000);
}

#[test]
fn configuration_emits_no_event() {
    // AV-633: the IndexedEscrow wrapper already exists — pin the
    // no-event configuration contract the handler relies on.
    let indexed = IndexedEscrow::wrap(vault(), with_plan());
    assert_eq!(indexed.event_count(), 0);
    let indexed = indexed.with_milestone_due_dates(&[DUE_0, DUE_1]).unwrap();
    assert_eq!(indexed.event_count(), 0, "configuration emits no event");
    assert_eq!(indexed.inner().milestone_due_at(0), Some(DUE_0));
    assert_eq!(indexed.inner().milestone_due_at(1), Some(DUE_1));
}

#[test]
fn checked_in_idl_carries_instruction_with_pinned_discriminator() {
    // AV-633: the checked-in IDL JSON carries the instruction
    // with the pinned discriminator and the Vec<u64> arg.
    // discriminator sha256("global:initialize_milestone_due_dates")[..8]
    let idl = std::fs::read_to_string("../programs/escrow-vault/idl/escrow_vault.json")
        .expect("read checked-in IDL");
    assert!(
        idl.contains("\"name\": \"initialize_milestone_due_dates\""),
        "checked-in IDL carries initialize_milestone_due_dates"
    );
    assert!(
        idl.contains("[157, 47, 125, 214, 125, 85, 219, 239]"),
        "checked-in IDL pins the AV-633 discriminator"
    );
    assert!(
        idl.contains("{\"name\": \"due_at\", \"type\": {\"vec\": \"u64\"}}"),
        "checked-in IDL carries the due_at arg"
    );
}
