//! AV-635: milestone late-penalty rate initial installation on
//! chain — `initialize_milestone_late_penalty_bps(bps)` exposes the
//! AV-206 pure-logic builder `Escrow::with_late_penalty_bps` as an
//! Anchor instruction (vault mut + initializer Signer, following
//! `initialize_milestone_due_dates`). `initialize_milestones`
//! already installs the tranche plan on chain and AV-633 attaches
//! its due-date table, but until AV-635 no instruction could
//! attach the lateness price priced against that table, so the
//! rate could only be revised after funding under dual-signature
//! governance (`amend_milestone_late_penalty_bps` is `Funded`-only,
//! fail-closed on a table-less escrow, and its doc says the
//! builder owns the initial set) — the taker funded with the
//! default rate 0 fixed. Call order: `initialize_milestones` ->
//! `initialize_milestone_due_dates` ->
//! `initialize_milestone_late_penalty_bps` -> `fund`.
//!
//! The builder semantics pinned here are unchanged: installation
//! is `Uninitialized`-only (installing after funding is
//! `InvalidStateTransition` — no post-funding opt-in), a rate
//! above 10_000 bps is refused (`InvalidPenalty`, code 117),
//! leaving the rate unwritten, and `0` is legal (no milestone
//! late penalty). The rate and the due-date table are independent
//! builders — neither implies the other, and the rate builder
//! itself requires no plan or table: a rate without deadlines
//! prices nothing, deadlines without a rate price nothing.
//! Installing writes only the rate — the due-date table and
//! `penalty_paid` are untouched. Configuration emits no indexer
//! event.

use escrow_state::{Escrow, EscrowError, EscrowState, IndexedEscrow, MilestonePlan};

const EXPIRES_AT: u64 = 1_800_000_000;
const FUND_AT: u64 = 1_700_000_000;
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

fn with_plan_and_table() -> Escrow {
    with_plan()
        .with_milestone_due_dates(&[DUE_0, DUE_1])
        .unwrap()
}

#[test]
fn install_after_plan_and_table_sets_rate_and_reads_back() {
    // AV-635: the successful install — the lateness price fixed
    // while Uninitialized after the plan and its due-date table,
    // read back, and the rate survives funding.
    let mut e = with_plan_and_table().with_late_penalty_bps(1_000).unwrap();
    assert_eq!(e.state(), EscrowState::Uninitialized);
    assert_eq!(e.milestone_late_penalty_bps(), 1_000);
    e.fund(initializer(), FUND_AT).unwrap();
    assert_eq!(e.state(), EscrowState::Funded);
    assert_eq!(e.milestone_late_penalty_bps(), 1_000);
}

#[test]
fn install_zero_bps_is_legal() {
    // AV-635: 0 is a legal rate (no milestone late penalty) — it
    // overwrites a previously installed rate while still
    // Uninitialized, last-wins like the other builders.
    let e = with_plan_and_table()
        .with_late_penalty_bps(1_000)
        .unwrap()
        .with_late_penalty_bps(0)
        .unwrap();
    assert_eq!(e.milestone_late_penalty_bps(), 0);
    let e = with_plan_and_table().with_late_penalty_bps(10_000).unwrap();
    assert_eq!(e.milestone_late_penalty_bps(), 10_000, "100% is the cap");
}

#[test]
fn install_over_limit_is_rejected_unwritten() {
    // AV-635: a rate above 100% is not a rate — InvalidPenalty
    // (code 117), and the rate region stays at its default.
    assert_eq!(
        with_plan_and_table().with_late_penalty_bps(10_001),
        Err(EscrowError::InvalidPenalty)
    );
    let e = with_plan_and_table();
    assert_eq!(e.milestone_late_penalty_bps(), 0, "rate unwritten");
}

#[test]
fn install_after_funding_is_rejected() {
    // AV-635: no post-funding installation — a forfeiture term the
    // taker never funded under is never added mid-deal, even when
    // the plan and table are already attached.
    let mut e = with_plan_and_table();
    e.fund(initializer(), FUND_AT).unwrap();
    assert_eq!(
        e.with_late_penalty_bps(1_000),
        Err(EscrowError::InvalidStateTransition)
    );
    let mut e = with_plan_and_table();
    e.fund(initializer(), FUND_AT).unwrap();
    assert_eq!(e.milestone_late_penalty_bps(), 0, "rate unwritten");
}

#[test]
fn install_needs_no_plan_or_table() {
    // AV-635: the rate builder is independent — it installs on a
    // bare escrow with no plan and no due-date table (neither
    // builder implies the other), and the rate is still there
    // when the plan and table attach afterwards.
    let e = Escrow::initialize(initializer(), taker(), 1_000_000, EXPIRES_AT)
        .unwrap()
        .with_late_penalty_bps(500)
        .unwrap();
    assert_eq!(e.milestone_late_penalty_bps(), 500);
    let plan = MilestonePlan::new(&[400_000, 600_000]).unwrap();
    let e = e
        .with_milestones(plan)
        .unwrap()
        .with_milestone_due_dates(&[DUE_0, DUE_1])
        .unwrap();
    assert_eq!(e.milestone_late_penalty_bps(), 500);
}

#[test]
fn amend_after_install_reprices_the_rate() {
    // AV-635: the revival proof for the amend path — a rate
    // installed pre-fund (with its table) can be repriced under
    // dual-signature governance after funding, and re-affirming
    // the current rate stays a no-op success.
    let mut e = with_plan_and_table().with_late_penalty_bps(1_000).unwrap();
    e.fund(initializer(), FUND_AT).unwrap();
    e.amend_milestone_late_penalty_bps(initializer(), taker(), 2_000)
        .unwrap();
    assert_eq!(e.milestone_late_penalty_bps(), 2_000);
    e.amend_milestone_late_penalty_bps(initializer(), taker(), 2_000)
        .unwrap();
    assert_eq!(e.milestone_late_penalty_bps(), 2_000, "same rate is a no-op");
}

#[test]
fn amend_stays_fail_closed_without_a_table() {
    // AV-635: installing the rate alone does not qualify the
    // escrow for amendment — with a plan and a rate but no
    // due-date table, the post-funding revision is still refused
    // fail-closed (InvalidMilestones), semantics unchanged.
    let mut e = with_plan().with_late_penalty_bps(1_000).unwrap();
    e.fund(initializer(), FUND_AT).unwrap();
    assert_eq!(
        e.amend_milestone_late_penalty_bps(initializer(), taker(), 2_000),
        Err(EscrowError::InvalidMilestones)
    );
    assert_eq!(e.milestone_late_penalty_bps(), 1_000, "rate untouched");
}

#[test]
fn rate_without_due_table_prices_nothing() {
    // AV-635: independence pinned — a rate installed with no
    // due-date table has no deadline to miss, so even a
    // far-future release pays the tranche in full.
    let mut e = with_plan().with_late_penalty_bps(1_000).unwrap();
    assert_eq!(e.milestone_due_at(0), None);
    e.fund(initializer(), FUND_AT).unwrap();
    e.confirm_milestone(initializer(), 0).unwrap();
    e.confirm_milestone(taker(), 0).unwrap();
    let (payout, fee) = e
        .release_milestone(initializer(), EXPIRES_AT - 1, 0, None, taker())
        .unwrap();
    assert_eq!((payout, fee), (400_000, 0), "no table, no penalty");
    assert_eq!(e.penalty_paid(), 0);
}

#[test]
fn table_and_rate_deduct_penalty_on_overdue_release() {
    // AV-635: the on-chain reachability proof — table and rate
    // both fixed before funding bind the release path: a tranche
    // released one second past its due date forfeits 10% of its
    // gross amount to the penalty sink, while releasing exactly
    // at the due date is on time.
    let mut e = with_plan_and_table().with_late_penalty_bps(1_000).unwrap();
    e.fund(initializer(), FUND_AT).unwrap();
    e.confirm_milestone(initializer(), 0).unwrap();
    e.confirm_milestone(taker(), 0).unwrap();
    let (payout, fee) = e
        .release_milestone(initializer(), DUE_0 + 1, 0, None, taker())
        .unwrap();
    assert_eq!((payout, fee), (360_000, 0), "400_000 gross less 10%");
    assert_eq!(e.released_amount(), 360_000);
    assert_eq!(e.penalty_paid(), 40_000);

    let mut on_time = with_plan_and_table().with_late_penalty_bps(1_000).unwrap();
    on_time.fund(initializer(), FUND_AT).unwrap();
    on_time.confirm_milestone(initializer(), 0).unwrap();
    on_time.confirm_milestone(taker(), 0).unwrap();
    let (payout, _fee) = on_time
        .release_milestone(initializer(), DUE_0, 0, None, taker())
        .unwrap();
    assert_eq!(payout, 400_000, "releasing at the due date is on time");
    assert_eq!(on_time.penalty_paid(), 0);
}

#[test]
fn install_leaves_due_table_and_penalty_paid_untouched() {
    // AV-635: installing writes only the rate region — the
    // due-date table keeps its deadlines and no penalty is banked
    // by configuration.
    let e = with_plan_and_table().with_late_penalty_bps(1_000).unwrap();
    assert_eq!(e.milestone_due_at(0), Some(DUE_0));
    assert_eq!(e.milestone_due_at(1), Some(DUE_1));
    assert_eq!(e.penalty_paid(), 0);
    assert_eq!(e.released_amount(), 0);
}

#[test]
fn configuration_emits_no_event() {
    // AV-635: the new IndexedEscrow wrapper pins the no-event
    // configuration contract the handler relies on.
    let indexed = IndexedEscrow::wrap(vault(), with_plan_and_table());
    assert_eq!(indexed.event_count(), 0);
    let indexed = indexed.with_late_penalty_bps(1_000).unwrap();
    assert_eq!(indexed.event_count(), 0, "configuration emits no event");
    assert_eq!(indexed.inner().milestone_late_penalty_bps(), 1_000);
}

#[test]
fn checked_in_idl_carries_instruction_with_pinned_discriminator() {
    // AV-635: the checked-in IDL JSON carries the instruction
    // with the pinned discriminator and the bps arg.
    // discriminator sha256("global:initialize_milestone_late_penalty_bps")[..8]
    let idl = std::fs::read_to_string("../programs/escrow-vault/idl/escrow_vault.json")
        .expect("read checked-in IDL");
    assert!(
        idl.contains("\"name\": \"initialize_milestone_late_penalty_bps\""),
        "checked-in IDL carries initialize_milestone_late_penalty_bps"
    );
    assert!(
        idl.contains("[202, 170, 149, 0, 46, 217, 31, 109]"),
        "checked-in IDL pins the AV-635 discriminator"
    );
    assert!(
        idl.contains("{\"name\": \"bps\", \"type\": \"u16\"}"),
        "checked-in IDL carries the bps arg"
    );
}
