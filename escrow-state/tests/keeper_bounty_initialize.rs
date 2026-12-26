//! AV-632: keeper-bounty initial installation on chain —
//! `initialize_keeper_bounty(pool_lamports, per_crank_lamports)`
//! exposes the AV-124 pure-logic builder
//! `Escrow::with_keeper_bounty` as an Anchor instruction (vault mut
//! + initializer Signer, following `initialize_settlement_mint`).
//! `initialize` also accepts the bounty terms at creation (AV-124);
//! this is the standalone pre-fund opt-in for an escrow created
//! without them — until AV-632 such an escrow could never opt in,
//! so `amend_keeper_bounty_per_crank` and `top_up_keeper_bounty`
//! stayed fail-closed (`InvalidKeeperBounty`, code 357) for its
//! whole life.
//!
//! The builder semantics pinned here are unchanged: installation is
//! `Uninitialized`-only (installing after funding is
//! `InvalidStateTransition` — no post-funding opt-in), re-installing
//! while still `Uninitialized` overwrites both counters, installing
//! writes the counters only (no lamport transfer — the pool is
//! principal-external bookkeeping), and a `0` per-crank amount
//! installs the disabled shape on which amend and top-up stay
//! fail-closed. Configuration emits no indexer event.

use escrow_state::{Escrow, EscrowError, EscrowState, IndexedEscrow};

fn initializer() -> [u8; 32] {
    [7u8; 32]
}

fn taker() -> [u8; 32] {
    [9u8; 32]
}

fn vault() -> [u8; 32] {
    [3u8; 32]
}

fn unconfigured() -> Escrow {
    Escrow::initialize(initializer(), taker(), 1_000, 10_000).unwrap()
}

#[test]
fn install_pre_funding_sets_counters_and_reads_back() {
    // AV-632: the successful install — counters set while
    // Uninitialized, payable is min(per_crank, pool), and the terms
    // survive funding.
    let mut e = unconfigured().with_keeper_bounty(500, 40).unwrap();
    assert_eq!(e.state(), EscrowState::Uninitialized);
    assert_eq!(e.keeper_bounty_pool(), 500);
    assert_eq!(e.keeper_bounty_per_crank(), 40);
    assert!(e.keeper_bounty_enabled());
    assert_eq!(e.keeper_bounty_payable(), 40);
    e.fund(initializer(), 100).unwrap();
    assert_eq!(e.state(), EscrowState::Funded);
    assert_eq!(e.keeper_bounty_pool(), 500);
    assert_eq!(e.keeper_bounty_per_crank(), 40);
}

#[test]
fn payable_is_capped_at_the_pool() {
    // AV-632: a pool smaller than the per-crank amount pays the
    // whole remaining pool — the min() cap reads the installed
    // counters live.
    let e = unconfigured().with_keeper_bounty(25, 40).unwrap();
    assert_eq!(e.keeper_bounty_payable(), 25);
}

#[test]
fn reinstall_while_uninitialized_overwrites() {
    // AV-632: the builder has no one-shot gate — while still
    // Uninitialized a second install overwrites both counters.
    let e = unconfigured()
        .with_keeper_bounty(500, 40)
        .unwrap()
        .with_keeper_bounty(900, 60)
        .unwrap();
    assert_eq!(e.keeper_bounty_pool(), 900);
    assert_eq!(e.keeper_bounty_per_crank(), 60);
}

#[test]
fn install_after_funding_is_rejected() {
    // AV-632: no post-funding installation — a bounty the taker
    // never funded under is never added mid-deal.
    let mut e = unconfigured();
    e.fund(initializer(), 100).unwrap();
    assert_eq!(
        e.with_keeper_bounty(500, 40).unwrap_err(),
        EscrowError::InvalidStateTransition
    );
}

#[test]
fn zero_per_crank_install_stays_fail_closed() {
    // AV-632: installing the disabled shape (per_crank == 0) does
    // not revive amend/top-up — both stay InvalidKeeperBounty,
    // exactly as on a never-configured escrow.
    let mut e = unconfigured().with_keeper_bounty(500, 0).unwrap();
    assert!(!e.keeper_bounty_enabled());
    assert_eq!(e.keeper_bounty_payable(), 0);
    e.fund(initializer(), 100).unwrap();
    assert_eq!(
        e.amend_keeper_bounty_per_crank(initializer(), taker(), 40),
        Err(EscrowError::InvalidKeeperBounty)
    );
    assert_eq!(
        e.top_up_keeper_bounty(initializer(), 100),
        Err(EscrowError::InvalidKeeperBounty)
    );
}

#[test]
fn amend_after_install_revises_per_crank() {
    // AV-632: the revival proof for the amend path — an escrow
    // that opted in pre-fund can reprice under dual-signature
    // governance after funding.
    let mut e = unconfigured().with_keeper_bounty(500, 40).unwrap();
    e.fund(initializer(), 100).unwrap();
    e.amend_keeper_bounty_per_crank(initializer(), taker(), 55)
        .unwrap();
    assert_eq!(e.keeper_bounty_per_crank(), 55);
    assert_eq!(e.keeper_bounty_pool(), 500, "amend never tops the pool up");
}

#[test]
fn top_up_after_install_refills_pool() {
    // AV-632: the revival proof for the top-up path — anyone may
    // refill the pool of an escrow that opted in pre-fund.
    let mut e = unconfigured().with_keeper_bounty(500, 40).unwrap();
    e.fund(initializer(), 100).unwrap();
    e.top_up_keeper_bounty(taker(), 250).unwrap();
    assert_eq!(e.keeper_bounty_pool(), 750);
    assert_eq!(e.keeper_bounty_per_crank(), 40);
}

#[test]
fn install_does_not_touch_amount_conservation() {
    // AV-632: the pool is principal-external bookkeeping — the
    // install leaves the escrow amount untouched.
    let e = unconfigured().with_keeper_bounty(500, 40).unwrap();
    assert_eq!(e.amount(), 1_000);
}

#[test]
fn configuration_emits_no_event() {
    // AV-632: the IndexedEscrow wrapper already exists — pin the
    // no-event configuration contract the handler relies on.
    let indexed = IndexedEscrow::wrap(vault(), unconfigured());
    assert_eq!(indexed.event_count(), 0);
    let indexed = indexed.with_keeper_bounty(500, 40).unwrap();
    assert_eq!(indexed.event_count(), 0, "configuration emits no event");
    assert_eq!(indexed.inner().keeper_bounty_pool(), 500);
    assert_eq!(indexed.inner().keeper_bounty_per_crank(), 40);
}

#[test]
fn checked_in_idl_carries_instruction_with_pinned_discriminator() {
    // AV-632: the checked-in IDL JSON carries the instruction with
    // the pinned discriminator and both u64 args.
    let idl = std::fs::read_to_string("../programs/escrow-vault/idl/escrow_vault.json")
        .expect("read checked-in IDL");
    assert!(
        idl.contains("\"name\": \"initialize_keeper_bounty\""),
        "checked-in IDL carries initialize_keeper_bounty"
    );
    assert!(
        idl.contains("[217, 85, 199, 179, 24, 9, 159, 100]"),
        "checked-in IDL pins the AV-632 discriminator"
    );
    assert!(
        idl.contains("{\"name\": \"pool_lamports\", \"type\": \"u64\"}"),
        "checked-in IDL carries the pool_lamports arg"
    );
    assert!(
        idl.contains("{\"name\": \"per_crank_lamports\", \"type\": \"u64\"}"),
        "checked-in IDL carries the per_crank_lamports arg"
    );
}
