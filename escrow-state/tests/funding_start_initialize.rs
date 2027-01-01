//! AV-662: funding-start window initial installation on
//! chain — `initialize_funding_start(start_at)` exposes the
//! AV-228 pure-logic builder `Escrow::with_funding_start` as
//! an Anchor instruction (vault mut + initializer Signer,
//! following `initialize_rent_payer`). Until AV-662 the
//! window could not be fixed on chain at creation time: the
//! initializer had to wait for the taker to co-sign the
//! dual-signed `amend_funding_start` amendment, so the sale's
//! open was unsettled until both parties agreed.
//!
//! The builder semantics pinned here are unchanged:
//! installation is `Uninitialized`-only (re-installing while
//! still uninitialized is last-wins), any `u64` is accepted
//! and `0` stores `0` = no window, installing after funding
//! is `InvalidStateTransition` (revising the window before
//! funding is `amend_funding_start`'s dual-signed job), and
//! a paused escrow fails fast (`Paused`). Configuration
//! emits no indexer event.

use escrow_state::{Escrow, EscrowError, EscrowState, IndexedEscrow};

const WINDOW_OPEN: u64 = 5_000;
const WINDOW_LATER: u64 = 6_000;

fn initializer() -> [u8; 32] {
    [7u8; 32]
}

fn taker() -> [u8; 32] {
    [9u8; 32]
}

fn vault() -> [u8; 32] {
    [3u8; 32]
}

fn unwindowed() -> Escrow {
    Escrow::initialize(initializer(), taker(), 1_000, 10_000).unwrap()
}

#[test]
fn install_pre_funding_fixes_window_and_reads_back() {
    // AV-662: the successful install — fixed while
    // Uninitialized, the window reads back exactly and
    // survives funding once the window opens.
    let mut e = unwindowed().with_funding_start(WINDOW_OPEN).unwrap();
    assert_eq!(e.state(), EscrowState::Uninitialized);
    assert_eq!(e.funding_start(), WINDOW_OPEN);
    e.fund(initializer(), WINDOW_OPEN).unwrap();
    assert_eq!(e.state(), EscrowState::Funded);
    assert_eq!(e.funding_start(), WINDOW_OPEN);
}

#[test]
fn reinstall_while_uninitialized_is_last_wins() {
    // AV-662: still Uninitialized, a second install replaces
    // the first — the open is only fixed once funding starts.
    let e = unwindowed()
        .with_funding_start(WINDOW_OPEN)
        .unwrap()
        .with_funding_start(WINDOW_LATER)
        .unwrap();
    assert_eq!(e.funding_start(), WINDOW_LATER);
}

#[test]
fn install_zero_clears_the_window() {
    // AV-662: 0 is the no-window sentinel — installing it
    // clears a previously fixed window and funding is ungated.
    let mut e = unwindowed()
        .with_funding_start(WINDOW_OPEN)
        .unwrap()
        .with_funding_start(0)
        .unwrap();
    assert_eq!(e.funding_start(), 0, "zero clears the window");
    e.fund(initializer(), 100).unwrap();
    assert_eq!(e.state(), EscrowState::Funded);
}

#[test]
fn install_after_funding_is_rejected() {
    // AV-662: no post-funding installation here — a live
    // escrow's funding calendar is never rewritten by the
    // initializer alone, and the window stays unset after the
    // refused install.
    let mut e = unwindowed();
    e.fund(initializer(), 100).unwrap();
    assert_eq!(
        e.with_funding_start(WINDOW_OPEN).err(),
        Some(EscrowError::InvalidStateTransition)
    );
    assert_eq!(e.funding_start(), 0);
}

#[test]
fn paused_install_fails_fast() {
    // AV-662: a paused escrow fails fast (Paused, code 124) —
    // the pause guard runs before the state gate, and the
    // refused install fixes no window.
    let mut e = unwindowed().with_pause_authority(initializer()).unwrap();
    e.pause(initializer(), None).unwrap();
    assert!(e.is_paused());
    assert_eq!(
        e.with_funding_start(WINDOW_OPEN).err(),
        Some(EscrowError::Paused)
    );
    assert_eq!(EscrowError::Paused.code(), 124);
    assert_eq!(e.funding_start(), 0);
}

#[test]
fn amend_after_install_moves_the_window() {
    // AV-662: once the window is fixed pre-funding, the
    // dual-signed pre-funding revision (AV-321) moves it.
    let mut e = unwindowed().with_funding_start(WINDOW_OPEN).unwrap();
    e.amend_funding_start(initializer(), taker(), WINDOW_LATER)
        .unwrap();
    assert_eq!(e.funding_start(), WINDOW_LATER);
}

#[test]
fn uninstalled_default_is_no_window() {
    // AV-662: no install, no change — the default keeps
    // funding ungated exactly like a pre-AV-228 escrow.
    let mut e = unwindowed();
    assert_eq!(e.funding_start(), 0);
    e.fund(initializer(), 100).unwrap();
    assert_eq!(e.state(), EscrowState::Funded);
    assert_eq!(e.funding_start(), 0);
}

#[test]
fn fund_before_open_is_refused_and_at_open_succeeds() {
    // AV-662: the installed window governs the next fund —
    // early funding is FundingNotStarted (code 356) and
    // nothing moves; funding exactly at the open is on time.
    let mut e = unwindowed().with_funding_start(WINDOW_OPEN).unwrap();
    assert_eq!(
        e.fund(initializer(), WINDOW_OPEN - 1),
        Err(EscrowError::FundingNotStarted)
    );
    assert_eq!(EscrowError::FundingNotStarted.code(), 356);
    assert_eq!(e.state(), EscrowState::Uninitialized);
    assert_eq!(e.funded_total(), 0);
    e.fund(initializer(), WINDOW_OPEN).unwrap();
    assert_eq!(e.state(), EscrowState::Funded);
}

#[test]
fn configuration_emits_no_event() {
    // AV-662: the IndexedEscrow wrapper — pin the
    // configuration shape: installing the window emits
    // nothing.
    let indexed = IndexedEscrow::wrap(vault(), unwindowed());
    assert_eq!(indexed.event_count(), 0);
    let indexed = indexed.with_funding_start(WINDOW_OPEN).unwrap();
    assert_eq!(indexed.event_count(), 0, "configuration emits no event");
    assert_eq!(indexed.inner().funding_start(), WINDOW_OPEN);
}

#[test]
fn checked_in_idl_carries_instruction_with_pinned_discriminator() {
    // AV-662: the checked-in IDL carries the instruction with
    // discriminator
    // sha256("global:initialize_funding_start")[..8] =
    // [193, 72, 68, 84, 43, 140, 137, 9] and the single
    // start_at u64 arg.
    let idl = std::fs::read_to_string("../programs/escrow-vault/idl/escrow_vault.json")
        .expect("read checked-in IDL");
    assert!(
        idl.contains("\"name\": \"initialize_funding_start\""),
        "checked-in IDL carries initialize_funding_start"
    );
    assert!(
        idl.contains("[193, 72, 68, 84, 43, 140, 137, 9]"),
        "checked-in IDL pins the AV-662 discriminator"
    );
    assert!(
        idl.contains("{\"name\": \"start_at\", \"type\": \"u64\"}"),
        "checked-in IDL carries the start_at arg"
    );
}
