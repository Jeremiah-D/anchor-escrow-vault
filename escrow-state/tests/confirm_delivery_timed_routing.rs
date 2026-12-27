//! AV-639: the on-chain `confirm_delivery` handler routes
//! through the timed confirmation.
//!
//! The pure logic has had the timed twin since AV-216
//! (`Escrow::confirm_delivery_at` stamps `delivery_late` on a
//! first confirmation strictly after `delivery_deadline_at`),
//! and `IndexedEscrow::confirm_delivery` already routes through
//! it with its event timestamp. The Anchor handler, however,
//! called the timeless `Escrow::confirm_delivery` and read the
//! Clock only for the event time — so on chain `delivery_late`
//! was never stamped, the late-delivery penalty never priced
//! on `release` / `release_milestone`, and the dual-signed
//! `amend_delivery_deadline` / `amend_late_delivery_penalty_bps`
//! instructions governed a flag nothing could set.
//!
//! The repair is routing only: the handler reads the Clock
//! once, calls `confirm_delivery_at(taker, now)`, and reuses
//! the same `now` as the `DeliveryConfirmed` event time. No
//! new instruction, error code, layout or event kind.
//! `program.rs` is not part of the cargo package, so the
//! handler shape is pinned by source text (the AV-636
//! precedent); the timed semantics are exercised directly.

use escrow_state::{Escrow, EscrowError, EscrowEventKind, EscrowState, IndexedEscrow};

fn initializer() -> [u8; 32] {
    [7u8; 32]
}

fn taker() -> [u8; 32] {
    [9u8; 32]
}

/// Deadline 500, 10% late rate, delivery-confirmation gate on.
fn funded_dated() -> Escrow {
    let mut e = Escrow::initialize(initializer(), taker(), 1_000, 10_000)
        .unwrap()
        .with_delivery_confirmation()
        .unwrap()
        .with_delivery_deadline(500)
        .unwrap()
        .with_late_delivery_penalty_bps(1_000)
        .unwrap();
    e.fund(initializer(), 100).unwrap();
    e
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

#[test]
fn handler_routes_through_timed_confirmation_with_one_clock_read() {
    let src = program_source();
    let body = handler_body(&src, "confirm_delivery");
    // The timed call, with the single Clock read as `now`.
    assert!(
        body.contains("let now = Clock::get()?.unix_timestamp as u64;"),
        "handler reads the Clock once into now"
    );
    assert_eq!(
        body.matches("Clock::get()").count(),
        1,
        "exactly one Clock read in the handler"
    );
    assert!(
        body.contains(".confirm_delivery_at(ctx.accounts.taker.key().to_bytes(), now)"),
        "handler confirms through the timed path"
    );
    // No timeless call remains in the handler: `.confirm_delivery(`
    // is not a substring of `.confirm_delivery_at(`, so this
    // catches a regression to the AV-203 routing.
    assert!(
        !body.contains(".confirm_delivery("),
        "no timeless confirm_delivery call in the handler"
    );
    // The event time is the same `now`, not a second Clock read.
    assert!(
        body.contains("\n            now,\n"),
        "DeliveryConfirmed event reuses the confirmation now"
    );
}

#[test]
fn late_first_confirmation_stamps_and_penalty_prices_on_release() {
    let mut e = funded_dated();
    e.confirm_delivery_at(taker(), 501).unwrap();
    assert!(e.delivery_confirmed());
    assert!(e.delivery_late());
    // The stamp the handler now writes on chain is what makes
    // the penalty reachable: 10% of 1_000 = 100 sliced off.
    assert_eq!(
        e.release(initializer(), 600, 1_000, None, taker()).unwrap(),
        (900, 0)
    );
    assert_eq!(e.released_amount(), 900);
    assert_eq!(e.penalty_paid(), 100);
    assert_eq!(e.remaining_amount(), 0);
    assert_eq!(e.state(), EscrowState::Released);
}

#[test]
fn on_time_and_exactly_at_deadline_confirmations_do_not_stamp() {
    // Strictly before the deadline: on time.
    let mut early = funded_dated();
    early.confirm_delivery_at(taker(), 499).unwrap();
    assert!(early.delivery_confirmed());
    assert!(!early.delivery_late());
    assert_eq!(
        early
            .release(initializer(), 600, 1_000, None, taker())
            .unwrap(),
        (1_000, 0)
    );
    assert_eq!(early.penalty_paid(), 0);

    // Exactly at the deadline is on time (the AV-206 rule).
    let mut exact = funded_dated();
    exact.confirm_delivery_at(taker(), 500).unwrap();
    assert!(exact.delivery_confirmed());
    assert!(!exact.delivery_late());
    assert_eq!(
        exact
            .release(initializer(), 600, 1_000, None, taker())
            .unwrap(),
        (1_000, 0)
    );
    assert_eq!(exact.penalty_paid(), 0);
}

#[test]
fn confirmation_without_a_deadline_never_stamps() {
    let mut e = Escrow::initialize(initializer(), taker(), 1_000, 10_000)
        .unwrap()
        .with_delivery_confirmation()
        .unwrap()
        .with_late_delivery_penalty_bps(1_000)
        .unwrap();
    e.fund(initializer(), 100).unwrap();
    e.confirm_delivery_at(taker(), 999_999).unwrap();
    assert!(e.delivery_confirmed());
    assert!(!e.delivery_late());
    assert_eq!(
        e.release(initializer(), 1_000, 1_000, None, taker())
            .unwrap(),
        (1_000, 0)
    );
    assert_eq!(e.penalty_paid(), 0);
}

#[test]
fn repeat_confirmation_never_rewrites_the_first_stamp() {
    // Late first: re-confirming early cannot wash the flag clean.
    let mut late = funded_dated();
    late.confirm_delivery_at(taker(), 501).unwrap();
    late.confirm_delivery_at(taker(), 100).unwrap();
    assert!(late.delivery_late());

    // On time first: a later repeat cannot rewrite it late.
    let mut on_time = funded_dated();
    on_time.confirm_delivery_at(taker(), 500).unwrap();
    on_time.confirm_delivery_at(taker(), 999).unwrap();
    assert!(!on_time.delivery_late());
}

#[test]
fn waiver_after_the_deadline_does_not_stamp() {
    // The dual-signed waiver is consensus, not a taker
    // confirmation: it records the fact without a lateness
    // stamp, so no penalty prices (AV-406 semantics unchanged).
    let mut e = funded_dated();
    e.waive_delivery_confirmation(initializer(), taker())
        .unwrap();
    assert!(e.delivery_confirmed());
    assert!(!e.delivery_late());
    assert_eq!(
        e.release(initializer(), 999, 1_000, None, taker()).unwrap(),
        (1_000, 0)
    );
    assert_eq!(e.penalty_paid(), 0);
}

#[test]
fn refused_confirmation_stamps_nothing() {
    let mut e = funded_dated();
    // Only the taker may confirm; a refused call writes nothing.
    assert_eq!(
        e.confirm_delivery_at(initializer(), 501),
        Err(EscrowError::Unauthorized)
    );
    assert!(!e.delivery_confirmed());
    assert!(!e.delivery_late());
}

#[test]
fn indexed_path_stamps_late_and_emits_delivery_confirmed_once() {
    // The indexed wrapper is the shape the handler now mirrors:
    // event timestamp == confirmation time, one event only.
    let mut indexed =
        IndexedEscrow::initialize(initializer(), taker(), 1_000, 10_000, [3u8; 32], 0)
            .unwrap()
            .with_delivery_confirmation()
            .unwrap()
            .with_delivery_deadline(500)
            .unwrap()
            .with_late_delivery_penalty_bps(1_000)
            .unwrap();
    indexed.fund(initializer(), 100).unwrap();
    let before = indexed.events().len();
    indexed.confirm_delivery(taker(), 501).unwrap();
    assert!(indexed.inner().delivery_late());
    assert_eq!(indexed.events().len(), before + 1);
    let last = indexed.events().last().unwrap();
    assert_eq!(last.kind, EscrowEventKind::DeliveryConfirmed);
    assert_eq!(last.at, 501);
    // Repeat confirmation emits nothing and keeps the stamp.
    indexed.confirm_delivery(taker(), 100).unwrap();
    assert_eq!(indexed.events().len(), before + 1);
    assert!(indexed.inner().delivery_late());
}
