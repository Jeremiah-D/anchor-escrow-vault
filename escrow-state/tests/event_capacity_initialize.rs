//! AV-640: event-history ring capacity initial installation on
//! chain — `initialize_event_capacity(capacity)` exposes the
//! AV-57 pure-logic builder `Escrow::with_event_capacity` as an
//! Anchor instruction (vault mut + initializer Signer). Until
//! AV-640 the chain could only start at the default full capacity
//! (64) and narrow the audit window after funding under
//! dual-signature governance (`amend_event_capacity` is
//! `Funded`-only, and its handler doc says the builder owns the
//! initial capacity) — and once the ring filled
//! (`event_count == event_capacity`) the capacity froze
//! fail-closed forever, so a narrower pre-set window was
//! unreachable on chain.
//!
//! The builder semantics pinned here are unchanged: installation
//! is `Uninitialized`-only (installing after funding is
//! `InvalidStateTransition` — no post-funding opt-in), a capacity
//! of 0 or above `MAX_EVENT_HISTORY` (64) is refused
//! (`InvalidEventCapacity`, code 132), leaving the capacity
//! unwritten, and the default without the instruction is still
//! the full 64. Installing writes only `event_capacity` — the
//! slots, the head, the count and the total are untouched, so
//! `record_history` wraps modulo the installed capacity from the
//! first record while `event_total` stays monotonic.
//! Configuration emits no indexer event.

use escrow_state::{Escrow, EscrowError, EscrowEventKind, EscrowState, IndexedEscrow};

const EXPIRES_AT: u64 = 1_800_000_000;
const FUND_AT: u64 = 1_700_000_000;

fn initializer() -> [u8; 32] {
    [7u8; 32]
}

fn taker() -> [u8; 32] {
    [9u8; 32]
}

fn vault() -> [u8; 32] {
    [3u8; 32]
}

fn bare() -> Escrow {
    Escrow::initialize(initializer(), taker(), 1_000_000, EXPIRES_AT).unwrap()
}

#[test]
fn install_sets_capacity_and_reads_back() {
    // AV-640: the successful install — a narrow audit window
    // fixed while Uninitialized, read back, and the capacity
    // survives funding.
    let mut e = bare().with_event_capacity(8).unwrap();
    assert_eq!(e.state(), EscrowState::Uninitialized);
    assert_eq!(e.event_capacity(), 8);
    e.fund(initializer(), FUND_AT).unwrap();
    assert_eq!(e.state(), EscrowState::Funded);
    assert_eq!(e.event_capacity(), 8);
}

#[test]
fn install_boundary_capacities_are_legal() {
    // AV-640: both ends of the 1..=64 gate install — a one-entry
    // window and the full 64 — and re-installing while still
    // Uninitialized overwrites last-wins, like the other
    // builders.
    assert_eq!(bare().with_event_capacity(1).unwrap().event_capacity(), 1);
    assert_eq!(bare().with_event_capacity(64).unwrap().event_capacity(), 64);
    let e = bare()
        .with_event_capacity(8)
        .unwrap()
        .with_event_capacity(4)
        .unwrap();
    assert_eq!(e.event_capacity(), 4, "last install wins");
}

#[test]
fn install_zero_capacity_is_rejected_unwritten() {
    // AV-640: a zero-capacity ring retains nothing and is not a
    // capacity — InvalidEventCapacity (code 132), and the region
    // stays at the default.
    assert_eq!(
        bare().with_event_capacity(0),
        Err(EscrowError::InvalidEventCapacity)
    );
    assert_eq!(bare().event_capacity(), 64, "capacity unwritten");
}

#[test]
fn install_over_limit_is_rejected_unwritten() {
    // AV-640: above MAX_EVENT_HISTORY (64) there are no slots to
    // retain into — InvalidEventCapacity (code 132), unwritten.
    assert_eq!(
        bare().with_event_capacity(65),
        Err(EscrowError::InvalidEventCapacity)
    );
    assert_eq!(
        bare().with_event_capacity(u8::MAX),
        Err(EscrowError::InvalidEventCapacity)
    );
    assert_eq!(bare().event_capacity(), 64, "capacity unwritten");
}

#[test]
fn install_after_funding_is_rejected() {
    // AV-640: no post-funding installation — the audit window the
    // taker funded under is never re-set mid-deal; resizing a
    // live escrow belongs to the dual-signed amend path.
    let mut e = bare();
    e.fund(initializer(), FUND_AT).unwrap();
    assert_eq!(
        e.with_event_capacity(8),
        Err(EscrowError::InvalidStateTransition)
    );
    let mut e = bare();
    e.fund(initializer(), FUND_AT).unwrap();
    assert_eq!(e.event_capacity(), 64, "capacity unwritten");
}

#[test]
fn narrow_capacity_wraps_ring_and_total_stays_monotonic() {
    // AV-640: the installed narrow capacity governs from the
    // first record — the ring wraps modulo 3, the retained
    // window holds only the newest three entries in order, and
    // event_total keeps counting every record ever made.
    let mut e = bare().with_event_capacity(3).unwrap();
    for i in 0..7u64 {
        e.record_history(EscrowEventKind::Funded, FUND_AT + i, None);
    }
    assert_eq!(e.event_capacity(), 3);
    assert_eq!(e.event_count(), 3, "count capped at the narrow capacity");
    assert_eq!(e.event_total(), 7, "total counts every record");
    let history = e.event_history();
    assert_eq!(history.len(), 3);
    let stamps: Vec<u64> = history.iter().map(|h| h.at).collect();
    assert_eq!(
        stamps,
        vec![FUND_AT + 4, FUND_AT + 5, FUND_AT + 6],
        "oldest entries aged out of the narrow window"
    );
}

#[test]
fn amend_after_install_expands_the_ring() {
    // AV-640: the revival proof for the amend path — a narrow
    // capacity installed pre-fund can be widened under
    // dual-signature governance after funding while the ring has
    // not wrapped, and re-affirming the current capacity stays a
    // no-op success.
    let mut e = bare().with_event_capacity(4).unwrap();
    e.fund(initializer(), FUND_AT).unwrap();
    e.amend_event_capacity(initializer(), taker(), 16).unwrap();
    assert_eq!(e.event_capacity(), 16);
    e.amend_event_capacity(initializer(), taker(), 16).unwrap();
    assert_eq!(e.event_capacity(), 16, "same capacity is a no-op");
}

#[test]
fn default_capacity_is_still_full_without_install() {
    // AV-640: the instruction is an opt-in — an escrow that never
    // installs a capacity still starts (and funds) at the full
    // 64, unchanged.
    let mut e = bare();
    assert_eq!(e.event_capacity(), 64);
    e.fund(initializer(), FUND_AT).unwrap();
    assert_eq!(e.event_capacity(), 64);
}

#[test]
fn install_on_paused_escrow_fails_fast() {
    // AV-640: a paused escrow fails fast (Paused) — the pause can
    // engage while still Uninitialized once an authority is
    // bound, and installation is a state-changing transition
    // like every other builder.
    let mut e = bare().with_pause_authority(initializer()).unwrap();
    e.pause(initializer(), None).unwrap();
    assert!(e.is_paused());
    assert_eq!(e.with_event_capacity(8), Err(EscrowError::Paused));
}

#[test]
fn configuration_emits_no_event() {
    // AV-640: the IndexedEscrow wrapper pins the no-event
    // configuration contract the handler relies on.
    let indexed = IndexedEscrow::wrap(vault(), bare());
    assert_eq!(indexed.event_count(), 0);
    let indexed = indexed.with_event_capacity(8).unwrap();
    assert_eq!(indexed.event_count(), 0, "configuration emits no event");
    assert_eq!(indexed.inner().event_capacity(), 8);
}

#[test]
fn checked_in_idl_carries_instruction_with_pinned_discriminator() {
    // AV-640: the checked-in IDL JSON carries the instruction
    // with the pinned discriminator and the capacity arg.
    // discriminator sha256("global:initialize_event_capacity")[..8]
    let idl = std::fs::read_to_string("../programs/escrow-vault/idl/escrow_vault.json")
        .expect("read checked-in IDL");
    assert!(
        idl.contains("\"name\": \"initialize_event_capacity\""),
        "checked-in IDL carries initialize_event_capacity"
    );
    assert!(
        idl.contains("[159, 192, 147, 44, 125, 94, 92, 168]"),
        "checked-in IDL pins the AV-640 discriminator"
    );
    assert!(
        idl.contains("{\"name\": \"capacity\", \"type\": \"u8\"}"),
        "checked-in IDL carries the capacity arg"
    );
}
