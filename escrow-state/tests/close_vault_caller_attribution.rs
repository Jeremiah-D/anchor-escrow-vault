//! AV-654: close-path events name their caller on chain.
//!
//! The `IndexedEscrow` mirrors already stamp `actor =
//! Some(authority)` on `VaultClosed` (and on both legs of the
//! atomic `release_and_close` family), but the four Anchor
//! handlers passed a bare `None` as the last `emit_transition`
//! argument — an indexer reading the on-chain event stream could
//! not tell who closed the vault or triggered the atomic
//! payout-and-close, exactly when the rent lamports leave the
//! vault. AV-654 passes `Some(ctx.accounts.initializer.key())`
//! at all seven emission sites (the initializer is the signer in
//! every handler and the same key the state machine authorizes),
//! aligning the program surface with `claim_interest` (AV-651)
//! and `pool_payout` (AV-653). Attribution names the operator,
//! never the rent recipient: a bound rent payer changes where
//! the lamports land, not who closed. No new instruction, event
//! kind, error code or layout.
//!
//! `program.rs` is not part of the cargo package, so the handler
//! shape is pinned by source text (the AV-649/651/653 precedent).

use escrow_state::{
    Escrow, EscrowError, EscrowEventKind, EscrowState, IndexedEscrow, SettlementRate,
};

const ALICE: [u8; 32] = [0xAA; 32]; // initializer
const BOB: [u8; 32] = [0xBB; 32]; // taker
const PAYER: [u8; 32] = [0xDD; 32]; // bound rent payer
const SETTLE: [u8; 32] = [0x5E; 32]; // settlement mint
const MALLORY: [u8; 32] = [0xEE; 32];
const ID: [u8; 32] = [0xA1; 32];
const EXPIRES_AT: u64 = 1_800_000_000;
const T0: u64 = 1_700_000_000;
const AMOUNT: u64 = 1_000_000;

fn funded() -> Escrow {
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES_AT).unwrap();
    e.fund(ALICE, T0).unwrap();
    e
}

#[test]
fn program_handlers_attribute_all_seven_close_emissions() {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = manifest
        .parent()
        .expect("escrow-state lives under the repo root")
        .join("programs/escrow-vault/src/program.rs");
    let src = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("program.rs readable at {}: {e}", path.display()));
    let handlers: [(&str, usize); 4] = [
        ("pub fn close_vault(", 1),
        ("pub fn release_and_close(", 2),
        ("pub fn release_and_close_with_settlement_rate(", 2),
        ("pub fn release_and_close_with_settlement_rate_oracle(", 2),
    ];
    let mut total = 0;
    for (needle, expected) in handlers {
        let start = src
            .find(needle)
            .unwrap_or_else(|| panic!("{needle} present"));
        let end = src[start + needle.len()..]
            .find("\n    pub fn ")
            .map(|i| start + needle.len() + i)
            .expect("next handler present");
        let handler = &src[start..end];
        let blocks: Vec<&str> = handler.split("emit_transition(").skip(1).collect();
        assert_eq!(blocks.len(), expected, "{needle} emission count");
        for block in blocks {
            let close = block.find(");").expect("emission terminates");
            let args = block[..close].trim_end();
            assert!(
                args.ends_with("Some(ctx.accounts.initializer.key()),"),
                "{needle} caller is the initializer signer, got tail: {}",
                &args[args.len().saturating_sub(80)..]
            );
            total += 1;
        }
    }
    assert_eq!(total, 7, "seven close-family emissions attributed");
}

#[test]
fn indexed_close_vault_event_names_initializer() {
    let mut indexed = IndexedEscrow::wrap(ID, funded());
    indexed.cancel(ALICE, None, ALICE, T0 + 10).unwrap();
    let before = indexed.event_count();
    let rent = indexed.close_vault(ALICE, T0 + 20).unwrap();
    assert!(rent > 0);
    assert_eq!(indexed.event_count(), before + 1);
    let ev = indexed.events().last().expect("close emitted");
    assert_eq!(ev.kind, EscrowEventKind::VaultClosed);
    // The actor rides the history ring (push_event's actor leg);
    // on chain emit_transition carries it in the caller field.
    let history = indexed.event_history();
    let last = history.last().expect("history entry");
    assert_eq!(last.kind, EscrowEventKind::VaultClosed);
    assert_eq!(last.actor, Some([0xAA; 8]), "the closer is named");
    assert_eq!(ev.amounts.rent_reclaimed, rent);
    assert_eq!(ev.to, EscrowState::Closed);
    assert_eq!(indexed.inner().state(), EscrowState::Closed);
}

#[test]
fn release_and_close_both_events_name_initializer() {
    let mut indexed = IndexedEscrow::wrap(ID, funded());
    let (payout, fee, rent) = indexed
        .release_and_close(ALICE, None, BOB, T0 + 10)
        .unwrap();
    let events = indexed.events();
    let released = &events[events.len() - 2];
    let closed = &events[events.len() - 1];
    assert_eq!(released.kind, EscrowEventKind::Released);
    assert_eq!(closed.kind, EscrowEventKind::VaultClosed);
    let history = indexed.event_history();
    assert_eq!(history[history.len() - 2].actor, Some([0xAA; 8]));
    assert_eq!(
        history[history.len() - 1].actor,
        Some([0xAA; 8]),
        "both legs, same operator"
    );
    assert_eq!(released.amounts.payout, payout + fee);
    assert_eq!(released.amounts.fee, fee);
    assert_eq!(closed.amounts.rent_reclaimed, rent);
    assert_eq!(closed.seq, released.seq + 1, "payout then close, in order");
}

#[test]
fn settled_release_and_close_both_events_name_initializer() {
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES_AT)
        .unwrap()
        .with_settlement_mint(SETTLE)
        .unwrap();
    e.fund(ALICE, T0).unwrap();
    let mut indexed = IndexedEscrow::wrap(ID, e);
    let rate = SettlementRate {
        numerator: 2,
        denominator: 1,
    };
    let (settled, rent) = indexed
        .release_and_close_with_settlement_rate_oracle(ALICE, None, BOB, rate, T0 + 10)
        .unwrap();
    let events = indexed.events();
    let released = &events[events.len() - 2];
    let closed = &events[events.len() - 1];
    assert_eq!(released.kind, EscrowEventKind::Released);
    assert_eq!(closed.kind, EscrowEventKind::VaultClosed);
    let history = indexed.event_history();
    assert_eq!(history[history.len() - 2].actor, Some([0xAA; 8]));
    assert_eq!(history[history.len() - 1].actor, Some([0xAA; 8]));
    assert_eq!(
        released.amounts.payout,
        settled.payout + settled.fee,
        "settle-unit gross rides Released"
    );
    assert_eq!(closed.amounts.rent_reclaimed, rent, "rent unconverted");
}

#[test]
fn stranger_close_fails_and_emits_nothing() {
    let mut indexed = IndexedEscrow::wrap(ID, funded());
    indexed.cancel(ALICE, None, ALICE, T0 + 10).unwrap();
    let before = indexed.event_count();
    assert_eq!(
        indexed.close_vault(MALLORY, T0 + 20),
        Err(EscrowError::Unauthorized)
    );
    assert_eq!(indexed.event_count(), before, "refused close is silent");
    assert_eq!(indexed.inner().state(), EscrowState::Cancelled);
}

#[test]
fn non_terminal_close_fails_and_emits_nothing() {
    let mut indexed = IndexedEscrow::wrap(ID, funded());
    let before = indexed.event_count();
    assert_eq!(
        indexed.close_vault(ALICE, T0 + 10),
        Err(EscrowError::InvalidStateTransition)
    );
    assert_eq!(indexed.event_count(), before, "live vault stays silent");
    assert_eq!(indexed.inner().state(), EscrowState::Funded);
}

#[test]
fn discriminants_and_amount_fields_unchanged() {
    assert_eq!(EscrowEventKind::Released as u8, 3);
    assert_eq!(EscrowEventKind::VaultClosed as u8, 16);
    assert_eq!(EscrowEventKind::Released.name(), "released");
    assert_eq!(EscrowEventKind::VaultClosed.name(), "vault_closed");
    // The close leg carries rent only — no payout/fee/refund
    // leaks into the attribution change.
    let mut indexed = IndexedEscrow::wrap(ID, funded());
    let (_payout, _fee, rent) = indexed
        .release_and_close(ALICE, None, BOB, T0 + 10)
        .unwrap();
    let closed = indexed.events().last().expect("close emitted");
    assert_eq!(closed.amounts.payout, 0);
    assert_eq!(closed.amounts.fee, 0);
    assert_eq!(closed.amounts.refund, 0);
    assert_eq!(closed.amounts.rent_reclaimed, rent);
}

#[test]
fn bound_rent_payer_does_not_steal_caller_attribution() {
    let mut e = Escrow::initialize(ALICE, BOB, AMOUNT, EXPIRES_AT)
        .unwrap()
        .with_rent_payer(PAYER)
        .unwrap();
    e.fund(ALICE, T0).unwrap();
    let mut indexed = IndexedEscrow::wrap(ID, e);
    indexed.cancel(ALICE, None, ALICE, T0 + 10).unwrap();
    assert_eq!(indexed.inner().rent_recipient(), PAYER);
    indexed.close_vault(ALICE, T0 + 20).unwrap();
    let ev = indexed.events().last().expect("close emitted");
    assert_eq!(ev.kind, EscrowEventKind::VaultClosed);
    let history = indexed.event_history();
    assert_eq!(
        history.last().expect("history entry").actor,
        Some([0xAA; 8]),
        "attribution is the operator, not the rent recipient"
    );
    assert_eq!(indexed.inner().rent_recipient(), PAYER);
}
