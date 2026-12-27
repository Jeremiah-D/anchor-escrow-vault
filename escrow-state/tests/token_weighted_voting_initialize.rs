//! AV-637: token-weighted-voting initial binding on chain —
//! `initialize_token_weighted_voting(attestors, balances,
//! threshold_bps, snapshot_slot)` exposes the AV-183
//! pure-logic builder `Escrow::with_token_weighted_voting`
//! as an Anchor instruction (vault mut + initializer Signer,
//! following `initialize_quorum` /
//! `initialize_tiered_quorum`), and AV-637 adds the missing
//! `IndexedEscrow::with_token_weighted_voting` wrapper. Until
//! AV-637 token-weighted voting could never be installed on
//! chain.
//!
//! The builder semantics pinned here are unchanged: binding
//! is `Uninitialized`-only, mutually exclusive with a plain
//! or tiered quorum (`InvalidQuorum`, code 104), the release
//! threshold is derived as
//! `ceil(threshold_bps / 10_000 * total_balance)` (not
//! hand-filled), a malformed snapshot is `InvalidQuorum`
//! validated before any write, installing after funding is
//! `InvalidStateTransition` (no post-funding opt-in, no
//! snapshot replace/amend/rotate), and once bound every
//! release checks the derived weight-sum threshold
//! (`QuorumNotReached` otherwise). Configuration emits no
//! indexer event. Attest and release-gate semantics are
//! untouched — only the weight source differs.

use escrow_state::{
    Escrow, EscrowError, EscrowState, IndexedEscrow, QuorumPolicy, Tier, TieredQuorum,
    TokenWeightSnapshot,
};

fn initializer() -> [u8; 32] {
    [7u8; 32]
}

fn taker() -> [u8; 32] {
    [9u8; 32]
}

fn vault() -> [u8; 32] {
    [3u8; 32]
}

const ATTESTOR_1: [u8; 32] = [0xA1; 32];
const ATTESTOR_2: [u8; 32] = [0xA2; 32];
const ATTESTOR_3: [u8; 32] = [0xA3; 32];
const EXPIRES_AT: u64 = 1_800_000_000;
const FUNDED_AT: u64 = EXPIRES_AT - 3_600;
const SNAPSHOT_SLOT: u64 = 250_000_000;

/// The handler's construction path: balances 100/200/300
/// (total 600) at 6667 bps (two-thirds) derive the threshold
/// ceil(6667 * 600 / 10_000) = 401 — so ATTESTOR_2 +
/// ATTESTOR_3 (500) clears it, while ATTESTOR_1 + ATTESTOR_3
/// (400) falls one short.
fn snapshot() -> TokenWeightSnapshot {
    TokenWeightSnapshot::new(
        &[ATTESTOR_1, ATTESTOR_2, ATTESTOR_3],
        &[100, 200, 300],
        6667,
        SNAPSHOT_SLOT,
    )
    .unwrap()
}

fn plain() -> QuorumPolicy {
    QuorumPolicy::new(&[ATTESTOR_1, ATTESTOR_2, ATTESTOR_3], &[1, 1, 1], 2).unwrap()
}

fn tiered() -> TieredQuorum {
    let base = QuorumPolicy::new(&[ATTESTOR_1, ATTESTOR_2, ATTESTOR_3], &[1, 1, 1], 1).unwrap();
    TieredQuorum::new(
        base,
        &[Tier {
            max_amount: u64::MAX,
            threshold: 2,
        }],
    )
    .unwrap()
}

fn ungated() -> Escrow {
    Escrow::initialize(initializer(), taker(), 1_000_000, EXPIRES_AT).unwrap()
}

#[test]
fn install_pre_funding_binds_derived_threshold() {
    // AV-637: the successful install — bound while
    // Uninitialized, the derived policy reads back from the
    // quorum slot with the ceil-derived threshold (401, not
    // the hand-filled 400 a floor would give) and the frozen
    // balances as weights.
    let e = ungated().with_token_weighted_voting(snapshot()).unwrap();
    assert_eq!(e.state(), EscrowState::Uninitialized);
    let q = e.quorum().expect("derived policy bound in quorum slot");
    assert_eq!(q.threshold(), 401, "ceil(6667 * 600 / 10_000)");
    assert_eq!(q.total_weight(), 600);
    assert_eq!(&q.weights()[..3], &[100, 200, 300]);
    assert!(e.tiered_quorum().is_none(), "no tiered table alongside");
}

#[test]
fn zero_balance_attestor_is_rejected_without_mutation() {
    // AV-637: a zero-balance attestor has no voting power —
    // registering one is always a misconfiguration. The
    // handler builds the snapshot first, so the refusal is
    // InvalidQuorum before any write and the escrow stays
    // installable.
    assert_eq!(
        TokenWeightSnapshot::new(&[ATTESTOR_1, ATTESTOR_2], &[100, 0], 5000, SNAPSHOT_SLOT,).err(),
        Some(EscrowError::InvalidQuorum)
    );
    assert_eq!(EscrowError::InvalidQuorum.code(), 104);
    let e = ungated();
    assert!(e.quorum().is_none(), "zero mutation");
    let e = e.with_token_weighted_voting(snapshot()).unwrap();
    assert_eq!(e.quorum().map(|q| q.threshold()), Some(401));
}

#[test]
fn bps_out_of_range_is_rejected() {
    // AV-637: threshold_bps must land in 1..=10_000 — 0 would
    // derive a threshold nobody needs to reach, above 10_000
    // one nobody can. Both are InvalidQuorum at construction.
    for bps in [0u16, 10_001, u16::MAX] {
        assert_eq!(
            TokenWeightSnapshot::new(&[ATTESTOR_1], &[100], bps, SNAPSHOT_SLOT).err(),
            Some(EscrowError::InvalidQuorum),
            "bps {bps} is InvalidQuorum"
        );
    }
    // The boundaries themselves are legal: 1 bp derives the
    // smallest reachable threshold, 10_000 is unanimity.
    let one_bp =
        TokenWeightSnapshot::new(&[ATTESTOR_1, ATTESTOR_2], &[100, 200], 1, SNAPSHOT_SLOT).unwrap();
    assert_eq!(one_bp.threshold(), 1, "ceil(1 * 300 / 10_000)");
    let unanimous = TokenWeightSnapshot::new(
        &[ATTESTOR_1, ATTESTOR_2],
        &[100, 200],
        10_000,
        SNAPSHOT_SLOT,
    )
    .unwrap();
    assert_eq!(unanimous.threshold(), 300);
}

#[test]
fn duplicate_and_zero_keys_are_rejected() {
    // AV-637: the attestor registry is a set of distinct
    // non-zero keys — a duplicate would double-count one
    // balance, a zero key can never attest.
    assert_eq!(
        TokenWeightSnapshot::new(&[ATTESTOR_1, ATTESTOR_1], &[100, 200], 5000, SNAPSHOT_SLOT,)
            .err(),
        Some(EscrowError::InvalidQuorum)
    );
    assert_eq!(
        TokenWeightSnapshot::new(&[[0u8; 32], ATTESTOR_2], &[100, 200], 5000, SNAPSHOT_SLOT).err(),
        Some(EscrowError::InvalidQuorum)
    );
    let e = ungated();
    assert!(e.quorum().is_none(), "zero mutation");
}

#[test]
fn plain_and_tiered_quorum_are_mutually_exclusive() {
    // AV-637: one escrow, one release gate — installing
    // token-weighted voting over a plain or tiered quorum is
    // InvalidQuorum, and the already-bound gate is untouched.
    let e = ungated().with_quorum(plain()).unwrap();
    assert_eq!(
        e.with_token_weighted_voting(snapshot()).err(),
        Some(EscrowError::InvalidQuorum)
    );
    assert_eq!(
        e.quorum().map(|q| q.threshold()),
        Some(2),
        "plain quorum untouched"
    );

    let e = ungated().with_tiered_quorum(tiered()).unwrap();
    assert_eq!(
        e.with_token_weighted_voting(snapshot()).err(),
        Some(EscrowError::InvalidQuorum)
    );
    assert!(e.quorum().is_none(), "no derived policy installed");
    assert_eq!(
        e.tiered_quorum().map(|t| t.tier_count()),
        Some(1),
        "tiered table untouched"
    );

    // The reverse for the tiered gate: the derived policy
    // occupies the quorum slot, so a tiered table over it is
    // refused the same way.
    let e = ungated().with_token_weighted_voting(snapshot()).unwrap();
    assert_eq!(
        e.with_tiered_quorum(tiered()).err(),
        Some(EscrowError::InvalidQuorum)
    );
    assert_eq!(e.quorum().map(|q| q.threshold()), Some(401));
}

#[test]
fn install_after_funding_is_rejected() {
    // AV-637: no post-funding installation path — a live
    // escrow's release condition is never rewritten mid-deal,
    // and the quorum slot stays unbound after the refused
    // install.
    let mut e = ungated();
    e.fund(initializer(), FUNDED_AT).unwrap();
    assert_eq!(
        e.with_token_weighted_voting(snapshot()).err(),
        Some(EscrowError::InvalidStateTransition)
    );
    assert!(e.quorum().is_none(), "still unbound");
    assert_eq!(e.state(), EscrowState::Funded);
}

#[test]
fn attest_to_derived_threshold_makes_release_reachable() {
    // AV-637: after install and funding, attestations
    // accumulate frozen-balance weight; reaching the derived
    // 401 threshold (ATTESTOR_2 + ATTESTOR_3 = 500) opens the
    // release path.
    let mut e = ungated().with_token_weighted_voting(snapshot()).unwrap();
    e.fund(initializer(), FUNDED_AT).unwrap();
    e.attest(ATTESTOR_3).unwrap();
    e.attest(ATTESTOR_2).unwrap();
    e.release(initializer(), 1_750_000_000, 1_000, None, taker())
        .unwrap();
    assert_eq!(e.released_amount(), 1_000);
}

#[test]
fn below_derived_threshold_release_is_quorum_not_reached() {
    // AV-637: ATTESTOR_1 + ATTESTOR_3 attest 400 of the
    // derived 401 — one short, so release refuses
    // QuorumNotReached and nothing settles. The final
    // attestation then clears the gate.
    let mut e = ungated().with_token_weighted_voting(snapshot()).unwrap();
    e.fund(initializer(), FUNDED_AT).unwrap();
    e.attest(ATTESTOR_1).unwrap();
    e.attest(ATTESTOR_3).unwrap();
    assert_eq!(
        e.release(initializer(), 1_750_000_000, 1_000, None, taker()),
        Err(EscrowError::QuorumNotReached)
    );
    assert_eq!(e.released_amount(), 0, "nothing settled");
    e.attest(ATTESTOR_2).unwrap();
    e.release(initializer(), 1_750_000_000, 1_000, None, taker())
        .unwrap();
    assert_eq!(e.released_amount(), 1_000);
}

#[test]
fn install_preserves_amount_conservation() {
    // AV-637: installing the gate moves no funds — the
    // locked amount and the released counter are exactly as
    // initialized, before and after funding, and a settled
    // release conserves amount == released + remaining.
    let e = ungated();
    assert_eq!(e.amount(), 1_000_000);
    assert_eq!(e.released_amount(), 0);
    let mut e = e.with_token_weighted_voting(snapshot()).unwrap();
    assert_eq!(e.amount(), 1_000_000, "install moves no funds");
    assert_eq!(e.released_amount(), 0);
    e.fund(initializer(), FUNDED_AT).unwrap();
    assert_eq!(e.amount(), 1_000_000);
    assert_eq!(e.released_amount(), 0);
    e.attest(ATTESTOR_2).unwrap();
    e.attest(ATTESTOR_3).unwrap();
    e.release(initializer(), 1_750_000_000, 250_000, None, taker())
        .unwrap();
    assert_eq!(e.amount(), 1_000_000, "locked amount unchanged");
    assert_eq!(e.released_amount(), 250_000);
}

#[test]
fn configuration_emits_no_event() {
    // AV-637: the new IndexedEscrow wrapper — pin the
    // configuration shape: binding token-weighted voting
    // emits nothing, and the funded escrow still enforces
    // the derived threshold on release.
    let indexed = IndexedEscrow::wrap(vault(), ungated());
    assert_eq!(indexed.event_count(), 0);
    let mut indexed = indexed.with_token_weighted_voting(snapshot()).unwrap();
    assert_eq!(indexed.event_count(), 0, "configuration emits no event");
    assert_eq!(indexed.inner().quorum().map(|q| q.threshold()), Some(401));
    indexed.fund(initializer(), FUNDED_AT).unwrap();
    // No attestations: the derived threshold refuses.
    assert_eq!(
        indexed.release(initializer(), 1_000, None, taker(), 1_750_000_000),
        Err(EscrowError::QuorumNotReached)
    );
}

#[test]
fn checked_in_idl_carries_instruction_with_pinned_discriminator() {
    // AV-637: the checked-in IDL carries the instruction with
    // discriminator
    // sha256("global:initialize_token_weighted_voting")[..8]
    // = [90, 73, 133, 92, 21, 254, 126, 21] and the four args.
    let idl = std::fs::read_to_string("../programs/escrow-vault/idl/escrow_vault.json")
        .expect("read checked-in IDL");
    assert!(
        idl.contains("\"name\": \"initialize_token_weighted_voting\""),
        "checked-in IDL carries initialize_token_weighted_voting"
    );
    assert!(
        idl.contains("[90, 73, 133, 92, 21, 254, 126, 21]"),
        "checked-in IDL pins the AV-637 discriminator"
    );
    for arg in [
        "{\"name\": \"attestors\", \"type\": {\"vec\": \"publicKey\"}}",
        "{\"name\": \"balances\", \"type\": {\"vec\": \"u64\"}}",
        "{\"name\": \"threshold_bps\", \"type\": \"u16\"}",
        "{\"name\": \"snapshot_slot\", \"type\": \"u64\"}",
    ] {
        assert!(idl.contains(arg), "checked-in IDL carries {arg}");
    }
}

#[test]
fn program_handler_wires_snapshot_before_write() {
    // AV-637: program.rs is not compiled by cargo test, so
    // pin the handler wiring as source text (the AV-636
    // precedent): the snapshot is constructed before the
    // builder call, the builder result is bound (not
    // discarded), and the accounts struct carries the
    // initializer Signer.
    let src = std::fs::read_to_string("../programs/escrow-vault/src/program.rs")
        .expect("program.rs readable from escrow-state package root");
    let start = src
        .find("pub fn initialize_token_weighted_voting(")
        .expect("handler present");
    let rest = &src[start..];
    let end = rest.find("\n    pub fn ").unwrap_or(rest.len());
    let body = &rest[..end];
    let snapshot_at = body
        .find("TokenWeightSnapshot::new(")
        .expect("handler constructs the snapshot");
    let builder_at = body
        .find(".with_token_weighted_voting(snapshot)")
        .expect("handler calls the builder");
    let write_at = body.find("write_escrow(").expect("handler writes back");
    assert!(
        snapshot_at < builder_at && builder_at < write_at,
        "snapshot validated before the builder call and the write"
    );
    assert!(
        body.contains("let escrow = escrow"),
        "handler binds the builder result"
    );
    assert!(
        body.contains("threshold_bps: u16") && body.contains("snapshot_slot: u64"),
        "handler takes threshold_bps and snapshot_slot params"
    );
    let accounts_at = src
        .find("pub struct InitializeTokenWeightedVoting<'info>")
        .expect("accounts struct present");
    let accounts = &src[accounts_at..accounts_at + 400];
    assert!(
        accounts.contains("pub initializer: Signer<'info>"),
        "initializer signs"
    );
    assert!(accounts.contains("#[account(mut)]"), "vault is mutable");
}
