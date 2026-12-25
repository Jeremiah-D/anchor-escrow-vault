//! AV-630: tiered-quorum initial binding on chain —
//! `initialize_tiered_quorum(attestors, weights, tiers)`
//! exposes the AV-178 pure-logic builder
//! `Escrow::with_tiered_quorum` as an Anchor instruction
//! (vault mut + initializer Signer, following
//! `initialize_quorum`), and AV-630 adds the missing
//! `IndexedEscrow::with_tiered_quorum` wrapper. Until AV-630
//! the tiered quorum could never be installed on chain, so
//! `update_tiered_quorum` and `disable_tiered_quorum` were
//! dead surface.
//!
//! The builder semantics pinned here are unchanged: binding is
//! `Uninitialized`-only, mutually exclusive with a plain
//! quorum (`InvalidQuorum`, code 104), the wrapped base
//! policy threshold is pinned to 1 (the tier table governs),
//! a malformed attestor set or tier table is `InvalidQuorum`
//! validated before any write, installing after funding is
//! `InvalidStateTransition` (no post-funding opt-in), and
//! once bound every release checks the tier threshold for
//! its amount (`QuorumNotReached` otherwise). Configuration
//! emits no indexer event. Tier threshold and attest
//! semantics are untouched.

use escrow_state::{
    Escrow, EscrowError, EscrowState, IndexedEscrow, QuorumPolicy, Tier, TieredQuorum,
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

/// The handler's construction path: base policy threshold
/// pinned to 1, the tier table governs. 3 attestors, weight 1
/// each; releases <= 1_000 need weight 1, anything above
/// needs the full panel (weight 3).
fn tiered() -> TieredQuorum {
    let base = QuorumPolicy::new(&[ATTESTOR_1, ATTESTOR_2, ATTESTOR_3], &[1, 1, 1], 1).unwrap();
    TieredQuorum::new(
        base,
        &[
            Tier {
                max_amount: 1_000,
                threshold: 1,
            },
            Tier {
                max_amount: u64::MAX,
                threshold: 3,
            },
        ],
    )
    .unwrap()
}

fn plain() -> QuorumPolicy {
    QuorumPolicy::new(&[ATTESTOR_1, ATTESTOR_2, ATTESTOR_3], &[1, 1, 1], 2).unwrap()
}

fn ungated() -> Escrow {
    Escrow::initialize(initializer(), taker(), 1_000_000, EXPIRES_AT).unwrap()
}

#[test]
fn install_pre_funding_binds_table_and_release_follows_tiers() {
    // AV-630: the successful install — bound while
    // Uninitialized, the table reads back live with the base
    // threshold pinned to 1, and after funding the release
    // amount selects the threshold: one attestor clears the
    // small tier, the large tier demands the full panel.
    let mut e = ungated().with_tiered_quorum(tiered()).unwrap();
    assert_eq!(e.state(), EscrowState::Uninitialized);
    let tq = e.tiered_quorum().expect("tiered quorum bound");
    assert_eq!(tq.base().threshold(), 1, "base threshold pinned to 1");
    assert_eq!(tq.tier_count(), 2);
    assert_eq!(tq.threshold_for(1_000), 1);
    assert_eq!(tq.threshold_for(1_001), 3);
    assert!(e.quorum().is_none(), "no plain quorum alongside");

    e.fund(initializer(), FUNDED_AT).unwrap();
    assert_eq!(e.state(), EscrowState::Funded);
    e.attest(ATTESTOR_1).unwrap();
    // 1_001 lands in the large tier (threshold weight 3): one
    // attestor is not enough, and nothing settles.
    assert_eq!(
        e.release(initializer(), 1_750_000_000, 1_001, None, taker()),
        Err(EscrowError::QuorumNotReached)
    );
    assert_eq!(e.released_amount(), 0, "nothing settled");
    // 1_000 sits in the small tier (threshold weight 1): the
    // single attestation clears it.
    e.release(initializer(), 1_750_000_000, 1_000, None, taker())
        .unwrap();
    assert_eq!(e.released_amount(), 1_000);
    // The full panel clears the large tier.
    e.attest(ATTESTOR_2).unwrap();
    e.attest(ATTESTOR_3).unwrap();
    e.release(initializer(), 1_750_000_000, 1_001, None, taker())
        .unwrap();
    assert_eq!(e.released_amount(), 2_001);
}

#[test]
fn plain_and_tiered_quorum_are_mutually_exclusive() {
    // AV-630: one escrow, one release gate — installing the
    // tiered quorum over a plain quorum (and the reverse) is
    // InvalidQuorum, and the already-bound gate is untouched.
    let e = ungated().with_quorum(plain()).unwrap();
    assert_eq!(
        e.with_tiered_quorum(tiered()).err(),
        Some(EscrowError::InvalidQuorum)
    );
    assert_eq!(EscrowError::InvalidQuorum.code(), 104);
    assert!(e.tiered_quorum().is_none(), "no tiered table installed");
    assert_eq!(
        e.quorum().map(|q| q.threshold()),
        Some(2),
        "plain quorum untouched"
    );

    let e = ungated().with_tiered_quorum(tiered()).unwrap();
    assert_eq!(
        e.with_quorum(plain()).err(),
        Some(EscrowError::InvalidQuorum)
    );
    assert!(e.quorum().is_none(), "no plain quorum installed");
    assert_eq!(
        e.tiered_quorum().map(|t| t.tier_count()),
        Some(2),
        "tiered table untouched"
    );
}

#[test]
fn malformed_tier_table_is_rejected_without_mutation() {
    // AV-630: the handler validates before any write — every
    // malformed table is InvalidQuorum at construction and
    // the escrow stays exactly as it was (no tiered table,
    // still Uninitialized, still installable afterwards).
    let base = QuorumPolicy::new(&[ATTESTOR_1, ATTESTOR_2, ATTESTOR_3], &[1, 1, 1], 1).unwrap();
    let bad_tables: &[&[Tier]] = &[
        // Empty table.
        &[],
        // Top tier not open-ended.
        &[Tier {
            max_amount: 1_000,
            threshold: 1,
        }],
        // Ceilings not strictly increasing.
        &[
            Tier {
                max_amount: 1_000,
                threshold: 1,
            },
            Tier {
                max_amount: 1_000,
                threshold: 2,
            },
            Tier {
                max_amount: u64::MAX,
                threshold: 3,
            },
        ],
        // Thresholds decreasing with the amount.
        &[
            Tier {
                max_amount: 1_000,
                threshold: 3,
            },
            Tier {
                max_amount: u64::MAX,
                threshold: 1,
            },
        ],
        // Zero threshold.
        &[Tier {
            max_amount: u64::MAX,
            threshold: 0,
        }],
        // Threshold above the total registered weight (3).
        &[Tier {
            max_amount: u64::MAX,
            threshold: 4,
        }],
    ];
    let e = ungated();
    for bad in bad_tables {
        assert_eq!(
            TieredQuorum::new(base, bad).err(),
            Some(EscrowError::InvalidQuorum),
            "malformed table {bad:?} is InvalidQuorum"
        );
        assert!(e.tiered_quorum().is_none(), "zero mutation");
        assert_eq!(e.state(), EscrowState::Uninitialized);
    }
    // A malformed attestor set is refused the same way (the
    // handler builds the base policy first, threshold 1).
    assert_eq!(
        QuorumPolicy::new(&[], &[], 1).err(),
        Some(EscrowError::InvalidQuorum)
    );
    assert_eq!(
        QuorumPolicy::new(&[ATTESTOR_1, ATTESTOR_1], &[1, 1], 1).err(),
        Some(EscrowError::InvalidQuorum)
    );
    // The escrow is still installable after every refusal.
    let e = e.with_tiered_quorum(tiered()).unwrap();
    assert_eq!(e.tiered_quorum().map(|t| t.tier_count()), Some(2));
}

#[test]
fn install_after_funding_is_rejected() {
    // AV-630: no post-funding installation path — a live
    // escrow's release condition is never rewritten mid-deal,
    // and the tiered region stays unbound after the refused
    // install.
    let mut e = ungated();
    e.fund(initializer(), FUNDED_AT).unwrap();
    assert_eq!(
        e.with_tiered_quorum(tiered()).err(),
        Some(EscrowError::InvalidStateTransition)
    );
    assert!(e.tiered_quorum().is_none(), "still unbound");
    assert_eq!(e.state(), EscrowState::Funded);
}

#[test]
fn configuration_emits_no_event() {
    // AV-630: the new IndexedEscrow wrapper — pin the
    // configuration shape: binding the tiered quorum emits
    // nothing, and the funded escrow still enforces the tier
    // threshold on release.
    let indexed = IndexedEscrow::wrap(vault(), ungated());
    assert_eq!(indexed.event_count(), 0);
    let mut indexed = indexed.with_tiered_quorum(tiered()).unwrap();
    assert_eq!(indexed.event_count(), 0, "configuration emits no event");
    assert_eq!(
        indexed.inner().tiered_quorum().map(|t| t.tier_count()),
        Some(2)
    );
    indexed.fund(initializer(), FUNDED_AT).unwrap();
    // No attestations: even the small tier refuses.
    assert_eq!(
        indexed.release(initializer(), 1_000, None, taker(), 1_750_000_000),
        Err(EscrowError::QuorumNotReached)
    );
}

#[test]
fn checked_in_idl_carries_instruction_with_pinned_discriminator() {
    // AV-630: the checked-in IDL carries the instruction with
    // discriminator
    // sha256("global:initialize_tiered_quorum")[..8]
    // = [234, 51, 72, 91, 211, 98, 149, 213] and the three
    // args.
    let idl = std::fs::read_to_string("../programs/escrow-vault/idl/escrow_vault.json")
        .expect("read checked-in IDL");
    assert!(
        idl.contains("\"name\": \"initialize_tiered_quorum\""),
        "checked-in IDL carries initialize_tiered_quorum"
    );
    assert!(
        idl.contains("[234, 51, 72, 91, 211, 98, 149, 213]"),
        "checked-in IDL pins the AV-630 discriminator"
    );
    for arg in [
        "{\"name\": \"attestors\", \"type\": {\"vec\": \"publicKey\"}}",
        "{\"name\": \"weights\", \"type\": {\"vec\": \"u64\"}}",
        "{\"name\": \"tiers\", \"type\": {\"vec\": {\"defined\": \"TierArg\"}}}",
    ] {
        assert!(idl.contains(arg), "checked-in IDL carries {arg}");
    }
}
