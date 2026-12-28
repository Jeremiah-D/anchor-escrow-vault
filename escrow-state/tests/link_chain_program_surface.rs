//! AV-643: funding-chain link on chain — `link_chain(escrow_id_a,
//! escrow_id_b)` exposes the AV-223 pure-logic `link_chain` as an
//! Anchor instruction (vault A mut + caller Signer; the downstream
//! vault B is not an account — the link is one-way and writes only
//! A, B carries no back-link). Until AV-643 an on-chain escrow
//! could never establish a chain link: the AV-223 family and its
//! gated release variants were dead surface on chain, and the
//! plain-release `ChainLinkActive` refusal was unreachable there.
//!
//! The transition semantics pinned here are unchanged: A must be
//! `Uninitialized`, party-only (a stranger — or an AV-104 operator
//! — is `Unauthorized`, the delegation slot never consulted), a
//! second link is `ChainLinkActive` (code 353; no unlink), a live
//! swap-linked A is refused, zero or self-referential ids are
//! `InvalidChainLink` (code 354), and a paused A fails fast before
//! the party check. B's partial-funding opt-in and state are not
//! judged at link time. Success emits `ChainLinked` on A
//! (from == to == `Uninitialized`, zero amounts, actor = caller),
//! mirroring `IndexedEscrow::link_chain_pair`.
//!
//! `program.rs` does not compile in this workspace, so the handler
//! / accounts / spec / IDL surface is pinned by source text (the
//! AV-636/639/641 precedent); the behavior cases run the pure
//! logic the handler delegates to.

use escrow_state::{
    link_chain, link_swap, Escrow, EscrowError, EscrowEventKind, EscrowState, IndexedEscrow,
    DELEGATION_SCOPE_RELEASE,
};

const INITIALIZER: [u8; 32] = [0xAA; 32];
const TAKER: [u8; 32] = [0xBB; 32];
const STRANGER: [u8; 32] = [0xCC; 32];
const OPERATOR: [u8; 32] = [0xDD; 32];
const PAUSE_AUTHORITY: [u8; 32] = [0xEE; 32];
const ID_A: [u8; 32] = [0xA1; 32];
const ID_B: [u8; 32] = [0xB1; 32];
const ID_C: [u8; 32] = [0xC1; 32];
const EXPIRES_AT: u64 = 1_800_000_000;
const FUND_AT: u64 = EXPIRES_AT - 3_600;

fn bare() -> Escrow {
    Escrow::initialize(INITIALIZER, TAKER, 1_000_000, EXPIRES_AT).unwrap()
}

#[test]
fn program_surface_handler_accounts_spec_and_idl_present() {
    // AV-643: the four surface pieces land together — handler and
    // accounts in program.rs, the spec entry in lib.rs, and the
    // checked-in IDL instruction with its pinned discriminator
    // (sha256("global:link_chain")[..8]).
    let program = std::fs::read_to_string("../programs/escrow-vault/src/program.rs")
        .expect("read program.rs");
    for needle in [
        "pub fn link_chain(",
        "ctx: Context<LinkChain>",
        "escrow_state::link_chain(",
        "escrow_state::EscrowEventKind::ChainLinked",
        "pub struct LinkChain<'info>",
        "pub vault_a: Account<'info, Vault>",
        "pub caller: Signer<'info>",
    ] {
        assert!(program.contains(needle), "program.rs carries {needle}");
    }
    // One-way: the LinkChain accounts carry no downstream vault.
    let accounts = program
        .split("pub struct LinkChain<'info>")
        .nth(1)
        .expect("LinkChain accounts")
        .split('}')
        .next()
        .expect("LinkChain body");
    assert!(
        !accounts.contains("vault_b"),
        "LinkChain has no vault_b account (B is not an account)"
    );

    let lib = std::fs::read_to_string("src/lib.rs").expect("read lib.rs");
    for needle in [
        "name: \"link_chain\"",
        "method: \"crate::link_chain\"",
        "sha256(\"global:link_chain\")[..8]",
    ] {
        assert!(lib.contains(needle), "spec carries {needle}");
    }

    let idl = std::fs::read_to_string("../programs/escrow-vault/idl/escrow_vault.json")
        .expect("read checked-in IDL");
    for needle in [
        "\"name\": \"link_chain\"",
        "[178, 131, 234, 187, 245, 235, 140, 101]",
        "{\"name\": \"escrow_id_a\", \"type\": {\"array\": [\"u8\", 32]}}",
        "{\"name\": \"escrow_id_b\", \"type\": {\"array\": [\"u8\", 32]}}",
    ] {
        assert!(idl.contains(needle), "checked-in IDL carries {needle}");
    }
}

#[test]
fn link_succeeds_reads_back_and_b_has_no_back_link() {
    // AV-643: the successful link — A's chain_link reads back as
    // B's id, A stays Uninitialized, and B (never an account in
    // the instruction) carries no back-link.
    let mut a = bare();
    let b = bare();
    link_chain(&mut a, INITIALIZER, ID_A, ID_B).unwrap();
    assert_eq!(a.chain_link(), Some(ID_B));
    assert_eq!(a.state(), EscrowState::Uninitialized);
    assert_eq!(b.chain_link(), None, "one-way: no back-link on B");

    // The taker is a party too — either party may establish it.
    let mut a2 = bare();
    link_chain(&mut a2, TAKER, ID_A, ID_B).unwrap();
    assert_eq!(a2.chain_link(), Some(ID_B));

    // The indexed wrapper emits ChainLinked on A: from == to ==
    // Uninitialized, zero amounts (the actor rides the history
    // ring, mirroring link_chain_pair).
    let mut indexed = IndexedEscrow::wrap(ID_A, bare());
    let before = indexed.events().len();
    IndexedEscrow::link_chain_pair(&mut indexed, INITIALIZER, ID_A, ID_B, FUND_AT).unwrap();
    assert_eq!(indexed.inner().chain_link(), Some(ID_B));
    assert_eq!(indexed.events().len(), before + 1);
    let event = indexed.events().last().expect("ChainLinked event");
    assert_eq!(event.kind, EscrowEventKind::ChainLinked);
    assert_eq!(event.from, EscrowState::Uninitialized);
    assert_eq!(event.to, EscrowState::Uninitialized);
    assert_eq!(event.amounts.payout, 0);
    assert_eq!(event.amounts.fee, 0);
    assert_eq!(event.amounts.refund, 0);
    assert_eq!(event.at, FUND_AT);
}

#[test]
fn stranger_and_operator_are_unauthorized_unwritten() {
    // AV-643: party-only — a stranger hears Unauthorized, and so
    // does a live AV-104 operator (the delegation slot is never
    // consulted on chain ops). The link stays unwritten.
    let mut a = bare();
    assert_eq!(
        link_chain(&mut a, STRANGER, ID_A, ID_B),
        Err(EscrowError::Unauthorized)
    );
    assert_eq!(a.chain_link(), None);

    let mut a = bare();
    a.delegate_authority(INITIALIZER, OPERATOR, DELEGATION_SCOPE_RELEASE)
        .unwrap();
    assert_eq!(
        link_chain(&mut a, OPERATOR, ID_A, ID_B),
        Err(EscrowError::Unauthorized),
        "an operator never establishes a chain"
    );
    assert_eq!(a.chain_link(), None);
}

#[test]
fn funded_a_refuses_link() {
    // AV-643: linking is a pre-fund setup step — a Funded A hears
    // InvalidStateTransition and keeps no link.
    let mut a = bare();
    a.fund(INITIALIZER, FUND_AT).unwrap();
    assert_eq!(a.state(), EscrowState::Funded);
    assert_eq!(
        link_chain(&mut a, INITIALIZER, ID_A, ID_B),
        Err(EscrowError::InvalidStateTransition)
    );
    assert_eq!(a.chain_link(), None);
}

#[test]
fn repeat_link_is_chain_link_active() {
    // AV-643: one chain per escrow, no unlink — a second link
    // (even naming a different downstream) is ChainLinkActive
    // (code 353) and the original link stands.
    let mut a = bare();
    link_chain(&mut a, INITIALIZER, ID_A, ID_B).unwrap();
    assert_eq!(
        link_chain(&mut a, INITIALIZER, ID_A, ID_C),
        Err(EscrowError::ChainLinkActive)
    );
    assert_eq!(EscrowError::ChainLinkActive.code(), 353);
    assert_eq!(a.chain_link(), Some(ID_B), "the first link stands");
}

#[test]
fn live_swap_linked_a_refuses_chain() {
    // AV-643: one escrow, one settlement linkage — a live
    // swap-linked A cannot also divert its settlement down a
    // chain.
    let mut a = bare();
    let mut mirror = Escrow::initialize(TAKER, INITIALIZER, 1_000_000, EXPIRES_AT).unwrap();
    link_swap(&mut a, &mut mirror, INITIALIZER, ID_A, ID_C, 1_000_000, 1_000_000).unwrap();
    assert_eq!(
        link_chain(&mut a, INITIALIZER, ID_A, ID_B),
        Err(EscrowError::SwapLinkActive)
    );
    assert_eq!(a.chain_link(), None);
}

#[test]
fn zero_and_self_ids_are_invalid_chain_link() {
    // AV-643: a zero id is a link to nowhere and a duplicate id
    // is a self-link — both InvalidChainLink (code 354), link
    // unwritten.
    let mut a = bare();
    assert_eq!(
        link_chain(&mut a, INITIALIZER, [0u8; 32], ID_B),
        Err(EscrowError::InvalidChainLink)
    );
    assert_eq!(
        link_chain(&mut a, INITIALIZER, ID_A, [0u8; 32]),
        Err(EscrowError::InvalidChainLink)
    );
    assert_eq!(
        link_chain(&mut a, INITIALIZER, ID_A, ID_A),
        Err(EscrowError::InvalidChainLink)
    );
    assert_eq!(EscrowError::InvalidChainLink.code(), 354);
    assert_eq!(a.chain_link(), None);
}

#[test]
fn paused_a_fails_fast_before_party_check() {
    // AV-643: the pause guard runs first — even a stranger hears
    // Paused, never Unauthorized, and a party hears the same.
    let mut a = bare()
        .with_pause_authority(PAUSE_AUTHORITY)
        .unwrap();
    a.pause(PAUSE_AUTHORITY, None).unwrap();
    assert_eq!(
        link_chain(&mut a, STRANGER, ID_A, ID_B),
        Err(EscrowError::Paused),
        "pause precedes the party check"
    );
    assert_eq!(
        link_chain(&mut a, INITIALIZER, ID_A, ID_B),
        Err(EscrowError::Paused)
    );
    assert_eq!(a.chain_link(), None);
}
