//! Funding chains (AV-223): one-way sequential funding — A → B.
//!
//! A chain links one upstream escrow A to one downstream escrow B so
//! that A's settlement funds B in order: when A releases, the taker
//! payout is diverted to B up to B's remaining funding need, and any
//! remainder follows A's normal release path to A's taker. This is
//! the one-way counterpart to AV-105's bilateral atomic swap
//! (`link_swap` settles two mirrored legs as one unit; a chain funds
//! one downstream leg from one upstream settlement, never the reverse).
//!
//! Design:
//! - The link is established only while A is `Uninitialized`
//!   (linking is a pre-fund setup step, like the AV-105 link and the
//!   `with_*` builders): [`link_chain`] records B's escrow id on A
//!   (`Escrow::chain_link`). The link is one-way — B carries no
//!   back-link, and B's own settlement paths are untouched.
//! - The downstream must opt into installment funding
//!   ([`Escrow::with_partial_funding`], AV-220): chain deposits
//!   accumulate in B's `funded_total` via the AV-220 accumulation
//!   math, so B stays `Uninitialized` while under-funded (pending
//!   funding) and flips to `Funded` exactly when the installments
//!   sum to B's declared amount. A downstream that funds single-shot
//!   (plain `fund`) cannot receive installments —
//!   [`release_chain`] refuses it with
//!   [`EscrowError::InvalidPartialFunding`] before A releases
//!   anything, so a mismatched downstream never strands a release.
//! - The funding leg reuses the `fund` check order (AV-223):
//!   pause, then reentrancy, then the partial-funding gate, the
//!   fundable-state gate, and the amount math — the same gates
//!   [`Escrow::fund_partial`] applies, minus its FUND-authority
//!   check: a chain deposit is pre-authorized by the link itself
//!   (established by A's party at [`link_chain`] time), and the
//!   release leg already passed A's own release authority inside
//!   [`Escrow::release`]. Re-checking B's initializer key here would
//!   demand a signature the chain settlement does not have.
//! - A live chain link makes A settle only through
//!   [`release_chain`]: a plain [`Escrow::release`] on a live-linked
//!   A refuses with [`EscrowError::ChainLinkActive`] (the AV-105
//!   single-side refusal, applied one-way). The link persists
//!   through A's terminal states as the audit trail — except when A
//!   itself terminates by cancel / expiry / dispute settlement:
//!   those paths *break* the chain (clear `chain_link`, see the
//!   `Escrow::cancel` / `expire_cancel_locked` / `resolve` notes)
//!   and no B funding ever happens for them. The break is audited
//!   as [`EscrowEventKind::ChainBroken`] by the indexer layer (see
//!   `events::IndexedEscrow::emit_chain_broken`).
//! - [`release_chain`] is atomic via the AV-105 dry-run pattern: a
//!   dry run on copies (link stripped on A's copy) computes the
//!   diversion and funds B's copy; any failure returns with both
//!   originals untouched. The real run then repeats the identical
//!   calls, which cannot fail after a passing dry run.
//! - The AV-602 [`release_chain_twap_gated`] slots A's pair-level
//!   TWAP gate check into the state/config position — after
//!   pause → party → link, before the dry run — so the pair order
//!   is never disturbed. Only A is gated: B receives funding, it
//!   does not release, so B's own gate (if any) is not evaluated
//!   on the funding leg. The AV-603 [`release_chain_price_gated`]
//!   is the AV-113 spot-price counterpart for an A carrying only
//!   a price gate, in the same pair-level position; when A
//!   carries both gates the TWAP variant decides (TWAP > price >
//!   plain) and the price gate is not separately evaluated. The
//!   AV-607 [`release_chain_slot_gated`] is the AV-116 slot-lock
//!   counterpart in the same position, likewise judging only A.
//! - A downstream that is already full (`Funded`, funded_total ==
//!   amount) or terminal settles nothing into B: the diversion is
//!   zero and the whole payout follows A's normal release path.
//!   Mint compatibility between the two legs is the Anchor layer's
//!   job (it moves the actual tokens); this pure-logic layer tracks
//!   amounts only, like the swap pair ops.
//!
//! [`Escrow::release`]: super::Escrow::release
//! [`Escrow::fund_partial`]: super::Escrow::fund_partial
//! [`Escrow::with_partial_funding`]: super::Escrow::with_partial_funding
//! [`EscrowEventKind::ChainBroken`]: super::EscrowEventKind::ChainBroken

use super::{partial_fund, Escrow, EscrowError, EscrowState, PriceFeed, SlotClock};

/// Serialized length of the chain-link region in `VAULT_FIELDS`:
/// `Option<[u8; 32]>` = 1-byte Borsh discriminant + the 32-byte
/// downstream escrow id. The region is always reserved (zeroed when
/// `None`) so `link_chain` writes in place — same treatment as
/// `swap_link` / `arbiter` / `mint` / `refund_to` / `rent_payer`.
pub const CHAIN_LINK_REGION_LEN: usize = 1 + 32;

/// Outcome of [`release_chain`]: the split of A's taker payout
/// between A's taker and the downstream funding leg.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainRelease {
    /// What A's taker actually receives: the release payout minus
    /// the diverted funding leg (the full payout when B took nothing).
    pub taker_payout: u64,
    /// What landed in B's `funded_total` this call (`0` when B was
    /// already full or terminal).
    pub downstream_funding: u64,
    /// B's cumulative `funded_total` after this call.
    pub downstream_funded_total: u64,
    /// B's state after this call (`Funded` exactly when the chain
    /// completed B's funding).
    pub downstream_state: EscrowState,
}

/// True when `caller` is one of the two parties of the escrow — the
/// pair-op authority gate, mirroring `swap::is_party`. AV-104
/// operators are deliberately *not* consulted: chain ops are
/// party-only.
fn is_party(escrow: &Escrow, caller: [u8; 32]) -> bool {
    let (initializer, taker) = (escrow.initializer(), escrow.taker());
    caller == initializer || caller == taker
}

/// Link escrow A to downstream escrow B as a funding chain (AV-223).
///
/// On success `a.chain_link == Some(escrow_id_b)`. Gate order: pause
/// on A, then party authority, then state, then existing links, then
/// ids — mirroring [`link_swap`](super::link_swap) minus the mirrored
/// parties / mirrored amounts (a chain is one-way, so B's parties and
/// amount are not A's business at link time).
///
/// Rejections: [`EscrowError::Paused`] (A paused),
/// [`EscrowError::Unauthorized`] (caller is neither party of A),
/// [`EscrowError::InvalidStateTransition`] (A not `Uninitialized`),
/// [`EscrowError::ChainLinkActive`] (A already chain-linked),
/// [`EscrowError::SwapLinkActive`] (A already live swap-linked — one
/// escrow, one settlement linkage), [`EscrowError::InvalidChainLink`]
/// (zero or duplicate ids).
pub fn link_chain(
    a: &mut Escrow,
    caller: [u8; 32],
    escrow_id_a: [u8; 32],
    escrow_id_b: [u8; 32],
) -> Result<(), EscrowError> {
    // AV-46: pause guard first — a paused escrow fails fast, before
    // the authority check.
    a.require_not_paused()?;
    // Party-only: the chain diverts A's settlement, so only A's
    // parties may establish it; an AV-104 operator is Unauthorized.
    if !is_party(a, caller) {
        return Err(EscrowError::Unauthorized);
    }
    // Linking is a pre-fund setup step, like the `with_*` builders.
    if a.state() != EscrowState::Uninitialized {
        return Err(EscrowError::InvalidStateTransition);
    }
    // No double link: one chain per escrow, and there is no unlink —
    // the link persists as the audit trail once A settles, and only
    // A's own terminal cancel / expiry / dispute paths break it.
    if a.chain_link().is_some() {
        return Err(EscrowError::ChainLinkActive);
    }
    // A live swap-linked escrow settles only through the pair path —
    // it cannot also divert its settlement down a chain.
    a.require_no_live_swap_link()?;
    // Partner ids are caller-supplied (the escrow has no id field): a
    // zero id is a link to nowhere, a duplicate id is a self-link.
    if escrow_id_a == [0u8; 32] || escrow_id_b == [0u8; 32] || escrow_id_a == escrow_id_b {
        return Err(EscrowError::InvalidChainLink);
    }
    a.chain_link = Some(escrow_id_b);
    Ok(())
}

/// Break A's chain link (AV-223): clears `chain_link` and returns the
/// downstream id it held (`None` when A was unlinked). Called by the
/// terminal cancel / expiry / dispute paths on A — a broken chain
/// never funds B — and by the Anchor layer when it observes a break.
/// The break itself is audited as `ChainBroken` by the indexer layer.
pub fn break_chain(a: &mut Escrow) -> Option<[u8; 32]> {
    a.chain_link.take()
}

/// Fund the downstream leg of a chain (AV-223): the `fund_partial`
/// state effects without its FUND-authority check (see the module
/// docs — the link is the authorization). Check order mirrors
/// `fund_partial`: scheduled auto-recovery, pause, reentrancy,
/// partial-funding gate, fundable state, amount math.
fn apply_chain_funding(b: &mut Escrow, deposit: u64, now: u64) -> Result<u64, EscrowError> {
    // AV-133: scheduled auto-recovery first, like `fund_partial`.
    b.try_auto_unpause(now);
    b.require_not_paused()?;
    b.require_not_reentrant()?;
    if !b.partial_funding() {
        return Err(EscrowError::InvalidPartialFunding);
    }
    match b.state() {
        EscrowState::Uninitialized if !b.dual_sig_required() => {}
        EscrowState::Activated => {}
        _ => return Err(EscrowError::InvalidStateTransition),
    }
    let new_funded = partial_fund(b.funded_total(), deposit, b.amount())?;
    b.funded_total = new_funded;
    if new_funded == b.amount() {
        b.state = EscrowState::Funded;
        // Anchor the clocks exactly like `fund` (AV-64/AV-107).
        b.fund_at = now;
        b.interest_accrual_base = now;
    }
    b.touch_deadman_clock(now);
    Ok(new_funded)
}

/// Release A and divert the taker payout into B up to B's remaining
/// funding need (AV-223).
///
/// `caller` must be a party of A (the pair gate); the release itself
/// runs under A's initializer, mirroring `release_swap` (each leg
/// settles under its own initializer). `payout_to` is A's taker
/// destination for the remainder — the Anchor layer sends
/// `taker_payout` there and `downstream_funding` to B's vault.
///
/// Returns [`ChainRelease`]: the taker remainder, the funded leg,
/// and B's post-call funding state. A downstream that is already
/// full or terminal takes `0` and the whole payout goes to A's taker;
/// a downstream that is not partial-funding refuses the whole call
/// with `InvalidPartialFunding` (dry-run atomicity: A releases
/// nothing). A missing or mismatched link is `InvalidChainLink`.
///
/// Note: A's gates are not evaluated on this path itself — when
/// A has an AV-128 TWAP gate configured the caller routes
/// through [`release_chain_twap_gated`] (AV-602), and when A
/// carries only an AV-113 price gate through
/// [`release_chain_price_gated`] (AV-603), so a gated upstream
/// cannot settle around its market condition by diverting its
/// payout down the chain. Likewise A's AV-116 slot lock: the
/// caller routes through [`release_chain_slot_gated`]
/// (AV-607), so a slot-locked upstream cannot fund the
/// downstream before its unlock slot.
#[allow(clippy::too_many_arguments)]
pub fn release_chain(
    a: &mut Escrow,
    b: &mut Escrow,
    caller: [u8; 32],
    escrow_id_a: [u8; 32],
    escrow_id_b: [u8; 32],
    now: u64,
    amount: u64,
    mint: Option<[u8; 32]>,
    payout_to: [u8; 32],
) -> Result<ChainRelease, EscrowError> {
    a.require_not_paused()?;
    b.require_not_paused()?;
    // Party-only: an AV-104 operator is Unauthorized — the delegation
    // slot is never consulted on pair ops.
    if !is_party(a, caller) {
        return Err(EscrowError::Unauthorized);
    }
    // The link must name exactly this downstream: a missing link or
    // a link to another escrow is a mislabeled chain.
    match a.chain_link() {
        Some(link) if link == escrow_id_b => {}
        _ => return Err(EscrowError::InvalidChainLink),
    }
    if escrow_id_a == [0u8; 32] || escrow_id_b == [0u8; 32] || escrow_id_a == escrow_id_b {
        return Err(EscrowError::InvalidChainLink);
    }
    let auth_a = a.initializer();
    // Phase 1 — dry run on copies with the link stripped (the
    // single-side refusal trips on a live link, so the copy runs
    // link-free). `Escrow` is `Copy`, so the originals are untouched
    // whatever the dry run decides.
    let mut dry_a = *a;
    let mut dry_b = *b;
    dry_a.chain_link = None;
    let (payout, _fee) = dry_a.release(auth_a, now, amount, mint, payout_to)?;
    // The diversion: only a partial-funding downstream in a fundable
    // state with room left takes funds; a full or terminal downstream
    // takes zero (its whole payout follows A's normal path). A
    // downstream in a fundable state that never opted into
    // partial funding cannot receive installments at all — refusing
    // the whole call here (dry-run atomicity: A releases nothing)
    // instead of silently settling everything to A's taker.
    let fundable = (dry_b.state() == EscrowState::Uninitialized && !dry_b.dual_sig_required())
        || dry_b.state() == EscrowState::Activated;
    if fundable && !dry_b.partial_funding() {
        return Err(EscrowError::InvalidPartialFunding);
    }
    let remaining = if fundable && dry_b.partial_funding() && dry_b.funded_total() < dry_b.amount() {
        dry_b.amount() - dry_b.funded_total()
    } else {
        0
    };
    let diversion = payout.min(remaining);
    if diversion > 0 {
        apply_chain_funding(&mut dry_b, diversion, now)?;
    }
    // Phase 2 — the real run: the dry run passed on identical inputs
    // and identical state, so these calls cannot fail; the link is
    // taken and restored around the release (it persists as the audit
    // trail — enforcement applies only to non-terminal states, and a
    // partially-released A keeps its chain for the next release).
    let link = a.chain_link.take();
    let real = a.release(auth_a, now, amount, mint, payout_to);
    a.chain_link = link;
    let (real_payout, _real_fee) = real?;
    debug_assert_eq!(real_payout, payout);
    if diversion > 0 {
        apply_chain_funding(b, diversion, now)?;
    }
    Ok(ChainRelease {
        taker_payout: real_payout - diversion,
        downstream_funding: diversion,
        downstream_funded_total: b.funded_total(),
        downstream_state: b.state(),
    })
}

/// Release A through the AV-128 TWAP price gate and divert the
/// taker payout into B (AV-602; mirrors [`release_chain`]). Only
/// the upstream leg is judged: A's gate is evaluated against
/// `feed`, while B carries no gate on this path — B receives
/// funding, it does not release, so even a TWAP gate configured
/// on B is not evaluated on the funding leg (it will judge B's
/// own eventual release). An A with no TWAP gate configured is a
/// `require_twap_gate` no-op (the feed is never read, so a dark
/// feed cannot block an ungated chain), making the ungated call
/// exactly `release_chain`. `now_slot` is the current Solana slot
/// (on-chain: the clock sysvar — never an instruction param) and
/// doubles as the window's right edge.
///
/// Ordering (explicit, AV-602): the pair-level gates run *before*
/// the two-phase dry run, in the pair op's established check
/// order — pause (both vaults) → party authority → chain link →
/// A's TWAP gate → the [`release_chain`] dry run and real run
/// unchanged. This deliberately differs from the single-side
/// gate-first entry points
/// ([`Escrow::release_twap_gated`](super::Escrow::release_twap_gated)
/// and the AV-597/598/600 twins), where the gate answers before
/// pause and authority, and mirrors the AV-601 pair ordering: a
/// pair op first proves the caller is a party to a genuinely
/// linked chain, and only then judges that chain's market
/// condition — a stranger, a paused vault, or a mismatched link
/// hears `Unauthorized` / `Paused` / `InvalidChainLink`, never a
/// gate verdict on escrows they have no standing in, and no
/// oracle read is spent on them. What the gate still precedes is
/// everything that could move funds: an unsatisfied, stale, dark,
/// or thin-history gate is
/// [`EscrowError::TwapGateNotSatisfied`] (code 186) with both
/// escrows bit-identical — B's funding leg never happens — and
/// the link intact, so the same chain release retries once the
/// window average holds. A single-point spike cannot unlock the
/// upstream leg around the manipulation-resistant condition, and
/// the diversion cannot launder a gated release into downstream
/// funding.
///
/// Dual-gate priority (explicit, AV-602): when A carries both an
/// AV-128 TWAP gate and an AV-113 price gate, the caller routes
/// here (TWAP > price > plain) and A's price gate is *not*
/// separately evaluated on the chain
/// path, mirroring AV-597/598/600/601: the window average is the
/// stricter, manipulation-resistant condition, so it alone
/// decides the chain. Once the gate passes, the diversion and
/// partial-funding refusal semantics apply exactly as in
/// [`release_chain`] — a full or terminal downstream still takes
/// zero, and a non-partial-funding downstream still refuses the
/// whole call atomically. The refund direction is deliberately
/// ungated: A's cancel / expiry / dispute paths break the chain
/// with no price condition, so a party can always unwind — the
/// gate guards settlement, never the exit.
#[allow(clippy::too_many_arguments)]
pub fn release_chain_twap_gated(
    a: &mut Escrow,
    b: &mut Escrow,
    caller: [u8; 32],
    escrow_id_a: [u8; 32],
    escrow_id_b: [u8; 32],
    now: u64,
    now_slot: u64,
    amount: u64,
    mint: Option<[u8; 32]>,
    payout_to: [u8; 32],
    feed: &dyn PriceFeed,
) -> Result<ChainRelease, EscrowError> {
    // Pair-level order first (pause → party → link), exactly as
    // `release_chain`: only a party to a verified chain reaches
    // the market-condition check below.
    a.require_not_paused()?;
    b.require_not_paused()?;
    if !is_party(a, caller) {
        return Err(EscrowError::Unauthorized);
    }
    match a.chain_link() {
        Some(link) if link == escrow_id_b => {}
        _ => return Err(EscrowError::InvalidChainLink),
    }
    if escrow_id_a == [0u8; 32] || escrow_id_b == [0u8; 32] || escrow_id_a == escrow_id_b {
        return Err(EscrowError::InvalidChainLink);
    }
    // A's TWAP gate (a no-op when ungated — the feed is never
    // read). Failure rejects the whole chain before the dry run,
    // with both originals untouched and the link intact. B is
    // deliberately not gated: funding is not a release.
    a.require_twap_gate(feed, now, now_slot)?;
    // Gate passed: the original two-phase atomic semantics apply
    // unchanged (the repeated pause / party / link checks inside
    // are pure and cannot newly fail).
    release_chain(
        a,
        b,
        caller,
        escrow_id_a,
        escrow_id_b,
        now,
        amount,
        mint,
        payout_to,
    )
}

/// Release A through the AV-113 spot price gate and divert the
/// taker payout into B (AV-603; mirrors [`release_chain`]).
/// Only the upstream leg is judged: A's price gate is evaluated
/// against `feed`, while B carries no gate on this path — B
/// receives funding, it does not release, so even a price gate
/// configured on B is not evaluated on the funding leg (it will
/// judge B's own eventual release). An A with no price gate
/// configured is a `require_price_gate` no-op (the feed is
/// never read, so a dark feed cannot block an ungated chain),
/// making the ungated call exactly `release_chain`.
///
/// Ordering (explicit, AV-603): identical to the AV-602 TWAP
/// variant — the pair-level gates run *before* the two-phase
/// dry run, in the pair op's established check order: pause
/// (both vaults) → party authority → chain link → A's price
/// gate → the [`release_chain`] dry run and real run unchanged.
/// A stranger, a paused vault, or a mismatched link hears
/// `Unauthorized` / `Paused` / `InvalidChainLink`, never a gate
/// verdict on escrows they have no standing in, and no oracle
/// read is spent on them. What the gate still precedes is
/// everything that could move funds: an unsatisfied, stale, or
/// dark gate is [`EscrowError::PriceGateNotSatisfied`] (code
/// 175) with both escrows bit-identical — B's funding leg never
/// happens — and the link intact, so the same chain release
/// retries once the spot price holds.
///
/// Dual-gate priority (explicit, AV-603): when A carries both
/// an AV-128 TWAP gate and an AV-113 price gate, the caller
/// routes through [`release_chain_twap_gated`] instead (TWAP >
/// price > plain) and the price gate is not separately
/// evaluated; this variant is for a price-only A. Once the gate
/// passes, the diversion and partial-funding refusal semantics
/// apply exactly as in [`release_chain`] — a full or terminal
/// downstream still takes zero, and a non-partial-funding
/// downstream still refuses the whole call atomically. The
/// refund direction is deliberately ungated: A's cancel /
/// expiry / dispute paths break the chain with no price
/// condition, so a party can always unwind — the gate guards
/// settlement, never the exit.
#[allow(clippy::too_many_arguments)]
pub fn release_chain_price_gated(
    a: &mut Escrow,
    b: &mut Escrow,
    caller: [u8; 32],
    escrow_id_a: [u8; 32],
    escrow_id_b: [u8; 32],
    now: u64,
    amount: u64,
    mint: Option<[u8; 32]>,
    payout_to: [u8; 32],
    feed: &dyn PriceFeed,
) -> Result<ChainRelease, EscrowError> {
    // Pair-level order first (pause → party → link), exactly as
    // `release_chain`: only a party to a verified chain reaches
    // the market-condition check below.
    a.require_not_paused()?;
    b.require_not_paused()?;
    if !is_party(a, caller) {
        return Err(EscrowError::Unauthorized);
    }
    match a.chain_link() {
        Some(link) if link == escrow_id_b => {}
        _ => return Err(EscrowError::InvalidChainLink),
    }
    if escrow_id_a == [0u8; 32] || escrow_id_b == [0u8; 32] || escrow_id_a == escrow_id_b {
        return Err(EscrowError::InvalidChainLink);
    }
    // A's price gate (a no-op when ungated — the feed is never
    // read). Failure rejects the whole chain before the dry run,
    // with both originals untouched and the link intact. B is
    // deliberately not gated: funding is not a release.
    a.require_price_gate(feed, now)?;
    // Gate passed: the original two-phase atomic semantics apply
    // unchanged (the repeated pause / party / link checks inside
    // are pure and cannot newly fail).
    release_chain(
        a,
        b,
        caller,
        escrow_id_a,
        escrow_id_b,
        now,
        amount,
        mint,
        payout_to,
    )
}

/// Release A through the AV-116 slot-based relative timelock
/// and divert the taker payout into B (AV-607; mirrors
/// [`release_chain`]). Only the upstream leg is judged: A's
/// slot gate is evaluated against `clock` via the single
/// predicate [`Escrow::is_slot_unlock_eligible`], while B
/// carries no gate on this path — B receives funding, it
/// does not release, so even a slot lock configured on B is
/// not evaluated on the funding leg (it will judge B's own
/// eventual release). An A with no slot lock configured is a
/// predicate no-op, making the ungated call exactly
/// `release_chain` at any slot.
///
/// Ordering (explicit, AV-607): identical to the AV-602/603
/// market-gate variants — the pair-level gate runs *before*
/// the two-phase dry run, in the pair op's established check
/// order: pause (both vaults) → party authority → chain link
/// → A's slot gate → the [`release_chain`] dry run and real
/// run unchanged. A stranger, a paused vault, or a mismatched
/// link hears `Unauthorized` / `Paused` / `InvalidChainLink`,
/// never a gate verdict on escrows they have no standing in.
/// What the gate still precedes is everything that could
/// move funds: a still-locked A is
/// [`EscrowError::TimelockNotReached`] (code 118) with both
/// escrows bit-identical — B's funding leg never happens —
/// and the link intact, so the same chain release retries
/// once A's unlock slot (`fund_slot + slot_timelock_slots`)
/// arrives, and the diversion cannot launder a slot-locked
/// release into downstream funding. Once the gate passes, the
/// diversion and partial-funding refusal semantics apply
/// exactly as in [`release_chain`] — a full or terminal
/// downstream still takes zero, and a non-partial-funding
/// downstream still refuses the whole call atomically. The
/// refund direction is deliberately ungated: A's cancel /
/// expiry / dispute paths break the chain with no slot
/// condition, so a party can always unwind — the gate guards
/// settlement, never the exit. There is no Anchor
/// `release_chain` instruction yet, so the gate is enforced
/// at this entry point, which any future handler must route
/// through (evaluating the slot check at the clock sysvar
/// slot, never an instruction param, before any TWAP/price
/// routing so the slot lock composes with either market
/// gate).
#[allow(clippy::too_many_arguments)]
pub fn release_chain_slot_gated(
    a: &mut Escrow,
    b: &mut Escrow,
    caller: [u8; 32],
    escrow_id_a: [u8; 32],
    escrow_id_b: [u8; 32],
    now: u64,
    amount: u64,
    mint: Option<[u8; 32]>,
    payout_to: [u8; 32],
    clock: &dyn SlotClock,
) -> Result<ChainRelease, EscrowError> {
    // Pair-level order first (pause → party → link), exactly as
    // `release_chain`: only a party to a verified chain reaches
    // the slot check below.
    a.require_not_paused()?;
    b.require_not_paused()?;
    if !is_party(a, caller) {
        return Err(EscrowError::Unauthorized);
    }
    match a.chain_link() {
        Some(link) if link == escrow_id_b => {}
        _ => return Err(EscrowError::InvalidChainLink),
    }
    if escrow_id_a == [0u8; 32] || escrow_id_b == [0u8; 32] || escrow_id_a == escrow_id_b {
        return Err(EscrowError::InvalidChainLink);
    }
    // A's slot gate (a no-op when unlocked). Failure rejects the
    // whole chain before the dry run, with both originals
    // untouched and the link intact. B is deliberately not
    // gated: funding is not a release.
    if !a.is_slot_unlock_eligible(clock.slot()) {
        return Err(EscrowError::TimelockNotReached);
    }
    // Gate passed: the original two-phase atomic semantics apply
    // unchanged (the repeated pause / party / link checks inside
    // are pure and cannot newly fail).
    release_chain(
        a,
        b,
        caller,
        escrow_id_a,
        escrow_id_b,
        now,
        amount,
        mint,
        payout_to,
    )
}

#[cfg(test)]
mod chain_tests {
    use super::super::{link_swap, Escrow};
    use super::*;

    const ALICE: [u8; 32] = [0xAA; 32];
    const BOB: [u8; 32] = [0xBB; 32];
    const CAROL: [u8; 32] = [0xCC; 32];
    const DAVE: [u8; 32] = [0xDD; 32];
    const MALLORY: [u8; 32] = [0xEE; 32];
    const ID_A: [u8; 32] = [0xA1; 32];
    const ID_B: [u8; 32] = [0xB2; 32];
    const EXPIRES_AT: u64 = 1_800_000_000;
    const T0: u64 = 1_700_000_000;

    /// A is ALICE→BOB of 1_000; B is CAROL→DAVE of `b_amount` with
    /// partial funding enabled, unlinked and unfunded.
    fn setup(b_amount: u64) -> (Escrow, Escrow) {
        let a = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT).unwrap();
        let b = Escrow::initialize(CAROL, DAVE, b_amount, EXPIRES_AT)
            .unwrap()
            .with_partial_funding()
            .unwrap();
        (a, b)
    }

    fn linked_funded_a(b_amount: u64) -> (Escrow, Escrow) {
        let (mut a, b) = setup(b_amount);
        link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
        a.fund(ALICE, T0).unwrap();
        (a, b)
    }

    #[test]
    fn link_chain_records_the_downstream_id() {
        let (mut a, _b) = setup(600);
        link_chain(&mut a, BOB, ID_A, ID_B).unwrap();
        assert_eq!(a.chain_link(), Some(ID_B));
    }

    #[test]
    fn link_chain_rejects_stranger_non_uninitialized_double_and_bad_ids() {
        let (mut a, _b) = setup(600);
        assert_eq!(
            link_chain(&mut a, MALLORY, ID_A, ID_B),
            Err(EscrowError::Unauthorized)
        );
        assert_eq!(a.chain_link(), None);
        a.fund(ALICE, T0).unwrap();
        assert_eq!(
            link_chain(&mut a, ALICE, ID_A, ID_B),
            Err(EscrowError::InvalidStateTransition)
        );
        let (mut c, _d) = setup(600);
        link_chain(&mut c, ALICE, ID_A, ID_B).unwrap();
        assert_eq!(
            link_chain(&mut c, ALICE, ID_A, ID_B),
            Err(EscrowError::ChainLinkActive)
        );
        let (mut e, _f) = setup(600);
        assert_eq!(
            link_chain(&mut e, ALICE, [0u8; 32], ID_B),
            Err(EscrowError::InvalidChainLink)
        );
        assert_eq!(
            link_chain(&mut e, ALICE, ID_A, ID_A),
            Err(EscrowError::InvalidChainLink)
        );
    }

    #[test]
    fn link_chain_rejects_a_live_swap_link() {
        let mut a = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT).unwrap();
        let mut b = Escrow::initialize(BOB, ALICE, 1_000, EXPIRES_AT).unwrap();
        link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 1_000).unwrap();
        assert_eq!(
            link_chain(&mut a, ALICE, ID_A, ID_B),
            Err(EscrowError::SwapLinkActive)
        );
    }

    #[test]
    fn plain_release_refuses_a_live_chain_link() {
        let (mut a, _b) = linked_funded_a(600);
        assert_eq!(
            a.release(ALICE, T0, 1_000, None, BOB),
            Err(EscrowError::ChainLinkActive)
        );
    }

    #[test]
    fn release_chain_funds_the_downstream_to_completion() {
        let (mut a, mut b) = linked_funded_a(600);
        let out = release_chain(&mut a, &mut b, ALICE, ID_A, ID_B, T0, 1_000, None, BOB).unwrap();
        assert_eq!(out.downstream_funding, 600);
        assert_eq!(out.taker_payout, 400);
        assert_eq!(out.downstream_funded_total, 600);
        assert_eq!(out.downstream_state, EscrowState::Funded);
        assert_eq!(b.funded_total(), 600);
        assert_eq!(b.state(), EscrowState::Funded);
        // The chain link persists as the audit trail after settlement.
        assert_eq!(a.chain_link(), Some(ID_B));
    }

    #[test]
    fn release_chain_accumulates_a_partial_downstream_installment() {
        let (mut a, mut b) = linked_funded_a(1_500);
        let out = release_chain(&mut a, &mut b, ALICE, ID_A, ID_B, T0, 1_000, None, BOB).unwrap();
        assert_eq!(out.downstream_funding, 1_000);
        assert_eq!(out.taker_payout, 0);
        assert_eq!(out.downstream_funded_total, 1_000);
        // Under-funded: still pending funding, not Funded.
        assert_eq!(out.downstream_state, EscrowState::Uninitialized);
        assert_eq!(b.state(), EscrowState::Uninitialized);
        // A second upstream settlement completes it.
        let mut a2 = Escrow::initialize(ALICE, BOB, 500, EXPIRES_AT).unwrap();
        link_chain(&mut a2, ALICE, ID_A, ID_B).unwrap();
        a2.fund(ALICE, T0).unwrap();
        let out2 = release_chain(&mut a2, &mut b, ALICE, ID_A, ID_B, T0, 500, None, BOB).unwrap();
        assert_eq!(out2.downstream_funding, 500);
        assert_eq!(out2.downstream_state, EscrowState::Funded);
    }

    #[test]
    fn release_chain_diverts_only_the_remaining_need() {
        let (mut a, mut b) = linked_funded_a(600);
        b.fund_partial(CAROL, 500, T0).unwrap();
        let out = release_chain(&mut a, &mut b, ALICE, ID_A, ID_B, T0, 400, None, BOB).unwrap();
        assert_eq!(out.downstream_funding, 100);
        assert_eq!(out.taker_payout, 300);
        assert_eq!(out.downstream_state, EscrowState::Funded);
    }

    #[test]
    fn release_chain_skips_a_full_or_terminal_downstream() {
        // Full: B already funded to completion by its own installments.
        let (mut a, mut b) = linked_funded_a(600);
        b.fund_partial(CAROL, 600, T0).unwrap();
        assert_eq!(b.state(), EscrowState::Funded);
        let out = release_chain(&mut a, &mut b, ALICE, ID_A, ID_B, T0, 1_000, None, BOB).unwrap();
        assert_eq!(out.downstream_funding, 0);
        assert_eq!(out.taker_payout, 1_000);
        assert_eq!(out.downstream_funded_total, 600);
        // Terminal: B cancelled after its own funding is impossible
        // here (cancel needs Funded); use a fresh cancelled B instead.
        let (mut a2, mut b2) = linked_funded_a(600);
        b2.fund_partial(CAROL, 600, T0).unwrap();
        b2.cancel(CAROL, None, CAROL, T0).unwrap();
        assert!(b2.state().is_terminal());
        let out2 = release_chain(&mut a2, &mut b2, ALICE, ID_A, ID_B, T0, 1_000, None, BOB).unwrap();
        assert_eq!(out2.downstream_funding, 0);
        assert_eq!(out2.taker_payout, 1_000);
    }

    #[test]
    fn release_chain_refuses_a_non_partial_downstream_atomically() {
        let mut a = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT).unwrap();
        let mut b = Escrow::initialize(CAROL, DAVE, 600, EXPIRES_AT).unwrap();
        link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
        a.fund(ALICE, T0).unwrap();
        assert_eq!(
            release_chain(&mut a, &mut b, ALICE, ID_A, ID_B, T0, 1_000, None, BOB),
            Err(EscrowError::InvalidPartialFunding)
        );
        // Atomicity: A released nothing, B took nothing.
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(b.funded_total(), 0);
    }

    #[test]
    fn release_chain_rejects_a_missing_or_mismatched_link() {
        let (mut a, mut b) = linked_funded_a(600);
        assert_eq!(
            release_chain(&mut a, &mut b, ALICE, ID_A, [0xC3; 32], T0, 1_000, None, BOB),
            Err(EscrowError::InvalidChainLink)
        );
        let (mut c, mut d) = linked_funded_a(600);
        c.chain_link = None;
        assert_eq!(
            release_chain(&mut c, &mut d, ALICE, ID_A, ID_B, T0, 1_000, None, BOB),
            Err(EscrowError::InvalidChainLink)
        );
        // Strangers cannot drive the pair op.
        let (mut e, mut f) = linked_funded_a(600);
        assert_eq!(
            release_chain(&mut e, &mut f, MALLORY, ID_A, ID_B, T0, 1_000, None, BOB),
            Err(EscrowError::Unauthorized)
        );
    }

    #[test]
    fn cancel_breaks_the_chain_and_funds_nothing_downstream() {
        let (mut a, mut b) = linked_funded_a(600);
        let (init_refund, _taker_refund) = a.cancel(ALICE, None, ALICE, T0).unwrap();
        assert_eq!(init_refund, 1_000);
        assert_eq!(a.state(), EscrowState::Cancelled);
        assert_eq!(a.chain_link(), None);
        assert_eq!(b.funded_total(), 0);
        // The broken chain can no longer drive a release.
        assert_eq!(
            release_chain(&mut a, &mut b, ALICE, ID_A, ID_B, T0, 1_000, None, BOB),
            Err(EscrowError::InvalidChainLink)
        );
    }

    #[test]
    fn break_chain_returns_the_downstream_id_and_clears() {
        let (mut a, _b) = setup(600);
        assert_eq!(break_chain(&mut a), None);
        link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
        assert_eq!(break_chain(&mut a), Some(ID_B));
        assert_eq!(a.chain_link(), None);
    }

    // ---- AV-602: TWAP-gated chain release ----

    const SLOT: u64 = 1_000_000;

    /// Constant-price feed whose history covers the full 100-slot
    /// window ending at `SLOT`: the TWAP is exactly `price`, and
    /// the quote is fresh at `T0`.
    fn twap_feed(price: u64) -> super::super::ScriptedPriceFeed {
        use super::super::{PriceQuote, PriceSample, ScriptedPriceFeed};
        ScriptedPriceFeed::new(
            PriceQuote {
                price,
                observed_at: T0,
            },
            vec![PriceSample {
                slot: SLOT - 100,
                price,
            }],
        )
    }

    /// The chain with an optional 100-slot AtOrAbove TWAP gate on
    /// A (target given), linked and A funded.
    fn gated_linked_funded_a(b_amount: u64, gate_a: Option<u64>) -> (Escrow, Escrow) {
        use super::super::PriceDirection;
        let (mut a, b) = setup(b_amount);
        if let Some(target) = gate_a {
            a = a
                .with_twap_gate(100, target, PriceDirection::AtOrAbove)
                .unwrap();
        }
        link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
        a.fund(ALICE, T0).unwrap();
        (a, b)
    }

    fn release_gated(
        a: &mut Escrow,
        b: &mut Escrow,
        caller: [u8; 32],
        amount: u64,
        feed: &dyn PriceFeed,
    ) -> Result<ChainRelease, EscrowError> {
        release_chain_twap_gated(a, b, caller, ID_A, ID_B, T0, SLOT, amount, None, BOB, feed)
    }

    #[test]
    fn release_chain_twap_gated_ungated_equals_plain() {
        // No gate on A: exactly `release_chain`, even on a dark
        // feed (the require_twap_gate no-op never reads it).
        let (mut a, mut b) = gated_linked_funded_a(600, None);
        let dark = super::super::ScriptedPriceFeed::empty();
        let out = release_gated(&mut a, &mut b, ALICE, 1_000, &dark).unwrap();
        assert_eq!(out.downstream_funding, 600);
        assert_eq!(out.taker_payout, 400);
        assert_eq!(out.downstream_state, EscrowState::Funded);
        assert_eq!(a.chain_link(), Some(ID_B));
    }

    #[test]
    fn release_chain_twap_gated_failure_blocks_both_and_retries() {
        let (mut a, mut b) = gated_linked_funded_a(600, Some(100));
        // Window average 99 < floor 100 on A.
        let below = twap_feed(99);
        assert_eq!(
            release_gated(&mut a, &mut b, ALICE, 1_000, &below),
            Err(EscrowError::TwapGateNotSatisfied)
        );
        assert_eq!(EscrowError::TwapGateNotSatisfied.code(), 186);
        // Both sides bit-untouched: A released nothing, B's
        // funding leg never happened, link intact.
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(a.released_amount(), 0);
        assert_eq!(b.state(), EscrowState::Uninitialized);
        assert_eq!(b.funded_total(), 0);
        assert_eq!(a.chain_link(), Some(ID_B));
        // The same chain release retries once the average holds
        // (exactly at the floor counts as satisfied, AtOrAbove).
        let at_floor = twap_feed(100);
        let out = release_gated(&mut a, &mut b, ALICE, 1_000, &at_floor).unwrap();
        assert_eq!(out.downstream_funding, 600);
        assert_eq!(out.taker_payout, 400);
        assert_eq!(b.state(), EscrowState::Funded);
    }

    #[test]
    fn release_chain_twap_gated_pass_diverts_only_remaining_need() {
        let (mut a, mut b) = gated_linked_funded_a(600, Some(100));
        b.fund_partial(CAROL, 500, T0).unwrap();
        let feed = twap_feed(150);
        let out = release_gated(&mut a, &mut b, ALICE, 400, &feed).unwrap();
        assert_eq!(out.downstream_funding, 100);
        assert_eq!(out.taker_payout, 300);
        assert_eq!(out.downstream_funded_total, 600);
        assert_eq!(out.downstream_state, EscrowState::Funded);
    }

    #[test]
    fn release_chain_twap_gated_full_downstream_taker_takes_all() {
        let (mut a, mut b) = gated_linked_funded_a(600, Some(100));
        b.fund_partial(CAROL, 600, T0).unwrap();
        assert_eq!(b.state(), EscrowState::Funded);
        let feed = twap_feed(150);
        let out = release_gated(&mut a, &mut b, ALICE, 1_000, &feed).unwrap();
        assert_eq!(out.downstream_funding, 0);
        assert_eq!(out.taker_payout, 1_000);
        assert_eq!(out.downstream_funded_total, 600);
    }

    #[test]
    fn release_chain_twap_gated_terminal_downstream_taker_takes_all() {
        let (mut a, mut b) = gated_linked_funded_a(600, Some(100));
        b.fund_partial(CAROL, 600, T0).unwrap();
        b.cancel(CAROL, None, CAROL, T0).unwrap();
        assert!(b.state().is_terminal());
        let feed = twap_feed(150);
        let out = release_gated(&mut a, &mut b, ALICE, 1_000, &feed).unwrap();
        assert_eq!(out.downstream_funding, 0);
        assert_eq!(out.taker_payout, 1_000);
    }

    #[test]
    fn release_chain_twap_gated_non_partial_downstream_still_refuses() {
        // Gate passes, but the partial-funding refusal semantics
        // are unchanged: the whole call refuses atomically.
        use super::super::PriceDirection;
        let mut a = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT)
            .unwrap()
            .with_twap_gate(100, 100, PriceDirection::AtOrAbove)
            .unwrap();
        let mut b = Escrow::initialize(CAROL, DAVE, 600, EXPIRES_AT).unwrap();
        link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
        a.fund(ALICE, T0).unwrap();
        let feed = twap_feed(150);
        assert_eq!(
            release_gated(&mut a, &mut b, ALICE, 1_000, &feed),
            Err(EscrowError::InvalidPartialFunding)
        );
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(a.released_amount(), 0);
        assert_eq!(b.funded_total(), 0);
    }

    #[test]
    fn release_chain_twap_gated_ordering_pause_party_link_before_gate() {
        // AV-602 ordering pin (mirroring AV-601): pause →
        // party-only → chain link all answer before A's TWAP
        // gate, so a stranger, a paused vault, or a mismatched
        // link never hears a gate verdict.
        use super::super::PriceDirection;
        let (mut a, mut b) = setup(600);
        a = a
            .with_twap_gate(100, 100, PriceDirection::AtOrAbove)
            .unwrap()
            .with_pause_authority(ALICE)
            .unwrap();
        link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
        a.fund(ALICE, T0).unwrap();
        let below = twap_feed(99);
        // Stranger + failing gate: Unauthorized.
        assert_eq!(
            release_gated(&mut a, &mut b, MALLORY, 1_000, &below),
            Err(EscrowError::Unauthorized)
        );
        // Mismatched link claim + failing gate: InvalidChainLink.
        assert_eq!(
            release_chain_twap_gated(
                &mut a, &mut b, ALICE, ID_A, [0xC3; 32], T0, SLOT, 1_000, None, BOB, &below,
            ),
            Err(EscrowError::InvalidChainLink)
        );
        // Paused A + failing gate: Paused.
        a.pause(ALICE, None).unwrap();
        assert_eq!(
            release_gated(&mut a, &mut b, ALICE, 1_000, &below),
            Err(EscrowError::Paused)
        );
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(b.funded_total(), 0);
    }

    #[test]
    fn release_chain_twap_gated_dark_feed_fails_closed() {
        let (mut a, mut b) = gated_linked_funded_a(600, Some(100));
        let dark = super::super::ScriptedPriceFeed::empty();
        assert_eq!(
            release_gated(&mut a, &mut b, ALICE, 1_000, &dark),
            Err(EscrowError::TwapGateNotSatisfied)
        );
        assert_eq!(a.released_amount(), 0);
        assert_eq!(b.funded_total(), 0);
    }

    #[test]
    fn release_chain_twap_gated_stale_quote_fails_closed() {
        use super::super::{PriceQuote, PriceSample, ScriptedPriceFeed};
        let (mut a, mut b) = gated_linked_funded_a(600, Some(100));
        // Average clears the floor, but the quote is far older
        // than the gate's staleness bound.
        let stale = ScriptedPriceFeed::new(
            PriceQuote {
                price: 150,
                observed_at: T0 - 100_000,
            },
            vec![PriceSample {
                slot: SLOT - 100,
                price: 150,
            }],
        );
        assert_eq!(
            release_gated(&mut a, &mut b, ALICE, 1_000, &stale),
            Err(EscrowError::TwapGateNotSatisfied)
        );
        assert_eq!(b.funded_total(), 0);
    }

    #[test]
    fn release_chain_twap_gated_downstream_gate_not_evaluated() {
        // B carries its own TWAP gate, but funding is not a
        // release: the chain funds B without judging B's gate
        // (no feed is even supplied for B). B's gate will judge
        // B's own eventual release.
        use super::super::PriceDirection;
        let (mut a, _b) = gated_linked_funded_a(600, Some(100));
        let mut b = Escrow::initialize(CAROL, DAVE, 600, EXPIRES_AT)
            .unwrap()
            .with_partial_funding()
            .unwrap()
            .with_twap_gate(100, 10_000, PriceDirection::AtOrAbove)
            .unwrap();
        let feed = twap_feed(150);
        let out = release_gated(&mut a, &mut b, ALICE, 1_000, &feed).unwrap();
        assert_eq!(out.downstream_funding, 600);
        assert_eq!(out.downstream_state, EscrowState::Funded);
    }

    #[test]
    fn release_chain_twap_gated_dual_gate_price_not_separately_evaluated() {
        // AV-602 dual-gate pin (mirroring AV-597/598/600/601): A
        // carries both gates; the spot quote sits below the price
        // floor while the window average clears the TWAP floor,
        // and the TWAP-routed chain settles — the price gate is
        // not separately evaluated on the chain path.
        use super::super::{PriceDirection, PriceGate, PriceQuote, PriceSample, ScriptedPriceFeed};
        let (mut a, mut b) = setup(600);
        a = a
            .with_price_gate(PriceGate {
                direction: PriceDirection::AtOrAbove,
                target: 200,
                max_staleness_secs: 300,
            })
            .unwrap()
            .with_twap_gate(100, 100, PriceDirection::AtOrAbove)
            .unwrap();
        link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
        a.fund(ALICE, T0).unwrap();
        // Spot 50 < price floor 200; window average 150 >= TWAP
        // floor 100.
        let feed = ScriptedPriceFeed::new(
            PriceQuote {
                price: 50,
                observed_at: T0,
            },
            vec![PriceSample {
                slot: SLOT - 100,
                price: 150,
            }],
        );
        assert_eq!(
            a.require_price_gate(&feed, T0),
            Err(EscrowError::PriceGateNotSatisfied),
            "the price gate alone would refuse A"
        );
        let out = release_gated(&mut a, &mut b, ALICE, 1_000, &feed).unwrap();
        assert_eq!(out.downstream_funding, 600);
        assert_eq!(out.taker_payout, 400);
    }

    // ---- AV-603: price-gated chain release ----

    /// Spot feed quoting `price`, fresh at `T0`.
    fn spot_feed(price: u64) -> super::super::ScriptedPriceFeed {
        use super::super::{PriceQuote, ScriptedPriceFeed};
        ScriptedPriceFeed::new(
            PriceQuote {
                price,
                observed_at: T0,
            },
            vec![],
        )
    }

    /// The chain with an optional AtOrAbove price gate on A
    /// (target given, 300s staleness), linked and A funded.
    fn price_gated_linked_funded_a(b_amount: u64, gate_a: Option<u64>) -> (Escrow, Escrow) {
        use super::super::{PriceDirection, PriceGate};
        let (mut a, b) = setup(b_amount);
        if let Some(target) = gate_a {
            a = a
                .with_price_gate(PriceGate {
                    direction: PriceDirection::AtOrAbove,
                    target,
                    max_staleness_secs: 300,
                })
                .unwrap();
        }
        link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
        a.fund(ALICE, T0).unwrap();
        (a, b)
    }

    fn release_price_gated(
        a: &mut Escrow,
        b: &mut Escrow,
        caller: [u8; 32],
        amount: u64,
        feed: &dyn PriceFeed,
    ) -> Result<ChainRelease, EscrowError> {
        release_chain_price_gated(a, b, caller, ID_A, ID_B, T0, amount, None, BOB, feed)
    }

    #[test]
    fn release_chain_price_gated_ungated_equals_plain_on_dark_feed() {
        // No gate on A: exactly `release_chain`, even on a dark
        // feed (the require_price_gate no-op never reads it).
        let (mut a, mut b) = price_gated_linked_funded_a(600, None);
        let dark = super::super::ScriptedPriceFeed::empty();
        let out = release_price_gated(&mut a, &mut b, ALICE, 1_000, &dark).unwrap();
        assert_eq!(out.downstream_funding, 600);
        assert_eq!(out.taker_payout, 400);
        assert_eq!(out.downstream_state, EscrowState::Funded);
        assert_eq!(a.chain_link(), Some(ID_B));
    }

    #[test]
    fn release_chain_price_gated_failure_blocks_both_and_retries() {
        let (mut a, mut b) = price_gated_linked_funded_a(600, Some(100));
        // Spot 99 < floor 100 on A.
        let below = spot_feed(99);
        assert_eq!(
            release_price_gated(&mut a, &mut b, ALICE, 1_000, &below),
            Err(EscrowError::PriceGateNotSatisfied)
        );
        assert_eq!(EscrowError::PriceGateNotSatisfied.code(), 175);
        // Both sides bit-untouched: A released nothing, B's
        // funding leg never happened, link intact.
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(a.released_amount(), 0);
        assert_eq!(b.state(), EscrowState::Uninitialized);
        assert_eq!(b.funded_total(), 0);
        assert_eq!(a.chain_link(), Some(ID_B));
        // The same chain release retries once the spot holds
        // (exactly at the floor counts as satisfied, AtOrAbove).
        let at_floor = spot_feed(100);
        let out = release_price_gated(&mut a, &mut b, ALICE, 1_000, &at_floor).unwrap();
        assert_eq!(out.downstream_funding, 600);
        assert_eq!(out.taker_payout, 400);
        assert_eq!(b.state(), EscrowState::Funded);
    }

    #[test]
    fn release_chain_price_gated_pass_diverts_only_remaining_need() {
        let (mut a, mut b) = price_gated_linked_funded_a(600, Some(100));
        b.fund_partial(CAROL, 500, T0).unwrap();
        let feed = spot_feed(150);
        let out = release_price_gated(&mut a, &mut b, ALICE, 400, &feed).unwrap();
        assert_eq!(out.downstream_funding, 100);
        assert_eq!(out.taker_payout, 300);
        assert_eq!(out.downstream_funded_total, 600);
        assert_eq!(out.downstream_state, EscrowState::Funded);
    }

    #[test]
    fn release_chain_price_gated_full_downstream_taker_takes_all() {
        let (mut a, mut b) = price_gated_linked_funded_a(600, Some(100));
        b.fund_partial(CAROL, 600, T0).unwrap();
        assert_eq!(b.state(), EscrowState::Funded);
        let feed = spot_feed(150);
        let out = release_price_gated(&mut a, &mut b, ALICE, 1_000, &feed).unwrap();
        assert_eq!(out.downstream_funding, 0);
        assert_eq!(out.taker_payout, 1_000);
        assert_eq!(out.downstream_funded_total, 600);
    }

    #[test]
    fn release_chain_price_gated_terminal_downstream_taker_takes_all() {
        let (mut a, mut b) = price_gated_linked_funded_a(600, Some(100));
        b.fund_partial(CAROL, 600, T0).unwrap();
        b.cancel(CAROL, None, CAROL, T0).unwrap();
        assert!(b.state().is_terminal());
        let feed = spot_feed(150);
        let out = release_price_gated(&mut a, &mut b, ALICE, 1_000, &feed).unwrap();
        assert_eq!(out.downstream_funding, 0);
        assert_eq!(out.taker_payout, 1_000);
    }

    #[test]
    fn release_chain_price_gated_non_partial_downstream_still_refuses() {
        // Gate passes, but the partial-funding refusal semantics
        // are unchanged: the whole call refuses atomically.
        use super::super::{PriceDirection, PriceGate};
        let mut a = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT)
            .unwrap()
            .with_price_gate(PriceGate {
                direction: PriceDirection::AtOrAbove,
                target: 100,
                max_staleness_secs: 300,
            })
            .unwrap();
        let mut b = Escrow::initialize(CAROL, DAVE, 600, EXPIRES_AT).unwrap();
        link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
        a.fund(ALICE, T0).unwrap();
        let feed = spot_feed(150);
        assert_eq!(
            release_price_gated(&mut a, &mut b, ALICE, 1_000, &feed),
            Err(EscrowError::InvalidPartialFunding)
        );
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(a.released_amount(), 0);
        assert_eq!(b.funded_total(), 0);
    }

    #[test]
    fn release_chain_price_gated_ordering_pause_party_link_before_gate() {
        // AV-603 ordering pin (mirroring AV-602): pause →
        // party-only → chain link all answer before A's price
        // gate, so a stranger, a paused vault, or a mismatched
        // link never hears a gate verdict.
        use super::super::{PriceDirection, PriceGate};
        let (mut a, mut b) = setup(600);
        a = a
            .with_price_gate(PriceGate {
                direction: PriceDirection::AtOrAbove,
                target: 100,
                max_staleness_secs: 300,
            })
            .unwrap()
            .with_pause_authority(ALICE)
            .unwrap();
        link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
        a.fund(ALICE, T0).unwrap();
        let below = spot_feed(99);
        // Stranger + failing gate: Unauthorized.
        assert_eq!(
            release_price_gated(&mut a, &mut b, MALLORY, 1_000, &below),
            Err(EscrowError::Unauthorized)
        );
        // Mismatched link claim + failing gate: InvalidChainLink.
        assert_eq!(
            release_chain_price_gated(
                &mut a, &mut b, ALICE, ID_A, [0xC3; 32], T0, 1_000, None, BOB, &below,
            ),
            Err(EscrowError::InvalidChainLink)
        );
        // Paused A + failing gate: Paused.
        a.pause(ALICE, None).unwrap();
        assert_eq!(
            release_price_gated(&mut a, &mut b, ALICE, 1_000, &below),
            Err(EscrowError::Paused)
        );
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(b.funded_total(), 0);
    }

    #[test]
    fn release_chain_price_gated_dark_feed_fails_closed() {
        let (mut a, mut b) = price_gated_linked_funded_a(600, Some(100));
        let dark = super::super::ScriptedPriceFeed::empty();
        assert_eq!(
            release_price_gated(&mut a, &mut b, ALICE, 1_000, &dark),
            Err(EscrowError::PriceGateNotSatisfied)
        );
        assert_eq!(a.released_amount(), 0);
        assert_eq!(b.funded_total(), 0);
    }

    #[test]
    fn release_chain_price_gated_stale_quote_fails_closed() {
        use super::super::{PriceQuote, ScriptedPriceFeed};
        let (mut a, mut b) = price_gated_linked_funded_a(600, Some(100));
        // Spot clears the floor, but the quote is older than the
        // gate's 300s staleness bound.
        let stale = ScriptedPriceFeed::new(
            PriceQuote {
                price: 150,
                observed_at: T0 - 301,
            },
            vec![],
        );
        assert_eq!(
            release_price_gated(&mut a, &mut b, ALICE, 1_000, &stale),
            Err(EscrowError::PriceGateNotSatisfied)
        );
        assert_eq!(b.funded_total(), 0);
    }

    #[test]
    fn release_chain_price_gated_downstream_gate_not_evaluated() {
        // B carries its own price gate, but funding is not a
        // release: the chain funds B without judging B's gate
        // (no feed is even supplied for B). B's gate will judge
        // B's own eventual release.
        use super::super::{PriceDirection, PriceGate};
        let (mut a, _b) = price_gated_linked_funded_a(600, Some(100));
        let mut b = Escrow::initialize(CAROL, DAVE, 600, EXPIRES_AT)
            .unwrap()
            .with_partial_funding()
            .unwrap()
            .with_price_gate(PriceGate {
                direction: PriceDirection::AtOrAbove,
                target: 10_000,
                max_staleness_secs: 300,
            })
            .unwrap();
        let feed = spot_feed(150);
        let out = release_price_gated(&mut a, &mut b, ALICE, 1_000, &feed).unwrap();
        assert_eq!(out.downstream_funding, 600);
        assert_eq!(out.downstream_state, EscrowState::Funded);
    }

    // ---- AV-607: slot-gated chain release ----

    /// The chain with an optional slot lock on A
    /// (`(fund_slot, lock_slots)` given), linked and A funded
    /// at its funding slot (slot 0 when unlocked).
    fn slot_locked_linked_funded_a(b_amount: u64, lock_a: Option<(u64, u64)>) -> (Escrow, Escrow) {
        let (mut a, b) = setup(b_amount);
        if let Some((_, slots)) = lock_a {
            a = a.with_slot_timelock(slots).unwrap();
        }
        link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
        a.fund_with_slot(ALICE, T0, lock_a.map_or(0, |(slot, _)| slot))
            .unwrap();
        (a, b)
    }

    fn release_slot_gated(
        a: &mut Escrow,
        b: &mut Escrow,
        caller: [u8; 32],
        amount: u64,
        slot: u64,
    ) -> Result<ChainRelease, EscrowError> {
        let clock = super::super::StaticSlotClock::new(slot);
        release_chain_slot_gated(a, b, caller, ID_A, ID_B, T0, amount, None, BOB, &clock)
    }

    #[test]
    fn release_chain_slot_gated_ungated_equals_plain() {
        // No slot lock on A: exactly `release_chain`, even at
        // slot 0 (the predicate no-op).
        let (mut a, mut b) = slot_locked_linked_funded_a(600, None);
        let out = release_slot_gated(&mut a, &mut b, ALICE, 1_000, 0).unwrap();
        assert_eq!(out.downstream_funding, 600);
        assert_eq!(out.taker_payout, 400);
        assert_eq!(out.downstream_state, EscrowState::Funded);
        assert_eq!(a.chain_link(), Some(ID_B));
    }

    #[test]
    fn release_chain_slot_gated_locked_blocks_both_and_retries() {
        // A funded at 100_000 with a 1_000-slot lock (unlock
        // 101_000): one slot early the whole chain refuses —
        // B's funding leg never happens.
        let (mut a, mut b) = slot_locked_linked_funded_a(600, Some((100_000, 1_000)));
        let (before_a, before_b) = (a, b);
        assert_eq!(
            release_slot_gated(&mut a, &mut b, ALICE, 1_000, 100_999),
            Err(EscrowError::TimelockNotReached)
        );
        assert_eq!(EscrowError::TimelockNotReached.code(), 118);
        // Both sides bit-identical, link intact.
        assert_eq!(a, before_a);
        assert_eq!(b, before_b);
        assert_eq!(a.released_amount(), 0);
        assert_eq!(b.funded_total(), 0);
        assert_eq!(a.chain_link(), Some(ID_B));
        // The same chain release retries at the unlock slot
        // (exactly at the unlock counts as eligible).
        let out = release_slot_gated(&mut a, &mut b, ALICE, 1_000, 101_000).unwrap();
        assert_eq!(out.downstream_funding, 600);
        assert_eq!(out.taker_payout, 400);
        assert_eq!(b.state(), EscrowState::Funded);
    }

    #[test]
    fn release_chain_slot_gated_pass_diverts_only_remaining_need() {
        let (mut a, mut b) = slot_locked_linked_funded_a(600, Some((100_000, 1_000)));
        b.fund_partial(CAROL, 500, T0).unwrap();
        let out = release_slot_gated(&mut a, &mut b, ALICE, 400, 101_000).unwrap();
        assert_eq!(out.downstream_funding, 100);
        assert_eq!(out.taker_payout, 300);
        assert_eq!(out.downstream_funded_total, 600);
        assert_eq!(out.downstream_state, EscrowState::Funded);
    }

    #[test]
    fn release_chain_slot_gated_full_downstream_taker_takes_all() {
        let (mut a, mut b) = slot_locked_linked_funded_a(600, Some((100_000, 1_000)));
        b.fund_partial(CAROL, 600, T0).unwrap();
        let out = release_slot_gated(&mut a, &mut b, ALICE, 1_000, 101_000).unwrap();
        assert_eq!(out.downstream_funding, 0);
        assert_eq!(out.taker_payout, 1_000);
        assert_eq!(out.downstream_funded_total, 600);
    }

    #[test]
    fn release_chain_slot_gated_terminal_downstream_taker_takes_all() {
        let (mut a, mut b) = slot_locked_linked_funded_a(600, Some((100_000, 1_000)));
        b.fund_partial(CAROL, 600, T0).unwrap();
        b.cancel(CAROL, None, CAROL, T0).unwrap();
        let out = release_slot_gated(&mut a, &mut b, ALICE, 1_000, 101_000).unwrap();
        assert_eq!(out.downstream_funding, 0);
        assert_eq!(out.taker_payout, 1_000);
    }

    #[test]
    fn release_chain_slot_gated_non_partial_downstream_still_refuses() {
        // Gate passes, but the partial-funding refusal
        // semantics are unchanged: the whole call refuses
        // atomically.
        let mut a = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT)
            .unwrap()
            .with_slot_timelock(1_000)
            .unwrap();
        let mut b = Escrow::initialize(CAROL, DAVE, 600, EXPIRES_AT).unwrap();
        link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
        a.fund_with_slot(ALICE, T0, 100_000).unwrap();
        assert_eq!(
            release_slot_gated(&mut a, &mut b, ALICE, 1_000, 101_000),
            Err(EscrowError::InvalidPartialFunding)
        );
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(a.released_amount(), 0);
        assert_eq!(b.funded_total(), 0);
    }

    #[test]
    fn release_chain_slot_gated_ordering_pause_party_link_before_gate() {
        // AV-607 ordering pin (mirroring AV-602/603): pause →
        // party-only → chain link all answer before A's slot
        // gate, so a stranger, a paused vault, or a mismatched
        // link never hears a gate verdict.
        let (mut a, mut b) = setup(600);
        a = a
            .with_slot_timelock(1_000)
            .unwrap()
            .with_pause_authority(ALICE)
            .unwrap();
        link_chain(&mut a, ALICE, ID_A, ID_B).unwrap();
        a.fund_with_slot(ALICE, T0, 100_000).unwrap();
        // Stranger + locked A: Unauthorized.
        assert_eq!(
            release_slot_gated(&mut a, &mut b, MALLORY, 1_000, 100_999),
            Err(EscrowError::Unauthorized)
        );
        // Mismatched link claim + locked A: InvalidChainLink.
        let early = super::super::StaticSlotClock::new(100_999);
        assert_eq!(
            release_chain_slot_gated(
                &mut a, &mut b, ALICE, ID_A, [0xC3; 32], T0, 1_000, None, BOB, &early,
            ),
            Err(EscrowError::InvalidChainLink)
        );
        // Paused A + locked A: Paused.
        a.pause(ALICE, None).unwrap();
        assert_eq!(
            release_slot_gated(&mut a, &mut b, ALICE, 1_000, 100_999),
            Err(EscrowError::Paused)
        );
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(a.released_amount(), 0);
        assert_eq!(b.funded_total(), 0);
    }

    #[test]
    fn release_chain_slot_gated_downstream_lock_not_evaluated() {
        // B carries its own slot lock, but funding is not a
        // release: the chain funds B without judging B's lock
        // (B was never funded, so its anchor is still 0 and
        // the lock would read as locked at any early slot).
        // B's lock will judge B's own eventual release.
        let (mut a, _b) = slot_locked_linked_funded_a(600, Some((100_000, 1_000)));
        let mut b = Escrow::initialize(CAROL, DAVE, 600, EXPIRES_AT)
            .unwrap()
            .with_partial_funding()
            .unwrap()
            .with_slot_timelock(1_000_000)
            .unwrap();
        let out = release_slot_gated(&mut a, &mut b, ALICE, 1_000, 101_000).unwrap();
        assert_eq!(out.downstream_funding, 600);
        assert_eq!(out.downstream_state, EscrowState::Funded);
    }
}
