//! Atomic swap pairs (AV-105): two escrows linked as one settlement.
//!
//! Two escrows — A: initializer X → taker Y of `amount_a`, B:
//! initializer Y → taker X of `amount_b` — link into a swap pair via
//! [`link_swap`]: each side's [`Escrow::swap_link`] field records the
//! counterparty's escrow id, so the two vaults settle as one atomic
//! unit. Pure logic, zero dependencies.
//!
//! Design:
//! - The link is established only while *both* sides are
//!   `Uninitialized` (linking is a pre-fund setup step, like the AV-13
//!   vesting builder): the parties must be mirrored
//!   (`a.initializer == b.taker && a.taker == b.initializer`) and the
//!   caller-supplied amounts must match each escrow's locked amount —
//!   the caller asserts the swap terms up front instead of trusting
//!   the vaults to be the right pair.
//! - Linkage is mutually exclusive (AV-648): a chain-linked escrow
//!   (AV-223) cannot join a swap pair and a swap-linked escrow
//!   cannot take a chain link — one escrow, one settlement linkage.
//!   A double-linked escrow would have no settlement exit:
//!   `release_chain` strips only the chain link in its dry run and
//!   trips the swap refusal, `release_swap` strips only the swap
//!   link and trips the chain refusal.
//! - Escrow has no id field, so partner identity is a caller-supplied
//!   parameter (`escrow_id_a` / `escrow_id_b`): the on-chain layer
//!   passes the vault PDAs, off-chain callers pass their indexer ids.
//! - Pair settlement is two-phase: a dry run of each side's
//!   single-side transition on *copies* with the links stripped (the
//!   copies are cheap — [`Escrow`] is `Copy`), then the real run with
//!   the link taken and restored around the public single-side calls.
//!   Any failure in the dry run returns the error with the originals
//!   untouched — and since nothing mutates between the dry run and
//!   the real run, the real run cannot fail after a passing dry run.
//!   The link persists through terminal states as the audit trail;
//!   enforcement ([`Escrow::require_no_live_swap_link`]) applies only
//!   to non-terminal states, so the pair ops strip the link only to
//!   satisfy the single-side refusal, never to erase it.
//! - Pair ops are party-only: an AV-104 operator can never trigger a
//!   pair op — the authority gate checks the caller against the two
//!   parties and never consults the delegation slot. The on-chain
//!   instruction requires *both* parties as signers (the pure-logic
//!   layer models this dual-party authorization; each side's inner
//!   call runs under that side's own initializer authority, like a
//!   dual-signed governance transition).
//! - [`cancel_swap_expired`] refuses atomically: *both* sides must
//!   satisfy [`Escrow::is_expiry_eligible`] or the whole call fails
//!   with [`EscrowError::NotExpired`] — no partial expiry.
//!
//! Check order on every pair op is pause (both vaults) → party
//! authority → link → state/config — mirroring the single-side
//! convention (pause first, then reentrancy, then authority → state →
//! config) with the pair-level gates first, since the single-side
//! calls repeat their own guards on the real run. The AV-601
//! [`release_swap_twap_gated`], AV-604
//! [`release_swap_price_gated`] and AV-607
//! [`release_swap_slot_gated`] slot their pair-level gate checks
//! into the state/config position — after pause → party → link,
//! before the dry run — so the pair order is never disturbed.

use super::{Escrow, EscrowError, EscrowState, PriceFeed, SlotClock};

/// Serialized length of the swap-link region in `VAULT_FIELDS`:
/// `Option<[u8; 32]>` = 1-byte Borsh discriminant + the 32-byte
/// counterparty escrow id. The region is always reserved (zeroed when
/// `None`) so `link_swap` writes in place — same treatment as
/// `arbiter` / `mint` / `refund_to`.
pub const SWAP_LINK_REGION_LEN: usize = 1 + 32;

/// True when `caller` is one of the two parties of the escrow — the
/// pair-op authority gate. AV-104 operators are deliberately *not*
/// consulted: pair ops are party-only.
fn is_party(escrow: &Escrow, caller: [u8; 32]) -> bool {
    let (initializer, taker) = (escrow.initializer(), escrow.taker());
    caller == initializer || caller == taker
}

/// The pair-link cross-check shared by the three settlement pair ops:
/// both sides must carry the counterparty's id. A missing link is
/// [`EscrowError::SwapLinkActive`] (a single-side refusal or an
/// unlinked pair), a mismatched one is
/// [`EscrowError::InvalidSwapParties`] (the pair is not what the
/// caller claims).
fn require_cross_link(
    a: &Escrow,
    b: &Escrow,
    escrow_id_a: [u8; 32],
    escrow_id_b: [u8; 32],
) -> Result<(), EscrowError> {
    match (a.swap_link(), b.swap_link()) {
        (Some(link_a), Some(link_b)) if link_a == escrow_id_b && link_b == escrow_id_a => Ok(()),
        (Some(_), Some(_)) => Err(EscrowError::InvalidSwapParties),
        _ => Err(EscrowError::SwapLinkActive),
    }
}

/// Link two escrows as an atomic swap pair (AV-105).
///
/// A is the X→Y leg (`amount_a`), B the Y→X leg (`amount_b`); on
/// success `a.swap_link == Some(escrow_id_b)` and
/// `b.swap_link == Some(escrow_id_a)`. Gate order: pause on both
/// vaults, then party authority, then state, then link/ids/parties/
/// amounts.
///
/// Rejections: [`EscrowError::Paused`] (either vault paused),
/// [`EscrowError::Unauthorized`] (caller is neither party — AV-104
/// operators included), [`EscrowError::InvalidStateTransition`]
/// (either side not `Uninitialized`), [`EscrowError::SwapLinkActive`]
/// (either side already swap-linked),
/// [`EscrowError::ChainLinkActive`] (either side already
/// chain-linked — AV-648: one escrow, one settlement linkage, the
/// mirror of `link_chain` refusing a live swap-linked A),
/// [`EscrowError::InvalidSwapParties`]
/// (zero/duplicate ids, or the parties are not mirrored), and
/// [`EscrowError::InvalidSwapAmounts`] (a caller-supplied amount
/// disagrees with the escrow's locked amount).
pub fn link_swap(
    a: &mut Escrow,
    b: &mut Escrow,
    caller: [u8; 32],
    escrow_id_a: [u8; 32],
    escrow_id_b: [u8; 32],
    amount_a: u64,
    amount_b: u64,
) -> Result<(), EscrowError> {
    // AV-46: pause guard first on both vaults — a paused escrow fails
    // fast, before the authority check.
    a.require_not_paused()?;
    b.require_not_paused()?;
    // Party-only: the caller must be one of the two parties (the
    // parties are the same mirrored pair on both sides, so checking
    // `a` covers `b`); an AV-104 operator is Unauthorized here.
    if !is_party(a, caller) {
        return Err(EscrowError::Unauthorized);
    }
    // Linking is a pre-fund setup step, like the `with_*` builders.
    if a.state() != EscrowState::Uninitialized || b.state() != EscrowState::Uninitialized {
        return Err(EscrowError::InvalidStateTransition);
    }
    // No double link: one pair per escrow, and there is no unlink —
    // the link persists as the audit trail once the pair settles.
    if a.swap_link().is_some() || b.swap_link().is_some() {
        return Err(EscrowError::SwapLinkActive);
    }
    // AV-648: chain/swap mutual exclusion — a chain-linked escrow
    // settles only through `release_chain`, so it cannot also join a
    // swap pair. `link_chain` already refuses a live swap-linked A
    // (`require_no_live_swap_link`); without this mirror check a
    // chain-linked leg could still `link_swap`, and the resulting
    // double-linked escrow would have no settlement exit at all:
    // `release_chain`'s dry run strips only the chain link and trips
    // the swap refusal, `release_swap`'s strips only the swap link
    // and trips the chain refusal — funded value locked behind two
    // mutually blocking linkages. Links are judged before ids /
    // parties / amounts, mirroring `link_chain`'s links-first order.
    if a.chain_link().is_some() || b.chain_link().is_some() {
        return Err(EscrowError::ChainLinkActive);
    }
    // Partner ids are caller-supplied (the escrow has no id field): a
    // zero id is a link to nowhere, a duplicate id is a self-link.
    if escrow_id_a == [0u8; 32] || escrow_id_b == [0u8; 32] || escrow_id_a == escrow_id_b {
        return Err(EscrowError::InvalidSwapParties);
    }
    // The mirrored-parties rule: A's initializer is B's taker and
    // vice versa — X's leg pays Y, Y's leg pays X.
    if a.initializer() != b.taker() || a.taker() != b.initializer() {
        return Err(EscrowError::InvalidSwapParties);
    }
    // The caller asserts the swap terms: the linked amounts must be
    // the escrows' actual locked amounts, so a mislabeled pair of
    // vaults cannot be linked by accident.
    if amount_a != a.amount() || amount_b != b.amount() {
        return Err(EscrowError::InvalidSwapAmounts);
    }
    a.swap_link = Some(escrow_id_b);
    b.swap_link = Some(escrow_id_a);
    Ok(())
}

/// Release both sides of a linked pair atomically (AV-105).
///
/// Returns `(payout_a, fee_a, payout_b, fee_b)` — the per-side
/// [`Escrow::release`] splits (taker net, AV-17 protocol fee).
/// Per-side authority is that side's own initializer (the on-chain
/// instruction requires both parties as signers, so each leg runs
/// under its leg's initializer — party-only, AV-104 operators
/// rejected at the pair gate).
///
/// Two-phase atomicity: the dry run executes `release` on copies
/// with the links stripped; any failure returns the error with the
/// originals untouched and zero observable change. The real run then
/// takes and restores the link around each public `release` call (the
/// single-side refusal would otherwise trip on the live link); the
/// link persists on both vaults as the audit trail.
///
/// Note: neither leg's market gate is evaluated on this path
/// itself — when either leg has an AV-128 TWAP gate configured the
/// handler routes through [`release_swap_twap_gated`] (AV-601), and
/// when neither leg has a TWAP gate but either has an AV-113 price
/// gate it routes through [`release_swap_price_gated`] (AV-604),
/// so a gated leg cannot settle around its market condition by
/// riding the counterparty leg of an atomic swap. Likewise the
/// AV-116 slot lock: the handler evaluates both legs' slot gates
/// before the market-gate routing
/// ([`release_swap_slot_gated`], AV-607), so a slot-locked leg
/// cannot settle before its unlock slot by riding the
/// counterparty leg.
#[allow(clippy::too_many_arguments)]
pub fn release_swap(
    a: &mut Escrow,
    b: &mut Escrow,
    caller: [u8; 32],
    escrow_id_a: [u8; 32],
    escrow_id_b: [u8; 32],
    now: u64,
    amount_a: u64,
    mint_a: Option<[u8; 32]>,
    payout_to_a: [u8; 32],
    amount_b: u64,
    mint_b: Option<[u8; 32]>,
    payout_to_b: [u8; 32],
) -> Result<(u64, u64, u64, u64), EscrowError> {
    a.require_not_paused()?;
    b.require_not_paused()?;
    // Party-only: an AV-104 operator is Unauthorized — the delegation
    // slot is never consulted on pair ops.
    if !is_party(a, caller) {
        return Err(EscrowError::Unauthorized);
    }
    require_cross_link(a, b, escrow_id_a, escrow_id_b)?;
    let auth_a = a.initializer();
    let auth_b = b.initializer();
    // Phase 1 — dry run on copies with the links stripped (the
    // single-side refusal trips on a live link, so the copies run
    // link-free). `Escrow` is `Copy`, so the originals are untouched
    // whatever the dry run decides.
    let mut dry_a = *a;
    let mut dry_b = *b;
    dry_a.swap_link = None;
    dry_b.swap_link = None;
    dry_a.release(auth_a, now, amount_a, mint_a, payout_to_a)?;
    dry_b.release(auth_b, now, amount_b, mint_b, payout_to_b)?;
    // Phase 2 — the real run: the dry run passed on identical
    // inputs and identical state, so these calls cannot fail; the
    // link is taken and restored around each one (it persists as the
    // audit trail — enforcement applies only to non-terminal states).
    let link_a = a.swap_link.take();
    let real_a = a.release(auth_a, now, amount_a, mint_a, payout_to_a);
    a.swap_link = link_a;
    let (payout_a, fee_a) = real_a?;
    let link_b = b.swap_link.take();
    let real_b = b.release(auth_b, now, amount_b, mint_b, payout_to_b);
    b.swap_link = link_b;
    let (payout_b, fee_b) = real_b?;
    Ok((payout_a, fee_a, payout_b, fee_b))
}

/// Release both sides of a linked pair atomically through the
/// AV-128 TWAP price gate (AV-601; mirrors [`release_swap`]). Each
/// leg is judged against *its own* gate with *its own* feed —
/// `feed_a` for leg A, `feed_b` for leg B; the two feeds are never
/// merged, because the legs settle different assets and each gate
/// was configured against its leg's market. A leg with no TWAP gate
/// configured is a `require_twap_gate` no-op (its feed is never
/// read, so a dark feed on the ungated side cannot block the pair),
/// so a mixed pair (one gated leg, one plain) settles in one call
/// and an all-ungated pair is exactly `release_swap`, even on dark
/// feeds. `now_slot` is the current Solana slot (on-chain: the clock
/// sysvar — never an instruction param) and doubles as both
/// windows' right edge.
///
/// Ordering (explicit, AV-601): the pair-level gates run *before*
/// the two-phase dry run, in the pair op's established check order —
/// pause (both vaults) → party authority → cross-link → leg A's
/// TWAP gate → leg B's TWAP gate → the [`release_swap`] dry run and
/// real run unchanged. This deliberately differs from the
/// single-side gate-first entry points
/// ([`Escrow::release_twap_gated`](super::Escrow::release_twap_gated)
/// and the AV-597/598/600 twins), where the gate answers before
/// pause and authority: a pair op first proves the caller is a
/// party to a genuinely cross-linked pair, and only then judges
/// that pair's market conditions — a stranger, a paused vault, or a
/// mismatched pair hears `Unauthorized` / `Paused` /
/// `InvalidSwapParties`, never a gate verdict on escrows they have
/// no standing in, and no oracle read is spent on them. What the
/// gate still precedes is everything that could move funds: an
/// unsatisfied, stale, dark, or thin-history gate on either leg is
/// [`EscrowError::TwapGateNotSatisfied`] (code 186) with both
/// escrows bit-identical, zero events, and the link intact, so the
/// same swap release retries once the window average holds — a
/// single-point spike cannot unlock either leg around the
/// manipulation-resistant condition, and neither leg can settle
/// around its gate by riding the counterparty leg.
///
/// Dual-gate priority (explicit, AV-601; routing completed by
/// AV-604): when a leg carries both an AV-128 TWAP gate and an
/// AV-113 price gate, the handler routes here (TWAP > price >
/// plain) and that leg's price gate is *not* separately evaluated
/// on the swap path, mirroring AV-597/598/600: the window average
/// is the stricter, manipulation-resistant condition, so it alone
/// decides the pair. The same priority covers a mixed pair (one
/// TWAP-gated leg, one price-only leg): the TWAP route decides and
/// the price-only leg's spot gate is not separately evaluated.
/// The refund direction is deliberately ungated:
/// [`cancel_swap`] / [`cancel_swap_expired`] carry no price
/// condition, so a party can always unwind the pair — the gate
/// guards settlement, never the exit.
///
/// The [`IndexedEscrow`](super::IndexedEscrow) wrapper emits
/// `Released` on each leg exactly like a plain pair release — the
/// gates are checks, not lifecycle moves — and a gate failure emits
/// nothing on either leg. The Anchor `release_swap` handler routes
/// here only when at least one leg has a TWAP gate configured,
/// feeding each gated leg's oracle account (quote + history) from
/// the remaining accounts in leg order and the clock sysvar slot as
/// `now_slot`.
#[allow(clippy::too_many_arguments)]
pub fn release_swap_twap_gated(
    a: &mut Escrow,
    b: &mut Escrow,
    caller: [u8; 32],
    escrow_id_a: [u8; 32],
    escrow_id_b: [u8; 32],
    now: u64,
    now_slot: u64,
    amount_a: u64,
    mint_a: Option<[u8; 32]>,
    payout_to_a: [u8; 32],
    amount_b: u64,
    mint_b: Option<[u8; 32]>,
    payout_to_b: [u8; 32],
    feed_a: &dyn PriceFeed,
    feed_b: &dyn PriceFeed,
) -> Result<(u64, u64, u64, u64), EscrowError> {
    // Pair-level order first (pause → party → link), exactly as
    // `release_swap`: only a party to a verified cross-linked pair
    // reaches the market-condition checks below.
    a.require_not_paused()?;
    b.require_not_paused()?;
    if !is_party(a, caller) {
        return Err(EscrowError::Unauthorized);
    }
    require_cross_link(a, b, escrow_id_a, escrow_id_b)?;
    // Pair-level TWAP gates, leg order, each leg against its own
    // feed (a no-op on an ungated leg — that side's feed is never
    // read). Either failure rejects the whole pair before the dry
    // run, with both originals untouched and the link intact.
    a.require_twap_gate(feed_a, now, now_slot)?;
    b.require_twap_gate(feed_b, now, now_slot)?;
    // Gates passed: the original two-phase atomic semantics apply
    // unchanged (the repeated pause / party / link checks inside
    // are pure and cannot newly fail).
    release_swap(
        a,
        b,
        caller,
        escrow_id_a,
        escrow_id_b,
        now,
        amount_a,
        mint_a,
        payout_to_a,
        amount_b,
        mint_b,
        payout_to_b,
    )
}

/// Release both sides of a linked pair atomically through the
/// AV-113 spot price gate (AV-604; mirrors [`release_swap`]).
/// Each leg is judged against *its own* gate with *its own* feed —
/// `feed_a` for leg A, `feed_b` for leg B; the two feeds are never
/// merged, because the legs settle different assets and each gate
/// was configured against its leg's market. A leg with no price
/// gate configured is a `require_price_gate` no-op (its feed is
/// never read, so a dark feed on the ungated side cannot block
/// the pair), so a mixed pair (one gated leg, one plain) settles
/// in one call and an all-ungated pair is exactly `release_swap`,
/// even on dark feeds.
///
/// Ordering (explicit, AV-604): identical to the AV-601 TWAP
/// variant — the pair-level gates run *before* the two-phase dry
/// run, in the pair op's established check order: pause (both
/// vaults) → party authority → cross-link → leg A's price gate →
/// leg B's price gate → the [`release_swap`] dry run and real run
/// unchanged. A stranger, a paused vault, or a mismatched pair
/// hears `Unauthorized` / `Paused` / `InvalidSwapParties`, never a
/// gate verdict on escrows they have no standing in, and no oracle
/// read is spent on them. What the gate still precedes is
/// everything that could move funds: an unsatisfied, stale, or
/// dark gate on either leg is
/// [`EscrowError::PriceGateNotSatisfied`] (code 175) with both
/// escrows bit-identical, zero events, and the link intact, so
/// the same swap release retries once the spot price holds —
/// neither leg can settle around its spot condition by riding
/// the counterparty leg.
///
/// Dual-gate priority (explicit, AV-604): this variant is for
/// price-only legs. When either leg carries an AV-128 TWAP gate
/// the handler routes through [`release_swap_twap_gated`] instead
/// (TWAP > price > plain) and no leg's price gate is separately
/// evaluated on that route, mirroring AV-597/598/600/601/603: the
/// window average is the stricter, manipulation-resistant
/// condition, so it alone decides the pair. The refund direction
/// is deliberately ungated: [`cancel_swap`] /
/// [`cancel_swap_expired`] carry no price condition, so a party
/// can always unwind the pair — the gate guards settlement, never
/// the exit.
///
/// The [`IndexedEscrow`](super::IndexedEscrow) wrapper emits
/// `Released` on each leg exactly like a plain pair release — the
/// gates are checks, not lifecycle moves — and a gate failure
/// emits nothing on either leg. The Anchor `release_swap` handler
/// routes here only when neither leg has a TWAP gate and at least
/// one leg has a price gate configured, feeding each gated leg's
/// oracle account (quote) from the remaining accounts in leg
/// order.
#[allow(clippy::too_many_arguments)]
pub fn release_swap_price_gated(
    a: &mut Escrow,
    b: &mut Escrow,
    caller: [u8; 32],
    escrow_id_a: [u8; 32],
    escrow_id_b: [u8; 32],
    now: u64,
    amount_a: u64,
    mint_a: Option<[u8; 32]>,
    payout_to_a: [u8; 32],
    amount_b: u64,
    mint_b: Option<[u8; 32]>,
    payout_to_b: [u8; 32],
    feed_a: &dyn PriceFeed,
    feed_b: &dyn PriceFeed,
) -> Result<(u64, u64, u64, u64), EscrowError> {
    // Pair-level order first (pause → party → link), exactly as
    // `release_swap`: only a party to a verified cross-linked pair
    // reaches the market-condition checks below.
    a.require_not_paused()?;
    b.require_not_paused()?;
    if !is_party(a, caller) {
        return Err(EscrowError::Unauthorized);
    }
    require_cross_link(a, b, escrow_id_a, escrow_id_b)?;
    // Pair-level price gates, leg order, each leg against its own
    // feed (a no-op on an ungated leg — that side's feed is never
    // read). Either failure rejects the whole pair before the dry
    // run, with both originals untouched and the link intact.
    a.require_price_gate(feed_a, now)?;
    b.require_price_gate(feed_b, now)?;
    // Gates passed: the original two-phase atomic semantics apply
    // unchanged (the repeated pause / party / link checks inside
    // are pure and cannot newly fail).
    release_swap(
        a,
        b,
        caller,
        escrow_id_a,
        escrow_id_b,
        now,
        amount_a,
        mint_a,
        payout_to_a,
        amount_b,
        mint_b,
        payout_to_b,
    )
}

/// Release both sides of a linked pair atomically through the
/// AV-116 slot-based relative timelock (AV-607; mirrors
/// [`release_swap`]). One `clock` serves the whole pair: each
/// leg is judged against its own
/// `fund_slot + slot_timelock_slots` unlock slot (legs funded
/// at different slots unlock at different slots — there is no
/// pair-wide unlock), via the single predicate
/// [`Escrow::is_slot_unlock_eligible`]. A leg with no slot
/// lock configured is a predicate no-op, so a mixed pair (one
/// locked leg, one plain) settles in one call once the locked
/// leg's unlock slot has arrived, and an all-unlocked pair is
/// exactly `release_swap` at any slot.
///
/// Ordering (explicit, AV-607): identical to the AV-601/604
/// market-gate variants — the pair-level gates run *before*
/// the two-phase dry run, in the pair op's established check
/// order: pause (both vaults) → party authority → cross-link
/// → leg A's slot gate → leg B's slot gate → the
/// [`release_swap`] dry run and real run unchanged. A
/// stranger, a paused vault, or a mismatched pair hears
/// `Unauthorized` / `Paused` / `InvalidSwapParties`, never a
/// gate verdict on escrows they have no standing in. What
/// the gates still precede is everything that could move
/// funds: a still-locked leg on either side is
/// [`EscrowError::TimelockNotReached`] (code 118) with both
/// escrows bit-identical, zero events, and the link intact,
/// so the same swap release retries once every leg's unlock
/// slot arrives — neither leg can settle before its unlock
/// slot by riding the counterparty leg. The refund direction
/// is deliberately ungated: [`cancel_swap`] /
/// [`cancel_swap_expired`] carry no slot condition, so a
/// party can always unwind the pair — the gate guards
/// settlement, never the exit.
///
/// The [`IndexedEscrow`](super::IndexedEscrow) wrapper emits
/// `Released` on each leg exactly like a plain pair release —
/// the gates are checks, not lifecycle moves — and a gate
/// failure emits nothing on either leg. The Anchor
/// `release_swap` handler evaluates both legs' slot checks
/// (clock sysvar slot, never an instruction param) before
/// the TWAP/price routing, so the slot lock composes with
/// either market gate (slot first, then TWAP > price >
/// plain), each gated leg's oracle account keeps its
/// remaining-accounts position, and with no leg slot-locked
/// the wiring is byte-identical.
#[allow(clippy::too_many_arguments)]
pub fn release_swap_slot_gated(
    a: &mut Escrow,
    b: &mut Escrow,
    caller: [u8; 32],
    escrow_id_a: [u8; 32],
    escrow_id_b: [u8; 32],
    now: u64,
    amount_a: u64,
    mint_a: Option<[u8; 32]>,
    payout_to_a: [u8; 32],
    amount_b: u64,
    mint_b: Option<[u8; 32]>,
    payout_to_b: [u8; 32],
    clock: &dyn SlotClock,
) -> Result<(u64, u64, u64, u64), EscrowError> {
    // Pair-level order first (pause → party → link), exactly as
    // `release_swap`: only a party to a verified cross-linked pair
    // reaches the slot checks below.
    a.require_not_paused()?;
    b.require_not_paused()?;
    if !is_party(a, caller) {
        return Err(EscrowError::Unauthorized);
    }
    require_cross_link(a, b, escrow_id_a, escrow_id_b)?;
    // Pair-level slot gates, leg order, each leg against its own
    // fund_slot anchor (a no-op on an unlocked leg). Either
    // failure rejects the whole pair before the dry run, with
    // both originals untouched and the link intact.
    let slot = clock.slot();
    if !a.is_slot_unlock_eligible(slot) || !b.is_slot_unlock_eligible(slot) {
        return Err(EscrowError::TimelockNotReached);
    }
    // Gates passed: the original two-phase atomic semantics apply
    // unchanged (the repeated pause / party / link checks inside
    // are pure and cannot newly fail).
    release_swap(
        a,
        b,
        caller,
        escrow_id_a,
        escrow_id_b,
        now,
        amount_a,
        mint_a,
        payout_to_a,
        amount_b,
        mint_b,
        payout_to_b,
    )
}

/// Cancel both sides of a linked pair atomically (AV-105): one
/// party's cancel triggers the pair-wide cancel.
///
/// The caller must be the initializer of at least one side
/// (party-only — a stranger or an AV-104 operator is Unauthorized);
/// per-side authority is that side's own initializer, so the leg
/// whose initializer is not the caller still settles under its own
/// party (the on-chain instruction requires both parties as signers).
/// Two-phase atomicity mirrors [`release_swap`].
#[allow(clippy::too_many_arguments)]
pub fn cancel_swap(
    a: &mut Escrow,
    b: &mut Escrow,
    caller: [u8; 32],
    escrow_id_a: [u8; 32],
    escrow_id_b: [u8; 32],
    mint_a: Option<[u8; 32]>,
    refund_to_a: [u8; 32],
    mint_b: Option<[u8; 32]>,
    refund_to_b: [u8; 32],
) -> Result<(), EscrowError> {
    a.require_not_paused()?;
    b.require_not_paused()?;
    // Party-only, and the cancelling party must be an initializer —
    // the taker cannot unilaterally cancel (the single-side `cancel`
    // is initializer-only too).
    if caller != a.initializer() && caller != b.initializer() {
        return Err(EscrowError::Unauthorized);
    }
    require_cross_link(a, b, escrow_id_a, escrow_id_b)?;
    let auth_a = a.initializer();
    let auth_b = b.initializer();
    // Phase 1 — dry run on link-stripped copies.
    let mut dry_a = *a;
    let mut dry_b = *b;
    dry_a.swap_link = None;
    dry_b.swap_link = None;
    dry_a.cancel(auth_a, mint_a, refund_to_a, 0)?;
    dry_b.cancel(auth_b, mint_b, refund_to_b, 0)?;
    // Phase 2 — real run with link take/restore (the link persists as
    // the audit trail).
    let link_a = a.swap_link.take();
    let real_a = a.cancel(auth_a, mint_a, refund_to_a, 0);
    a.swap_link = link_a;
    real_a?;
    let link_b = b.swap_link.take();
    let real_b = b.cancel(auth_b, mint_b, refund_to_b, 0);
    b.swap_link = link_b;
    real_b?;
    Ok(())
}

/// Cancel both sides of a linked pair on expiry (AV-105).
///
/// Returns `(init_a, taker_a, penalty_a, init_b, taker_b, penalty_b)`
/// — the per-side [`Escrow::cancel_expired`] bilateral splits
/// (AV-148). The caller must be one
/// of the two parties (the single-side path allows either party, so
/// the pair path does too); per-side authority is the caller, so the
/// AV-24 anti-griefing penalty keys per side exactly as the
/// single-side path charges it (a taker-caller pays the penalty on
/// the leg where they are the taker).
///
/// Atomic refusal: *both* sides must satisfy
/// [`Escrow::is_expiry_eligible`] before either side moves — one
/// ineligible side fails the whole call with
/// [`EscrowError::NotExpired`], so there is no partial expiry. Then
/// the two-phase run mirrors [`release_swap`].
#[allow(clippy::too_many_arguments)]
pub fn cancel_swap_expired(
    a: &mut Escrow,
    b: &mut Escrow,
    caller: [u8; 32],
    escrow_id_a: [u8; 32],
    escrow_id_b: [u8; 32],
    now: u64,
    mint_a: Option<[u8; 32]>,
    refund_to_a: [u8; 32],
    mint_b: Option<[u8; 32]>,
    refund_to_b: [u8; 32],
) -> Result<(u64, u64, u64, u64, u64, u64), EscrowError> {
    a.require_not_paused()?;
    b.require_not_paused()?;
    // Party-only: an AV-104 operator is Unauthorized.
    if !is_party(a, caller) {
        return Err(EscrowError::Unauthorized);
    }
    require_cross_link(a, b, escrow_id_a, escrow_id_b)?;
    // Atomic refusal — checked before either side moves, so a
    // one-sided expiry can never strand the pair half-cancelled.
    if !a.is_expiry_eligible(now) || !b.is_expiry_eligible(now) {
        return Err(EscrowError::NotExpired);
    }
    // Phase 1 — dry run on link-stripped copies.
    let mut dry_a = *a;
    let mut dry_b = *b;
    dry_a.swap_link = None;
    dry_b.swap_link = None;
    dry_a.cancel_expired(caller, now, mint_a, refund_to_a)?;
    dry_b.cancel_expired(caller, now, mint_b, refund_to_b)?;
    // Phase 2 — real run with link take/restore (the link persists as
    // the audit trail).
    let link_a = a.swap_link.take();
    let real_a = a.cancel_expired(caller, now, mint_a, refund_to_a);
    a.swap_link = link_a;
    let (init_a, taker_a, penalty_a) = real_a?;
    let link_b = b.swap_link.take();
    let real_b = b.cancel_expired(caller, now, mint_b, refund_to_b);
    b.swap_link = link_b;
    let (init_b, taker_b, penalty_b) = real_b?;
    Ok((init_a, taker_a, penalty_a, init_b, taker_b, penalty_b))
}

#[cfg(test)]
mod swap_tests {
    use super::super::events::IndexedEscrow;
    use super::*;

    const ALICE: [u8; 32] = [0xAA; 32];
    const BOB: [u8; 32] = [0xBB; 32];
    const MALLORY: [u8; 32] = [0xCC; 32];
    const OPERATOR: [u8; 32] = [0xDD; 32];
    const ID_A: [u8; 32] = [0xA1; 32];
    const ID_B: [u8; 32] = [0xB2; 32];
    const EXPIRES_AT: u64 = 1_800_000_000;
    const T0: u64 = 1_700_000_000;

    /// A is ALICE→BOB of 1_000, B is BOB→ALICE of 500 — the mirrored
    /// pair `link_swap` accepts.
    fn pair() -> (Escrow, Escrow) {
        let a = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT).unwrap();
        let b = Escrow::initialize(BOB, ALICE, 500, EXPIRES_AT).unwrap();
        (a, b)
    }

    fn funded_pair() -> (Escrow, Escrow) {
        let (mut a, mut b) = pair();
        link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500).unwrap();
        a.fund(ALICE, T0).unwrap();
        b.fund(BOB, T0).unwrap();
        (a, b)
    }

    #[test]
    fn link_swap_links_both_sides() {
        let (mut a, mut b) = pair();
        link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500).unwrap();
        assert_eq!(a.swap_link(), Some(ID_B));
        assert_eq!(b.swap_link(), Some(ID_A));
        // The taker may link too — either party.
        let (mut c, mut d) = pair();
        link_swap(&mut c, &mut d, BOB, ID_A, ID_B, 1_000, 500).unwrap();
        assert_eq!(c.swap_link(), Some(ID_B));
    }

    #[test]
    fn link_swap_rejects_stranger_and_operator() {
        use super::super::{
            DELEGATION_SCOPE_CANCEL, DELEGATION_SCOPE_FUND, DELEGATION_SCOPE_RELEASE,
        };
        let (mut a, mut b) = pair();
        assert_eq!(
            link_swap(&mut a, &mut b, MALLORY, ID_A, ID_B, 1_000, 500),
            Err(EscrowError::Unauthorized)
        );
        // An AV-104 operator with every scope is still not a party.
        a.delegate_authority(
            ALICE,
            OPERATOR,
            DELEGATION_SCOPE_FUND | DELEGATION_SCOPE_RELEASE | DELEGATION_SCOPE_CANCEL,
        )
        .unwrap();
        assert_eq!(
            link_swap(&mut a, &mut b, OPERATOR, ID_A, ID_B, 1_000, 500),
            Err(EscrowError::Unauthorized)
        );
        assert_eq!(a.swap_link(), None);
        assert_eq!(b.swap_link(), None);
    }

    #[test]
    fn link_swap_rejects_non_uninitialized() {
        let (mut a, mut b) = pair();
        a.fund(ALICE, T0).unwrap();
        assert_eq!(
            link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500),
            Err(EscrowError::InvalidStateTransition)
        );
    }

    #[test]
    fn link_swap_rejects_double_link() {
        let (mut a, mut b) = pair();
        link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500).unwrap();
        assert_eq!(
            link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500),
            Err(EscrowError::SwapLinkActive)
        );
        // The original link is untouched by the failed re-link.
        assert_eq!(a.swap_link(), Some(ID_B));
    }

    #[test]
    fn link_swap_rejects_bad_ids() {
        let (mut a, mut b) = pair();
        // Zero partner id.
        assert_eq!(
            link_swap(&mut a, &mut b, ALICE, [0u8; 32], ID_B, 1_000, 500),
            Err(EscrowError::InvalidSwapParties)
        );
        assert_eq!(
            link_swap(&mut a, &mut b, ALICE, ID_A, [0u8; 32], 1_000, 500),
            Err(EscrowError::InvalidSwapParties)
        );
        // Self-link.
        assert_eq!(
            link_swap(&mut a, &mut b, ALICE, ID_A, ID_A, 1_000, 500),
            Err(EscrowError::InvalidSwapParties)
        );
    }

    #[test]
    fn link_swap_rejects_non_mirrored_parties() {
        let mut a = Escrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT).unwrap();
        // Same direction, not mirrored.
        let mut b = Escrow::initialize(ALICE, BOB, 500, EXPIRES_AT).unwrap();
        assert_eq!(
            link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500),
            Err(EscrowError::InvalidSwapParties)
        );
        // Third party entirely.
        let mut c = Escrow::initialize(BOB, MALLORY, 500, EXPIRES_AT).unwrap();
        assert_eq!(
            link_swap(&mut a, &mut c, ALICE, ID_A, ID_B, 1_000, 500),
            Err(EscrowError::InvalidSwapParties)
        );
    }

    #[test]
    fn link_swap_rejects_amount_mismatch() {
        let (mut a, mut b) = pair();
        assert_eq!(
            link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 999, 500),
            Err(EscrowError::InvalidSwapAmounts)
        );
        assert_eq!(
            link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 501),
            Err(EscrowError::InvalidSwapAmounts)
        );
        assert_eq!(a.swap_link(), None);
    }

    #[test]
    fn link_swap_rejects_when_paused() {
        let (mut a, mut b) = pair();
        a = a.with_pause_authority(ALICE).unwrap();
        a.pause(ALICE, None).unwrap();
        assert_eq!(
            link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500),
            Err(EscrowError::Paused)
        );
    }

    #[test]
    fn release_swap_releases_both_sides_atomically() {
        let (mut a, mut b) = funded_pair();
        let (payout_a, fee_a, payout_b, fee_b) = release_swap(
            &mut a,
            &mut b,
            ALICE,
            ID_A,
            ID_B,
            T0,
            1_000,
            None,
            BOB,
            500,
            None,
            ALICE,
        )
        .unwrap();
        // No fee configured: each taker takes their leg whole.
        assert_eq!((payout_a, fee_a), (1_000, 0));
        assert_eq!((payout_b, fee_b), (500, 0));
        assert_eq!(a.state(), EscrowState::Released);
        assert_eq!(b.state(), EscrowState::Released);
        // The link persists through the terminal state as the audit
        // trail.
        assert_eq!(a.swap_link(), Some(ID_B));
        assert_eq!(b.swap_link(), Some(ID_A));
    }

    #[test]
    fn release_swap_charges_per_side_protocol_fees() {
        let (mut a, mut b) = pair();
        a = a.with_protocol_fee(1_000).unwrap(); // 10% on leg A.
        b = b.with_protocol_fee(2_000).unwrap(); // 20% on leg B.
        link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500).unwrap();
        a.fund(ALICE, T0).unwrap();
        b.fund(BOB, T0).unwrap();
        let (payout_a, fee_a, payout_b, fee_b) = release_swap(
            &mut a,
            &mut b,
            BOB,
            ID_A,
            ID_B,
            T0,
            1_000,
            None,
            BOB,
            500,
            None,
            ALICE,
        )
        .unwrap();
        assert_eq!((payout_a, fee_a), (900, 100));
        assert_eq!((payout_b, fee_b), (400, 100));
        assert_eq!(a.fees_paid(), 100);
        assert_eq!(b.fees_paid(), 100);
    }

    #[test]
    fn release_swap_is_atomic_on_side_b_failure() {
        let (mut a, mut b) = pair();
        // Leg B carries a timelock the dry run cannot pass.
        b = b.with_timelock(T0 + 10_000).unwrap();
        link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500).unwrap();
        a.fund(ALICE, T0).unwrap();
        b.fund(BOB, T0).unwrap();
        assert_eq!(
            release_swap(
                &mut a,
                &mut b,
                ALICE,
                ID_A,
                ID_B,
                T0,
                1_000,
                None,
                BOB,
                500,
                None,
                ALICE,
            ),
            Err(EscrowError::TimelockNotReached)
        );
        // Side A is untouched: still Funded, nothing released, link
        // intact.
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(a.released_amount(), 0);
        assert_eq!(a.swap_link(), Some(ID_B));
        assert_eq!(b.state(), EscrowState::Funded);
    }

    #[test]
    fn release_swap_rejects_operator_and_stranger() {
        let (mut a, mut b) = funded_pair();
        assert_eq!(
            release_swap(
                &mut a, &mut b, MALLORY, ID_A, ID_B, T0, 1_000, None, BOB, 500, None,
                ALICE,
            ),
            Err(EscrowError::Unauthorized)
        );
        assert_eq!(
            release_swap(
                &mut a, &mut b, OPERATOR, ID_A, ID_B, T0, 1_000, None, BOB, 500, None,
                ALICE,
            ),
            Err(EscrowError::Unauthorized)
        );
        assert_eq!(a.state(), EscrowState::Funded);
    }

    #[test]
    fn release_swap_rejects_wrong_pair() {
        let (mut a, mut b) = funded_pair();
        // Swapped ids: the cross-link does not match the claim.
        assert_eq!(
            release_swap(
                &mut a, &mut b, ALICE, ID_B, ID_A, T0, 1_000, None, BOB, 500, None,
                ALICE,
            ),
            Err(EscrowError::InvalidSwapParties)
        );
        // Unlinked pair.
        let (mut c, mut d) = pair();
        c.fund(ALICE, T0).unwrap();
        d.fund(BOB, T0).unwrap();
        assert_eq!(
            release_swap(
                &mut c, &mut d, ALICE, ID_A, ID_B, T0, 1_000, None, BOB, 500, None,
                ALICE,
            ),
            Err(EscrowError::SwapLinkActive)
        );
    }

    #[test]
    fn single_side_settlement_refused_on_live_link() {
        let (mut a, mut b) = funded_pair();
        // Every fund-moving single-side transition refuses while the
        // link is live and the state is non-terminal.
        assert_eq!(
            a.release(ALICE, T0, 1_000, None, BOB),
            Err(EscrowError::SwapLinkActive)
        );
        assert_eq!(
            a.release_via_cpi(ALICE, T0, 1_000, None, BOB, 0, &cpi_invocation(), |_| Ok(1_000)),
            Err(EscrowError::SwapLinkActive)
        );
        assert_eq!(a.cancel(ALICE, None, ALICE, 0), Err(EscrowError::SwapLinkActive));
        assert_eq!(
            a.cancel_partial(ALICE, 100, None, ALICE),
            Err(EscrowError::SwapLinkActive)
        );
        assert_eq!(
            a.cancel_expired(ALICE, EXPIRES_AT + 1, None, ALICE),
            Err(EscrowError::SwapLinkActive)
        );
        // `claim` needs a vesting schedule to reach the state gate;
        // build a linked pair with one.
        let (mut va, mut vb) = pair();
        let schedule =
            super::super::VestingSchedule::new(T0, T0 + 10_000).unwrap();
        va = va.with_vesting(schedule).unwrap();
        link_swap(&mut va, &mut vb, ALICE, ID_A, ID_B, 1_000, 500).unwrap();
        va.fund(ALICE, T0).unwrap();
        vb.fund(BOB, T0).unwrap();
        assert_eq!(
            va.claim(BOB, T0 + 5_000, None, BOB),
            Err(EscrowError::SwapLinkActive)
        );
        let _ = b;
    }

    #[test]
    fn single_side_resolve_and_slash_refused_on_live_link() {
        // `resolve` (Disputed) and `slash` (Funded) are fund-moving
        // too — both refuse on a live link.
        let (mut a, mut b) = pair();
        a = a.with_arbiter(MALLORY).unwrap();
        link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500).unwrap();
        a.fund(ALICE, T0).unwrap();
        b.fund(BOB, T0).unwrap();
        a.escalate(ALICE, T0 + 1, a.remaining_amount(), None, None, 0).unwrap();
        assert_eq!(
            a.resolve(MALLORY, 600, T0 + 1, None, None, BOB),
            Err(EscrowError::SwapLinkActive)
        );
        let (mut c, _) = funded_pair();
        assert_eq!(
            c.slash(ALICE, 100, None, T0),
            Err(EscrowError::SwapLinkActive)
        );
    }

    #[test]
    fn cancel_swap_cancels_both_sides() {
        let (mut a, mut b) = funded_pair();
        cancel_swap(&mut a, &mut b, ALICE, ID_A, ID_B, None, ALICE, None, BOB).unwrap();
        assert_eq!(a.state(), EscrowState::Cancelled);
        assert_eq!(b.state(), EscrowState::Cancelled);
        // The link persists as the audit trail.
        assert_eq!(a.swap_link(), Some(ID_B));
        assert_eq!(b.swap_link(), Some(ID_A));
        // The other initializer may trigger it too.
        let (mut c, mut d) = funded_pair();
        cancel_swap(&mut c, &mut d, BOB, ID_A, ID_B, None, ALICE, None, BOB).unwrap();
        assert_eq!(c.state(), EscrowState::Cancelled);
        assert_eq!(d.state(), EscrowState::Cancelled);
    }

    #[test]
    fn cancel_swap_rejects_stranger_and_operator() {
        let (mut a, mut b) = funded_pair();
        // A stranger is Unauthorized.
        assert_eq!(
            cancel_swap(&mut a, &mut b, MALLORY, ID_A, ID_B, None, ALICE, None, BOB),
            Err(EscrowError::Unauthorized)
        );
        // An AV-104 operator is Unauthorized — pair ops are party-only.
        assert_eq!(
            cancel_swap(&mut a, &mut b, OPERATOR, ID_A, ID_B, None, ALICE, None, BOB),
            Err(EscrowError::Unauthorized)
        );
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(b.state(), EscrowState::Funded);
    }

    #[test]
    fn cancel_swap_expired_needs_both_sides_eligible() {
        // Both eligible: both cancel.
        let (mut a, mut b) = pair();
        a = a.with_grace_period(0).unwrap();
        link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500).unwrap();
        a.fund(ALICE, T0).unwrap();
        b.fund(BOB, T0).unwrap();
        let (init_a, taker_a, penalty_a, init_b, taker_b, penalty_b) = cancel_swap_expired(
            &mut a,
            &mut b,
            ALICE,
            ID_A,
            ID_B,
            EXPIRES_AT + 1,
            None,
            ALICE,
            None,
            BOB,
        )
        .unwrap();
        assert_eq!((init_a, taker_a, penalty_a), (1_000, 0, 0));
        assert_eq!((init_b, taker_b, penalty_b), (500, 0, 0));
        assert_eq!(a.state(), EscrowState::Cancelled);
        assert_eq!(b.state(), EscrowState::Cancelled);
        // One side ineligible: atomic refusal, both unchanged.
        let (mut c, mut d) = pair();
        c = c.with_grace_period(100_000).unwrap();
        link_swap(&mut c, &mut d, ALICE, ID_A, ID_B, 1_000, 500).unwrap();
        c.fund(ALICE, T0).unwrap();
        d.fund(BOB, T0).unwrap();
        assert_eq!(
            cancel_swap_expired(
                &mut c, &mut d, ALICE, ID_A, ID_B, EXPIRES_AT + 1, None, ALICE, None,
                BOB,
            ),
            Err(EscrowError::NotExpired)
        );
        assert_eq!(c.state(), EscrowState::Funded);
        assert_eq!(d.state(), EscrowState::Funded);
    }

    #[test]
    fn swap_error_codes_pinned() {
        assert_eq!(EscrowError::InvalidSwapParties.code(), 161);
        assert_eq!(EscrowError::InvalidSwapAmounts.code(), 162);
        assert_eq!(EscrowError::SwapLinkActive.code(), 163);
        assert!(EscrowError::all().contains(&EscrowError::InvalidSwapParties));
        assert!(EscrowError::all().contains(&EscrowError::InvalidSwapAmounts));
        assert!(EscrowError::all().contains(&EscrowError::SwapLinkActive));
    }

    #[test]
    fn indexed_pair_emits_swap_linked_in_a_then_b_order() {
        use super::super::events::EscrowEventKind;
        let ia = IndexedEscrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT, ID_A, T0).unwrap();
        let ib = IndexedEscrow::initialize(BOB, ALICE, 500, EXPIRES_AT, ID_B, T0).unwrap();
        let mut a = ia;
        let mut b = ib;
        IndexedEscrow::link_swap_pair(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500, T0 + 1)
            .unwrap();
        let ev_a = a.drain_events();
        let ev_b = b.drain_events();
        // Each escrow's log: Initialized (seq 0), then SwapLinked (seq
        // 1) — the deterministic A→B emission order.
        assert_eq!(ev_a.len(), 2);
        assert_eq!(ev_a[1].kind, EscrowEventKind::SwapLinked);
        assert_eq!(ev_a[1].seq, 1);
        assert_eq!(ev_b.len(), 2);
        assert_eq!(ev_b[1].kind, EscrowEventKind::SwapLinked);
        assert_eq!(ev_b[1].seq, 1);
        assert_eq!(ev_a[1].kind.discriminant(), 55);
        // Failure emits nothing.
        let mut c =
            IndexedEscrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT, ID_A, T0).unwrap();
        let mut d =
            IndexedEscrow::initialize(BOB, ALICE, 500, EXPIRES_AT, ID_B, T0).unwrap();
        c.drain_events();
        d.drain_events();
        assert_eq!(
            IndexedEscrow::link_swap_pair(&mut c, &mut d, MALLORY, ID_A, ID_B, 1_000, 500, T0 + 1),
            Err(EscrowError::Unauthorized)
        );
        assert!(c.drain_events().is_empty());
        assert!(d.drain_events().is_empty());
    }

    #[test]
    fn indexed_release_swap_pair_emits_released_a_then_b() {
        use super::super::events::EscrowEventKind;
        let mut a =
            IndexedEscrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT, ID_A, T0).unwrap();
        let mut b =
            IndexedEscrow::initialize(BOB, ALICE, 500, EXPIRES_AT, ID_B, T0).unwrap();
        IndexedEscrow::link_swap_pair(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500, T0 + 1)
            .unwrap();
        a.fund(ALICE, T0 + 2).unwrap();
        b.fund(BOB, T0 + 2).unwrap();
        a.drain_events();
        b.drain_events();
        let (payout_a, fee_a, payout_b, fee_b) = IndexedEscrow::release_swap_pair(
            &mut a,
            &mut b,
            ALICE,
            ID_A,
            ID_B,
            T0 + 3,
            1_000,
            None,
            BOB,
            500,
            None,
            ALICE,
        )
        .unwrap();
        assert_eq!((payout_a, fee_a, payout_b, fee_b), (1_000, 0, 500, 0));
        let ev_a = a.drain_events();
        let ev_b = b.drain_events();
        assert_eq!(ev_a.len(), 1);
        assert_eq!(ev_a[0].kind, EscrowEventKind::Released);
        assert_eq!(ev_a[0].from, EscrowState::Funded);
        assert_eq!(ev_a[0].to, EscrowState::Released);
        assert_eq!(ev_b.len(), 1);
        assert_eq!(ev_b[0].kind, EscrowEventKind::Released);
        // Atomicity at the event layer: a B-side failure emits
        // nothing on either side.
        let mut c =
            IndexedEscrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT, ID_A, T0).unwrap();
        let mut d =
            IndexedEscrow::initialize(BOB, ALICE, 500, EXPIRES_AT, ID_B, T0).unwrap();
        IndexedEscrow::link_swap_pair(&mut c, &mut d, ALICE, ID_A, ID_B, 1_000, 500, T0 + 1)
            .unwrap();
        c.fund(ALICE, T0 + 2).unwrap();
        d.fund(BOB, T0 + 2).unwrap();
        c.drain_events();
        d.drain_events();
        assert_eq!(
            IndexedEscrow::release_swap_pair(
                &mut c,
                &mut d,
                MALLORY,
                ID_A,
                ID_B,
                T0 + 3,
                1_000,
                None,
                BOB,
                500,
                None,
                ALICE,
            ),
            Err(EscrowError::Unauthorized)
        );
        assert!(c.drain_events().is_empty());
        assert!(d.drain_events().is_empty());
    }

    #[test]
    fn indexed_cancel_swap_pair_emits_cancelled_a_then_b() {
        use super::super::events::EscrowEventKind;
        let mut a =
            IndexedEscrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT, ID_A, T0).unwrap();
        let mut b =
            IndexedEscrow::initialize(BOB, ALICE, 500, EXPIRES_AT, ID_B, T0).unwrap();
        IndexedEscrow::link_swap_pair(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500, T0 + 1)
            .unwrap();
        a.fund(ALICE, T0 + 2).unwrap();
        b.fund(BOB, T0 + 2).unwrap();
        a.drain_events();
        b.drain_events();
        IndexedEscrow::cancel_swap_pair(
            &mut a,
            &mut b,
            ALICE,
            ID_A,
            ID_B,
            None,
            ALICE,
            None,
            BOB,
            T0 + 3,
        )
        .unwrap();
        let ev_a = a.drain_events();
        let ev_b = b.drain_events();
        assert_eq!(ev_a.len(), 1);
        assert_eq!(ev_a[0].kind, EscrowEventKind::Cancelled);
        assert_eq!(ev_a[0].from, EscrowState::Funded);
        assert_eq!(ev_a[0].to, EscrowState::Cancelled);
        assert_eq!(ev_b.len(), 1);
        assert_eq!(ev_b[0].kind, EscrowEventKind::Cancelled);
    }

    #[test]
    fn indexed_cancel_swap_expired_pair_emits_expired_cancelled() {
        use super::super::events::EscrowEventKind;
        let mut a =
            IndexedEscrow::initialize(ALICE, BOB, 1_000, EXPIRES_AT, ID_A, T0).unwrap();
        let mut b =
            IndexedEscrow::initialize(BOB, ALICE, 500, EXPIRES_AT, ID_B, T0).unwrap();
        IndexedEscrow::link_swap_pair(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500, T0 + 1)
            .unwrap();
        a.fund(ALICE, T0 + 2).unwrap();
        b.fund(BOB, T0 + 2).unwrap();
        a.drain_events();
        b.drain_events();
        let (init_a, taker_a, penalty_a, init_b, taker_b, penalty_b) =
            IndexedEscrow::cancel_swap_expired_pair(
                &mut a,
                &mut b,
                ALICE,
                ID_A,
                ID_B,
                EXPIRES_AT + 1,
                None,
                ALICE,
                None,
                BOB,
            )
            .unwrap();
        assert_eq!(
            (init_a, taker_a, penalty_a, init_b, taker_b, penalty_b),
            (1_000, 0, 0, 500, 0, 0)
        );
        let ev_a = a.drain_events();
        let ev_b = b.drain_events();
        assert_eq!(ev_a.len(), 1);
        assert_eq!(ev_a[0].kind, EscrowEventKind::ExpiredCancelled);
        assert_eq!(ev_b.len(), 1);
        assert_eq!(ev_b[0].kind, EscrowEventKind::ExpiredCancelled);
    }

    // ---- AV-601: TWAP-gated atomic swap release ----

    const SLOT: u64 = 1_000_000;

    /// Constant-price feed whose history covers the full 100-slot
    /// window ending at `SLOT`: the TWAP is exactly `price`, and the
    /// quote is fresh at `T0`.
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

    /// The mirrored pair with an optional 100-slot AtOrAbove TWAP
    /// gate per leg (target given), linked and funded.
    fn gated_funded_pair(gate_a: Option<u64>, gate_b: Option<u64>) -> (Escrow, Escrow) {
        use super::super::PriceDirection;
        let (mut a, mut b) = pair();
        if let Some(target) = gate_a {
            a = a
                .with_twap_gate(100, target, PriceDirection::AtOrAbove)
                .unwrap();
        }
        if let Some(target) = gate_b {
            b = b
                .with_twap_gate(100, target, PriceDirection::AtOrAbove)
                .unwrap();
        }
        link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500).unwrap();
        a.fund(ALICE, T0).unwrap();
        b.fund(BOB, T0).unwrap();
        (a, b)
    }

    fn release_gated(
        a: &mut Escrow,
        b: &mut Escrow,
        caller: [u8; 32],
        feed_a: &dyn PriceFeed,
        feed_b: &dyn PriceFeed,
    ) -> Result<(u64, u64, u64, u64), EscrowError> {
        release_swap_twap_gated(
            a, b, caller, ID_A, ID_B, T0, SLOT, 1_000, None, BOB, 500, None, ALICE, feed_a, feed_b,
        )
    }

    #[test]
    fn release_swap_twap_gated_ungated_pair_equals_plain() {
        // No gate on either leg: exactly `release_swap`, even on
        // dark feeds (the require_twap_gate no-ops never read them).
        let (mut a, mut b) = gated_funded_pair(None, None);
        let dark = super::super::ScriptedPriceFeed::empty();
        let (payout_a, fee_a, payout_b, fee_b) =
            release_gated(&mut a, &mut b, ALICE, &dark, &dark).unwrap();
        assert_eq!((payout_a, fee_a, payout_b, fee_b), (1_000, 0, 500, 0));
        assert_eq!(a.state(), EscrowState::Released);
        assert_eq!(b.state(), EscrowState::Released);
        assert_eq!(a.swap_link(), Some(ID_B));
        assert_eq!(b.swap_link(), Some(ID_A));
    }

    #[test]
    fn release_swap_twap_gated_leg_a_failure_blocks_both_and_retries() {
        let (mut a, mut b) = gated_funded_pair(Some(100), None);
        // Window average 99 < floor 100 on leg A.
        let below = twap_feed(99);
        let dark = super::super::ScriptedPriceFeed::empty();
        assert_eq!(
            release_gated(&mut a, &mut b, ALICE, &below, &dark),
            Err(EscrowError::TwapGateNotSatisfied)
        );
        assert_eq!(EscrowError::TwapGateNotSatisfied.code(), 186);
        // Both legs bit-untouched, link intact as the audit trail.
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(b.state(), EscrowState::Funded);
        assert_eq!(a.released_amount(), 0);
        assert_eq!(b.released_amount(), 0);
        assert_eq!(a.swap_link(), Some(ID_B));
        assert_eq!(b.swap_link(), Some(ID_A));
        // The same pair release retries once the average holds
        // (exactly at the floor counts as satisfied, AtOrAbove).
        let at_floor = twap_feed(100);
        let (payout_a, _, payout_b, _) =
            release_gated(&mut a, &mut b, ALICE, &at_floor, &dark).unwrap();
        assert_eq!((payout_a, payout_b), (1_000, 500));
        assert_eq!(a.state(), EscrowState::Released);
        assert_eq!(b.state(), EscrowState::Released);
    }

    #[test]
    fn release_swap_twap_gated_leg_b_failure_blocks_both() {
        let (mut a, mut b) = gated_funded_pair(None, Some(200));
        let dark = super::super::ScriptedPriceFeed::empty();
        let below = twap_feed(150);
        assert_eq!(
            release_gated(&mut a, &mut b, BOB, &dark, &below),
            Err(EscrowError::TwapGateNotSatisfied)
        );
        // Leg A never moved even though its own (ungated) side was
        // ready: the pair is all-or-nothing.
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(a.released_amount(), 0);
        assert_eq!(b.state(), EscrowState::Funded);
        assert_eq!(a.swap_link(), Some(ID_B));
    }

    #[test]
    fn release_swap_twap_gated_both_gates_pass_per_side_feeds() {
        // Distinct floors per leg, each judged by its own feed: the
        // feeds are never merged.
        let (mut a, mut b) = gated_funded_pair(Some(100), Some(200));
        let feed_a = twap_feed(150);
        let feed_b = twap_feed(250);
        // Swapped feeds fail: leg B's floor 200 is unmet by leg A's
        // 150 feed, proving each gate reads its own side's feed.
        assert_eq!(
            release_gated(&mut a, &mut b, ALICE, &feed_b, &feed_a),
            Err(EscrowError::TwapGateNotSatisfied)
        );
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(b.state(), EscrowState::Funded);
        let (payout_a, fee_a, payout_b, fee_b) =
            release_gated(&mut a, &mut b, ALICE, &feed_a, &feed_b).unwrap();
        assert_eq!((payout_a, fee_a, payout_b, fee_b), (1_000, 0, 500, 0));
        assert_eq!(a.state(), EscrowState::Released);
        assert_eq!(b.state(), EscrowState::Released);
        assert_eq!(a.swap_link(), Some(ID_B));
        assert_eq!(b.swap_link(), Some(ID_A));
    }

    #[test]
    fn release_swap_twap_gated_ungated_side_dark_feed_skipped() {
        // Only leg B gated: leg A's dark feed is never read and
        // cannot block the pair.
        let (mut a, mut b) = gated_funded_pair(None, Some(200));
        let dark = super::super::ScriptedPriceFeed::empty();
        let feed_b = twap_feed(250);
        let (payout_a, _, payout_b, _) =
            release_gated(&mut a, &mut b, ALICE, &dark, &feed_b).unwrap();
        assert_eq!((payout_a, payout_b), (1_000, 500));
    }

    #[test]
    fn release_swap_twap_gated_dark_feed_on_gated_side_fails_closed() {
        let (mut a, mut b) = gated_funded_pair(Some(100), Some(200));
        let dark = super::super::ScriptedPriceFeed::empty();
        let feed_b = twap_feed(250);
        assert_eq!(
            release_gated(&mut a, &mut b, ALICE, &dark, &feed_b),
            Err(EscrowError::TwapGateNotSatisfied)
        );
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(b.state(), EscrowState::Funded);
        assert_eq!(a.released_amount(), 0);
        assert_eq!(b.released_amount(), 0);
    }

    #[test]
    fn release_swap_twap_gated_thin_history_fails_closed() {
        use super::super::{PriceQuote, PriceSample, ScriptedPriceFeed};
        let (mut a, mut b) = gated_funded_pair(Some(100), None);
        // History starts mid-window: the left edge is unknown, so
        // the average cannot be trusted even at a high price.
        let thin = ScriptedPriceFeed::new(
            PriceQuote {
                price: 10_000,
                observed_at: T0,
            },
            vec![PriceSample {
                slot: SLOT - 50,
                price: 10_000,
            }],
        );
        let dark = ScriptedPriceFeed::empty();
        assert_eq!(
            release_gated(&mut a, &mut b, ALICE, &thin, &dark),
            Err(EscrowError::TwapGateNotSatisfied)
        );
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(b.state(), EscrowState::Funded);
    }

    #[test]
    fn release_swap_twap_gated_stale_quote_fails_closed() {
        use super::super::{PriceQuote, PriceSample, ScriptedPriceFeed};
        let (mut a, mut b) = gated_funded_pair(Some(100), None);
        // Full-window history at a passing price, but the latest
        // quote is older than the default 300s staleness bound.
        let stale = ScriptedPriceFeed::new(
            PriceQuote {
                price: 150,
                observed_at: T0 - 301,
            },
            vec![PriceSample {
                slot: SLOT - 100,
                price: 150,
            }],
        );
        let dark = ScriptedPriceFeed::empty();
        assert_eq!(
            release_gated(&mut a, &mut b, ALICE, &stale, &dark),
            Err(EscrowError::TwapGateNotSatisfied)
        );
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(b.state(), EscrowState::Funded);
    }

    #[test]
    fn release_swap_twap_gated_ordering_pause_party_link_before_gate() {
        // AV-601 ordering pin: pause → party-only → cross-link all
        // answer before either TWAP gate, so a stranger, a paused
        // vault, or a mismatched pair never hears a gate verdict.
        use super::super::PriceDirection;
        let (mut a, mut b) = pair();
        a = a
            .with_twap_gate(100, 100, PriceDirection::AtOrAbove)
            .unwrap()
            .with_pause_authority(ALICE)
            .unwrap();
        link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500).unwrap();
        a.fund(ALICE, T0).unwrap();
        b.fund(BOB, T0).unwrap();
        let below = twap_feed(99);
        let dark = super::super::ScriptedPriceFeed::empty();
        // Stranger (and operator) + failing gate: Unauthorized.
        assert_eq!(
            release_gated(&mut a, &mut b, MALLORY, &below, &dark),
            Err(EscrowError::Unauthorized)
        );
        assert_eq!(
            release_gated(&mut a, &mut b, OPERATOR, &below, &dark),
            Err(EscrowError::Unauthorized)
        );
        // Mismatched pair claim + failing gate: InvalidSwapParties.
        assert_eq!(
            release_swap_twap_gated(
                &mut a, &mut b, ALICE, ID_B, ID_A, T0, SLOT, 1_000, None, BOB, 500, None, ALICE,
                &below, &dark,
            ),
            Err(EscrowError::InvalidSwapParties)
        );
        // Paused leg + failing gate: Paused.
        a.pause(ALICE, None).unwrap();
        assert_eq!(
            release_gated(&mut a, &mut b, ALICE, &below, &dark),
            Err(EscrowError::Paused)
        );
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(b.state(), EscrowState::Funded);
    }

    #[test]
    fn release_swap_twap_gated_gate_pass_still_atomic_on_dry_run_failure() {
        // Passing gates never bypass the two-phase atomicity: leg
        // B's timelock still refuses the whole pair in the dry run.
        use super::super::PriceDirection;
        let (mut a, mut b) = pair();
        a = a
            .with_twap_gate(100, 100, PriceDirection::AtOrAbove)
            .unwrap();
        b = b.with_timelock(T0 + 10_000).unwrap();
        link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500).unwrap();
        a.fund(ALICE, T0).unwrap();
        b.fund(BOB, T0).unwrap();
        let feed_a = twap_feed(150);
        let dark = super::super::ScriptedPriceFeed::empty();
        assert_eq!(
            release_gated(&mut a, &mut b, ALICE, &feed_a, &dark),
            Err(EscrowError::TimelockNotReached)
        );
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(a.released_amount(), 0);
        assert_eq!(b.state(), EscrowState::Funded);
        assert_eq!(a.swap_link(), Some(ID_B));
    }

    #[test]
    fn release_swap_twap_gated_dual_gate_price_not_separately_evaluated() {
        // AV-601 dual-gate pin (mirroring AV-597/598/600): leg A
        // carries both gates; the spot quote sits below the price
        // floor while the window average clears the TWAP floor, and
        // the TWAP-routed pair settles — the price gate is not
        // separately evaluated on the swap path.
        use super::super::{PriceDirection, PriceGate, PriceQuote, PriceSample, ScriptedPriceFeed};
        let (mut a, mut b) = pair();
        a = a
            .with_price_gate(PriceGate {
                direction: PriceDirection::AtOrAbove,
                target: 200,
                max_staleness_secs: 300,
            })
            .unwrap()
            .with_twap_gate(100, 100, PriceDirection::AtOrAbove)
            .unwrap();
        link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500).unwrap();
        a.fund(ALICE, T0).unwrap();
        b.fund(BOB, T0).unwrap();
        // Spot 50 < price floor 200; window average 150 >= TWAP
        // floor 100.
        let feed_a = ScriptedPriceFeed::new(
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
            a.require_price_gate(&feed_a, T0),
            Err(EscrowError::PriceGateNotSatisfied),
            "the price gate alone would refuse leg A"
        );
        let dark = ScriptedPriceFeed::empty();
        let (payout_a, _, payout_b, _) =
            release_gated(&mut a, &mut b, ALICE, &feed_a, &dark).unwrap();
        assert_eq!((payout_a, payout_b), (1_000, 500));
    }

    #[test]
    fn indexed_release_swap_twap_gated_pair_emits_released_a_then_b() {
        use super::super::events::EscrowEventKind;
        let (a, b) = gated_funded_pair(Some(100), None);
        let mut ia = IndexedEscrow::wrap(ID_A, a);
        let mut ib = IndexedEscrow::wrap(ID_B, b);
        let below = twap_feed(99);
        let dark = super::super::ScriptedPriceFeed::empty();
        // Gate failure emits nothing on either leg.
        assert_eq!(
            IndexedEscrow::release_swap_twap_gated_pair(
                &mut ia, &mut ib, ALICE, ID_A, ID_B, T0, SLOT, 1_000, None, BOB, 500, None, ALICE,
                &below, &dark,
            ),
            Err(EscrowError::TwapGateNotSatisfied)
        );
        assert!(ia.drain_events().is_empty());
        assert!(ib.drain_events().is_empty());
        // Success emits Released per leg, A then B, like the plain
        // pair release — no new event kind.
        let feed_a = twap_feed(150);
        let (payout_a, fee_a, payout_b, fee_b) = IndexedEscrow::release_swap_twap_gated_pair(
            &mut ia, &mut ib, ALICE, ID_A, ID_B, T0, SLOT, 1_000, None, BOB, 500, None, ALICE,
            &feed_a, &dark,
        )
        .unwrap();
        assert_eq!((payout_a, fee_a, payout_b, fee_b), (1_000, 0, 500, 0));
        let ev_a = ia.drain_events();
        let ev_b = ib.drain_events();
        assert_eq!(ev_a.len(), 1);
        assert_eq!(ev_a[0].kind, EscrowEventKind::Released);
        assert_eq!(ev_a[0].from, EscrowState::Funded);
        assert_eq!(ev_a[0].to, EscrowState::Released);
        assert_eq!(ev_b.len(), 1);
        assert_eq!(ev_b[0].kind, EscrowEventKind::Released);
    }

    #[test]
    fn release_swap_twap_gate_handler_specs_pinned() {
        // AV-601/604: no new instruction — the existing
        // release_swap handler auto-routes through the pair-level
        // TWAP gates when either leg has one configured, else
        // through the pair-level price gates when either leg has
        // one (routing priority TWAP > price > plain), taking each
        // gated leg's oracle account
        // from the remaining accounts in leg order via
        // read_oracle_history + read_oracle_quote (history first,
        // missing/short/thin fails closed with
        // TwapGateNotSatisfied); the all-ungated wiring is
        // byte-identical. (The Anchor handler itself needs a live
        // Context, so the wiring contract is pinned here in the
        // instruction spec, the AV-597 precedent.)
        let spec = super::super::anchor_idl_tests::INSTRUCTIONS
            .iter()
            .find(|s| s.name == "release_swap")
            .expect("INSTRUCTIONS carries release_swap");
        assert_eq!(spec.method, "crate::release_swap");
        for phrase in [
            "AV-601",
            "release_swap_twap_gated",
            "TwapGateNotSatisfied",
            "AV-604",
            "release_swap_price_gated",
            "PriceGateNotSatisfied",
            "TWAP > price > plain",
            "not separately evaluated",
            "before the two-phase dry run",
            "each gated leg judged against its own feed",
            "remaining accounts in leg order",
            "read_oracle_history",
            "fails closed",
            "byte-identical",
            "Released",
            "AV-607",
            "release_swap_slot_gated",
            "TimelockNotReached",
            "slot timelocks are checked first",
            "clock sysvar slot",
            "fund_slot + slot_timelock_slots",
        ] {
            assert!(
                spec.input_mapping.contains(phrase),
                "input_mapping must mention {phrase}"
            );
        }
    }

    // ---- AV-604: price-gated atomic swap release ----

    /// Spot-only feed fresh at `T0` (no history — the price gate
    /// never reads it).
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

    /// The mirrored pair with an optional AtOrAbove price gate per
    /// leg (target given, 300s staleness), linked and funded.
    fn price_gated_funded_pair(gate_a: Option<u64>, gate_b: Option<u64>) -> (Escrow, Escrow) {
        use super::super::{PriceDirection, PriceGate};
        let (mut a, mut b) = pair();
        if let Some(target) = gate_a {
            a = a
                .with_price_gate(PriceGate {
                    direction: PriceDirection::AtOrAbove,
                    target,
                    max_staleness_secs: 300,
                })
                .unwrap();
        }
        if let Some(target) = gate_b {
            b = b
                .with_price_gate(PriceGate {
                    direction: PriceDirection::AtOrAbove,
                    target,
                    max_staleness_secs: 300,
                })
                .unwrap();
        }
        link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500).unwrap();
        a.fund(ALICE, T0).unwrap();
        b.fund(BOB, T0).unwrap();
        (a, b)
    }

    fn release_price_gated(
        a: &mut Escrow,
        b: &mut Escrow,
        caller: [u8; 32],
        feed_a: &dyn PriceFeed,
        feed_b: &dyn PriceFeed,
    ) -> Result<(u64, u64, u64, u64), EscrowError> {
        release_swap_price_gated(
            a, b, caller, ID_A, ID_B, T0, 1_000, None, BOB, 500, None, ALICE, feed_a, feed_b,
        )
    }

    #[test]
    fn release_swap_price_gated_ungated_pair_equals_plain() {
        // No gate on either leg: exactly `release_swap`, even on
        // dark feeds (the require_price_gate no-ops never read them).
        let (mut a, mut b) = price_gated_funded_pair(None, None);
        let dark = super::super::ScriptedPriceFeed::empty();
        let (payout_a, fee_a, payout_b, fee_b) =
            release_price_gated(&mut a, &mut b, ALICE, &dark, &dark).unwrap();
        assert_eq!((payout_a, fee_a, payout_b, fee_b), (1_000, 0, 500, 0));
        assert_eq!(a.state(), EscrowState::Released);
        assert_eq!(b.state(), EscrowState::Released);
        assert_eq!(a.swap_link(), Some(ID_B));
        assert_eq!(b.swap_link(), Some(ID_A));
    }

    #[test]
    fn release_swap_price_gated_leg_a_failure_blocks_both_and_retries() {
        let (mut a, mut b) = price_gated_funded_pair(Some(100), None);
        // Spot 99 < floor 100 on leg A.
        let below = spot_feed(99);
        let dark = super::super::ScriptedPriceFeed::empty();
        assert_eq!(
            release_price_gated(&mut a, &mut b, ALICE, &below, &dark),
            Err(EscrowError::PriceGateNotSatisfied)
        );
        assert_eq!(EscrowError::PriceGateNotSatisfied.code(), 175);
        // Both legs bit-untouched, link intact as the audit trail.
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(b.state(), EscrowState::Funded);
        assert_eq!(a.released_amount(), 0);
        assert_eq!(b.released_amount(), 0);
        assert_eq!(a.swap_link(), Some(ID_B));
        assert_eq!(b.swap_link(), Some(ID_A));
        // The same pair release retries once the spot holds
        // (exactly at the floor counts as satisfied, AtOrAbove).
        let at_floor = spot_feed(100);
        let (payout_a, _, payout_b, _) =
            release_price_gated(&mut a, &mut b, ALICE, &at_floor, &dark).unwrap();
        assert_eq!((payout_a, payout_b), (1_000, 500));
        assert_eq!(a.state(), EscrowState::Released);
        assert_eq!(b.state(), EscrowState::Released);
    }

    #[test]
    fn release_swap_price_gated_leg_b_failure_blocks_both() {
        let (mut a, mut b) = price_gated_funded_pair(None, Some(200));
        let dark = super::super::ScriptedPriceFeed::empty();
        let below = spot_feed(150);
        assert_eq!(
            release_price_gated(&mut a, &mut b, BOB, &dark, &below),
            Err(EscrowError::PriceGateNotSatisfied)
        );
        // Leg A never moved even though its own (ungated) side was
        // ready: the pair is all-or-nothing.
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(a.released_amount(), 0);
        assert_eq!(b.state(), EscrowState::Funded);
        assert_eq!(a.swap_link(), Some(ID_B));
    }

    #[test]
    fn release_swap_price_gated_both_gates_pass_per_side_feeds() {
        // Distinct floors per leg, each judged by its own feed: the
        // feeds are never merged.
        let (mut a, mut b) = price_gated_funded_pair(Some(100), Some(200));
        let feed_a = spot_feed(150);
        let feed_b = spot_feed(250);
        // Swapped feeds fail: leg B's floor 200 is unmet by leg A's
        // 150 feed, proving each gate reads its own side's feed.
        assert_eq!(
            release_price_gated(&mut a, &mut b, ALICE, &feed_b, &feed_a),
            Err(EscrowError::PriceGateNotSatisfied)
        );
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(b.state(), EscrowState::Funded);
        let (payout_a, fee_a, payout_b, fee_b) =
            release_price_gated(&mut a, &mut b, ALICE, &feed_a, &feed_b).unwrap();
        assert_eq!((payout_a, fee_a, payout_b, fee_b), (1_000, 0, 500, 0));
        assert_eq!(a.state(), EscrowState::Released);
        assert_eq!(b.state(), EscrowState::Released);
        assert_eq!(a.swap_link(), Some(ID_B));
        assert_eq!(b.swap_link(), Some(ID_A));
    }

    #[test]
    fn release_swap_price_gated_ungated_side_dark_feed_skipped() {
        // Only leg B gated: leg A's dark feed is never read and
        // cannot block the pair.
        let (mut a, mut b) = price_gated_funded_pair(None, Some(200));
        let dark = super::super::ScriptedPriceFeed::empty();
        let feed_b = spot_feed(250);
        let (payout_a, _, payout_b, _) =
            release_price_gated(&mut a, &mut b, ALICE, &dark, &feed_b).unwrap();
        assert_eq!((payout_a, payout_b), (1_000, 500));
    }

    #[test]
    fn release_swap_price_gated_dark_feed_on_gated_side_fails_closed() {
        let (mut a, mut b) = price_gated_funded_pair(Some(100), Some(200));
        let dark = super::super::ScriptedPriceFeed::empty();
        let feed_b = spot_feed(250);
        assert_eq!(
            release_price_gated(&mut a, &mut b, ALICE, &dark, &feed_b),
            Err(EscrowError::PriceGateNotSatisfied)
        );
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(b.state(), EscrowState::Funded);
        assert_eq!(a.released_amount(), 0);
        assert_eq!(b.released_amount(), 0);
    }

    #[test]
    fn release_swap_price_gated_stale_quote_fails_closed() {
        use super::super::{PriceQuote, ScriptedPriceFeed};
        let (mut a, mut b) = price_gated_funded_pair(Some(100), None);
        // Passing spot, but the quote is older than the gate's
        // 300s staleness bound.
        let stale = ScriptedPriceFeed::new(
            PriceQuote {
                price: 150,
                observed_at: T0 - 301,
            },
            vec![],
        );
        let dark = ScriptedPriceFeed::empty();
        assert_eq!(
            release_price_gated(&mut a, &mut b, ALICE, &stale, &dark),
            Err(EscrowError::PriceGateNotSatisfied)
        );
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(b.state(), EscrowState::Funded);
    }

    #[test]
    fn release_swap_price_gated_ordering_pause_party_link_before_gate() {
        // AV-604 ordering pin: pause → party-only → cross-link all
        // answer before either price gate, so a stranger, a paused
        // vault, or a mismatched pair never hears a gate verdict.
        use super::super::{PriceDirection, PriceGate};
        let (mut a, mut b) = pair();
        a = a
            .with_price_gate(PriceGate {
                direction: PriceDirection::AtOrAbove,
                target: 100,
                max_staleness_secs: 300,
            })
            .unwrap()
            .with_pause_authority(ALICE)
            .unwrap();
        link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500).unwrap();
        a.fund(ALICE, T0).unwrap();
        b.fund(BOB, T0).unwrap();
        let below = spot_feed(99);
        let dark = super::super::ScriptedPriceFeed::empty();
        // Stranger (and operator) + failing gate: Unauthorized.
        assert_eq!(
            release_price_gated(&mut a, &mut b, MALLORY, &below, &dark),
            Err(EscrowError::Unauthorized)
        );
        assert_eq!(
            release_price_gated(&mut a, &mut b, OPERATOR, &below, &dark),
            Err(EscrowError::Unauthorized)
        );
        // Mismatched pair claim + failing gate: InvalidSwapParties.
        assert_eq!(
            release_swap_price_gated(
                &mut a, &mut b, ALICE, ID_B, ID_A, T0, 1_000, None, BOB, 500, None, ALICE,
                &below, &dark,
            ),
            Err(EscrowError::InvalidSwapParties)
        );
        // Paused leg + failing gate: Paused.
        a.pause(ALICE, None).unwrap();
        assert_eq!(
            release_price_gated(&mut a, &mut b, ALICE, &below, &dark),
            Err(EscrowError::Paused)
        );
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(b.state(), EscrowState::Funded);
    }

    #[test]
    fn release_swap_price_gated_gate_pass_still_atomic_on_dry_run_failure() {
        // Passing gates never bypass the two-phase atomicity: leg
        // B's timelock still refuses the whole pair in the dry run.
        use super::super::{PriceDirection, PriceGate};
        let (mut a, mut b) = pair();
        a = a
            .with_price_gate(PriceGate {
                direction: PriceDirection::AtOrAbove,
                target: 100,
                max_staleness_secs: 300,
            })
            .unwrap();
        b = b.with_timelock(T0 + 10_000).unwrap();
        link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500).unwrap();
        a.fund(ALICE, T0).unwrap();
        b.fund(BOB, T0).unwrap();
        let feed_a = spot_feed(150);
        let dark = super::super::ScriptedPriceFeed::empty();
        assert_eq!(
            release_price_gated(&mut a, &mut b, ALICE, &feed_a, &dark),
            Err(EscrowError::TimelockNotReached)
        );
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(a.released_amount(), 0);
        assert_eq!(b.state(), EscrowState::Funded);
        assert_eq!(a.swap_link(), Some(ID_B));
    }

    #[test]
    fn indexed_release_swap_price_gated_pair_emits_released_a_then_b() {
        use super::super::events::EscrowEventKind;
        let (a, b) = price_gated_funded_pair(Some(100), None);
        let mut ia = IndexedEscrow::wrap(ID_A, a);
        let mut ib = IndexedEscrow::wrap(ID_B, b);
        let below = spot_feed(99);
        let dark = super::super::ScriptedPriceFeed::empty();
        // Gate failure emits nothing on either leg.
        assert_eq!(
            IndexedEscrow::release_swap_price_gated_pair(
                &mut ia, &mut ib, ALICE, ID_A, ID_B, T0, 1_000, None, BOB, 500, None, ALICE,
                &below, &dark,
            ),
            Err(EscrowError::PriceGateNotSatisfied)
        );
        assert!(ia.drain_events().is_empty());
        assert!(ib.drain_events().is_empty());
        // Success emits Released per leg, A then B, like the plain
        // pair release — no new event kind.
        let feed_a = spot_feed(150);
        let (payout_a, fee_a, payout_b, fee_b) = IndexedEscrow::release_swap_price_gated_pair(
            &mut ia, &mut ib, ALICE, ID_A, ID_B, T0, 1_000, None, BOB, 500, None, ALICE, &feed_a,
            &dark,
        )
        .unwrap();
        assert_eq!((payout_a, fee_a, payout_b, fee_b), (1_000, 0, 500, 0));
        let ev_a = ia.drain_events();
        let ev_b = ib.drain_events();
        assert_eq!(ev_a.len(), 1);
        assert_eq!(ev_a[0].kind, EscrowEventKind::Released);
        assert_eq!(ev_a[0].from, EscrowState::Funded);
        assert_eq!(ev_a[0].to, EscrowState::Released);
        assert_eq!(ev_b.len(), 1);
        assert_eq!(ev_b[0].kind, EscrowEventKind::Released);
    }

    // ---- AV-607: slot-gated atomic swap release ----

    /// The mirrored pair with an optional slot lock per leg
    /// (`(fund_slot, lock_slots)` given), linked and funded at
    /// each leg's funding slot (slot 0 when unlocked).
    fn slot_locked_funded_pair(
        lock_a: Option<(u64, u64)>,
        lock_b: Option<(u64, u64)>,
    ) -> (Escrow, Escrow) {
        let (mut a, mut b) = pair();
        if let Some((_, slots)) = lock_a {
            a = a.with_slot_timelock(slots).unwrap();
        }
        if let Some((_, slots)) = lock_b {
            b = b.with_slot_timelock(slots).unwrap();
        }
        link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500).unwrap();
        a.fund_with_slot(ALICE, T0, lock_a.map_or(0, |(slot, _)| slot))
            .unwrap();
        b.fund_with_slot(BOB, T0, lock_b.map_or(0, |(slot, _)| slot))
            .unwrap();
        (a, b)
    }

    fn release_slot_gated(
        a: &mut Escrow,
        b: &mut Escrow,
        caller: [u8; 32],
        slot: u64,
    ) -> Result<(u64, u64, u64, u64), EscrowError> {
        let clock = super::super::StaticSlotClock::new(slot);
        release_swap_slot_gated(
            a, b, caller, ID_A, ID_B, T0, 1_000, None, BOB, 500, None, ALICE, &clock,
        )
    }

    #[test]
    fn release_swap_slot_gated_ungated_pair_equals_plain() {
        // No slot lock on either leg: exactly `release_swap`,
        // even at slot 0 (the predicate no-ops).
        let (mut a, mut b) = slot_locked_funded_pair(None, None);
        let (payout_a, fee_a, payout_b, fee_b) =
            release_slot_gated(&mut a, &mut b, ALICE, 0).unwrap();
        assert_eq!((payout_a, fee_a, payout_b, fee_b), (1_000, 0, 500, 0));
        assert_eq!(a.state(), EscrowState::Released);
        assert_eq!(b.state(), EscrowState::Released);
        assert_eq!(a.swap_link(), Some(ID_B));
        assert_eq!(b.swap_link(), Some(ID_A));
    }

    #[test]
    fn release_swap_slot_gated_leg_a_locked_blocks_both_and_retries() {
        // Leg A funded at 100_000 with a 1_000-slot lock
        // (unlock 101_000); leg B unlocked.
        let (mut a, mut b) = slot_locked_funded_pair(Some((100_000, 1_000)), None);
        let (before_a, before_b) = (a, b);
        assert_eq!(
            release_slot_gated(&mut a, &mut b, ALICE, 100_999),
            Err(EscrowError::TimelockNotReached)
        );
        assert_eq!(EscrowError::TimelockNotReached.code(), 118);
        // Both legs bit-identical, link intact as the audit
        // trail — the unlocked leg never moved either.
        assert_eq!(a, before_a);
        assert_eq!(b, before_b);
        assert_eq!(a.swap_link(), Some(ID_B));
        assert_eq!(b.swap_link(), Some(ID_A));
        // The same pair release retries at the unlock slot
        // (exactly at the unlock counts as eligible).
        let (payout_a, _, payout_b, _) =
            release_slot_gated(&mut a, &mut b, ALICE, 101_000).unwrap();
        assert_eq!((payout_a, payout_b), (1_000, 500));
        assert_eq!(a.state(), EscrowState::Released);
        assert_eq!(b.state(), EscrowState::Released);
    }

    #[test]
    fn release_swap_slot_gated_leg_b_locked_blocks_both() {
        // Only leg B locked (funded 100_000, unlock 101_000):
        // leg A never moves even though its own side was ready
        // — the pair is all-or-nothing.
        let (mut a, mut b) = slot_locked_funded_pair(None, Some((100_000, 1_000)));
        let (before_a, before_b) = (a, b);
        assert_eq!(
            release_slot_gated(&mut a, &mut b, BOB, 100_999),
            Err(EscrowError::TimelockNotReached)
        );
        assert_eq!(a, before_a);
        assert_eq!(b, before_b);
        assert_eq!(a.released_amount(), 0);
        assert_eq!(b.released_amount(), 0);
        assert_eq!(a.swap_link(), Some(ID_B));
        assert_eq!(b.swap_link(), Some(ID_A));
    }

    #[test]
    fn release_swap_slot_gated_each_leg_judged_on_its_own_fund_slot() {
        // Leg A unlocks at 100_500, leg B at 100_900: at leg
        // A's unlock slot the pair still refuses on leg B —
        // there is no pair-wide unlock.
        let (mut a, mut b) = slot_locked_funded_pair(Some((100_000, 500)), Some((100_400, 500)));
        let (before_a, before_b) = (a, b);
        assert_eq!(
            release_slot_gated(&mut a, &mut b, ALICE, 100_500),
            Err(EscrowError::TimelockNotReached)
        );
        assert_eq!(a, before_a);
        assert_eq!(b, before_b);
        // Once the later leg unlocks, the pair settles.
        let (payout_a, fee_a, payout_b, fee_b) =
            release_slot_gated(&mut a, &mut b, ALICE, 100_900).unwrap();
        assert_eq!((payout_a, fee_a, payout_b, fee_b), (1_000, 0, 500, 0));
    }

    #[test]
    fn release_swap_slot_gated_ordering_pause_party_link_before_gate() {
        // AV-607 ordering pin (mirroring AV-601/604): pause →
        // party-only → cross-link all answer before either slot
        // gate, so a stranger, a paused vault, or a mismatched
        // pair never hears a gate verdict.
        let (mut a, mut b) = pair();
        a = a
            .with_slot_timelock(1_000)
            .unwrap()
            .with_pause_authority(ALICE)
            .unwrap();
        link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500).unwrap();
        a.fund_with_slot(ALICE, T0, 100_000).unwrap();
        b.fund(BOB, T0).unwrap();
        // Stranger (and operator) + locked leg: Unauthorized.
        assert_eq!(
            release_slot_gated(&mut a, &mut b, MALLORY, 100_999),
            Err(EscrowError::Unauthorized)
        );
        assert_eq!(
            release_slot_gated(&mut a, &mut b, OPERATOR, 100_999),
            Err(EscrowError::Unauthorized)
        );
        // Mismatched pair claim + locked leg:
        // InvalidSwapParties.
        let early = super::super::StaticSlotClock::new(100_999);
        assert_eq!(
            release_swap_slot_gated(
                &mut a, &mut b, ALICE, ID_B, ID_A, T0, 1_000, None, BOB, 500, None, ALICE, &early,
            ),
            Err(EscrowError::InvalidSwapParties)
        );
        // Paused leg + locked leg: Paused.
        a.pause(ALICE, None).unwrap();
        assert_eq!(
            release_slot_gated(&mut a, &mut b, ALICE, 100_999),
            Err(EscrowError::Paused)
        );
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(b.state(), EscrowState::Funded);
        assert_eq!(a.released_amount(), 0);
        assert_eq!(b.released_amount(), 0);
    }

    #[test]
    fn release_swap_slot_gated_gate_pass_still_atomic_on_dry_run_failure() {
        // Passing slot gates never bypass the two-phase
        // atomicity: leg B's absolute timelock still refuses
        // the whole pair in the dry run.
        let (mut a, mut b) = pair();
        a = a.with_slot_timelock(1_000).unwrap();
        b = b.with_timelock(T0 + 10_000).unwrap();
        link_swap(&mut a, &mut b, ALICE, ID_A, ID_B, 1_000, 500).unwrap();
        a.fund_with_slot(ALICE, T0, 100_000).unwrap();
        b.fund(BOB, T0).unwrap();
        assert_eq!(
            release_slot_gated(&mut a, &mut b, ALICE, 101_000),
            Err(EscrowError::TimelockNotReached)
        );
        assert_eq!(a.state(), EscrowState::Funded);
        assert_eq!(a.released_amount(), 0);
        assert_eq!(b.state(), EscrowState::Funded);
        assert_eq!(a.swap_link(), Some(ID_B));
    }

    #[test]
    fn indexed_release_swap_slot_gated_pair_emits_released_a_then_b() {
        use super::super::events::EscrowEventKind;
        let (a, b) = slot_locked_funded_pair(Some((100_000, 1_000)), None);
        let mut ia = IndexedEscrow::wrap(ID_A, a);
        let mut ib = IndexedEscrow::wrap(ID_B, b);
        // Gate failure emits nothing on either leg.
        let early = super::super::StaticSlotClock::new(100_999);
        assert_eq!(
            IndexedEscrow::release_swap_slot_gated_pair(
                &mut ia, &mut ib, ALICE, ID_A, ID_B, T0, 1_000, None, BOB, 500, None, ALICE,
                &early,
            ),
            Err(EscrowError::TimelockNotReached)
        );
        assert!(ia.drain_events().is_empty());
        assert!(ib.drain_events().is_empty());
        assert_eq!(ia.inner().released_amount(), 0);
        assert_eq!(ib.inner().released_amount(), 0);
        // Success emits Released per leg, A then B, like the
        // plain pair release — no new event kind.
        let at = super::super::StaticSlotClock::new(101_000);
        let (payout_a, fee_a, payout_b, fee_b) = IndexedEscrow::release_swap_slot_gated_pair(
            &mut ia, &mut ib, ALICE, ID_A, ID_B, T0, 1_000, None, BOB, 500, None, ALICE, &at,
        )
        .unwrap();
        assert_eq!((payout_a, fee_a, payout_b, fee_b), (1_000, 0, 500, 0));
        let ev_a = ia.drain_events();
        let ev_b = ib.drain_events();
        assert_eq!(ev_a.len(), 1);
        assert_eq!(ev_a[0].kind, EscrowEventKind::Released);
        assert_eq!(ev_a[0].from, EscrowState::Funded);
        assert_eq!(ev_a[0].to, EscrowState::Released);
        assert_eq!(ev_b.len(), 1);
        assert_eq!(ev_b[0].kind, EscrowEventKind::Released);
    }

    fn cpi_invocation() -> super::super::CpiInvocation {
        use super::super::AccountMeta;
        super::super::CpiInvocation {
            program_id: [0xE0; 32],
            accounts: vec![AccountMeta {
                pubkey: [0xE1; 32],
                is_signer: false,
                is_writable: true,
            }],
            data: vec![0x01, 0x02],
        }
    }
}
