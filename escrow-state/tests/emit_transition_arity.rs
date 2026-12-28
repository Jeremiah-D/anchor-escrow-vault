//! AV-642: every program-surface `emit_transition` call carries
//! the full 13 arguments.
//!
//! `emit_transition` (program.rs) takes
//! `vault/kind/from/to/payout/fee/refund/at/evidence_hash/
//! rationale_hash/cpi_target/cpi_accounts_hash/caller`, but two
//! handlers called it short: `withdraw_protocol_fees` passed only
//! 7 arguments and stuffed the authority's `[u8; 32]` into the
//! `payout: u64` slot, and `sweep_unclaimed_rent` passed only 9
//! with the swept rent in the `refund` slot and the trailing
//! hash/caller arguments missing. A real Anchor build would not
//! compile either call.
//!
//! The repair mirrors `IndexedEscrow`: `FeeWithdrawn` emits
//! payout 0, fee = withdrawn, refund = remaining withdrawable,
//! caller = the withdrawing authority; `RentSwept` emits all
//! three amount legs zero (the rent moves only via the `close`
//! constraint, the `close_vault` convention — it never poses as
//! a refund) with caller = the sweeping caller. No new
//! instruction, error code, event kind or layout.
//!
//! `program.rs` is not part of the cargo package, so the handler
//! shape is pinned by source text (the AV-636/639/641 precedent):
//! every `emit_transition(` call's top-level argument count, and
//! the two repaired calls' exact slots. The semantics are
//! exercised through the `IndexedEscrow` wrappers the repair
//! mirrors.

use escrow_state::{
    vault_close_rent_reclaimed, Escrow, EscrowError, EscrowEventKind, EscrowState, IndexedEscrow,
};

const ALICE: [u8; 32] = [0xAA; 32]; // initializer
const BOB: [u8; 32] = [0xBB; 32]; // taker
const FEE_RECIPIENT: [u8; 32] = [0xFE; 32];
const CALLER: [u8; 32] = [0x09; 32]; // permissionless sweeper
const VAULT: [u8; 32] = [0x33; 32];
const EXPIRES_AT: u64 = 1_800_000_000;
const FUND_AT: u64 = EXPIRES_AT - 3_600;
const GRACE: u64 = 3_600;

// ----- source-text pins -----

fn program_source() -> String {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = manifest
        .parent()
        .expect("escrow-state lives under the repo root")
        .join("programs/escrow-vault/src/program.rs");
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("program.rs readable at {}: {e}", path.display()))
}

/// Blank out comments and string/char literals (preserving byte
/// offsets and newlines) so `emit_transition(` mentions inside
/// them cannot masquerade as calls, and brackets or commas
/// inside them cannot skew the argument count.
fn code_only(src: &str) -> Vec<u8> {
    let bytes = src.as_bytes();
    let mut out = bytes.to_vec();
    let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
        for b in &mut out[from..to] {
            if *b != b'\n' {
                *b = b' ';
            }
        }
    };
    let mut i = 0;
    while i < bytes.len() {
        let rest = &bytes[i..];
        if rest.starts_with(b"//") {
            let end = rest
                .iter()
                .position(|&b| b == b'\n')
                .map_or(bytes.len(), |p| i + p);
            blank(&mut out, i, end);
            i = end;
        } else if rest.starts_with(b"/*") {
            // Rust block comments nest.
            let mut depth = 0usize;
            let mut j = i;
            while j < bytes.len() {
                if bytes[j..].starts_with(b"/*") {
                    depth += 1;
                    j += 2;
                } else if bytes[j..].starts_with(b"*/") {
                    depth -= 1;
                    j += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    j += 1;
                }
            }
            blank(&mut out, i, j);
            i = j;
        } else if bytes[i] == b'"' {
            let mut j = i + 1;
            while j < bytes.len() {
                match bytes[j] {
                    b'\\' => j += 2,
                    b'"' => {
                        j += 1;
                        break;
                    }
                    _ => j += 1,
                }
            }
            blank(&mut out, i, j.min(bytes.len()));
            i = j;
        } else if bytes[i] == b'r'
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
            && {
                // Raw string: r"..." or r#"..."# (also br#).
                let hashes = rest[1..].iter().take_while(|&&b| b == b'#').count();
                rest.get(1 + hashes) == Some(&b'"')
            }
        {
            let hashes = rest[1..].iter().take_while(|&&b| b == b'#').count();
            let mut j = i + 2 + hashes;
            while j < bytes.len() {
                if bytes[j] == b'"'
                    && bytes[j + 1..]
                        .iter()
                        .take(hashes)
                        .filter(|&&b| b == b'#')
                        .count()
                        == hashes
                {
                    j += 1 + hashes;
                    break;
                }
                j += 1;
            }
            blank(&mut out, i, j.min(bytes.len()));
            i = j;
        } else if bytes[i] == b'\'' && (rest.get(1) == Some(&b'\\') || rest.get(2) == Some(&b'\''))
        {
            // Char literal ('x', '\n', ','); a lifetime ('a) has no
            // closing quote in either position and is left alone.
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] != b'\'' {
                if bytes[j] == b'\\' {
                    j += 1;
                }
                j += 1;
            }
            let end = (j + 1).min(bytes.len());
            blank(&mut out, i, end);
            i = end;
        } else {
            i += 1;
        }
    }
    out
}

/// Every `emit_transition(...)` call in program.rs as
/// `(line, normalized top-level arguments)`, excluding the
/// `fn emit_transition` definition. Top-level commas are counted
/// with bracket depth tracked, so nested calls, arrays, struct
/// literals and generic arguments inside an argument do not
/// split it.
fn emit_calls() -> Vec<(usize, Vec<String>)> {
    let src = program_source();
    let code = code_only(&src);
    let text = String::from_utf8(code).expect("blanking preserves UTF-8");
    let bytes = text.as_bytes();
    let needle = "emit_transition";
    let mut calls = Vec::new();
    let mut search_from = 0;
    while let Some(found) = text[search_from..].find(needle) {
        let start = search_from + found;
        let after = start + needle.len();
        search_from = after;
        let word_before =
            start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        let word_after =
            after < bytes.len() && (bytes[after].is_ascii_alphanumeric() || bytes[after] == b'_');
        if word_before || word_after {
            continue;
        }
        // The definition: `fn emit_transition(`.
        if text[..start].trim_end().ends_with("fn") {
            continue;
        }
        let mut i = after;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        assert_eq!(
            bytes.get(i),
            Some(&b'('),
            "emit_transition at byte {start} is a call"
        );
        let line = text[..start].matches('\n').count() + 1;
        let mut args = Vec::new();
        let mut arg_start = i + 1;
        let mut depth = 0i32;
        let mut j = i + 1;
        let end = loop {
            assert!(
                j < bytes.len(),
                "emit_transition call at line {line} closes"
            );
            match bytes[j] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' if depth == 0 => break j,
                b')' | b']' | b'}' => depth -= 1,
                b',' if depth == 0 => {
                    args.push(normalize(&text[arg_start..j]));
                    arg_start = j + 1;
                }
                _ => {}
            }
            j += 1;
        };
        let last = normalize(&text[arg_start..end]);
        if !last.is_empty() {
            args.push(last);
        }
        calls.push((line, args));
    }
    calls
}

fn normalize(arg: &str) -> String {
    arg.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The unique call emitting `kind`, as its normalized arguments.
fn emit_args_for(kind: &str) -> Vec<String> {
    let matches: Vec<Vec<String>> = emit_calls()
        .into_iter()
        .map(|(_, args)| args)
        .filter(|args| args.len() > 1 && args[1].ends_with(kind))
        .collect();
    assert_eq!(matches.len(), 1, "exactly one {kind} emit");
    matches.into_iter().next().unwrap()
}

#[test]
fn every_emit_transition_call_has_thirteen_arguments() {
    let calls = emit_calls();
    assert!(!calls.is_empty(), "program.rs emits transitions");
    for (line, args) in &calls {
        assert_eq!(
            args.len(),
            13,
            "emit_transition at program.rs:{line} passes {} arguments: {args:?}",
            args.len()
        );
    }
}

#[test]
fn fee_withdrawn_emit_slots_match_indexed_escrow() {
    let args = emit_args_for("FeeWithdrawn");
    assert_eq!(
        args,
        [
            "&ctx.accounts.vault",
            "escrow_state::EscrowEventKind::FeeWithdrawn",
            "from",
            "escrow.state() as u8",
            // payout, fee, refund: the authority key no longer
            // sits in the payout slot.
            "0",
            "withdrawal.amount",
            "withdrawal.withdrawable",
            "Clock::get()?.unix_timestamp as u64",
            "None",
            "None",
            "None",
            "None",
            "Some(ctx.accounts.authority.key())",
        ]
    );
}

#[test]
fn rent_swept_emit_slots_match_close_convention() {
    let args = emit_args_for("RentSwept");
    assert_eq!(
        args,
        [
            "&ctx.accounts.vault",
            "escrow_state::EscrowEventKind::RentSwept",
            "from",
            "escrow.state() as u8",
            // payout, fee, refund: all zero — the swept rent is
            // not a refund leg.
            "0",
            "0",
            "0",
            "now",
            "None",
            "None",
            "None",
            "None",
            "Some(ctx.accounts.caller.key())",
        ]
    );
    assert!(
        args.iter().all(|a| !a.contains("_rent")),
        "the rent value itself enters no event leg: {args:?}"
    );
}

// ----- semantics through the mirrored IndexedEscrow wrappers -----

/// Funded escrow with 5_000 of accrued protocol fees (1% of a
/// 500_000 release), wrapped for event readback.
fn fee_escrow() -> IndexedEscrow {
    let mut e = Escrow::initialize(ALICE, BOB, 1_000_000, EXPIRES_AT)
        .unwrap()
        .with_protocol_fee(100)
        .unwrap()
        .with_fee_recipient(FEE_RECIPIENT)
        .unwrap();
    e.fund(ALICE, FUND_AT).unwrap();
    e.release(ALICE, FUND_AT + 1_800, 500_000, None, BOB)
        .unwrap();
    assert_eq!(e.fees_paid(), 5_000);
    IndexedEscrow::wrap(VAULT, e)
}

/// Cancelled (terminal) escrow stamped at `FUND_AT`, with a
/// one-hour sweep grace, wrapped for event readback.
fn terminal_escrow() -> IndexedEscrow {
    let mut e = Escrow::initialize(ALICE, BOB, 1_000_000, EXPIRES_AT)
        .unwrap()
        .with_rent_sweep_grace_secs(GRACE)
        .unwrap();
    e.fund(ALICE, FUND_AT).unwrap();
    e.cancel(ALICE, None, ALICE, FUND_AT).unwrap();
    assert_eq!(e.state(), EscrowState::Cancelled);
    assert_eq!(e.terminal_at(), FUND_AT);
    IndexedEscrow::wrap(VAULT, e)
}

#[test]
fn indexed_fee_withdrawn_event_legs_read_back() {
    let mut e = fee_escrow();
    let at = FUND_AT + 3_600;
    let withdrawal = e.withdraw_protocol_fees(FEE_RECIPIENT, 2_000, at).unwrap();
    assert_eq!(withdrawal.amount, 2_000);
    assert_eq!(withdrawal.withdrawable, 3_000);

    let event = e.events().last().expect("FeeWithdrawn emitted");
    assert_eq!(event.kind, EscrowEventKind::FeeWithdrawn);
    assert_eq!(event.from, EscrowState::Funded);
    assert_eq!(event.to, EscrowState::Funded);
    assert_eq!(event.amounts.payout, 0);
    assert_eq!(event.amounts.fee, 2_000);
    assert_eq!(event.amounts.refund, 3_000);
    assert_eq!(event.amounts.penalty, 0);
    assert_eq!(event.amounts.rent_reclaimed, 0);
    assert_eq!(event.at, at);
    // Off-chain the actor rides the history ring (`caller` on
    // `EscrowEvent` is the crank-only field); on the program
    // surface the same actor fills `emit_transition`'s caller
    // slot (pinned above).
    assert_eq!(event.caller, None);
    let history = e.event_history();
    let recorded = history.last().expect("history records the withdrawal");
    assert_eq!(recorded.kind, EscrowEventKind::FeeWithdrawn);
    assert_eq!(recorded.actor, Some([0xFE; 8]));
}

#[test]
fn indexed_rent_swept_event_rent_leg_reads_back() {
    let mut e = terminal_escrow();
    let at = FUND_AT + GRACE;
    let rent = e.sweep_unclaimed_rent(CALLER, at).unwrap();
    assert_eq!(rent, vault_close_rent_reclaimed());
    assert_eq!(e.inner().state(), EscrowState::Closed);

    let event = e.events().last().expect("RentSwept emitted");
    assert_eq!(event.kind, EscrowEventKind::RentSwept);
    assert_eq!(event.from, EscrowState::Cancelled);
    assert_eq!(event.to, EscrowState::Closed);
    // Off-chain the rent rides `rent_reclaimed`; on the program
    // surface the payout/fee/refund legs stay zero (pinned
    // above) because `emit_transition` has no rent leg.
    assert_eq!(event.amounts.rent_reclaimed, rent);
    assert_eq!(event.amounts.payout, 0);
    assert_eq!(event.amounts.fee, 0);
    assert_eq!(event.amounts.refund, 0);
    assert_eq!(event.at, at);
    assert_eq!(event.caller, None);
    let history = e.event_history();
    let recorded = history.last().expect("history records the sweep");
    assert_eq!(recorded.kind, EscrowEventKind::RentSwept);
    assert_eq!(recorded.actor, Some([0x09; 8]));
}

#[test]
fn withdraw_accumulates_and_overdraw_is_refused() {
    let mut e = fee_escrow();
    let at = FUND_AT + 3_600;
    e.withdraw_protocol_fees(FEE_RECIPIENT, 2_000, at).unwrap();
    assert_eq!(e.inner().fees_withdrawn(), 2_000);
    assert_eq!(e.inner().withdrawable_fees(), 3_000);

    // Over the remaining headroom: refused, nothing moves, no
    // event lands.
    let events_before = e.event_count();
    assert_eq!(
        e.withdraw_protocol_fees(FEE_RECIPIENT, 3_001, at),
        Err(EscrowError::AmountMismatch)
    );
    assert_eq!(e.inner().fees_withdrawn(), 2_000);
    assert_eq!(e.event_count(), events_before);

    e.withdraw_protocol_fees(FEE_RECIPIENT, 3_000, at).unwrap();
    assert_eq!(e.inner().fees_withdrawn(), e.inner().fees_paid());
    assert_eq!(e.inner().withdrawable_fees(), 0);
    assert_eq!(
        e.withdraw_protocol_fees(FEE_RECIPIENT, 1, at),
        Err(EscrowError::AmountMismatch)
    );
}

#[test]
fn sweep_before_grace_is_refused_untouched() {
    let mut e = terminal_escrow();
    assert_eq!(
        e.sweep_unclaimed_rent(CALLER, FUND_AT + GRACE - 1),
        Err(EscrowError::SweepGraceNotElapsed)
    );
    assert_eq!(e.inner().state(), EscrowState::Cancelled);
    assert_eq!(e.event_count(), 0, "a refused sweep emits nothing");
    // At the horizon the same sweep settles.
    assert_eq!(
        e.sweep_unclaimed_rent(CALLER, FUND_AT + GRACE).unwrap(),
        vault_close_rent_reclaimed()
    );
    assert_eq!(e.inner().state(), EscrowState::Closed);
}

#[test]
fn no_new_event_kind_discriminants_unchanged() {
    // Declaration-order discriminants (the AV-57 history ring
    // persists these bytes): the repair adds no kind and moves
    // none.
    assert_eq!(EscrowEventKind::RentSwept as u8, 74);
    assert_eq!(EscrowEventKind::FeeWithdrawn as u8, 85);
}
