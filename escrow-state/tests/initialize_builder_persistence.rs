//! AV-636: five `initialize_*` Anchor handlers discarded their
//! builder result, so the configuration silently never installed.
//! `Escrow` is `Copy` and the five builders are
//! `mut self -> Result<Self>` (`with_release_cooling`,
//! `with_price_gate`, `with_twap_gate_and_staleness`,
//! `with_max_extension_secs`, `with_rent_sweep_grace_secs`), but
//! `initialize_release_cooling`, `initialize_price_gate`,
//! `initialize_twap_gate`, `initialize_extension` and
//! `initialize_rent_sweep_grace` called them as bare statements and
//! then wrote the unmodified copy back — the transaction succeeded
//! and the cooling window / spot price gate / TWAP gate / extension
//! bound / rent-sweep grace stayed unconfigured on chain (and
//! `amend_price_gate` / `amend_twap_gate` fail closed on a gateless
//! escrow, so the whole family was unreachable).
//! `initialize_rent_sweep_grace` additionally passed an initializer
//! argument the builder never took, so a real Anchor build would
//! not even compile. `program.rs` is not part of the cargo package
//! (CI runs `escrow-state` only), so no `must_use` warning ever
//! surfaced this.
//!
//! The fix mirrors `initialize_dual_control`: bind the builder
//! result (`let escrow = escrow.with_*(...)?;`) before
//! `write_escrow`, and drop the stray initializer argument (the
//! `InitializeRentSweepGrace` initializer Signer carries authority,
//! like every other `initialize_*`). No new instruction: IDL, spec
//! `INSTRUCTIONS` and instruction-count pins are unchanged, and no
//! builder semantics, error codes, layout or event kinds change.
//! `with_funding_plan` is `&mut self -> Result<()>` — its bare
//! handler call is correct and stays out of this repair.
//!
//! Because `program.rs` does not compile under cargo, the source
//! text pins below are the only guard against regression (the same
//! approach the initialize tests use to read the IDL text).

use escrow_state::{Escrow, EscrowError, EscrowState, PriceDirection, PriceGate};

const EXPIRES_AT: u64 = 1_800_000_000;
const FUND_AT: u64 = 1_700_000_000;

fn initializer() -> [u8; 32] {
    [7u8; 32]
}

fn taker() -> [u8; 32] {
    [9u8; 32]
}

fn fresh() -> Escrow {
    Escrow::initialize(initializer(), taker(), 1_000_000, EXPIRES_AT).unwrap()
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
fn five_handlers_bind_the_builder_result() {
    // AV-636: each repaired handler binds `let escrow = escrow`
    // before its builder call — the assignment form whose absence
    // silently dropped the configuration.
    let src = program_source();
    for (handler, builder) in [
        ("initialize_release_cooling", ".with_release_cooling("),
        ("initialize_price_gate", ".with_price_gate("),
        ("initialize_twap_gate", ".with_twap_gate_and_staleness("),
        ("initialize_extension", ".with_max_extension_secs("),
        ("initialize_rent_sweep_grace", ".with_rent_sweep_grace_secs("),
    ] {
        let body = handler_body(&src, handler);
        assert!(
            body.contains("let escrow = escrow"),
            "{handler} binds the builder result"
        );
        assert!(body.contains(builder), "{handler} calls {builder}");
        assert!(
            !body.contains("let mut escrow"),
            "{handler} no longer mutates a copy it writes back unchanged"
        );
    }
}

#[test]
fn no_bare_builder_call_remains_for_the_five() {
    // AV-636: nowhere in program.rs does a bare `escrow` line feed
    // one of the five builders (the dropped-result shape).
    let src = program_source();
    for builder in [
        "with_release_cooling",
        "with_price_gate",
        "with_twap_gate_and_staleness",
        "with_max_extension_secs",
        "with_rent_sweep_grace_secs",
    ] {
        assert!(
            !src.contains(&format!("\n        escrow\n            .{builder}(")),
            "no bare dropped-result call to {builder}"
        );
    }
}

#[test]
fn rent_sweep_handler_passes_only_grace_secs() {
    // AV-636: the builder takes only `secs: u64`; the stray
    // initializer argument (which broke the real Anchor build) is
    // gone from the handler.
    let src = program_source();
    let body = handler_body(&src, "initialize_rent_sweep_grace");
    assert!(body.contains(".with_rent_sweep_grace_secs(grace_secs)"));
    assert!(!body.contains("initializer.key()"));
}

#[test]
fn funding_plan_bare_call_is_out_of_scope() {
    // AV-636: `with_funding_plan` is `&mut self -> Result<()>`, so
    // its handler's bare call mutates in place and is correct —
    // the repair must not churn it into assignment form.
    let src = program_source();
    assert!(src.contains("\n        escrow\n            .with_funding_plan("));
}

#[test]
fn release_cooling_installs_and_reads_back() {
    let e = fresh().with_release_cooling(3_600).unwrap();
    assert_eq!(e.state(), EscrowState::Uninitialized);
    assert_eq!(e.release_cooling_secs(), 3_600);
}

#[test]
fn price_gate_installs_and_reads_back() {
    let gate = PriceGate {
        direction: PriceDirection::AtOrAbove,
        target: 150_000_000,
        max_staleness_secs: 60,
    };
    let e = fresh().with_price_gate(gate).unwrap();
    let read = e.price_gate().expect("gate installed");
    assert_eq!(read.target, 150_000_000);
    assert_eq!(read.max_staleness_secs, 60);
    assert_eq!(read.direction, PriceDirection::AtOrAbove);
}

#[test]
fn twap_gate_installs_and_reads_back() {
    let e = fresh()
        .with_twap_gate_and_staleness(100, 150_000_000, PriceDirection::AtOrBelow, 120)
        .unwrap();
    let read = e.twap_gate().expect("twap gate installed");
    assert_eq!(read.window_slots, 100);
    assert_eq!(read.target, 150_000_000);
    assert_eq!(read.max_staleness_secs, 120);
    assert_eq!(read.direction, PriceDirection::AtOrBelow);
}

#[test]
fn max_extension_installs_and_reads_back() {
    let e = fresh().with_max_extension_secs(86_400).unwrap();
    assert_eq!(e.max_extension_secs(), 86_400);
}

#[test]
fn rent_sweep_grace_installs_and_reads_back() {
    let e = fresh().with_rent_sweep_grace_secs(2_592_000).unwrap();
    assert_eq!(e.rent_sweep_grace_secs(), 2_592_000);
    assert_eq!(e.effective_rent_sweep_grace_secs(), 2_592_000);
}

#[test]
fn zero_values_still_rejected_where_the_builder_rejects() {
    // AV-636 changes persistence only: zero extension bound and
    // zero gate targets keep their error codes, and a rejected
    // install leaves the field unwritten.
    assert_eq!(
        fresh().with_max_extension_secs(0).unwrap_err(),
        EscrowError::InvalidExpiryExtension
    );
    assert_eq!(
        fresh()
            .with_price_gate(PriceGate {
                direction: PriceDirection::AtOrAbove,
                target: 0,
                max_staleness_secs: 60,
            })
            .unwrap_err(),
        EscrowError::InvalidPriceGate
    );
    assert_eq!(
        fresh()
            .with_twap_gate_and_staleness(0, 150_000_000, PriceDirection::AtOrAbove, 60)
            .unwrap_err(),
        EscrowError::InvalidTwapGate
    );
    assert_eq!(
        fresh()
            .with_twap_gate_and_staleness(100, 0, PriceDirection::AtOrAbove, 60)
            .unwrap_err(),
        EscrowError::InvalidTwapGate
    );
}

#[test]
fn install_after_funding_still_rejected_for_all_five() {
    // AV-636: installation stays `Uninitialized`-only — funding
    // first makes every one of the five builders refuse with
    // `InvalidStateTransition` (no post-funding opt-in).
    let mut e = fresh();
    e.fund(initializer(), FUND_AT).unwrap();
    assert_eq!(e.state(), EscrowState::Funded);
    assert_eq!(
        e.with_release_cooling(3_600).unwrap_err(),
        EscrowError::InvalidStateTransition
    );
    assert_eq!(
        e.with_price_gate(PriceGate {
            direction: PriceDirection::AtOrAbove,
            target: 1,
            max_staleness_secs: 60,
        })
        .unwrap_err(),
        EscrowError::InvalidStateTransition
    );
    assert_eq!(
        e.with_twap_gate_and_staleness(100, 1, PriceDirection::AtOrAbove, 60)
            .unwrap_err(),
        EscrowError::InvalidStateTransition
    );
    assert_eq!(
        e.with_max_extension_secs(86_400).unwrap_err(),
        EscrowError::InvalidStateTransition
    );
    assert_eq!(
        e.with_rent_sweep_grace_secs(2_592_000).unwrap_err(),
        EscrowError::InvalidStateTransition
    );
}

#[test]
fn installed_configuration_survives_funding() {
    // AV-636: what the repaired handlers now persist is exactly
    // what funding carries forward — all five values read back
    // after `fund`, where before the fix the chain copy held the
    // defaults (0 / None) forever.
    let mut e = fresh()
        .with_release_cooling(3_600)
        .unwrap()
        .with_price_gate(PriceGate {
            direction: PriceDirection::AtOrAbove,
            target: 150_000_000,
            max_staleness_secs: 60,
        })
        .unwrap()
        .with_twap_gate_and_staleness(100, 140_000_000, PriceDirection::AtOrBelow, 120)
        .unwrap()
        .with_max_extension_secs(86_400)
        .unwrap()
        .with_rent_sweep_grace_secs(2_592_000)
        .unwrap();
    e.fund(initializer(), FUND_AT).unwrap();
    assert_eq!(e.release_cooling_secs(), 3_600);
    assert_eq!(e.price_gate().map(|g| g.target), Some(150_000_000));
    assert_eq!(e.twap_gate().map(|g| g.target), Some(140_000_000));
    assert_eq!(e.max_extension_secs(), 86_400);
    assert_eq!(e.rent_sweep_grace_secs(), 2_592_000);
}
