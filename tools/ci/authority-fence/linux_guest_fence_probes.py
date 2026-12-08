"""R2 guest-fence compiler probes (data only; loaded by path by
test_linux_owner_custody_compiler.py, never discovered as a test module).

Each tuple matches the harness format: (name, codes, span[, extra], source).
Every probe runs in Linux mode only (IS_LINUX_X64), alongside the existing
owner-custody probes in the same batches.
"""

ADM = "crate::vm::linux_test_admission::native"
MOD = "crate::vm::linux_test_admission::owner_custody"

HEADER = (
    f"use {ADM}::{{ClosedAttemptEvidence, LeafEmptyEvidence, TransportsRetired, BootTurnover, NativeLinuxFence, GuestChild}};\n"
    f"use {ADM}::ledger::{{AttemptTransition, ReleaseRouteKind}};\n"
    f"use {MOD}::{{EndpointRetirement, LeasedStream}};\n"
    "use crate::vm::linux_test_admission::{ClosedAttempt, Released};\n"
    "use crate::vm::ClockReading;\n"
)

IMPORT = [
    ("closure_mod_private", {"E0603"}, "closure", f"use {ADM}::closure as _G1;"),
    ("fence_mod_private", {"E0603"}, "fence", f"use {ADM}::fence as _G2;"),
    ("residue_unreachable", {"E0603"}, "closure", f"use {ADM}::closure::Residue as _G3;"),
    ("transfer_mod_private", {"E0603"}, "native", f"use {MOD}::native::transfer as _G4;"),
]

CALL = [
    ("closure_reaped_restricted", {"E0624"}, "reaped", set(),
     "pub fn _g1(r: ChildClosureReceipt) { let _ = ClosureEvidence::reaped(r); }"),
    ("closure_other_boot_restricted", {"E0624"}, "other_boot", set(),
     "pub fn _g2(s: &InstalledOwnerScope) { let _ = ClosureEvidence::other_boot(s); }"),
    ("closure_never_placed_restricted", {"E0624"}, "NEVER_PLACED", set(),
     "pub fn _g3() -> ClosureEvidence { ClosureEvidence::NEVER_PLACED }"),
    ("seal_same_boot_restricted", {"E0624"}, "seal_same_boot", set(),
     "pub fn _g4() { let _ = ClosedAttemptEvidence::seal_same_boot; }"),
    ("seal_other_boot_restricted", {"E0624"}, "seal_other_boot", set(),
     "pub fn _g5() { let _ = ClosedAttemptEvidence::seal_other_boot; }"),
    ("leaf_observe_restricted", {"E0624"}, "observe", set(),
     "pub fn _g6() { let _ = LeafEmptyEvidence::observe; }"),
    ("transports_observe_restricted", {"E0624"}, "observe", set(),
     "pub fn _g7() { let _ = TransportsRetired::observe; }"),
    ("turnover_observe_restricted", {"E0624"}, "observe", set(),
     "pub fn _g8() { let _ = BootTurnover::observe; }"),
    ("leaf_fixture_absent", {"E0599"}, "fixture", set(),
     "pub fn _g9() { let _ = LeafEmptyEvidence::fixture; }"),
    ("closed_fixture_absent", {"E0599"}, "fixture_matching", set(),
     "pub fn _g10() { let _ = ClosedAttemptEvidence::fixture_matching; }"),
    ("portable_cannot_close", {"E0308"}, "c", set(),
     "pub fn _g11(c: ClosedAttempt) -> AttemptTransition { AttemptTransition::MarkClosed(ReleaseRouteKind::Force, c) }"),
    ("released_ctor_private", {"E0423"}, "Released", set(),
     "pub fn _g12(n: ClockReading) -> Released { Released(n) }"),
    ("retirement_ctor_private", {"E0624"}, "new", set(),
     "pub fn _g13() { let _ = EndpointRetirement::new; }"),
    ("lease_no_clone", {"E0599"}, "try_clone", set(),
     "pub fn _g14(l: &LeasedStream) { let _ = l.try_clone(); }"),
    # `GuestChild` has no `go` field; `key` is its real private field (spec §7.2).
    ("guest_child_key_private", {"E0616"}, "key", set(),
     "pub fn _g15(c: GuestChild) { let _ = c.key; }"),
]

STRUCT = [
    ("leaf_evidence_struct", {"E0451"}, "boot: [0; 16]",
     "pub fn _h1(e: LeafEmptyEvidence) -> LeafEmptyEvidence { LeafEmptyEvidence { boot: [0; 16], ..e } }"),
    ("closed_evidence_struct", {"E0451"}, "route: ReleaseRouteKind::Force",
     "pub fn _h2(e: ClosedAttemptEvidence) -> ClosedAttemptEvidence { ClosedAttemptEvidence { route: ReleaseRouteKind::Force, ..e } }"),
    ("transports_struct", {"E0451"}, "attempt: [0; 16]",
     "pub fn _h3(t: TransportsRetired) -> TransportsRetired { TransportsRetired { attempt: [0; 16], ..t } }"),
    ("turnover_struct", {"E0451"}, "prior_boot: [0; 16]",
     "pub fn _h4(t: BootTurnover) -> BootTurnover { BootTurnover { prior_boot: [0; 16], ..t } }"),
]

POSITIVE = f"""
use crate::vm::{{linux_test_admission::{{ClosedAttempt, EndpointBinding}}, paths::FileIdentity}};
use {ADM}::ClosedAttemptEvidence;
use {MOD}::EndpointRetirement;
pub fn _use_guest(
    e: &ClosedAttemptEvidence, l: FileIdentity, b: EndpointBinding, r: &EndpointRetirement,
) -> (ClosedAttempt, bool) {{ (e.portable(l, b), r.retired()) }}
"""
