"""F-3a seam compiler probes (data only; loaded by path by
test_linux_owner_custody_compiler.py, never discovered as a test module).

Linux x86_64 only. ``SITES`` maps a probe key to (parent module file, probe file) relative to
``crates/arxd/src``; the harness appends ``mod _f3_probe;`` to each parent in its one scratch
copy and reuses its one rustc capture, so each check runs from the narrowest scope that could
legitimately see its parent. ``IMPORT`` joins the vm-scope import batch. ``RESOLVE``, ``CALL``
and ``STRUCT`` join the import, call and struct batches per site (compiler phase order).
Case tuples follow the harness format: (name, codes, span[, extra], source).

F-3b: ``GrantRegistry::issue`` and ``EffectGrant`` now compile into the Linux library (the
production clone path issues through ``issue_held`` under the held release guard), so the
private ``issue`` (E0624) and the private grant token fields (E0451) are non-vacuous here.

F-3d: the live service-actor route compiles ``vm::linux_installed`` into the Linux library. Its
guest journal server is built only through ``open_server`` (private ``new``), its paused
qualification keeps ``JournalAuthority`` private to the service side, and the serializable remote
closure report stays behind the private ``closure::remote`` module (only re-exports cross it).
The same-boot remote seal is reachable only through the vm-scoped ``seal_closure_report``
re-export: neither the route (through the private ``closure`` module) nor the service (outside
``crate::vm``) can name ``seal_remote_same_boot`` or the seal itself.
"""

ADM = "crate::vm::linux_test_admission::native"

SITES = {
    "admission": ("vm/linux_test_admission/native.rs", "vm/linux_test_admission/native/_f3_probe.rs"),
    "closure": ("vm/linux_test_admission/native/closure.rs", "vm/linux_test_admission/native/closure/_f3_probe.rs"),
    "owner": ("vm/linux_test_admission/owner_custody.rs", "vm/linux_test_admission/owner_custody/_f3_probe.rs"),
    "custody": (
        "vm/linux_test_admission/owner_custody/native.rs",
        "vm/linux_test_admission/owner_custody/native/_f3_probe.rs",
    ),
    "kvm": ("vm/linux_kvm_paused/native.rs", "vm/linux_kvm_paused/native/_f3_probe.rs"),
    "live": ("vm/linux_test_live/native.rs", "vm/linux_test_live/native/_f3_probe.rs"),
    "installed": ("service/linux_test_installed.rs", "service/linux_test_installed/_f3_probe.rs"),
    "route": ("vm/linux_installed.rs", "vm/linux_installed/_f3_probe.rs"),
}
UNIX = "std::os::unix::net::UnixStream"
KVM = "crate::vm::linux_kvm_worker"

# Positive controls: each owning scope reaches its seam, so the negatives are not vacuous.
POSITIVE = {
    "closure": (
        "pub fn _p() { let _ = super::remote::seal_remote_same_boot; "
        "let _ = super::remote::RemoteClosureReport::decode; }\n"
    ),
    "custody": f"pub fn _p(a: &{UNIX}, r: &{UNIX}) {{ let _ = super::installed::ServiceAuthority::connect(a, r); }}\n",
    "kvm": (
        f"pub(in crate::vm) fn _p<E: super::InstalledQualifier, H: {KVM}::SupervisorQualifierHost>(\n"
        f"    h: H,\n) -> Result<super::installed::OpaqueHost<H>, {KVM}::Error> {{\n"
        "    let _ = super::installed::open_installed::<E>;\n    super::installed::OpaqueHost::new(h)\n}\n"
    ),
    "live": (
        "pub(in crate::vm) fn _p(e: &super::public_effect::PublicEffects) -> super::public_effect::PublicEffects {\n"
        "    let _ = super::public_effect::EffectKind::Stop;\n    e.clone()\n}\n"
    ),
    "installed": (
        "pub(super) fn _p() -> Option<Option<u64>> {\n"
        "    let _ = super::grants::GrantRegistry::issue_held;\n"
        "    super::grants::GrantRegistry::new(1).map(|g| { g.close(); g.take_revoke() })\n}\n"
    ),
    "route": "pub(super) fn _p() { let _ = super::guest_journal_server; let _ = super::qualify_installed; }\n",
}

IMPORT = [
    # Non-vacuous: `grants` is compiled into the Linux library (its close/revoke latch is live).
    ("grants_mod_private", {"E0603"}, "grants",
     "use crate::service::linux_test_installed::grants::GrantRegistry as _F1;"),
    ("remote_report_unreachable", {"E0603"}, "closure",
     f"use {ADM}::closure::remote::RemoteClosureReport as _F2;"),
    ("route_journal_mod_private", {"E0603"}, "journal",
     "use crate::vm::linux_installed::journal::GuestJournalServer as _F3;"),
]

RESOLVE = {
    "admission": [
        ("remote_mod_private", {"E0603"}, "remote", "use super::closure::remote as _B1;"),
        ("deserialized_report_cannot_build_closed_evidence", {"E0603"}, "remote",
         "pub fn _b2(b: &[u8]) { let _ = super::closure::remote::RemoteClosureReport::decode(b); }"),
    ],
    "owner": [
        ("installed_custody_private", {"E0603"}, "installed", "use super::native::installed as _O1;"),
    ],
    "custody": [
        ("authority_channel_private", {"E0603"}, "Channel", "use super::installed::Channel as _C1;"),
    ],
    "live": [
        ("inflight_token_private", {"E0603"}, "InFlight", "use super::public_effect::InFlight as _E1;"),
    ],
    "route": [
        ("installed_qualification_private", {"E0603"}, "InstalledQualification",
         "use super::qualifier::InstalledQualification as _R1;"),
        ("route_cannot_reach_same_boot_seal", {"E0603"}, "closure",
         f"pub fn _r4() {{ let _ = {ADM}::closure::remote::seal_remote_same_boot; }}"),
    ],
    "installed": [
        ("service_cannot_reach_remote_seal", {"E0603"}, "native",
         f"use {ADM}::seal_closure_report as _N1;"),
    ],
}

CALL = {
    "custody": [
        ("producer_test_roots_restricted", {"E0624"}, "with_roots", set(),
         "pub fn _c2() { let _ = super::installed::ProcChildProducers::with_roots; }"),
    ],
    "live": [
        ("grant_table_field_private", {"E0616"}, "0", set(),
         "pub fn _e2(p: super::public_effect::PublicEffects) { let _ = p.0; }"),
    ],
    "installed": [
        ("grant_issue_restricted", {"E0624"}, "issue", set(),
         "pub fn _i2() { let _ = super::grants::GrantRegistry::issue; }"),
    ],
    "route": [
        ("guest_journal_server_ctor_private", {"E0624"}, "new", set(),
         "pub fn _r2() { let _ = super::journal::GuestJournalServer::new; }"),
    ],
}

STRUCT = {
    "kvm": [
        ("opaque_handle_fields_private", {"E0451"}, "slot: 1", {"E0451"},
         "pub fn _d1(r: super::installed::Ref) -> super::installed::Ref { super::installed::Ref { slot: 1, ..r } }"),
    ],
    "live": [
        # `Shared` is a private type too; rustc adds a code-less same-line privacy error.
        ("grant_table_ctor_private", {"E0451"}, "0", {None},
         "pub fn _e3() -> super::public_effect::PublicEffects { super::public_effect::PublicEffects { 0: loop {} } }"),
    ],
    "installed": [
        ("grant_registry_fields_private", {"E0451"}, "epoch: 1", {"E0451"},
         "pub fn _i1(g: super::grants::GrantRegistry) -> super::grants::GrantRegistry "
         "{ super::grants::GrantRegistry { epoch: 1, ..g } }"),
        ("effect_grant_fields_private", {"E0451"}, "grant_id: [1; 16]", {"E0451"},
         "pub fn _i3(g: super::grants::EffectGrant) -> super::grants::EffectGrant "
         "{ super::grants::EffectGrant { grant_id: [1; 16], ..g } }"),
    ],
}
