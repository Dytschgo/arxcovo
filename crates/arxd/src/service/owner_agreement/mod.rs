//! ADR 0101 account agreement. Proof 2 builds the test-linked roles from this
//! tree with each role's libc and trusted local adapters. Production Linux
//! builds compile it too, for the live D2-2 lookup service and client.
//! Native kernel transport is separate from live qualification.

mod account_codec;
mod account_exchange;
#[cfg(all(
    feature = "full",
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) use account_exchange::{bus_production::system_bus, guest_bus};
#[cfg(all(
    test,
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
mod guest_exec_uapi;
mod owner_compare;
mod owner_local;
mod owner_lookup;

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
mod transport_uapi;

/// The `arx-lookup` binary's entry into the audited exchange (ADR 0101).
pub mod account_lookup {
    pub use super::account_exchange::production::{
        ENDPOINT, Host, LookupRefusal, Stopped, run, seal,
    };
}

#[cfg(all(
    feature = "full",
    test,
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(in crate::service) use account_exchange::agreed_resolver::unavailable_for_test as unavailable_service_resolver;
/// `arxd.service`'s owner resolver (ADR 0101 D2-2): the live account
/// agreement on targets with the native transport.
#[cfg(all(
    feature = "full",
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(in crate::service) use account_exchange::agreed_resolver::{
    AgreedResolver as ServiceResolver, installed_service_resolver, service_resolver,
};
/// The narrow `arxd.service` manager query of the D2-2 C3 pair (ADR 0101 (c)).
#[cfg(all(
    feature = "full",
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(in crate::service) use account_exchange::unit_query::{ArxdUnitQuery, ExpectedUnit, QueryRole};

/// Without the native transport no owner can be agreed, so `arxd.service`
/// refuses every Linux owner lookup on these targets.
#[cfg(all(
    feature = "full",
    not(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))
))]
mod unsupported {
    use crate::service::{
        config::{Account, Resolver},
        layout::Error,
        native::NativeResolver,
        release_manifest::{ReleaseError, Verified},
    };

    /// Refuses every Linux owner; other lookups stay native.
    pub(in crate::service) struct ServiceResolver;

    impl Resolver for ServiceResolver {
        fn account(&self, value: &str) -> Result<Account, Error> {
            NativeResolver.account(value)
        }
        fn linux_owner_account(&self, _: &str) -> Result<Account, Error> {
            Err(Error::Identity)
        }
        fn requires_bound_linux_owner(&self) -> bool {
            true
        }
        fn workspace_safe(&self, path: &str) -> Result<bool, Error> {
            NativeResolver.workspace_safe(path)
        }
    }

    static REFUSING: ServiceResolver = ServiceResolver;

    pub(in crate::service) fn service_resolver(
        verify: impl FnOnce() -> Result<Verified, ReleaseError>,
    ) -> Result<&'static ServiceResolver, ReleaseError> {
        verify().map(|_| &REFUSING)
    }

    pub(in crate::service) fn installed_service_resolver() -> Option<&'static ServiceResolver> {
        Some(&REFUSING)
    }
}
#[cfg(all(
    feature = "full",
    not(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))
))]
pub(in crate::service) use unsupported::{
    ServiceResolver, installed_service_resolver, service_resolver,
};
