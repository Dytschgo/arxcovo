//! Trial authority and forbidden conversions.

use super::*;

// Trait-absence checks: the generic fallback is the only candidate unless
// the forbidden implementation exists, which makes inference ambiguous and
// fails to compile.
macro_rules! assert_not_impl {
    ($ty:ty: $($tr:path),+) => {{
        $({
            trait AmbiguousIfImpl<A> {
                fn check() {}
            }
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            #[allow(dead_code)]
            struct Invalid;
            impl<T: ?Sized + $tr> AmbiguousIfImpl<Invalid> for T {}
            <$ty as AmbiguousIfImpl<_>>::check();
        })+
    }};
}

trait AmbiguousIfFrom<T, Marker> {
    fn check() {}
}
impl<T, U> AmbiguousIfFrom<U, ()> for T {}
impl<T: From<U>, U> AmbiguousIfFrom<U, u8> for T {}

#[test]
fn trial_authority_is_private_inert_and_never_launch_authority() {
    use arxd::vm::runtime::LaunchAuthority;
    assert_not_impl!(TrialAuthority<Native>: Clone, Default, serde::Serialize, serde::de::DeserializeOwned);
    assert_not_impl!(Trial<Native>: Clone, Default, serde::Serialize, serde::de::DeserializeOwned);
    assert_not_impl!(Complete<Native>: Clone, Default, serde::Serialize, serde::de::DeserializeOwned);
    assert_not_impl!(NoNativeStore: Clone, Default, serde::de::DeserializeOwned);
    <LaunchAuthority as AmbiguousIfFrom<TrialAuthority<Native>, _>>::check();
    <TrialAuthority<Native> as AmbiguousIfFrom<LaunchAuthority, _>>::check();
    <LaunchAuthority as AmbiguousIfFrom<Complete<Native>, _>>::check();
    <TrialAuthority<Native> as AmbiguousIfFrom<Binding, _>>::check();
    <TrialAuthority<Native> as AmbiguousIfFrom<Dependencies, _>>::check();
    <Complete<Native> as AmbiguousIfFrom<Complete<Fixture>, _>>::check();
    <Trial<Native> as AmbiguousIfFrom<Trial<Fixture>, _>>::check();
    // The library's held baseline converts into neither authority.
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        use arxd::vm::qualification::Baseline;
        <LaunchAuthority as AmbiguousIfFrom<Baseline, _>>::check();
        <TrialAuthority<Native> as AmbiguousIfFrom<Baseline, _>>::check();
        assert_not_impl!(LaunchAuthority: TryFrom<Baseline>);
        assert_not_impl!(Baseline: Clone, Default, serde::Serialize, serde::de::DeserializeOwned);
    }
}
