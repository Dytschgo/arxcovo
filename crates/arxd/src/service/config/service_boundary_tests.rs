use super::*;
use std::cell::Cell;
struct Observe {
    workspace: Cell<usize>,
    safe: bool,
    failure: Option<Error>,
    changed: bool,
    admin: bool,
}
impl Resolver for Observe {
    fn account(&self, value: &str) -> Result<Account, Error> {
        if value == "builder"
            && let Some(error) = self.failure
        {
            return Err(error);
        }
        tests::FakeResolver {
            changed: self.changed,
            admin: self.admin,
            ..Default::default()
        }
        .account(value)
    }
    fn workspace_safe(&self, _: &str) -> Result<bool, Error> {
        self.workspace.set(self.workspace.get() + 1);
        assert!(self.safe, "service must not observe workspace");
        Ok(true)
    }
}
#[test]
fn service_never_observes_workspace_and_owner_configure_still_does() {
    let layout = Layout::for_test(Platform::Linux);
    let bytes = serde_json::to_vec(&tests::fixture()).unwrap();
    let mut r = Observe {
        workspace: Cell::new(0),
        safe: false,
        failure: None,
        changed: false,
        admin: false,
    };
    let config = ServiceConfig::parse_inventory(&bytes, &layout, &r).unwrap();
    for _ in 0..3 {
        assert_eq!(config.execution_preflight(&layout, &r), Ok(()));
    }
    assert_eq!(r.workspace.get(), 0);
    for (failure, changed, admin, expected) in [
        (
            Some(Error::AccountMissing),
            false,
            false,
            ExecutionUnavailable::AccountMissing,
        ),
        (
            Some(Error::Identity),
            false,
            false,
            ExecutionUnavailable::PreflightFailed,
        ),
        (
            Some(Error::Permissions),
            false,
            false,
            ExecutionUnavailable::PreflightFailed,
        ),
        (
            None,
            true,
            false,
            ExecutionUnavailable::AccountIdentityChanged,
        ),
        (None, false, true, ExecutionUnavailable::RightsMismatch),
    ] {
        r.failure = failure;
        r.changed = changed;
        r.admin = admin;
        assert_eq!(config.execution_preflight(&layout, &r), Err(expected));
        assert_eq!(r.workspace.get(), 0);
    }
    r.failure = None;
    r.changed = false;
    r.admin = false;
    r.safe = true;
    let owner = ServiceConfig::parse(&bytes, &layout, &r).unwrap();
    assert_eq!(r.workspace.get(), 1);
    let context = super::super::owner_plan::OwnerContext {
        admin: true,
        running_binary: layout.binary(),
    };
    assert!(
        super::super::owner_plan::configure_plan(&layout, &context, &owner, None, None, &r).is_ok()
    );
    assert_eq!(r.workspace.get(), 2);
    assert!(
        ServiceConfig::parse(
            &bytes,
            &layout,
            &tests::FakeResolver {
                safe: false,
                ..Default::default()
            }
        )
        .err()
            == Some(Error::Workspace)
    );
}
#[test]
fn macos_legacy_admin_preflight_observes_no_accounts_or_workspace() {
    struct Poison;
    impl Resolver for Poison {
        fn account(&self, _: &str) -> Result<Account, Error> {
            panic!("no account observation")
        }
        fn workspace_safe(&self, _: &str) -> Result<bool, Error> {
            panic!("no workspace observation")
        }
    }
    let mut wire: Wire = serde_json::from_value(tests::fixture()).unwrap();
    wire.rights = Rights::Admin;
    let config = ServiceConfig {
        wire,
        platform: Platform::Macos,
        revisions: [None, None],
    };
    assert_eq!(
        config.execution_preflight(&Layout::for_test(Platform::Macos), &Poison),
        Err(ExecutionUnavailable::AdminUnsupportedOnPlatform)
    );
}
