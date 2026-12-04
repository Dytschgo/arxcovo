//! Service config inventory and startup observation tests.
use super::*;
struct Observe(std::sync::Mutex<Vec<String>>);
impl Resolver for Observe {
    fn account(&self, value: &str) -> Result<Account, Error> {
        self.0.lock().unwrap().push(value.into());
        if value == "builder" {
            return Err(Error::Identity);
        }
        Ok(Account {
            identity: value.into(),
            gid: Some(1001),
            kind: AccountKind::User,
            administrative: false,
        })
    }
    fn revision(&self, _: &str) -> Result<Option<String>, Error> {
        panic!("no startup incarnation lookup")
    }
    fn workspace_safe(&self, _: &str) -> Result<bool, Error> {
        panic!("no startup workspace lookup")
    }
}
#[test]
fn missing_build_account_is_dynamic_and_macos_admin_refuses_before_observation() {
    let r = Observe(std::sync::Mutex::default());
    let layout = Layout::for_test(Platform::Linux);
    let bytes = serde_json::to_vec(&tests::fixture()).unwrap();
    let config = ServiceConfig::parse_inventory(&bytes, &layout, &r).unwrap();
    assert_eq!(*r.0.lock().unwrap(), ["1001"]);
    assert_eq!(
        config.execution_preflight(&layout, &r),
        Err(ExecutionUnavailable::PreflightFailed)
    );
    let changed = tests::FakeResolver {
        changed: true,
        ..Default::default()
    };
    let mismatched = ServiceConfig::parse_inventory(&bytes, &layout, &changed).unwrap();
    assert_eq!(
        mismatched.execution_preflight(&layout, &changed),
        Err(ExecutionUnavailable::AccountIdentityChanged)
    );
    r.0.lock().unwrap().clear();
    let mut v = tests::fixture();
    v["rights"] = "admin".into();
    assert!(matches!(
        ServiceConfig::parse_inventory(
            &serde_json::to_vec(&v).unwrap(),
            &Layout::for_test(Platform::Macos),
            &r
        ),
        Err(Error::Rights)
    ));
    assert!(r.0.lock().unwrap().is_empty());
}
#[test]
fn inventory_schema_still_refuses_http_development_and_bad_static_values() {
    let r = tests::FakeResolver::default();
    let layout = Layout::for_test(Platform::Linux);
    for key in [
        "listen",
        "development_execution",
        "config",
        "state_dir",
        "local",
    ] {
        let mut v = tests::fixture();
        v[key] = serde_json::json!({});
        assert!(
            ServiceConfig::parse_inventory(&serde_json::to_vec(&v).unwrap(), &layout, &r).is_err()
        );
    }
    let mut v = tests::fixture();
    v["agents"][0]["token_sha256"] = "invalid".into();
    assert!(ServiceConfig::parse_inventory(&serde_json::to_vec(&v).unwrap(), &layout, &r).is_err());
}
