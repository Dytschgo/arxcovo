use super::*;
use std::cell::Cell;
struct Observations {
    revision: Cell<u8>,
}
impl Resolver for Observations {
    fn account(&self, value: &str) -> Result<Account, Error> {
        tests::FakeResolver::default().account(value)
    }
    fn workspace_safe(&self, _: &str) -> Result<bool, Error> {
        Ok(true)
    }
    fn revision(&self, _: &str) -> Result<Option<String>, Error> {
        Ok(Some(self.revision.get().to_string()))
    }
}
#[test]
fn revalidation_refuses_changed_incarnation_even_with_same_numeric_pins() {
    let r = Observations {
        revision: Cell::new(0),
    };
    let layout = Layout::for_test(Platform::Macos);
    let c =
        ServiceConfig::parse(&serde_json::to_vec(&tests::fixture()).unwrap(), &layout, &r).unwrap();
    assert!(c.revalidate(&layout, &r).is_ok());
    r.revision.set(1);
    assert!(c.revalidate(&layout, &r) == Err(Error::Identity));
}
