// Appended only to the disposable host copy of guest_manager_tests.rs.
// Split discover() at its existing call boundaries. Never print the reply,
// the account or an OS error. No calls to installed units or guest roles.
#[test]
fn native_host_bus_discovery() {
    let until = Monotonic.now().unwrap() + 15_000_000_000;
    eprintln!("BUS_SOCKET");
    let fd = bus::connect(until).expect("socket");
    eprintln!("BUS_AUTH_HELLO");
    let mut client = Bus::authenticate(fd, until).expect("authentication");
    eprintln!("BUS_IDENTITY");
    let _ = client.identity(until).expect("identity");
    eprintln!("BUS_COMPLETE");
}
