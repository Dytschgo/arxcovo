//! Owner-local Windows VM qualification runner.
//!
//! This binary crate owns the private `TrialAuthority`; the arxd library and
//! the daemon cannot name it, and it never converts into `LaunchAuthority`.
//! The library provides held preflight, the native TEST adapters, and the
//! evidence sink. A settled full TEST run publishes a completion marker
//! after every row is committed and verified.
//!
//! An evidence directory serves exactly one run. Before the runner's claim
//! exists, the sink removes only its own temporary entries left by an
//! interrupted commit, so a retry in the same directory can claim it. Once a
//! claim exists the directory belongs to that run whatever its outcome. A run
//! whose diagnostics or summary could not be committed fails with `Output`
//! and a nonzero exit, and leaves no entry under the failed file's final
//! name; a retry uses a fresh empty directory.

// The portable framing and trial graph compile on every platform for tests;
// outside Windows x64 the executable itself only reports the platform.
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
mod frame;
#[cfg(all(windows, target_arch = "x86_64"))]
mod native;
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
mod trial;

#[cfg(test)]
mod tests;

#[cfg(all(windows, target_arch = "x86_64"))]
fn main() -> std::process::ExitCode {
    let args = collect_bounded_args(std::env::args_os().skip(1));
    match qualify_invocation(&args) {
        Some(Invocation::InitG3Store(root)) => run_g3_store_init(root),
        Some(Invocation::MeasureTopology(policy, profile, output)) => {
            run_topology(policy, profile, output)
        }
        Some(Invocation::Qualify(enrollment, evidence, mode)) => {
            run_qualification(enrollment, evidence, mode)
        }
        None => refuse_arguments(),
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn run_g3_store_init(root: &std::ffi::OsStr) -> std::process::ExitCode {
    if root
        .to_str()
        .is_some_and(|root| arxd::vm::qualification::initialize_g3_store(root).is_ok())
    {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("ERR_G3_STORE_INIT");
    std::process::ExitCode::FAILURE
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn run_topology(policy: &str, profile: &str, output: &str) -> std::process::ExitCode {
    match arxd::vm::qualification::measure_topology(policy, profile, output) {
        Ok(pin) => {
            println!("sha256={}\nsize={}", hex::encode(pin.sha256), pin.size);
            std::process::ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("{reason:?}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn run_qualification(enrollment: &str, evidence: &str, mode: Mode) -> std::process::ExitCode {
    // Only typed, path-free outcomes reach the console.
    match native::run(enrollment, evidence, mode) {
        Ok(native::Outcome::Complete) => {
            println!("Complete");
            std::process::ExitCode::SUCCESS
        }
        Ok(native::Outcome::Incomplete) => {
            eprintln!("Incomplete");
            std::process::ExitCode::from(2)
        }
        Err(reason) => {
            eprintln!("{}", failure_line(&reason));
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn refuse_arguments() -> std::process::ExitCode {
    eprintln!(concat!(
        "usage: arx-vm-qualify [--paused-trial | --full-test[=ENROLLMENT_SHA256] | --full-docker[=ENROLLMENT_SHA256]] ENROLLMENT_JSON EMPTY_EVIDENCE_DIRECTORY\n",
        "       arx-vm-qualify --measure-topology POLICY_FILE FIXTURE_NETWORK_PROFILE_JSON NEW_D_DRIVE_FILE"
    ));
    eprintln!("ERR_INPUT");
    std::process::ExitCode::FAILURE
}

/// Commands accept at most four arguments. The fifth is retained so a longer
/// argument list is refused instead of truncated into a valid command.
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
const ARG_LIMIT: usize = 5;

#[cfg(any(test, all(windows, target_arch = "x86_64")))]
fn collect_bounded_args(
    args: impl IntoIterator<Item = std::ffi::OsString>,
) -> Vec<std::ffi::OsString> {
    args.into_iter().take(ARG_LIMIT).collect()
}

#[cfg(any(test, all(windows, target_arch = "x86_64")))]
enum Invocation<'a> {
    InitG3Store(&'a std::ffi::OsStr),
    MeasureTopology(&'a str, &'a str, &'a str),
    Qualify(&'a str, &'a str, Mode),
}

/// `None` is an `ERR_INPUT` refusal: the slice is not an exact command, or it
/// reached [`ARG_LIMIT`] and therefore contained a trailing argument.
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
fn qualify_invocation(args: &[std::ffi::OsString]) -> Option<Invocation<'_>> {
    if args.len() >= ARG_LIMIT {
        return None;
    }
    if let [flag, root] = args
        && flag == "--init-g3-store"
    {
        return Some(Invocation::InitG3Store(root));
    }
    if let Some((policy, profile, output)) = parse_topology_args(args) {
        return Some(Invocation::MeasureTopology(policy, profile, output));
    }
    let (enrollment, evidence, mode) = parse_args(args)?;
    Some(Invocation::Qualify(enrollment, evidence, mode))
}

#[cfg(any(test, all(windows, target_arch = "x86_64")))]
fn parse_topology_args(args: &[std::ffi::OsString]) -> Option<(&str, &str, &str)> {
    let [flag, policy, profile, output] = args else {
        return None;
    };
    if flag != "--measure-topology" {
        return None;
    }
    let paths = (policy.to_str()?, profile.to_str()?, output.to_str()?);
    [paths.0, paths.1, paths.2]
        .into_iter()
        .all(|path| !path.is_empty() && !path.starts_with("--"))
        .then_some(paths)
}

#[cfg(any(test, all(windows, target_arch = "x86_64")))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mode {
    Baseline,
    Paused,
    Test(Option<[u8; 32]>),
    Docker(Option<[u8; 32]>),
}

#[cfg(any(test, all(windows, target_arch = "x86_64")))]
fn parse_mode(flag: &str) -> Option<Mode> {
    let (flag, pin) = if let Some((name, hex)) = flag.split_once('=') {
        if !hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return None;
        }
        let mut sha256 = [0; 32];
        hex::decode_to_slice(hex, &mut sha256).ok()?;
        (name, Some(sha256))
    } else {
        (flag, None)
    };
    match flag {
        "--paused-trial" if pin.is_none() => Some(Mode::Paused),
        "--full-test" => Some(Mode::Test(pin)),
        "--full-docker" => Some(Mode::Docker(pin)),
        _ => None,
    }
}

#[cfg(any(test, all(windows, target_arch = "x86_64")))]
fn parse_args(args: &[std::ffi::OsString]) -> Option<(&str, &str, Mode)> {
    let (enrollment, evidence, mode) = match args {
        [enrollment, evidence] => (enrollment, evidence, Mode::Baseline),
        [flag, enrollment, evidence] => (enrollment, evidence, parse_mode(flag.to_str()?)?),
        _ => return None,
    };
    let (enrollment, evidence) = (enrollment.to_str()?, evidence.to_str()?);
    (!enrollment.starts_with("--") && !evidence.starts_with("--"))
        .then_some((enrollment, evidence, mode))
}

#[cfg(test)]
#[test]
fn qualification_cli_requires_the_exact_opt_in_and_both_paths() {
    for (raw, expected) in [
        (
            vec!["enrollment", "evidence"],
            Some(("enrollment", "evidence", Mode::Baseline)),
        ),
        (
            vec!["--paused-trial", "enrollment", "evidence"],
            Some(("enrollment", "evidence", Mode::Paused)),
        ),
        (
            vec!["--full-test", "enrollment", "evidence"],
            Some(("enrollment", "evidence", Mode::Test(None))),
        ),
        (
            vec!["--full-docker", "enrollment", "evidence"],
            Some(("enrollment", "evidence", Mode::Docker(None))),
        ),
        (vec!["--full-docker", "enrollment"], None),
        (
            vec!["--full-docker", "enrollment", "evidence", "extra"],
            None,
        ),
        (vec!["--full-docker", "--full-test", "evidence"], None),
        (vec!["--full-test", "enrollment", "--full-docker"], None),
        (vec!["enrollment", "--full-docker"], None),
        (vec!["--FULL-DOCKER", "enrollment", "evidence"], None),
        (vec!["--paused-trial", "enrollment"], None),
        (vec!["--unknown", "enrollment", "evidence"], None),
        (
            vec!["--paused-trial", "enrollment", "evidence", "extra"],
            None,
        ),
    ] {
        let args = raw
            .into_iter()
            .map(std::ffi::OsString::from)
            .collect::<Vec<_>>();
        assert_eq!(parse_args(&args), expected);
    }
}

#[cfg(test)]
#[test]
fn full_modes_accept_only_a_canonical_enrollment_pin() {
    for (flag, valid) in [
        ("--full-test", Some(Mode::Test(Some([0xab; 32])))),
        ("--full-docker", Some(Mode::Docker(Some([0xab; 32])))),
        ("--paused-trial", None),
    ] {
        for (suffix, expected) in [
            ("ab".repeat(32), valid),
            ("AB".repeat(32), None),
            ("a".repeat(63), None),
            ("16".to_owned(), None),
        ] {
            let args = [
                format!("{flag}={suffix}").into(),
                "enrollment".into(),
                "evidence".into(),
            ];
            assert_eq!(
                parse_args(&args),
                expected.map(|mode| ("enrollment", "evidence", mode))
            );
        }
    }
}

#[cfg(test)]
#[test]
fn topology_cli_requires_a_policy_profile_and_output() {
    let args = ["--measure-topology", "policy", "profile", "output"].map(std::ffi::OsString::from);
    assert_eq!(
        parse_topology_args(&args),
        Some(("policy", "profile", "output"))
    );
    assert!(parse_topology_args(&args[..3]).is_none());
    assert!(parse_args(&args[..3]).is_none());
    let extra = [args.as_slice(), &[std::ffi::OsString::from("extra")]].concat();
    assert!(parse_topology_args(&extra).is_none());
}

/// The console line for a failed run: the typed outcome, path-free, and the
/// next step where it is fixed.
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
fn failure_line(reason: &frame::RunError) -> String {
    match reason {
        frame::RunError::Output => "Output: the diagnostics were not all committed; this claimed \
             evidence directory is consumed, so rerun with a fresh empty directory"
            .to_owned(),
        other => format!("{other:?}"),
    }
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
fn main() -> std::process::ExitCode {
    eprintln!("UnsupportedPlatform");
    std::process::ExitCode::FAILURE
}
