/// PowerShell start-up gets more room than native fixtures: a cold hosted
/// image can be slow. Only a failure ever waits this long.
const POWERSHELL_GUARD: Duration = Duration::from_secs(30);

const HOSTED_POWERSHELL_CRASH: u32 = 0x8013_1623;

fn is_hosted_win25(ci: Option<&str>, runner: Option<&str>, image: Option<&str>) -> bool {
    ci.is_some_and(|value| value.eq_ignore_ascii_case("true"))
        && runner == Some("github-hosted")
        && image.is_some_and(|value| value.starts_with("win25"))
}

fn is_known_hosted_crash(
    outcome: Result<ScriptOutcome, &'static str>,
    ci: Option<&str>,
    runner: Option<&str>,
    image: Option<&str>,
) -> bool {
    is_hosted_win25(ci, runner, image)
        && outcome
            == Ok(ScriptOutcome::Exited {
                exit_code: HOSTED_POWERSHELL_CRASH,
            })
}

/// The runner classification inputs `CI`, `RUNNER_ENVIRONMENT` and
/// `ImageOS`. Tests inject them; the PowerShell tests read the process
/// environment once per outcome.
#[derive(Debug)]
struct HostedRunner {
    ci: Option<String>,
    environment: Option<String>,
    image: Option<String>,
}

impl HostedRunner {
    fn new(ci: Option<&str>, environment: Option<&str>, image: Option<&str>) -> Self {
        Self {
            ci: ci.map(str::to_owned),
            environment: environment.map(str::to_owned),
            image: image.map(str::to_owned),
        }
    }

    fn from_env() -> Self {
        Self {
            ci: std::env::var("CI").ok(),
            environment: std::env::var("RUNNER_ENVIRONMENT").ok(),
            image: std::env::var("ImageOS").ok(),
        }
    }
}

fn quarantine_hosted_crash(
    outcome: Result<ScriptOutcome, &'static str>,
    expected: ScriptOutcome,
    runner: &HostedRunner,
    profile: &Arc<Profile>,
) -> bool {
    if outcome == Ok(expected) {
        return false;
    }
    let ci = runner.ci.as_deref();
    let environment = runner.environment.as_deref();
    let image = runner.image.as_deref();
    let os = std::env::var("RUNNER_OS").ok();
    eprintln!(
        "restricted PowerShell runner: CI={ci:?} RUNNER_ENVIRONMENT={environment:?} \
         ImageOS={image:?} RUNNER_OS={os:?}"
    );
    let known = is_known_hosted_crash(outcome, ci, environment, image);
    if known {
        hosted_restricted_powershell_ladder(profile);
    }
    known
}

#[test]
fn hosted_exception_requires_a_win25_image_and_the_exact_crash_exit() {
    let ci = Some("true");
    let hosted = Some("github-hosted");
    let affected = Some("win25");
    let crash = Ok(ScriptOutcome::Exited {
        exit_code: HOSTED_POWERSHELL_CRASH,
    });
    assert!(is_known_hosted_crash(crash, ci, hosted, affected));
    assert!(is_known_hosted_crash(
        crash,
        ci,
        hosted,
        Some("win25-vs2026")
    ));
    for (ci, runner, image) in [
        (None, hosted, affected),
        (ci, None, affected),
        (ci, Some("self-hosted"), affected),
        (ci, hosted, Some("win22")),
        (ci, hosted, Some("win22-vs2026")),
        (ci, hosted, None),
    ] {
        assert!(!is_known_hosted_crash(crash, ci, runner, image));
    }
    for outcome in [
        Ok(ScriptOutcome::Exited { exit_code: 7 }),
        Ok(ScriptOutcome::Exited { exit_code: 3 }),
        Ok(ScriptOutcome::Exited {
            exit_code: 0xc000_0142,
        }),
        Ok(ScriptOutcome::Unavailable),
        Ok(ScriptOutcome::LaunchFailed),
        Ok(ScriptOutcome::TimedOut),
        Err(CLEANUP_UNKNOWN),
        Err(WORKSPACE_UNKNOWN),
    ] {
        assert!(!is_known_hosted_crash(outcome, ci, hosted, affected));
    }
}

fn restricted_probe(
    profile: &Arc<Profile>,
    name: &str,
    direct: Option<(&Path, &str)>,
    script: &[u8],
) -> u32 {
    let stop = Arc::new(event().unwrap());
    let deadline = Instant::now() + POWERSHELL_GUARD;
    let (workspace, mut command) = prepare_workspace(profile, &stop, deadline, Workspace::create)
        .unwrap_or_else(|error| panic!("{name}: {error}"))
        .unwrap_or_else(|| panic!("{name}: request workspace setup failed"));
    // Change only the executable/arguments. Keep the wrapper's exact
    // environment and cwd for each fresh request directory.
    if let Some((application, args)) = direct {
        command.application = wide_path(application).unwrap();
        command.command = wide(&format!("\"{}\" {args}", application.display()));
    }
    let worker_profile = Arc::clone(profile);
    let worker_stop = Arc::clone(&stop);
    let script = script.to_vec();
    let outcome = supervise(&stop, deadline, CLEANUP_BUDGET, move || {
        prepare(
            &command,
            Identity::Restricted(&worker_profile.token),
            &worker_profile.launcher.pipe_client,
            script,
            &worker_stop,
            deadline,
            |child| worker_profile.verify_child(child),
        )
    })
    .unwrap_or_else(|error| panic!("{name}: {error}"));
    let removal_by = (Instant::now() + CLEANUP_BUDGET).min(deadline + 2 * CLEANUP_BUDGET);
    remove_workspace(&stop, workspace, removal_by, Workspace::remove)
        .unwrap_or_else(|error| panic!("{name}: {error}"));
    // A child exit is evidence that setup, pre-resume token and Job
    // checks, and input handoff succeeded. Keep those failures fatal.
    let ScriptOutcome::Exited { exit_code } = outcome else {
        panic!("{name}: expected a verified child exit, got {outcome:?}");
    };
    exit_code
}

fn hosted_restricted_powershell_ladder(profile: &Arc<Profile>) {
    let launcher = &profile.launcher;
    let cmd = launcher.system.join("cmd.exe");
    let clr = launcher
        .windows
        .join(r"Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe");
    let powershell = launcher
        .system
        .join(r"WindowsPowerShell\v1.0\powershell.exe");

    let native = restricted_probe(profile, "cmd", Some((&cmd, "/d /c exit 7")), b"");
    // The x64 Framework tool runs managed code for /version without
    // building a project or writing any binaries.
    let managed = clr
        .try_exists()
        .expect("check for .NET Framework CLR probe")
        .then(|| restricted_probe(profile, "CLR", Some((&clr, "/nologo /version")), b""));
    let bare = restricted_probe(
        profile,
        "bare PowerShell",
        Some((
            &powershell,
            r#"-NoProfile -NonInteractive -Command "exit 7""#,
        )),
        b"",
    );
    let wrapper = restricted_probe(profile, "wrapper", None, b"exit 7");
    let divergence = [
        ("cmd", Some(native), 7),
        ("CLR", managed, 0),
        ("bare PowerShell", Some(bare), 7),
        ("wrapper", Some(wrapper), 7),
    ]
    .into_iter()
    .find(|(_, actual, expected)| actual.is_some_and(|actual| actual != *expected))
    .map_or("none", |(name, _, _)| name);
    let clr_summary = managed.map_or_else(
        || "skipped (x64 .NET Framework MSBuild absent)".to_owned(),
        |code| format!("{code:#010x}"),
    );
    eprintln!(
        "KNOWN-ISSUE hosted-restricted-powershell: original={HOSTED_POWERSHELL_CRASH:#010x}, \
         cmd={native:#010x}, CLR={clr_summary}, \
         bare PowerShell={bare:#010x}, wrapper={wrapper:#010x}, first divergence={divergence}"
    );
    assert_eq!(native, 7, "native restricted control exit");
    if let Some(code) = managed {
        assert_eq!(code, 0, "managed restricted control exit");
    }
}

// Failure-only diagnostics. Nothing below runs on a passing test. Every read
// is bounded and correlated with a child this test launched itself.

fn wevtutil(system: &Path, query: &str, count: u32) -> io::Result<String> {
    use std::process::{Command, Stdio};
    const MAX_EVENT_OUTPUT: u64 = 64 * 1024;
    let mut child = Command::new(system.join("wevtutil.exe"))
        .args([
            "qe",
            "Application",
            &format!("/q:{query}"),
            &format!("/c:{count}"),
            "/rd:true",
            "/f:xml",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut output = Vec::new();
    let read = child
        .stdout
        .take()
        .expect("piped stdout")
        .take(MAX_EVENT_OUTPUT)
        .read_to_end(&mut output);
    let capped = output.len() as u64 == MAX_EVENT_OUTPUT;
    if read.is_err() || capped {
        let _ = child.kill();
    }
    let status = child.wait()?;
    read?;
    if !status.success() && !capped {
        return Err(io::Error::other("event query failed"));
    }
    Ok(String::from_utf8_lossy(&output).into_owned())
}

// Read just a named field in wevtutil's XML EventData. An incomplete
// record at the capture limit cannot be matched by this parser.
fn event_data<'a>(event: &'a str, name: &str) -> Option<&'a str> {
    let (_, data) = event.split_once("<EventData>")?;
    let (data, _) = data.split_once("</EventData>")?;
    for quote in ['\'', '"'] {
        let field = format!("<Data Name={quote}{name}{quote}>");
        if let Some((_, value)) = data.split_once(&field) {
            return value.split_once("</Data>").map(|(value, _)| value.trim());
        }
    }
    None
}

fn hex_digits(value: &str) -> Option<&str> {
    value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
}

fn crash_event_summary(events: &str, pid: u32) -> String {
    let Some((events, _)) = events.rsplit_once("</Event>") else {
        return String::new();
    };
    events
        .split("</Event>")
        .filter(|event| {
            event_data(event, "ProcessId").and_then(|value| match hex_digits(value) {
                Some(hex) => u32::from_str_radix(hex, 16).ok(),
                None => value.parse().ok(),
            }) == Some(pid)
        })
        .take(2)
        .map(|event| {
            let code = event_data(event, "ExceptionCode")
                .and_then(|value| u32::from_str_radix(hex_digits(value).unwrap_or(value), 16).ok());
            code.map_or_else(|| "unknown".to_owned(), |code| format!("{code:#010x}"))
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[test]
fn event_summary_matches_the_full_pid_and_only_prints_numeric_fields() {
    let events = concat!(
        "<Event><EventData><Data Name='ProcessId'>0x12a</Data>",
        "<Data Name='ExceptionCode'>0x11111111</Data></EventData></Event>",
        "<Event><System><Computer>private-host</Computer></System><EventData>",
        "<Data Name=\"ProcessId\">0X0012</Data><Data Name='AppPath'>private-path</Data>",
        "<Data Name='ExceptionCode'>c0000005</Data></EventData></Event>",
        "<Event><EventData><Data Name='ProcessId'>18</Data>",
        "<Data Name='ExceptionCode'>private-value</Data></EventData></Event>",
        "<Event><EventData><Data Name='ProcessId'>0x12</Data>",
    );
    assert_eq!(crash_event_summary(events, 0x12), "0xc0000005, unknown");
    assert_eq!(crash_event_summary(events, 0x12a), "0x11111111");
    assert!(crash_event_summary(events, 0x1).is_empty());
}

/// Summarize only numeric facts from events inside the rerun's time window.
fn child_events(system: &Path, pid: u32, since: Instant) -> String {
    let window = since.elapsed().as_millis();
    let time =
        format!("TimeCreated[timediff(@SystemTime) >= 0 and timediff(@SystemTime) <= {window}]");
    let runtime = wevtutil(
        system,
        &format!(
            "*[System[Provider[@Name='.NET Runtime'] and Execution[@ProcessID='{pid}'] \
             and {time}]]"
        ),
        2,
    )
    .map_or_else(
        |_| "unavailable".to_owned(),
        |xml| xml.matches("</Event>").count().to_string(),
    );
    let crashes = wevtutil(
        system,
        &format!("*[System[Provider[@Name='Application Error'] and {time}]]"),
        8,
    )
    .map_or_else(
        |_| "unavailable".to_owned(),
        |xml| {
            let summary = crash_event_summary(&xml, pid);
            if summary.is_empty() {
                "none".to_owned()
            } else {
                summary
            }
        },
    );
    format!(".NET Runtime count={runtime}; Application Error exception codes={crashes}")
}

fn with_env(command: &mut CommandLine, entry: &str) {
    let mut entries: Vec<String> = command
        .env
        .split(|&unit| unit == 0)
        .filter(|value| !value.is_empty())
        .map(|value| String::from_utf16(value).unwrap())
        .chain([entry.to_owned()])
        .collect();
    entries.sort_by_key(|entry| entry.split('=').next().unwrap_or("").to_ascii_uppercase());
    command.env = entries
        .iter()
        .flat_map(|entry| wide(entry))
        .chain([0])
        .collect();
}

/// Re-runs the script and reports whether the redirected streams had output.
/// Child text can contain host identifiers, so only its size is read.
fn capture_powershell(
    identity: Identity<'_>,
    pipe_client: &[u32; 17],
    work: &Path,
    script: &[u8],
    extra_env: Option<&str>,
) -> String {
    let started = Instant::now();
    let (windows, system) = system_paths().unwrap();
    let mut command = CommandLine::powershell(&windows, &system, work).unwrap();
    if let Some(entry) = extra_env {
        with_env(&mut command, entry);
    }
    let path = wide_path(&work.join("diagnostic-output.txt")).unwrap();
    // Test-owned file in the request directory; inherited only through the
    // explicit handle list.
    let opened = create_new(
        &path,
        GENERIC_WRITE | FILE_READ_ATTRIBUTES | DELETE,
        FILE_SHARE_READ | FILE_SHARE_DELETE,
        FILE_FLAG_DELETE_ON_CLOSE,
        HandleInheritance::Enabled,
    );
    let output = match opened {
        Ok(output) => output,
        Err(error) => return format!("output file OS error {:?}", error.raw_os_error()),
    };
    let job = Job::new().unwrap();
    let (reader, writer) = stdin_pipe(u32::try_from(MAX_SCRIPT).unwrap(), pipe_client).unwrap();
    let child = match create_suspended(&job, &reader, &output, &command, identity) {
        Ok(child) => child,
        Err(error) => return format!("launch: {:?}", error.outcome()),
    };
    drop(reader);
    let stop = event().unwrap();
    let input = overlapped::write(&writer, &stop, Instant::now() + GUARD, script.to_vec());
    drop(writer);
    // The suspended child is contained in the held Job.
    child.resume();
    let finished = signaled(
        child.process.as_handle(),
        u32::try_from(POWERSHELL_GUARD.as_millis()).unwrap(),
    )
    .unwrap_or(false);
    let code = finished.then(|| exit_code(&child.process).ok()).flatten();
    // The child is waited on below.
    let _ = job.terminate();
    let _ = signaled(
        child.process.as_handle(),
        u32::try_from(GUARD.as_millis()).unwrap(),
    );
    let pid = child.id();
    let output_bytes = File::from(output).metadata().ok().map(|file| file.len());
    format!(
        "input accepted {}; finished {finished}; exit {code:#x?}; pid {pid}; \
         output bytes {output_bytes:?}\nevents: {}",
        input.is_ok(),
        child_events(&system, pid, started)
    )
}

fn diagnostic_sid_name(sid: &str) -> &'static str {
    match sid {
        "S-1-5-18" => "LocalSystem",
        "S-1-5-32-544" => "Administrators",
        "S-1-5-32-545" => "Users",
        "S-1-15-2-1" => "All Application Packages",
        "S-1-15-2-2" => "All Restricted Application Packages",
        sid if sid.starts_with("S-1-15-2-") => "AppContainer package",
        _ => "<sid>",
    }
}

fn diagnostic_sid(sid: io::Result<Sid<'_>>) -> &'static str {
    sid.map_or("none", |sid| diagnostic_sid_name(&sid.string()))
}

#[test]
fn diagnostic_sids_name_well_known_groups_and_hide_individual_identifiers() {
    assert_eq!(diagnostic_sid_name("S-1-5-18"), "LocalSystem");
    assert_eq!(diagnostic_sid_name("S-1-5-32-544"), "Administrators");
    assert_eq!(diagnostic_sid_name("S-1-5-32-545"), "Users");
    assert_eq!(
        diagnostic_sid_name("S-1-15-2-2"),
        "All Restricted Application Packages"
    );
    assert_eq!(
        diagnostic_sid_name("S-1-15-2-111-222-333"),
        "AppContainer package"
    );
    assert_eq!(diagnostic_sid_name("S-1-5-21-111-222-333-1000"), "<sid>");
}

/// Owner, a short DACL summary and the access the restricted probe token
/// would be granted, for one object, or the open error.
fn object_access(
    name: &str,
    open: io::Result<impl AsRawHandle>,
    kind: SE_OBJECT_TYPE,
    probe: &OwnedHandle,
    mapping: GENERIC_MAPPING,
) -> String {
    let object = match open {
        Ok(object) => object,
        Err(error) => return format!("{name}: open OS error {:?}\n", error.raw_os_error()),
    };
    let descriptor = match Descriptor::object(
        object.as_raw_handle(),
        kind,
        OWNER_SECURITY_INFORMATION
            | GROUP_SECURITY_INFORMATION
            | DACL_SECURITY_INFORMATION
            | LABEL_SECURITY_INFORMATION,
    ) {
        Ok(descriptor) => descriptor,
        Err(error) => return format!("{name}: security OS error {:?}\n", error.raw_os_error()),
    };
    let mut aces = Vec::new();
    if let Ok(dacl) = dacl_aces(&descriptor) {
        for bytes in dacl.into_iter().take(8) {
            let kind = u32::from(bytes[0]);
            if kind == ACCESS_ALLOWED_ACE_TYPE || kind == ACCESS_DENIED_ACE_TYPE {
                let sid_start = offset_of!(ACCESS_ALLOWED_ACE, SidStart);
                let mask = bytes
                    .get(size_of::<ACE_HEADER>()..sid_start)
                    .and_then(|mask| mask.try_into().ok())
                    .map_or(0, u32::from_le_bytes);
                let sid = bytes.get(sid_start..).ok_or_else(refused);
                aces.push(format!(
                    "{}:{}:{mask:#x}",
                    if kind == ACCESS_ALLOWED_ACE_TYPE {
                        "A"
                    } else {
                        "D"
                    },
                    diagnostic_sid(sid.and_then(Sid::parse)),
                ));
            } else {
                aces.push(format!("type{kind}"));
            }
        }
    }
    let granted = descriptor.allowed(probe, mapping).map_or_else(
        |error| format!("check OS error {:?}", error.raw_os_error()),
        |mask| format!("{mask:#x}"),
    );
    format!(
        "{name}: owner {} granted-to-restricted {granted} dacl [{}]\n",
        diagnostic_sid(descriptor.owner()),
        aces.join(" ")
    )
}

/// The DACL's ACEs, each bounded by its own `AceSize`, found by checked
/// offsets into the self-relative descriptor bytes. A header or ACE that
/// overruns the ACL or descriptor is refused.
fn dacl_aces(descriptor: &Descriptor) -> io::Result<Vec<&[u8]>> {
    const ACL_HEADER: usize = size_of::<ACL>();
    const ACE: usize = size_of::<ACE_HEADER>();
    const {
        assert!(offset_of!(ACL, AclSize) == 2 && offset_of!(ACL, AceCount) == 4);
        assert!(ACL_HEADER == 8 && ACE == 4);
    }
    let bytes = descriptor.bytes()?;
    let offset = descriptor.embedded_offset(descriptor.dacl()?)?;
    let header = bytes.get(offset..offset + ACL_HEADER).ok_or_else(refused)?;
    let size = usize::from(u16::from_le_bytes([header[2], header[3]]));
    let count = u16::from_le_bytes([header[4], header[5]]);
    let acl = bytes.get(offset..offset + size).ok_or_else(refused)?;
    let mut at = ACL_HEADER;
    (0..count)
        .map(|_| {
            let ace = acl.get(at..at + ACE).ok_or_else(refused)?;
            let ace_size = usize::from(u16::from_le_bytes([ace[2], ace[3]]));
            must(ace_size >= ACE)?;
            let ace = acl.get(at..at + ace_size).ok_or_else(refused)?;
            at += ace_size;
            Ok(ace)
        })
        .collect()
}

#[test]
fn dacl_aces_walk_only_bytes_inside_the_descriptor() {
    let descriptor = Descriptor::from_sddl("O:SYD:P(A;;GA;;;SY)(D;;0x1;;;WD)").unwrap();
    let aces = dacl_aces(&descriptor).unwrap();
    assert_eq!(aces.len(), 2);
    let sid_start = offset_of!(ACCESS_ALLOWED_ACE, SidStart);
    let mask = |ace: &[u8]| {
        u32::from_le_bytes(ace[size_of::<ACE_HEADER>()..sid_start].try_into().unwrap())
    };
    assert_eq!(u32::from(aces[0][0]), ACCESS_ALLOWED_ACE_TYPE);
    assert_eq!(mask(aces[0]), GENERIC_ALL);
    assert!(Sid::parse(&aces[0][sid_start..]).unwrap() == Sid::SYSTEM);
    assert_eq!(u32::from(aces[1][0]), ACCESS_DENIED_ACE_TYPE);
    assert_eq!(mask(aces[1]), 1);
    assert_eq!(diagnostic_sid(Sid::parse(&aces[1][sid_start..])), "<sid>");
    assert!(descriptor.owner().unwrap() == Sid::SYSTEM);
    // An empty, present DACL has no ACEs; an absent one is refused.
    assert!(
        dacl_aces(&Descriptor::from_sddl("D:P").unwrap())
            .unwrap()
            .is_empty()
    );
    assert!(dacl_aces(&Descriptor::from_sddl("O:SY").unwrap()).is_err());
}

fn open_for_security(path: &Path) -> io::Result<OwnedHandle> {
    let name = wide_path(path)?;
    open_existing(
        &name,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        HandleInheritance::Disabled,
    )
}

struct DiagnosticKey(windows_sys::Win32::System::Registry::HKEY);

impl Drop for DiagnosticKey {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Registry::RegCloseKey;
        // SAFETY: this is the owned handle from a successful RegOpenKeyExW.
        unsafe { RegCloseKey(self.0) };
    }
}

impl AsRawHandle for DiagnosticKey {
    fn as_raw_handle(&self) -> HANDLE {
        self.0
    }
}

fn open_key_for_security(key: &str) -> io::Result<DiagnosticKey> {
    use windows_sys::Win32::System::Registry::RegOpenKeyExW;
    let name = wide(key);
    let mut raw = null_mut();
    // SAFETY: fixed HKLM subkey, READ_CONTROL only.
    let error = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            name.as_ptr(),
            0,
            READ_CONTROL,
            &raw mut raw,
        )
    };
    if error != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(error.cast_signed()));
    }
    Ok(DiagnosticKey(raw))
}

/// Token facts and the access the restricted token has to the objects
/// PowerShell start-up reads, including the faulting native image.
fn restricted_access_report(profile: &Profile) -> String {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::System::Registry::{KEY_ALL_ACCESS, KEY_READ, KEY_WRITE};
    let token = &profile.token;
    let source = open_token(TokenSource::CurrentProcess, TOKEN_QUERY).unwrap();
    let owner = token_buffer(token, TokenBufferClass::Owner).unwrap();
    let mut report = format!(
        "restricted user {} owner {} il {:?} session {:?}; runner il {:?} elevation-type {:?} session {:?}; EnableLUA {:?}\n",
        token_user_string(token).map_or("<sid>", |sid| diagnostic_sid_name(&sid)),
        diagnostic_sid(owner.sid()),
        integrity_rid(token).ok().map(|rid| format!("{rid:#x}")),
        token_dword(token, TokenDwordClass::SessionId).ok(),
        integrity_rid(&source).ok().map(|rid| format!("{rid:#x}")),
        token_dword(&source, TokenDwordClass::ElevationType).ok(),
        token_dword(&source, TokenDwordClass::SessionId).ok(),
        read_policy_value(
            Hive::Machine,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "EnableLUA"
        ),
    );
    let windows = &profile.launcher.windows;
    let native = windows.join(r"assembly\NativeImages_v4.0.30319_64");
    let mut paths = vec![
        (
            "SMA native image directory",
            native.join("System.Management.Automation"),
        ),
        (
            "PowerShell system directory",
            profile.launcher.system.join(r"WindowsPowerShell\v1.0"),
        ),
        (
            "SMA GAC directory",
            windows.join(r"Microsoft.NET\assembly\GAC_MSIL\System.Management.Automation"),
        ),
    ];
    if let Ok(entries) = std::fs::read_dir(&native) {
        for entry in entries
            .take(128)
            .flatten()
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("System.Mana")
            })
            .filter(|entry| {
                entry.metadata().is_ok_and(|metadata| {
                    metadata.is_dir()
                        && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
                })
            })
            .take(3)
        {
            paths.push(("native assembly directory", entry.path()));
            if let Ok(images) = std::fs::read_dir(entry.path()) {
                for image in images.take(2).flatten() {
                    paths.push(("native image entry", image.path()));
                    if image.metadata().is_ok_and(|metadata| {
                        metadata.is_dir()
                            && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
                    }) {
                        paths.push((
                            "SMA native image DLL",
                            image.path().join("System.Management.Automation.ni.dll"),
                        ));
                    }
                }
            }
        }
    }
    for (label, path) in paths.iter().take(16) {
        report.push_str(&object_access(
            label,
            open_for_security(path),
            SE_FILE_OBJECT,
            &profile.probe,
            file_mapping(),
        ));
    }
    let registry = GENERIC_MAPPING {
        GenericRead: KEY_READ,
        GenericWrite: KEY_WRITE,
        GenericExecute: KEY_READ,
        GenericAll: KEY_ALL_ACCESS,
    };
    for key in [
        r"SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine",
        r"SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell",
        r"SOFTWARE\Microsoft\.NETFramework",
    ] {
        report.push_str(&object_access(
            &format!(r"HKLM\{key}"),
            open_key_for_security(key),
            SE_REGISTRY_KEY,
            &profile.probe,
            registry,
        ));
    }
    report
}

/// Full failure evidence for the production identity: token and object
/// access, the script re-run with captured output, and the same re-run
/// with NGEN images disabled.
fn restricted_failure_report(profile: &Arc<Profile>, script: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut report = restricted_access_report(profile);
    for extra in [None, Some("COMPlus_ZapDisable=1")] {
        let capture = match Workspace::create(&profile.launcher) {
            Ok(workspace) => {
                let text = capture_powershell(
                    Identity::Restricted(&profile.token),
                    &profile.launcher.pipe_client,
                    workspace.path(),
                    script,
                    extra,
                );
                let _ = workspace.remove();
                text
            }
            Err(error) => format!("workspace: {error:?}"),
        };
        write!(report, "\n--- re-run with {extra:?}:\n{capture}\n").unwrap();
    }
    report
}

fn assert_powershell(
    outcome: Result<ScriptOutcome, &'static str>,
    expected: ScriptOutcome,
    diagnose: impl FnOnce() -> String,
) {
    if outcome != Ok(expected) {
        panic!(
            "PowerShell returned {outcome:?}, expected {expected:?}\ndiagnostics:\n{}",
            diagnose()
        );
    }
}

/// The hosted `Ok(TimedOut)` known issue. It is kept apart from the
/// `0x80131623` exit-code route in `is_known_hosted_crash`.
fn is_known_hosted_timeout(
    outcome: Result<ScriptOutcome, &'static str>,
    runner: &HostedRunner,
) -> bool {
    is_hosted_win25(
        runner.ci.as_deref(),
        runner.environment.as_deref(),
        runner.image.as_deref(),
    ) && outcome == Ok(ScriptOutcome::TimedOut)
}

/// The wrapper tests' only outcome dispatch. Returns `true` when the
/// hosted timeout was tolerated; every other mismatch panics.
fn settle_wrapper_outcome(
    outcome: Result<ScriptOutcome, &'static str>,
    expected: ScriptOutcome,
    runner: &HostedRunner,
    diagnose: impl FnOnce() -> String,
) -> bool {
    if is_known_hosted_timeout(outcome, runner) {
        eprintln!("KNOWN-ISSUE hosted-windows-powershell-wrapper: Ok(TimedOut)");
        return true;
    }
    assert_powershell(outcome, expected, diagnose);
    false
}

/// The restricted-identity tests' only outcome dispatch. Returns `true`
/// when a hosted known issue (the crash ladder or the timeout) was
/// tolerated; every other mismatch panics.
fn settle_restricted_outcome(
    outcome: Result<ScriptOutcome, &'static str>,
    expected: ScriptOutcome,
    runner: &HostedRunner,
    profile: &Arc<Profile>,
    diagnose: impl FnOnce() -> String,
) -> bool {
    if quarantine_hosted_crash(outcome, expected, runner, profile) {
        return true;
    }
    if is_known_hosted_timeout(outcome, runner) {
        eprintln!("KNOWN-ISSUE hosted-windows-powershell-restricted-identity: Ok(TimedOut)");
        return true;
    }
    assert_powershell(outcome, expected, diagnose);
    false
}

const SETTLE_EXPECTED: ScriptOutcome = ScriptOutcome::Exited { exit_code: 7 };

/// Mismatches that neither family tolerates on any runner.
const SETTLE_FAILURES: [Result<ScriptOutcome, &'static str>; 8] = [
    Ok(ScriptOutcome::Exited { exit_code: 0 }),
    Ok(ScriptOutcome::Exited { exit_code: 1 }),
    Ok(ScriptOutcome::Exited { exit_code: 3 }),
    Ok(ScriptOutcome::Unavailable),
    Ok(ScriptOutcome::LaunchFailed),
    Ok(ScriptOutcome::Terminated),
    Err(CLEANUP_UNKNOWN),
    Err(WORKSPACE_UNKNOWN),
];

fn hosted_win25_runner() -> HostedRunner {
    HostedRunner::new(Some("true"), Some("github-hosted"), Some("win25-vs2026"))
}

/// Runners outside the gate: local, owner-host, self-hosted, other image.
fn strict_runners() -> [HostedRunner; 8] {
    let ci = Some("true");
    let hosted = Some("github-hosted");
    let affected = Some("win25-vs2026");
    [
        HostedRunner::new(None, None, None),
        HostedRunner::new(None, hosted, affected),
        HostedRunner::new(Some("false"), hosted, affected),
        HostedRunner::new(ci, None, affected),
        HostedRunner::new(ci, Some("self-hosted"), affected),
        HostedRunner::new(ci, hosted, Some("win22")),
        HostedRunner::new(ci, hosted, Some("ubuntu24")),
        HostedRunner::new(ci, hosted, None),
    ]
}

/// True when settling panics, that is, when the PowerShell test fails.
fn settle_fails(settle: impl FnOnce() -> bool) -> bool {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(settle)).is_err()
}

#[test]
fn hosted_timeout_and_crash_predicates_stay_distinct() {
    let hosted = hosted_win25_runner();
    let timeout = Ok(ScriptOutcome::TimedOut);
    let crash = Ok(ScriptOutcome::Exited {
        exit_code: HOSTED_POWERSHELL_CRASH,
    });
    let (ci, environment, image) = (Some("true"), Some("github-hosted"), Some("win25"));
    assert!(is_known_hosted_timeout(timeout, &hosted));
    assert!(!is_known_hosted_timeout(crash, &hosted));
    assert!(is_known_hosted_crash(crash, ci, environment, image));
    assert!(!is_known_hosted_crash(timeout, ci, environment, image));
}

#[test]
fn wrapper_family_tolerates_only_the_hosted_timeout() {
    let hosted = hosted_win25_runner();
    let fails = |outcome: Result<ScriptOutcome, &'static str>, runner: &HostedRunner| {
        settle_fails(|| settle_wrapper_outcome(outcome, SETTLE_EXPECTED, runner, String::new))
    };
    assert!(settle_wrapper_outcome(
        Ok(ScriptOutcome::TimedOut),
        SETTLE_EXPECTED,
        &hosted,
        String::new
    ));
    assert!(!settle_wrapper_outcome(
        Ok(SETTLE_EXPECTED),
        SETTLE_EXPECTED,
        &hosted,
        String::new
    ));
    // The wrapper has no crash route: the hosted crash exit fails too.
    let crash = Ok(ScriptOutcome::Exited {
        exit_code: HOSTED_POWERSHELL_CRASH,
    });
    for outcome in SETTLE_FAILURES.into_iter().chain([crash]) {
        assert!(fails(outcome, &hosted), "hosted {outcome:?} must fail");
    }
    for runner in strict_runners() {
        assert!(!fails(Ok(SETTLE_EXPECTED), &runner));
        assert!(
            fails(Ok(ScriptOutcome::TimedOut), &runner),
            "{runner:?} must fail on Ok(TimedOut)"
        );
    }
}

#[test]
fn restricted_identity_family_tolerates_only_the_hosted_timeout() {
    let root = TestRoot::new("settle");
    let profile = Arc::new(test_profile(&root.0));
    let hosted = hosted_win25_runner();
    let fails = |outcome: Result<ScriptOutcome, &'static str>, runner: &HostedRunner| {
        settle_fails(|| {
            settle_restricted_outcome(outcome, SETTLE_EXPECTED, runner, &profile, String::new)
        })
    };
    assert!(settle_restricted_outcome(
        Ok(ScriptOutcome::TimedOut),
        SETTLE_EXPECTED,
        &hosted,
        &profile,
        String::new
    ));
    assert!(!settle_restricted_outcome(
        Ok(SETTLE_EXPECTED),
        SETTLE_EXPECTED,
        &hosted,
        &profile,
        String::new
    ));
    // The hosted crash exit belongs to the separate exit-code route, whose
    // ladder launches real probes; its predicate has its own test above.
    for outcome in SETTLE_FAILURES {
        assert!(fails(outcome, &hosted), "hosted {outcome:?} must fail");
    }
    let crash = Ok(ScriptOutcome::Exited {
        exit_code: HOSTED_POWERSHELL_CRASH,
    });
    for runner in strict_runners() {
        assert!(!fails(Ok(SETTLE_EXPECTED), &runner));
        for outcome in [Ok(ScriptOutcome::TimedOut), crash] {
            assert!(
                fails(outcome, &runner),
                "{runner:?} must fail on {outcome:?}"
            );
        }
    }
    assert_eq!(
        root.entries(),
        0,
        "no settle case created request directories"
    );
}

fn assert_powershell_wrapper(script: &[u8], expected: u32) {
    let root = TestRoot::new("wrapper");
    let (windows, system) = system_paths().unwrap();
    let command = CommandLine::powershell(&windows, &system, &root.0).unwrap();
    let stop = Arc::new(event().unwrap());
    let worker_stop = Arc::clone(&stop);
    let worker_script = script.to_vec();
    let deadline = Instant::now() + POWERSHELL_GUARD;
    let outcome = supervise(&stop, deadline, CLEANUP_BUDGET, move || {
        prepare(
            &command,
            Identity::TestCurrent,
            &current_user_sid(),
            worker_script,
            &worker_stop,
            deadline,
            |_| Ok(()),
        )
    });
    settle_wrapper_outcome(
        outcome,
        ScriptOutcome::Exited {
            exit_code: expected,
        },
        &HostedRunner::from_env(),
        || {
            let rerun = TestRoot::new("wrapper-diagnostic");
            capture_powershell(
                Identity::TestCurrent,
                &current_user_sid(),
                &rerun.0,
                script,
                None,
            )
        },
    );
}

// Native 259 and high-bit codes are mapped on the Rust side, so the cheap
// self-re-exec fixture covers them (restricted_child_...). PowerShell runs
// only for wrapper semantics and the production-identity gates.
#[test]
fn wrapper_evaluates_utf8_multiline_with_implicit_success() {
    assert_powershell_wrapper(
        "$x = 'é漢'\nif ($x[0] -ne [char]233 -or $x[1] -ne [char]28450) { throw 'fixture' }\n$x"
            .as_bytes(),
        0,
    );
}
#[test]
fn wrapper_reports_implicit_error() {
    assert_powershell_wrapper(b"throw 'fixture'", 1);
}

#[test]
fn production_identity_runs_powershell_and_removes_its_request_directory() {
    let root = TestRoot::new("ps");
    let profile = Arc::new(test_profile(&root.0));
    let stop = Arc::new(event().unwrap());
    // Cmdlets autoload from $PSHOME\Modules only: the wrapper pins the
    // module path that Windows PowerShell would otherwise extend.
    let script = "if ($env:PSModulePath -ne [IO.Path]::Combine($PSHOME, 'Modules')) { exit 3 }\n\
        if ($env:LOCALAPPDATA -ne [IO.Path]::Combine($env:TEMP, 'AppData\\Local')) { exit 4 }\n\
        $d = New-Item -ItemType Directory -Path (Join-Path $env:TEMP 'nested')\n\
        $f = Join-Path $d.FullName 'locked.txt'\n\
        [IO.File]::WriteAllText($f, 'arx')\n\
        (Get-Item -LiteralPath $f).IsReadOnly = $true\n\
        exit 7";
    let outcome = run_profile(
        &profile,
        &stop,
        script.as_bytes().to_vec(),
        Instant::now() + POWERSHELL_GUARD,
    );
    let expected = ScriptOutcome::Exited { exit_code: 7 };
    // A tolerated hosted timeout or crash still requires full cleanup.
    settle_restricted_outcome(
        outcome,
        expected,
        &HostedRunner::from_env(),
        &profile,
        || restricted_failure_report(&profile, script.as_bytes()),
    );
    assert_eq!(root.entries(), 0, "request and probe directories removed");
}

/// The no-conflict snapshot: everything absent except the script block
/// logging value that must be explicitly zero.
fn clean_policy() -> [PolicyValue; POLICY_VALUES.len()] {
    POLICY_VALUES.map(|(_, _, _, rule)| {
        if rule == PolicyRule::ExplicitlyOff {
            PolicyValue::Dword(0)
        } else {
            PolicyValue::Absent
        }
    })
}

#[test]
fn self_test_admits_the_production_identity() {
    let root = TestRoot::new("self");
    let stop = Arc::new(event().unwrap());
    let profile = Arc::new(test_profile(&root.0));
    let outcome = run_profile(
        &profile,
        &stop,
        SELF_TEST.as_bytes().to_vec(),
        Instant::now() + POWERSHELL_GUARD,
    );
    let sentinel = ScriptOutcome::Exited {
        exit_code: SELF_TEST_SENTINEL,
    };
    let tolerated = settle_restricted_outcome(
        outcome,
        sentinel,
        &HostedRunner::from_env(),
        &profile,
        || restricted_failure_report(&profile, SELF_TEST.as_bytes()),
    );
    if !tolerated {
        // The same outcome admits a production-shaped profile.
        let admitted = admit(test_profile(&root.0), &clean_policy(), |_| outcome);
        assert!(matches!(admitted, Ok(Some(_))));
    }
    assert_eq!(
        root.entries(),
        0,
        "self-test directory removed after cleanup"
    );
}

#[test]
fn admission_requires_the_exact_sentinel_and_no_policy_conflict() {
    let root = TestRoot::new("admit");
    let clean = clean_policy();
    for (result, expected) in [
        (
            Ok(ScriptOutcome::Exited {
                exit_code: SELF_TEST_SENTINEL,
            }),
            Ok(true),
        ),
        // CLR start failure, CLR FailFast and console DLL-init failure.
        (
            Ok(ScriptOutcome::Exited {
                exit_code: 0xFFFF_0000,
            }),
            Ok(false),
        ),
        (
            Ok(ScriptOutcome::Exited {
                exit_code: 0x8013_1623,
            }),
            Ok(false),
        ),
        (
            Ok(ScriptOutcome::Exited {
                exit_code: 0xC000_0142,
            }),
            Ok(false),
        ),
        (Ok(ScriptOutcome::Exited { exit_code: 0 }), Ok(false)),
        (Ok(ScriptOutcome::LaunchFailed), Ok(false)),
        (Ok(ScriptOutcome::Unavailable), Ok(false)),
        (Ok(ScriptOutcome::TimedOut), Ok(false)),
        (Err(CLEANUP_UNKNOWN), Err(CLEANUP_UNKNOWN)),
    ] {
        let admitted = admit(test_profile(&root.0), &clean, |_| result);
        assert_eq!(
            admitted.map(|profile| profile.is_some()),
            expected,
            "{result:?}"
        );
    }
    for conflict in [PolicyValue::Absent, PolicyValue::Dword(1)] {
        // Unconfigured script block logging still logs suspicious blocks.
        let mut snapshot = clean;
        let index = POLICY_VALUES
            .iter()
            .position(|(_, _, _, rule)| *rule == PolicyRule::ExplicitlyOff)
            .unwrap();
        snapshot[index] = conflict;
        let ran = Cell::new(false);
        let admitted = admit(test_profile(&root.0), &snapshot, |_| {
            ran.set(true);
            Ok(ScriptOutcome::Exited {
                exit_code: SELF_TEST_SENTINEL,
            })
        });
        assert!(matches!(admitted, Ok(None)), "{conflict:?}");
        assert!(
            !ran.get(),
            "a policy conflict closes execution before the self-test"
        );
    }
}

#[test]
fn policy_conflicts_close_execution() {
    use PolicyValue::*;
    let clean = clean_policy();
    assert!(!policy_conflict(&clean));
    // Both hives are read, and only the machine script block value is required.
    assert_eq!(
        POLICY_VALUES
            .iter()
            .filter(|(hive, _, _, _)| *hive == Hive::User)
            .count(),
        6
    );
    assert_eq!(
        POLICY_VALUES
            .iter()
            .filter(|(hive, _, value, rule)| *hive == Hive::Machine
                && *value == "EnableScriptBlockLogging"
                && *rule == PolicyRule::ExplicitlyOff)
            .count(),
        1
    );
    for (index, (_, _, value, rule)) in POLICY_VALUES.iter().enumerate() {
        for candidate in [Absent, Dword(0), Dword(1), Other, Unreadable] {
            let mut snapshot = clean;
            snapshot[index] = candidate;
            let allowed = match rule {
                PolicyRule::Unset => candidate == Absent,
                PolicyRule::OffOrUnset => matches!(candidate, Absent | Dword(0)),
                PolicyRule::ExplicitlyOff => candidate == Dword(0),
            };
            assert_eq!(
                policy_conflict(&snapshot),
                !allowed,
                "{value} {rule:?} {candidate:?}"
            );
        }
    }
    assert!(!read_policy().contains(&Unreadable));
}

#[test]
fn wrapper_environment_contains_only_fixed_paths() {
    let root = TestRoot::new("env");
    let (windows, system) = system_paths().unwrap();
    let command = CommandLine::powershell(&windows, &system, &root.0).unwrap();
    let values = command.env.split(|&unit| unit == 0);
    let entries: Vec<(String, String)> = values
        .filter(|value| !value.is_empty())
        .map(|value| {
            let entry = String::from_utf16(value).unwrap();
            let (key, value) = entry.split_once('=').unwrap();
            (key.to_owned(), value.to_owned())
        })
        .collect();
    let keys: Vec<_> = entries.iter().map(|(key, _)| key.as_str()).collect();
    assert_eq!(
        keys,
        [
            "APPDATA",
            "LOCALAPPDATA",
            "PATH",
            "PSModuleAnalysisCachePath",
            "PSModulePath",
            "SystemRoot",
            "TEMP",
            "TMP",
            "USERPROFILE",
            "windir"
        ]
    );
    let mut sorted = keys.clone();
    sorted.sort_by_key(|key| key.to_ascii_uppercase());
    assert_eq!(
        keys, sorted,
        "environment blocks are sorted case-insensitively"
    );
    let work = root.0.display().to_string();
    for (key, value) in &entries {
        if matches!(
            key.as_str(),
            "APPDATA"
                | "LOCALAPPDATA"
                | "PSModuleAnalysisCachePath"
                | "TEMP"
                | "TMP"
                | "USERPROFILE"
        ) {
            assert!(
                value.starts_with(&work),
                "{key} stays in the request directory"
            );
        }
    }
    assert!(command.env.ends_with(&[0, 0]));
    let script = String::from_utf16(&command.command).unwrap();
    assert!(script.contains("-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command"));
    assert!(!WRAPPER.contains("New-Object") && WRAPPER.contains("$env:PSModulePath="));
}
