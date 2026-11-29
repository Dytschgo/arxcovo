use anyhow::{Context, Result, bail, ensure};
use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version,
    password_hash::SaltString,
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, IsTerminal, Read, Write},
    path::Path,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const MEMORY_KIB: u32 = 64 * 1024;
const ITERATIONS: u32 = 3;
const PASSWORD_FILE: &str = "dashboard-owner.phc";
const LOCK_FILE: &str = "dashboard-owner.lock";
const MAX_PASSWORD_CHARS: usize = 1024;
// A UTF-8 scalar takes up to four bytes. Allow CRLF and one overflow byte.
const PASSWORD_READ_LIMIT: usize = 4 * MAX_PASSWORD_CHARS + 3;
const PROMPT_ATTEMPTS: usize = 3;
const CHOOSE_PROMPT: &str =
    "Choose the dashboard password for user 'owner' (1–1024 UTF-8 characters, input hidden): ";
const REPEAT_PROMPT: &str = "Repeat password (input hidden): ";
const PROMPT_IO_ERROR: &str = "Could not display the dashboard password prompt.";
const SUCCESS: &str = "Dashboard password saved for 'owner'. Sign in at the configured dashboard URL (http://localhost:<port> for local HTTP).";

fn parameters() -> Params {
    Params::new(MEMORY_KIB, ITERATIONS, 1, Some(32)).expect("fixed Argon2id parameters")
}

fn hash(password: &str, params: Params) -> Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| anyhow::anyhow!("randomness unavailable"))?;
    let salt = SaltString::encode_b64(&bytes).map_err(|_| anyhow::anyhow!("invalid salt"))?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password(password.as_bytes(), &salt)
        .map(|value| value.to_string())
        .map_err(|_| anyhow::anyhow!("password hashing unavailable"))
}

pub(super) struct Verifier(String);

impl Verifier {
    pub(super) fn load(dir: &Path) -> Result<(Self, File)> {
        let lock = lock(dir)?;
        let text = String::from_utf8(crate::local::private_file(&dir.join(PASSWORD_FILE))?)?;
        ensure!(text.len() <= 256, "invalid password hash");
        let phc = PasswordHash::new(&text).map_err(|_| anyhow::anyhow!("invalid password hash"))?;
        ensure!(
            phc.algorithm == argon2::ARGON2ID_IDENT
                && phc.version == Some(19)
                && Params::try_from(&phc).is_ok_and(|params| params == parameters())
                && phc.hash.is_some_and(|output| output.len() == 32)
                && phc.salt.is_some_and(|salt| salt.len() == 22),
            "invalid password hash"
        );
        Ok((Self(text), lock))
    }

    pub(super) fn accepts(&self, username: &str, password: &str) -> bool {
        // Do the same Argon2id verification for every admitted username.
        // password-hash compares the derived output in constant time.
        let matched = PasswordHash::new(&self.0).is_ok_and(|hash| {
            Argon2::default()
                .verify_password(password.as_bytes(), &hash)
                .is_ok()
        });
        let mut candidate = [0; 5];
        if username.len() == candidate.len() {
            candidate.copy_from_slice(username.as_bytes());
        }
        matched & bool::from(candidate.ct_eq(b"owner"))
    }

    #[cfg(test)]
    pub(super) fn cheap(password: &str) -> Self {
        Self(hash(password, Params::new(8, 1, 1, Some(32)).unwrap()).unwrap())
    }
}

fn check_private(path: &Path) -> Result<()> {
    crate::config::checked_path(path)?;
    crate::security::private(path)?;
    crate::local::owned(path)
}

/// Creates a new private file for reading and writing; it never opens an
/// existing one.
#[cfg(unix)]
fn create_new(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Creates a new file whose owner is the current token user from the
/// moment it exists. An elevated administrator token would otherwise default
/// new objects to the Administrators group, which the private-file owner
/// check refuses. The descriptor names only the owner, so the file still
/// inherits the private directory's DACL.
#[cfg(windows)]
fn create_new(path: &Path) -> std::io::Result<File> {
    use std::os::windows::{ffi::OsStrExt, io::FromRawHandle};
    use windows_sys::Win32::{
        Foundation::{INVALID_HANDLE_VALUE, LocalFree},
        Security::{Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, *},
        Storage::FileSystem::*,
    };
    let identity = crate::local::current_identity().map_err(std::io::Error::other)?;
    let sddl: Vec<u16> = format!("O:{identity}")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: both strings are NUL-terminated and outlive the calls; the
    // descriptor is allocated by the conversion, used only while live and
    // freed once; a valid returned handle is owned by the new File.
    unsafe {
        let mut descriptor = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let handle = CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        );
        let error = std::io::Error::last_os_error();
        LocalFree(descriptor);
        if handle == INVALID_HANDLE_VALUE {
            return Err(error);
        }
        Ok(File::from_raw_handle(handle))
    }
}

fn lock(dir: &Path) -> Result<File> {
    check_private(dir)?;
    ensure!(dir.is_dir(), "private state directory required");
    let path = dir.join(LOCK_FILE);
    let file = match create_new(&path) {
        Ok(file) => {
            // Never leave a freshly created lock that later runs refuse.
            if let Err(error) = check_private(&path) {
                drop(file);
                let _ = fs::remove_file(&path);
                return Err(error);
            }
            file
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            check_private(&path)?;
            ensure!(path.is_file(), "invalid password lock");
            OpenOptions::new().read(true).write(true).open(&path)?
        }
        Err(error) => return Err(error.into()),
    };
    check_private(&path)?;
    file.try_lock()?;
    Ok(file)
}

pub fn set_password(dir: &Path) -> Result<()> {
    let _lock = lock(dir).context(
        "Could not lock the dashboard password file. Check the private state directory and stop the dashboard daemon before retrying.",
    )?;
    let stdin = io::stdin();
    let terminal = stdin.is_terminal();
    let mut input = stdin.lock();
    let password = if terminal {
        // Restoring the mode discards unread input first on every path
        // (TCSAFLUSH on Unix, a console flush on Windows), so keys left
        // queued from the hidden prompt are never echoed afterwards.
        let mut guard = no_echo().context("Could not hide input on the console.")?;
        #[cfg(windows)]
        let password = confirm_password(
            &mut windows_console::Input::new(),
            &mut io::stderr().lock(),
            InputMode::WindowsConsole,
        );
        #[cfg(unix)]
        let password = confirm_password(&mut input, &mut io::stderr().lock(), InputMode::Terminal);
        guard
            .restore()
            .context("Could not restore the console input mode; input echo stays off.")?;
        #[cfg(windows)]
        if password.as_ref().is_err_and(windows_console::cancelled) {
            // A pending read can be aborted on Ctrl+C without CTRL_C_EVENT
            // being delivered. Exit as the default handler would, after
            // queued input is discarded and the input mode restored, and
            // before any password is saved.
            std::process::exit(windows_sys::Win32::Foundation::STATUS_CONTROL_C_EXIT);
        }
        password?
    } else {
        read_password(&mut input, &InputMode::Piped)?
    };
    write_password(dir, &password).context("Could not save the dashboard password.")?;
    let _ = writeln!(io::stdout().lock(), "{SUCCESS}");
    Ok(())
}

/// Both console variants stay available to the platform-independent unit
/// tests; a non-test build constructs only its own platform's variant.
enum InputMode {
    Piped,
    #[cfg_attr(
        all(windows, not(test)),
        allow(dead_code, reason = "Unix console input")
    )]
    Terminal,
    #[cfg_attr(
        all(not(windows), not(test)),
        allow(dead_code, reason = "Windows console input")
    )]
    WindowsConsole,
}

fn confirm_password(
    input: &mut impl BufRead,
    output: &mut impl Write,
    mode: InputMode,
) -> Result<Zeroizing<String>> {
    for attempt in 1..=PROMPT_ATTEMPTS {
        let mut ask = |prompt| {
            write!(output, "{prompt}").context(PROMPT_IO_ERROR)?;
            output.flush().context(PROMPT_IO_ERROR)?;
            let password = read_password(input, &mode);
            writeln!(output).context(PROMPT_IO_ERROR)?;
            password
        };
        let password = ask(CHOOSE_PROMPT)?;
        let confirmation = ask(REPEAT_PROMPT)?;
        if password.as_bytes() == confirmation.as_bytes() {
            return Ok(password);
        }
        if attempt < PROMPT_ATTEMPTS {
            writeln!(output, "Passwords do not match. Try again.").context(PROMPT_IO_ERROR)?;
        }
    }
    bail!("Passwords did not match after {PROMPT_ATTEMPTS} attempts.")
}

fn read_password(input: &mut impl BufRead, mode: &InputMode) -> Result<Zeroizing<String>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(PASSWORD_READ_LIMIT));
    let mut input = input.take(PASSWORD_READ_LIMIT as u64);
    match mode {
        InputMode::WindowsConsole => read_windows_line(&mut input, &mut bytes),
        _ => input.read_until(b'\n', &mut bytes).map(|_| ()),
    }
    .context("Could not read the password from standard input.")?;
    if bytes.is_empty() {
        match mode {
            InputMode::Piped => bail!(
                "No password received. Use a console or supply one UTF-8 line on standard input."
            ),
            _ => bail!("Password entry ended before a line was received."),
        }
    }
    let raw = strip_terminator(&bytes);
    ensure!(
        raw.len() <= 4 * MAX_PASSWORD_CHARS,
        "Password is too long. Use at most {MAX_PASSWORD_CHARS} UTF-8 characters."
    );
    let password = std::str::from_utf8(raw).context("Password must be valid UTF-8.")?;
    ensure!(
        !password.is_empty(),
        "Password is too short. Enter at least one character."
    );
    ensure!(
        password.chars().count() <= MAX_PASSWORD_CHARS,
        "Password is too long. Use at most {MAX_PASSWORD_CHARS} UTF-8 characters."
    );
    Ok(Zeroizing::new(password.into()))
}

fn strip_terminator(bytes: &[u8]) -> &[u8] {
    bytes
        .strip_suffix(b"\r\n")
        .or_else(|| bytes.strip_suffix(b"\n"))
        .or_else(|| bytes.strip_suffix(b"\r"))
        .unwrap_or(bytes)
}

fn windows_line_end(bytes: &[u8]) -> Option<usize> {
    let index = bytes
        .iter()
        .position(|byte| matches!(byte, b'\r' | b'\n'))?;
    Some(
        index
            + if bytes[index..].starts_with(b"\r\n") {
                2
            } else {
                1
            },
    )
}

fn read_windows_line(input: &mut impl BufRead, bytes: &mut Vec<u8>) -> io::Result<()> {
    // A bare CR ends the read immediately, without waiting for an LF. Only
    // the console source knows whether a CRLF straddles two of its reads, so
    // it drops that LF itself; any LF that reaches this point is input.
    loop {
        let chunk = input.fill_buf()?;
        if chunk.is_empty() {
            return Ok(());
        }
        if let Some(end) = windows_line_end(chunk) {
            bytes.extend_from_slice(&chunk[..end]);
            input.consume(end);
            return Ok(());
        }
        bytes.extend_from_slice(chunk);
        let len = chunk.len();
        input.consume(len);
    }
}

pub(super) fn write_password(dir: &Path, password: &str) -> Result<()> {
    let value = hash(password, parameters())?;
    let path = dir.join(PASSWORD_FILE);
    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            check_private(&path)?;
            ensure!(metadata.is_file(), "invalid password file");
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let temp = dir.join(format!("dashboard-password-{}.tmp", super::random_token()?));
    let mut file = create_new(&temp)?;
    let write = (|| {
        check_private(&temp)?;
        file.write_all(value.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, &path)?;
        #[cfg(unix)]
        File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if write.is_err() {
        let _ = fs::remove_file(temp);
    }
    write
}

/// The terminal mode to restore, until one restore has succeeded.
#[cfg(unix)]
struct Echo(Option<libc::termios>);

#[cfg(unix)]
fn no_echo() -> std::io::Result<Echo> {
    let mut mode = std::mem::MaybeUninit::uninit();
    // SAFETY: stdin is checked as a terminal and mode has writable storage.
    if unsafe { libc::tcgetattr(libc::STDIN_FILENO, mode.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let original = unsafe { mode.assume_init() };
    let mut hidden = original;
    hidden.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ISIG);
    // SAFETY: the termios structure is initialized and stdin is borrowed.
    if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, &hidden) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(Echo(Some(original)))
}

#[cfg(unix)]
impl Echo {
    fn restore(&mut self) -> std::io::Result<()> {
        self.restore_with(|mode| {
            // SAFETY: the saved termios is initialized and stdin is borrowed.
            if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, mode) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        })
    }

    /// Applies the saved mode at most once. A failure keeps it so `Drop`
    /// retries; a success clears it so `Drop` after an explicit restore
    /// leaves the terminal alone.
    fn restore_with(
        &mut self,
        apply: impl FnOnce(&libc::termios) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        if let Some(mode) = &self.0 {
            apply(mode)?;
            self.0 = None;
        }
        Ok(())
    }
}

#[cfg(windows)]
use windows_console::{Echo, no_echo};

#[cfg(windows)]
mod windows_console {
    use std::{
        fs::{File, OpenOptions},
        io::{self, BufRead, Read},
        os::windows::io::AsRawHandle,
        sync::Mutex,
    };
    use windows_sys::Win32::{
        Foundation::{ERROR_OPERATION_ABORTED, GetLastError, HANDLE, SetLastError, WIN32_ERROR},
        System::Console::*,
    };
    use zeroize::{Zeroize, Zeroizing};

    /// The borrowed stdin handle whose echo is hidden, until one restore
    /// has succeeded.
    pub(super) struct Echo(Option<HANDLE>);

    /// What a restore needs while echo is hidden.
    struct Saved {
        /// The input mode to put back.
        mode: u32,
        /// A read-write `CONIN$` handle for discarding input, opened only
        /// when stdin itself cannot flush: `FlushConsoleInputBuffer` needs
        /// write access, while reads and `GetConsoleMode` need only read
        /// access. A console has one input buffer, so either handle
        /// discards the same queued keys.
        flusher: Option<File>,
    }

    impl Saved {
        fn flush_handle(&self, stdin: HANDLE) -> HANDLE {
            self.flusher
                .as_ref()
                .map_or(stdin, AsRawHandle::as_raw_handle)
        }
    }

    static SAVED: Mutex<Option<Saved>> = Mutex::new(None);

    const CTRL_Z: u16 = 0x1A;
    const CR: u16 = b'\r' as u16;
    const LF: u16 = b'\n' as u16;
    const READ_UNITS: usize = 512;

    /// Marks a console read that Ctrl+C or Ctrl+Break aborted.
    #[derive(Debug)]
    struct Cancelled;

    impl std::fmt::Display for Cancelled {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("console input cancelled")
        }
    }

    impl std::error::Error for Cancelled {}

    pub(super) fn cancelled(error: &anyhow::Error) -> bool {
        error.chain().any(|cause| {
            cause
                .downcast_ref::<io::Error>()
                .and_then(io::Error::get_ref)
                .is_some_and(|inner| inner.is::<Cancelled>())
        })
    }

    /// Reads hidden console input with `ReadConsoleW` and yields UTF-8.
    ///
    /// Rust's stdin silently repeats a `ReadConsoleW` that Ctrl+C aborted
    /// and relies on the Ctrl handler to end the process. If the read is
    /// aborted but `CTRL_C_EVENT` never arrives, that loop blocks forever.
    /// This reader reports the abort as cancellation instead. (A process
    /// that inherited Ctrl+C as ignored sees neither; `no_echo` restores
    /// normal Ctrl+C processing for that.) Decoded bytes are zeroized on drop.
    pub(super) struct Input<S = Console> {
        source: S,
        units: Zeroizing<Vec<u16>>,
        bytes: Zeroizing<Vec<u8>>,
        start: usize,
        surrogate: Option<u16>,
        split_crlf: bool,
        ended: bool,
    }

    /// The outcome of one raw console read: whether the call succeeded, how
    /// many UTF-16 units it stored, and the thread's last error right after.
    pub(super) struct RawRead {
        succeeded: bool,
        units: u32,
        last_error: WIN32_ERROR,
    }

    /// One `ReadConsoleW`-shaped read into `buffer`. Tests script outcomes.
    pub(super) trait ConsoleSource {
        fn read(&mut self, buffer: &mut [u16]) -> RawRead;
    }

    /// The process's console input handle.
    pub(super) struct Console(HANDLE);

    impl ConsoleSource for Console {
        fn read(&mut self, buffer: &mut [u16]) -> RawRead {
            // Wake on Ctrl+Z as well as Enter, like Rust's stdin.
            // ReadConsoleW writes dwControlKeyState back into this structure,
            // so it must be passed as writable storage.
            let mut control = CONSOLE_READCONSOLE_CONTROL {
                nLength: size_of::<CONSOLE_READCONSOLE_CONTROL>() as u32,
                nInitialChars: 0,
                dwCtrlWakeupMask: 1 << CTRL_Z,
                dwControlKeyState: 0,
            };
            let mut units = 0;
            // SAFETY: buffer is writable for its full length (at most
            // READ_UNITS units); units and control are live, exclusively
            // borrowed locals for the whole call, and control is mutable
            // because ReadConsoleW stores dwControlKeyState into it.
            let succeeded = unsafe {
                SetLastError(0);
                ReadConsoleW(
                    self.0,
                    buffer.as_mut_ptr().cast(),
                    buffer.len() as u32,
                    &mut units,
                    &raw mut control,
                )
            } != 0;
            // SAFETY: reads the calling thread's last error only.
            let last_error = unsafe { GetLastError() };
            RawRead {
                succeeded,
                units: units.min(buffer.len() as u32),
                last_error,
            }
        }
    }

    /// Returns the number of units a read stored. A successful read that
    /// stored nothing with `ERROR_OPERATION_ABORTED` was aborted by Ctrl+C
    /// or Ctrl+Break: that is cancellation, never a read to repeat.
    fn classify(raw: RawRead) -> io::Result<usize> {
        if !raw.succeeded {
            return Err(io::Error::from_raw_os_error(raw.last_error as i32));
        }
        if raw.units == 0 && raw.last_error == ERROR_OPERATION_ABORTED {
            return Err(io::Error::other(Cancelled));
        }
        Ok(raw.units as usize)
    }

    impl Input {
        pub(super) fn new() -> Self {
            // Borrows the process's stdin; the caller has checked that it is
            // a console.
            Self::with(Console(io::stdin().as_raw_handle()))
        }
    }

    impl<S: ConsoleSource> Input<S> {
        fn with(source: S) -> Self {
            Self {
                source,
                units: Zeroizing::new(vec![0; READ_UNITS]),
                bytes: Zeroizing::new(Vec::with_capacity(4 * READ_UNITS)),
                start: 0,
                surrogate: None,
                split_crlf: false,
                ended: false,
            }
        }

        fn refill(&mut self) -> io::Result<()> {
            self.bytes.clear();
            self.start = 0;
            let carried = usize::from(self.surrogate.is_some());
            if let Some(high) = self.surrogate.take() {
                self.units[0] = high;
            }
            let requested = self.units.len() - carried;
            let read = classify(self.source.read(&mut self.units[carried..]))?;
            let mut units = &self.units[..carried + read];
            // A console read returns at most one line. Only a read that
            // filled its buffer can end in the CR of a CRLF whose LF is still
            // queued; that LF opens the next read and is dropped there. After
            // any shorter read, a leading LF is input of its own, such as
            // Ctrl+J at an empty prompt, and reaches the line reader.
            if std::mem::take(&mut self.split_crlf) && units.first() == Some(&LF) {
                units = &units[1..];
            }
            let (end, ended) = input_end(units, read == 0);
            self.ended = ended;
            self.split_crlf = !ended && read == requested && units.last() == Some(&CR);
            self.surrogate = decode(&units[..end], ended, &mut self.bytes)?;
            Ok(())
        }
    }

    /// Returns how many of the units read are input, and whether input ended:
    /// on an empty read, or on Ctrl+Z, as it does for Rust's stdin.
    fn input_end(units: &[u16], empty: bool) -> (usize, bool) {
        match units.last() {
            Some(&CTRL_Z) => (units.len() - 1, true),
            _ => (units.len(), empty),
        }
    }

    /// Appends the UTF-8 encoding of `units` to `bytes`. Unless the input
    /// `ended`, a trailing high surrogate is returned instead, to be paired
    /// with the next read. Unpaired surrogates are invalid input.
    fn decode(units: &[u16], ended: bool, bytes: &mut Vec<u8>) -> io::Result<Option<u16>> {
        let (units, carry) = match units.split_last() {
            Some((&last, rest)) if !ended && (0xD800..0xDC00).contains(&last) => (rest, Some(last)),
            _ => (units, None),
        };
        for decoded in char::decode_utf16(units.iter().copied()) {
            let character = decoded
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid console input"))?;
            let mut encoded = [0; 4];
            bytes.extend_from_slice(character.encode_utf8(&mut encoded).as_bytes());
            encoded.zeroize();
        }
        Ok(carry)
    }

    impl<S: ConsoleSource> Read for Input<S> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let available = self.fill_buf()?;
            let count = available.len().min(out.len());
            out[..count].copy_from_slice(&available[..count]);
            self.consume(count);
            Ok(count)
        }
    }

    impl<S: ConsoleSource> BufRead for Input<S> {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            while self.start == self.bytes.len() && !self.ended {
                self.refill()?;
            }
            Ok(&self.bytes[self.start..])
        }

        fn consume(&mut self, amount: usize) {
            self.start = (self.start + amount).min(self.bytes.len());
        }
    }

    fn prompt_modes(original: u32) -> (u32, u32) {
        // Keep processed input for Ctrl+C and keep the console's line editing.
        (original & !ENABLE_ECHO_INPUT, original)
    }

    /// The two console calls a restore makes. Tests record them.
    trait ConsoleOps {
        /// `FlushConsoleInputBuffer`: true once queued input is discarded.
        fn flush(&self, handle: HANDLE) -> bool;
        /// `SetConsoleMode`: true once `mode` is applied.
        fn set_mode(&self, handle: HANDLE, mode: u32) -> bool;
    }

    struct Win32;

    impl ConsoleOps for Win32 {
        fn flush(&self, handle: HANDLE) -> bool {
            // SAFETY: handle is the borrowed stdin console handle or a
            // CONIN$ handle that the caller keeps open for the call.
            unsafe { FlushConsoleInputBuffer(handle) != 0 }
        }

        fn set_mode(&self, handle: HANDLE, mode: u32) -> bool {
            // SAFETY: handle is the process's borrowed stdin console handle.
            unsafe { SetConsoleMode(handle, mode) != 0 }
        }
    }

    /// The one way echo comes back: discard queued input, then restore the
    /// mode. If the discard fails, the mode stays hidden. Keys still queued
    /// would otherwise be echoed by the next console read, or be left for
    /// the parent shell to read and echo. Every restore path calls this,
    /// so the order in which the main thread and the Ctrl handler run
    /// cannot skip the discard.
    fn discard_then_restore(ops: &impl ConsoleOps, stdin: HANDLE, saved: &Saved) -> io::Result<()> {
        if !ops.flush(saved.flush_handle(stdin)) {
            return Err(io::Error::other(
                "queued console input could not be discarded",
            ));
        }
        if !ops.set_mode(stdin, saved.mode) {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Picks the handle that discards input before echo is hidden, so a
    /// prompt never starts when its input could not be discarded. Stdin
    /// is used when it can flush; otherwise `open` supplies a read-write
    /// console input handle. Flushing here also drops keys typed before
    /// the prompt, as TCSAFLUSH does on Unix.
    fn flusher<F: AsRawHandle>(
        ops: &impl ConsoleOps,
        stdin: HANDLE,
        open: impl FnOnce() -> io::Result<F>,
    ) -> io::Result<Option<F>> {
        if ops.flush(stdin) {
            return Ok(None);
        }
        let console = open()?;
        if ops.flush(console.as_raw_handle()) {
            Ok(Some(console))
        } else {
            Err(io::Error::other("console input cannot be discarded"))
        }
    }

    /// The Ctrl handler's restore. It leaves `SAVED` in place: the main
    /// thread may still restore, which repeats the discard harmlessly.
    fn restore_on_event(state: &Mutex<Option<Saved>>, ops: &impl ConsoleOps, stdin: HANDLE) {
        if let Ok(saved) = state.lock()
            && let Some(saved) = saved.as_ref()
        {
            // On failure echo stays off for the rest of this short-lived
            // process rather than echo queued password input.
            let _ = discard_then_restore(ops, stdin, saved);
        }
    }

    unsafe extern "system" fn restore_on_interrupt(event: u32) -> i32 {
        // Windows terminates the process on a separate thread for Ctrl+C/Break,
        // so Drop cannot restore the input mode in that case. The console
        // serializes the flush with the main thread's read, so that read
        // either took the queued keys while echo was still off or finds
        // none left.
        if matches!(event, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
            restore_on_event(&SAVED, &Win32, io::stdin().as_raw_handle());
        }
        // Continue dispatch so the default cancellation behavior still runs.
        0
    }

    // Lock order: the Ctrl handler list is never changed while SAVED is
    // held. Windows runs a Ctrl handler with the handler list locked, so
    // SetConsoleCtrlHandler waits for a running handler, and
    // restore_on_interrupt itself waits for SAVED. A Ctrl+C that both
    // aborts the read and raises CTRL_C_EVENT would otherwise deadlock the
    // main thread's restore against the handler.

    /// Registers (`add`) or removes `restore_on_interrupt`.
    ///
    /// A process started with Ctrl+C ignored (`CREATE_NEW_PROCESS_GROUP`, or a
    /// launcher that called `SetConsoleCtrlHandler(NULL, TRUE)`, which children
    /// inherit) gets neither `CTRL_C_EVENT` nor an aborted read, so the hidden
    /// prompt would never end. Ctrl+C cancels this prompt, so registering
    /// first restores normal Ctrl+C processing. It stays on afterwards: the
    /// saved password is written to a temporary file and renamed into place.
    fn change_handler(add: bool) -> io::Result<()> {
        // SAFETY: changes this process's handler list to or from a static
        // handler; callers hold no SAVED guard (see the lock order).
        let changed = unsafe {
            (!add || SetConsoleCtrlHandler(None, 0) != 0)
                && SetConsoleCtrlHandler(Some(restore_on_interrupt), i32::from(add)) != 0
        };
        if changed {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub(super) fn no_echo() -> io::Result<Echo> {
        change_handler(true)?;
        let hidden = hide_echo();
        if hidden.is_err() {
            let _ = change_handler(false);
        }
        hidden
    }

    /// Clears echo and saves what a restore needs. Echo is hidden only once
    /// a handle that can discard input is known. Until the state is saved,
    /// the registered handler leaves the console alone.
    fn hide_echo() -> io::Result<Echo> {
        let mut saved = SAVED
            .lock()
            .map_err(|_| io::Error::other("console mode lock poisoned"))?;
        if saved.is_some() {
            return Err(io::Error::other("console input is already hidden"));
        }
        let handle = io::stdin().as_raw_handle();
        let mut original = 0;
        // SAFETY: stdin is borrowed and original is writable storage.
        if unsafe { GetConsoleMode(handle, &mut original) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let flusher = flusher(&Win32, handle, || {
            OpenOptions::new().read(true).write(true).open("CONIN$")
        })?;
        let (hidden, restore) = prompt_modes(original);
        if !Win32.set_mode(handle, hidden) {
            return Err(io::Error::last_os_error());
        }
        *saved = Some(Saved {
            mode: restore,
            flusher,
        });
        Ok(Echo(Some(handle)))
    }

    impl Echo {
        pub(super) fn restore(&mut self) -> io::Result<()> {
            self.restore_with(&SAVED, &Win32, || {
                let _ = change_handler(false);
            })
        }

        /// Discards queued input and restores the saved mode once, then
        /// calls `remove` after releasing `state` (see the lock order
        /// above). A failure keeps the state so `Drop` retries.
        fn restore_with(
            &mut self,
            state: &Mutex<Option<Saved>>,
            ops: &impl ConsoleOps,
            remove: impl FnOnce(),
        ) -> io::Result<()> {
            let Some(handle) = self.0 else {
                return Ok(());
            };
            {
                let mut saved = state
                    .lock()
                    .map_err(|_| io::Error::other("console mode lock poisoned"))?;
                let current = saved
                    .as_ref()
                    .ok_or_else(|| io::Error::other("missing console mode"))?;
                discard_then_restore(ops, handle, current)?;
                // Also closes a CONIN$ flusher.
                *saved = None;
            }
            self.0 = None;
            remove();
            Ok(())
        }
    }

    #[test]
    fn console_input_pairs_split_surrogates_and_ends_on_ctrl_z() {
        let units: Vec<u16> = "a\u{1F600}b\r\n".encode_utf16().collect();
        let mut bytes = Vec::new();
        // A read that ends between the surrogates carries the high one.
        let carry = decode(&units[..2], false, &mut bytes).unwrap();
        assert_eq!((bytes.as_slice(), carry), (b"a".as_slice(), Some(units[1])));
        let next = [&[units[1]], &units[2..]].concat();
        assert_eq!(decode(&next, false, &mut bytes).unwrap(), None);
        assert_eq!(bytes, "a\u{1F600}b\r\n".as_bytes());
        // Unpaired surrogates are refused, including a trailing one at the end.
        for (units, ended) in [
            (&[0xDC00][..], false),
            (&[0xD800][..], true),
            (&[0xD800, 0x61][..], false),
        ] {
            let error = decode(units, ended, &mut Vec::new()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
        assert_eq!(input_end(&[0x61, CTRL_Z], false), (1, true));
        assert_eq!(input_end(&[CTRL_Z], false), (0, true));
        assert_eq!(input_end(&[0x61, 0x0D, 0x0A], false), (3, false));
        assert_eq!(input_end(&[], true), (0, true));
    }

    /// Replays scripted reads; running out means a read was repeated.
    #[cfg(test)]
    struct Scripted {
        reads: std::vec::IntoIter<(bool, &'static str, WIN32_ERROR)>,
        calls: usize,
    }

    #[cfg(test)]
    impl ConsoleSource for Scripted {
        fn read(&mut self, buffer: &mut [u16]) -> RawRead {
            self.calls += 1;
            let Some((succeeded, text, last_error)) = self.reads.next() else {
                panic!("console read repeated after its scripted outcomes");
            };
            let mut units = 0;
            for (slot, unit) in buffer.iter_mut().zip(text.encode_utf16()) {
                *slot = unit;
                units += 1;
            }
            RawRead {
                succeeded,
                units,
                last_error,
            }
        }
    }

    #[cfg(test)]
    fn read_scripted(
        reads: Vec<(bool, &'static str, WIN32_ERROR)>,
    ) -> (anyhow::Result<zeroize::Zeroizing<String>>, usize) {
        let mut input = Input::with(Scripted {
            reads: reads.into_iter(),
            calls: 0,
        });
        let password = super::read_password(&mut input, &super::InputMode::WindowsConsole);
        (password, input.source.calls)
    }

    #[test]
    fn only_a_full_read_ending_in_cr_drops_the_next_reads_leading_lf() {
        let mode = super::InputMode::WindowsConsole;
        let scripted = |reads: Vec<&'static str>| {
            Input::with(Scripted {
                reads: reads
                    .into_iter()
                    .map(|text| (true, text, 0))
                    .collect::<Vec<_>>()
                    .into_iter(),
                calls: 0,
            })
        };
        // The line filled the read buffer, so its CRLF straddles two reads.
        let typed = "x".repeat(READ_UNITS - 1);
        let full: &'static str = format!("{typed}\r").leak();
        let mut input = scripted(vec![full, "\nnext\r\n"]);
        let first = super::read_password(&mut input, &mode).unwrap();
        assert_eq!(first.as_str(), typed);
        assert_eq!(
            super::read_password(&mut input, &mode).unwrap().as_str(),
            "next"
        );
        assert_eq!(input.source.calls, 2);
        // A shorter read ending in a bare CR finished its line, so an
        // immediate bare LF is the next (empty) line and is never discarded.
        let mut input = scripted(vec!["abc\r", "\n"]);
        assert_eq!(
            super::read_password(&mut input, &mode).unwrap().as_str(),
            "abc"
        );
        let error = super::read_password(&mut input, &mode).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Password is too short. Enter at least one character."
        );
        assert_eq!(input.source.calls, 2);
    }

    #[test]
    fn an_aborted_console_read_is_cancellation_and_is_not_repeated() {
        // ReadConsoleW succeeded, stored nothing, and left error 995.
        let (password, calls) = read_scripted(vec![(true, "", ERROR_OPERATION_ABORTED)]);
        assert!(cancelled(&password.unwrap_err()));
        assert_eq!(calls, 1);
        // Partial input before the abort is dropped the same way.
        let (password, calls) = read_scripted(vec![
            (true, "typed", 0),
            (true, "", ERROR_OPERATION_ABORTED),
        ]);
        assert!(cancelled(&password.unwrap_err()));
        assert_eq!(calls, 2);
        // A line, an empty read with no abort, and a failed call are not
        // cancellation.
        let (password, calls) = read_scripted(vec![(true, "secret\r\n", 0)]);
        assert_eq!(password.unwrap().as_str(), "secret");
        assert_eq!(calls, 1);
        let (password, _) = read_scripted(vec![(true, "", 0)]);
        let error = password.unwrap_err();
        assert!(!cancelled(&error));
        assert_eq!(
            error.to_string(),
            "Password entry ended before a line was received."
        );
        let invalid_handle = windows_sys::Win32::Foundation::ERROR_INVALID_HANDLE;
        let (password, calls) = read_scripted(vec![(false, "", invalid_handle)]);
        let error = password.unwrap_err();
        assert!(!cancelled(&error));
        assert!(error.chain().any(|cause| {
            cause
                .downcast_ref::<io::Error>()
                .is_some_and(|io| io.raw_os_error() == Some(invalid_handle as i32))
        }));
        assert_eq!(calls, 1);
    }

    #[test]
    fn console_cancellation_is_found_through_error_context() {
        let error = anyhow::Error::new(io::Error::other(Cancelled)).context("outer");
        assert!(cancelled(&error));
        let other = anyhow::Error::new(io::Error::other("closed")).context("outer");
        assert!(!cancelled(&other));
    }

    /// A console call a restore made, with handles as addresses.
    #[cfg(test)]
    #[derive(Debug, PartialEq)]
    enum Call {
        Flush(usize),
        SetMode(usize, u32),
    }

    /// Records console calls; `flushes` decides which handles can flush.
    #[cfg(test)]
    struct Recorder<F> {
        flushes: F,
        calls: std::cell::RefCell<Vec<Call>>,
    }

    #[cfg(test)]
    impl<F: Fn(usize) -> bool> Recorder<F> {
        fn new(flushes: F) -> Self {
            Self {
                flushes,
                calls: std::cell::RefCell::default(),
            }
        }

        fn take(&self) -> Vec<Call> {
            self.calls.take()
        }
    }

    #[cfg(test)]
    impl<F: Fn(usize) -> bool> ConsoleOps for Recorder<F> {
        fn flush(&self, handle: HANDLE) -> bool {
            self.calls.borrow_mut().push(Call::Flush(handle.addr()));
            (self.flushes)(handle.addr())
        }

        fn set_mode(&self, handle: HANDLE, mode: u32) -> bool {
            self.calls
                .borrow_mut()
                .push(Call::SetMode(handle.addr(), mode));
            true
        }
    }

    #[cfg(test)]
    const STDIN: usize = 0x10;

    #[cfg(test)]
    fn hidden_state(flusher: Option<File>) -> Mutex<Option<Saved>> {
        Mutex::new(Some(Saved {
            mode: ENABLE_ECHO_INPUT,
            flusher,
        }))
    }

    #[test]
    fn every_restore_discards_queued_input_before_echo_in_either_order() {
        use Call::*;
        let stdin = std::ptr::without_provenance_mut(STDIN);
        let ops = Recorder::new(|_| true);
        let restored = [Flush(STDIN), SetMode(STDIN, ENABLE_ECHO_INPUT)];
        // An aborted read returns first, so the main thread restores, and
        // the Ctrl handler runs afterwards. The handler then finds nothing
        // saved, so the main thread's restore must have discarded the
        // queued input itself.
        let state = hidden_state(None);
        let mut echo = Echo(Some(stdin));
        let mut removed = false;
        echo.restore_with(&state, &ops, || {
            // A running Ctrl handler waits for the state lock, and removing
            // a handler waits for the running one: holding the lock here
            // would deadlock against a concurrent Ctrl+C.
            assert!(
                state.try_lock().is_ok(),
                "handler removed while the saved state is held"
            );
            removed = true;
        })
        .unwrap();
        assert_eq!(ops.take(), restored);
        assert!(removed);
        assert!(state.lock().unwrap().is_none());
        restore_on_event(&state, &ops, stdin);
        assert!(ops.take().is_empty());
        // Restoring is applied once: neither Drop nor a repeat call acts.
        echo.restore_with(&state, &ops, || panic!("handler removed twice"))
            .unwrap();
        assert!(ops.take().is_empty());
        // The handler runs first; the main thread repeats the discard.
        let state = hidden_state(None);
        let mut echo = Echo(Some(stdin));
        restore_on_event(&state, &ops, stdin);
        assert_eq!(ops.take(), restored);
        echo.restore_with(&state, &ops, || {}).unwrap();
        assert_eq!(ops.take(), restored);
    }

    #[test]
    fn a_failed_discard_never_restores_echo() {
        use Call::*;
        let stdin = std::ptr::without_provenance_mut(STDIN);
        // A handle without write access can read but cannot flush.
        let ops = Recorder::new(|_| false);
        let state = hidden_state(None);
        restore_on_event(&state, &ops, stdin);
        assert_eq!(ops.take(), [Flush(STDIN)]);
        let mut echo = Echo(Some(stdin));
        let error = echo
            .restore_with(&state, &ops, || panic!("handler removed with echo hidden"))
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "queued console input could not be discarded"
        );
        assert_eq!(ops.take(), [Flush(STDIN)]);
        // The state is kept, so a later restore or Drop tries again.
        assert!(state.lock().unwrap().is_some());
        assert!(echo.0.is_some());
        echo.0 = None;
        // A separate read-write flusher discards for a read-only stdin.
        let console = File::open(std::env::current_exe().unwrap()).unwrap();
        let flusher = console.as_raw_handle().addr();
        let ops = Recorder::new(|handle| handle == flusher);
        let state = hidden_state(Some(console));
        let mut echo = Echo(Some(stdin));
        echo.restore_with(&state, &ops, || {}).unwrap();
        assert_eq!(
            ops.take(),
            [Flush(flusher), SetMode(STDIN, ENABLE_ECHO_INPUT)]
        );
    }

    #[test]
    fn echo_is_hidden_only_with_a_handle_that_can_discard_input() {
        use Call::*;
        let stdin = std::ptr::without_provenance_mut(STDIN);
        let open = || File::open(std::env::current_exe().unwrap());
        // Stdin can flush, so no other handle is opened.
        let ops = Recorder::new(|_| true);
        let chosen = flusher(&ops, stdin, || -> io::Result<File> {
            panic!("opened a console handle that is not needed")
        });
        assert!(chosen.unwrap().is_none());
        assert_eq!(ops.take(), [Flush(STDIN)]);
        // A read-only stdin falls back to a read-write console handle.
        let ops = Recorder::new(|handle| handle != STDIN);
        let console = flusher(&ops, stdin, open).unwrap().unwrap();
        let handle = console.as_raw_handle().addr();
        assert_eq!(ops.take(), [Flush(STDIN), Flush(handle)]);
        // With neither able to flush, or no console to open, the prompt
        // refuses to start, before echo is hidden.
        let ops = Recorder::new(|_| false);
        let error = flusher(&ops, stdin, open).unwrap_err();
        assert_eq!(error.to_string(), "console input cannot be discarded");
        assert_eq!(ops.calls.borrow().len(), 2);
        let ops = Recorder::new(|_| false);
        let error = flusher(&ops, stdin, || -> io::Result<File> {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(ops.take(), [Flush(STDIN)]);
    }

    #[test]
    fn windows_modes_preserve_input_flags_and_restore_the_original() {
        let flags = ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_MOUSE_INPUT;
        assert_eq!(
            prompt_modes(flags | ENABLE_ECHO_INPUT),
            (flags, flags | ENABLE_ECHO_INPUT)
        );
        assert_eq!(
            prompt_modes(ENABLE_MOUSE_INPUT),
            (ENABLE_MOUSE_INPUT, ENABLE_MOUSE_INPUT)
        );
    }
}

impl Drop for Echo {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_terminator_is_stripped_and_interior_cr_is_preserved() {
        for (line, password) in [
            (b"abc\r".as_slice(), b"abc".as_slice()),
            (b"abc\n", b"abc"),
            (b"abc\r\n", b"abc"),
            (b"\r\n", b""),
            (b"abc\r\r\n", b"abc\r"),
            (b"a\rbc\n", b"a\rbc"),
            (b"abc", b"abc"),
        ] {
            assert_eq!(strip_terminator(line), password);
        }
    }

    #[test]
    fn windows_console_finds_the_first_terminator() {
        assert_eq!(windows_line_end(b"abc\r"), Some(4));
        assert_eq!(windows_line_end(b"abc\n"), Some(4));
        assert_eq!(windows_line_end(b"abc\r\nnext"), Some(5));
        assert_eq!(windows_line_end(b"\r\n"), Some(2));
        assert_eq!(windows_line_end(b"abc\rnext\n"), Some(4));
        assert_eq!(windows_line_end(b"abc"), None);
    }

    #[test]
    fn confirmation_retries_a_mismatch_and_accepts_a_match() {
        let mut input = b"one\r\ntwo\rthree\rthree\r".as_slice();
        let mut output = Vec::new();
        let password =
            confirm_password(&mut input, &mut output, InputMode::WindowsConsole).unwrap();
        assert_eq!(password.as_str(), "three");
        assert_eq!(
            String::from_utf8(output).unwrap(),
            format!(
                "{CHOOSE_PROMPT}\n{REPEAT_PROMPT}\nPasswords do not match. Try again.\n{CHOOSE_PROMPT}\n{REPEAT_PROMPT}\n"
            )
        );
    }

    #[test]
    fn windows_console_reads_a_bare_lf_after_a_bare_cr_line_as_the_next_line() {
        // CR and LF arrive in different reads. The line reader keeps them
        // apart; only the console source rejoins a CRLF it split itself.
        let mut input = io::BufReader::with_capacity(4, b"abc\r\n".as_slice());
        let mode = InputMode::WindowsConsole;
        assert_eq!(read_password(&mut input, &mode).unwrap().as_str(), "abc");
        assert_eq!(
            read_password(&mut input, &mode).unwrap_err().to_string(),
            "Password is too short. Enter at least one character."
        );
    }

    #[test]
    fn confirmation_fails_after_three_mismatches() {
        let mut input = b"one\ntwo\none\ntwo\none\ntwo\nunused\n".as_slice();
        let mut output = Vec::new();
        let error = confirm_password(&mut input, &mut output, InputMode::Terminal).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Passwords did not match after 3 attempts."
        );
        assert_eq!(input, b"unused\n");
    }

    #[test]
    fn password_validation_reports_safe_messages() {
        for (input, message) in [
            (
                b"\n".to_vec(),
                "Password is too short. Enter at least one character.",
            ),
            (
                vec![b'x'; 1025],
                "Password is too long. Use at most 1024 UTF-8 characters.",
            ),
            (vec![0xff], "Password must be valid UTF-8."),
            (
                vec![],
                "No password received. Use a console or supply one UTF-8 line on standard input.",
            ),
        ] {
            let error = read_password(&mut input.as_slice(), &InputMode::Piped).unwrap_err();
            assert_eq!(error.to_string(), message);
        }
        struct BrokenStdin;
        impl Read for BrokenStdin {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("must not expose the inner error"))
            }
        }
        let mut unreadable = io::BufReader::new(BrokenStdin);
        let error = read_password(&mut unreadable, &InputMode::Piped).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Could not read the password from standard input."
        );
    }

    #[test]
    fn piping_keeps_an_interior_cr_and_reads_only_the_first_line() {
        let mut input = b"a\rb\r\nunused\n".as_slice();
        assert_eq!(
            read_password(&mut input, &InputMode::Piped)
                .unwrap()
                .as_str(),
            "a\rb"
        );
        assert_eq!(input, b"unused\n");
    }

    #[cfg(unix)]
    #[test]
    fn unix_echo_restores_the_terminal_mode_once() {
        // SAFETY: termios is a plain C structure, so all-zero is a valid
        // value; restore_with never hands it to the terminal in this test.
        let mut echo = Echo(Some(unsafe { std::mem::zeroed() }));
        let mut calls = 0;
        let failed = echo.restore_with(|_| {
            calls += 1;
            Err(io::Error::other("tcsetattr failed"))
        });
        assert!(failed.is_err());
        assert!(echo.0.is_some(), "a failed restore is retried by Drop");
        echo.restore_with(|_| {
            calls += 1;
            Ok(())
        })
        .unwrap();
        assert!(echo.0.is_none());
        echo.restore_with(|_| {
            calls += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, 2, "a restored mode is never applied again");
        // Neither the explicit restore nor Drop reaches tcsetattr now.
        echo.restore().unwrap();
        drop(echo);
    }

    #[test]
    fn new_private_files_are_owned_at_creation_and_never_reopened() {
        let dir = crate::service::application::tests::private_temp();
        let path = dir.path().join("probe");
        let mut file = create_new(&path).unwrap();
        // On an elevated Windows token this fails unless the owner was set
        // to the token user when the file was created.
        check_private(&path).unwrap();
        file.write_all(b"first").unwrap();
        drop(file);
        assert_eq!(
            create_new(&path).unwrap_err().kind(),
            std::io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(&path).unwrap(), b"first");
    }
}
