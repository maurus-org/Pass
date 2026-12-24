//! Runs a test again in a child process, for tests that change the whole
//! process (limits, umask, user, controlling terminal).
//!
//! A test starts with `if test_child::is_child() { …; return; }` and otherwise
//! calls [`run`].

use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::process::{Command, Output, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::{Duration, Instant};

use rustix::io::Errno;
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{LocalModes, OptionalActions, Termios, tcgetattr, tcsetattr};

const CHILD: &str = "MPASS_TEST_CHILD";
const PTY: &str = "MPASS_TEST_PTY";
/// Turns a test that cannot run into a failure.
const MUST_RUN: &str = "MPASS_TEST_MUST_RUN";
const TIMEOUT: Duration = Duration::from_secs(60);
/// Marks a test that could not check anything in this environment.
const NOT_RUN: &str = "NOT RUN: ";
/// `nobody`.
const OTHER_USER: u32 = 65534;

pub fn is_child() -> bool {
    std::env::var_os(CHILD).is_some()
}

/// Says that a test cannot run here. Written past the capture of the test
/// harness, which hides what passing tests print.
///
/// # Panics
/// If `MPASS_TEST_MUST_RUN` is set, as in the CI step made for such tests.
pub fn not_run(reason: &str) {
    assert!(
        std::env::var_os(MUST_RUN).is_none(),
        "{NOT_RUN}{reason}, but {MUST_RUN} is set"
    );
    println!("{NOT_RUN}{reason}");
    let _ = writeln!(std::io::stderr(), "{NOT_RUN}{reason}");
}

fn command(exe: &std::path::Path, test: &str) -> Command {
    let mut command = Command::new(exe);
    // One thread: the test then runs on the main thread, as `mpass` does.
    command
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(CHILD, "1");
    command
}

/// Fails unless the child ran exactly the one test, successfully.
fn check(test: &str, output: &Output) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{test}: {}\n{stdout}\n{stderr}",
        output.status
    );
    if let Some(line) = stdout.lines().find(|line| line.contains(NOT_RUN)) {
        let _ = writeln!(std::io::stderr(), "{test}: {line}");
    }
}

/// Runs `test` in a child.
pub fn run(test: &str) {
    let output = command(&std::env::current_exe().unwrap(), test)
        .output()
        .unwrap();
    check(test, &output);
}

/// Runs `test` in a child that is not root, whoever runs the tests.
pub fn run_unprivileged(test: &str) {
    if !rustix::process::geteuid().is_root() {
        return run(test);
    }
    // The build directory may be closed to other users.
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), Permissions::from_mode(0o755)).unwrap();
    let exe = dir.path().join("test");
    fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
    fs::set_permissions(&exe, Permissions::from_mode(0o755)).unwrap();
    let start = Instant::now();
    let output = loop {
        let output = command(&exe, test)
            .uid(OTHER_USER)
            .gid(OTHER_USER)
            .current_dir("/")
            .output();
        // A child that another test started during the copy still has the file
        // open for writing, until it becomes its own program.
        let busy = |error| Errno::from_io_error(error) == Some(Errno::TXTBSY);
        if !output.as_ref().is_err_and(busy) || start.elapsed() > TIMEOUT {
            break output;
        }
        thread::sleep(Duration::from_millis(10));
    };
    match output {
        Ok(output) => check(test, &output),
        Err(error) if cannot_switch_user(&error) => {
            not_run(&format!("{test}: cannot switch to another user: {error}"));
        }
        Err(error) => panic!("{test}: cannot start: {error}"),
    }
}

/// Whether starting a child failed because this root may not become another
/// user (EPERM), or its user namespace maps no other user (EINVAL). Anything
/// else, such as a program that is missing or not executable, is a failure.
fn cannot_switch_user(error: &std::io::Error) -> bool {
    [Errno::PERM, Errno::INVAL].contains(&Errno::from_io_error(error).unwrap_or(Errno::IO))
}

#[test]
fn only_a_failed_user_switch_excuses_a_test() {
    assert!(cannot_switch_user(&Errno::PERM.into()));
    assert!(cannot_switch_user(&Errno::INVAL.into()));
    for name in ["/does/not/exist", "/dev/null"] {
        let error = Command::new(name).output().unwrap_err();
        assert!(!cannot_switch_user(&error), "{name}: {error}");
    }
}

/// A child whose controlling terminal is a new pseudo-terminal, and the other
/// end of that terminal.
pub struct OnTty {
    test: String,
    child: std::process::Child,
    master: File,
    // Kept open, so that the terminal and its settings outlive the child.
    slave: File,
    before: String,
    output: Receiver<Vec<u8>>,
    /// Everything shown so far.
    pub seen: String,
}

impl OnTty {
    pub fn start(test: &str) -> Self {
        Self::start_with(test, |_| {})
    }

    /// Starts on a terminal whose settings `prepare` has changed.
    pub fn start_with(test: &str, prepare: impl FnOnce(&mut Termios)) -> Self {
        let master =
            openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let path = ptsname(&master, Vec::new()).unwrap().into_string().unwrap();
        let slave = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(i32::try_from(OpenptFlags::NOCTTY.bits()).unwrap())
            .open(&path)
            .unwrap();
        let mut settings = tcgetattr(&slave).unwrap();
        prepare(&mut settings);
        tcsetattr(&slave, OptionalActions::Now, &settings).unwrap();
        let before = format!("{:?}", tcgetattr(&slave).unwrap());

        let master = File::from(master);
        let mut reader = master.try_clone().unwrap();
        let (sender, output) = channel();
        thread::spawn(move || {
            let mut buf = [0; 4096];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 || sender.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        let child = command(&std::env::current_exe().unwrap(), test)
            .env(PTY, path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Self {
            test: test.to_owned(),
            child,
            master,
            slave,
            before,
            output,
            seen: String::new(),
        }
    }

    pub fn termios(&self) -> Termios {
        tcgetattr(&self.slave).unwrap()
    }

    pub fn echoes(&self) -> bool {
        self.termios().local_modes.contains(LocalModes::ECHO)
    }

    /// Turns the echo on, as another program on the terminal could.
    pub fn turn_echo_on(&self) {
        let mut settings = self.termios();
        settings.local_modes.insert(LocalModes::ECHO);
        tcsetattr(&self.slave, OptionalActions::Now, &settings).unwrap();
    }

    /// Waits until the echo is off.
    pub fn wait_for_echo_off(&mut self) {
        let start = Instant::now();
        while self.echoes() {
            if start.elapsed() > Duration::from_secs(5) {
                let _ = self.child.kill();
                panic!("{}: the echo stays on", self.test);
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Waits until `text` was shown `times` times.
    pub fn wait_for(&mut self, text: &str, times: usize) {
        while self.seen.matches(text).count() < times {
            match self.output.recv_timeout(TIMEOUT) {
                Ok(bytes) => self.seen.push_str(&String::from_utf8_lossy(&bytes)),
                Err(_) => {
                    let _ = self.child.kill();
                    panic!("{}: no {text:?} in {:?}", self.test, self.seen);
                }
            }
        }
    }

    pub fn type_in(&mut self, bytes: &[u8]) {
        self.master.write_all(bytes).unwrap();
    }

    /// Waits for the child to succeed and checks that the terminal is as it
    /// was. Returns everything shown.
    pub fn finish(mut self) -> String {
        let start = Instant::now();
        while self.child.try_wait().unwrap().is_none() {
            if start.elapsed() > TIMEOUT {
                let _ = self.child.kill();
                panic!("{}: still running, shown: {:?}", self.test, self.seen);
            }
            thread::sleep(Duration::from_millis(10));
        }
        let after = format!("{:?}", self.termios());
        assert_eq!(after, self.before, "terminal settings");
        while let Ok(bytes) = self.output.recv_timeout(Duration::from_millis(200)) {
            self.seen.push_str(&String::from_utf8_lossy(&bytes));
        }
        check(&self.test, &self.child.wait_with_output().unwrap());
        self.seen
    }
}

/// In a child: leaves the terminal of whoever runs the tests.
pub fn leave_tty() {
    rustix::process::setsid().unwrap();
}

/// In a child of [`OnTty`]: makes its terminal the controlling one.
pub fn attach_tty() -> File {
    leave_tty();
    // The first terminal a session leader opens becomes its controlling one.
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(std::env::var_os(PTY).unwrap())
        .unwrap()
}
