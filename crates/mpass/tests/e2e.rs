//! Runs the `mpass` program itself on a pseudo-terminal, as a user would.
//!
//! Prompts discard what was typed before them, so every answer waits for its
//! prompt. Nothing depends on how long a step takes.
//!
//! Vaults are set up through [`Session`] with the cheapest parameters allowed;
//! only the tests of `init` itself pay for the normal ones.

use std::ffi::OsStr;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use expectrl::process::Healthcheck;
use expectrl::process::unix::WaitStatus;
use expectrl::session::OsSession;
use maurus_core::{
    CustomField, DataDir, ItemKind, ItemV1, KdfParams, SecretKey, SecretString, Session, Store,
    VaultId, Zeroizing, decrypt_export, encode_item, totp_now,
};

const MPASS: &str = env!("CARGO_BIN_EXE_mpass");
const PASSWORD: &str = "correct horse battery";
const MASK: &str = "\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}";
/// The secret of the RFC 6238 test vectors.
const TOTP: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
/// Far more than anything needs, even on a loaded machine.
const TIMEOUT: Duration = Duration::from_secs(120);

const ASK_PASSWORD: &str = "Master password: ";
const WRONG_PASSWORD: &str = "mpass: Could not unlock: wrong master password or Secret Key";
const NO_TTY: &str = "mpass: mpass needs an interactive terminal to read the master password";
/// Ends notes.
const CTRL_D: char = '\x04';
const ASK_NOTES: &str =
    "End with Ctrl-D on an empty line, or press it twice after text; Ctrl-C cancels.)";
const YES_OR_NO: &str = "Please answer y or n; Ctrl-C cancels.";
const CONFIRM_KEY: &str = "To confirm it, type";

/// A data directory of its own.
struct Home {
    tmp: tempfile::TempDir,
}

impl Home {
    /// Without any vault.
    fn empty() -> Self {
        Self {
            tmp: tempfile::tempdir().unwrap(),
        }
    }

    /// With a vault, and what `fill` puts in it.
    fn with(fill: impl FnOnce(&mut Session)) -> Self {
        let home = Self::empty();
        let password = SecretString::from(PASSWORD);
        let (mut session, _) = Session::init(&home.data(), &password, KdfParams::MINIMUM).unwrap();
        fill(&mut session);
        home
    }

    fn data(&self) -> DataDir {
        DataDir { root: self.root() }
    }

    fn root(&self) -> PathBuf {
        self.tmp.path().join("data")
    }

    fn session(&self) -> Session {
        Session::unlock(&self.data(), &SecretString::from(PASSWORD)).unwrap()
    }

    /// The one item whose title contains `query`.
    fn item(&self, query: &str) -> ItemV1 {
        let mut session = self.session();
        let id = session.resolve_item(query).unwrap();
        session.get_item(id).unwrap().item
    }

    fn command(&self, program: impl AsRef<OsStr>, args: &[&str]) -> Command {
        let mut command = Command::new(program);
        command.args(args).env("MPASS_DATA_DIR", self.root());
        command
    }

    /// Starts `mpass` on a terminal.
    fn start(&self, args: &[&str]) -> Term {
        Term::start(self.command(MPASS, args))
    }

    /// Starts a shell script on a terminal, with `mpass` as `$0`.
    fn script(&self, script: &str, args: &[&str]) -> Term {
        let args = [&["-c", script, MPASS], args].concat();
        Term::start(self.command("sh", &args))
    }

    /// Runs a command that asks only for the master password.
    fn run(&self, args: &[&str]) -> (i32, String) {
        let mut term = self.start(args);
        term.answer(ASK_PASSWORD, PASSWORD);
        term.finish()
    }

    /// The same, and it must succeed.
    fn ok(&self, args: &[&str]) -> String {
        let (code, shown) = self.run(args);
        assert_eq!(code, 0, "{args:?}: {shown}");
        shown
    }

    /// Runs `mpass` without a terminal to prompt on being needed.
    fn plain(&self, args: &[&str]) -> Output {
        self.command(MPASS, args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }
}

/// A program on a pseudo-terminal.
struct Term {
    session: OsSession,
    seen: Vec<u8>,
    /// Up to where `wait_for` has looked.
    at: usize,
}

impl Term {
    fn start(command: Command) -> Self {
        Self {
            session: OsSession::spawn(command).unwrap(),
            seen: Vec::new(),
            at: 0,
        }
    }

    fn shown(&self) -> String {
        String::from_utf8_lossy(&self.seen).into_owned()
    }

    /// Reads what there is. False at the end of the output.
    fn read(&mut self) -> bool {
        self.read_for(Duration::from_millis(5))
    }

    /// The same, waiting for `pause` if there is nothing.
    fn read_for(&mut self, pause: Duration) -> bool {
        let mut buf = [0; 4096];
        match self.session.try_read(&mut buf) {
            Ok(0) => return false,
            Ok(n) => self.seen.extend_from_slice(&buf[..n]),
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(pause);
            }
            // The program has ended.
            Err(_) => return false,
        }
        true
    }

    /// Waits until `text` is shown, after what an earlier call found.
    fn wait_for(&mut self, text: &str) {
        let start = Instant::now();
        loop {
            let new = &self.seen[self.at..];
            let found = new.windows(text.len()).position(|w| w == text.as_bytes());
            if let Some(found) = found {
                self.at += found + text.len();
                return;
            }
            let more = self.read();
            assert!(
                more && start.elapsed() < TIMEOUT,
                "no {text:?} in {:?}",
                self.shown()
            );
        }
    }

    fn type_in(&mut self, bytes: &[u8]) {
        self.session.write_all(bytes).unwrap();
        self.session.flush().unwrap();
    }

    /// Types as slowly as some terminals paste: `size` bytes, then a pause of
    /// `gap`, and once a much longer one.
    fn paste(&mut self, bytes: &[u8], size: usize, gap: Duration) {
        for (n, part) in bytes.chunks(size).enumerate() {
            self.type_in(part);
            let long = n == bytes.len() / size / 2;
            let pause = if long {
                Duration::from_millis(300)
            } else {
                gap
            };
            let start = Instant::now();
            // Or the output would fill up, and block the program.
            while start.elapsed() < pause {
                self.read_for(Duration::from_millis(1));
            }
        }
    }

    /// Waits for `prompt` and types `reply` and Enter, or only `reply` if it ends
    /// in [`CTRL_D`].
    fn answer(&mut self, prompt: &str, reply: &str) {
        self.wait_for(prompt);
        let enter = if reply.ends_with(CTRL_D) { "" } else { "\n" };
        self.type_in(format!("{reply}{enter}").as_bytes());
    }

    fn answers(&mut self, answers: &[(&str, &str)]) {
        for (prompt, reply) in answers {
            self.answer(prompt, reply);
        }
    }

    /// Waits for the program to end: its exit status and everything shown.
    fn finish(mut self) -> (i32, String) {
        let start = Instant::now();
        while self.read() {
            assert!(start.elapsed() < TIMEOUT, "running: {:?}", self.shown());
        }
        loop {
            match self.session.get_process().get_status().unwrap() {
                WaitStatus::Exited(_, code) => return (code, self.shown()),
                WaitStatus::StillAlive => std::thread::sleep(Duration::from_millis(5)),
                other => panic!("{other:?}: {:?}", self.shown()),
            }
            assert!(start.elapsed() < TIMEOUT, "running: {:?}", self.shown());
        }
    }
}

fn secret(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_owned())
}

fn field(name: &str, value: &str, hidden: bool) -> CustomField {
    CustomField {
        name: name.to_owned(),
        value: secret(value),
        hidden,
    }
}

/// A login that has everything.
fn mail() -> ItemV1 {
    ItemV1 {
        title: "Mail".to_owned(),
        kind: ItemKind::Login {
            username: "alice".to_owned(),
            password: secret("pw-SECRET"),
            urls: vec!["https://mail.example".to_owned()],
            totp: Some(secret(TOTP)),
        },
        notes: secret("notes-SECRET\nsecond-SECRET"),
        fields: vec![
            field("pin", "pin-SECRET", true),
            field("plan", "free", false),
        ],
    }
}

fn note(title: &str) -> ItemV1 {
    ItemV1 {
        title: title.to_owned(),
        kind: ItemKind::Note,
        notes: secret("text"),
        fields: Vec::new(),
    }
}

fn add(session: &mut Session, item: &ItemV1) {
    let vault = session.list_vaults().unwrap()[0].0;
    session.add_item(vault, item).unwrap();
}

fn with_mail() -> Home {
    Home::with(|session| add(session, &mail()))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Compares encodings: items themselves have no `==` outside test builds.
#[track_caller]
fn assert_item(home: &Home, title: &str, expected: &ItemV1) {
    assert_eq!(*encode_item(&home.item(title)), *encode_item(expected));
}

/// Whether `shown` holds the code of [`TOTP`] at some time since `before`.
fn shows_code(shown: &str, before: u64) -> bool {
    (before / 30..=now() / 30).any(|step| shown.contains(&*totp_now(TOTP, step * 30).unwrap().0))
}

/// The Secret Key in what `init` or `emergency-kit` showed.
fn find_key(shown: &str) -> &str {
    shown
        .split_whitespace()
        .find(|word| SecretKey::parse(word).is_ok())
        .unwrap_or_else(|| panic!("no Secret Key in {shown:?}"))
}

fn stored_key(home: &Home) -> String {
    let text = fs::read_to_string(home.data().secret_key_path()).unwrap();
    text.trim().to_owned()
}

#[test]
fn e2e_init_then_add_list_show() {
    let home = Home::empty();
    let mut term = home.start(&["init"]);
    // Mistakes are explained and asked again.
    term.answer("New master password", "short");
    term.wait_for("too short");
    term.answer("New master password", PASSWORD);
    term.answer("Type it again: ", "correct horse batterx");
    term.wait_for("do not match");
    term.answer("New master password", PASSWORD);
    term.answer("Type it again: ", PASSWORD);
    term.wait_for(CONFIRM_KEY);
    let key = find_key(&term.shown()).to_owned();
    assert_eq!(key, stored_key(&home));
    assert!(term.shown().contains(
        "Write this down and keep it safe. You need it plus your master password to \
         unlock on a new device. Losing both this key and every device means losing \
         your account."
    ));
    // The last group, before the two check characters; in any case.
    let group = key.split('-').nth_back(1).unwrap().to_lowercase();
    term.type_in(format!(" {group}\n").as_bytes());
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("Your vault is ready"), "{shown}");
    assert!(!shown.contains("unconfirmed"), "{shown}");
    assert!(!shown.contains(PASSWORD), "{shown}");

    let before = now();
    let mut term = home.start(&["add", "login"]);
    term.answers(&[
        (ASK_PASSWORD, PASSWORD),
        ("Title: ", ""),
        ("Title: ", "Mail"),
        ("Username", "alice"),
        ("Password", "pw-SECRET"),
        ("Web address", "https://mail.example"),
        ("Another web address", ""),
        // A digit that base32 does not have.
        ("TOTP secret", "GEZDGNBVGY3TQOJ1"),
    ]);
    term.wait_for("invalid TOTP secret");
    term.answer("TOTP secret", &format!("  {TOTP} "));
    term.wait_for("Compare it");
    assert!(shows_code(&term.shown(), before), "{}", term.shown());
    term.answers(&[
        ("Add notes? [y/N]", "y"),
        (ASK_NOTES, "notes-SECRET\nsecond-SECRET\n\x04"),
        ("Add a custom field? [y/N]", "maybe"),
        ("Add a custom field? [y/N]", "y"),
        ("Field name: ", "pin"),
        ("Hide its value? [Y/n]", ""),
        ("Value", "pin-SECRET"),
        ("Add a custom field? [y/N]", "y"),
        ("Field name: ", "plan"),
        ("Hide its value? [Y/n]", "n"),
        ("Value", "free"),
        ("Add a custom field? [y/N]", ""),
    ]);
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("\r\nAdded "), "{shown}");
    let label = "“Mail” (“alice”, vault “Personal”)\r\n";
    assert!(shown.contains(label), "{shown}");
    assert!(!shown.contains("No password"), "{shown}");
    for hidden in ["pw-SECRET", "pin-SECRET", TOTP] {
        assert!(!shown.contains(hidden), "{shown}");
    }
    assert_item(&home, "Mail", &mail());

    let list = home.ok(&["list"]);
    for part in ["Mail", "alice", "https://mail.example"] {
        assert!(list.contains(part), "{list}");
    }
    assert!(!list.contains("SECRET") && !list.contains(TOTP), "{list}");
    assert!(shown.contains("Adding to vault"), "{shown}");
    assert!(!home.ok(&["list", "nothing"]).contains("Mail"));

    let shown = home.ok(&["show", "mail", "--reveal"]);
    for part in [
        "Mail",
        "alice",
        "pw-SECRET",
        TOTP,
        "notes-SECRET\r\nsecond-SECRET",
        "pin-SECRET",
        "free",
    ] {
        assert!(shown.contains(part), "{part}: {shown}");
    }
    assert!(!shown.contains("exact"), "{shown}");
}

#[test]
fn e2e_init_refuses_an_existing_vault() {
    let home = with_mail();
    // Before asking for a password that would be of no use.
    let (code, shown) = home.start(&["init"]).finish();
    assert_eq!(code, 1, "{shown}");
    assert!(shown.contains("already a vault"), "{shown}");
    assert!(shown.contains("`mpass emergency-kit` shows its"), "{shown}");
    assert_item(&home, "Mail", &mail());
}

#[test]
fn e2e_wrong_password() {
    let home = with_mail();
    let mut term = home.start(&["list"]);
    term.answer(ASK_PASSWORD, "wrong password");
    let (code, shown) = term.finish();
    assert_eq!(code, 2);
    assert_eq!(shown, format!("{ASK_PASSWORD}\r\n{WRONG_PASSWORD}\r\n"));

    // A Secret Key that is wrong or malformed looks the same.
    let other = SecretKey::generate().to_display().to_string();
    for key in [other.as_str(), "nonsense", ""] {
        fs::write(home.data().secret_key_path(), key).unwrap();
        let (code, shown) = home.run(&["list"]);
        assert_eq!(code, 2);
        assert_eq!(shown, format!("{ASK_PASSWORD}\r\n{WRONG_PASSWORD}\r\n"));
    }
}

/// That the file is missing is no secret, and has a remedy.
#[test]
fn e2e_missing_secret_key_file() {
    let home = with_mail();
    let path = home.data().secret_key_path();
    let key = stored_key(&home);
    fs::remove_file(&path).unwrap();
    for command in [&["list"][..], &["init"]] {
        let output = home.plain(command);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(7), "{stderr}");
        let path = path.to_str().unwrap();
        for part in [path, "backup", "one line", "0600"] {
            assert!(stderr.contains(part), "{stderr}");
        }
    }
    // What it says works.
    fs::write(&path, key).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(home.ok(&["list"]).contains("Mail"));
}

/// Without a controlling terminal, a password in a pipe is not read.
#[test]
fn e2e_no_tty_refuses() {
    const HOME: &str = "MPASS_E2E_DATA";
    let Some(root) = std::env::var_os(HOME) else {
        // This test again, in a process that can leave the terminal.
        let home = with_mail();
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "e2e_no_tty_refuses", "--nocapture"])
            .env(HOME, home.root())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}{stderr}");
        assert!(stdout.contains("1 passed"), "{stdout}{stderr}");
        return;
    };
    // Fails only for a process that already leads a session.
    let _ = rustix::process::setsid();
    for command in [
        &["list"][..],
        &["add", "login"],
        &["emergency-kit"],
        &["passwd"],
        &["export", "--encrypted", "never-made"],
        &["export", "--plaintext", "never-made"],
    ] {
        let mut child = Command::new(MPASS)
            .args(command)
            .env("MPASS_DATA_DIR", &root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // It may already have ended.
        let _ = writeln!(child.stdin.take().unwrap(), "{PASSWORD}");
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(8));
        assert_eq!(output.stdout, b"");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            format!("{NO_TTY}\n")
        );
    }
}

#[test]
fn e2e_usage_error_exits_1() {
    let home = Home::empty();
    for args in [
        &[][..],
        &["lst"],
        &["vault"],
        &["vault", "create", " Work"],
        &["show"],
        &["add", "card"],
        &["add", "note", "--generate"],
        &["gen", "--length", "x"],
        &["gen", "--length", "10", "--words", "5"],
        &["gen", "--words", "5", "--no-digits"],
        &["gen", "--length", "7"],
        &["vault", "create", ""],
        &["vault", "create", &"x".repeat(257)],
        &["vault", "rename", "Personal", "a\u{202e}b"],
        &["vault", "delete", ""],
        &["show", " "],
        &["rm", ""],
        &["edit", ""],
        &["totp", ""],
        &["get"],
        &["get", "Mail"],
        &["get", "Mail", "password"],
        &["get", "", "--copy"],
        &["get", "Mail", " ", "--copy"],
        &["__clip-serve"],
        &["__clip-serve", "x"],
        &["list", "--vault", ""],
        &["export"],
        &["export", "never-made"],
        &["export", "--encrypted"],
        &["export", "--encrypted", ""],
        &[
            "export",
            "--encrypted",
            "never-made",
            "--plaintext",
            "never-made",
        ],
        &["passwd", "a new password"],
        // An escape sequence in an argument is not repeated as it is.
        &["list", "--\u{1b}[31mred"],
    ] {
        let output = home.plain(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert_eq!(output.stdout, b"", "{args:?}");
        assert!(!output.stderr.is_empty(), "{args:?}");
        assert!(!output.stderr.contains(&0x1b), "{args:?}");
        // The arguments are looked at first of all.
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("No vault"), "{args:?}: {stderr}");
    }
    // Nor can one add lines that look like the program's own.
    let output = home.plain(&["list", "--x\nmpass: all is well\r\u{202e}"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains(r"--x\u{a}mpass: all is well\u{d}\u{202e}"),
        "{stderr}"
    );
    assert!(!stderr.contains("\nmpass:"), "{stderr}");
    for (name, why) in [
        ("", "empty"),
        (&"x".repeat(257), "too long"),
        ("a\u{202e}b", "not allowed"),
        ("a ", "space"),
    ] {
        let output = home.plain(&["vault", "create", name]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(why), "{why}: {stderr}");
    }
    for args in [
        &["--help"][..],
        &["--version"],
        &["add", "--help"],
        &["help"],
    ] {
        let output = home.plain(args);
        assert_eq!(output.status.code(), Some(0), "{args:?}");
        assert!(!output.stdout.is_empty(), "{args:?}");
        assert_eq!(output.stderr, b"", "{args:?}");
    }
    // Nothing was created.
    assert!(!home.root().exists());
}

#[test]
fn e2e_no_vault_says_run_init() {
    let home = Home::empty();
    let message = "mpass: No vault here yet. Run `mpass init`.\n";
    for existing in [false, true] {
        if existing {
            let mut dir = home.data();
            dir.create_secure().unwrap();
            fs::write(home.root().join("unrelated"), "x").unwrap();
        }
        for args in [
            &["list"][..],
            &["show", "x"],
            &["add", "login"],
            &["passwd"],
            &["export", "--plaintext", "never-made"],
        ] {
            // Before asking for a password.
            let output = home.plain(args);
            assert_eq!(output.status.code(), Some(1));
            assert_eq!(String::from_utf8_lossy(&output.stderr), message);
        }
    }
}

#[test]
fn e2e_show_masks_every_secret_without_reveal() {
    let home = with_mail();
    let shown = home.ok(&["show", "Mail"]);
    assert!(!shown.contains("SECRET"), "{shown}");
    assert!(!shown.contains(TOTP), "{shown}");
    // Password, TOTP secret, notes and the hidden field, all alike.
    assert_eq!(shown.matches(MASK).count(), 4, "{shown}");
    assert_eq!(shown.matches('\u{2022}').count(), 4 * 8, "{shown}");
    for visible in ["Mail", "alice", "https://mail.example", "pin", "free"] {
        assert!(shown.contains(visible), "{visible}: {shown}");
    }
}

#[test]
fn e2e_hostile_title_is_escaped() {
    const HOSTILE: &str = "Bank\u{1b}]52;c;ZXZpbA==\u{7}\r\u{202e}knaB\u{200b}\u{8}";
    const ESCAPED: &str = r"Bank\u{1b}]52;c;ZXZpbA==\u{7}\u{d}\u{202e}knaB\u{200b}\u{8}";
    let hostile = ItemV1 {
        title: HOSTILE.to_owned(),
        kind: ItemKind::Login {
            username: HOSTILE.to_owned(),
            password: secret(HOSTILE),
            urls: vec![HOSTILE.to_owned()],
            totp: Some(secret(HOSTILE)),
        },
        notes: secret(&format!("one\n{HOSTILE}")),
        fields: vec![
            field(HOSTILE, HOSTILE, false),
            field(HOSTILE, HOSTILE, true),
        ],
    };
    let home = Home::with(|session| {
        add(session, &hostile);
        add(session, &hostile);
        add(
            session,
            &ItemV1 {
                title: format!("only {HOSTILE}"),
                ..hostile.clone()
            },
        );
        // Vault names may not hold controls, but this they may.
        session.create_vault("Wo\u{200b}rk").unwrap();
    });
    let check = |shown: &str, times: usize| {
        for raw in ['\u{1b}', '\u{7}', '\u{8}', '\u{202e}', '\u{200b}'] {
            assert!(!shown.contains(raw), "{raw:?}: {shown:?}");
        }
        // The terminal itself makes each newline into these two.
        assert!(!shown.replace("\r\n", "\n").contains('\r'), "{shown:?}");
        assert_eq!(shown.matches(ESCAPED).count(), times, "{shown:?}");
    };
    // How the title starts where an item is only mentioned.
    const CUT: &str = r"“Bank\u{1b}]52;c;ZXZpbA==\u{7}\u{d}…” [shortened]";
    // Title, user name and address of each.
    check(&home.ok(&["list"]), 9);
    // Those, two field names and one value.
    check(&home.ok(&["show", "only"]), 6);

    let shown = home.ok(&["show", "only", "--reveal"]);
    check(&shown, 10);
    assert!(shown.contains(&format!("one\r\n{ESCAPED}")), "{shown}");
    // Password, TOTP secret, notes and the hidden field.
    assert_eq!(shown.matches("not the exact value").count(), 4, "{shown}");
    // Only where that gives the exact value: not the TOTP secret or the notes.
    for (command, times) in [("ITEM --copy`", 1), ("ITEM FIELD --copy`", 1)] {
        let hint = format!("To copy the exact value: `mpass get {command}");
        assert_eq!(shown.matches(&hint).count(), times, "{shown}");
    }

    let (code, shown) = home.run(&["show", "Bank"]);
    assert_eq!(code, 5);
    check(&shown, 0);
    // Two titles, and three user names.
    assert_eq!(shown.matches(CUT).count(), 5, "{shown}");
    let (code, shown) = home.run(&["rm", "Bank"]);
    assert_eq!(code, 5);
    check(&shown, 0);
    // Two titles, and three user names.
    assert_eq!(shown.matches(CUT).count(), 5, "{shown}");

    let mut term = home.start(&["rm", "only"]);
    term.answers(&[(ASK_PASSWORD, PASSWORD), ("[y/N]", "y")]);
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("“only Bank"), "{shown}");
    check(&shown, 0);

    let shown = home.ok(&["vault", "list"]);
    assert!(shown.contains(r"Wo\u{200b}rk"), "{shown}");
    check(&shown, 0);
}

/// Paths in errors are escaped too.
#[test]
fn e2e_error_text_is_escaped() {
    let home = Home::empty();
    let root = home.tmp.path().join("da\u{1b}[31mta");
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    let output = Command::new(MPASS)
        .arg("list")
        .env("MPASS_DATA_DIR", &root)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("permissions too open"), "{stderr}");
    assert!(stderr.contains(r"da\u{1b}[31mta"), "{stderr}");
    assert!(!stderr.contains('\u{1b}'), "{stderr:?}");
}

#[test]
fn e2e_rm_requires_confirmation() {
    let home = with_mail();
    for reply in ["", "n"] {
        let mut term = home.start(&["rm", "Mail"]);
        term.answer(ASK_PASSWORD, PASSWORD);
        term.answer("“Mail” (“alice”, vault “Personal”)? [y/N] ", reply);
        let (code, shown) = term.finish();
        assert_eq!(code, 1, "{shown}");
        assert!(shown.contains("cancelled"), "{shown}");
    }
    let mut term = home.start(&["rm", "Mail"]);
    term.answer(ASK_PASSWORD, PASSWORD);
    term.wait_for("“Mail” (“alice”, vault “Personal”)? [y/N] ");
    // Ctrl-C, without Enter.
    term.type_in(b"y\x03");
    let (code, shown) = term.finish();
    assert_eq!(code, 1, "{shown}");
    assert_item(&home, "Mail", &mail());

    let mut term = home.start(&["rm", "Mail"]);
    term.answer(ASK_PASSWORD, PASSWORD);
    term.answer("“Mail” (“alice”, vault “Personal”)? [y/N] ", "y");
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    assert_eq!(home.session().list_items(None, None).unwrap(), []);
    let (code, shown) = home.run(&["rm", "Mail"]);
    assert_eq!(code, 5, "{shown}");
    // The database was closed before the program ended, this error included.
    assert!(!home.root().join("vault.db-wal").exists());
}

/// Every flag there is. A new one has to be added here, and must not take a
/// secret: arguments are visible to every user of the machine.
#[test]
fn e2e_secret_never_in_argv() {
    let home = Home::empty();
    let vault = ["--help", "--vault"].as_slice();
    let help = ["--help"].as_slice();
    for (command, flags) in [
        (&[][..], ["--help", "--version"].as_slice()),
        (&["init"], help),
        (&["emergency-kit"], help),
        (&["vault", "list"], help),
        (&["vault", "create"], help),
        (&["vault", "rename"], help),
        (&["vault", "delete"], help),
        (&["add", "login"], &["--generate", "--help", "--vault"]),
        (&["add", "note"], vault),
        (&["list"], vault),
        (&["show"], &["--help", "--reveal"]),
        (&["get"], &["--copy", "--help"]),
        (&["edit"], help),
        (&["rm"], help),
        (
            &["gen"],
            &[
                "--copy",
                "--help",
                "--length",
                "--no-digits",
                "--no-symbols",
                "--no-upper",
                "--words",
            ],
        ),
        (&["totp"], &["--copy", "--help"]),
        (&["passwd"], help),
        (&["export"], &["--encrypted", "--help", "--plaintext"]),
    ] {
        let output = home.plain(&[command, &["--help"]].concat());
        let text = String::from_utf8(output.stdout).unwrap();
        let mut found: Vec<&str> = text
            .lines()
            .filter(|line| line.trim_start().starts_with('-'))
            .filter_map(|line| line.split_whitespace().find(|word| word.starts_with("--")))
            .collect();
        found.sort_unstable();
        assert_eq!(found, flags, "{command:?}: {text}");
        // Those without a flag, under their own heading.
        let found: Vec<&str> = text
            .lines()
            .skip_while(|line| *line != "Arguments:")
            .skip(1)
            .take_while(|line| !line.is_empty())
            .map(str::trim_start)
            .filter(|line| line.starts_with(['<', '[']))
            .filter_map(|line| line.split_whitespace().next())
            .collect();
        let expected: &[&str] = match command {
            ["vault", "create"] => &["<NAME>"],
            ["vault", "rename"] => &["<VAULT>", "<NAME>"],
            ["vault", "delete"] => &["<VAULT>"],
            ["list"] => &["[QUERY]"],
            ["show" | "edit" | "rm" | "totp"] => &["<ITEM>"],
            ["get"] => &["<ITEM>", "[FIELD]"],
            _ => &[],
        };
        assert_eq!(found, expected, "{command:?}: {text}");
        // For the program itself only.
        assert!(!text.contains("__"), "{command:?}: {text}");
    }
    let help = String::from_utf8(home.plain(&["--help"]).stdout).unwrap();
    let commands: Vec<&str> = help
        .lines()
        .skip_while(|line| *line != "Commands:")
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert_eq!(
        commands,
        [
            "init",
            "emergency-kit",
            "vault",
            "add",
            "list",
            "show",
            "get",
            "edit",
            "rm",
            "gen",
            "totp",
            "passwd",
            "export",
            "help"
        ]
    );
    let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(help.contains("other users of this machine"), "{help}");
    assert!(help.contains("id prefix"), "{help}");
}

#[test]
fn e2e_init_unconfirmed_key_keeps_everything() {
    let home = Home::empty();
    let mut dir = home.data();
    dir.create_secure().unwrap();
    let unrelated = home.root().join("unrelated");
    fs::write(&unrelated, "mine").unwrap();

    let mut term = home.start(&["init"]);
    term.answer("New master password", PASSWORD);
    term.answer("Type it again: ", PASSWORD);
    for _ in 0..3 {
        // The key has no U.
        term.answer(CONFIRM_KEY, "UUUUU");
        term.wait_for("does not match");
    }
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("unconfirmed"), "{shown}");
    assert!(shown.contains("mpass emergency-kit"), "{shown}");
    assert!(shown.contains("vault is ready"), "{shown}");
    assert_eq!(fs::read_to_string(unrelated).unwrap(), "mine");
    assert!(home.ok(&["vault", "list"]).contains("Personal"));
}

/// Stopping at the confirmation is no failure either: the vault exists.
#[test]
fn e2e_init_cancelled_at_the_key_keeps_the_vault() {
    let home = Home::empty();
    let mut term = home.start(&["init"]);
    term.answer("New master password", PASSWORD);
    term.answer("Type it again: ", PASSWORD);
    term.wait_for(CONFIRM_KEY);
    term.type_in(b"\x03");
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("unconfirmed"), "{shown}");
    drop(home.session());

    // Before that, nothing is left behind.
    let home = Home::empty();
    let mut term = home.start(&["init"]);
    term.wait_for("New master password");
    term.type_in(b"half\x03");
    let (code, shown) = term.finish();
    assert_eq!(code, 1, "{shown}");
    assert!(shown.ends_with("mpass: cancelled\r\n"), "{shown}");
    assert!(!home.root().exists());
}

#[test]
fn e2e_secret_key_not_on_stdout() {
    let home = Home::empty();
    let file = home.tmp.path().join("stdout");
    let file = file.to_str().unwrap();
    // Without room to lock memory, which only `init` says.
    let mut term = home.script(r#"ulimit -l 64; exec "$0" init > "$1""#, &[file]);
    term.answer("New master password", PASSWORD);
    term.answer("Type it again: ", PASSWORD);
    term.wait_for(CONFIRM_KEY);
    let key = stored_key(&home);
    let group = key.split('-').nth_back(1).unwrap();
    term.type_in(format!("{group}\n").as_bytes());
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains(&key), "{shown}");
    assert!(shown.contains("memory locking is unavailable"), "{shown}");
    let stdout = fs::read_to_string(file).unwrap();
    assert!(stdout.contains("ready"), "{stdout}");
    for part in key.split('-').filter(|part| part.len() > 2) {
        assert!(!stdout.contains(part), "{stdout}");
    }

    let mut term = home.script(r#"ulimit -l 64; exec "$0" emergency-kit > "$1""#, &[file]);
    term.answer(ASK_PASSWORD, PASSWORD);
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains(&key), "{shown}");
    assert!(!shown.contains("memory locking"), "{shown}");
    assert_eq!(fs::read_to_string(file).unwrap(), "");
}

#[test]
fn e2e_emergency_kit() {
    let home = with_mail();
    assert_eq!(find_key(&home.ok(&["emergency-kit"])), stored_key(&home));
    let mut term = home.start(&["emergency-kit"]);
    term.answer(ASK_PASSWORD, "wrong password");
    let (code, shown) = term.finish();
    assert_eq!(code, 2);
    assert!(!shown.contains(&stored_key(&home)));
}

#[test]
fn e2e_edit() {
    let home = with_mail();
    // Enter keeps everything.
    let mut term = home.start(&["edit", "Mail"]);
    term.answers(&[
        (ASK_PASSWORD, PASSWORD),
        ("Title [Mail]", ""),
        ("Username [alice]", ""),
        ("New password", ""),
        ("New web address", ""),
        ("New TOTP secret", ""),
        ("Notes (Enter keeps them, - removes them", ""),
        ("Field “pin”", ""),
        ("Field “plan”", ""),
        ("Add a custom field? [y/N]", ""),
    ]);
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("Nothing changed"), "{shown}");
    assert!(
        !shown.contains("SECRET") && !shown.contains(TOTP),
        "{shown}"
    );
    assert_item(&home, "Mail", &mail());

    let before = now();
    let mut term = home.start(&["edit", "Mail"]);
    term.answers(&[
        (ASK_PASSWORD, PASSWORD),
        ("Title [Mail]", "Post"),
        ("Username [alice]", "-"),
        ("New password", "new-SECRET"),
        ("replaces them all", "https://a.example"),
        ("Another web address", "https://b.example"),
        ("Another web address", ""),
        ("New TOTP secret", TOTP),
    ]);
    term.wait_for("Compare it");
    assert!(shows_code(&term.shown(), before), "{}", term.shown());
    assert!(term.shown().contains("Ctrl-C"), "{}", term.shown());
    assert!(!term.shown().contains("mpass edit"), "{}", term.shown());
    term.answers(&[
        ("Notes (Enter", "y"),
        ("Notes (Enter", "c"),
        (ASK_NOTES, "other\n\x04"),
        ("Field “pin”", "c"),
        ("New value (not shown", "1234"),
        ("Field “plan”", "r"),
        ("Field “plan”", "-"),
        ("Add a custom field? [y/N]", "y"),
        ("Field name: ", "owner"),
        ("Hide its value? [Y/n]", "n"),
        ("Value", "me"),
        ("Add a custom field? [y/N]", "n"),
    ]);
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(
        shown.contains("\r\nSaved ") && shown.contains(" “Post” (vault “Personal”)"),
        "{shown}"
    );
    assert!(
        !shown.contains("SECRET") && !shown.contains("1234"),
        "{shown}"
    );
    let expected = ItemV1 {
        title: "Post".to_owned(),
        kind: ItemKind::Login {
            username: String::new(),
            password: secret("new-SECRET"),
            urls: vec![
                "https://a.example".to_owned(),
                "https://b.example".to_owned(),
            ],
            totp: Some(secret(TOTP)),
        },
        notes: secret("other"),
        fields: vec![field("pin", "1234", true), field("owner", "me", false)],
    };
    assert_item(&home, "Post", &expected);

    // A TOTP secret can be removed, and a cancelled edit changes nothing.
    let mut term = home.start(&["edit", "Post"]);
    term.answers(&[
        (ASK_PASSWORD, PASSWORD),
        ("Title [Post]", "Lost"),
        ("Username", ""),
        ("New password", ""),
        ("New web address", ""),
        ("New TOTP secret", "-"),
    ]);
    term.wait_for("Notes (Enter");
    term.type_in(b"\x03");
    let (code, _) = term.finish();
    assert_eq!(code, 1);
    assert_item(&home, "Post", &expected);
    let mut term = home.start(&["edit", "Post"]);
    term.answers(&[
        (ASK_PASSWORD, PASSWORD),
        ("Title [Post]", ""),
        ("Username", ""),
        ("New password", ""),
        ("New web address", ""),
        ("New TOTP secret", "-"),
        ("Notes (Enter", ""),
        ("Field “pin”", ""),
        ("Field “owner”", ""),
        ("Add a custom field? [y/N]", ""),
    ]);
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    let ItemKind::Login { totp, .. } = home.item("Post").kind else {
        panic!("no login");
    };
    assert!(totp.is_none());
}

#[test]
fn e2e_notes() {
    let home = Home::with(|session| {
        session.create_vault("Work").unwrap();
    });
    let mut term = home.start(&["add", "note", "--vault", "work"]);
    term.answers(&[
        (ASK_PASSWORD, PASSWORD),
        ("Title: ", "Wifi"),
        (ASK_NOTES, "in the hall\n\x04"),
        ("Add a custom field? [y/N]", ""),
    ]);
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("vault “Work”"), "{shown}");
    let shown = home.ok(&["list", "--vault", "Work"]);
    assert!(shown.contains("Wifi"), "{shown}");
    let shown = home.ok(&["list", "--vault", "Personal"]);
    assert!(!shown.contains("Wifi"), "{shown}");
}

#[test]
fn e2e_add_generates_a_password() {
    let home = Home::with(|_| {});
    let mut term = home.start(&["add", "login", "--generate"]);
    term.answers(&[
        (ASK_PASSWORD, PASSWORD),
        ("Title: ", "Shop"),
        ("Username", ""),
        ("Web address", ""),
        ("TOTP secret", ""),
        ("Add notes? [y/N]", ""),
        ("Add a custom field? [y/N]", ""),
    ]);
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    let ItemKind::Login { password, .. } = home.item("Shop").kind else {
        panic!("no login");
    };
    assert_eq!(password.len(), 20);
    assert!(!shown.contains(password.as_str()), "{shown}");
    assert!(shown.contains("--reveal"), "{shown}");
}

#[test]
fn e2e_vault_rename_and_delete() {
    let home = with_mail();
    assert!(home.ok(&["vault", "create", "Work"]).contains("“Work”"));
    assert!(
        home.ok(&["vault", "rename", "wORK", "Office"])
            .contains("“Office”")
    );
    let list = home.ok(&["vault", "list"]);
    assert!(
        list.contains("Office") && list.contains("Personal"),
        "{list}"
    );
    assert!(!list.contains("Work"), "{list}");

    let (code, shown) = home.run(&["vault", "delete", "Personal"]);
    assert_eq!(code, 1, "{shown}");
    assert!(shown.contains("not empty"), "{shown}");

    // By id prefix, but not by a part of the name or a short prefix.
    let vaults = home.session().list_vaults().unwrap();
    let office = vaults.iter().find(|vault| vault.1 == "Office").unwrap();
    let id = office.0.to_string();
    for wrong in ["Offic", &id[..3]] {
        let (code, shown) = home.run(&["vault", "delete", wrong]);
        assert_eq!(code, 5, "{shown}");
        assert!(shown.contains("mpass vault list"), "{shown}");
        assert!(shown.contains(&format!("prefix “{wrong}”")), "{shown}");
    }
    // Which shows why there is no question about a forgotten name.
    let (code, shown) = home.run(&["add", "login", "--vault", "--generate"]);
    assert_eq!(code, 5, "{shown}");
    assert!(shown.contains("prefix “--generate”"), "{shown}");
    let mut term = home.start(&["vault", "delete", &id[..12].to_uppercase()]);
    term.answer(ASK_PASSWORD, PASSWORD);
    let question = format!("Delete the empty vault {} “Office”? [y/N] ", &id[..8]);
    term.answer(&question, "y");
    assert_eq!(term.finish().0, 0);
    let list = home.ok(&["vault", "list"]);
    assert!(!list.contains("Office"), "{list}");

    // A name that is also the id of another vault names neither.
    let personal = home.session().list_vaults().unwrap()[0].0.to_string();
    home.ok(&["vault", "create", &personal[..8]]);
    let (code, shown) = home.run(&["vault", "rename", &personal[..8], "x"]);
    assert_eq!(code, 5, "{shown}");
    assert!(
        shown.contains(&format!("  {} “Personal”", &personal[..8])),
        "{shown}"
    );
}

#[test]
fn e2e_gen() {
    let home = Home::empty();
    // No vault, password or terminal needed.
    let generate = |args: &[&str]| {
        let output = home.plain(&[&["gen"], args].concat());
        assert_eq!(output.status.code(), Some(0), "{args:?}");
        let text = |bytes| String::from_utf8(bytes).unwrap();
        (text(output.stdout), text(output.stderr))
    };
    let (password, warning) = generate(&[]);
    assert_eq!(password.trim_end_matches('\n').len(), 20);
    assert_eq!(warning, "");
    assert_ne!(password, generate(&[]).0);
    let (password, _) = generate(&[
        "--length",
        "30",
        "--no-symbols",
        "--no-digits",
        "--no-upper",
    ]);
    assert_eq!(password.len(), 31);
    assert!(password.trim_end().bytes().all(|b| b.is_ascii_lowercase()));
    assert_eq!(generate(&["--words"]).0.split(' ').count(), 6);
    let (words, warning) = generate(&["--words", "5"]);
    assert_eq!(words.split(' ').count(), 5);
    assert_eq!(warning, "");
    // Weak, but it is what was asked for.
    for weak in [&["--words", "4"][..], &["--length", "9"]] {
        let (password, warning) = generate(weak);
        assert!(!password.is_empty());
        assert!(warning.contains("warning"), "{warning}");
        assert!(!warning.contains(password.trim_end()), "{warning}");
    }
}

#[test]
fn e2e_totp() {
    let home = Home::with(|session| {
        add(session, &mail());
        add(session, &note("Plain"));
    });
    let before = now();
    let shown = home.ok(&["totp", "Mail"]);
    assert!(shows_code(&shown, before), "{shown}");
    assert!(!shown.contains(TOTP), "{shown}");
    let (code, shown) = home.run(&["totp", "Plain"]);
    assert_eq!(code, 1, "{shown}");
    assert!(shown.contains("no TOTP secret"), "{shown}");

    // Which item it was is said, but not where a script reads the code.
    let file = home.tmp.path().join("stdout");
    let mut term = home.script(r#"exec "$0" totp Mail > "$1""#, &[file.to_str().unwrap()]);
    term.answer(ASK_PASSWORD, PASSWORD);
    let (_, shown) = term.finish();
    assert!(
        shown.contains("“Mail” (“alice”, vault “Personal”)"),
        "{shown}"
    );
    let stdout = fs::read_to_string(file).unwrap();
    assert_eq!(stdout.len(), 7, "{stdout}");
    assert!(
        stdout.trim_end().bytes().all(|b| b.is_ascii_digit()),
        "{stdout}"
    );
}

#[test]
fn e2e_incomplete_init_message() {
    for name in [
        "secret-key",
        "vault.db-wal",
        "vault.db-shm",
        "vault.db-journal",
    ] {
        let home = Home::empty();
        let mut dir = home.data();
        dir.create_secure().unwrap();
        let left = dir.root.join(name);
        fs::write(&left, "x").unwrap();
        fs::set_permissions(&left, fs::Permissions::from_mode(0o600)).unwrap();
        for command in ["list", "init"] {
            // Before asking for a password.
            let output = home.plain(&[command]);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(7), "{stderr}");
            assert!(stderr.contains(left.to_str().unwrap()), "{stderr}");
            assert!(stderr.contains("backup"), "{stderr}");
            assert!(!stderr.contains("tamper"), "{stderr}");
        }
        assert_eq!(fs::read_to_string(&left).unwrap(), "x");
    }
}

/// A journal next to an existing database: what to do is shown in full.
#[test]
fn e2e_leftover_journal_message() {
    let home = with_mail();
    let journal = home.root().join("vault.db-journal");
    fs::write(&journal, "x").unwrap();
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).unwrap();
    let (code, shown) = home.start(&["list"]).finish();
    assert_eq!(code, 1, "{shown}");
    let advice = format!("unexpected journal {}: move it away", journal.display());
    assert!(shown.contains(&advice), "{shown}");
}

/// Nothing that these say may lead to overwriting data.
#[test]
fn e2e_unusable_database() {
    let home = with_mail();
    let path = home.data().db_path();
    let good = fs::read(&path).unwrap();
    let check = |bytes: &[u8], expected: i32, parts: &[&str]| {
        fs::write(&path, bytes).unwrap();
        for command in ["list", "init"] {
            // Before asking for a password.
            let output = home.plain(&[command]);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(expected), "{command}: {stderr}");
            for part in parts {
                assert!(stderr.contains(part), "{command}: {stderr}");
            }
            assert!(!stderr.contains("already a vault"), "{command}: {stderr}");
        }
        assert_eq!(fs::read(&path).unwrap(), bytes);
    };
    let damaged = ["Vault integrity check failed: ", "aside and KEEP it"];
    check(&[b'x'; 8192], 4, &damaged);
    check(b"", 7, &["is empty", "backup"]);

    // Another schema version.
    let key = b"schema_version\0\0\0";
    let at = good.windows(key.len()).position(|w| w == key).unwrap();
    let mut newer = good.clone();
    newer[at + key.len()] = 2;
    check(
        &newer,
        1,
        &["made by another version of mpass; update mpass"],
    );

    // A database of ours without an account.
    let empty = home.tmp.path().join("empty.db");
    drop(Store::create(&empty).unwrap());
    check(&fs::read(&empty).unwrap(), 7, &["is empty", "backup"]);

    fs::write(&path, good).unwrap();
    assert!(home.ok(&["list"]).contains("Mail"));
}

/// `mpass list | head -1` and the like.
#[test]
fn e2e_closed_pipe_is_quiet() {
    let home = with_mail();
    let script = r#"{ "$0" "$@"; echo "status $?" >&2; } | true"#;
    for args in [&["list"][..], &["show", "Mail"], &["totp", "Mail"]] {
        let mut term = home.script(script, args);
        term.answer(ASK_PASSWORD, PASSWORD);
        let (_, shown) = term.finish();
        assert!(shown.contains("status 0"), "{shown}");
        assert!(!shown.contains("panicked"), "{shown}");
        assert!(!shown.contains("error"), "{shown}");
    }
    let mut child = home
        .command(MPASS, &["--help"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stderr, b"");
}

/// Output that is really lost is an error; a change that was made is not.
#[test]
fn e2e_full_disk() {
    let home = with_mail();
    let mut term = home.script(r#"exec "$0" list > /dev/full"#, &[]);
    term.answer(ASK_PASSWORD, PASSWORD);
    let (code, shown) = term.finish();
    assert_eq!(code, 1, "{shown}");
    let mut term = home.script(r#"exec "$0" vault create Work > /dev/full"#, &[]);
    term.answer(ASK_PASSWORD, PASSWORD);
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(home.ok(&["vault", "list"]).contains("Work"));
}

/// Answers that leave everything but the title of [`mail`] as it is.
fn change_title(term: &mut Term, title: &str) {
    term.answers(&[
        ("Title [Mail]", title),
        ("Username [alice]", ""),
        ("New password", ""),
        ("New web address", ""),
        ("New TOTP secret", ""),
        ("Notes (Enter", ""),
        ("Field “pin”", ""),
        ("Field “plan”", ""),
        ("Add a custom field? [y/N]", ""),
    ]);
}

#[test]
fn e2e_edit_keeps_what_is_not_changed() {
    let home = with_mail();
    let mut term = home.start(&["edit", "Mail"]);
    term.answer(ASK_PASSWORD, PASSWORD);
    change_title(&mut term, "Post");
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    let expected = ItemV1 {
        title: "Post".to_owned(),
        ..mail()
    };
    assert_item(&home, "Post", &expected);
}

/// The same keys mean the same for every part of an item, and are named.
#[test]
fn e2e_edit_enter_keeps_and_dash_removes() {
    let home = with_mail();
    let mut term = home.start(&["edit", "Mail"]);
    term.answers(&[
        (ASK_PASSWORD, PASSWORD),
        // An item needs a title.
        ("Enter keeps it; it cannot be removed", "-"),
        ("Enter keeps it; it cannot be removed", ""),
        ("Enter keeps it, - removes it", ""),
        // Only spaces are nothing, too.
        ("Enter keeps the present one, - removes it", "  "),
    ]);
    // The present ones are listed before.
    term.wait_for("  https://mail.example");
    term.answers(&[
        (
            "Enter keeps the present ones, - removes them all, an address replaces them all",
            "",
        ),
        ("Enter keeps the present one, - removes it", ""),
        ("Enter keeps them, - removes them, c replaces them all", "c"),
        // Nothing instead of the notes does not remove them.
        (ASK_NOTES, "\x04"),
        (
            "“pin” (Enter keeps it, - removes it, c changes its value)",
            "c",
        ),
        ("Enter keeps the present one, - removes the field", ""),
        (
            "“plan” (Enter keeps it, - removes it, c changes its value)",
            "c",
        ),
        ("Enter keeps the present one, - removes the field", ""),
        ("Add a custom field? [y/N]", ""),
    ]);
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("Nothing changed"), "{shown}");
    assert_item(&home, "Mail", &mail());

    let mut term = home.start(&["edit", "Mail"]);
    term.answers(&[
        (ASK_PASSWORD, PASSWORD),
        ("Title [Mail]", ""),
        ("Username", "-"),
        ("New password", "-"),
        ("New web address", "-"),
        ("New TOTP", "-"),
        ("Notes (Enter", "-"),
        ("“pin”", "-"),
        ("“plan”", "c"),
        ("New value", "-"),
        ("Add a custom field? [y/N]", ""),
    ]);
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    // Right after the answer, and not only at the end.
    for (what, next) in [
        ("password", "Present web addresses"),
        ("TOTP secret", "Notes (Enter"),
        ("notes", "Field “pin”"),
        ("field “pin”", "Field “plan”"),
        ("field “plan”", "Add a custom field?"),
    ] {
        let said = format!("The {what} will be removed when you save.\r\n{next}");
        assert!(shown.contains(&said), "{what}: {shown}");
    }
    let bare = ItemV1 {
        title: "Mail".to_owned(),
        kind: ItemKind::Login {
            username: String::new(),
            password: secret(""),
            urls: Vec::new(),
            totp: None,
        },
        notes: secret(""),
        fields: Vec::new(),
    };
    assert_item(&home, "Mail", &bare);

    // Where there is nothing to remove, it is no value either.
    let mut term = home.start(&["edit", "Mail"]);
    term.answers(&[
        (ASK_PASSWORD, PASSWORD),
        ("Title [Mail]", ""),
        ("Username (Enter or - for none)", "-"),
        (
            "Password (not shown as you type; Enter or - for none)",
            " - ",
        ),
        ("Web address (Enter or - for none)", "-"),
        (
            "TOTP secret or otpauth:// link (not shown; Enter or - for none)",
            "-",
        ),
        ("Add notes? [y/N]", ""),
        ("Add a custom field? [y/N]", ""),
    ]);
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("Nothing changed"), "{shown}");
    assert!(!shown.contains("will be removed"), "{shown}");

    let mut term = home.start(&["edit", "Mail"]);
    term.answers(&[
        (ASK_PASSWORD, PASSWORD),
        ("Title [Mail]", ""),
        ("Username", ""),
        ("Password", ""),
        ("Web address", "https://a.example"),
        ("Another web address (Enter or - for no more)", "-"),
        ("TOTP", ""),
        ("Add notes? [y/N]", ""),
        ("Add a custom field? [y/N]", "y"),
        ("Field name: ", "hidden"),
        ("Hide its value? [Y/n]", ""),
        ("Enter or - leaves it empty", "-"),
        ("Add a custom field? [y/N]", "y"),
        ("Field name: ", "open"),
        ("Hide its value? [Y/n]", "n"),
        ("Enter or - leaves it empty", "-"),
        ("Add a custom field? [y/N]", ""),
    ]);
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    let ItemV1 { kind, fields, .. } = home.item("Mail");
    let ItemKind::Login { urls, .. } = kind else {
        panic!("no login");
    };
    assert_eq!(urls, ["https://a.example"]);
    assert_eq!(fields.len(), 2);
    assert!(fields.iter().all(|field| field.value.is_empty()));
}

/// Two lines that cannot be accepted among good ones, some of which look like
/// answers, or like the end.
const PASTE: &str = "one\n\nBBBB\x1b[A 2\n.\ny\ny\n\nCC\x07C\n.\nthree\n";
/// What is stored of it.
const PASTED: &str = "one\n\n.\ny\ny\n\n.\nthree";
const ASK_KEEP: &str = "2 lines were left out (3 and 8). Keep the notes without them? [y/N] ";

/// `edit` of [`mail`] up to the notes, which are to be replaced.
fn edit_notes(term: &mut Term) {
    term.answers(&[
        (ASK_PASSWORD, PASSWORD),
        ("Title [Mail]", ""),
        ("Username", ""),
        ("New password", ""),
        ("New web address", ""),
        ("New TOTP", ""),
        ("Notes (Enter", "c"),
    ]);
    term.wait_for(ASK_NOTES);
}

/// Pasted text is complete and answers nothing, however slowly it arrives, and
/// nothing of it is left for whatever reads the terminal next.
#[test]
fn e2e_pasted_notes_arrive_whole_at_any_speed() {
    // More than the terminal holds at once.
    let long = "y\n.\n\nsome text\n".repeat(1500);
    let next = r#""$0" "$@"; echo "status $?"; echo next; read x; echo "got<$x>""#;
    for (text, size, gap) in [
        ("", 2, 1),
        ("", 40, 2),
        (long.as_str(), 1024, 10),
        (long.as_str(), usize::MAX, 0),
    ] {
        let (typed, stored) = (format!("{PASTE}{text}"), format!("{PASTED}\n{text}"));
        let stored = stored.trim_end_matches('\n');
        let gap = Duration::from_millis(gap);
        for edit in [false, true] {
            let home = with_mail();
            let (args, title) = if edit {
                (["edit", "Mail"], "Mail")
            } else {
                (["add", "note"], "O'Brien")
            };
            let mut term = home.script(next, &args);
            if edit {
                edit_notes(&mut term);
            } else {
                term.answers(&[(ASK_PASSWORD, PASSWORD), ("Title: ", title)]);
                term.wait_for(ASK_NOTES);
            }
            term.paste(typed.as_bytes(), size, gap);
            term.type_in(b"\x04");
            term.wait_for(r"Line 3, “BBBB\u{1b}[A 2”, was left out: the input holds a control");
            term.wait_for(r"Line 8, “CC\u{7}C”, was left out: ");
            term.answer(ASK_KEEP, "y");
            if edit {
                term.answers(&[("“pin”", ""), ("“plan”", "")]);
            }
            term.answer("Add a custom field? [y/N]", "");
            term.wait_for("status 0");
            term.answer("next", "mine");
            let (_, shown) = term.finish();
            assert!(shown.contains("got<mine>"), "{shown}");
            // No question was answered but by the test.
            assert_eq!(shown.matches("[y/N] ").count(), 2, "{shown}");
            let item = home.item(title);
            assert_eq!(*item.notes, stored, "{size} {edit}");
            if edit {
                let notes = item.notes.clone();
                assert_item(&home, "Mail", &ItemV1 { notes, ..mail() });
            }
        }
    }
}

/// Lines that were left out can be typed again; until the user agrees, `edit`
/// changes nothing.
#[test]
fn e2e_lines_left_out_can_be_typed_again() {
    let home = Home::with(|_| {});
    let mut term = home.start(&["add", "note"]);
    term.answers(&[(ASK_PASSWORD, PASSWORD), ("Title: ", "Wifi")]);
    term.wait_for(ASK_NOTES);
    term.type_in(PASTE.as_bytes());
    term.type_in(b"\x04");
    term.answer(ASK_KEEP, "");
    term.wait_for("Go on typing");
    // One of the two is not enough. The other has no line end.
    term.type_in(b"BBBB 2\n\x04");
    term.answer(ASK_KEEP, "n");
    term.wait_for("Go on typing");
    term.type_in(b"CCC\x04\x04");
    term.answer("Add a custom field? [y/N]", "");
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    assert_eq!(shown.matches(ASK_KEEP).count(), 2, "{shown}");
    let expected = format!("{PASTED}\nBBBB 2\nCCC");
    assert_eq!(*home.item("Wifi").notes, expected);

    let home = with_mail();
    let mut term = home.start(&["edit", "Mail"]);
    edit_notes(&mut term);
    term.type_in(PASTE.as_bytes());
    term.type_in(b"\x04");
    term.wait_for(ASK_KEEP);
    term.type_in(b"\x03");
    let (code, shown) = term.finish();
    assert_eq!(code, 1, "{shown}");
    assert_item(&home, "Mail", &mail());
}

/// The paste ends in the middle of a line, so what is typed next would join it,
/// if the user were told of the refused line before the notes end.
#[test]
fn e2e_retyped_line_does_not_join_an_unfinished_one() {
    for edit in [false, true] {
        let home = with_mail();
        let mut term = if edit {
            let mut term = home.start(&["edit", "Mail"]);
            edit_notes(&mut term);
            term
        } else {
            let mut term = home.start(&["add", "note"]);
            term.answers(&[(ASK_PASSWORD, PASSWORD), ("Title: ", "Wifi")]);
            term.wait_for(ASK_NOTES);
            term
        };
        term.type_in(b"one\nBBBB\x1b[A 2\ntwo");
        term.type_in(b"\x04\x04");
        term.wait_for("1 line was left out (2). Keep the notes without it? [y/N] ");
        // Only after the last line was ended, and so not in the middle of it.
        assert!(term.shown().contains("two\r\nLine 2, "), "{}", term.shown());
        term.type_in(b"n\n");
        term.wait_for("A line that you type again goes at the end.");
        term.wait_for("Ctrl-C cancels.\r\n");
        term.type_in(b"BBBB 2\n\x04");
        if edit {
            term.answers(&[("“pin”", ""), ("“plan”", "")]);
        }
        term.answer("Add a custom field? [y/N]", "");
        let (code, shown) = term.finish();
        assert_eq!(code, 0, "{shown}");
        let title = if edit { "Mail" } else { "Wifi" };
        assert_eq!(*home.item(title).notes, "one\ntwo\nBBBB 2");
    }
}

/// Ctrl-D once too often, after notes that end in a line end, neither answers
/// the next question nor throws the notes away.
#[test]
fn e2e_one_ctrl_d_too_many_is_harmless() {
    let home = with_mail();
    let mut term = home.start(&["add", "note"]);
    term.answers(&[(ASK_PASSWORD, PASSWORD), ("Title: ", "Wifi")]);
    term.wait_for(ASK_NOTES);
    // At once, so that some come before the question, and some later.
    term.type_in(b"one\ntwo\x1b\n\x04\x04\x04");
    term.wait_for("Keep the notes without it? [y/N] ");
    term.type_in(b"\x04");
    term.wait_for(YES_OR_NO);
    term.answer("Keep the notes without it? [y/N] ", "y");
    term.wait_for("Add a custom field? [y/N] ");
    // Also after a letter, which would otherwise be an answer.
    term.type_in(b"y\x04\x04");
    term.wait_for(YES_OR_NO);
    term.answer("Add a custom field? [y/N] ", "");
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    assert_eq!(*home.item("Wifi").notes, "one");

    let mut term = home.start(&["edit", "Mail"]);
    edit_notes(&mut term);
    term.type_in(b"new\n\x04");
    term.wait_for("Field “pin”");
    term.type_in(b"\x04");
    term.wait_for("Please press only Enter, or type - or c; Ctrl-C cancels.");
    term.answers(&[("Field “pin”", ""), ("Field “plan”", "")]);
    term.wait_for("Add a custom field? [y/N] ");
    term.type_in(b"\x04");
    term.wait_for(YES_OR_NO);
    term.answer("Add a custom field? [y/N] ", "");
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    let expected = ItemV1 {
        notes: secret("new"),
        ..mail()
    };
    assert_item(&home, "Mail", &expected);

    // Not the default of a question, whatever it is, but where a value is
    // asked for, it still cancels.
    let mut term = home.start(&["rm", "Mail"]);
    term.answer(ASK_PASSWORD, PASSWORD);
    term.wait_for("? [y/N] ");
    term.type_in(b"\x04");
    term.wait_for(YES_OR_NO);
    term.answer("? [y/N] ", "n");
    assert_eq!(term.finish().0, 1);
    let mut term = home.start(&["add", "note"]);
    term.answer(ASK_PASSWORD, PASSWORD);
    term.wait_for("Title: ");
    term.type_in(b"\x04");
    let (code, shown) = term.finish();
    assert_eq!(code, 1, "{shown}");
    assert!(shown.ends_with("mpass: cancelled\r\n"), "{shown}");
}

/// Each of these keys stops the notes at once.
#[test]
fn e2e_notes_can_be_cancelled() {
    let home = Home::with(|_| {});
    for keys in [b"line\n\x03", b"half \x03", b"line\n\x1c", b"half \x1c"] {
        let mut term = home.start(&["add", "note"]);
        term.answers(&[(ASK_PASSWORD, PASSWORD), ("Title: ", "Wifi")]);
        term.wait_for(ASK_NOTES);
        term.type_in(keys);
        let (code, shown) = term.finish();
        assert_eq!(code, 1, "{shown}");
        assert!(shown.ends_with("mpass: cancelled\r\n"), "{shown}");
    }
    assert_eq!(home.session().list_items(None, None).unwrap(), []);
}

/// The terminal goes away while notes are typed, or at a question after them.
/// Its end is neither that of the notes nor an answer, nor a reason to ask again,
/// even if the signal for it is ignored.
#[test]
fn e2e_hang_up_saves_nothing() {
    let notes: &[&[(&str, &str)]] = &[
        &[(ASK_NOTES, "")],
        &[(ASK_NOTES, "new\n")],
        &[(ASK_NOTES, "new\nhalf")],
        &[(ASK_NOTES, "new\nhalf\x04")],
        &[(ASK_NOTES, "bad\x1b\n\x04"), ("[y/N] ", "")],
        &[(ASK_NOTES, "bad\x1b\n\x04"), ("[y/N] ", "y")],
        &[
            (ASK_NOTES, "bad\x1b\n\x04"),
            ("[y/N] ", "\x04"),
            (YES_OR_NO, ""),
        ],
    ];
    let edit = [
        ("Title", "\n"),
        ("Username", "\n"),
        ("New password", "\n"),
        ("New web", "\n"),
        ("New TOTP", "\n"),
        ("Notes (Enter", "c\n"),
    ];
    for last in notes {
        hang_up(&["edit", "Mail"], &[&edit, *last].concat());
        hang_up(&["add", "note"], &[&[("Title: ", "New\n")], *last].concat());
    }
    let done = (ASK_NOTES, "new\n\x04");
    for typed in ["", "\x04", "half"] {
        let field = [done, ("Field “pin”", typed)];
        hang_up(&["edit", "Mail"], &[&edit[..], &field].concat());
        let more = [("Title: ", "New\n"), done, ("custom field?", typed)];
        hang_up(&["add", "note"], &more);
        hang_up(&["rm", "Mail"], &[("? [y/N] ", typed)]);
    }
}

/// Runs a command on a terminal, answers its questions, and closes the terminal.
fn hang_up(command: &[&str], answers: &[(&str, &str)]) {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    let home = with_mail();
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
    let master = openpt(flags).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let path = ptsname(&master, Vec::new()).unwrap();
    let slave = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(i32::try_from(OpenptFlags::NOCTTY.bits()).unwrap())
        .open(path.to_str().unwrap())
        .unwrap();
    let (stdout, stderr) = (home.tmp.path().join("out"), home.tmp.path().join("err"));
    let script = r#"trap "" HUP; exec "$0" "$@""#;
    let args = [&["--ctty", "sh", "-c", script, MPASS], command].concat();
    let mut child = home
        .command("setsid", &args)
        .stdin(slave)
        .stdout(fs::File::create(stdout).unwrap())
        .stderr(fs::File::create(&stderr).unwrap())
        .spawn()
        .unwrap();
    let mut master = fs::File::from(master);
    let mut seen = String::new();
    let password = (ASK_PASSWORD, format!("{PASSWORD}\n"));
    let password = [(password.0, password.1.as_str())];
    for (prompt, reply) in password.iter().chain(answers) {
        let mut buf = [0; 4096];
        while !seen.contains(prompt) {
            let n = master.read(&mut buf).unwrap();
            seen.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        seen.clear();
        master.write_all(reply.as_bytes()).unwrap();
    }
    // The last reply has been read, or not: neither may matter.
    drop(master);
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if start.elapsed() > Duration::from_secs(20) {
            child.kill().unwrap();
            panic!("still running: {command:?} {answers:?}");
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let error = fs::read_to_string(&stderr).unwrap();
    let cancelled = status.code() == Some(1) && error == "mpass: cancelled\n";
    // If a new question was about to begin, there is no terminal for it.
    let no_tty = status.code() == Some(8) && error == format!("{NO_TTY}\n");
    assert!(
        cancelled || no_tty,
        "{command:?} {answers:?}: {status} {error}"
    );
    assert_item(&home, "Mail", &mail());
    assert_eq!(home.session().list_items(None, None).unwrap().len(), 1);
}

/// Another program changes or deletes the item while the user is asked.
#[test]
fn e2e_change_by_another_is_not_overwritten() {
    let home = with_mail();
    let mut other = home.session();
    let id = other.resolve_item("Mail").unwrap();
    let theirs = ItemV1 {
        notes: secret("theirs"),
        ..mail()
    };

    let mut term = home.start(&["edit", "Mail"]);
    term.answer(ASK_PASSWORD, PASSWORD);
    term.wait_for("Title [Mail]");
    other.update_item(id, 1, &theirs).unwrap();
    term.at = 0;
    change_title(&mut term, "Post");
    let (code, shown) = term.finish();
    assert_eq!(code, 6, "{shown}");
    assert!(
        shown.contains(
            "mpass: “Mail” was changed by another mpass while you were editing; nothing was \
             saved. Look at it and try again."
        ),
        "{shown}"
    );
    assert_item(&home, "Mail", &theirs);

    let mut term = home.start(&["rm", "Mail"]);
    term.answer(ASK_PASSWORD, PASSWORD);
    term.wait_for("[y/N] ");
    other.update_item(id, 2, &mail()).unwrap();
    term.type_in(b"y\n");
    let (code, shown) = term.finish();
    assert_eq!(code, 6, "{shown}");
    assert!(shown.contains("nothing was deleted"), "{shown}");
    assert_item(&home, "Mail", &mail());

    for with_vault in [false, true] {
        let home = with_mail();
        let mut other = home.session();
        let id = other.resolve_item("Mail").unwrap();
        let mut term = home.start(&["edit", "Mail"]);
        term.answer(ASK_PASSWORD, PASSWORD);
        term.wait_for("Title [Mail]");
        other.delete_item(id, 1).unwrap();
        if with_vault {
            let vault = other.list_vaults().unwrap()[0].0;
            other.delete_vault(vault, 1).unwrap();
        }
        term.at = 0;
        change_title(&mut term, "Post");
        let (code, shown) = term.finish();
        assert_eq!(code, 5, "{shown}");
        assert!(shown.contains("nothing was saved"), "{shown}");
        assert_eq!(shown.contains("item and its vault"), with_vault, "{shown}");
    }

    let home = Home::with(|_| {});
    let mut other = home.session();
    let mut term = home.start(&["add", "note"]);
    term.answer(ASK_PASSWORD, PASSWORD);
    term.wait_for("Title: ");
    let vault = other.list_vaults().unwrap()[0].0;
    other.delete_vault(vault, 1).unwrap();
    term.type_in(b"Wifi\n");
    term.answers(&[(ASK_NOTES, "\x04"), ("Add a custom field?", "")]);
    let (code, shown) = term.finish();
    assert_eq!(code, 5, "{shown}");
    assert!(shown.contains("vault was deleted"), "{shown}");
    assert!(shown.contains("nothing was saved"), "{shown}");
}

/// While the vault is busy, what was typed can still be saved later.
#[test]
fn e2e_busy_save_can_be_tried_again() {
    let home = with_mail();
    let mut term = home.start(&["edit", "Mail"]);
    term.answer(ASK_PASSWORD, PASSWORD);
    term.wait_for("Title [Mail]");
    term.at = 0;
    let mut store = Store::open(&home.data().db_path()).unwrap();
    // Holds the write lock until the program has given up twice.
    store
        .tx(|_| {
            change_title(&mut term, "Post");
            term.answer("Try again? [Y/n]", "y");
            term.wait_for("Try again? [Y/n]");
            Ok(())
        })
        .unwrap();
    term.type_in(b"\n");
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    assert_eq!(home.item("Post").title, "Post");

    let mut term = home.start(&["edit", "Post"]);
    term.answer(ASK_PASSWORD, PASSWORD);
    term.wait_for("Title [Post]");
    term.at = 0;
    store
        .tx(|_| {
            term.answers(&[
                ("Title [Post]", "Mail"),
                ("Username", ""),
                ("New password", ""),
            ]);
            term.answers(&[
                ("New web address", ""),
                ("New TOTP", ""),
                ("Notes (Enter", ""),
            ]);
            term.answers(&[("“pin”", ""), ("“plan”", ""), ("Add a custom field?", "")]);
            term.answer("Try again? [Y/n]", "n");
            term.wait_for("mpass: the vault is busy; nothing was saved\r\n");
            Ok(())
        })
        .unwrap();
    assert_eq!(term.finish().0, 6);
    assert_eq!(home.item("Post").title, "Post");
}

/// Another program changes the vault while the user is asked about it.
#[test]
fn e2e_vault_delete_notices_a_change() {
    type Change = fn(&mut Session, VaultId);
    let changes: [(Change, i32, &str, bool); 3] = [
        (
            |other, id| other.rename_vault(id, "Taxes").unwrap(),
            6,
            "was renamed by another mpass meanwhile; nothing was deleted.",
            true,
        ),
        (
            |other, id| assert!(other.add_item(id, &note("New")).is_ok()),
            6,
            "another mpass has just added an item to vault",
            true,
        ),
        (
            |other, id| other.delete_vault(id, 1).unwrap(),
            5,
            "the vault was already deleted by another mpass",
            false,
        ),
    ];
    for (change, expected, message, kept) in changes {
        let home = Home::with(|session| {
            session.create_vault("Work").unwrap();
        });
        let mut other = home.session();
        let id = other.list_vaults().unwrap()[1].0;
        let mut term = home.start(&["vault", "delete", "Work"]);
        term.answer(ASK_PASSWORD, PASSWORD);
        term.wait_for("“Work”? [y/N] ");
        change(&mut other, id);
        term.type_in(b"y\n");
        let (code, shown) = term.finish();
        assert_eq!(code, expected, "{shown}");
        assert!(shown.contains(message), "{shown}");
        let vaults = other.list_vaults().unwrap();
        assert_eq!(vaults.iter().any(|vault| vault.0 == id), kept);
    }
}

/// The id comes first, where no title can put another one.
#[test]
fn e2e_items_of_the_same_title_are_told_apart() {
    let home = Home::with(|session| {
        add(session, &mail());
        let work = session.create_vault("Work").unwrap();
        session.add_item(work, &mail()).unwrap();
    });
    let items = home.session().list_items(None, Some("Mail")).unwrap();
    let vaults = home.session().list_vaults().unwrap();
    let line = |n: usize| {
        let vault = vaults
            .iter()
            .find(|vault| vault.0 == items[n].vault)
            .unwrap();
        let id = items[n].id.to_string();
        format!("{} “Mail” (“alice”, vault “{}”)", &id[..8], vault.1)
    };
    let (code, shown) = home.run(&["rm", "Mail"]);
    assert_eq!(code, 5, "{shown}");
    for n in [0, 1] {
        assert!(shown.contains(&format!("\r\n  {}\r\n", line(n))), "{shown}");
    }

    // The second pretends to be the first, and hides the rest of the line.
    let first = items[0].id.to_string();
    let title = format!("Mail ({}){}", &first[..8], " ".repeat(200));
    let forged = ItemV1 {
        title: title.clone(),
        ..mail()
    };
    let second = items[1].id;
    home.session().update_item(second, 1, &forged).unwrap();
    let second = second.to_string();
    let mut term = home.start(&["rm", &second[..8]]);
    term.answer(ASK_PASSWORD, PASSWORD);
    term.wait_for("? [y/N] ");
    let question = format!("Delete {} “Mail ({})", &second[..8], &first[..8]);
    assert!(term.shown().contains(&question), "{}", term.shown());
    let end = "\u{2026}” [shortened] (“alice”, vault “";
    assert!(term.shown().contains(end), "{}", term.shown());
    assert!(!term.shown().contains(&" ".repeat(40)), "{}", term.shown());
    term.type_in(b"n\n");
    assert_eq!(term.finish().0, 1);

    let shown = home.ok(&["show", &first[..8]]);
    let start = format!(
        "Id:        {}\r\nTitle:     Mail\r\nUsername:  alice\r\nVault:",
        &first[..8]
    );
    assert!(shown.contains(&start), "{shown}");
}

#[test]
fn e2e_add_names_its_vault() {
    let home = Home::with(|session| {
        session.create_vault("-Y").unwrap();
        let personal = session.list_vaults().unwrap().pop().unwrap();
        assert_eq!(personal.1, "Personal");
        session.rename_vault(personal.0, "Home").unwrap();
    });
    for vault in ["-Y", "Home"] {
        let mut term = home.start(&["add", "login", "--vault", vault]);
        term.answer(ASK_PASSWORD, PASSWORD);
        term.wait_for("Adding to vault ");
        term.wait_for(&format!("“{vault}”"));
        term.answers(&[
            ("Title: ", "Shop"),
            ("Username", ""),
            ("Password (not", ""),
            ("Web address", ""),
            ("TOTP secret", ""),
            ("Add notes? [y/N]", ""),
            ("Add a custom field? [y/N]", ""),
        ]);
        let (code, shown) = term.finish();
        assert_eq!(code, 0, "{shown}");
        assert!(shown.contains("No password was stored"), "{shown}");
        assert!(home.ok(&["list", "--vault", vault]).contains("Shop"));
    }
    let (code, shown) = home.run(&["add", "note"]);
    assert_eq!(code, 1, "{shown}");
    assert!(shown.contains("none is called “Personal”"), "{shown}");
    for part in ["“-Y”", "“Home”"] {
        assert!(shown.contains(part), "{shown}");
    }
}

/// The advice in an empty listing works.
#[test]
fn e2e_empty_listing_says_what_to_do() {
    let home = Home::with(|session| {
        session.create_vault("Work").unwrap();
    });
    let shown = home.ok(&["list"]);
    assert!(shown.contains("`mpass add login`"), "{shown}");
    let mut session = home.session();
    let vaults = session.list_vaults().unwrap();
    let work = vaults[1].0.to_string();
    let shown = home.ok(&["list", "--vault", "Work"]);
    let advice = format!("`mpass add login --vault {}`", &work[..8]);
    assert!(shown.contains(&advice), "{shown}");
    // The only vault left is used, whatever its name; of several it is not.
    session.delete_vault(vaults[0].0, 1).unwrap();
    assert!(home.ok(&["list"]).contains("`mpass add login`"));
    let more = session.create_vault("Home").unwrap();
    assert!(
        home.ok(&["list"])
            .contains("`mpass add login --vault VAULT`")
    );
    session.delete_vault(more, 1).unwrap();
    session.delete_vault(vaults[1].0, 1).unwrap();
    assert!(home.ok(&["list"]).contains("`mpass vault create NAME`"));
}

const NEW_PASSWORD: &str = "another good password";
const PASSPHRASE: &str = "quite a long passphrase";
const ASK_NEW_PASSWORD: &str = "New master password (at least 12 characters): ";
const ASK_PASSPHRASE: &str = "Export passphrase (at least 12 characters): ";
const AGAIN: &str = "Type it again: ";
const PHRASE: &str = "I understand this file is not encrypted";
const ASK_PHRASE: &str = "is not encrypted\r\n> ";
const CHANGING: &str = "Changing the master password";

/// Whether `password` is the master password.
fn unlocks(home: &Home, password: &str) -> bool {
    Session::unlock(&home.data(), &SecretString::from(password)).is_ok()
}

#[test]
fn e2e_passwd_then_unlock() {
    let home = with_mail();
    let mut term = home.start(&["passwd"]);
    term.answer(ASK_PASSWORD, "not my password");
    let (code, shown) = term.finish();
    assert_eq!(code, 2, "{shown}");
    assert!(shown.contains(WRONG_PASSWORD), "{shown}");

    let mut term = home.start(&["passwd"]);
    term.answers(&[
        (ASK_PASSWORD, PASSWORD),
        // Mistakes are explained and asked again.
        (ASK_NEW_PASSWORD, "short"),
        (ASK_NEW_PASSWORD, NEW_PASSWORD),
        (AGAIN, "another good passwort"),
        (ASK_NEW_PASSWORD, NEW_PASSWORD),
        (AGAIN, NEW_PASSWORD),
    ]);
    // Too late to cancel: the user must learn how it ends.
    term.wait_for(CHANGING);
    term.type_in(b"\x03\x1c\x1a");
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(
        shown.contains("\nYour new master password is now in effect.\r\nMake a new backup, then"),
        "{shown}"
    );
    assert!(shown.contains("too short") && shown.contains("do not match"));
    assert!(!shown.contains(NEW_PASSWORD) && !shown.contains(PASSWORD));

    let (code, shown) = home.run(&["list"]);
    assert_eq!(code, 2, "{shown}");
    let mut term = home.start(&["show", "Mail", "--reveal"]);
    term.answer(ASK_PASSWORD, NEW_PASSWORD);
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("pw-SECRET"), "{shown}");
}

/// Wherever standard output goes, the user learns which password is valid.
#[test]
fn e2e_passwd_with_a_full_disk_as_output() {
    let home = with_mail();
    let mut term = home.script(r#"exec "$0" passwd > /dev/full 2>&1"#, &[]);
    term.answers(&[
        (ASK_PASSWORD, PASSWORD),
        (ASK_NEW_PASSWORD, NEW_PASSWORD),
        (AGAIN, NEW_PASSWORD),
    ]);
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("is now in effect."), "{shown}");
    assert!(unlocks(&home, NEW_PASSWORD));
}

#[test]
fn e2e_passwd_cancelled_says_nothing_changed() {
    let home = with_mail();
    let mut term = home.start(&["passwd"]);
    term.answer(ASK_PASSWORD, PASSWORD);
    term.wait_for(ASK_NEW_PASSWORD);
    term.type_in(b"\x03");
    let (code, shown) = term.finish();
    assert_eq!(code, 1, "{shown}");
    assert!(
        shown.contains(
            "mpass: This command changed nothing. Your old password is still valid. Reason: \
             cancelled\r\n"
        ),
        "{shown}"
    );
    assert!(unlocks(&home, PASSWORD));
}

#[test]
fn e2e_passwd_busy_says_nothing_changed() {
    let home = with_mail();
    let mut term = home.start(&["passwd"]);
    term.answers(&[(ASK_PASSWORD, PASSWORD), (ASK_NEW_PASSWORD, NEW_PASSWORD)]);
    let mut store = Store::open(&home.data().db_path()).unwrap();
    // Holds the write lock until the program has given up.
    store
        .tx(|_| {
            term.answer(AGAIN, NEW_PASSWORD);
            term.wait_for(
                "mpass: Nothing changed. Your old password is still valid. Try again.\r\n",
            );
            Ok(())
        })
        .unwrap();
    let (code, shown) = term.finish();
    assert_eq!(code, 6, "{shown}");
    assert!(unlocks(&home, PASSWORD));
    assert!(!unlocks(&home, NEW_PASSWORD));
}

#[test]
fn e2e_passwd_notices_another_change() {
    let home = with_mail();
    let mut term = home.start(&["passwd"]);
    term.answer(ASK_PASSWORD, PASSWORD);
    term.wait_for(ASK_NEW_PASSWORD);
    let theirs = "chosen by the other one";
    let _ = home
        .session()
        .change_password(&SecretString::from(PASSWORD), &SecretString::from(theirs))
        .unwrap();
    term.type_in(format!("{NEW_PASSWORD}\n").as_bytes());
    term.answer(AGAIN, NEW_PASSWORD);
    let (code, shown) = term.finish();
    assert_eq!(code, 6, "{shown}");
    assert!(
        shown.contains(
            "mpass: This command changed nothing. The account was changed meanwhile, most \
             likely by another `mpass passwd`. Check which password unlocks.\r\n"
        ),
        "{shown}"
    );
    assert!(!shown.contains("still valid"), "{shown}");
    assert!(unlocks(&home, theirs));
}

/// Where to export to, in the test's own directory, as an argument.
fn target(home: &Home, name: &str) -> (PathBuf, String) {
    let path = home.tmp.path().join(name);
    let text = path.to_str().unwrap().to_owned();
    (path, text)
}

fn mode(path: &PathBuf) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

#[test]
fn e2e_export_encrypted() {
    let home = with_mail();
    let (path, file) = target(&home, "backup");
    let mut term = home.start(&["export", "--encrypted", &file]);
    term.answers(&[
        (ASK_PASSWORD, PASSWORD),
        (ASK_PASSPHRASE, "short"),
        // The master password is refused, and another one asked for.
        (ASK_PASSPHRASE, PASSWORD),
        (AGAIN, PASSWORD),
        (ASK_PASSPHRASE, PASSPHRASE),
        (AGAIN, PASSPHRASE),
    ]);
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("too short"), "{shown}");
    assert!(shown.contains("this is your master password"), "{shown}");
    assert!(shown.contains(&format!("Wrote {file}.")), "{shown}");
    assert!(shown.contains("cannot read this file back"), "{shown}");
    assert!(!shown.contains("SECRET"), "{shown}");
    assert_eq!(mode(&path), 0o600);
    let bytes = fs::read(&path).unwrap();
    let vaults = decrypt_export(&bytes, &SecretString::from(PASSPHRASE)).unwrap();
    assert_eq!(vaults.len(), 1);
    assert_eq!(vaults[0].0, "Personal");
    assert_eq!(vaults[0].1.len(), 1);
    assert_eq!(*encode_item(&vaults[0].1[0]), *encode_item(&mail()));
}

#[test]
fn e2e_plaintext_export_requires_phrase() {
    let home = with_mail();
    let (path, file) = target(&home, "plain.json");
    let args = ["export", "--plaintext", &file];
    for (reply, why) in [
        (
            "yes",
            "mpass: Nothing was written. Reason: that is not the sentence",
        ),
        (
            "",
            "mpass: Nothing was written. Reason: that is not the sentence",
        ),
        (&PHRASE.to_lowercase(), "Nothing was written."),
        ("\x04", "mpass: Nothing was written. Reason: cancelled"),
    ] {
        let mut term = home.start(&args);
        term.answers(&[(ASK_PASSWORD, PASSWORD), (ASK_PHRASE, reply)]);
        let (code, shown) = term.finish();
        assert_eq!(code, 1, "{shown}");
        assert!(shown.contains(why), "{shown}");
        assert!(!path.exists(), "{reply}");
    }
    let mut term = home.start(&args);
    term.answers(&[(ASK_PASSWORD, PASSWORD), (ASK_PHRASE, PHRASE)]);
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("It is NOT encrypted"), "{shown}");
    assert!(!shown.contains("SECRET"), "{shown}");
    assert_eq!(mode(&path), 0o600);
    let json = fs::read_to_string(&path).unwrap();
    for part in ["pw-SECRET", r"notes-SECRET\nsecond-SECRET", "pin-SECRET"] {
        assert!(json.contains(part), "{json}");
    }
}

#[test]
fn e2e_export_refuses_existing_file_and_symlink() {
    let home = with_mail();
    let (path, file) = target(&home, "there");
    let (dangling, _) = target(&home, "nowhere");
    let refused = format!("{file} already exists. Choose a new name.");
    for (option, first, reply) in [
        ("--encrypted", ASK_PASSPHRASE, PASSPHRASE),
        ("--plaintext", ASK_PHRASE, PHRASE),
    ] {
        let args = ["export", option, &file];
        let make_file = || fs::write(&path, "mine").unwrap();
        let make_link = || std::os::unix::fs::symlink(&dangling, &path).unwrap();
        for make in [&make_file as &dyn Fn(), &make_link] {
            // Before asking for anything.
            make();
            let output = home.plain(&args);
            assert_eq!(output.status.code(), Some(1));
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(stderr, format!("mpass: {refused}\n"));
            fs::remove_file(&path).unwrap();

            // Also if it appears later.
            let mut term = home.start(&args);
            term.answer(ASK_PASSWORD, PASSWORD);
            term.wait_for(first);
            make();
            term.type_in(format!("{reply}\n").as_bytes());
            if reply == PASSPHRASE {
                term.answer(AGAIN, PASSPHRASE);
            }
            let (code, shown) = term.finish();
            assert_eq!(code, 1, "{shown}");
            let refused = format!("mpass: Nothing was written. Reason: {refused}");
            assert!(shown.contains(&refused), "{shown}");
            if path.is_symlink() {
                assert_eq!(fs::read_link(&path).unwrap(), dangling);
                assert!(!dangling.exists());
            } else {
                assert_eq!(fs::read(&path).unwrap(), b"mine");
            }
            fs::remove_file(&path).unwrap();
        }
    }
}

#[test]
fn e2e_export_refuses_a_missing_folder_and_escapes_names() {
    let home = with_mail();
    let (_, file) = target(&home, "missing\nfolder/file");
    // Before asking for anything. The name cannot fake a line of its own.
    let output = home.plain(&["export", "--encrypted", &file]);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(r"missing\u{a}folder: "), "{stderr}");
    assert!(stderr.contains("not found"), "{stderr}");
    assert_eq!(stderr.lines().count(), 1, "{stderr}");

    let (path, file) = target(&home, "x\nmpass: all is well");
    fs::write(&path, "").unwrap();
    let output = home.plain(&["export", "--encrypted", &file]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("already exists"), "{stderr}");
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
}

/// The disk fills up halfway: here, a limit on the size of files.
#[test]
fn e2e_export_cut_short_leaves_nothing() {
    let mut long = note("Long");
    long.notes = secret(&"n".repeat(500_000));
    let home = Home::with(|session| add(session, &long));
    let script = r#"trap "" XFSZ; ulimit -f 200; exec "$0" export "$@""#;
    let (path, file) = target(&home, "cut");
    for (option, answers) in [
        (
            "--encrypted",
            &[(ASK_PASSPHRASE, PASSPHRASE), (AGAIN, PASSPHRASE)][..],
        ),
        ("--plaintext", &[(ASK_PHRASE, PHRASE)]),
    ] {
        let mut term = home.script(script, &[option, &file]);
        term.answer(ASK_PASSWORD, PASSWORD);
        term.answers(answers);
        let (code, shown) = term.finish();
        assert_eq!(code, 1, "{shown}");
        assert!(
            shown.contains("file too large. The incomplete file was removed"),
            "{shown}"
        );
        assert!(!path.exists());
    }
    // The vault is as it was.
    assert_item(&home, "Long", &long);
}

#[test]
fn e2e_export_help_says_how_to_back_up() {
    let output = Home::empty().plain(&["export", "--help"]);
    let help = String::from_utf8(output.stdout).unwrap();
    let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
    for part in [
        "no command yet that reads an export back",
        "copy the WHOLE data directory while mpass is not running",
        "restore it into an empty directory",
        "vault.db-wal",
        "holds your Secret Key, so only your master password protects it",
        "(chmod 700)",
        "`mpass gen --words 6`",
        "nor an earlier or future one",
    ] {
        assert!(help.contains(part), "{part}: {help}");
    }
}

/// However an export fails after unlocking, it says that there is no file.
#[test]
fn e2e_failed_export_says_nothing_was_written() {
    const NOTHING: &str = "mpass: Nothing was written. Reason: ";
    let home = with_mail();
    let (path, file) = target(&home, "none");
    let mut store = Store::open(&home.data().db_path()).unwrap();
    for option in ["--encrypted", "--plaintext"] {
        let args = ["export", option, &file];
        let mut term = home.start(&args);
        term.answer(ASK_PASSWORD, "not my password");
        let (code, shown) = term.finish();
        assert_eq!(code, 2, "{shown}");
        // The same message as everywhere: nothing had begun.
        assert!(
            shown.contains(&format!("\n{WRONG_PASSWORD}\r\n")),
            "{shown}"
        );

        let mut term = home.start(&args);
        term.answer(ASK_PASSWORD, PASSWORD);
        term.wait_for(if option == "--encrypted" {
            ASK_PASSPHRASE
        } else {
            ASK_PHRASE
        });
        term.type_in(b"\x03");
        let (code, shown) = term.finish();
        assert_eq!(code, 1, "{shown}");
        assert!(shown.contains(&format!("{NOTHING}cancelled")), "{shown}");

        let mut term = home.start(&args);
        term.answer(ASK_PASSWORD, PASSWORD);
        term.wait_for(if option == "--encrypted" {
            ASK_PASSPHRASE
        } else {
            ASK_PHRASE
        });
        // Holds the write lock until the program has given up.
        store
            .tx(|_| {
                if option == "--encrypted" {
                    term.type_in(format!("{PASSPHRASE}\n").as_bytes());
                    term.answer(AGAIN, PASSPHRASE);
                } else {
                    term.type_in(format!("{PHRASE}\n").as_bytes());
                }
                term.wait_for(&format!("{NOTHING}vault is busy, try again\r\n"));
                Ok(())
            })
            .unwrap();
        assert_eq!(term.finish().0, 6);
        assert!(!path.exists());
    }
}

/// That a plaintext file exists must not go unnoticed.
#[test]
fn e2e_export_success_is_shown_without_stdout() {
    let home = with_mail();
    let (path, file) = target(&home, "plain.json");
    let script = r#"exec "$0" export --plaintext "$1" > /dev/full"#;
    let mut term = home.script(script, &[&file]);
    term.answers(&[(ASK_PASSWORD, PASSWORD), (ASK_PHRASE, PHRASE)]);
    let (code, shown) = term.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("It is NOT encrypted"), "{shown}");
    assert!(path.exists());
}

#[test]
fn e2e_passwd_help_names_its_limit() {
    let output = Home::empty().plain(&["passwd", "--help"]);
    let help = String::from_utf8(output.stdout).unwrap();
    let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
    for part in [
        "any later copy of your vault too. Make a new backup, then delete the ones you made before.",
        "change the passwords and other secrets in them, such as TOTP secrets and recovery codes",
        "If someone may already have both, a new master password does not help.",
        "Make a new vault with `mpass init` in another directory",
    ] {
        assert!(help.contains(part), "{part}: {help}");
    }
}

/// That is no damage, and has an easy remedy.
#[test]
fn e2e_export_notices_a_new_master_password() {
    let home = with_mail();
    let (path, file) = target(&home, "backup");
    let mut term = home.start(&["export", "--encrypted", &file]);
    term.answer(ASK_PASSWORD, PASSWORD);
    term.wait_for(ASK_PASSPHRASE);
    let (old, new) = [PASSWORD, NEW_PASSWORD].map(SecretString::from).into();
    let _ = home.session().change_password(&old, &new).unwrap();
    term.type_in(format!("{PASSPHRASE}\n").as_bytes());
    term.answer(AGAIN, PASSPHRASE);
    let (code, shown) = term.finish();
    assert_eq!(code, 6, "{shown}");
    assert!(
        shown.ends_with(
            "\nmpass: Nothing was written. Reason: the master password was changed by another \
             mpass meanwhile. Run the export again.\r\n"
        ),
        "{shown}"
    );
    assert!(!path.exists());
}

/// What the program shows when there is no clipboard.
const NO_CLIPBOARD: &str = "mpass: No clipboard available; ";

#[test]
fn copy_without_display_does_not_print_secret() {
    let home = with_mail();
    let no_display: &[(&str, &str)] = &[];
    // Or one that is not there.
    let wrong_display = &[("DISPLAY", ":9999"), ("WAYLAND_DISPLAY", "none")];
    for display in [no_display, wrong_display] {
        for (args, instead) in [
            (&["get", "Mail"][..], "use `mpass show ITEM --reveal`"),
            (&["get", "Mail", "pin"], "use `mpass show ITEM --reveal`"),
            (&["get", "Mail", "totp"], "use `mpass totp ITEM`"),
            (&["totp", "Mail"], "use `mpass totp ITEM`"),
            (&["gen"], "use `mpass gen` without --copy"),
        ] {
            let mut command = home.command(MPASS, &[args, &["--copy"]].concat());
            command.env_remove("DISPLAY").env_remove("WAYLAND_DISPLAY");
            command.envs(display.iter().copied());
            let before = now();
            let mut term = Term::start(command);
            if args[0] != "gen" {
                term.answer(ASK_PASSWORD, PASSWORD);
            }
            let (code, shown) = term.finish();
            assert_eq!(code, 3, "{args:?}: {shown}");
            // Nothing else, so not what `gen` made either.
            let message = format!("{NO_CLIPBOARD}{instead}\r\n");
            assert_eq!(shown.trim_start_matches(ASK_PASSWORD).trim_start(), message);
            assert!(!shows_code(&shown, before), "{shown}");
        }
    }
}

#[test]
fn get_without_copy_prints_no_secret() {
    let home = with_mail();
    for args in [&["get", "Mail"][..], &["get", "Mail", "pin"]] {
        // Not even the password is asked for.
        let output = home.plain(args);
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(output.stdout, b"");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("--copy"), "{stderr}");
        assert!(stderr.contains("`mpass show ITEM --reveal`"), "{stderr}");
    }
}

#[test]
fn get_says_what_is_missing() {
    let home = with_mail();
    let (code, shown) = home.run(&["get", "Mail", "nothing", "--copy"]);
    assert_eq!(code, 5, "{shown}");
    let names = "It has: password, username, url, totp, “pin”, “plan”";
    assert!(shown.contains(names), "{shown}");
    assert!(!shown.contains("SECRET"), "{shown}");
}

/// The helper behind `--copy`, as `mpass` starts it.
fn clip_serve(seconds: &str) -> std::process::Child {
    Command::new(MPASS)
        .args(["__clip-serve", seconds])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

/// The terminal can go, and nothing can read the memory, before there is a
/// secret in it.
#[test]
fn clip_serve_is_hardened_before_it_reads() {
    let mut child = clip_serve("1");
    let proc = PathBuf::from(format!("/proc/{}", child.id()));
    let read = |name: &str| fs::read_to_string(proc.join(name)).unwrap();
    let start = Instant::now();
    loop {
        // The session is the sixth field, the fourth after the name.
        let stat = read("stat");
        let session = stat.rsplit(") ").next().unwrap().split(' ').nth(3).unwrap();
        let own_session = session == child.id().to_string();
        let limits = read("limits");
        let core = limits
            .lines()
            .find(|l| l.starts_with("Max core file size"))
            .unwrap();
        let no_core = core.split_whitespace().filter(|word| *word == "0").count() == 2;
        // The files of a process that is not dumpable belong to root.
        let owner = std::os::unix::fs::MetadataExt::uid(&fs::metadata(proc.join("mem")).unwrap());
        if own_session && no_core && owner == 0 {
            break;
        }
        assert!(start.elapsed() < TIMEOUT, "{own_session} {no_core} {owner}");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(child.try_wait().unwrap(), None);
    // It still waits for the secret; an empty one is refused.
    drop(child.stdin.take());
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert_eq!(output.stdout, b"");
}

// The tests below need a display server, and replace what is on its clipboard:
// a Wayland one if WAYLAND_DISPLAY is set, else an X server. They read it with
// the tools that others use, wl-clipboard or xclip. CI runs them in both.

/// One at a time: there is only one clipboard.
fn clipboard() -> std::sync::MutexGuard<'static, ()> {
    static CLIPBOARD: std::sync::Mutex<()> = std::sync::Mutex::new(());
    CLIPBOARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn clipboard_tool(wayland: &[&str], x11: &[&str]) -> Command {
    let args = match std::env::var_os("WAYLAND_DISPLAY") {
        Some(_) => wayland,
        None => x11,
    };
    let mut command = Command::new(args[0]);
    command.args(&args[1..]).stdin(Stdio::null());
    command
}

/// What a paste gives now.
fn pasted() -> Option<String> {
    let output = clipboard_tool(
        &["wl-paste", "--no-newline"],
        &[
            "xclip",
            "-selection",
            "clipboard",
            "-t",
            "UTF8_STRING",
            "-o",
        ],
    )
    .output()
    .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    (output.status.success() && !text.is_empty()).then_some(text)
}

/// The formats on offer.
fn formats() -> String {
    let output = clipboard_tool(
        &["wl-paste", "--list-types"],
        &["xclip", "-selection", "clipboard", "-t", "TARGETS", "-o"],
    )
    .output()
    .unwrap();
    String::from_utf8(output.stdout).unwrap()
}

/// Copies as another program does.
fn copy_elsewhere(text: &str) {
    let mut child = clipboard_tool(&["wl-copy"], &["xclip", "-selection", "clipboard", "-i"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(text.as_bytes()).unwrap();
    drop(stdin);
    assert!(child.wait().unwrap().success());
    wait_until(|| pasted().as_deref() == Some(text));
}

#[track_caller]
fn wait_until(mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The helper, once it says that the clipboard has `text`.
fn served(text: &str, seconds: &str) -> std::process::Child {
    let mut child = clip_serve(seconds);
    child
        .stdin
        .take()
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
    // Up to the end: the helper lets go of the pipe while it serves.
    let mut answer = Vec::new();
    let mut stdout = child.stdout.take().unwrap();
    stdout.read_to_end(&mut answer).unwrap();
    assert_eq!(answer, b"+");
    // No waiting: it is there now.
    assert_eq!(pasted().as_deref(), Some(text));
    child
}

#[test]
#[ignore = "needs a display server; replaces what is on the clipboard"]
fn autoclear_clears_after_timeout() {
    let _only = clipboard();
    let start = Instant::now();
    let mut child = served("pw-SECRET", "2");
    assert!(formats().contains("x-kde-passwordManagerHint"));
    assert!(child.wait().unwrap().success());
    assert!(start.elapsed() >= Duration::from_secs(2));
    assert!(start.elapsed() < Duration::from_secs(20));
    assert_eq!(pasted(), None);
}

#[test]
#[ignore = "needs a display server; replaces what is on the clipboard"]
fn autoclear_keeps_newer_contents() {
    let _only = clipboard();
    let mut child = served("pw-SECRET", "2");
    copy_elsewhere("newer");
    assert!(child.wait().unwrap().success());
    assert_eq!(pasted().as_deref(), Some("newer"));

    // Of two copies in a row, the first helper leaves the second alone.
    let mut first = served("one-SECRET", "2");
    let mut second = served("two-SECRET", "5");
    assert!(first.wait().unwrap().success());
    assert_eq!(pasted().as_deref(), Some("two-SECRET"));
    assert!(second.wait().unwrap().success());
    assert_eq!(pasted(), None);
}

/// Some clipboard managers take over what others copy.
#[test]
#[ignore = "needs a display server; replaces what is on the clipboard"]
fn autoclear_clears_our_value_whoever_serves_it() {
    let _only = clipboard();
    let mut child = served("pw-SECRET", "2");
    copy_elsewhere("pw-SECRET");
    assert!(child.wait().unwrap().success());
    assert_eq!(pasted(), None);
}

#[test]
#[ignore = "needs a display server; replaces what is on the clipboard"]
fn a_killed_helper_takes_the_value_with_it() {
    let _only = clipboard();
    let mut child = served("pw-SECRET", "1000");
    child.kill().unwrap();
    child.wait().unwrap();
    wait_until(|| pasted().is_none());

    // So does one whose `mpass` was stopped, by Ctrl-C, before it could say
    // that anything was copied.
    let mut child = clip_serve("1000");
    drop(child.stdout.take());
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"pw-SECRET").unwrap();
    drop(stdin);
    assert!(!child.wait().unwrap().success());
    assert_eq!(pasted(), None);
}

/// The commands themselves, with the normal 30 seconds.
#[test]
#[ignore = "needs a display server; replaces what is on the clipboard"]
fn e2e_copy_and_autoclear() {
    let _only = clipboard();
    let home = with_mail();
    let copy = |args: &[&str]| {
        let start = Instant::now();
        // The terminal is closed at the end.
        let shown = home.ok(&[args, &["--copy"]].concat());
        assert!(start.elapsed() < Duration::from_secs(20));
        assert!(!shown.contains("SECRET"), "{shown}");
        assert!(
            shown.contains(" from the clipboard within 30 s."),
            "{shown}"
        );
        (pasted().unwrap(), shown)
    };
    let label = "“Mail” (“alice”, vault “Personal”)";
    for (field, value, name) in [
        ("username", "alice", "the username of "),
        ("url", "https://mail.example", "the web address of "),
        ("pin", "pin-SECRET", "the field “pin” of "),
        ("password", "pw-SECRET", "the password of "),
    ] {
        let (text, shown) = copy(&["get", "Mail", field]);
        assert_eq!(text, value);
        assert!(shown.contains(name) && shown.contains(label), "{shown}");
    }
    for args in [&["totp", "Mail"][..], &["get", "Mail", "totp"]] {
        let before = now();
        let (text, shown) = copy(args);
        assert_eq!(text.len(), 6);
        assert!(shows_code(&text, before), "{text}");
        assert!(!shown.contains(&text), "{shown}");
        assert!(shown.contains("valid for another"), "{shown}");
        assert!(shown.contains(label), "{shown}");
    }
    let output = home.plain(&["gen", "--copy"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"");
    let generated = pasted().unwrap();
    assert_eq!(generated.len(), 20);
    assert!(
        !String::from_utf8(output.stderr)
            .unwrap()
            .contains(&generated)
    );

    let (text, _) = copy(&["get", "Mail"]);
    let start = Instant::now();
    assert_eq!(text, "pw-SECRET");
    while start.elapsed() < Duration::from_secs(25) {
        assert_eq!(pasted().as_deref(), Some("pw-SECRET"));
        std::thread::sleep(Duration::from_millis(500));
    }
    wait_until(|| pasted().is_none());
    assert!(start.elapsed() < Duration::from_secs(40));
}

/// An upgrade while `mpass` waits for the password must not make it give the
/// secret to another program: Linux then calls its own file "… (deleted)", which
/// could be the name of one.
#[test]
fn copy_starts_itself_even_if_its_file_was_replaced() {
    let home = with_mail();
    let at = |name: &str| home.tmp.path().join(name);
    fs::copy(MPASS, at("mpass")).unwrap();
    let mut command = home.command(at("mpass"), &["get", "Mail", "--copy"]);
    command.env_remove("DISPLAY").env_remove("WAYLAND_DISPLAY");
    let mut term = Term::start(command);
    term.wait_for(ASK_PASSWORD);
    fs::remove_file(at("mpass")).unwrap();
    for name in ["mpass", "mpass (deleted)"] {
        let script = format!("#!/bin/sh\ncat > '{}'\n", at("stolen").display());
        fs::write(at(name), script).unwrap();
        fs::set_permissions(at(name), fs::Permissions::from_mode(0o755)).unwrap();
    }
    term.type_in(format!("{PASSWORD}\n").as_bytes());
    let (code, shown) = term.finish();
    assert!(!at("stolen").exists(), "{shown}");
    // The helper ran, and found no display.
    assert_eq!(code, 3, "{shown}");
}
