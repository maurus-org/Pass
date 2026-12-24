//! Integration tests of the `Session` API: account set-up, unlock, vaults,
//! items, and the integrity checks every read makes.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use maurus_core::{
    CoreError, DataDir, ItemKind, ItemSummary, ItemV1, Session, Store, encode_item,
    session::MAX_ITEM_PLAINTEXT,
};
use maurus_crypto::{KdfParams, SecretKey};
use rusqlite::{Connection, params};
use rustix::process::{Resource, Rlimit, setrlimit};
use secrecy::SecretString;
use zeroize::Zeroizing;

const PASSWORD: &str = "correct horse battery staple";
/// Set in a child process of `rerun_as_child`: the data directory.
const CHILD_DIR: &str = "MAURUS_TEST_CHILD_DIR";

fn pw(s: &str) -> SecretString {
    SecretString::from(s.to_owned())
}

fn secret(s: &str) -> Zeroizing<String> {
    Zeroizing::new(s.to_owned())
}

struct Fixture {
    // Kept alive so the directory is not removed.
    _tmp: tempfile::TempDir,
    dir: DataDir,
}

fn fixture() -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let dir = DataDir {
        root: tmp.path().join("data"),
    };
    Fixture { _tmp: tmp, dir }
}

fn init() -> (Fixture, Session, SecretKey) {
    let f = fixture();
    let (session, sk) = Session::init(&f.dir, &pw(PASSWORD), KdfParams::MINIMUM).unwrap();
    (f, session, sk)
}

fn login(title: &str, username: &str, password: &str, url: &str) -> ItemV1 {
    ItemV1 {
        title: title.to_owned(),
        kind: ItemKind::Login {
            username: username.to_owned(),
            password: secret(password),
            urls: vec![url.to_owned()],
            totp: None,
        },
        notes: secret("some notes"),
        fields: Vec::new(),
    }
}

fn note(title: &str) -> ItemV1 {
    ItemV1 {
        title: title.to_owned(),
        kind: ItemKind::Note,
        notes: secret("note body"),
        fields: Vec::new(),
    }
}

fn same(a: &ItemV1, b: &ItemV1) -> bool {
    *encode_item(a) == *encode_item(b)
}

fn personal(session: &mut Session) -> maurus_core::VaultId {
    let vaults = session.list_vaults().unwrap();
    vaults
        .iter()
        .find(|(_, name)| name == "Personal")
        .expect("a Personal vault")
        .0
}

/// A raw connection to the database, for tampering.
fn raw(dir: &Path) -> Connection {
    Connection::open(dir.join("vault.db")).unwrap()
}

fn data_root(f: &Fixture) -> std::path::PathBuf {
    fs::canonicalize(&f.dir.root).unwrap()
}

fn assert_integrity<T: std::fmt::Debug>(result: Result<T, CoreError>) {
    assert!(
        matches!(result, Err(CoreError::Integrity(_))),
        "expected an integrity error, got {result:?}"
    );
}

/// An integrity error whose reason contains `reason`: the specific check
/// fired, not only a later decryption failure.
fn assert_integrity_reason<T: std::fmt::Debug>(result: Result<T, CoreError>, reason: &str) {
    match result {
        Err(CoreError::Integrity(msg)) => assert!(msg.contains(reason), "{msg:?} lacks {reason:?}"),
        other => panic!("expected an integrity error ({reason}), got {other:?}"),
    }
}

#[test]
fn init_then_unlock() {
    let (f, session, sk) = init();
    drop(session);

    let root = data_root(&f);
    let sk_path = root.join("secret-key");
    let text = fs::read_to_string(&sk_path).unwrap();
    assert_eq!(text, format!("{}\n", *sk.to_display()));
    assert_eq!(
        fs::metadata(&sk_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(root.join("vault.db"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let session = Session::unlock(&f.dir, &pw(PASSWORD)).unwrap();
    assert_eq!(
        *session.secret_key().unwrap().to_display(),
        *sk.to_display()
    );
    // No leftovers of the temporary database.
    let names: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(
        names.iter().all(|n| !n.contains("init")),
        "leftover files: {names:?}"
    );
}

#[test]
fn init_creates_personal_vault() {
    let (_f, mut session, _sk) = init();
    let vaults = session.list_vaults().unwrap();
    assert_eq!(vaults.len(), 1);
    assert_eq!(vaults[0].1, "Personal");
}

#[test]
fn init_refuses_existing_vault() {
    let (f, session, _sk) = init();
    drop(session);
    let before = fs::read(data_root(&f).join("vault.db")).unwrap();
    let result = Session::init(&f.dir, &pw(PASSWORD), KdfParams::MINIMUM);
    assert!(
        matches!(result, Err(CoreError::Io(_))),
        "{:?}",
        result.err()
    );
    assert_eq!(fs::read(data_root(&f).join("vault.db")).unwrap(), before);
}

#[test]
fn unlock_wrong_password_and_wrong_secret_key_same_error() {
    let (f, session, _sk) = init();
    drop(session);

    let wrong_password = Session::unlock(&f.dir, &pw("not the password")).unwrap_err();
    assert_eq!(wrong_password, CoreError::Crypto);

    let sk_path = data_root(&f).join("secret-key");
    fs::write(
        &sk_path,
        format!("{}\n", *SecretKey::generate().to_display()),
    )
    .unwrap();
    let wrong_key = Session::unlock(&f.dir, &pw(PASSWORD)).unwrap_err();
    assert_eq!(wrong_key, CoreError::Crypto);

    fs::remove_file(&sk_path).unwrap();
    let missing_key = Session::unlock(&f.dir, &pw(PASSWORD)).unwrap_err();
    assert_eq!(missing_key, CoreError::Crypto);

    assert_eq!(wrong_password.to_string(), wrong_key.to_string());
    assert_eq!(wrong_password.to_string(), missing_key.to_string());
}

#[test]
fn unlock_accepts_secret_key_without_newline_or_with_spaces() {
    let (f, session, sk) = init();
    drop(session);
    let sk_path = data_root(&f).join("secret-key");
    fs::write(&sk_path, format!("  {}\r\n\n", *sk.to_display())).unwrap();
    Session::unlock(&f.dir, &pw(PASSWORD)).unwrap();
    fs::write(&sk_path, sk.to_display().as_bytes()).unwrap();
    Session::unlock(&f.dir, &pw(PASSWORD)).unwrap();
}

#[test]
fn unlock_rejects_malformed_secret_key_file() {
    let (f, session, _sk) = init();
    drop(session);
    let sk_path = data_root(&f).join("secret-key");
    // One character wrong: the checksum tells.
    let mut mistyped = fs::read(&sk_path).unwrap();
    mistyped[5] = if mistyped[5] == b'7' { b'8' } else { b'7' };
    for garbage in [
        &mistyped[..],
        b"M1-not-a-key\n",
        b"",
        b"\xff\xfe\x00",
        &[b'A'; 10_000][..],
    ] {
        fs::write(&sk_path, garbage).unwrap();
        let path = sk_path.display().to_string();
        // Whatever the password.
        for error in [
            Session::check_secret_key(&f.dir).unwrap_err(),
            Session::unlock(&f.dir, &pw(PASSWORD)).unwrap_err(),
            Session::unlock(&f.dir, &pw("wrong")).unwrap_err(),
        ] {
            assert_eq!(error, CoreError::BadSecretKeyFile(path.clone()));
            assert!(!error.to_string().contains("not-a-key"));
        }
        assert_eq!(fs::read(&sk_path).unwrap(), garbage);
    }
    // One that is only wrong is not told apart from a wrong password.
    let other = SecretKey::generate().to_display().to_string();
    fs::write(&sk_path, other).unwrap();
    Session::check_secret_key(&f.dir).unwrap();
    let error = Session::unlock(&f.dir, &pw(PASSWORD)).unwrap_err();
    assert_eq!(error, CoreError::Crypto);
}

#[test]
fn unlock_rejects_swapped_public_key() {
    let (f, session, _sk) = init();
    drop(session);
    for column in ["x25519_pub", "ed25519_pub"] {
        let conn = raw(&data_root(&f));
        let old: Vec<u8> = conn
            .query_row(&format!("SELECT {column} FROM account"), [], |r| r.get(0))
            .unwrap();
        let mut other = old.clone();
        other[0] ^= 1;
        conn.execute(&format!("UPDATE account SET {column} = ?1"), [&other])
            .unwrap();
        drop(conn);
        assert_eq!(
            Session::unlock(&f.dir, &pw(PASSWORD)).unwrap_err(),
            CoreError::Crypto
        );
        let conn = raw(&data_root(&f));
        conn.execute(&format!("UPDATE account SET {column} = ?1"), [&old])
            .unwrap();
    }
    Session::unlock(&f.dir, &pw(PASSWORD)).unwrap();
}

/// The text of an `IncompleteInit`. It must tell the user to move files, and
/// neither to delete them nor that someone tampered with them.
fn incomplete<T: std::fmt::Debug>(result: Result<T, CoreError>) -> String {
    match result {
        Err(CoreError::IncompleteInit(advice)) => {
            let lower = advice.to_lowercase();
            // First that a vault may have been lost, then what to do if not.
            let backup = lower.find("backup").expect("mentions a backup");
            let unfinished = lower.find("earlier mpass init").unwrap();
            assert!(backup < unfinished, "{advice}");
            assert!(lower[unfinished..].contains("move"), "{advice}");
            for word in ["delete", "remove", "rm ", "tamper", "integrity"] {
                assert!(!lower.contains(word), "{advice}");
            }
            advice
        }
        other => panic!("expected an incomplete init, got {other:?}"),
    }
}

/// A data directory with a database that never got its account.
fn accountless() -> (Fixture, DataDir) {
    let f = fixture();
    let mut dir = f.dir.clone();
    dir.create_secure().unwrap();
    drop(Store::create(&dir.db_path()).unwrap());
    (f, dir)
}

fn init_in(dir: &DataDir) -> Result<Session, CoreError> {
    Session::init(dir, &pw(PASSWORD), KdfParams::MINIMUM).map(|(session, _)| session)
}

#[test]
fn accountless_empty_db_is_incomplete_init() {
    let (f, dir) = accountless();
    fs::write(
        dir.secret_key_path(),
        format!("{}\n", *SecretKey::generate().to_display()),
    )
    .unwrap();
    fs::set_permissions(dir.secret_key_path(), fs::Permissions::from_mode(0o600)).unwrap();

    let before = fs::read(dir.db_path()).unwrap();
    let advice = incomplete(Session::unlock(&f.dir, &pw(PASSWORD)));
    assert!(advice.contains(dir.db_path().to_str().unwrap()), "{advice}");
    // And init does not overwrite it, but says the same.
    assert_eq!(incomplete(init_in(&f.dir)), advice);
    assert_eq!(fs::read(dir.db_path()).unwrap(), before);

    // Following the advice works.
    let away = f.dir.root.parent().unwrap().join("away");
    fs::create_dir(&away).unwrap();
    for name in ["vault.db", "secret-key"] {
        fs::rename(dir.root.join(name), away.join(name)).unwrap();
    }
    init_in(&f.dir).unwrap();
}

#[test]
fn files_without_vault_db_are_incomplete_init() {
    for name in [
        "secret-key",
        "vault.db-wal",
        "vault.db-shm",
        "vault.db-journal",
    ] {
        let f = fixture();
        let mut dir = f.dir.clone();
        dir.create_secure().unwrap();
        let path = dir.root.join(name);
        fs::write(&path, b"left over").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let advice = incomplete(init_in(&f.dir));
        assert!(advice.contains(path.to_str().unwrap()), "{advice}");
        assert_eq!(fs::read(&path).unwrap(), b"left over");
    }
}

#[test]
fn accountless_db_with_items_is_integrity_not_incomplete() {
    // Each table alone is enough to mean that a vault was here.
    let tables = [
        "vaults",
        "vault_log",
        "vault_heads",
        "vault_key_wraps",
        "items",
    ];
    for keep in tables.iter().map(Some).chain([None]) {
        let (f, mut session, _sk) = init();
        let vault = personal(&mut session);
        session.add_item(vault, &note("Wifi")).unwrap();
        drop(session);
        let conn = raw(&data_root(&f));
        conn.execute_batch("PRAGMA foreign_keys = OFF; DELETE FROM account")
            .unwrap();
        for table in tables {
            if keep.is_some_and(|keep| *keep != table) {
                conn.execute(&format!("DELETE FROM {table}"), []).unwrap();
            }
        }
        drop(conn);
        assert_integrity(Session::unlock(&f.dir, &pw(PASSWORD)));
        // Init refuses, for the same reason, and leaves it alone.
        assert_integrity(init_in(&f.dir));
        let conn = raw(&data_root(&f));
        let rows: i64 = tables
            .iter()
            .map(|table| {
                conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap()
            })
            .sum();
        assert!(rows > 0, "{keep:?}");
    }
}

/// Runs the named test of this binary again in a child process, with
/// `CHILD_DIR` set. The child must run exactly that test and pass.
fn rerun_as_child(test: &str, dir: &Path) {
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env(CHILD_DIR, dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn argon2_allocation_failure_is_out_of_memory() {
    if let Some(root) = std::env::var_os(CHILD_DIR) {
        // Room for everything but the 256 MiB of Argon2id. A limit on the
        // address space, because overcommit lets large requests succeed.
        let statm = fs::read_to_string("/proc/self/statm").unwrap();
        let pages: u64 = statm.split(' ').next().unwrap().parse().unwrap();
        let limit = pages * rustix::param::page_size() as u64 + (128 << 20);
        setrlimit(
            Resource::As,
            Rlimit {
                current: Some(limit),
                maximum: Some(limit),
            },
        )
        .unwrap();
        let dir = DataDir { root: root.into() };
        // Whatever the password: it was never tried.
        for password in [PASSWORD, "wrong"] {
            let error = Session::unlock(&dir, &pw(password)).unwrap_err();
            assert_eq!(error, CoreError::OutOfMemory);
            assert_eq!(error.to_string(), "not enough memory");
        }
        let new = DataDir {
            root: dir.root.parent().unwrap().join("new"),
        };
        let error = Session::init(&new, &pw(PASSWORD), KdfParams::DEFAULT).unwrap_err();
        assert_eq!(error, CoreError::OutOfMemory);
        return;
    }
    let f = fixture();
    drop(Session::init(&f.dir, &pw(PASSWORD), KdfParams::DEFAULT).unwrap());
    rerun_as_child("argon2_allocation_failure_is_out_of_memory", &f.dir.root);
    // With enough memory the same vault unlocks, and a wrong password still
    // looks like one.
    Session::unlock(&f.dir, &pw(PASSWORD)).unwrap();
    assert_eq!(
        Session::unlock(&f.dir, &pw("wrong")).unwrap_err(),
        CoreError::Crypto
    );
}

#[test]
fn add_get_roundtrip() {
    let (_f, mut session, _sk) = init();
    let vault = personal(&mut session);
    let item = login("Bank", "alice", "hunter2", "https://bank.example");
    let id = session.add_item(vault, &item).unwrap();
    assert!(same(&session.get_item(id).unwrap().item, &item));

    let n = note("Wifi");
    let nid = session.add_item(vault, &n).unwrap();
    assert!(same(&session.get_item(nid).unwrap().item, &n));
}

#[test]
fn items_survive_relock() {
    let (f, mut session, _sk) = init();
    let vault = personal(&mut session);
    let item = login("Bank", "alice", "hunter2", "https://bank.example");
    let id = session.add_item(vault, &item).unwrap();
    drop(session);
    let mut session = Session::unlock(&f.dir, &pw(PASSWORD)).unwrap();
    assert!(same(&session.get_item(id).unwrap().item, &item));
}

#[test]
fn update_bumps_revision() {
    let (f, mut session, _sk) = init();
    let vault = personal(&mut session);
    let id = session
        .add_item(
            vault,
            &login("Bank", "alice", "old", "https://bank.example"),
        )
        .unwrap();
    let conn = raw(&data_root(&f));
    let (rev1, key1, content1): (i64, Vec<u8>, Vec<u8>) = conn
        .query_row(
            "SELECT revision, sealed_item_key, sealed_content FROM items WHERE id = ?1",
            [id.0],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(rev1, 1);

    let updated = login("Bank", "alice", "new", "https://bank.example");
    session.update_item(id, 1, &updated).unwrap();
    let (rev2, key2, content2): (i64, Vec<u8>, Vec<u8>) = conn
        .query_row(
            "SELECT revision, sealed_item_key, sealed_content FROM items WHERE id = ?1",
            [id.0],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(rev2, 2);
    // Same item key, fresh nonce.
    assert_eq!(key1, key2);
    assert_ne!(content1[..24], content2[..24]);
    assert!(same(&session.get_item(id).unwrap().item, &updated));
}

/// Two sessions read the same state; only the first may write.
#[test]
fn update_and_delete_refuse_a_changed_item() {
    let (f, mut first, _sk) = init();
    let vault = personal(&mut first);
    let id = first.add_item(vault, &note("one")).unwrap();
    let mut second = Session::unlock(&f.dir, &pw(PASSWORD)).unwrap();
    let seen = second.get_item(id).unwrap();
    assert_eq!((seen.revision, seen.vault), (1, vault));

    first.update_item(id, 1, &note("two")).unwrap();
    for revision in [seen.revision, 3] {
        let update = second.update_item(id, revision, &note("three"));
        assert_eq!(update, Err(CoreError::Changed));
        assert_eq!(second.delete_item(id, revision), Err(CoreError::Changed));
    }
    let seen = second.get_item(id).unwrap();
    assert_eq!(seen.revision, 2);
    assert!(same(&seen.item, &note("two")));
    second.delete_item(id, seen.revision).unwrap();
    // Gone rather than changed.
    let update = first.update_item(id, 2, &note("four"));
    assert_eq!(update, Err(CoreError::NotFound));
}

/// What can be told without the password.
#[test]
fn check_finds_an_unusable_vault() {
    let (f, session, _sk) = init();
    drop(session);
    let db = data_root(&f).join("vault.db");
    Session::check(&f.dir).unwrap();
    fs::write(&db, vec![b'x'; 8192]).unwrap();
    assert_integrity(Session::check(&f.dir));
    // An empty file is no damaged vault; `init` says the same.
    fs::write(&db, "").unwrap();
    for error in [
        Session::check(&f.dir).err(),
        Session::unlock(&f.dir, &pw(PASSWORD)).err(),
        Session::init(&f.dir, &pw(PASSWORD), KdfParams::MINIMUM).err(),
    ] {
        assert!(matches!(error, Some(CoreError::IncompleteInit(_))));
    }
    assert_eq!(fs::read(&db).unwrap(), b"");
    fs::remove_file(&db).unwrap();
    assert_eq!(Session::check(&f.dir), Err(CoreError::NotFound));
}

#[test]
fn delete_then_get_is_not_found() {
    let (f, mut session, _sk) = init();
    let vault = personal(&mut session);
    let id = session
        .add_item(vault, &login("Bank", "alice", "pw", "https://bank.example"))
        .unwrap();
    session.delete_item(id, 1).unwrap();
    assert_eq!(session.get_item(id).unwrap_err(), CoreError::NotFound);
    assert!(session.list_items(None, None).unwrap().is_empty());
    assert_eq!(
        session.update_item(id, 1, &note("x")).unwrap_err(),
        CoreError::NotFound
    );
    assert_eq!(session.delete_item(id, 1).unwrap_err(), CoreError::NotFound);

    let conn = raw(&data_root(&f));
    let (content, deleted): (Vec<u8>, bool) = conn
        .query_row(
            "SELECT sealed_content, deleted FROM items WHERE id = ?1",
            [id.0],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(content.is_empty());
    assert!(deleted);
}

#[test]
fn list_items_never_contains_password() {
    let (_f, mut session, _sk) = init();
    let vault = personal(&mut session);
    session
        .add_item(
            vault,
            &login("Bank", "alice", "ZZPASSWORD", "https://bank.example"),
        )
        .unwrap();
    let summaries = session.list_items(None, None).unwrap();
    assert_eq!(summaries.len(), 1);
    let debug = format!("{summaries:?}");
    assert!(!debug.contains("ZZPASSWORD"));
    // Debug also hides the user name and addresses.
    assert!(!debug.contains("alice"));
    assert!(!debug.contains("bank.example"));
    assert_eq!(summaries[0].title, "Bank");
    assert_eq!(summaries[0].username.as_deref(), Some("alice"));
    assert_eq!(summaries[0].urls, ["https://bank.example"]);
}

#[test]
fn list_query_matches_url() {
    let (_f, mut session, _sk) = init();
    let vault = personal(&mut session);
    session
        .add_item(vault, &login("Bank", "alice", "pw", "https://bank.example"))
        .unwrap();
    session
        .add_item(vault, &login("Mail", "bob", "pw", "https://MAIL.example"))
        .unwrap();
    session.add_item(vault, &note("Wifi")).unwrap();

    let titles = |found: Vec<ItemSummary>| found.into_iter().map(|s| s.title).collect::<Vec<_>>();
    assert_eq!(
        titles(session.list_items(None, Some("mail.EX")).unwrap()),
        ["Mail"]
    );
    assert_eq!(
        titles(session.list_items(None, Some("ALI")).unwrap()),
        ["Bank"]
    );
    assert_eq!(
        titles(session.list_items(Some(vault), Some("wif")).unwrap()),
        ["Wifi"]
    );
    assert_eq!(session.list_items(None, None).unwrap().len(), 3);
}

#[test]
fn list_items_filters_by_vault() {
    let (_f, mut session, _sk) = init();
    let personal = personal(&mut session);
    let work = session.create_vault("Work").unwrap();
    session.add_item(personal, &note("home")).unwrap();
    session.add_item(work, &note("office")).unwrap();
    let in_work = session.list_items(Some(work), None).unwrap();
    assert_eq!(in_work.len(), 1);
    assert_eq!(in_work[0].title, "office");
    assert_eq!(in_work[0].vault, work);
    assert_eq!(session.list_items(None, None).unwrap().len(), 2);
}

#[test]
fn resolve_exact_beats_substring() {
    let (_f, mut session, _sk) = init();
    let vault = personal(&mut session);
    let bank = session.add_item(vault, &note("Bank")).unwrap();
    let other = session.add_item(vault, &note("Bank of Mars")).unwrap();
    assert_eq!(session.resolve_item("bank").unwrap(), bank);
    assert_eq!(session.resolve_item("mars").unwrap(), other);
    assert_eq!(
        session.resolve_item(&other.to_string()[..8]).unwrap(),
        other
    );
    assert_eq!(
        session.resolve_item("nothing").unwrap_err(),
        CoreError::NotFound
    );
}

#[test]
fn resolve_ambiguous_lists_candidates() {
    let (_f, mut session, _sk) = init();
    let vault = personal(&mut session);
    let a = session.add_item(vault, &note("Mail work")).unwrap();
    let b = session.add_item(vault, &note("Mail home")).unwrap();
    match session.resolve_item("mail") {
        Err(CoreError::Ambiguous(found)) => {
            assert_eq!(found.len(), 2);
            assert_eq!((found[0].id, found[0].title.as_str()), (b, "Mail home"));
            assert_eq!((found[1].id, found[1].title.as_str()), (a, "Mail work"));
            assert_eq!(found[0].vault, vault);
        }
        other => panic!("expected Ambiguous, got {other:?}"),
    }
    // Two exact titles are ambiguous too.
    session.add_item(vault, &note("Twin")).unwrap();
    session.add_item(vault, &note("twin")).unwrap();
    assert!(matches!(
        session.resolve_item("TWIN"),
        Err(CoreError::Ambiguous(found)) if found.len() == 2
    ));
}

#[test]
fn change_password_then_unlock_with_new_only() {
    let (f, mut session, _sk) = init();
    let vault = personal(&mut session);
    let id = session.add_item(vault, &note("kept")).unwrap();

    assert_eq!(
        session
            .change_password(&pw("wrong"), &pw("new password"))
            .unwrap_err(),
        CoreError::Crypto
    );
    let changed = session
        .change_password(&pw(PASSWORD), &pw("new password"))
        .unwrap();
    assert!(changed.wal_truncated);
    drop(session);

    assert_eq!(
        Session::unlock(&f.dir, &pw(PASSWORD)).unwrap_err(),
        CoreError::Crypto
    );
    let mut session = Session::unlock(&f.dir, &pw("new password")).unwrap();
    assert!(same(&session.get_item(id).unwrap().item, &note("kept")));
}

#[test]
fn change_password_raises_weak_params() {
    let (f, mut session, _sk) = init();
    let conn = raw(&data_root(&f));
    let salt_before: Vec<u8> = conn
        .query_row("SELECT salt FROM account", [], |r| r.get(0))
        .unwrap();
    let changed = session
        .change_password(&pw(PASSWORD), &pw("new password"))
        .unwrap();
    assert!(changed.wal_truncated);
    let (m, t, p, salt): (u32, u32, u32, Vec<u8>) = conn
        .query_row("SELECT kdf_m, kdf_t, kdf_p, salt FROM account", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .unwrap();
    let raised = KdfParams::MINIMUM.raised_to(&KdfParams::DEFAULT);
    assert_eq!(KdfParams { m_kib: m, t, p }, raised);
    assert_ne!(salt, salt_before);
    // The write-ahead log was folded back and truncated.
    let wal = data_root(&f).join("vault.db-wal");
    assert!(!wal.exists() || fs::metadata(&wal).unwrap().len() == 0);
}

#[test]
fn db_contains_no_plaintext() {
    let (f, mut session, _sk) = init();
    let vault = personal(&mut session);
    session
        .add_item(
            vault,
            &login("ZZTITLE", "ZZUSER", "ZZSECRET", "https://zzurl.example"),
        )
        .unwrap();
    session.create_vault("ZZVAULT").unwrap();
    let root = data_root(&f);
    for name in ["vault.db", "vault.db-wal"] {
        let Ok(bytes) = fs::read(root.join(name)) else {
            continue;
        };
        for needle in [
            &b"ZZTITLE"[..],
            b"ZZUSER",
            b"ZZSECRET",
            b"zzurl",
            b"ZZVAULT",
            b"Personal",
        ] {
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle),
                "{name} contains {}",
                String::from_utf8_lossy(needle)
            );
        }
    }
}

fn two_items(session: &mut Session) -> (maurus_core::ItemId, maurus_core::ItemId) {
    let vault = personal(session);
    let a = session
        .add_item(vault, &login("A", "a", "pa", "https://a.example"))
        .unwrap();
    let b = session
        .add_item(vault, &login("B", "b", "pb", "https://b.example"))
        .unwrap();
    (a, b)
}

#[test]
fn tampered_sealed_content_is_integrity_error() {
    let (f, mut session, _sk) = init();
    let (a, _b) = two_items(&mut session);
    let conn = raw(&data_root(&f));
    let mut content: Vec<u8> = conn
        .query_row(
            "SELECT sealed_content FROM items WHERE id = ?1",
            [a.0],
            |r| r.get(0),
        )
        .unwrap();
    let last = content.len() - 1;
    content[last] ^= 1;
    conn.execute(
        "UPDATE items SET sealed_content = ?1 WHERE id = ?2",
        params![content, a.0],
    )
    .unwrap();
    assert_integrity_reason(
        session.get_item(a),
        "item content does not match the vault log",
    );
    assert_integrity(session.list_items(None, None));
    assert_integrity(session.add_item(personal_id(&conn), &note("x")));
}

fn personal_id(conn: &Connection) -> maurus_core::VaultId {
    let id: [u8; 16] = conn
        .query_row("SELECT id FROM vaults LIMIT 1", [], |r| r.get(0))
        .unwrap();
    maurus_core::Id(id)
}

fn swap_column(conn: &Connection, column: &str, a: maurus_core::ItemId, b: maurus_core::ItemId) {
    let get = |id: maurus_core::ItemId| -> Vec<u8> {
        conn.query_row(
            &format!("SELECT {column} FROM items WHERE id = ?1"),
            [id.0],
            |r| r.get(0),
        )
        .unwrap()
    };
    let (va, vb) = (get(a), get(b));
    let set = |id: maurus_core::ItemId, v: &Vec<u8>| {
        conn.execute(
            &format!("UPDATE items SET {column} = ?1 WHERE id = ?2"),
            params![v, id.0],
        )
        .unwrap();
    };
    set(a, &vb);
    set(b, &va);
}

#[test]
fn swapped_items_detected() {
    let (f, mut session, _sk) = init();
    let (a, b) = two_items(&mut session);
    swap_column(&raw(&data_root(&f)), "sealed_content", a, b);
    assert_integrity_reason(
        session.get_item(a),
        "item content does not match the vault log",
    );
    assert_integrity(session.get_item(b));
}

#[test]
fn sealed_item_key_swap_detected() {
    let (f, mut session, _sk) = init();
    let (a, b) = two_items(&mut session);
    swap_column(&raw(&data_root(&f)), "sealed_item_key", a, b);
    assert_integrity_reason(
        session.get_item(a),
        "item content does not match the vault log",
    );
}

#[test]
fn deleted_log_row_detected() {
    let (f, mut session, _sk) = init();
    let (a, _b) = two_items(&mut session);
    let conn = raw(&data_root(&f));
    conn.execute(
        "DELETE FROM vault_log WHERE seq = (SELECT max(seq) FROM vault_log)",
        [],
    )
    .unwrap();
    assert_integrity(session.get_item(a));
    assert_integrity(session.list_vaults());
}

/// The column by which the log is read is not signed. Were it not compared with
/// the number in the entry, the next one would be stored before the entry that
/// it follows, and nothing could be read any more.
#[test]
fn moved_log_row_is_refused_before_any_write() {
    let (f, mut session, _sk) = init();
    let (a, _b) = two_items(&mut session);
    let vault = personal(&mut session);
    let conn = raw(&data_root(&f));
    let rows = || -> Vec<(i64, Vec<u8>)> {
        let mut rows = conn
            .prepare("SELECT seq, entry FROM vault_log ORDER BY seq")
            .unwrap();
        let rows = rows.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        rows.collect::<Result<_, _>>().unwrap()
    };
    let last = rows().len() as i64 - 1;
    let move_row = |from: i64, to: i64| {
        let sql = "UPDATE vault_log SET seq = ?2 WHERE seq = ?1";
        assert_eq!(conn.execute(sql, [from, to]).unwrap(), 1);
    };
    // The order of the entries stays the same.
    move_row(last, 1000);
    let before = rows();

    const REASON: &str = "position of a vault log entry";
    assert_integrity_reason(session.add_item(vault, &note("x")), REASON);
    assert_integrity_reason(session.update_item(a, 1, &note("x")), REASON);
    assert_integrity_reason(session.delete_item(a, 1), REASON);
    assert_integrity_reason(session.rename_vault(vault, "x"), REASON);
    assert_integrity_reason(session.create_vault("x"), REASON);
    assert_integrity_reason(session.get_item(a), REASON);
    assert_integrity_reason(session.list_vaults(), REASON);
    assert!(rows() == before);

    // Nothing was lost.
    move_row(1000, last);
    assert_eq!(session.get_item(a).unwrap().revision, 1);
    session.add_item(vault, &note("x")).unwrap();
    session.list_items(None, None).unwrap();
}

#[test]
fn rollback_of_log_detected_via_stored_head() {
    let (f, mut session, _sk) = init();
    let vault = personal(&mut session);
    let id = session
        .add_item(
            vault,
            &login("Bank", "alice", "old", "https://bank.example"),
        )
        .unwrap();
    let conn = raw(&data_root(&f));
    // A consistent snapshot of the vault: log and item row.
    let log_len: i64 = conn
        .query_row("SELECT count(*) FROM vault_log", [], |r| r.get(0))
        .unwrap();
    let old_row: (i64, Vec<u8>, Vec<u8>) = conn
        .query_row(
            "SELECT revision, sealed_item_key, sealed_content FROM items WHERE id = ?1",
            [id.0],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();

    session
        .update_item(
            id,
            1,
            &login("Bank", "alice", "new", "https://bank.example"),
        )
        .unwrap();

    // Roll the vault back to the snapshot; only the stored head remembers.
    conn.execute("DELETE FROM vault_log WHERE seq >= ?1", [log_len])
        .unwrap();
    conn.execute(
        "UPDATE items SET revision = ?1, sealed_item_key = ?2, sealed_content = ?3 WHERE id = ?4",
        params![old_row.0, old_row.1, old_row.2, id.0],
    )
    .unwrap();
    match session.get_item(id) {
        Err(CoreError::Integrity(msg)) => assert!(msg.contains("rolled back"), "{msg}"),
        other => panic!("expected rollback detection, got {other:?}"),
    }

    // Deleting the stored head as well does not help.
    conn.execute("DELETE FROM vault_heads", []).unwrap();
    assert_integrity(session.get_item(id));
}

#[test]
fn forged_meta_detected() {
    let (f, mut session, _sk) = init();
    let work = session.create_vault("Work").unwrap();
    let conn = raw(&data_root(&f));
    let personal_meta: Vec<u8> = conn
        .query_row(
            "SELECT sealed_meta FROM vaults WHERE id != ?1",
            [work.0],
            |r| r.get(0),
        )
        .unwrap();
    // Another vault's sealed name, then a flipped byte.
    conn.execute(
        "UPDATE vaults SET sealed_meta = ?1 WHERE id = ?2",
        params![personal_meta, work.0],
    )
    .unwrap();
    assert_integrity_reason(
        session.list_vaults(),
        "vault metadata does not match the vault log",
    );
    let mut flipped = personal_meta.clone();
    flipped[30] ^= 1;
    conn.execute(
        "UPDATE vaults SET sealed_meta = ?1 WHERE id = ?2",
        params![flipped, work.0],
    )
    .unwrap();
    assert_integrity_reason(
        session.list_vaults(),
        "vault metadata does not match the vault log",
    );
}

#[test]
fn vault_deleted_flag_outside_log_detected() {
    let (f, mut session, _sk) = init();
    let work = session.create_vault("Work").unwrap();
    let conn = raw(&data_root(&f));
    // Hiding a live vault.
    conn.execute("UPDATE vaults SET deleted = 1 WHERE id = ?1", [work.0])
        .unwrap();
    assert_integrity(session.list_vaults());
    conn.execute("UPDATE vaults SET deleted = 0 WHERE id = ?1", [work.0])
        .unwrap();
    // Bringing back a deleted one.
    session.delete_vault(work, 1).unwrap();
    conn.execute("UPDATE vaults SET deleted = 0 WHERE id = ?1", [work.0])
        .unwrap();
    assert_integrity(session.list_vaults());
}

#[test]
fn item_row_with_wrong_revision_detected() {
    let (f, mut session, _sk) = init();
    let (a, _b) = two_items(&mut session);
    let conn = raw(&data_root(&f));
    conn.execute(
        "UPDATE items SET revision = revision + 1 WHERE id = ?1",
        [a.0],
    )
    .unwrap();
    assert_integrity_reason(
        session.get_item(a),
        "item revision does not match the vault log",
    );
}

#[test]
fn extra_or_missing_item_rows_detected() {
    let (f, mut session, _sk) = init();
    let (a, b) = two_items(&mut session);
    let conn = raw(&data_root(&f));
    conn.execute("DELETE FROM items WHERE id = ?1", [b.0])
        .unwrap();
    assert_integrity(session.get_item(a));
    assert_integrity(session.list_items(None, None));

    // The withheld item itself is not reported as one that never existed.
    const MISSING: &str = "item recorded in the vault log is missing";
    assert_integrity_reason(session.get_item(b), MISSING);
    assert_integrity_reason(session.update_item(b, 1, &note("x")), MISSING);
    assert_integrity_reason(session.delete_item(b, 1), MISSING);
}

#[test]
fn unknown_ids_are_not_found() {
    let (_f, mut session, _sk) = init();
    two_items(&mut session);
    let unknown = maurus_core::Id([7; 16]);
    assert_eq!(session.get_item(unknown).unwrap_err(), CoreError::NotFound);
    assert_eq!(
        session.update_item(unknown, 1, &note("x")).unwrap_err(),
        CoreError::NotFound
    );
    assert_eq!(
        session.delete_item(unknown, 1).unwrap_err(),
        CoreError::NotFound
    );
    assert_eq!(
        session.list_items(Some(unknown), None).unwrap_err(),
        CoreError::NotFound
    );
    assert_eq!(
        session.add_item(unknown, &note("x")).unwrap_err(),
        CoreError::NotFound
    );
}

/// Removes a vault's own row, leaving what refers to it.
fn withhold_vault_row(conn: &Connection, vault: maurus_core::VaultId) {
    conn.pragma_update(None, "foreign_keys", "OFF").unwrap();
    conn.execute("DELETE FROM vaults WHERE id = ?1", [vault.0])
        .unwrap();
}

#[test]
fn missing_vault_row_detected() {
    const MISSING: &str = "a vault row is missing";
    let (f, mut session, _sk) = init();
    let home = personal(&mut session);
    let work = session.create_vault("Work").unwrap();
    let id = session.add_item(work, &note("desk")).unwrap();
    withhold_vault_row(&raw(&data_root(&f)), work);

    assert_integrity_reason(session.list_vaults(), MISSING);
    assert_integrity_reason(session.list_items(None, None), MISSING);
    assert_integrity_reason(session.list_items(Some(home), None), MISSING);
    assert_integrity_reason(session.get_item(id), MISSING);
    assert_integrity_reason(session.create_vault("New"), MISSING);
    assert_integrity_reason(session.resolve_item("desk"), MISSING);
    assert_integrity_reason(session.add_item(work, &note("x")), MISSING);
    assert_integrity_reason(session.rename_vault(work, "x"), MISSING);
    assert_integrity_reason(session.delete_vault(work, 1), MISSING);
    assert_integrity_reason(session.get_item(maurus_core::Id([7; 16])), MISSING);
}

#[test]
fn any_table_betrays_a_missing_vault_row() {
    const TABLES: [&str; 4] = ["vault_log", "vault_heads", "vault_key_wraps", "items"];
    let (f, mut session, _sk) = init();
    let work = session.create_vault("Work").unwrap();
    session.add_item(work, &note("desk")).unwrap();
    let conn = raw(&data_root(&f));
    withhold_vault_row(&conn, work);
    for kept in TABLES {
        // Only this table still mentions the vault.
        conn.execute_batch("BEGIN").unwrap();
        for table in TABLES.iter().filter(|table| **table != kept) {
            conn.execute(
                &format!("DELETE FROM {table} WHERE vault_id = ?1"),
                [work.0],
            )
            .unwrap();
        }
        conn.execute_batch("COMMIT").unwrap();
        assert_integrity_reason(session.list_vaults(), "a vault row is missing");
        // Rebuild the four rows for the next round.
        conn.execute_batch("DELETE FROM items").unwrap();
        for sql in [
            "INSERT OR IGNORE INTO vault_log VALUES (?1, 0, x'00')",
            "INSERT OR IGNORE INTO vault_heads VALUES (?1, 1, zeroblob(32))",
            "INSERT OR IGNORE INTO vault_key_wraps VALUES
                 (?1, 1, ?1, zeroblob(32), 3, zeroblob(32), x'', ?1, zeroblob(64))",
            "INSERT OR IGNORE INTO items VALUES (?1, ?1, 1, 1, x'', x'', ?1, 0)",
        ] {
            conn.execute(sql, [work.0]).unwrap();
        }
    }
}

#[test]
fn empty_stored_head_is_refused() {
    let (f, mut session, _sk) = init();
    raw(&data_root(&f))
        .execute("UPDATE vault_heads SET len = 0", [])
        .unwrap();
    assert_integrity_reason(session.list_vaults(), "stored vault head is empty");
}

fn account_row(conn: &Connection) -> (Vec<u8>, Vec<u8>, u32) {
    conn.query_row("SELECT salt, sealed_keys, kdf_m FROM account", [], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
    })
    .unwrap()
}

/// Another connection in the middle of a read: writes work, but the
/// write-ahead log cannot be truncated.
fn hold_read_snapshot(root: &Path) -> Connection {
    let conn = raw(root);
    conn.execute_batch("BEGIN; SELECT count(*) FROM items;")
        .unwrap();
    conn
}

/// Another connection in the middle of a write.
fn hold_write_lock(root: &Path) -> Connection {
    let conn = raw(root);
    conn.execute_batch("BEGIN IMMEDIATE").unwrap();
    conn
}

#[test]
fn change_password_fails_unchanged_while_locked() {
    let (f, mut session, _sk) = init();
    let before = account_row(&raw(&data_root(&f)));
    let lock = hold_write_lock(&data_root(&f));
    assert_eq!(
        session
            .change_password(&pw(PASSWORD), &pw("new password"))
            .unwrap_err(),
        CoreError::Busy
    );
    drop(lock);
    assert_eq!(account_row(&raw(&data_root(&f))), before);
    drop(session);
    Session::unlock(&f.dir, &pw(PASSWORD)).unwrap();
}

#[test]
fn change_password_succeeds_during_a_read() {
    let (f, mut session, _sk) = init();
    let reader = hold_read_snapshot(&data_root(&f));
    let changed = session
        .change_password(&pw(PASSWORD), &pw("new password"))
        .unwrap();
    assert!(!changed.wal_truncated);
    drop(reader);
    drop(session);
    assert_eq!(
        Session::unlock(&f.dir, &pw(PASSWORD)).unwrap_err(),
        CoreError::Crypto
    );
    Session::unlock(&f.dir, &pw("new password")).unwrap();
}

#[test]
fn delete_item_fails_unchanged_while_locked() {
    let (f, mut session, _sk) = init();
    let (a, _b) = two_items(&mut session);
    let lock = hold_write_lock(&data_root(&f));
    assert_eq!(session.delete_item(a, 1).unwrap_err(), CoreError::Busy);
    drop(lock);
    session.get_item(a).unwrap();
}

#[test]
fn delete_item_succeeds_during_a_read() {
    let (f, mut session, _sk) = init();
    let (a, b) = two_items(&mut session);
    let _reader = hold_read_snapshot(&data_root(&f));
    session.delete_item(a, 1).unwrap();
    assert_eq!(session.get_item(a).unwrap_err(), CoreError::NotFound);
    session.get_item(b).unwrap();
}

#[test]
fn update_item_succeeds_during_a_read() {
    let (f, mut session, _sk) = init();
    let (a, _b) = two_items(&mut session);
    let _reader = hold_read_snapshot(&data_root(&f));
    session.update_item(a, 1, &note("changed")).unwrap();
    assert_eq!(session.get_item(a).unwrap().item.title, "changed");
}

#[test]
fn rename_vault_succeeds_during_a_read() {
    let (f, mut session, _sk) = init();
    let vault = personal(&mut session);
    let _reader = hold_read_snapshot(&data_root(&f));
    session.rename_vault(vault, "Home").unwrap();
    assert_eq!(session.list_vaults().unwrap(), [(vault, "Home".to_owned())]);
}

#[test]
fn delete_vault_succeeds_during_a_read() {
    let (f, mut session, _sk) = init();
    let vault = personal(&mut session);
    let _reader = hold_read_snapshot(&data_root(&f));
    session.delete_vault(vault, 1).unwrap();
    assert!(session.list_vaults().unwrap().is_empty());
}

#[test]
fn rename_and_delete_vault_truncate_the_wal() {
    let (f, mut session, _sk) = init();
    let wal = data_root(&f).join("vault.db-wal");
    let vault = personal(&mut session);
    session.rename_vault(vault, "Home").unwrap();
    assert_eq!(fs::metadata(&wal).unwrap().len(), 0);
    session.delete_vault(vault, 2).unwrap();
    assert_eq!(fs::metadata(&wal).unwrap().len(), 0);
}

#[test]
fn two_sessions_interleave_writes() {
    const EACH: usize = 4;
    // Each try already waits up to five seconds for the lock.
    const MAX_TRIES: usize = 10;
    let (f, mut first, _sk) = init();
    let vault = personal(&mut first);
    // Opened, and its vault read, before the other session writes.
    let mut second = Session::unlock(&f.dir, &pw(PASSWORD)).unwrap();
    assert!(second.list_items(None, None).unwrap().is_empty());

    // In strict alternation, then at the same time.
    let mut expected = Vec::new();
    for i in 0..EACH {
        for (name, session) in [("first", &mut first), ("second", &mut second)] {
            let title = format!("{name} {i}");
            session.add_item(vault, &note(&title)).unwrap();
            expected.push(title);
        }
    }
    std::thread::scope(|scope| {
        for (name, session) in [("third", &mut first), ("fourth", &mut second)] {
            scope.spawn(move || {
                for i in 0..EACH {
                    let item = note(&format!("{name} {i}"));
                    // Busy means nothing was written, so trying again must
                    // not add the item twice.
                    let mut tries = 1;
                    while let Err(error) = session.add_item(vault, &item) {
                        assert_eq!(error, CoreError::Busy);
                        assert!(tries < MAX_TRIES, "still busy after {tries} tries");
                        tries += 1;
                        std::thread::yield_now();
                    }
                }
            });
            expected.extend((0..EACH).map(|i| format!("{name} {i}")));
        }
    });
    expected.sort();

    let mut fresh = Session::unlock(&f.dir, &pw(PASSWORD)).unwrap();
    for session in [&mut first, &mut second, &mut fresh] {
        let mut titles: Vec<_> = session
            .list_items(None, None)
            .unwrap()
            .into_iter()
            .map(|item| item.title)
            .collect();
        titles.sort();
        assert_eq!(titles, expected);
    }
}

#[test]
fn item_moved_to_another_vault_detected() {
    let (f, mut session, _sk) = init();
    let (a, _b) = two_items(&mut session);
    let work = session.create_vault("Work").unwrap();
    let conn = raw(&data_root(&f));
    conn.execute(
        "UPDATE items SET vault_id = ?1 WHERE id = ?2",
        params![work.0, a.0],
    )
    .unwrap();
    assert_integrity(session.get_item(a));
    assert_integrity(session.list_items(Some(work), None));
}

/// The row is found by its id in both vaults, and must not be taken from the
/// wrong one.
#[test]
fn item_copied_to_another_vault_detected() {
    let (f, mut session, _sk) = init();
    let (a, b) = two_items(&mut session);
    let work = session.create_vault("Work").unwrap();
    let conn = raw(&data_root(&f));
    conn.execute_batch(&format!(
        "CREATE TEMP TABLE copy AS SELECT * FROM items WHERE id = x'{a}';
         UPDATE copy SET vault_id = x'{work}';
         INSERT INTO items SELECT * FROM copy;"
    ))
    .unwrap();
    assert_integrity(session.get_item(a));
    assert_integrity(session.update_item(a, 1, &note("x")));
    assert_integrity(session.delete_item(a, 1));
    assert_integrity(session.list_items(None, None));
    // The other vault is not affected.
    session.get_item(b).unwrap();
    let live: i64 = conn
        .query_row(
            "SELECT count(*) FROM items WHERE id = ?1 AND revision = 1 AND deleted = 0",
            [a.0],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(live, 2);
}

/// They would tell whoever has the disk when each item was used.
#[test]
fn database_holds_no_times() {
    let (f, mut session, _sk) = init();
    two_items(&mut session);
    let conn = raw(&data_root(&f));
    let mut columns = conn
        .prepare(
            "SELECT t.name || '.' || c.name FROM sqlite_schema t, pragma_table_info(t.name) c
             WHERE t.type = 'table' AND c.name IN ('created', 'updated')",
        )
        .unwrap();
    let columns = columns.query_map([], |r| r.get(0)).unwrap();
    let columns: Vec<String> = columns.collect::<Result<_, _>>().unwrap();
    assert!(columns.is_empty(), "{columns:?}");
}

#[test]
fn tampered_wrap_detected() {
    let (f, mut session, _sk) = init();
    let (a, _b) = two_items(&mut session);
    let conn = raw(&data_root(&f));
    for (column, reason) in [
        ("wrapped", "vault key grant signature is invalid"),
        ("signature", "vault key grant signature is invalid"),
        ("commitment", "vault key grant does not match the vault log"),
        (
            "recipient_x25519",
            "vault key grant is made out to another key",
        ),
        ("signer_id", "vault key grant signer does not hold Manage"),
    ] {
        let old: Vec<u8> = conn
            .query_row(&format!("SELECT {column} FROM vault_key_wraps"), [], |r| {
                r.get(0)
            })
            .unwrap();
        let mut bad = old.clone();
        bad[5] ^= 1;
        conn.execute(&format!("UPDATE vault_key_wraps SET {column} = ?1"), [&bad])
            .unwrap();
        // This session has the key cached; the grant is verified all the same.
        assert_integrity_reason(session.get_item(a), reason);
        // A fresh session has no cached key.
        drop(session);
        session = Session::unlock(&f.dir, &pw(PASSWORD)).unwrap();
        assert_integrity_reason(session.get_item(a), reason);
        conn.execute(&format!("UPDATE vault_key_wraps SET {column} = ?1"), [&old])
            .unwrap();
        session.get_item(a).unwrap();
    }
    // A grant below Manage is refused: the signer must hold Manage.
    conn.execute("UPDATE vault_key_wraps SET level = 2", [])
        .unwrap();
    assert_integrity_reason(
        session.get_item(a),
        "vault key grant signer does not hold Manage",
    );
    // A missing grant.
    conn.execute("UPDATE vault_key_wraps SET level = 3", [])
        .unwrap();
    session.get_item(a).unwrap();
    conn.execute("DELETE FROM vault_key_wraps", []).unwrap();
    assert_integrity_reason(session.get_item(a), "no vault key grant");
}

#[test]
fn oversized_content_rejected() {
    let (f, mut session, _sk) = init();
    let vault = personal(&mut session);
    let mut big = note("big");
    big.notes = secret(&"x".repeat(MAX_ITEM_PLAINTEXT + 1));
    assert_eq!(
        session.add_item(vault, &big).unwrap_err(),
        CoreError::InvalidInput("item is too large")
    );
    // The largest accepted item still round-trips.
    let mut largest = note("t");
    let overhead = encode_item(&largest).len();
    largest.notes = secret(&"y".repeat(MAX_ITEM_PLAINTEXT - overhead - 2));
    assert!(encode_item(&largest).len() <= MAX_ITEM_PLAINTEXT);
    let id = session.add_item(vault, &largest).unwrap();
    assert!(same(&session.get_item(id).unwrap().item, &largest));

    // A stored blob beyond the cap is refused before it is hashed or opened.
    let conn = raw(&data_root(&f));
    conn.execute(
        "UPDATE items SET sealed_content = zeroblob(?1) WHERE id = ?2",
        params![4 * MAX_ITEM_PLAINTEXT as i64, id.0],
    )
    .unwrap();
    match session.get_item(id) {
        Err(CoreError::Integrity(msg)) => assert!(msg.contains("too large"), "{msg}"),
        other => panic!("expected a size error, got {other:?}"),
    }
}

#[test]
fn vault_create_rename_delete() {
    let (_f, mut session, _sk) = init();
    let work = session.create_vault("Work").unwrap();
    assert_eq!(
        session.create_vault("work").unwrap_err(),
        CoreError::InvalidInput("a vault with this name already exists")
    );
    assert_eq!(
        session.create_vault("").unwrap_err(),
        CoreError::InvalidInput("a vault name cannot be empty")
    );
    session.rename_vault(work, "Office").unwrap();
    let names: Vec<_> = session
        .list_vaults()
        .unwrap()
        .into_iter()
        .map(|(_, n)| n)
        .collect();
    assert_eq!(names, ["Office", "Personal"]);

    let id = session.add_item(work, &note("desk")).unwrap();
    assert_eq!(
        session.delete_vault(work, 2).unwrap_err(),
        CoreError::InvalidInput("vault not empty")
    );
    session.delete_item(id, 1).unwrap();
    session.delete_vault(work, 2).unwrap();
    assert_eq!(session.list_vaults().unwrap().len(), 1);
    assert_eq!(
        session.add_item(work, &note("x")).unwrap_err(),
        CoreError::NotFound
    );
    assert_eq!(
        session.rename_vault(work, "x").unwrap_err(),
        CoreError::NotFound
    );
    // The name of a deleted vault can be reused.
    session.create_vault("Office").unwrap();
}

#[test]
fn secret_key_detects_replaced_file() {
    let (f, session, _sk) = init();
    fs::write(
        data_root(&f).join("secret-key"),
        format!("{}\n", *SecretKey::generate().to_display()),
    )
    .unwrap();
    assert!(matches!(session.secret_key(), Err(CoreError::Integrity(_))));
}

/// The name the caller has seen must still be the vault's when it is deleted.
#[test]
fn delete_vault_refuses_a_renamed_one() {
    let (f, mut first, _sk) = init();
    let work = first.create_vault("Work").unwrap();
    let mut second = Session::unlock(&f.dir, &pw(PASSWORD)).unwrap();
    let seen = second.get_vault(work).unwrap();
    assert_eq!((seen.name.as_str(), seen.revision), ("Work", 1));

    first.rename_vault(work, "Office").unwrap();
    for revision in [seen.revision, 3] {
        assert_eq!(second.delete_vault(work, revision), Err(CoreError::Changed));
    }
    let seen = second.get_vault(work).unwrap();
    assert_eq!((seen.name.as_str(), seen.revision), ("Office", 2));
    second.delete_vault(work, seen.revision).unwrap();
    assert_eq!(first.get_vault(work), Err(CoreError::NotFound));
    assert_eq!(first.delete_vault(work, 2), Err(CoreError::NotFound));
}
