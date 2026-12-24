//! Exports: every live item, in a file of its own.
//!
//! The encrypted format, version 1:
//!
//! ```text
//! header = "MPASSEXP" | version (u16) | m, t, p (u32 each) | salt (16 bytes)
//! file   = header | seal(key, aad("maurus/export/v1", [header]), postcard(vaults))
//! key    = derive_export_key(passphrase, salt, (m, t, p))
//! ```
//!
//! Integers are big endian; `m` is in KiB. `vaults` is a list of pairs of a
//! vault's name and its items ([`ItemV1`]). The Secret Key takes no part, so
//! the file can be opened anywhere, and the passphrase alone protects it.
//!
//! The plaintext format is JSON. Both hold every secret there is, so they are
//! written into buffers of the exact size, which are wiped: one that grew
//! would leave copies behind.

use maurus_crypto::{Aad, KdfParams, Salt, aad, derive_export_key, open, seal};
use secrecy::{ExposeSecret, SecretString};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::session::SEAL_OVERHEAD;
use crate::{CoreError, CustomField, ItemKind, ItemV1, Session};

const MAGIC: &[u8; 8] = b"MPASSEXP";
const VERSION: u16 = 1;
const HEADER_LEN: usize = 8 + 2 + 3 * 4 + 16;

/// Every live item of every live vault, encrypted under `passphrase`, with
/// [`KdfParams::DEFAULT`] and a new salt.
///
/// All vaults are read and verified in one transaction, so the export is one
/// state of them, whatever another process writes meanwhile.
///
/// # Errors
/// [`CoreError::InvalidInput`] if the passphrase is empty or is the master
/// password in effect: without a Secret Key in it, the file would let whoever
/// holds it try master passwords. If that cannot be checked:
/// [`CoreError::Changed`] if the master password was changed since unlock,
/// after which the export can simply be made again; [`CoreError::Crypto`] if the
/// Secret Key file cannot be read; [`CoreError::Integrity`] if it was replaced
/// or the account was damaged. [`CoreError::Integrity`] also if any vault fails
/// verification; [`CoreError::OutOfMemory`]; [`CoreError::Busy`];
/// [`CoreError::Io`].
pub fn export_encrypted(s: &mut Session, passphrase: &SecretString) -> Result<Vec<u8>, CoreError> {
    if passphrase.expose_secret().is_empty() {
        return Err(CoreError::InvalidInput("the export passphrase is empty"));
    }
    if s.is_master_password(passphrase)? {
        return Err(CoreError::InvalidInput(
            "this is your master password: choose another passphrase, because the export file \
             has no Secret Key to protect it",
        ));
    }
    let params = KdfParams::DEFAULT;
    let salt = Salt::random();
    let key = derive_export_key(passphrase, &salt, &params)?;
    let header = encode_header(&params, &salt);
    let plaintext = encode(&s.live_vaults()?);
    let sealed = seal(&key, &file_aad(&header), &plaintext);
    Ok([&header[..], &sealed].concat())
}

/// The vaults, by name, and their items in an export made by
/// [`export_encrypted`].
///
/// The content is only as trustworthy as whoever knew the passphrase.
///
/// # Errors
/// [`CoreError::Crypto`] whatever is wrong: the passphrase, or a file that was
/// changed, cut short or is no export; [`CoreError::OutOfMemory`] if the
/// memory for the key derivation cannot be allocated.
pub fn decrypt_export(
    bytes: &[u8],
    passphrase: &SecretString,
) -> Result<Vec<(String, Vec<ItemV1>)>, CoreError> {
    let (header, sealed) = bytes
        .split_first_chunk::<HEADER_LEN>()
        // Cut short: no reason to spend the time on the key.
        .filter(|(_, sealed)| sealed.len() >= SEAL_OVERHEAD)
        .ok_or(CoreError::Crypto)?;
    let (params, salt) = decode_header(header).ok_or(CoreError::Crypto)?;
    // Refuses parameters out of range before any work.
    let key = derive_export_key(passphrase, &salt, &params)?;
    let plaintext = open(&key, &file_aad(header), sealed)?;
    // A length beyond the input ends the decoding; it allocates nothing.
    let vaults: Vec<(String, Vec<ItemV1>)> =
        postcard::from_bytes(plaintext.expose()).map_err(|_| CoreError::Crypto)?;
    // Only the one encoding that `encode` gives, as in `decode_item`.
    if bool::from(encode(&vaults).ct_eq(plaintext.expose())) {
        Ok(vaults)
    } else {
        Err(CoreError::Crypto)
    }
}

/// Every live item of every live vault as JSON, NOT encrypted. Read and
/// verified as by [`export_encrypted`].
///
/// # Errors
/// [`CoreError::Integrity`] if any vault fails verification;
/// [`CoreError::Busy`]; [`CoreError::Io`].
pub fn export_plaintext(s: &mut Session) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    Ok(to_json(&s.live_vaults()?))
}

fn encode_header(params: &KdfParams, salt: &Salt) -> [u8; HEADER_LEN] {
    let mut header = [0; HEADER_LEN];
    header[..8].copy_from_slice(MAGIC);
    header[8..10].copy_from_slice(&VERSION.to_be_bytes());
    header[10..14].copy_from_slice(&params.m_kib.to_be_bytes());
    header[14..18].copy_from_slice(&params.t.to_be_bytes());
    header[18..22].copy_from_slice(&params.p.to_be_bytes());
    header[22..].copy_from_slice(&salt.0);
    header
}

/// The parameters, not validated, and the salt; `None` if this is no header of
/// version 1.
fn decode_header(header: &[u8; HEADER_LEN]) -> Option<(KdfParams, Salt)> {
    let number = |at: usize| Some(u32::from_be_bytes(header[at..at + 4].try_into().ok()?));
    let params = KdfParams {
        m_kib: number(10)?,
        t: number(14)?,
        p: number(18)?,
    };
    let salt = Salt(header[22..].try_into().ok()?);
    // So that the magic and the version are compared in one place.
    (encode_header(&params, &salt) == *header).then_some((params, salt))
}

fn file_aad(header: &[u8; HEADER_LEN]) -> Aad {
    aad("maurus/export/v1", &[header])
}

fn encode(vaults: &[(String, Vec<ItemV1>)]) -> Zeroizing<Vec<u8>> {
    let len = postcard::experimental::serialized_size(vaults).expect("items always serialize");
    let mut out = Zeroizing::new(vec![0; len]);
    postcard::to_slice(vaults, &mut out).expect("the buffer has the serialized size");
    out
}

/// The vaults as JSON, with a line for each vault and item.
fn to_json(vaults: &[(String, Vec<ItemV1>)]) -> Zeroizing<Vec<u8>> {
    // Written twice: first only to learn the size.
    let mut len = 0;
    write_json(vaults, &mut |part| len += part.len());
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    write_json(vaults, &mut |part| out.extend_from_slice(part.as_bytes()));
    debug_assert_eq!(out.len(), len);
    out
}

/// Hands the JSON to `out`, piece by piece.
fn write_json(vaults: &[(String, Vec<ItemV1>)], out: &mut impl FnMut(&str)) {
    out(r#"{"format":"mpass-plaintext-export","version":1,"vaults":["#);
    write_list(vaults, out, |(name, items), out| {
        out("\n{\"name\":");
        write_string(name, out);
        out(",\"items\":[");
        write_list(items, out, |item, out| {
            out("\n");
            write_item(item, out);
        });
        out("]}");
    });
    out("]}\n");
}

fn write_list<T, F: FnMut(&str)>(list: &[T], out: &mut F, write: impl Fn(&T, &mut F)) {
    for (n, element) in list.iter().enumerate() {
        if n > 0 {
            out(",");
        }
        write(element, out);
    }
}

// These destructure without `..`, so that no new field can be forgotten.

fn write_item(item: &ItemV1, out: &mut impl FnMut(&str)) {
    let ItemV1 {
        title,
        kind,
        notes,
        fields,
    } = item;
    out("{\"title\":");
    write_string(title, out);
    match kind {
        ItemKind::Login {
            username,
            password,
            urls,
            totp,
        } => {
            out(",\"type\":\"login\",\"username\":");
            write_string(username, out);
            out(",\"password\":");
            write_string(password, out);
            out(",\"urls\":[");
            write_list(urls, out, |url, out| write_string(url, out));
            out("],\"totp\":");
            match totp {
                Some(totp) => write_string(totp, out),
                None => out("null"),
            }
        }
        ItemKind::Note => out(",\"type\":\"note\""),
    }
    out(",\"notes\":");
    write_string(notes, out);
    out(",\"fields\":[");
    write_list(fields, out, |field, out| {
        let CustomField {
            name,
            value,
            hidden,
        } = field;
        out("{\"name\":");
        write_string(name, out);
        out(",\"value\":");
        write_string(value, out);
        out(",\"hidden\":");
        out(if *hidden { "true}" } else { "false}" });
    });
    out("]}");
}

/// A JSON string. Besides what JSON demands, all other control characters are
/// escaped too, so that the file does nothing to a terminal it is shown on.
fn write_string(text: &str, out: &mut impl FnMut(&str)) {
    out("\"");
    let mut rest = text;
    while let Some(at) = rest.find(|c: char| c.is_control() || matches!(c, '"' | '\\')) {
        out(&rest[..at]);
        let mut after = rest[at..].chars();
        match after.next() {
            Some('"') => out("\\\""),
            Some('\\') => out("\\\\"),
            Some('\n') => out("\\n"),
            Some('\r') => out("\\r"),
            Some('\t') => out("\\t"),
            // Controls end at U+009F.
            Some(control) => {
                out("\\u00");
                for shift in [4, 0] {
                    let digit = (control as usize >> shift) & 0xf;
                    out(&"0123456789abcdef"[digit..=digit]);
                }
            }
            None => {}
        }
        rest = after.as_str();
    }
    out(rest);
    out("\"");
}

#[cfg(test)]
mod tests {
    use maurus_crypto::derive;

    use super::*;
    use crate::model::tests::{login, secret};
    use crate::session::vaults::BEFORE_EACH_VAULT;
    use crate::store::TRANSACTIONS;
    use crate::{CustomField, DataDir, ItemKind};

    const MASTER: &str = "master p\u{00E4}ssword";
    const PASSPHRASE: &str = "export passphrase";

    /// From tools/vectors/export.py: [`vector_vaults`] under [`PASSPHRASE`],
    /// with the cheapest parameters and a fixed salt and nonce.
    const VECTOR: &str = "\
        4d50415353455850000100010000000000030000000105050505050505050505050505050505\
        0606060606060606060606060606060606060606060606061d2a7830eea8ab85e11e015ae120\
        09fd5e9c783155777b4e7c5b1a448bf2e1290c970ba50da8abe1c6c34cf82583d88d6d64d9e6\
        36607f1cfe8d846f4c4b6499e11ef9326612a282154fb3fa2d468a6ead4a796d4625ca8b0b1c\
        369d0a307f454d9f58a7c59f7ca70d8230bb6badb62f3451b4820157f2470f1e003f6b42ea1b\
        22fd5d0f6828ef46176ece6ef8f251dad2e2bf045a018f0ee9cba0f75a016a7600710d0aa7dc\
        fa5d1c814dc63a5ea28df5faa87ee50ca8f18807843e9093bdfc407226862042155396e2d4c7\
        fdb058e0ce311a920e447ba00416a1d815c353a80fd9150bac9aae091478675525501a18e742\
        2fa81426cdf4889578d6c7a40ef1049bb0fb55dbaecfddeff395fabdade6b3fe8d29187dced1\
        19bbb58a5751ac0b061c2319019cd49c7b37\
        ";

    fn vector() -> Vec<u8> {
        let digits: Vec<char> = VECTOR.chars().filter(|c| !c.is_whitespace()).collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(&String::from_iter(pair), 16).unwrap())
            .collect()
    }

    fn vector_vaults() -> Vec<(String, Vec<ItemV1>)> {
        let mail = ItemV1 {
            title: "Mail".into(),
            kind: ItemKind::Login {
                username: "alice".into(),
                password: secret("p\u{e4}ss \"1\""),
                urls: vec!["https://mail.example".into()],
                totp: Some(secret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")),
            },
            notes: secret(&format!("line 1\nline 2\n{}", "n".repeat(130))),
            fields: vec![
                CustomField {
                    name: "pin".into(),
                    value: secret("1234"),
                    hidden: true,
                },
                CustomField {
                    name: "plan".into(),
                    value: secret("free"),
                    hidden: false,
                },
            ],
        };
        vec![
            ("Personal".into(), vec![mail, note("Wifi", "in the hall")]),
            ("Work".into(), Vec::new()),
        ]
    }

    fn pw(s: &str) -> SecretString {
        SecretString::from(s.to_owned())
    }

    fn note(title: &str, notes: &str) -> ItemV1 {
        ItemV1 {
            title: title.into(),
            kind: ItemKind::Note,
            notes: secret(notes),
            fields: Vec::new(),
        }
    }

    fn session() -> (tempfile::TempDir, DataDir, Session) {
        let tmp = tempfile::tempdir().unwrap();
        let dir = DataDir {
            root: tmp.path().join("data"),
        };
        let (session, _) = Session::init(&dir, &pw(MASTER), KdfParams::MINIMUM).unwrap();
        (tmp, dir, session)
    }

    /// Two vaults with items, and what they hold.
    fn filled(session: &mut Session) -> Vec<(String, Vec<ItemV1>)> {
        let personal = session.list_vaults().unwrap()[0].0;
        let work = session.create_vault("Work").unwrap();
        for item in [note("Wifi", "router"), login()] {
            session.add_item(personal, &item).unwrap();
        }
        session.add_item(work, &note("Door", "4711")).unwrap();
        vec![
            ("Personal".into(), vec![login(), note("Wifi", "router")]),
            ("Work".into(), vec![note("Door", "4711")]),
        ]
    }

    #[test]
    fn export_roundtrip() {
        let (_tmp, _dir, mut session) = session();
        let expected = filled(&mut session);
        let file = export_encrypted(&mut session, &pw(PASSPHRASE)).unwrap();
        assert_eq!(decrypt_export(&file, &pw(PASSPHRASE)).unwrap(), expected);

        // The normal parameters, though the account has cheaper ones.
        assert_eq!(file[..10], *b"MPASSEXP\0\x01");
        assert_eq!(file[10..22], [0, 4, 0, 0, 0, 0, 0, 3, 0, 0, 0, 4]);
        for shown in ["Mail", "Personal", "alice", "4711"] {
            assert!(!file.windows(shown.len()).any(|w| w == shown.as_bytes()));
        }
        // A salt of its own each time.
        let again = export_encrypted(&mut session, &pw(PASSPHRASE)).unwrap();
        assert_ne!(file[22..38], again[22..38]);
    }

    #[test]
    fn export_leaves_out_deleted_items_and_vaults() {
        let (_tmp, _dir, mut session) = session();
        filled(&mut session);
        let personal = session.list_vaults().unwrap()[0].0;
        let mail = session.resolve_item("Mail").unwrap();
        session.delete_item(mail, 1).unwrap();
        let gone = session.create_vault("Gone").unwrap();
        let item = session.add_item(gone, &note("Old", "x")).unwrap();
        session.delete_item(item, 1).unwrap();
        session.delete_vault(gone, 1).unwrap();
        session.create_vault("empty").unwrap();
        let wifi = session.resolve_item("Wifi").unwrap();
        session.update_item(wifi, 1, &note("Wifi", "new")).unwrap();
        session.add_item(personal, &note("attic", "")).unwrap();

        let expected = [
            ("empty".to_owned(), vec![]),
            (
                "Personal".to_owned(),
                vec![note("attic", ""), note("Wifi", "new")],
            ),
            ("Work".to_owned(), vec![note("Door", "4711")]),
        ];
        let file = export_encrypted(&mut session, &pw(PASSPHRASE)).unwrap();
        assert_eq!(decrypt_export(&file, &pw(PASSPHRASE)).unwrap(), expected);
        let json = export_plaintext(&mut session).unwrap();
        assert_eq!(*json, *to_json(&expected));
    }

    #[test]
    fn export_refuses_a_vault_that_fails_verification() {
        let (_tmp, dir, mut session) = session();
        filled(&mut session);
        // Content that no longer matches the signed log, in one vault only.
        rusqlite::Connection::open(dir.db_path())
            .unwrap()
            .execute(
                "UPDATE items SET sealed_content = zeroblob(64) WHERE rowid = 1",
                [],
            )
            .unwrap();
        for result in [
            export_encrypted(&mut session, &pw(PASSPHRASE)).err(),
            export_plaintext(&mut session).err(),
        ] {
            assert!(
                matches!(result, Some(CoreError::Integrity(_))),
                "{result:?}"
            );
        }
    }

    /// An export reads everything in a single transaction, during which no other
    /// connection can write. That none can write before each vault is not
    /// enough: it would be so with a transaction for each vault as well.
    #[test]
    fn export_is_one_state_of_all_vaults() {
        let (_tmp, dir, mut session) = session();
        let expected = filled(&mut session);
        let writer = rusqlite::Connection::open(dir.db_path()).unwrap();
        writer.busy_timeout(std::time::Duration::ZERO).unwrap();
        let tries = std::rc::Rc::new(std::cell::Cell::new(0));
        let counted = tries.clone();
        BEFORE_EACH_VAULT.set(Some(Box::new(move || {
            let error = writer
                .execute("UPDATE items SET updated = updated + 1", [])
                .expect_err("another connection could write");
            assert_eq!(
                error.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy)
            );
            counted.set(counted.get() + 1);
        })));
        TRANSACTIONS.set(0);
        let json = export_plaintext(&mut session).unwrap();
        BEFORE_EACH_VAULT.set(None);
        assert_eq!(TRANSACTIONS.get(), 1);
        assert_eq!(tries.get(), 2);
        assert_eq!(*json, *to_json(&expected));
    }

    #[test]
    fn export_test_vector() {
        assert_eq!(
            decrypt_export(&vector(), &pw(PASSPHRASE)).unwrap(),
            vector_vaults()
        );
        assert!(VECTOR.contains(&hex(&encode_header(&KdfParams::MINIMUM, &Salt([5; 16])))));
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn export_wrong_passphrase_fails() {
        for wrong in ["", "export passphrasf", "Export passphrase"] {
            let result = decrypt_export(&vector(), &pw(wrong));
            assert_eq!(result, Err(CoreError::Crypto), "{wrong}");
        }
    }

    #[test]
    fn export_tampered_header_fails() {
        // Magic, version, each parameter, salt.
        for at in (0..HEADER_LEN).step_by(3).chain([9, 13, 17, 21, 37]) {
            let mut file = vector();
            file[at] ^= 1;
            let result = decrypt_export(&file, &pw(PASSPHRASE));
            assert_eq!(result, Err(CoreError::Crypto), "{at}");
        }
        // Other parameters within the limits.
        let mut file = vector();
        file[17] = 4;
        let result = decrypt_export(&file, &pw(PASSPHRASE));
        assert_eq!(result, Err(CoreError::Crypto));
    }

    #[test]
    fn export_tampered_or_cut_body_fails() {
        let file = vector();
        for at in [HEADER_LEN, HEADER_LEN + 24, file.len() - 1] {
            let mut file = file.clone();
            file[at] ^= 1;
            let result = decrypt_export(&file, &pw(PASSPHRASE));
            assert_eq!(result, Err(CoreError::Crypto), "{at}");
        }
        for len in [
            0,
            1,
            HEADER_LEN - 1,
            HEADER_LEN,
            HEADER_LEN + 39,
            file.len() - 1,
        ] {
            let result = decrypt_export(&file[..len], &pw(PASSPHRASE));
            assert_eq!(result, Err(CoreError::Crypto), "{len}");
        }
        let longer = [&file[..], &[0]].concat();
        let result = decrypt_export(&longer, &pw(PASSPHRASE));
        assert_eq!(result, Err(CoreError::Crypto));
    }

    /// `body` as an export file, validly sealed.
    fn sealed(params: &KdfParams, key: &maurus_crypto::Key32, body: &[u8]) -> Vec<u8> {
        let header = encode_header(params, &Salt([5; 16]));
        [&header[..], &seal(key, &file_aad(&header), body)].concat()
    }

    #[test]
    fn export_rejects_weak_params() {
        let weak = [(8, 1, 1), (65535, 3, 1), (65536, 2, 1), (65536, 3, 0)];
        // Would need 4 TiB, or days.
        let huge = [(u32::MAX, 3, 1), (65536, u32::MAX, 1), (4_194_305, 3, 1)];
        for (m_kib, t, p) in weak.into_iter().chain(huge) {
            let params = KdfParams { m_kib, t, p };
            // The key is that of acceptable parameters: whoever made such a
            // file could seal it with any.
            let key = derive_export_key(&pw(PASSPHRASE), &Salt([5; 16]), &KdfParams::MINIMUM);
            let file = sealed(&params, &key.unwrap(), &encode(&vector_vaults()));
            let result = decrypt_export(&file, &pw(PASSPHRASE));
            assert_eq!(result, Err(CoreError::Crypto), "{params:?}");
        }
    }

    /// The passphrase does not make the content trustworthy.
    #[test]
    fn export_with_a_malformed_body_fails() {
        let params = KdfParams::MINIMUM;
        let key = derive_export_key(&pw(PASSPHRASE), &Salt([5; 16]), &params).unwrap();
        let open = |body: &[u8]| decrypt_export(&sealed(&params, &key, body), &pw(PASSPHRASE));
        assert_eq!(open(&[0]), Ok(Vec::new()));
        let huge = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1];
        for body in [
            &[][..],
            // More vaults, a longer name, more items than there are.
            &huge,
            &[&[1][..], &huge].concat(),
            &[&[1, 0][..], &huge].concat(),
            // Not UTF-8; an unknown kind of item.
            &[1, 1, 0xff, 0],
            &[1, 0, 1, 0, 9, 0, 0],
            // Trailing bytes, and a length written in two bytes.
            &[0, 0],
            &[0x80, 0],
        ] {
            assert_eq!(open(body), Err(CoreError::Crypto), "{body:?}");
        }
    }

    const EMPTY: CoreError = CoreError::InvalidInput("the export passphrase is empty");
    const REUSED: CoreError = CoreError::InvalidInput(
        "this is your master password: choose another passphrase, because the export file has no \
         Secret Key to protect it",
    );

    #[test]
    fn export_refuses_empty_passphrase() {
        let (_tmp, _dir, mut session) = session();
        assert_eq!(export_encrypted(&mut session, &pw("")), Err(EMPTY));
    }

    #[test]
    fn export_refuses_master_password() {
        let (_tmp, dir, mut session) = session();
        // However it is typed.
        for same in [MASTER, "master pa\u{0308}ssword"] {
            assert_eq!(export_encrypted(&mut session, &pw(same)), Err(REUSED));
        }
        // The one in effect, though another session changed it meanwhile.
        let mut other = Session::unlock(&dir, &pw(MASTER)).unwrap();
        let _ = other
            .change_password(&pw(MASTER), &pw("new password"))
            .unwrap();
        assert_eq!(
            export_encrypted(&mut session, &pw("new password")),
            Err(REUSED)
        );
        // Whether another one is the new master password cannot be told.
        for other in [MASTER, PASSPHRASE] {
            let result = export_encrypted(&mut session, &pw(other));
            assert_eq!(result, Err(CoreError::Changed));
        }
        // The session that made the change knows about it, as does a new one.
        export_encrypted(&mut other, &pw(PASSPHRASE)).unwrap();
        let mut session = Session::unlock(&dir, &pw("new password")).unwrap();
        export_encrypted(&mut session, &pw(PASSPHRASE)).unwrap();
    }

    #[test]
    fn export_refuses_a_damaged_account() {
        let (_tmp, dir, mut session) = session();
        let conn = rusqlite::Connection::open(dir.db_path()).unwrap();
        conn.execute_batch("CREATE TEMP TABLE good AS SELECT * FROM account")
            .unwrap();
        for (damage, by_password_change) in [
            ("salt = zeroblob(16)", true),
            ("x25519_pub = zeroblob(32)", false),
            ("ed25519_pub = zeroblob(32)", false),
            ("sealed_keys = zeroblob(8)", false),
        ] {
            conn.execute(&format!("UPDATE account SET {damage}"), [])
                .unwrap();
            let error = export_encrypted(&mut session, &pw(MASTER)).unwrap_err();
            if by_password_change {
                assert_eq!(error, CoreError::Changed, "{damage}");
            } else {
                assert!(matches!(error, CoreError::Integrity(_)), "{damage}");
            }
            conn.execute_batch("DELETE FROM account; INSERT INTO account SELECT * FROM good")
                .unwrap();
        }
        // Parameters that were lowered, though not below the limit.
        let _ = session
            .change_password(&pw(MASTER), &pw("new password"))
            .unwrap();
        conn.execute("UPDATE account SET kdf_m = 65536", [])
            .unwrap();
        let error = export_encrypted(&mut session, &pw(PASSPHRASE)).unwrap_err();
        assert!(matches!(error, CoreError::Integrity(_)), "{error:?}");
    }

    #[test]
    fn a_file_cut_short_is_refused_before_the_key_derivation() {
        // The key would take many seconds.
        let params = KdfParams {
            m_kib: 1024 * 1024,
            t: 20,
            p: 1,
        };
        let header = encode_header(&params, &Salt([5; 16]));
        let start = std::time::Instant::now();
        for len in [0, 24, SEAL_OVERHEAD - 1] {
            let file = [&header[..], &vec![0; len]].concat();
            let result = decrypt_export(&file, &pw(PASSPHRASE));
            assert_eq!(result, Err(CoreError::Crypto), "{len}");
        }
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }

    /// If it cannot be told, there is no export.
    #[test]
    fn export_fails_if_the_master_password_cannot_be_checked() {
        let (_tmp, dir, mut session) = session();
        let conn = rusqlite::Connection::open(dir.db_path()).unwrap();
        conn.execute("UPDATE account SET kdf_m = 8", []).unwrap();
        let result = export_encrypted(&mut session, &pw(MASTER));
        assert!(matches!(result, Err(CoreError::Integrity(_))), "{result:?}");
        conn.execute("UPDATE account SET kdf_m = 65536", [])
            .unwrap();
        std::fs::remove_file(dir.secret_key_path()).unwrap();
        let result = export_encrypted(&mut session, &pw(MASTER));
        assert_eq!(result, Err(CoreError::Crypto));
    }

    #[test]
    fn plaintext_is_exact_json() {
        let mut vaults = vector_vaults();
        vaults[0].1[0].notes = secret("a\nb");
        vaults[0].0 = "q\"\\/".into();
        vaults[0].1[1].notes = secret("\r\t\0\u{8}\u{1b}[2J\u{7f}\u{9b}\u{e9}\u{2028}\u{1f600}");
        let expected = concat!(
            r#"{"format":"mpass-plaintext-export","version":1,"vaults":["#,
            "\n",
            r#"{"name":"q\"\\/","items":["#,
            "\n",
            r#"{"title":"Mail","type":"login","username":"alice","password":"p\u{e4}ss \"1\"","#,
            r#""urls":["https://mail.example"],"totp":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ","#,
            r#""notes":"a\nb","fields":[{"name":"pin","value":"1234","hidden":true},"#,
            r#"{"name":"plan","value":"free","hidden":false}]},"#,
            "\n",
            r#"{"title":"Wifi","type":"note","notes":"\r\t\u0000\u0008\u001b[2J\u007f\u009b"#,
            "\u{e9}\u{2028}\u{1f600}",
            r#"","fields":[]}]},"#,
            "\n",
            r#"{"name":"Work","items":[]}]}"#,
            "\n",
        )
        .replace(r"\u{e4}", "\u{e4}");
        let json = to_json(&vaults);
        assert_eq!(std::str::from_utf8(&json).unwrap(), expected);
        // Never grew, so it left no copy behind.
        assert_eq!(json.capacity(), json.len());
        assert_eq!(
            *to_json(&[]),
            *b"{\"format\":\"mpass-plaintext-export\",\"version\":1,\"vaults\":[]}\n"
        );
    }

    #[test]
    fn a_login_without_totp_has_null() {
        let mut item = login();
        if let ItemKind::Login { totp, urls, .. } = &mut item.kind {
            *totp = None;
            urls.push("b".into());
        }
        let json = to_json(&[("v".into(), vec![item])]);
        let json = std::str::from_utf8(&json).unwrap();
        assert!(json.contains(r#""urls":["https://example.com","b"],"totp":null,"notes":"#));
    }

    /// The Secret Key takes no part, nor does the label of another key.
    #[test]
    fn export_key_is_not_an_account_key() {
        let (_tmp, _dir, session) = session();
        let salt = Salt([5; 16]);
        let params = KdfParams::MINIMUM;
        let sk = session.secret_key().unwrap();
        let account = derive(&pw(PASSPHRASE), &salt, &sk, &params).unwrap();
        let file = sealed(&params, &account.kek, &[0]);
        let result = decrypt_export(&file, &pw(PASSPHRASE));
        assert_eq!(result, Err(CoreError::Crypto));
    }
}
