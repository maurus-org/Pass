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
//! Whoever made a file chose all that is in it, and knowing its passphrase proves
//! nothing about them. So the number of vaults, items, fields and addresses is
//! limited, and checked before any of them is built: an empty note takes 4 bytes
//! in the file and 168 in memory. The limits hold for writing as well, so that
//! whatever [`export_encrypted`] writes, [`decrypt_export`] opens.
//!
//! The plaintext format is JSON, and cannot be read back. Both hold every secret
//! there is, so they are written into buffers of the exact size, which are wiped:
//! one that grew would leave copies behind.

use std::fmt;

use maurus_crypto::{Aad, KdfParams, Key32, Salt, aad, derive_export_key, open, seal};
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::model::{MAX_ITEM_FIELDS, MAX_ITEM_URLS, TOO_MANY_FIELDS, TOO_MANY_URLS};
use crate::session::{ITEM_TOO_LARGE, MAX_ITEM_PLAINTEXT, SEAL_OVERHEAD};
use crate::{
    CoreError, CustomField, ItemId, ItemKind, ItemV1, Session, check_item, check_vault_name,
};

const MAGIC: &[u8; 8] = b"MPASSEXP";
const VERSION: u16 = 1;
const HEADER_LEN: usize = 8 + 2 + 3 * 4 + 16;
/// How every plaintext export begins.
const JSON_START: &str = r#"{"format":"mpass-plaintext-export","#;

/// The largest encrypted export, in bytes.
pub const MAX_EXPORT_FILE: usize = 64 * 1024 * 1024;
const MAX_VAULTS: usize = 1000;
/// In all vaults together.
const MAX_ITEMS: usize = 100_000;
/// Custom fields and web addresses, in all items together. The limits of one
/// item are [`MAX_ITEM_FIELDS`], [`MAX_ITEM_URLS`] and [`MAX_ITEM_PLAINTEXT`].
const MAX_PARTS: usize = 1_000_000;

const FILE_TOO_LARGE: CoreError = CoreError::OverLimit("an export can have at most 64 MiB");
const TOO_MANY_VAULTS: CoreError = CoreError::OverLimit("an export can have at most 1,000 vaults");
const TOO_MANY_ITEMS: CoreError = CoreError::OverLimit("an export can have at most 100,000 items");
const TOO_MANY_PARTS: CoreError = CoreError::OverLimit(
    "an export can have at most 1,000,000 custom fields and web addresses together",
);

/// What a file is, as far as its beginning tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportKind {
    /// An encrypted export that this version reads. It can still be damaged.
    Encrypted,
    /// An export that is not encrypted. Those cannot be read back.
    Plaintext,
    /// No export of `mpass`.
    NotAnExport,
    /// An encrypted export in a later version of the format.
    NewerVersion,
    /// It looks like an encrypted export, but no `mpass` writes one with such a
    /// version or such key derivation parameters.
    BadParameters,
}

/// The content of an encrypted export. Only [`decrypt_export`] makes one, so its
/// numbers and sizes are within the limits. Nothing else about it was checked:
/// see [`Session::plan_import`].
pub struct Export {
    vaults: Vec<(String, Vec<ItemV1>)>,
}

impl Export {
    /// The vaults, by name, with their items.
    #[must_use]
    pub fn vaults(&self) -> &[(String, Vec<ItemV1>)] {
        &self.vaults
    }

    pub(crate) fn into_vaults(self) -> Vec<(String, Vec<ItemV1>)> {
        self.vaults
    }

    /// Any vaults, as if they had come out of a file.
    #[cfg(test)]
    pub(crate) fn unchecked(vaults: Vec<(String, Vec<ItemV1>)>) -> Self {
        Self { vaults }
    }
}

/// Numbers only: whoever made the file chose the names.
impl fmt::Debug for Export {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Export({} vaults)", self.vaults.len())
    }
}

/// Why the vaults cannot be exported encrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportObstacle {
    /// The limit, or what is wrong with the item.
    pub reason: &'static str,
    /// The item that is the cause, if it is one.
    pub item: Option<ItemId>,
}

/// Tells what a file is from its first bytes, of which 64 are enough. Needs no
/// passphrase, and does no work.
#[must_use]
pub fn inspect_export(header: &[u8]) -> ExportKind {
    let Some(rest) = header.strip_prefix(MAGIC) else {
        return if header.starts_with(JSON_START.as_bytes()) {
            ExportKind::Plaintext
        } else {
            ExportKind::NotAnExport
        };
    };
    match rest.first_chunk().copied().map(u16::from_be_bytes) {
        Some(VERSION) => {}
        Some(version) if version > VERSION => return ExportKind::NewerVersion,
        Some(_) => return ExportKind::BadParameters,
        // Cut short: a damaged export.
        None => return ExportKind::Encrypted,
    }
    let Some((params, _)) = header.first_chunk().and_then(decode_header) else {
        return ExportKind::Encrypted;
    };
    // The lower limit is that of `KdfParams::validate`. The upper one is stricter:
    // every export is written with the default, and a file from someone else
    // must not cost more time and memory than that.
    let (min, max) = (KdfParams::MINIMUM, KdfParams::DEFAULT);
    let in_range = (min.m_kib..=max.m_kib).contains(&params.m_kib)
        && (min.t..=max.t).contains(&params.t)
        && (min.p..=max.p).contains(&params.p);
    if in_range {
        ExportKind::Encrypted
    } else {
        ExportKind::BadParameters
    }
}

/// What would make [`export_encrypted`] refuse the vaults as they are now, if
/// anything. To be asked before the user is asked for a passphrase.
///
/// # Errors
/// [`CoreError::Integrity`] if any vault fails verification;
/// [`CoreError::Busy`]; [`CoreError::Io`].
pub fn export_obstacle(s: &mut Session) -> Result<Option<ExportObstacle>, CoreError> {
    let live = s.live_vaults()?;
    match check_exportable(&live.vaults) {
        Ok(()) => Ok(None),
        Err(CoreError::OverLimit(reason)) => Ok(Some(ExportObstacle { reason, item: None })),
        Err(CoreError::BadEntry {
            vault,
            item,
            title: _,
            reason,
        }) => Ok(Some(ExportObstacle {
            reason,
            item: item.map(|item| live.ids[vault][item]),
        })),
        Err(error) => Err(error),
    }
}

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
/// verification; [`CoreError::OverLimit`] or [`CoreError::BadEntry`] if
/// [`decrypt_export`] or [`Session::plan_import`] would refuse the file (see
/// [`export_obstacle`]); [`CoreError::OutOfMemory`]; [`CoreError::Busy`];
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
    seal_vaults(&s.live_vaults()?.vaults, passphrase)
}

/// The file that holds `vaults`.
fn seal_vaults(
    vaults: &[(String, Vec<ItemV1>)],
    passphrase: &SecretString,
) -> Result<Vec<u8>, CoreError> {
    check_exportable(vaults)?;
    let params = KdfParams::DEFAULT;
    let salt = Salt::random();
    let key = file_key(passphrase, &salt, &params)?;
    let header = encode_header(&params, &salt);
    let sealed = seal(&key, &file_aad(&header), &encode(vaults));
    Ok([&header[..], &sealed].concat())
}

/// Opens an export made by [`export_encrypted`].
///
/// The content is only as trustworthy as whoever knew the passphrase. Memory and
/// time are bounded whatever the file holds.
///
/// # Errors
/// [`CoreError::BadExport`], before any work, if [`inspect_export`] says that it
/// is anything but an encrypted export of this version;
/// [`CoreError::OverLimit`] if it is larger than any export, also before any
/// work, or holds more than one can; [`CoreError::BadEntry`] for the first item
/// that is over a limit of its own; [`CoreError::Crypto`] if the passphrase is
/// wrong or the file was changed, cut short or is malformed;
/// [`CoreError::OutOfMemory`] if the memory for the key derivation cannot be
/// allocated.
pub fn decrypt_export(bytes: &[u8], passphrase: &SecretString) -> Result<Export, CoreError> {
    match inspect_export(bytes) {
        ExportKind::Encrypted => {}
        kind => return Err(CoreError::BadExport(kind)),
    }
    if bytes.len() > MAX_EXPORT_FILE {
        return Err(FILE_TOO_LARGE);
    }
    let (header, sealed) = bytes
        .split_first_chunk::<HEADER_LEN>()
        // Cut short: no reason to spend the time on the key.
        .filter(|(_, sealed)| sealed.len() >= SEAL_OVERHEAD)
        .ok_or(CoreError::Crypto)?;
    let (params, salt) = decode_header(header).ok_or(CoreError::Crypto)?;
    let key = file_key(passphrase, &salt, &params)?;
    let plaintext = open(&key, &file_aad(header), sealed)?;
    let vaults = decode(plaintext.expose())?;
    Ok(Export { vaults })
}

/// The key of a file. Takes most of the time and memory that a small one needs.
fn file_key(
    passphrase: &SecretString,
    salt: &Salt,
    params: &KdfParams,
) -> Result<Key32, CoreError> {
    #[cfg(test)]
    DERIVED.set(DERIVED.get() + 1);
    Ok(derive_export_key(passphrase, salt, params)?)
}

#[cfg(test)]
thread_local! {
    /// How many keys this thread has begun to derive.
    static DERIVED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Refuses what [`decrypt_export`] or [`Session::plan_import`] would.
fn check_exportable(vaults: &[(String, Vec<ItemV1>)]) -> Result<(), CoreError> {
    check_entries(vaults)?;
    let mut totals = Totals::default();
    for (name, items) in vaults {
        totals.add_vault(name, items.len());
        for item in items {
            totals.add_item(item);
        }
    }
    totals.check()
}

/// What an export would hold in all, for the limits that are on that.
#[derive(Default)]
pub(crate) struct Totals {
    vaults: usize,
    items: usize,
    /// Custom fields and web addresses.
    parts: usize,
    /// The encoded vaults, without the number of them.
    bytes: usize,
}

impl Totals {
    /// Adds a vault with room for `items`, which are added on their own.
    pub fn add_vault(&mut self, name: &str, items: usize) {
        self.vaults += 1;
        self.bytes += encoded_len(name) + encoded_len(&items);
    }

    /// Makes room for `items` in a vault that was added without any.
    pub fn fill_vault(&mut self, items: usize) {
        self.bytes += encoded_len(&items) - encoded_len(&0_usize);
    }

    pub fn add_item(&mut self, item: &ItemV1) {
        self.items += 1;
        self.parts += item.fields.len()
            + match &item.kind {
                ItemKind::Login { urls, .. } => urls.len(),
                ItemKind::Note => 0,
            };
        self.bytes += encoded_len(item);
    }

    /// The size of the file.
    fn file_len(&self) -> usize {
        HEADER_LEN + SEAL_OVERHEAD + encoded_len(&self.vaults) + self.bytes
    }

    /// # Errors
    /// [`CoreError::OverLimit`] with the first limit that is exceeded.
    pub fn check(&self) -> Result<(), CoreError> {
        if self.vaults > MAX_VAULTS {
            Err(TOO_MANY_VAULTS)
        } else if self.items > MAX_ITEMS {
            Err(TOO_MANY_ITEMS)
        } else if self.parts > MAX_PARTS {
            Err(TOO_MANY_PARTS)
        } else if self.file_len() > MAX_EXPORT_FILE {
            Err(FILE_TOO_LARGE)
        } else {
            Ok(())
        }
    }
}

/// Checks every name and item by itself. One that is not acceptable refuses
/// them all.
///
/// # Errors
/// [`CoreError::BadEntry`].
pub(crate) fn check_entries(vaults: &[(String, Vec<ItemV1>)]) -> Result<(), CoreError> {
    for (vault, (name, items)) in vaults.iter().enumerate() {
        let bad = |item, title: &str, error| match error {
            CoreError::InvalidInput(reason) => CoreError::BadEntry {
                vault,
                item,
                title: title.to_owned(),
                reason,
            },
            error => error,
        };
        check_vault_name(name).map_err(|error| bad(None, name, error))?;
        for (n, item) in items.iter().enumerate() {
            let checked = check_item(item).and_then(|()| {
                // As `encode_item` writes it: with a byte for the version.
                if 1 + encoded_len(item) > MAX_ITEM_PLAINTEXT {
                    return Err(CoreError::InvalidInput(ITEM_TOO_LARGE));
                }
                Ok(())
            });
            checked.map_err(|error| bad(Some(n), &item.title, error))?;
        }
    }
    Ok(())
}

/// The vaults in the plaintext of a file. Their numbers are checked before any
/// is built.
///
/// # Errors
/// [`CoreError::OverLimit`]; [`CoreError::BadEntry`] for a limit of one item;
/// [`CoreError::Crypto`] if the bytes are not exactly what [`encode`] gives for
/// some vaults.
fn decode(plaintext: &[u8]) -> Result<Vec<(String, Vec<ItemV1>)>, CoreError> {
    count(plaintext)?;
    let vaults: Vec<(String, Vec<ItemV1>)> =
        postcard::from_bytes(plaintext).map_err(|_| CoreError::Crypto)?;
    // Only the one encoding that `encode` gives, as in `decode_item`.
    if bool::from(encode(&vaults).ct_eq(plaintext)) {
        Ok(vaults)
    } else {
        Err(CoreError::Crypto)
    }
}

/// Goes through encoded vaults without building anything, and refuses numbers
/// over a limit.
///
/// It must see the same numbers as postcard does afterwards. So it is strict:
/// whatever it lets pass has only one reading.
fn count(plaintext: &[u8]) -> Result<(), CoreError> {
    let mut bytes = Encoded(plaintext);
    let (mut items, mut parts) = (0, 0);
    // The fields of `ItemV1` and its parts, in their order.
    for vault in 0..bytes.count(MAX_VAULTS, TOO_MANY_VAULTS)? {
        bytes.text()?;
        let in_vault = bytes.count(MAX_ITEMS - items, TOO_MANY_ITEMS)?;
        items += in_vault;
        for item in 0..in_vault {
            let before = bytes.0.len();
            let title = bytes.text()?;
            let over = |reason| match std::str::from_utf8(title) {
                Ok(title) => CoreError::BadEntry {
                    vault,
                    item: Some(item),
                    title: title.to_owned(),
                    reason,
                },
                Err(_) => CoreError::Crypto,
            };
            // `ItemKind::Login`, or `Note`.
            if bytes.flag()? == 0 {
                bytes.text()?;
                bytes.text()?;
                let urls = bytes.count_or(MAX_ITEM_URLS, || over(TOO_MANY_URLS))?;
                parts += urls;
                for _ in 0..urls {
                    bytes.text()?;
                }
                if bytes.flag()? == 1 {
                    bytes.text()?;
                }
            }
            bytes.text()?;
            let fields = bytes.count_or(MAX_ITEM_FIELDS, || over(TOO_MANY_FIELDS))?;
            parts += fields;
            if parts > MAX_PARTS {
                return Err(TOO_MANY_PARTS);
            }
            for _ in 0..fields {
                bytes.text()?;
                bytes.text()?;
                bytes.flag()?;
            }
            if 1 + before - bytes.0.len() > MAX_ITEM_PLAINTEXT {
                return Err(over(ITEM_TOO_LARGE));
            }
        }
    }
    if bytes.0.is_empty() {
        Ok(())
    } else {
        Err(CoreError::Crypto)
    }
}

/// Encoded vaults that were not looked at yet.
struct Encoded<'a>(&'a [u8]);

impl<'a> Encoded<'a> {
    fn byte(&mut self) -> Result<u8, CoreError> {
        let (&byte, rest) = self.0.split_first().ok_or(CoreError::Crypto)?;
        self.0 = rest;
        Ok(byte)
    }

    /// 0 or 1: a truth value, or which of two variants follows.
    fn flag(&mut self) -> Result<u8, CoreError> {
        match self.byte()? {
            flag @ (0 | 1) => Ok(flag),
            _ => Err(CoreError::Crypto),
        }
    }

    /// The length of what follows, in bytes or elements, of which each takes at
    /// least one byte: so never more than there are bytes left. 7 bits a byte,
    /// the lowest first, without a needless last byte.
    fn len(&mut self) -> Result<usize, CoreError> {
        let mut len: usize = 0;
        for shift in (0..usize::BITS).step_by(7) {
            let byte = self.byte()?;
            let bits = usize::from(byte & 0x7f);
            let shifted = bits << shift;
            if shifted >> shift != bits {
                return Err(CoreError::Crypto);
            }
            len |= shifted;
            if byte & 0x80 == 0 {
                let needless = byte == 0 && shift > 0;
                return if needless || len > self.0.len() {
                    Err(CoreError::Crypto)
                } else {
                    Ok(len)
                };
            }
        }
        Err(CoreError::Crypto)
    }

    fn count(&mut self, max: usize, over: CoreError) -> Result<usize, CoreError> {
        self.count_or(max, || over)
    }

    /// The number of elements that follow, or the error if it is over `max`.
    fn count_or(
        &mut self,
        max: usize,
        over: impl FnOnce() -> CoreError,
    ) -> Result<usize, CoreError> {
        match self.len()? {
            count if count > max => Err(over()),
            count => Ok(count),
        }
    }

    /// Skips a string. Whether it is UTF-8 is left to postcard.
    fn text(&mut self) -> Result<&'a [u8], CoreError> {
        let len = self.len()?;
        let (text, rest) = self.0.split_at(len);
        self.0 = rest;
        Ok(text)
    }
}

/// Every live item of every live vault as JSON, NOT encrypted. Read and
/// verified as by [`export_encrypted`].
///
/// # Errors
/// [`CoreError::Integrity`] if any vault fails verification;
/// [`CoreError::Busy`]; [`CoreError::Io`].
pub fn export_plaintext(s: &mut Session) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    Ok(to_json(&s.live_vaults()?.vaults))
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

/// The number of bytes that postcard gives.
fn encoded_len(value: &(impl Serialize + ?Sized)) -> usize {
    postcard::experimental::serialized_size(value).expect("items always serialize")
}

fn encode(vaults: &[(String, Vec<ItemV1>)]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(vec![0; encoded_len(vaults)]);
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
    out(JSON_START);
    out(r#""version":1,"vaults":["#);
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

    const BAD_PARAMETERS: CoreError = CoreError::BadExport(ExportKind::BadParameters);

    fn open_file(
        bytes: &[u8],
        passphrase: &SecretString,
    ) -> Result<Vec<(String, Vec<ItemV1>)>, CoreError> {
        decrypt_export(bytes, passphrase).map(|export| export.vaults)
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
        assert_eq!(open_file(&file, &pw(PASSPHRASE)).unwrap(), expected);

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
        assert_eq!(open_file(&file, &pw(PASSPHRASE)).unwrap(), expected);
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
                .execute("UPDATE items SET revision = revision + 1", [])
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
            open_file(&vector(), &pw(PASSPHRASE)).unwrap(),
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
            let result = open_file(&vector(), &pw(wrong));
            assert_eq!(result, Err(CoreError::Crypto), "{wrong}");
        }
    }

    #[test]
    fn export_tampered_header_fails() {
        // Magic, version, each parameter, salt.
        for at in (0..HEADER_LEN).step_by(3).chain([9, 13, 17, 21, 37]) {
            let mut file = vector();
            file[at] ^= 1;
            let result = open_file(&file, &pw(PASSPHRASE));
            let expected = match inspect_export(&file) {
                ExportKind::Encrypted => CoreError::Crypto,
                kind => CoreError::BadExport(kind),
            };
            assert_eq!(result, Err(expected), "{at}");
        }
        // Other parameters within the limits.
        let mut file = vector();
        file[21] = 2;
        let result = open_file(&file, &pw(PASSPHRASE));
        assert_eq!(result, Err(CoreError::Crypto));
    }

    #[test]
    fn export_tampered_or_cut_body_fails() {
        let file = vector();
        for at in [HEADER_LEN, HEADER_LEN + 24, file.len() - 1] {
            let mut file = file.clone();
            file[at] ^= 1;
            let result = open_file(&file, &pw(PASSPHRASE));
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
            let result = open_file(&file[..len], &pw(PASSPHRASE));
            let expected = if len < 8 {
                CoreError::BadExport(ExportKind::NotAnExport)
            } else {
                CoreError::Crypto
            };
            assert_eq!(result, Err(expected), "{len}");
        }
        let longer = [&file[..], &[0]].concat();
        let result = open_file(&longer, &pw(PASSPHRASE));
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
            let result = open_file(&file, &pw(PASSPHRASE));
            assert_eq!(result, Err(BAD_PARAMETERS), "{params:?}");
        }
    }

    /// The passphrase does not make the content trustworthy.
    #[test]
    fn export_with_a_malformed_body_fails() {
        let params = KdfParams::MINIMUM;
        let key = derive_export_key(&pw(PASSPHRASE), &Salt([5; 16]), &params).unwrap();
        let open = |body: &[u8]| open_file(&sealed(&params, &key, body), &pw(PASSPHRASE));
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
        // The counting pass refuses a second reading by itself, or postcard could
        // find other numbers than it did.
        for body in [&[0x80, 0][..], &[1, 0, 0x81, 0, 0, 1, 0, 0], &[0, 0]] {
            assert_eq!(count(body), Err(CoreError::Crypto), "{body:?}");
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
        let header = encode_header(&KdfParams::DEFAULT, &Salt([5; 16]));
        DERIVED.set(0);
        for len in (0..SEAL_OVERHEAD).chain([0, 24]) {
            let file = [&header[..], &vec![0; len]].concat();
            let result = open_file(&file, &pw(PASSPHRASE));
            assert_eq!(result, Err(CoreError::Crypto), "{len}");
        }
        assert_eq!(DERIVED.get(), 0);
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
        let result = open_file(&file, &pw(PASSPHRASE));
        assert_eq!(result, Err(CoreError::Crypto));
    }

    #[test]
    fn inspect_export_tells_kinds_apart() {
        let header = |version: u16, m_kib, t, p| {
            let mut header = encode_header(&KdfParams { m_kib, t, p }, &Salt([5; 16]));
            header[8..10].copy_from_slice(&version.to_be_bytes());
            header.to_vec()
        };
        let good = header(1, 262_144, 3, 4);
        for (bytes, kind) in [
            (vector(), ExportKind::Encrypted),
            (good.clone(), ExportKind::Encrypted),
            // Cut short: damaged, but no other kind of file.
            (good[..HEADER_LEN - 1].to_vec(), ExportKind::Encrypted),
            (good[..8].to_vec(), ExportKind::Encrypted),
            (to_json(&[]).to_vec(), ExportKind::Plaintext),
            (to_json(&vector_vaults()).to_vec(), ExportKind::Plaintext),
            (vec![], ExportKind::NotAnExport),
            (good[..7].to_vec(), ExportKind::NotAnExport),
            (b"{\"format\":\"other\"}".to_vec(), ExportKind::NotAnExport),
            (vec![0; 100], ExportKind::NotAnExport),
            // Whatever follows, as it may be laid out in another way.
            (header(2, 0, 0, 0), ExportKind::NewerVersion),
            (
                header(u16::MAX, 262_144, 3, 4)[..10].to_vec(),
                ExportKind::NewerVersion,
            ),
            (header(0, 262_144, 3, 4), ExportKind::BadParameters),
        ] {
            assert_eq!(inspect_export(&bytes), kind, "{bytes:?}");
            if kind != ExportKind::Encrypted {
                let result = open_file(&bytes, &pw(PASSPHRASE));
                assert_eq!(result, Err(CoreError::BadExport(kind)));
            }
        }
    }

    #[test]
    fn decrypt_export_refuses_parameters_above_default() {
        let (min, max) = (KdfParams::MINIMUM, KdfParams::DEFAULT);
        DERIVED.set(0);
        for (m_kib, t, p) in [
            (max.m_kib + 1, max.t, max.p),
            (max.m_kib, max.t + 1, max.p),
            (max.m_kib, max.t, max.p + 1),
            (min.m_kib - 1, min.t, min.p),
            (min.m_kib, min.t - 1, min.p),
            (min.m_kib, min.t, min.p - 1),
            // Would take minutes, though the account itself may use it.
            (4 * 1024 * 1024, 20, 16),
        ] {
            let params = KdfParams { m_kib, t, p };
            let file = [&encode_header(&params, &Salt([5; 16]))[..], &[0; 100]].concat();
            assert_eq!(inspect_export(&file), ExportKind::BadParameters);
            let result = open_file(&file, &pw(PASSPHRASE));
            assert_eq!(result, Err(BAD_PARAMETERS), "{params:?}");
        }
        assert_eq!(DERIVED.get(), 0);
        // The range itself, with both ends.
        for params in [min, max] {
            let key = derive_export_key(&pw(PASSPHRASE), &Salt([5; 16]), &params).unwrap();
            let file = sealed(&params, &key, &encode(&vector_vaults()));
            assert_eq!(open_file(&file, &pw(PASSPHRASE)), Ok(vector_vaults()));
        }
        assert_eq!(DERIVED.get(), 2);
    }

    const VAULTS: &str = "an export can have at most 1,000 vaults";
    const ITEMS: &str = "an export can have at most 100,000 items";
    const PARTS: &str =
        "an export can have at most 1,000,000 custom fields and web addresses together";
    const FILE: &str = "an export can have at most 64 MiB";
    const FIELDS: &str = "an item can have at most 200 custom fields";
    const URLS: &str = "an item can have at most 100 web addresses";
    const LARGE: &str = "item is too large";

    fn field(name: &str, value: &str) -> CustomField {
        CustomField {
            name: name.into(),
            value: secret(value),
            hidden: false,
        }
    }

    fn with_fields(count: usize) -> ItemV1 {
        ItemV1 {
            fields: vec![field("n", ""); count],
            ..note("t", "")
        }
    }

    fn with_urls(count: usize) -> ItemV1 {
        ItemV1 {
            kind: ItemKind::Login {
                username: String::new(),
                password: secret(""),
                urls: vec![String::new(); count],
                totp: None,
            },
            ..note("t", "")
        }
    }

    /// A vault set that holds `parts` fields and addresses.
    fn with_parts(parts: usize) -> Vec<(String, Vec<ItemV1>)> {
        let mut items = vec![with_fields(MAX_ITEM_FIELDS); parts / MAX_ITEM_FIELDS / 2];
        let left = parts - items.len() * MAX_ITEM_FIELDS;
        items.extend(vec![with_urls(MAX_ITEM_URLS); left / MAX_ITEM_URLS]);
        items.push(with_urls(left % MAX_ITEM_URLS));
        vec![("v".into(), items)]
    }

    /// Two vaults whose export file has `len` bytes.
    fn with_file_len(len: usize) -> Vec<(String, Vec<ItemV1>)> {
        let long = note("t", &"n".repeat(1_000_000));
        let mut vaults = vec![
            ("a".into(), vec![long; 67]),
            ("b".into(), vec![note("t", "")]),
        ];
        let size = |vaults: &_| HEADER_LEN + SEAL_OVERHEAD + encode(vaults).len();
        // The length of the last one takes three bytes, not one.
        let left = len - size(&vaults) - 2;
        vaults[1].1[0].notes = secret(&"n".repeat(left));
        assert_eq!(size(&vaults), len);
        vaults
    }

    /// A note whose encoding ([`crate::encode_item`]) has `len` bytes.
    fn with_encoded_len(len: usize) -> ItemV1 {
        let empty = crate::encode_item(&note("t", "")).len();
        let item = note("t", &"n".repeat(len - empty - 2));
        assert_eq!(crate::encode_item(&item).len(), len);
        item
    }

    type Case = (&'static str, Vec<(String, Vec<ItemV1>)>);

    /// For each limit, by its message: the most that is allowed (`over` = 0), or
    /// one more.
    fn at_the_limits(over: usize) -> Vec<Case> {
        let one = |item| vec![("v".to_owned(), vec![item])];
        vec![
            (VAULTS, vec![("v".to_owned(), vec![]); 1000 + over]),
            (
                ITEMS,
                // Over several vaults.
                vec![
                    ("v".to_owned(), vec![note("t", ""); 50_000]),
                    ("w".to_owned(), vec![note("t", ""); 50_000 + over]),
                ],
            ),
            (PARTS, with_parts(1_000_000 + over)),
            (FILE, with_file_len(MAX_EXPORT_FILE + over)),
            (FIELDS, one(with_fields(200 + over))),
            (URLS, one(with_urls(100 + over))),
            (LARGE, one(with_encoded_len(1024 * 1024 + over))),
        ]
    }

    /// The error for one element too many in [`at_the_limits`].
    fn refusal(limit: &'static str) -> CoreError {
        if [FIELDS, URLS, LARGE].contains(&limit) {
            CoreError::BadEntry {
                vault: 0,
                item: Some(0),
                title: "t".into(),
                reason: limit,
            }
        } else {
            CoreError::OverLimit(limit)
        }
    }

    /// The positions, and not only of the first.
    #[test]
    fn a_limit_of_one_item_names_it_while_decoding() {
        let vaults = [
            ("a".to_owned(), vec![note("t", "")]),
            ("b".to_owned(), vec![note("t", ""), with_fields(200)]),
            (
                "c".to_owned(),
                vec![note("t", ""), note("u", ""), with_urls(101)],
            ),
        ];
        let expected = CoreError::BadEntry {
            vault: 2,
            item: Some(2),
            title: "t".into(),
            reason: URLS,
        };
        assert_eq!(decode(&encode(&vaults)), Err(expected));
        // A title that is no text: malformed.
        let body = [&[1, 0, 1, 1, 0xff, 1, 0, 0xc9, 1][..], &[0; 603]].concat();
        assert_eq!(decode(&body), Err(CoreError::Crypto));
    }

    #[test]
    fn totals_are_those_of_the_file() {
        for (limit, vaults) in at_the_limits(0)
            .into_iter()
            .chain([("vector", vector_vaults()), ("none", vec![])])
        {
            let mut totals = Totals::default();
            for (name, items) in &vaults {
                // Whether it is filled later or not.
                totals.add_vault(name, 0);
                totals.fill_vault(items.len());
                items.iter().for_each(|item| totals.add_item(item));
            }
            let len = HEADER_LEN + SEAL_OVERHEAD + encode(&vaults).len();
            assert_eq!(totals.file_len(), len, "{limit}");
            assert_eq!(totals.check(), Ok(()), "{limit}");
        }
    }

    #[test]
    fn import_limits_hold_while_decoding() {
        for (limit, vaults) in at_the_limits(0) {
            assert!(decode(&encode(&vaults)) == Ok(vaults), "{limit}");
        }
        for (limit, vaults) in at_the_limits(1) {
            // That one is on the file, not on what is in it.
            if limit != FILE {
                let result = decode(&encode(&vaults)).err();
                assert_eq!(result, Some(refusal(limit)));
            }
        }
        // By its size alone: before any derivation.
        let mut file = vec![0; MAX_EXPORT_FILE + 1];
        file[..HEADER_LEN].copy_from_slice(&vector()[..HEADER_LEN]);
        let result = open_file(&file, &pw(PASSPHRASE));
        assert_eq!(result, Err(CoreError::OverLimit(FILE)));
    }

    /// A limit is found from the number alone, before anything after it is
    /// looked at.
    #[test]
    fn counts_are_checked_before_the_elements() {
        // 1,001 vaults, 100,001 items, 201 fields, 101 addresses.
        for (limit, start) in [
            (VAULTS, &[0xe9, 7][..]),
            (ITEMS, &[1, 0, 0xa1, 0x8d, 6]),
            (FIELDS, &[1, 0, 1, 0, 1, 0, 0xc9, 1]),
            (URLS, &[1, 0, 1, 0, 0, 0, 0, 101]),
        ] {
            // These are no vaults, items, fields or addresses.
            let bytes = [start, &[0xff; 200_000]].concat();
            let error = match refusal(limit) {
                CoreError::BadEntry { reason, .. } => CoreError::BadEntry {
                    vault: 0,
                    item: Some(0),
                    title: String::new(),
                    reason,
                },
                error => error,
            };
            assert_eq!(decode(&bytes), Err(error));
            // More than there can be: the file is cut short, not too large.
            assert_eq!(decode(start), Err(CoreError::Crypto));
        }
    }

    #[test]
    fn whatever_export_writes_can_be_imported() {
        let (_tmp, _dir, mut session) = session();
        for (limit, vaults) in at_the_limits(0) {
            let file = seal_vaults(&vaults, &pw(PASSPHRASE)).expect(limit);
            assert!(file.len() <= MAX_EXPORT_FILE);
            let export = decrypt_export(&file, &pw(PASSPHRASE)).expect(limit);
            assert!(export.vaults == vaults, "{limit}");
            assert!(session.plan_import(export).is_ok(), "{limit}");
        }
        for (limit, vaults) in at_the_limits(1) {
            assert_eq!(seal_vaults(&vaults, &pw(PASSPHRASE)), Err(refusal(limit)));
        }
        // Not only the limits: also what no prompt accepts.
        let bad = vec![("v".into(), vec![note("t", ""), note(" ", "")])];
        let error = seal_vaults(&bad, &pw(PASSPHRASE)).unwrap_err();
        assert_eq!(error.to_string(), "item 2 of vault 1: the title is empty");
    }

    /// An item over a limit that an earlier version stored.
    #[test]
    fn export_refuses_an_older_item_over_a_limit() {
        let (_tmp, dir, mut session) = session();
        filled(&mut session);
        assert_eq!(export_obstacle(&mut session), Ok(None));
        let work = session.list_vaults().unwrap()[1].0;
        let id = session.add_item_unchecked(work, &with_fields(201)).unwrap();
        let _ = dir;
        assert_eq!(
            export_obstacle(&mut session),
            Ok(Some(ExportObstacle {
                reason: FIELDS,
                item: Some(id),
            }))
        );
        assert_eq!(
            export_encrypted(&mut session, &pw(PASSPHRASE)),
            Err(CoreError::BadEntry {
                vault: 1,
                // After "Door".
                item: Some(1),
                title: "t".into(),
                reason: FIELDS,
            })
        );
        // It has no limits.
        export_plaintext(&mut session).unwrap();
    }

    /// The largest file there can be takes the most memory with many short
    /// strings: each is allocated on its own.
    fn worst() -> Vec<(String, Vec<ItemV1>)> {
        let small = ItemV1 {
            kind: ItemKind::Login {
                username: "u".into(),
                password: secret("p"),
                urls: vec![],
                totp: Some(secret("t")),
            },
            ..note("t", "n")
        };
        let mut items = vec![small; MAX_ITEMS - MAX_PARTS / MAX_ITEM_FIELDS];
        let name = "f".repeat(31);
        let full = ItemV1 {
            fields: vec![field(&name, &name); MAX_ITEM_FIELDS],
            ..note("t", "n")
        };
        items.extend(vec![full; MAX_PARTS / MAX_ITEM_FIELDS]);
        let mut vaults = vec![("v".to_owned(), items)];
        let left = MAX_EXPORT_FILE - HEADER_LEN - SEAL_OVERHEAD - encode(&vaults).len();
        // In one item: at most 1 MiB. The rest is left out.
        vaults[0].1[0].notes = secret(&"n".repeat((left - 2).min(1_000_000)));
        vaults
    }

    fn status(what: &str) -> usize {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find(|line| line.starts_with(what)).unwrap();
        line.split_whitespace().nth(1).unwrap().parse().unwrap()
    }

    /// The most memory that opening a file takes, everything included.
    #[test]
    fn memory_for_any_file_is_bounded() {
        const CHILD: &str = "MAURUS_TEST_EXPORT_FILE";
        if let Some(path) = std::env::var_os(CHILD) {
            let before = status("VmRSS");
            let file = std::fs::read(path).unwrap();
            let result = decrypt_export(&file, &pw(PASSPHRASE)).map(|_| "opened");
            let kib = status("VmHWM") - before;
            println!("RESULT {kib} {result:?}");
            return;
        }
        let params = KdfParams::MINIMUM;
        let key = derive_export_key(&pw(PASSPHRASE), &Salt([5; 16]), &params).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("file");
        let measure = |name: &str, body: &[u8]| {
            std::fs::write(&path, sealed(&params, &key, body)).unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "export::tests::memory_for_any_file_is_bounded",
                    "--nocapture",
                ])
                .env(CHILD, &path)
                .output()
                .unwrap();
            let text = String::from_utf8(output.stdout).unwrap();
            let at = text.find("RESULT ").unwrap_or_else(|| panic!("{text}"));
            let line = text[at..].lines().next().unwrap();
            let mut words = line.splitn(3, ' ').skip(1);
            let mib = words.next().unwrap().parse::<usize>().unwrap() / 1024;
            println!("{mib:4} MiB: {name}");
            assert!(mib < 512, "{mib} MiB: {name}");
            words.next().unwrap().to_owned()
        };
        let worst = worst();
        assert_eq!(measure("worst", &encode(&worst)), "Ok(\"opened\")");
        for (name, vaults) in at_the_limits(0) {
            assert_eq!(measure(name, &encode(&vaults)), "Ok(\"opened\")");
        }
        for (name, vaults) in at_the_limits(1) {
            let expected = format!("Err({:?})", refusal(name));
            assert_eq!(measure(name, &encode(&vaults)), expected);
        }
        // As many of the smallest elements as there is room for: 4 bytes in the
        // file for a note, 168 in memory.
        for (limit, start, element) in [
            (VAULTS, &[][..], &[0, 0][..]),
            (ITEMS, &[1, 0], &[0, 1, 0, 0]),
            (FIELDS, &[1, 0, 1, 0, 1, 0], &[0, 0, 0]),
            (URLS, &[1, 0, 1, 0, 0, 0, 0], &[0]),
        ] {
            let count = (64 * 1024 * 1024 - 100) / element.len();
            let mut body = start.to_vec();
            let mut left = count;
            while left >= 0x80 {
                body.push(left as u8 | 0x80);
                left >>= 7;
            }
            body.push(left as u8);
            body.extend(element.repeat(count));
            let expected = format!("Err({:?})", refusal(limit));
            assert_eq!(measure("smallest elements", &body), expected);
        }
    }

    /// A small generator of numbers, the same every time.
    struct Random(u64);

    impl Random {
        fn below(&mut self, end: usize) -> usize {
            // xorshift64*
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            let n = self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32;
            n as usize % end
        }
    }

    /// Decodes changed and random bytes. The counting pass must agree with
    /// postcard: whatever [`decode`] accepts is the one encoding of what it
    /// returns, and what it refuses for another reason than a limit is not.
    fn fuzz(seed: u64, more: impl Fn(u32) -> bool) -> (u32, u32) {
        let mut random = Random(seed);
        let seeds = [
            encode(&vector_vaults()),
            encode(&[
                ("v".into(), vec![login(), note("", "")]),
                ("".into(), vec![]),
            ]),
            encode(&[("v".into(), vec![with_fields(199), with_urls(99)])]),
            Zeroizing::new(vec![1, 0]),
        ];
        let interesting = [0, 1, 2, 0x7f, 0x80, 0xff, 100, 101, 200, 201, 0xc8, 0xe8, 7];
        let (mut runs, mut accepted) = (0, 0);
        while more(runs) {
            let mut bytes = seeds[random.below(seeds.len())].to_vec();
            for _ in 0..random.below(4) {
                let at = random.below(bytes.len().max(1)).min(bytes.len());
                let byte = match random.below(2) {
                    0 => interesting[random.below(interesting.len())],
                    _ => random.below(256) as u8,
                };
                match random.below(5) {
                    0 | 1 if at < bytes.len() => bytes[at] = byte,
                    2 => bytes.insert(at, byte),
                    3 if at < bytes.len() => drop(bytes.remove(at)),
                    _ => bytes.truncate(at),
                }
            }
            let expected = postcard::from_bytes::<Vec<(String, Vec<ItemV1>)>>(&bytes)
                .ok()
                .filter(|vaults| *encode(vaults) == bytes);
            match decode(&bytes) {
                Ok(vaults) => {
                    accepted += 1;
                    assert!(expected == Some(vaults), "{bytes:?}");
                }
                // With so few bytes, only the limits of an item can be passed.
                Err(CoreError::BadEntry { reason, .. }) => {
                    assert!([FIELDS, URLS].contains(&reason), "{reason}: {bytes:?}");
                }
                Err(error) => {
                    assert_eq!(error, CoreError::Crypto);
                    assert!(expected.is_none(), "{bytes:?}");
                }
            }
            runs += 1;
        }
        (runs, accepted)
    }

    #[test]
    fn decoder_survives_hostile_bytes() {
        let (_, accepted) = fuzz(1, |runs| runs < 20_000);
        assert!(accepted > 1000, "{accepted}");
    }

    /// `MAURUS_FUZZ_SECONDS=600 cargo test --release -p maurus-core --lib -- \
    /// --ignored --nocapture decoder_fuzz`
    #[test]
    #[ignore = "runs for as long as it is told"]
    fn decoder_fuzz() {
        let seconds = std::env::var("MAURUS_FUZZ_SECONDS").map_or(10, |s| s.parse().unwrap());
        let start = std::time::Instant::now();
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        println!("seed {seed}");
        let (runs, accepted) = fuzz(seed | 1, |_| start.elapsed().as_secs() < seconds);
        println!("{runs} inputs in {seconds} s, {accepted} accepted");
    }
}
