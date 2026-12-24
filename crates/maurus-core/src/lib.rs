//! Item schema, signed vault log, local store and session API of Maurus Pass.
#![forbid(unsafe_code)]

pub mod datadir;
pub mod encoding;
pub mod error;
pub mod export;
pub mod generator;
pub mod ids;
pub mod model;
pub mod resolve;
pub mod session;
pub mod store;
pub mod totp;
pub mod vault_log;

pub use datadir::DataDir;
pub use encoding::{decode_item, encode_item};
pub use error::CoreError;
pub use export::{decrypt_export, export_encrypted, export_plaintext};
pub use generator::{CharsetOpts, generate_passphrase, generate_password};
pub use ids::{AccountId, Id, ItemId, VaultId};
pub use model::{CustomField, ItemKind, ItemV1, Level};
pub use session::{
    ItemSummary, MAX_ITEM_PLAINTEXT, PasswordChanged, Session, StoredItem, StoredVault,
    check_vault_name,
};
pub use store::{AccountRow, HeadRow, ItemRow, Store, Tx, VaultRow, WrapRow};
pub use totp::totp_now;
pub use vault_log::{
    EntryBody, ItemState, LogEntry, LogState, MetaState, VerifiedLog, item_hash, verify_chain,
};

// What a client needs to call this crate, so that it never depends on
// `maurus-crypto` itself.
pub use maurus_crypto::{KdfParams, SecretKey};
pub use secrecy::{ExposeSecret, SecretString};
pub use zeroize::Zeroizing;
