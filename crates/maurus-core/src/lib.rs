//! Item schema, signed vault log, local store and session API of Maurus Pass.
#![forbid(unsafe_code)]

pub mod encoding;
pub mod error;
pub mod ids;
pub mod model;
pub mod vault_log;

pub use encoding::{decode_item, encode_item};
pub use error::CoreError;
pub use ids::{AccountId, Id, ItemId, VaultId};
pub use model::{CustomField, ItemKind, ItemV1, Level};
pub use vault_log::{
    EntryBody, ItemState, LogEntry, LogState, MetaState, VerifiedLog, item_hash, verify_chain,
};
