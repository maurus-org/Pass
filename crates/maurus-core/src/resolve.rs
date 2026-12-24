//! Finding an item from what a user typed: an id prefix, a title or part of
//! one.

use std::collections::BTreeSet;

use crate::session::items::SAME_ID_TWICE;
use crate::{CoreError, ItemId, ItemSummary, Session};

/// The shortest id prefix accepted, in hexadecimal digits.
const MIN_ID_PREFIX: usize = 4;

impl Session {
    /// The live item that `query` names. Tried in order, the first step with
    /// any match deciding:
    ///
    /// 1. a prefix of the id in hexadecimal, at least 4 digits;
    /// 2. the title, case-insensitive and exact;
    /// 3. a case-insensitive substring of the title.
    ///
    /// Goes through [`Session::list_items`], so every vault is verified and
    /// no secret field is decrypted into the result.
    ///
    /// # Errors
    /// [`CoreError::Ambiguous`] with the matches if a step matches more than one
    /// item; [`CoreError::NotFound`] if nothing
    /// matches; [`CoreError::InvalidInput`] for an empty query;
    /// [`CoreError::Integrity`] if two that match have the same id, by which
    /// nobody could tell which one is meant; errors of [`Session::list_items`].
    pub fn resolve_item(&mut self, query: &str) -> Result<ItemId, CoreError> {
        if query.trim().is_empty() {
            return Err(CoreError::InvalidInput("empty item name"));
        }
        let items = self.list_items(None, None)?;
        resolve(&items, query)
    }
}

/// [`Session::resolve_item`] on a listing.
fn resolve(items: &[ItemSummary], query: &str) -> Result<ItemId, CoreError> {
    let lower = query.to_lowercase();
    let steps: [&dyn Fn(&ItemSummary) -> bool; 3] = [
        &|item| {
            query.len() >= MIN_ID_PREFIX
                && query.bytes().all(|b| b.is_ascii_hexdigit())
                && item.id.to_string().starts_with(&query.to_ascii_lowercase())
        },
        &|item| item.title.to_lowercase() == lower,
        &|item| item.title.to_lowercase().contains(&lower),
    ];
    for step in steps {
        let found: Vec<&ItemSummary> = items.iter().filter(|item| step(item)).collect();
        match found.as_slice() {
            [] => {}
            [one] => return Ok(one.id),
            many => {
                let ids: BTreeSet<ItemId> = many.iter().map(|item| item.id).collect();
                if ids.len() < many.len() {
                    return Err(SAME_ID_TWICE);
                }
                return Err(CoreError::Ambiguous(
                    many.iter().map(|item| (*item).clone()).collect(),
                ));
            }
        }
    }
    Err(CoreError::NotFound)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Id;

    fn item(id: u8, title: &str) -> ItemSummary {
        ItemSummary {
            id: Id([id; 16]),
            vault: Id([0; 16]),
            title: title.to_owned(),
            username: None,
            urls: Vec::new(),
        }
    }

    #[test]
    fn id_prefix_first() {
        let items = [item(0xab, "Bank"), item(0xcd, "abab")];
        // "abab" is both a title and an id prefix: the id wins.
        assert_eq!(resolve(&items, "abab"), Ok(Id([0xab; 16])));
        assert_eq!(resolve(&items, "ABAB"), Ok(Id([0xab; 16])));
        // Three digits are too short to be an id prefix.
        assert_eq!(resolve(&items, "cdc"), Err(CoreError::NotFound));
    }

    #[test]
    fn exact_then_substring() {
        let items = [item(1, "Bank"), item(2, "Bank of Mars"), item(3, "Mail")];
        assert_eq!(resolve(&items, "BANK"), Ok(Id([1; 16])));
        assert_eq!(resolve(&items, "of m"), Ok(Id([2; 16])));
        assert!(
            matches!(resolve(&items, "a"), Err(CoreError::Ambiguous(found)) if found.len() == 3)
        );
        assert_eq!(resolve(&items, "zzz"), Err(CoreError::NotFound));
    }

    #[test]
    fn same_id_in_two_vaults_is_refused() {
        let mut other = item(0x11, "Mail");
        other.vault = Id([9; 16]);
        let items = [item(0x11, "mail"), other, item(0x22, "Bank")];
        for query in ["1111", "Mail", "ai"] {
            assert_eq!(resolve(&items, query), Err(SAME_ID_TWICE), "{query}");
        }
        assert_eq!(resolve(&items, "bank"), Ok(Id([0x22; 16])));
    }

    #[test]
    fn ambiguous_returns_the_matches() {
        let items = [item(0x11, "Mail"), item(0x22, "mail")];
        assert_eq!(
            resolve(&items, "Mail"),
            Err(CoreError::Ambiguous(items.to_vec()))
        );
    }
}
