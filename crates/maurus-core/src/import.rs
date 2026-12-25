//! Importing an encrypted export (spec §9): it adds vaults, and never changes an
//! item or a name that is there.
//!
//! The author of the file is not trusted. They know its passphrase, so that it
//! opens proves nothing about them. [`decrypt_export`] bounds how much there is,
//! [`Session::plan_import`] checks every name and item and decides what would
//! happen, and [`Session::import`] does exactly that, or nothing.
//!
//! [`decrypt_export`]: crate::decrypt_export

use std::collections::{HashMap, HashSet};
use std::fmt;

use unicode_normalization::UnicodeNormalization;

use crate::export::check_entries;
use crate::session::MAX_NAME_LEN;
use crate::session::vaults::{Present, VaultState};
use crate::{CoreError, Export, ItemV1, Session, VaultId};

/// Titles shorter than this, in characters, are a part of many others by chance.
const TELLING: usize = 3;
/// The most work the search for clashes does, in bytes compared. Enough for
/// 5,000 titles against as many of 20 bytes, and done in a few seconds.
const CLASH_BUDGET: usize = 512 * 1024 * 1024;
/// Room for what [`Names::choose`] adds to a name: ` (imported 1000)`.
const LONGEST_MARK: usize = 16;

/// What an import would do, decided and checked. Only [`Session::plan_import`]
/// makes one, and [`Session::import`] refuses it if anything it was decided from
/// has changed.
pub struct ImportPlan {
    vaults: Vec<PlannedVault>,
    clashes: Clashes,
    export_limit: Option<&'static str>,
    items_after: usize,
    /// Every vault there was.
    state: Vec<VaultState>,
}

/// What would become of one vault of the export.
pub struct PlannedVault {
    /// Its name in the export. Like the items, chosen by whoever made the file.
    pub exported_name: String,
    /// The name of the vault that its items would be in.
    pub new_name: String,
    /// The vault that is there already, and empty, to which the items would be
    /// added. `None` for a new vault.
    pub fills_existing: Option<VaultId>,
    /// Its items.
    pub items: Vec<ItemV1>,
}

/// Imported items that a command could find in place of the user's own: those
/// whose title is, ignoring case, equal to one of theirs or a part of one. As
/// [`Session::resolve_item`] prefers a whole title to a part of one, `bank` would
/// then find an imported "bank", and no longer the user's "Bank of Mars".
///
/// The other way round does no harm: a whole title of the user's still wins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clashes {
    /// The number of such items. If not `complete`, there can be more.
    pub count: usize,
    /// The number of different titles they have.
    pub titles: usize,
    /// Up to [`Clashes::MAX_EXAMPLES`] of those titles, each once. First come
    /// those that are equal to one of the user's, as a copy made to be mistaken
    /// for it would be, and last those of one or two letters.
    pub examples: Vec<String>,
    /// Whether all titles were compared. The search for equal ones always is
    /// complete; that for parts is limited.
    pub complete: bool,
}

impl Clashes {
    /// The most titles there are in [`Clashes::examples`].
    pub const MAX_EXAMPLES: usize = 5;
}

impl ImportPlan {
    /// The vaults, in the order of the export.
    #[must_use]
    pub fn vaults(&self) -> &[PlannedVault] {
        &self.vaults
    }

    /// How many items the account would have, those that are there included.
    #[must_use]
    pub fn items_after(&self) -> usize {
        self.items_after
    }

    /// The limit that the account would exceed after the import, so that
    /// [`export_encrypted`] would refuse it, if it would.
    ///
    /// [`export_encrypted`]: crate::export_encrypted
    #[must_use]
    pub fn export_limit(&self) -> Option<&'static str> {
        self.export_limit
    }

    /// The titles that are easily confused with the user's own.
    #[must_use]
    pub fn clashes(&self) -> &Clashes {
        &self.clashes
    }
}

/// Numbers only: whoever made the file chose the names.
impl fmt::Debug for ImportPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ImportPlan({} vaults)", self.vaults.len())
    }
}

impl Session {
    /// Checks everything in `export` and decides what an import would do now.
    /// Writes nothing.
    ///
    /// Every exported vault becomes a new one. If there are live items in the
    /// account, all are marked as "(imported)", so that none passes for the
    /// user's own or becomes the one that is used by default. If there are none,
    /// they keep their names as far as those are free, and one that is called
    /// like an existing vault fills that one.
    ///
    /// # Errors
    /// [`CoreError::BadEntry`] for the first name or item that is not
    /// acceptable: then none is imported. [`CoreError::Integrity`] if any vault
    /// fails verification; [`CoreError::Busy`]; [`CoreError::Io`].
    pub fn plan_import(&mut self, export: Export) -> Result<ImportPlan, CoreError> {
        check_entries(export.vaults())?;
        let Present {
            vaults: state,
            titles,
            mut totals,
        } = self.present()?;
        let clashes = {
            let imported = export.vaults().iter().flat_map(|(_, items)| items);
            let imported = imported.map(|item| item.title.as_str());
            find_clashes(&titles, imported, CLASH_BUDGET)
        };

        let live = || state.iter().filter(|vault| !vault.deleted);
        let has_items = !titles.is_empty();
        let mut names = Names::taken(live().map(|vault| vault.name.as_str()));
        // Phase 1: every vault is the user's own. A shared one must never be
        // filled, or whoever made the file could write to its other members.
        let mut empty: HashMap<String, &VaultState> = if has_items {
            HashMap::new()
        } else {
            live().map(|v| (v.name.to_lowercase(), v)).collect()
        };
        let mut items_after = titles.len();
        let mut vaults = Vec::with_capacity(export.vaults().len());
        for (exported_name, items) in export.into_vaults() {
            items.iter().for_each(|item| totals.add_item(item));
            items_after += items.len();
            // Taken out, so that it is filled only once.
            let (new_name, fills_existing) = match empty.remove(&exported_name.to_lowercase()) {
                Some(vault) => {
                    totals.fill_vault(items.len());
                    (vault.name.clone(), Some(vault.id))
                }
                None => {
                    let name = names.choose(&exported_name, has_items);
                    totals.add_vault(&name, items.len());
                    (name, None)
                }
            };
            vaults.push(PlannedVault {
                exported_name,
                new_name,
                fills_existing,
                items,
            });
        }
        let export_limit = match totals.check() {
            Err(CoreError::OverLimit(limit)) => Some(limit),
            _ => None,
        };
        Ok(ImportPlan {
            vaults,
            clashes,
            export_limit,
            items_after,
            state,
        })
    }

    /// Does what `plan` says, in one transaction. The items get new ids and start
    /// at revision 1. Nothing that is there is changed.
    ///
    /// # Errors
    /// [`CoreError::Changed`] if any vault was changed, added or deleted since
    /// the plan was made, by an import too; [`CoreError::Integrity`] if any fails
    /// verification; [`CoreError::Busy`]; [`CoreError::DiskFull`];
    /// [`CoreError::ReadOnly`]; [`CoreError::Io`]. Nothing was imported then.
    /// After [`CoreError::OutcomeUnknown`] it is not known whether everything was
    /// imported or nothing.
    pub fn import(&mut self, plan: &ImportPlan) -> Result<(), CoreError> {
        self.write_vaults(&plan.state, &plan.vaults)
    }
}

/// Chooses names for vaults, each unlike all others, ignoring case.
struct Names {
    /// In lower case.
    taken: HashSet<String>,
    /// The number to try next, by the start of the name: what is left of it
    /// however long the number. So each is tried once, not again for every vault
    /// of the same name.
    next: HashMap<String, usize>,
}

impl Names {
    fn taken<'a>(names: impl Iterator<Item = &'a str>) -> Self {
        Self {
            taken: names.map(str::to_lowercase).collect(),
            next: HashMap::new(),
        }
    }

    /// `name` itself if it is free and need not be marked, else "name
    /// (imported)", "name (imported 2)" and so on, shortened to the length a name
    /// can have.
    fn choose(&mut self, name: &str, mark: bool) -> String {
        if !mark && self.take(name) {
            return name.to_owned();
        }
        let start = cut(name, MAX_NAME_LEN - LONGEST_MARK).to_lowercase();
        let mut number = self.next.get(&start).copied().unwrap_or(1);
        loop {
            let mark = match number {
                1 => " (imported)".to_owned(),
                n => format!(" (imported {n})"),
            };
            number += 1;
            let marked = format!("{}{mark}", cut(name, MAX_NAME_LEN - mark.len()));
            if self.take(&marked) {
                self.next.insert(start, number);
                return marked;
            }
        }
    }

    /// Whether `name` was free. It no longer is.
    fn take(&mut self, name: &str) -> bool {
        #[cfg(test)]
        NAMES_TRIED.set(NAMES_TRIED.get() + 1);
        self.taken.insert(name.to_lowercase())
    }
}

#[cfg(test)]
thread_local! {
    static NAMES_TRIED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The start of `name`, at most `max` bytes, without spaces at the end.
fn cut(name: &str, max: usize) -> &str {
    name[..name.floor_char_boundary(max)].trim_end()
}

/// A title as it looks: without regard to case, to spaces at the ends or repeated
/// ones, and to how accents are encoded.
fn looks(title: &str) -> String {
    let words: Vec<&str> = title.split_whitespace().collect();
    words.join(" ").to_lowercase().nfc().collect()
}

/// Compares the `imported` titles with those there are. All that look equal are
/// found; the search for those that are a part of one, as `resolve` finds them,
/// compares at most `budget` bytes.
fn find_clashes<'a>(
    existing: &[String],
    imported: impl Iterator<Item = &'a str>,
    budget: usize,
) -> Clashes {
    #[cfg(test)]
    BUDGET.set(budget);
    // All titles as one text, so that one search looks at them all. None holds
    // a line break, so nothing is found across two of them.
    let mut all = String::new();
    let mut whole = HashSet::new();
    let mut longest = 0;
    for title in existing {
        whole.insert(looks(title));
        let title = title.to_lowercase();
        longest = longest.max(title.len());
        all.push_str(&title);
        all.push('\n');
    }
    // Whether the title looks like one of them, how many items have it, and how
    // the first of those writes it.
    let mut titles: HashMap<String, (bool, usize, &str)> = HashMap::new();
    for title in imported {
        let equal = whole.contains(&looks(title));
        let lower = title.to_lowercase();
        // A longer one is not a part of any.
        if equal || lower.len() <= longest {
            titles.entry(lower).or_insert((equal, 0, title)).1 += 1;
        }
    }
    // Equal ones first. Then the shortest, which are the most likely to be found
    // and to be typed, but for those that say nothing: a file full of single
    // letters must not hide the others.
    let mut titles: Vec<_> = titles.into_iter().collect();
    titles.sort_by_cached_key(|(lower, (equal, ..))| {
        let telling = lower.chars().nth(TELLING - 1).is_some();
        (!equal, !telling, lower.len(), lower.clone())
    });

    let mut clashes = Clashes {
        count: 0,
        titles: 0,
        examples: Vec::new(),
        complete: true,
    };
    let mut left = budget;
    for (lower, (equal, count, title)) in titles {
        if !equal {
            let Some(rest) = left.checked_sub(all.len() + lower.len()) else {
                clashes.complete = false;
                break;
            };
            left = rest;
        }
        if equal || is_part(&all, &lower) {
            clashes.count += count;
            clashes.titles += 1;
            if clashes.examples.len() < Clashes::MAX_EXAMPLES {
                clashes.examples.push(title.to_owned());
            }
        }
    }
    clashes
}

/// Whether `title` is somewhere in `all`. Takes time in proportion to both.
fn is_part(all: &str, title: &str) -> bool {
    #[cfg(test)]
    COMPARED.set(COMPARED.get() + all.len() + title.len());
    all.contains(title)
}

#[cfg(test)]
thread_local! {
    /// How many bytes [`is_part`] was given.
    static COMPARED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// The budget of the last search.
    static BUDGET: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use maurus_crypto::KdfParams;
    use rusqlite::types::Value;
    use secrecy::SecretString;

    use super::*;
    use crate::model::tests::{HOSTILE, login, secret};
    use crate::store::TRANSACTIONS;
    use crate::vault_log::VERIFIED;
    use crate::{
        CustomField, DataDir, ItemKind, ItemV1, decrypt_export, encode_item, export_encrypted,
    };

    type Vaults = Vec<(String, Vec<ItemV1>)>;

    fn pw(text: &str) -> SecretString {
        SecretString::from(text.to_owned())
    }

    struct Account {
        _tmp: tempfile::TempDir,
        dir: DataDir,
        session: Session,
    }

    impl Account {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let dir = DataDir {
                root: tmp.path().join("data"),
            };
            let (session, _) = Session::init(&dir, &pw("pw"), KdfParams::MINIMUM).unwrap();
            Self {
                _tmp: tmp,
                dir,
                session,
            }
        }

        /// With one item in the first vault.
        fn with_item(title: &str) -> Self {
            let mut account = Self::new();
            account.add(title);
            account
        }

        fn add(&mut self, title: &str) {
            let vault = self.session.list_vaults().unwrap()[0].0;
            self.session.add_item(vault, &note(title)).unwrap();
        }

        fn again(&self) -> Session {
            Session::unlock(&self.dir, &pw("pw")).unwrap()
        }

        fn plan(&mut self, vaults: Vaults) -> Result<ImportPlan, CoreError> {
            self.session.plan_import(Export::unchecked(vaults))
        }

        fn import(&mut self, vaults: Vaults) -> ImportPlan {
            let plan = self.plan(vaults).unwrap();
            self.session.import(&plan).unwrap();
            plan
        }

        /// Every row there is, with its table and row number.
        fn rows(&self) -> Vec<String> {
            let conn = rusqlite::Connection::open(self.dir.db_path()).unwrap();
            let mut rows = Vec::new();
            for table in [
                "meta",
                "account",
                "vaults",
                "vault_key_wraps",
                "items",
                "vault_log",
                "vault_heads",
            ] {
                let mut statement = conn
                    .prepare(&format!("SELECT rowid, * FROM {table}"))
                    .unwrap();
                let columns = statement.column_count();
                let found = statement
                    .query_map([], |row| {
                        (0..columns)
                            .map(|n| row.get::<_, Value>(n))
                            .collect::<Result<Vec<_>, _>>()
                    })
                    .unwrap();
                rows.extend(found.map(|row| format!("{table} {:?}", row.unwrap())));
            }
            rows
        }

        fn names(&mut self) -> Vec<String> {
            let vaults = self.session.list_vaults().unwrap();
            vaults.into_iter().map(|(_, name)| name).collect()
        }

        fn contents(&mut self) -> Vaults {
            sorted(self.session.live_vaults().unwrap().vaults)
        }
    }

    fn none() -> Clashes {
        Clashes {
            count: 0,
            titles: 0,
            examples: vec![],
            complete: true,
        }
    }

    /// Without regard to order.
    fn sorted(mut vaults: Vaults) -> Vaults {
        for (_, items) in &mut vaults {
            items.sort_by_key(|item| encode_item(item).to_vec());
        }
        vaults.sort_by_key(|(name, items)| (name.clone(), items.len()));
        vaults
    }

    fn note(title: &str) -> ItemV1 {
        ItemV1 {
            title: title.into(),
            kind: ItemKind::Note,
            notes: secret("text"),
            fields: Vec::new(),
        }
    }

    fn vault(name: &str, titles: &[&str]) -> (String, Vec<ItemV1>) {
        (
            name.into(),
            titles.iter().map(|title| note(title)).collect(),
        )
    }

    fn new_names(plan: &ImportPlan) -> Vec<&str> {
        plan.vaults().iter().map(|v| v.new_name.as_str()).collect()
    }

    fn fills(plan: &ImportPlan) -> Vec<bool> {
        let vaults = plan.vaults().iter();
        vaults.map(|v| v.fills_existing.is_some()).collect()
    }

    #[test]
    fn import_roundtrip() {
        let mut from = Account::with_item("Wifi");
        let personal = from.session.list_vaults().unwrap()[0].0;
        from.session.add_item(personal, &login()).unwrap();
        let hostile = ItemV1 {
            title: HOSTILE.into(),
            notes: secret("one\n\r\n\u{1b}[2J"),
            ..login()
        };
        let work = from.session.create_vault("Work").unwrap();
        for item in [&hostile, &hostile] {
            from.session.add_item(work, item).unwrap();
        }
        from.session.create_vault("Empty").unwrap();
        // Then there is an extra empty one.
        for rename in [false, true] {
            if rename {
                from.session.rename_vault(personal, "Mine").unwrap();
            }
            let file = export_encrypted(&mut from.session, &pw("passphrase")).unwrap();
            let mut to = Account::new();
            let export = decrypt_export(&file, &pw("passphrase")).unwrap();
            let plan = to.session.plan_import(export).unwrap();
            assert_eq!(*plan.clashes(), none());
            to.session.import(&plan).unwrap();
            let mut expected = from.contents();
            if rename {
                expected.push(("Personal".into(), vec![]));
            }
            assert!(to.contents() == sorted(expected));
            // Through a file again, from a session that knows nothing.
            let file = export_encrypted(&mut to.again(), &pw("passphrase")).unwrap();
            let again = decrypt_export(&file, &pw("passphrase")).unwrap();
            assert!(sorted(again.vaults().to_vec()) == to.contents());
        }
    }

    #[test]
    fn import_fills_empty_personal_once() {
        let file = || vec![vault("personal", &["a"]), vault("Personal", &["b"])];
        let mut account = Account::new();
        let personal = account.session.list_vaults().unwrap()[0].0;
        let plan = account.import(file());
        // It keeps its own name.
        assert_eq!(new_names(&plan), ["Personal", "Personal (imported)"]);
        assert_eq!(plan.vaults()[0].fills_existing, Some(personal));
        assert_eq!(fills(&plan), [true, false]);
        assert_eq!(plan.vaults()[0].exported_name, "personal");
        assert_eq!(account.names(), ["Personal", "Personal (imported)"]);
        let items = account.session.list_items(Some(personal), None).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "a");
        assert_eq!(account.session.get_item(items[0].id).unwrap().revision, 1);

        // One whose items were all deleted is empty too, a deleted one is not
        // there at all.
        let mut account = Account::with_item("old");
        let old = account.session.resolve_item("old").unwrap();
        account.session.delete_item(old, 1).unwrap();
        let gone = account.session.create_vault("Gone").unwrap();
        account.session.delete_vault(gone, 1).unwrap();
        let plan = account.import(vec![vault("PERSONAL", &["a"]), vault("Gone", &["b"])]);
        assert_eq!(new_names(&plan), ["Personal", "Gone"]);
        assert_eq!(fills(&plan), [true, false]);
        assert_eq!(account.again().list_items(None, None).unwrap().len(), 2);

        // Not if there is an item anywhere.
        let mut account = Account::with_item("mine");
        account.session.create_vault("Empty").unwrap();
        let plan = account.import(vec![vault("Empty", &["a"])]);
        assert_eq!(new_names(&plan), ["Empty (imported)"]);
        assert_eq!(fills(&plan), [false]);
    }

    #[test]
    fn import_marks_every_vault_when_items_exist() {
        let mut account = Account::with_item("mine");
        let plan = account.import(vec![
            vault("Personal", &["a"]),
            vault("New", &[]),
            vault("personal", &[]),
            vault("Personal (imported)", &[]),
        ]);
        assert_eq!(
            new_names(&plan),
            [
                "Personal (imported)",
                "New (imported)",
                "personal (imported 2)",
                "Personal (imported) (imported)",
            ]
        );
        assert_eq!(account.names().len(), 5);
    }

    #[test]
    fn import_never_changes_an_existing_vault() {
        let mut account = Account::with_item("mine");
        account.session.create_vault("Work").unwrap();
        let before = account.rows();
        let plan = account.plan(vec![vault("Personal", &["a", "b"])]).unwrap();
        assert_eq!(account.rows(), before);
        account.session.import(&plan).unwrap();
        let after: HashSet<String> = account.rows().into_iter().collect();
        for row in &before {
            assert!(after.contains(row), "{row}");
        }
        // A vault, its grant and head; two items; four log entries.
        assert_eq!(after.len(), before.len() + 3 + 2 + 4);

        // Only the empty vault that is filled gets anything, and nothing at
        // all if there is nothing to fill it with.
        let mut account = Account::new();
        let before = account.rows();
        account.import(vec![vault("Personal", &[])]);
        assert_eq!(account.rows(), before);
        account.import(vec![vault("Personal", &["a"])]);
        let after: HashSet<String> = account.rows().into_iter().collect();
        for row in before.iter().filter(|row| !row.starts_with("vault_heads ")) {
            assert!(after.contains(row), "{row}");
        }
        assert_eq!(after.len(), before.len() + 2);
    }

    #[test]
    fn import_names_are_unique() {
        // In an account without items, names are kept if they can be.
        let mut account = Account::new();
        account.session.create_vault("x (Imported 2)").unwrap();
        let plan = account.import(vec![
            vault("X", &[]),
            vault("x", &["a"]),
            vault("X", &[]),
            vault("X (imported)", &[]),
            vault("X (imported 2)", &["b"]),
        ]);
        assert_eq!(
            new_names(&plan),
            [
                "X",
                "x (imported)",
                "X (imported 3)",
                "X (imported) (imported)",
                "x (Imported 2)",
            ]
        );
        assert_eq!(fills(&plan), [false, false, false, false, true]);

        // Long ones are cut between characters, without a space at the end.
        let mut account = Account::with_item("mine");
        let long = "\u{65e5}".repeat(85);
        let spaces = format!("{}  {}", "a".repeat(243), "b".repeat(11));
        let two = "\u{e9}".repeat(128);
        let plan = account.import(vec![
            vault(&long, &[]),
            vault(&format!("{long}x"), &[]),
            vault(&spaces, &[]),
            vault(&two, &[]),
            vault(&two.to_uppercase(), &[]),
        ]);
        assert_eq!(
            new_names(&plan),
            [
                format!("{} (imported)", "\u{65e5}".repeat(81)),
                format!("{} (imported 2)", "\u{65e5}".repeat(81)),
                format!("{} (imported)", "a".repeat(243)),
                format!("{} (imported)", "\u{e9}".repeat(122)),
                format!("{} (imported 2)", "\u{c9}".repeat(121)),
            ]
        );
        let names: HashSet<String> = account.names().iter().map(|n| n.to_lowercase()).collect();
        assert_eq!(names.len(), 6);
        assert_eq!(account.again().list_vaults().unwrap().len(), 6);
    }

    #[test]
    fn import_twice_makes_a_second_copy() {
        let mut account = Account::new();
        let file = || vec![vault("Personal", &["a", "b"]), vault("Work", &["c"])];
        account.import(file());
        let first = account.rows();
        let plan = account.import(file());
        assert_eq!(new_names(&plan), ["Personal (imported)", "Work (imported)"]);
        assert_eq!(plan.clashes().count, 3);
        account.import(file());
        assert_eq!(
            account.names(),
            [
                "Personal",
                "Personal (imported 2)",
                "Personal (imported)",
                "Work",
                "Work (imported 2)",
                "Work (imported)",
            ]
        );
        let items = account.session.list_items(None, None).unwrap();
        assert_eq!(items.len(), 9);
        let after: HashSet<String> = account.rows().into_iter().collect();
        assert!(first.iter().all(|row| after.contains(row)));
    }

    #[test]
    fn import_refuses_a_bad_entry() {
        let mut account = Account::with_item("mine");
        let before = account.rows();
        let bad_item = |change: fn(&mut ItemV1)| {
            let mut item = login();
            change(&mut item);
            vec![vault("a", &["x"]), ("b".into(), vec![note("y"), item])]
        };
        for (vaults, title, message) in [
            (
                bad_item(|item| item.title = " ".into()),
                " ",
                "item 2 of vault 2: the title is empty",
            ),
            (
                bad_item(|item| item.title.push('\n')),
                "Mail\n",
                "item 2 of vault 2: the title holds a line break",
            ),
            (
                bad_item(|item| item.fields[0].value.push('\r')),
                "Mail",
                "item 2 of vault 2: the value of a custom field holds a line break",
            ),
            (
                bad_item(|item| item.fields = vec![item.fields[0].clone(); 201]),
                "Mail",
                "item 2 of vault 2: an item can have at most 200 custom fields",
            ),
            (
                vec![vault("a", &[]), vault("b\u{202e}", &["x"])],
                "b\u{202e}",
                "vault 2: the vault name holds a character that is not allowed: a control or \
                 text-direction character",
            ),
            (
                vec![vault(" a", &[])],
                " a",
                "vault 1: a vault name cannot start or end with a space",
            ),
            (
                vec![vault(&"x".repeat(257), &[])],
                &"x".repeat(257),
                "vault 1: the vault name is too long: at most 256 bytes",
            ),
        ] {
            let error = account.plan(vaults).expect_err(message);
            assert_eq!(error.to_string(), message);
            assert!(!format!("{error:?}").contains("SECRET"));
            let CoreError::BadEntry { title: found, .. } = error else {
                panic!("{error:?}");
            };
            assert_eq!(found, title);
        }
        assert_eq!(account.rows(), before);
    }

    /// The disk is full after about half of it. That is an error of SQLite's
    /// own, while the rows are written.
    #[test]
    fn import_is_all_or_nothing() {
        let mut bad = note("last");
        bad.title.clear();
        let mut account = Account::with_item("mine");
        let before = account.rows();
        let mut vaults = vec![vault("a", &["x"; 20])];
        vaults[0].1.push(bad);
        assert!(account.plan(vaults).is_err());
        assert_eq!(account.rows(), before);

        let mut large = note("x");
        large.notes = secret(&"n".repeat(60_000));
        let vaults = || {
            let items = vec![large.clone(); 10];
            vec![("a".to_owned(), items.clone()), ("b".to_owned(), items)]
        };
        let plan = account.plan(vaults()).unwrap();
        // 64 KiB for each item: the last ones of the second vault do not fit.
        account.session.limit_pages(18 * 16);
        let error = account.session.import(&plan).unwrap_err();
        assert_eq!(error, CoreError::DiskFull);
        assert_eq!(account.rows(), before);
        assert_eq!(account.names(), ["Personal"]);
        // The plan still holds.
        account.session.limit_pages(40 * 16);
        account.session.import(&plan).unwrap();
        assert_eq!(account.again().list_items(None, None).unwrap().len(), 21);
    }

    #[test]
    fn plan_counts_the_items_that_are_there() {
        let mut account = Account::with_item("mine");
        account.add("deleted");
        let item = account.session.resolve_item("deleted").unwrap();
        account.session.delete_item(item, 1).unwrap();
        let export = vec![vault("a", &["x", "y"]), vault("b", &["z"])];
        let plan = account.plan(export).unwrap();
        assert_eq!(plan.items_after(), 4);
        account.session.import(&plan).unwrap();
        let listed = account.session.list_items(None, None).unwrap();
        assert_eq!(listed.len(), 4);
    }

    #[test]
    fn import_refuses_a_stale_plan() {
        type Change = fn(&mut Session, crate::VaultId, crate::ItemId);
        let changes: [Change; 7] = [
            |s, vault, _| {
                s.add_item(vault, &note("new")).unwrap();
            },
            |s, _, item| s.update_item(item, 1, &note("mine")).unwrap(),
            |s, _, item| s.delete_item(item, 1).unwrap(),
            |s, vault, _| s.rename_vault(vault, "Other").unwrap(),
            |s, _, _| {
                s.create_vault("New").unwrap();
            },
            |s, _, _| {
                let id = s.list_vaults().unwrap()[1].0;
                s.delete_vault(id, 1).unwrap();
            },
            // Another import.
            |s, _, _| {
                let export = Export::unchecked(vec![vault("z", &[])]);
                let plan = s.plan_import(export).unwrap();
                s.import(&plan).unwrap();
            },
        ];
        for (n, change) in changes.into_iter().enumerate() {
            let mut account = Account::with_item("mine");
            account.session.create_vault("Spare").unwrap();
            let personal = account.session.list_vaults().unwrap()[0].0;
            let item = account.session.resolve_item("mine").unwrap();
            let plan = account.plan(vec![vault("a", &["x"])]).unwrap();
            change(&mut account.again(), personal, item);
            let before = account.rows();
            assert_eq!(
                account.session.import(&plan),
                Err(CoreError::Changed),
                "{n}"
            );
            assert_eq!(account.rows(), before, "{n}");
        }
        // Nor a second time, nor for another account.
        let mut account = Account::with_item("mine");
        let plan = account.import(vec![vault("a", &["x"])]);
        assert_eq!(account.session.import(&plan), Err(CoreError::Changed));
        let mut other = Account::with_item("mine");
        assert_eq!(other.session.import(&plan), Err(CoreError::Changed));
    }

    /// How many logs were verified, and how many entries in them.
    fn verified<T>(work: impl FnOnce() -> T) -> ((usize, usize), T) {
        VERIFIED.set((0, 0));
        let done = work();
        (VERIFIED.get(), done)
    }

    #[test]
    fn import_work_is_linear() {
        // 5,000 items in one vault, next to one with 3 log entries.
        let mut account = Account::with_item("mine");
        let titles: Vec<String> = (0..5000).map(|n| format!("item {n}")).collect();
        let titles: Vec<&str> = titles.iter().map(String::as_str).collect();
        TRANSACTIONS.set(0);
        let (planning, plan) = verified(|| account.plan(vec![vault("a", &titles)]).unwrap());
        assert_eq!(planning, (1, 3));
        let (importing, ()) = verified(|| account.session.import(&plan).unwrap());
        assert_eq!(importing, (2, 3 + 5002));
        assert_eq!(TRANSACTIONS.get(), 2);

        // 1,000 vaults of the same name, long enough to be cut.
        let mut account = Account::new();
        let name = "\u{e9}".repeat(128);
        NAMES_TRIED.set(0);
        let vaults = vec![vault(&name, &["a"]); 1000];
        let (planning, plan) = verified(|| account.plan(vaults).unwrap());
        assert_eq!(planning, (1, 2));
        // The name itself, and for all but the first one marked name.
        assert_eq!(NAMES_TRIED.get(), 1999);
        let (importing, ()) = verified(|| account.session.import(&plan).unwrap());
        assert_eq!(importing, (1001, 2 + 1000 * 3));
        assert_eq!(account.names().len(), 1001);
        let last = format!("{} (imported 999)", "\u{e9}".repeat(120));
        assert_eq!(plan.vaults()[999].new_name, last);

        // Again, and different names that are cut to the same: at most one try
        // for each name there is, besides its own.
        NAMES_TRIED.set(0);
        let vaults = (0..1000).map(|n| vault(&format!("{}{n:03}", &name[..252]), &[]));
        let plan = account.plan(vaults.collect()).unwrap();
        assert!(NAMES_TRIED.get() <= 2001, "{}", NAMES_TRIED.get());
        let names: HashSet<&str> = new_names(&plan).into_iter().collect();
        assert_eq!(names.len(), 1000);
    }

    #[test]
    fn imported_logs_verify_afresh() {
        let mut account = Account::with_item("mine");
        let plan = account.import(vec![vault("a", &["x", "y"]), vault("b", &[])]);
        let mut session = account.again();
        let vaults = session.list_vaults().unwrap();
        assert_eq!(vaults.len(), 3);
        let items = session.list_items(None, None).unwrap();
        assert_eq!(items.len(), 3);
        // Every item can be changed further, and has an id of its own.
        for item in &items {
            let stored = session.get_item(item.id).unwrap();
            assert_eq!(stored.revision, 1);
            session.update_item(item.id, 1, &note("new")).unwrap();
        }
        for (id, name) in vaults {
            session.add_item(id, &note("more")).unwrap();
            session.rename_vault(id, &format!("{name}!")).unwrap();
        }
        assert_eq!(account.again().list_items(None, None).unwrap().len(), 6);
        assert_eq!(plan.vaults()[0].items.len(), 2);
    }

    #[test]
    fn clashes_are_what_resolve_would_find_first() {
        let mut account = Account::with_item("Bank of Mars");
        for title in ["Mail", "\u{130}stanbul"] {
            account.add(title);
        }
        let plan = account
            .plan(vec![
                vault(
                    "a",
                    &["BANK", "of m", "Mail", "mail", "Mails", "Bank of Mars 2"],
                ),
                vault("b", &["bank", "zebra", "\u{130}", "l"]),
            ])
            .unwrap();
        let clashes = plan.clashes();
        assert!(clashes.complete);
        // "l" is in Mail and Istanbul. The longer ones do no harm.
        assert_eq!(clashes.count, 7);
        // The equal one first, then the shortest, but single letters last; one for
        // each title, as it is written.
        assert_eq!(clashes.examples, ["Mail", "BANK", "of m", "l", "\u{130}"]);

        // An account without items has nothing to clash with, and titles in
        // the file do not clash with each other.
        let plan = Account::new().plan(vec![vault("a", &["x", "x"])]).unwrap();
        assert_eq!(*plan.clashes(), none());
        // Two titles are not one text.
        let clashes = find_clashes(&["ab".into(), "cd".into()], ["bc"].into_iter(), 1000);
        assert_eq!(clashes, none());
    }

    /// However many others there are, and however little is left to compare.
    #[test]
    fn nothing_hides_an_exact_copy() {
        let existing = ["Bank of Mars, savings".to_owned(), "abcdefgh".to_owned()];
        let letters: Vec<String> = ('a'..='z').map(String::from).collect();
        let imported = || {
            let titles = letters.iter().map(String::as_str);
            titles.chain(["mars", "BANK OF MARS, SAVINGS", "bc"])
        };
        let clashes = find_clashes(&existing, imported(), CLASH_BUDGET);
        assert!(clashes.complete);
        assert_eq!(
            clashes.examples,
            ["BANK OF MARS, SAVINGS", "mars", "a", "b", "c"]
        );
        let clashes = find_clashes(&existing, imported(), 0);
        assert!(!clashes.complete);
        assert_eq!(
            (clashes.count, clashes.examples),
            (1, vec!["BANK OF MARS, SAVINGS".to_owned()])
        );
    }

    /// They would look the same in a listing.
    #[test]
    fn titles_that_look_equal_are_equal() {
        let existing = [
            "Caf\u{e9} de Mars".to_owned(),
            "re\u{301}sume\u{301}".to_owned(),
        ];
        for title in [
            "caf\u{e9} de mars",
            " Caf\u{e9} de Mars",
            "Caf\u{e9} de Mars   ",
            "Caf\u{e9}  de \u{a0} Mars",
            "Cafe\u{301} DE Mars",
            "R\u{c9}SUM\u{c9}",
            // Longer than any that is there.
            &format!("Caf\u{e9}{}de Mars", " ".repeat(500)),
        ] {
            // Without anything left for the other search.
            let clashes = find_clashes(&existing, ["zz", title].into_iter(), 0);
            assert_eq!(clashes.examples, [title]);
            assert_eq!((clashes.count, clashes.titles), (1, 1));
        }
        let clashes = find_clashes(&existing, ["Cafe de Mars"].into_iter(), 1000);
        assert_eq!(clashes, none());
        // What `resolve` finds as a part is still found as it is written there.
        let clashes = find_clashes(&existing, ["re", "re"].into_iter(), 1000);
        assert_eq!((clashes.count, clashes.titles), (2, 1));
    }

    /// The plan says what the export says afterwards.
    #[test]
    fn plan_tells_if_the_account_gets_too_large_to_export() {
        const LIMIT: &str = "an export can have at most 1,000 vaults";
        for (vaults, own_item, limit) in [
            // Its own "Personal" is one more.
            (999, true, None),
            (1000, true, Some(LIMIT)),
            // Unless it is filled.
            (1000, false, None),
        ] {
            let mut account = Account::new();
            if own_item {
                account.add("mine");
            }
            // A deleted one does not count.
            let gone = account.session.create_vault("Gone").unwrap();
            account.session.delete_vault(gone, 1).unwrap();
            let file = (0..vaults).map(|n| match n {
                0 => vault("Personal", &["a"]),
                n => vault(&format!("V{n}"), &[]),
            });
            let plan = account.import(file.collect());
            assert_eq!(plan.export_limit(), limit, "{vaults}");
            let obstacle = crate::export_obstacle(&mut account.session).unwrap();
            assert_eq!(obstacle.map(|o| o.reason), limit, "{vaults}");
        }
    }

    #[test]
    fn clash_search_is_bounded() {
        // Long titles that differ in a number only, against as many. A time limit
        // would only measure the computer.
        let title = |n: usize| format!("{n:06}{}", "a".repeat(1000));
        let existing: Vec<String> = (0..300).map(title).collect();
        let imported: Vec<String> = (300..600).map(title).collect();
        let imported = || imported.iter().map(String::as_str).chain(["00001"]);
        let search = |title: &str| 300 * (1006 + 1) + title.len();
        let (short, long) = (search("00001"), search(&title(0)));
        for (budget, compared) in [
            (short - 1, 0),
            // The shortest is compared first.
            (short, short),
            (short + long - 1, short),
            (short + 10 * long, short + 10 * long),
            (short + 11 * long - 1, short + 10 * long),
        ] {
            COMPARED.set(0);
            let clashes = find_clashes(&existing, imported(), budget);
            assert_eq!(COMPARED.get(), compared, "{budget}");
            assert!(!clashes.complete);
            let examples: &[&str] = if compared > 0 { &["00001"] } else { &[] };
            assert_eq!(clashes.examples, examples);
            assert_eq!(clashes.count, examples.len());
        }

        // What an import really allows. Written out, as a larger number would make a
        // hostile file take longer.
        Account::with_item("mine")
            .plan(vec![vault("a", &["x"])])
            .unwrap();
        assert_eq!(BUDGET.get(), 512 * 1024 * 1024);

        // Exactly enough: two titles of two bytes, and what separates them.
        let existing = ["ab".to_owned(), "cd".to_owned()];
        let one = |budget| find_clashes(&existing, ["d"].into_iter(), budget);
        let cost = (0..100).find(|&budget| one(budget).complete).unwrap();
        assert!((5..=10).contains(&cost), "{cost}");
        assert_eq!(one(cost).count, 1);
        assert_eq!(one(cost - 1).count, 0);
        // Those that cannot be in any are not compared at all.
        let clashes = find_clashes(&existing, ["abc"; 9].into_iter(), 0);
        assert_eq!(clashes, none());
        // The same title costs no more a second time.
        let clashes = find_clashes(&existing, ["D"; 9].into_iter(), cost);
        assert_eq!((clashes.count, clashes.examples.len()), (9, 1));
    }

    #[test]
    fn add_and_edit_enforce_the_item_limits() {
        let mut account = Account::new();
        let personal = account.session.list_vaults().unwrap()[0].0;
        let with = |fields: usize, urls: usize| ItemV1 {
            title: "x".into(),
            kind: ItemKind::Login {
                username: String::new(),
                password: secret(""),
                urls: vec!["u".into(); urls],
                totp: None,
            },
            notes: secret(""),
            fields: vec![
                CustomField {
                    name: "n".into(),
                    value: secret(""),
                    hidden: false,
                };
                fields
            ],
        };
        const FIELDS: CoreError =
            CoreError::InvalidInput("an item can have at most 200 custom fields");
        const URLS: CoreError =
            CoreError::InvalidInput("an item can have at most 100 web addresses");
        let s = &mut account.session;
        assert_eq!(s.add_item(personal, &with(201, 0)), Err(FIELDS));
        assert_eq!(s.add_item(personal, &with(0, 101)), Err(URLS));
        let id = s.add_item(personal, &with(200, 100)).unwrap();
        assert_eq!(s.update_item(id, 1, &with(201, 100)), Err(FIELDS));
        assert_eq!(s.update_item(id, 1, &with(200, 101)), Err(URLS));
        s.update_item(id, 1, &with(200, 100)).unwrap();

        // An older one, over both limits.
        let old = s.add_item_unchecked(personal, &with(250, 150)).unwrap();
        assert_eq!(s.update_item(old, 1, &with(251, 150)), Err(FIELDS));
        assert_eq!(s.update_item(old, 1, &with(250, 151)), Err(URLS));
        // Each limit on its own: fewer of the one do not allow more of the other.
        assert_eq!(s.update_item(old, 1, &with(0, 151)), Err(URLS));
        s.update_item(old, 1, &with(250, 150)).unwrap();
        s.update_item(old, 2, &with(249, 0)).unwrap();
        // What was removed cannot come back.
        assert_eq!(s.update_item(old, 3, &with(250, 0)), Err(FIELDS));
        assert_eq!(s.update_item(old, 3, &with(249, 101)), Err(URLS));
        // The other rules hold for every item.
        let mut bad = with(1, 0);
        bad.title.clear();
        let empty = Err(CoreError::InvalidInput("the title is empty"));
        assert_eq!(s.update_item(old, 3, &bad), empty);
        assert_eq!(s.add_item(personal, &bad).map(|_| ()), empty);
    }
}
