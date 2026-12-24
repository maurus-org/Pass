//! `add`, `list`, `show`, `edit` and `rm`.

use std::collections::HashMap;

use maurus_core::{
    CharsetOpts, CoreError, CustomField, ExposeSecret, ItemId, ItemKind, ItemSummary, ItemV1,
    MAX_ITEM_FIELDS, MAX_ITEM_URLS, Session, StoredItem, VaultId, Zeroizing, generate_password,
};

use super::{
    To, again, confirm, failed_write, has_controls, not_empty, retrying, tell, totp, unlock, vault,
};
use crate::cli::AddCommand;
use crate::error::CliError;
use crate::prompt::{prompt_choice, prompt_line, prompt_notes, prompt_secret, prompt_secret_twice};
use crate::render::{
    Label, MASK, Piece, Row, Safe, join, look_alikes, name, name_in_row, print, print_row, quoted,
    safe, safe_lines, say, short, short_id, short_quoted,
};

pub const NO_ITEM_NAME: &str = "the item is empty: give an id prefix or a title";
/// The vault that `add` uses if there are several and none is named.
const DEFAULT_VAULT: &str = "Personal";

pub fn add(command: AddCommand) -> Result<(), CliError> {
    let (AddCommand::Login { vault, .. } | AddCommand::Note { vault }) = &command;
    if let Some(vault) = vault {
        vault::check_query(vault)?;
    }
    let mut session = unlock(To::Change)?;
    // Before the user types anything else.
    let (vault_id, vault_name) = match vault {
        Some(name) => vault::resolve(&mut session, name)?,
        None => default_vault(session.list_vaults()?)?,
    };
    tell(&[
        &"Adding to vault ",
        &Label::vault(vault_id, &vault_name).line(),
    ])?;

    let generated = matches!(command, AddCommand::Login { generate: true, .. });
    let title = ask_title("Title: ")?;
    let (kind, notes) = match command {
        AddCommand::Login { generate, .. } => {
            let username = take(ask_text(&"Username (Enter for none): ")?);
            let password = if generate {
                generate_password(&CharsetOpts::default())?
            } else {
                ask_secret(
                    Mode::Add,
                    "Password (not shown as you type; Enter for none): ",
                )?
            };
            let urls = ask_urls(
                ask_text(&"Web address (Enter for none): ")?,
                Mode::Add,
                MAX_ITEM_URLS,
            )?;
            let totp = match ask_totp(
                &"TOTP secret or otpauth:// link (not shown; Enter for none): ",
                Mode::Add,
            )? {
                Answer::New(secret) => Some(secret),
                Answer::Nothing | Answer::Remove => None,
            };
            let notes = if confirm(&"Add notes? [y/N] ", false)? {
                ask_notes()?
            } else {
                Zeroizing::default()
            };
            let kind = ItemKind::Login {
                username,
                password,
                urls,
                totp,
            };
            (kind, notes)
        }
        AddCommand::Note { .. } => (ItemKind::Note, ask_notes()?),
    };
    let mut fields = Vec::new();
    ask_new_fields(&mut fields, Mode::Add, MAX_ITEM_FIELDS)?;

    let item = ItemV1 {
        title,
        kind,
        notes,
        fields,
    };
    let id = save(|| session.add_item(vault_id, &item)).map_err(|error| match error {
        CliError::Core(CoreError::NotFound) => CliError::NoMatch(
            "the vault was deleted by another mpass meanwhile; nothing was saved".to_owned(),
        ),
        error => error,
    })?;
    say(&[&"Added ", &label(id, &item, Some(vault_name)).line()]);
    if matches!(&item.kind, ItemKind::Login { password, .. } if password.is_empty()) {
        say(&[
            &"No password was stored with it. To add one: `mpass edit ",
            &short_id(&id),
            &"`",
        ]);
    }
    if generated {
        say(&[
            &"Its password was generated. To see it: `mpass show ",
            &short_id(&id),
            &" --reveal`",
        ]);
    }
    Ok(())
}

pub fn list(query: Option<&str>, vault: Option<&str>) -> Result<(), CliError> {
    if let Some(vault) = vault {
        vault::check_query(vault)?;
    }
    let mut session = unlock(To::Read)?;
    let vault = match vault {
        Some(name) => Some(vault::resolve(&mut session, name)?),
        None => None,
    };
    let items = session.list_items(vault.as_ref().map(|(id, _)| *id), query)?;
    if items.is_empty() {
        if query.is_some() {
            return print(&[&"No item matches."]);
        }
        if let Some((id, name)) = &vault {
            return print(&[
                &"No items in vault ",
                &Label::vault(*id, name).line(),
                &" yet. Add one with `mpass add login --vault ",
                &short_id(id),
                &"`.",
            ]);
        }
        let vaults = session.list_vaults()?;
        return print(&[if vaults.is_empty() {
            &"No vaults. Create one with `mpass vault create NAME`."
        } else if default_vault(vaults).is_ok() {
            &"No items yet. Add one with `mpass add login`."
        } else {
            &"No items yet. Add one with `mpass add login --vault VAULT`; `mpass vault list` \
              shows the vaults."
        }]);
    }
    // Two items can look exactly alike, one of them made to be mistaken for the
    // other, and only the vault tells them apart. So it is shown, before
    // anything that whoever made the item has chosen. That alone would not be
    // enough: on a terminal, the text of an item could fill its line, go on in the
    // next and look like another row there. What prevents this is that `Row` cuts
    // each one to the width of the terminal, and tells the terminal not to wrap
    // one that it could show wider. Escaping “ and repeated spaces does not: it only
    // keeps one column from passing for several within its own row.
    let vaults = match vault {
        Some(_) => Vec::new(),
        None => session.list_vaults()?,
    };
    let look_alikes = look_alikes(&vaults);
    let names: HashMap<VaultId, &String> = vaults.iter().map(|(id, name)| (*id, name)).collect();
    for item in &items {
        let vault = (vaults.len() > 1).then(|| match names.get(&item.vault) {
            Some(name) => name_in_row(name, look_alikes.get(&item.vault)),
            // Deleted since the items were read, and so empty by now.
            None => name_in_row("deleted", Some(&item.vault)),
        });
        let username = item.username.iter().filter(|name| !name.is_empty());
        let others = username.chain(&item.urls);
        print_row(&Row::item("", &item.id, vault, &item.title, others))?;
    }
    Ok(())
}

pub fn show(query: &str, reveal: bool) -> Result<(), CliError> {
    not_empty(query, NO_ITEM_NAME)?;
    let mut session = unlock(To::Read)?;
    let Found { id, stored, label } = find(&mut session, query)?;
    // Every field is named here, so that a new one cannot be forgotten.
    let ItemV1 {
        title,
        kind,
        notes,
        fields,
    } = &stored.item;
    print(&[&"Id:        ", &short_id(&id)])?;
    // Names, unlike values, are never shown as if they were exact.
    print(&[&"Title:     ", &name(title)])?;
    if let ItemKind::Login { username, .. } = kind
        && !username.is_empty()
    {
        print(&[&"Username:  ", &name(username)])?;
    }
    if let Some(vault) = &label.vault {
        print(&[&"Vault:     ", &name(vault)])?;
    }
    match kind {
        ItemKind::Login {
            username: _,
            password,
            urls,
            totp,
        } => {
            if !password.is_empty() {
                let to_copy = "mpass get ITEM --copy";
                show_secret(&"Password:  ", password, reveal, Some(to_copy))?;
            }
            for url in urls {
                print(&[&"Address:   ", &safe(url)])?;
            }
            if let Some(secret) = totp {
                show_secret(&"TOTP:      ", secret, reveal, None)?;
            }
        }
        ItemKind::Note => {}
    }
    for CustomField {
        name,
        value,
        hidden,
    } in fields
    {
        let label = join(&[&"Field ", &quoted(name), &": "]);
        if *hidden {
            let to_copy = "mpass get ITEM FIELD --copy";
            show_secret(&label, value, reveal, Some(to_copy))?;
        } else {
            print(&[&label, &safe(value)])?;
        }
    }
    // Last, so that no line of them can pass for another field.
    if !notes.is_empty() {
        if reveal {
            let text = safe_lines(notes);
            if !text.is_exact() {
                print(&[&INEXACT])?;
            }
            print(&[&"Notes:\n", &text])?;
        } else {
            print(&[&"Notes:     ", &MASK])?;
        }
    }
    Ok(())
}

const INEXACT: &str = "(What follows is not the exact value: it holds characters that cannot be \
                       shown, written here as \\u{..})";

/// `to_copy` is how to get the exact value instead, if there is a way.
fn show_secret(
    label: &dyn Piece,
    value: &str,
    reveal: bool,
    to_copy: Option<&'static str>,
) -> Result<(), CliError> {
    for line in secret_lines(label, value, reveal, to_copy) {
        print(&[&line])?;
    }
    Ok(())
}

fn secret_lines(
    label: &dyn Piece,
    value: &str,
    reveal: bool,
    to_copy: Option<&'static str>,
) -> Vec<Safe> {
    if !reveal {
        return vec![join(&[label, &MASK])];
    }
    let mut lines = Vec::new();
    let text = safe(value);
    if !text.is_exact() {
        lines.push(join(&[&INEXACT]));
        if let Some(command) = to_copy {
            lines.push(if has_controls(value) {
                join(&[
                    &"(Careful: it holds control characters, so pasted into a terminal it could \
                      run commands. `",
                    &command,
                    &"` copies the exact value.)",
                ])
            } else {
                join(&[&"(To copy the exact value: `", &command, &"`)"])
            });
        }
    }
    lines.push(join(&[label, &text]));
    lines
}

/// Copies one value of an item. Prints nothing secret, whatever happens.
pub fn get(query: &str, field: Option<&str>, copy: bool) -> Result<(), CliError> {
    not_empty(query, NO_ITEM_NAME)?;
    not_empty(
        field.unwrap_or(PASSWORD),
        "the field is empty: leave it out for the password",
    )?;
    if !copy {
        return Err(CliError::Usage(
            "`mpass get` does not print secrets: add --copy to copy the value, or use `mpass \
             show ITEM --reveal` to see it"
                .to_owned(),
        ));
    }
    let mut session = unlock(To::Read)?;
    let Found { stored, label, .. } = find(&mut session, query)?;
    // Its keys are not needed any more.
    drop(session);
    let of = |what: &dyn Piece| join(&[&"the ", what, &" of ", &label.line()]);
    let (value, what) = match pick(&stored.item, field.unwrap_or(PASSWORD), &label)? {
        Part::Password(value) => (value.clone(), of(&"password")),
        Part::Username(value) => (Zeroizing::new(value.to_owned()), of(&"username")),
        Part::Urls([url]) => (Zeroizing::new(url.clone()), of(&"web address")),
        Part::Urls(urls) => {
            let count = safe(&urls.len().to_string());
            let what = join(&[&"first of the ", &count, &" web addresses"]);
            (Zeroizing::new(urls[0].clone()), of(&what))
        }
        Part::Totp(secret) => return totp::copy_code(secret, &label),
        Part::Field(field) => {
            let what = join(&[&"field ", &short_quoted(&field.name)]);
            (field.value.clone(), of(&what))
        }
    };
    super::copy(&value, &what, "`mpass show ITEM --reveal`")
}

/// The name of the field that `get` copies if none is given.
const PASSWORD: &str = "password";

/// Something of an item that `get` can copy.
enum Part<'a> {
    Password(&'a Zeroizing<String>),
    Username(&'a str),
    /// At least one.
    Urls(&'a [String]),
    Totp(&'a str),
    Field(&'a CustomField),
}

impl Part<'_> {
    /// What the user calls it.
    fn name(&self) -> &str {
        match self {
            Self::Password(_) => PASSWORD,
            Self::Username(_) => "username",
            Self::Urls(_) => "url",
            Self::Totp(_) => "totp",
            Self::Field(field) => &field.name,
        }
    }

    fn is_field(&self) -> bool {
        matches!(self, Self::Field(_))
    }
}

/// What there is to copy: the parts of a login that have a value, and the
/// custom fields.
fn parts(item: &ItemV1) -> Vec<Part<'_>> {
    let mut parts = Vec::new();
    if let ItemKind::Login {
        username,
        password,
        urls,
        totp,
    } = &item.kind
    {
        if !password.is_empty() {
            parts.push(Part::Password(password));
        }
        if !username.is_empty() {
            parts.push(Part::Username(username));
        }
        if !urls.is_empty() {
            parts.push(Part::Urls(urls));
        }
        if let Some(secret) = totp {
            parts.push(Part::Totp(secret));
        }
    }
    parts.extend(item.fields.iter().map(Part::Field));
    parts
}

/// Whether `get` could copy something from the item that [`has_controls`].
pub fn can_copy_controls(item: &ItemV1) -> bool {
    parts(item).iter().any(|part| match part {
        Part::Password(value) => has_controls(value),
        Part::Username(value) => has_controls(value),
        Part::Urls(urls) => urls.iter().any(|url| has_controls(url)),
        // Only its code is copied.
        Part::Totp(_) => false,
        Part::Field(field) => has_controls(&field.value),
    })
}

/// The part called `name`. As it is written, if there is one: the login's own
/// before a custom field. Else in any case, if that names only one.
fn pick<'a>(item: &'a ItemV1, name: &str, label: &Label) -> Result<Part<'a>, CliError> {
    let of = label.line();
    let of = of.text();
    let (mut found, others): (Vec<_>, Vec<_>) = parts(item)
        .into_iter()
        .partition(|part| part.name() == name);
    if found.first().is_some_and(|part| !part.is_field()) {
        found.truncate(1);
    }
    if found.is_empty() {
        let same = |part: &Part<'_>| part.name().to_lowercase() == name.to_lowercase();
        let others = others.into_iter().filter(same);
        found = others.collect();
    }
    if found.len() > 1 {
        let text = format!(
            "{of} has more than one field of that name. `mpass show ITEM --reveal` shows them."
        );
        return Err(CliError::Told(text, Box::new(CliError::Ambiguous(vec![]))));
    }
    match found.pop() {
        Some(Part::Field(field)) if field.value.is_empty() => {
            Err(CliError::NoMatch(format!("that field of {of} is empty")))
        }
        Some(part) => Ok(part),
        None => {
            let names: Vec<String> = parts(item)
                .iter()
                .map(|part| match part {
                    Part::Field(field) => short_quoted(&field.name).text().to_owned(),
                    part => part.name().to_owned(),
                })
                .collect();
            let what = if name == PASSWORD {
                "password"
            } else {
                "field of that name"
            };
            Err(CliError::NoMatch(if names.is_empty() {
                format!("{of} has nothing that `mpass get` could copy")
            } else {
                format!("{of} has no {what}. It has: {}", names.join(", "))
            }))
        }
    }
}

/// Changes an item. In every question, Enter alone keeps what is there and `-`
/// removes it, so that no stray key loses anything.
pub fn edit(query: &str) -> Result<(), CliError> {
    not_empty(query, NO_ITEM_NAME)?;
    let mut session = unlock(To::Change)?;
    let Found { id, stored, label } = find(&mut session, query)?;
    let StoredItem {
        mut item,
        vault,
        revision,
    } = stored;
    tell(&[&"Editing ", &label.line()])?;

    let mut changed = edit_title(&mut item.title)?;
    if let ItemKind::Login {
        username,
        password,
        urls,
        totp,
    } = &mut item.kind
    {
        changed |= edit_username(username)?;
        changed |= edit_password(password)?;
        changed |= edit_urls(urls)?;
        changed |= edit_totp(totp)?;
    }
    changed |= edit_notes(&mut item.notes)?;
    // One from before there was a limit keeps what it has.
    let max = MAX_ITEM_FIELDS.max(item.fields.len());
    changed |= edit_fields(&mut item.fields)?;
    changed |= ask_new_fields(&mut item.fields, Mode::Edit, max)?;
    if !changed {
        say(&[&"Nothing changed."]);
        return Ok(());
    }

    save_changed(&mut session, id, vault, revision, &item, label)
}

/// Replaces the password of a login by a generated one, and copies that if `copy`.
/// Asks nothing else.
pub fn edit_generate(query: &str, copy: bool) -> Result<(), CliError> {
    not_empty(query, NO_ITEM_NAME)?;
    let mut session = unlock(To::Change)?;
    let Found { id, stored, label } = find(&mut session, query)?;
    let StoredItem {
        mut item,
        vault,
        revision,
    } = stored;
    let line = label.line();
    let ItemKind::Login { password, .. } = &mut item.kind else {
        return Err(CliError::Usage(format!(
            "{} is a note, which has no password",
            line.text()
        )));
    };
    if password.is_empty() {
        tell(&[&line, &" has no password yet. It will get a generated one."])?;
    } else {
        tell(&[
            &"The present password of ",
            &line,
            &" will be replaced by a generated one, and is not kept. A site often asks for the \
              present one before it takes a new one: if so, answer n and copy it first.",
        ])?;
    }
    if !confirm(&"Go on? [y/N] ", false)? {
        return Err(CliError::Cancelled);
    }
    let new = generate_password(&CharsetOpts::default())?;
    // The vault keeps the old one until this is saved.
    *password = new.clone();
    save_changed(&mut session, id, vault, revision, &item, label)?;
    // Its keys are not needed any more.
    drop(session);
    let show = join(&[&"`mpass show ", &short_id(&id), &" --reveal`"]);
    if !copy {
        say(&[&"Its password was generated. To see it: ", &show]);
        return Ok(());
    }
    let what = join(&[&"the new password of ", &line]);
    super::copy(&new, &what, show.text()).map_err(|error| {
        let text = format!("The new password is saved, but not copied. {error}");
        CliError::Told(text, Box::new(error))
    })
}

/// Saves `item`, which was read at `revision` and called `label`, and says so.
fn save_changed(
    session: &mut Session,
    id: ItemId,
    vault: VaultId,
    revision: u64,
    item: &ItemV1,
    label: Label,
) -> Result<(), CliError> {
    match save(|| session.update_item(id, revision, item)) {
        Ok(()) => {
            say(&[&"Saved ", &self::label(id, item, label.vault).line()]);
            Ok(())
        }
        Err(CliError::Core(CoreError::Changed)) => Err(CliError::Conflict(format!(
            "{} was changed by another mpass while you were editing; nothing was saved. Look at \
             it and try again.",
            label.short_name().text()
        ))),
        Err(CliError::Core(CoreError::NotFound)) => {
            let vault_is_there = session
                .list_vaults()?
                .iter()
                .any(|(present, _)| *present == vault);
            let what = if vault_is_there {
                "the item was deleted by another mpass meanwhile; nothing was saved"
            } else {
                "the item and its vault were deleted by another mpass meanwhile; nothing was saved"
            };
            Err(CliError::NoMatch(what.to_owned()))
        }
        Err(error) => Err(error),
    }
}

pub fn rm(query: &str) -> Result<(), CliError> {
    not_empty(query, NO_ITEM_NAME)?;
    let mut session = unlock(To::Change)?;
    let Found { id, stored, label } = find(&mut session, query)?;
    if !confirm(&join(&[&"Delete ", &label.line(), &"? [y/N] "]), false)? {
        return Err(CliError::Cancelled);
    }
    session
        .delete_item(id, stored.revision)
        .map_err(|error| match error {
            CoreError::Changed => CliError::Conflict(format!(
                "{} was changed by another mpass meanwhile; nothing was deleted. Look at it and \
                 try again.",
                label.short_name().text()
            )),
            CoreError::NotFound => {
                CliError::NoMatch("the item was already deleted by another mpass".to_owned())
            }
            error => failed_write(error, "nothing was deleted"),
        })?;
    say(&[&"Deleted ", &label.line()]);
    Ok(())
}

/// Saves what the user has typed, as [`retrying`].
fn save<T>(mut write: impl FnMut() -> Result<T, CoreError>) -> Result<T, CliError> {
    retrying("Nothing is saved yet.", || Ok(write()?)).map_err(|error| match error {
        CliError::Core(error) => failed_write(error, "nothing was saved"),
        error => error,
    })
}

/// An item as it is stored, and how to call it.
pub struct Found {
    pub id: ItemId,
    pub stored: StoredItem,
    pub label: Label,
}

/// The item that `query` names.
pub fn find(session: &mut Session, query: &str) -> Result<Found, CliError> {
    let no_item =
        || CliError::NoMatch("no item matches: `mpass list` shows what there is".to_owned());
    let id = match session.resolve_item(query) {
        Ok(id) => id,
        Err(CoreError::NotFound) => return Err(no_item()),
        Err(CoreError::Ambiguous(items)) => {
            let vaults = session.list_vaults()?;
            let look_alikes = look_alikes(&vaults);
            let label = |item: ItemSummary| Label {
                id: item.id,
                name: item.title,
                username: item.username,
                vault: vault_name(&vaults, item.vault),
                vault_id: look_alikes.get(&item.vault).copied(),
            };
            return Err(CliError::Ambiguous(items.into_iter().map(label).collect()));
        }
        Err(error) => return Err(error.into()),
    };
    let stored = match session.get_item(id) {
        // Deleted since.
        Err(CoreError::NotFound) => return Err(no_item()),
        stored => stored?,
    };
    let vaults = session.list_vaults()?;
    let mut label = label(id, &stored.item, vault_name(&vaults, stored.vault));
    label.vault_id = look_alikes(&vaults).get(&stored.vault).copied();
    Ok(Found { id, stored, label })
}

fn label(id: ItemId, item: &ItemV1, vault: Option<String>) -> Label {
    Label {
        id,
        name: item.title.clone(),
        username: match &item.kind {
            ItemKind::Login { username, .. } => Some(username.clone()),
            ItemKind::Note => None,
        },
        vault,
        vault_id: None,
    }
}

fn vault_name(vaults: &[(VaultId, String)], id: VaultId) -> Option<String> {
    let found = vaults.iter().find(|vault| vault.0 == id);
    found.map(|(_, name)| name.clone())
}

/// The vault for a new item if none is named: the only one there is, or of
/// several the one that has the name `init` gives, if exactly one has.
fn default_vault(mut vaults: Vec<(VaultId, String)>) -> Result<(VaultId, String), CliError> {
    if vaults.is_empty() {
        return Err(CliError::Usage(
            "there is no vault: create one with `mpass vault create NAME`".to_owned(),
        ));
    }
    if vaults.len() == 1 {
        return Ok(vaults.remove(0));
    }
    let is_default = |name: &str| name.to_lowercase() == DEFAULT_VAULT.to_lowercase();
    match vaults.iter().filter(|(_, name)| is_default(name)).count() {
        0 => Err(CliError::WhichVault(
            "there are several vaults, and none is called “Personal”: choose one with --vault",
            vault::labels(&vaults),
        )),
        1 => {
            vaults.retain(|(_, name)| is_default(name));
            Ok(vaults.remove(0))
        }
        _ => {
            vaults.retain(|(_, name)| is_default(name));
            Err(CliError::WhichVault(
                "more than one vault is called “Personal”: choose one with --vault and its id \
                 prefix",
                vault::labels(&vaults),
            ))
        }
    }
}

/// A line, without surrounding spaces. May be empty.
fn ask_text(label: &impl Piece) -> Result<Zeroizing<String>, CliError> {
    let line = again(|| prompt_line(label))?;
    Ok(Zeroizing::new(line.trim().to_owned()))
}

/// Moves the text out without a copy, for the parts of an item that are not
/// kept in wiped memory.
fn take(mut text: Zeroizing<String>) -> String {
    std::mem::take(&mut *text)
}

fn ask_title(label: &'static str) -> Result<String, CliError> {
    ask_name(label, "the title cannot be empty")
}

/// A line that may not be empty.
fn ask_name(label: &'static str, if_empty: &'static str) -> Result<String, CliError> {
    again(|| match ask_text(&label)? {
        text if text.is_empty() => Err(CliError::Usage(if_empty.to_owned())),
        text => Ok(take(text)),
    })
}

/// A secret exactly as typed, but only spaces count as nothing. May be empty. Asked
/// for twice, unless the first answer is no value.
fn ask_secret(mode: Mode, label: &'static str) -> Result<Zeroizing<String>, CliError> {
    let secret = again(|| prompt_secret_twice(&label, |text| mode.is_none(text)))?;
    let text = secret.expose_secret();
    if text.trim().is_empty() {
        return Ok(Zeroizing::default());
    }
    // Allocated at its full size.
    Ok(Zeroizing::new(text.to_owned()))
}

fn ask_notes() -> Result<Zeroizing<String>, CliError> {
    prompt_notes(&"Notes:")
}

/// Which command asks. In `edit`, `-` means "none" at every question for a
/// value, and never is one.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Add,
    Edit,
}

impl Mode {
    /// Whether `text` is an answer that is no value.
    fn is_none(self, text: &str) -> bool {
        let text = text.trim();
        text.is_empty() || (self == Self::Edit && text == "-")
    }

    /// `text`, or nothing if it is a `-` that means so.
    fn value(self, text: Zeroizing<String>) -> Zeroizing<String> {
        if self.is_none(&text) {
            return Zeroizing::default();
        }
        text
    }
}

/// `first` and the web addresses after it, up to an empty one. Those after `max`
/// are not taken.
fn ask_urls(first: Zeroizing<String>, mode: Mode, max: usize) -> Result<Vec<String>, CliError> {
    let label = match mode {
        Mode::Add => "Another web address (Enter for no more): ",
        Mode::Edit => "Another web address (Enter or - for no more): ",
    };
    let mut urls = Vec::new();
    let mut url = mode.value(first);
    while !url.is_empty() {
        if urls.len() < max {
            urls.push(take(url));
        } else {
            // Asked again all the same: a pasted list may go on.
            let max = safe(&max.to_string());
            tell(&[
                &"This one is left out: the item can have at most ",
                &max,
                &" web addresses.",
            ])?;
        }
        url = mode.value(ask_text(&label)?);
    }
    Ok(urls)
}

/// What to do with a value that is there, or may be.
enum Answer {
    /// Enter alone: leave it as it is.
    Nothing,
    /// `-`.
    Remove,
    New(Zeroizing<String>),
}

impl Answer {
    fn from(text: Zeroizing<String>) -> Self {
        match text.trim() {
            "" => Self::Nothing,
            "-" => Self::Remove,
            _ => Self::New(text),
        }
    }
}

/// Asks for a TOTP secret until it is a valid one, and shows its present code:
/// a secret has no checksum, so this is how a typo is noticed.
fn ask_totp(label: &impl Piece, mode: Mode) -> Result<Answer, CliError> {
    again(|| {
        let typed = prompt_secret(label)?;
        let text = typed.expose_secret().trim();
        if text.is_empty() {
            return Ok(Answer::Nothing);
        }
        if mode == Mode::Edit && text == "-" {
            return Ok(Answer::Remove);
        }
        let (code, lasts) = totp::current(text).map_err(|error| match error {
            CliError::Core(CoreError::InvalidInput(what)) => CliError::Usage(format!(
                "{what}: it should be 16 or more letters and digits from 2 to 7, or a link \
                 starting with otpauth://totp/"
            )),
            error => error,
        })?;
        let advice = match mode {
            Mode::Add => "correct it with `mpass edit`. `mpass totp` shows later codes.",
            Mode::Edit => {
                "press Ctrl-C now, which leaves the item as it was. Once this is saved, `mpass \
                 totp` shows later codes."
            }
        };
        tell(&[
            &"Code now: ",
            &safe(&code),
            &" (",
            &lasts,
            &"). Compare it with the site, or enter it there. If it is wrong, so is the secret: ",
            &advice,
        ])?;
        Ok(Answer::New(Zeroizing::new(text.to_owned())))
    })
}

// The functions below ask about one part of an item each, and return whether it
// changed. Replaced secrets are wiped as they are dropped.

fn edit_title(title: &mut String) -> Result<bool, CliError> {
    let label = join(&[
        &"Title [",
        &short(title),
        &"] (Enter keeps it; it cannot be removed): ",
    ]);
    again(|| match Answer::from(ask_text(&label)?) {
        Answer::Nothing => Ok(false),
        Answer::Remove => Err(CliError::Usage("an item needs a title".to_owned())),
        Answer::New(new) => {
            *title = take(new);
            Ok(true)
        }
    })
}

fn edit_username(username: &mut String) -> Result<bool, CliError> {
    if username.is_empty() {
        let new = ask_text(&"Username (Enter or - for none): ")?;
        *username = take(Mode::Edit.value(new));
        return Ok(!username.is_empty());
    }
    let label = join(&[
        &"Username [",
        &short(username),
        &"] (Enter keeps it, - removes it): ",
    ]);
    match Answer::from(ask_text(&label)?) {
        Answer::Nothing => return Ok(false),
        Answer::Remove => username.clear(),
        Answer::New(new) => *username = take(new),
    }
    Ok(true)
}

fn edit_password(password: &mut Zeroizing<String>) -> Result<bool, CliError> {
    if password.is_empty() {
        let new = ask_secret(
            Mode::Edit,
            "Password (not shown as you type; Enter or - for none): ",
        )?;
        *password = Mode::Edit.value(new);
        return Ok(!password.is_empty());
    }
    let label = "New password (not shown; Enter keeps the present one, - removes it): ";
    match Answer::from(ask_secret(Mode::Edit, label)?) {
        Answer::Nothing => return Ok(false),
        Answer::Remove => {
            *password = Zeroizing::default();
            tell(&[&"The password will be removed when you save."])?;
        }
        Answer::New(new) => *password = new,
    }
    Ok(true)
}

fn edit_urls(urls: &mut Vec<String>) -> Result<bool, CliError> {
    // One from before there was a limit keeps what it has.
    let max = MAX_ITEM_URLS.max(urls.len());
    if urls.is_empty() {
        let first = ask_text(&"Web address (Enter or - for none): ")?;
        *urls = ask_urls(first, Mode::Edit, max)?;
        return Ok(!urls.is_empty());
    }
    tell(&[&"Present web addresses:"])?;
    for url in &*urls {
        tell(&[&"  ", &name(url)])?;
    }
    let label = "New web address (Enter keeps the present ones, - removes them all, an address \
                 replaces them all): ";
    match Answer::from(ask_text(&label)?) {
        Answer::Nothing => return Ok(false),
        Answer::Remove => urls.clear(),
        Answer::New(first) => *urls = ask_urls(first, Mode::Edit, max)?,
    }
    Ok(true)
}

fn edit_totp(totp: &mut Option<Zeroizing<String>>) -> Result<bool, CliError> {
    let label = if totp.is_some() {
        "New TOTP secret or otpauth:// link (not shown; Enter keeps the present one, - removes \
         it): "
    } else {
        "TOTP secret or otpauth:// link (not shown; Enter or - for none): "
    };
    match ask_totp(&label, Mode::Edit)? {
        Answer::Nothing => return Ok(false),
        Answer::Remove if totp.is_none() => return Ok(false),
        Answer::Remove => {
            *totp = None;
            tell(&[&"The TOTP secret will be removed when you save."])?;
        }
        Answer::New(secret) => *totp = Some(secret),
    }
    Ok(true)
}

fn edit_notes(notes: &mut Zeroizing<String>) -> Result<bool, CliError> {
    if notes.is_empty() {
        if confirm(&"Add notes? [y/N] ", false)? {
            *notes = ask_notes()?;
        }
        return Ok(!notes.is_empty());
    }
    match ask_change(&"Notes (Enter keeps them, - removes them, c replaces them all): ")? {
        Change::Keep => Ok(false),
        Change::Remove => {
            *notes = Zeroizing::default();
            tell(&[&"The notes will be removed when you save."])?;
            Ok(true)
        }
        Change::Replace => {
            let new = ask_notes()?;
            if new.trim().is_empty() {
                tell(&[&"Nothing was typed: the present notes are kept."])?;
                return Ok(false);
            }
            *notes = new;
            Ok(true)
        }
    }
}

enum Change {
    Keep,
    Remove,
    Replace,
}

fn ask_change(label: &impl Piece) -> Result<Change, CliError> {
    again(|| {
        let answer = prompt_choice(label)?;
        match answer.as_ref().map(|answer| answer.trim()) {
            Some("") => Ok(Change::Keep),
            Some("-") => Ok(Change::Remove),
            Some("c" | "C") => Ok(Change::Replace),
            _ => Err(CliError::Usage(
                "Please press only Enter, or type - or c; Ctrl-C cancels.".to_owned(),
            )),
        }
    })
}

/// Goes through the existing custom fields.
fn edit_fields(fields: &mut Vec<CustomField>) -> Result<bool, CliError> {
    let mut changed = false;
    let mut kept = Vec::with_capacity(fields.len());
    for mut field in std::mem::take(fields) {
        let name = short_quoted(&field.name);
        let label = join(&[
            &"Field ",
            &name,
            &" (Enter keeps it, - removes it, c changes its value): ",
        ]);
        let answer = match ask_change(&label)? {
            Change::Keep => Answer::Nothing,
            Change::Remove => Answer::Remove,
            Change::Replace if field.hidden => Answer::from(ask_secret(
                Mode::Edit,
                "New value (not shown; Enter keeps the present one, - removes the field): ",
            )?),
            Change::Replace => Answer::from(ask_text(
                &"New value (Enter keeps the present one, - removes the field): ",
            )?),
        };
        match answer {
            Answer::Nothing => {}
            Answer::Remove => {
                tell(&[&"The field ", &name, &" will be removed when you save."])?;
                changed = true;
                continue;
            }
            Answer::New(value) => {
                field.value = value;
                changed = true;
            }
        }
        kept.push(field);
    }
    *fields = kept;
    Ok(changed)
}

/// Asks for further custom fields, up to `max` in all. Returns whether there were
/// any.
fn ask_new_fields(fields: &mut Vec<CustomField>, mode: Mode, max: usize) -> Result<bool, CliError> {
    let mut added = false;
    while confirm(&"Add a custom field? [y/N] ", false)? {
        if fields.len() >= max {
            let max = safe(&max.to_string());
            tell(&[&"The item can have at most ", &max, &" custom fields."])?;
            break;
        }
        let name = ask_name("Field name: ", "the name cannot be empty")?;
        let hidden = confirm(&"Hide its value? [Y/n] ", true)?;
        let value = ask_value(hidden, mode)?;
        fields.push(CustomField {
            name,
            value,
            hidden,
        });
        added = true;
    }
    Ok(added)
}

fn ask_value(hidden: bool, mode: Mode) -> Result<Zeroizing<String>, CliError> {
    let value = match (hidden, mode) {
        (true, Mode::Add) => ask_secret(
            mode,
            "Value (not shown as you type; Enter leaves it empty): ",
        )?,
        (true, Mode::Edit) => ask_secret(
            mode,
            "Value (not shown as you type; Enter or - leaves it empty): ",
        )?,
        (false, Mode::Add) => ask_text(&"Value (Enter leaves it empty): ")?,
        (false, Mode::Edit) => ask_text(&"Value (Enter or - leaves it empty): ")?,
    };
    Ok(mode.value(value))
}

#[cfg(test)]
mod tests {
    use maurus_core::Id;

    use super::*;

    fn item(password: &str, urls: &[&str], fields: &[(&str, &str)]) -> ItemV1 {
        let own = |text: &str| text.to_owned();
        ItemV1 {
            title: own("Mail"),
            kind: ItemKind::Login {
                username: own("alice"),
                password: Zeroizing::new(own(password)),
                urls: urls.iter().map(|url| own(url)).collect(),
                totp: Some(Zeroizing::new(own("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"))),
            },
            notes: Zeroizing::default(),
            fields: fields
                .iter()
                .map(|(name, value)| CustomField {
                    name: own(name),
                    value: Zeroizing::new(own(value)),
                    hidden: true,
                })
                .collect(),
        }
    }

    /// The value of the part, `<kind> <value>`, or the exit code and message.
    fn picked(item: &ItemV1, name: &str) -> Result<String, (i32, String)> {
        let label = label(Id([0xab; 16]), item, None);
        match pick(item, name, &label) {
            Ok(Part::Password(value)) => Ok(format!("password {}", **value)),
            Ok(Part::Username(value)) => Ok(format!("username {value}")),
            Ok(Part::Urls(urls)) => Ok(format!("urls {}", urls.join(" "))),
            Ok(Part::Totp(_)) => Ok("totp".to_owned()),
            Ok(Part::Field(field)) => Ok(format!("field {}", *field.value)),
            Err(error) => Err((error.exit_code(), error.to_string())),
        }
    }

    #[test]
    fn get_picks_the_part_that_is_named() {
        let mail = item(
            "pw",
            &["https://a", "https://b"],
            &[("pin", "1"), ("Username", "2"), ("password", "3")],
        );
        for (name, value) in [
            ("password", "password pw"),
            ("username", "username alice"),
            ("url", "urls https://a https://b"),
            ("totp", "totp"),
            ("TOTP", "totp"),
            ("pin", "field 1"),
            ("PIN", "field 1"),
            // Exactly as it is written.
            ("Username", "field 2"),
        ] {
            assert_eq!(picked(&mail, name).as_deref(), Ok(value), "{name}");
        }
        // Either could be meant.
        assert_eq!(picked(&mail, "USERNAME").unwrap_err().0, 5);

        // Without a value of its own, only the custom field can be meant.
        let no_password = item("", &[], &[("password", "3")]);
        assert_eq!(picked(&no_password, "password").as_deref(), Ok("field 3"));
        let (code, text) = picked(&no_password, "url").unwrap_err();
        assert_eq!(code, 5);
        assert!(
            text.ends_with("has no field of that name. It has: username, totp, “password”"),
            "{text}"
        );
    }

    #[test]
    fn get_refuses_what_is_ambiguous_empty_or_missing() {
        let mail = item(
            "",
            &[],
            &[
                ("pin", "1-SECRET"),
                ("pin", "2-SECRET"),
                ("Pin", "3-SECRET"),
                ("no", ""),
            ],
        );
        assert_eq!(picked(&mail, "Pin").as_deref(), Ok("field 3-SECRET"));
        for (name, why) in [
            ("pin", "more than one field of that name"),
            ("PIN", "more than one field of that name"),
            ("no", "is empty"),
            ("password", "has no password."),
            ("none", "has no field of that name."),
        ] {
            let (code, text) = picked(&mail, name).unwrap_err();
            assert_eq!(code, 5, "{name}");
            assert!(text.contains(why), "{name}: {text}");
            assert!(
                text.starts_with("abababab “Mail”") || name == "no",
                "{text}"
            );
            assert!(!text.contains("SECRET"), "{text}");
        }
        let note = ItemV1 {
            kind: ItemKind::Note,
            fields: vec![],
            ..mail
        };
        let (code, text) = picked(&note, "password").unwrap_err();
        assert_eq!(code, 5);
        assert!(
            text.contains("nothing that `mpass get` could copy"),
            "{text}"
        );
    }

    /// No such secret can be stored any more, but an older vault, or a shared
    /// one, may hold one.
    #[test]
    fn hostile_invalid_totp_secret_is_escaped() {
        const HOSTILE: &str = "x\u{1b}]52;c;ZXZpbA==\u{7}\r\n\u{202e}y\u{200b}\u{8}";
        let text = |reveal| {
            let lines = secret_lines(&"TOTP:      ", HOSTILE, reveal, None);
            let lines: Vec<_> = lines.iter().map(|line| line.text().to_owned()).collect();
            lines
        };
        assert_eq!(text(false), [format!("TOTP:      {MASK}")]);
        let escaped = r"x\u{1b}]52;c;ZXZpbA==\u{7}\u{d}\u{a}\u{202e}y\u{200b}\u{8}";
        assert_eq!(text(true), [INEXACT, &format!("TOTP:      {escaped}")]);
        // Nor does the error of `mpass totp` repeat it.
        let error = totp::current(HOSTILE).err().unwrap();
        assert_eq!(error.to_string(), "invalid TOTP secret");
    }

    #[test]
    fn get_totp_copies_code_not_secret() {
        let mail = item("pw", &[], &[]);
        let label = label(Id([0xab; 16]), &mail, None);
        let Ok(Part::Totp(secret)) = pick(&mail, "totp", &label) else {
            panic!("no TOTP secret");
        };
        // What `copy_code` copies.
        let (code, _) = totp::current(secret).unwrap();
        assert_eq!(code.len(), 6);
        assert!(!secret.contains(&**code));
    }

    /// Names are unique only within an account: a shared vault may have any.
    #[test]
    fn default_vault_is_the_only_one_or_the_only_personal() {
        let vault = |id: u8, name: &str| (Id([id; 16]), name.to_owned());
        let shown = |result: Result<_, CliError>| match result {
            Err(CliError::WhichVault(why, labels)) => (why, labels.len()),
            other => panic!("{other:?}"),
        };
        let vaults = vec![vault(1, "Work"), vault(2, "personal")];
        assert_eq!(default_vault(vaults), Ok(vault(2, "personal")));

        let vaults = vec![vault(1, "Personal"), vault(2, "PERSONAL"), vault(3, "Work")];
        let (why, listed) = shown(default_vault(vaults));
        assert!(why.starts_with("more than one vault"), "{why}");
        assert_eq!(listed, 2);

        let (why, listed) = shown(default_vault(vec![vault(1, "Work"), vault(2, "Home")]));
        assert!(why.contains("none is called"), "{why}");
        assert_eq!(listed, 2);

        // The only one is used, whatever its name.
        assert_eq!(default_vault(vec![vault(1, "Work")]), Ok(vault(1, "Work")));
        assert!(matches!(default_vault(vec![]), Err(CliError::Usage(_))));
    }
}
