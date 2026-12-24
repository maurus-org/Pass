//! `vault list|create|rename|delete`, and finding a vault by name.

use maurus_core::{CoreError, Session, VaultId, check_vault_name};

use super::{To, confirm, failed_write, not_empty, unlock};
use crate::cli::VaultCommand;
use crate::error::CliError;
use crate::render::{
    Label, Piece, Row, SHORT, join, output_width, print, print_row, say, short_id, short_quoted,
};

/// The shortest id prefix accepted, in hexadecimal digits.
const MIN_ID_PREFIX: usize = 4;
/// Columns of a line of `vault list` that are not for the name: 8 digits, two
/// spaces, and the “…” of a name that was cut, which can take two.
const BESIDE_NAME: usize = 12;

pub fn run(command: VaultCommand) -> Result<(), CliError> {
    // Before the password.
    match &command {
        VaultCommand::Create { name } => check_vault_name(name)?,
        VaultCommand::Rename { vault, name } => {
            check_query(vault)?;
            check_vault_name(name)?;
        }
        VaultCommand::Delete { vault } => check_query(vault)?,
        VaultCommand::List => {}
    }
    let mut session = unlock(match command {
        VaultCommand::List => To::Read,
        _ => To::Change,
    })?;
    match command {
        VaultCommand::List => {
            let vaults = session.list_vaults()?;
            if vaults.is_empty() {
                print(&[&"No vaults. Create one with `mpass vault create NAME`."])?;
            }
            // Shorter on a narrow terminal, so that the end of the name is not cut
            // off: it can say that the vault was imported.
            let room = output_width().map_or(SHORT, |width| {
                width.columns().saturating_sub(BESIDE_NAME).clamp(16, SHORT)
            });
            for (id, name) in &vaults {
                print_row(&Row::vault(id, name, room))?;
            }
        }
        VaultCommand::Create { name } => {
            let id = session
                .create_vault(&name)
                .map_err(|error| failed_write(error, "no vault was created"))?;
            say(&[&"Created vault ", &Label::vault(id, &name).line()]);
        }
        VaultCommand::Rename { vault, name } => {
            let (id, old) = resolve(&mut session, &vault)?;
            session
                .rename_vault(id, &name)
                .map_err(|error| failed_write(error, "nothing was renamed"))?;
            let (old, new) = (Label::vault(id, &old), Label::vault(id, &name));
            say(&[&"Renamed vault ", &old.line(), &" to ", &new.short_name()]);
        }
        VaultCommand::Delete { vault } => {
            let (id, _) = resolve(&mut session, &vault)?;
            let gone =
                || CliError::NoMatch("the vault was already deleted by another mpass".into());
            let stored = match session.get_vault(id) {
                Err(CoreError::NotFound) => return Err(gone()),
                stored => stored?,
            };
            if !session.list_items(Some(id), None)?.is_empty() {
                return Err(CliError::Usage(
                    "the vault is not empty: `mpass list --vault VAULT` shows the items that \
                     have to be deleted first"
                        .to_owned(),
                ));
            }
            let label = Label::vault(id, &stored.name).line();
            let question = join(&[&"Delete the empty vault ", &label, &"? [y/N] "]);
            if !confirm(&question, false)? {
                return Err(CliError::Cancelled);
            }
            session
                .delete_vault(id, stored.revision)
                .map_err(|error| match error {
                    CoreError::NotFound => gone(),
                    CoreError::Changed => CliError::Conflict(format!(
                        "vault {} was renamed by another mpass meanwhile; nothing was deleted. \
                         `mpass vault list` shows its new name.",
                        label.text()
                    )),
                    // The only input was found acceptable above.
                    CoreError::InvalidInput(_) => CliError::Conflict(format!(
                        "another mpass has just added an item to vault {}; nothing was deleted. \
                         `mpass list --vault {}` shows it.",
                        label.text(),
                        short_id(&id).text()
                    )),
                    error => failed_write(error, "nothing was deleted"),
                })?;
            say(&[&"Deleted vault ", &label]);
        }
    }
    Ok(())
}

/// Refuses an empty VAULT argument.
pub fn check_query(query: &str) -> Result<(), CliError> {
    not_empty(query, "the vault is empty: give its name or an id prefix")
}

/// The vault that `query` names: exactly, in any case, or by a prefix of its
/// id. A name does not win over an id, nor the other way round.
///
/// # Errors
/// [`CliError::NoMatch`]; [`CliError::Ambiguous`].
pub fn resolve(session: &mut Session, query: &str) -> Result<(VaultId, String), CliError> {
    let name = query.to_lowercase();
    let prefix = query.to_ascii_lowercase();
    let mut found = session.list_vaults()?;
    found.retain(|(id, vault)| {
        vault.to_lowercase() == name
            || (prefix.len() >= MIN_ID_PREFIX && id.to_string().starts_with(&prefix))
    });
    if found.len() > 1 {
        return Err(CliError::Ambiguous(labels(&found)));
    }
    found.pop().ok_or_else(|| {
        CliError::NoMatch(format!(
            "no vault has the name or id prefix {}: `mpass vault list` shows them all",
            short_quoted(query).text()
        ))
    })
}

pub fn labels(vaults: &[(VaultId, String)]) -> Vec<Label> {
    let label = |(id, name): &(VaultId, String)| Label::vault(*id, name);
    vaults.iter().map(label).collect()
}
