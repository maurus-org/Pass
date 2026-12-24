//! `totp`: the current one-time code of an item.

use std::time::{SystemTime, UNIX_EPOCH};

use maurus_core::{ItemKind, Zeroizing, totp_now};

use super::item::{NO_ITEM_NAME, find};
use super::{To, copy, not_empty, unlock};
use crate::error::CliError;
use crate::render::{Label, Piece, Safe, join, print, safe, warn};

/// Prints the code alone to standard output, and to standard error whose it is
/// and how long it lasts. Or copies it.
pub fn run(query: &str, copy: bool) -> Result<(), CliError> {
    not_empty(query, NO_ITEM_NAME)?;
    let mut session = unlock(To::Read)?;
    let found = find(&mut session, query)?;
    let ItemKind::Login {
        totp: Some(secret), ..
    } = &found.stored.item.kind
    else {
        return Err(CliError::Usage(format!(
            "{} has no TOTP secret: `mpass edit` can add one to a login",
            found.label.line().text()
        )));
    };
    if copy {
        // Its keys are not needed any more.
        drop(session);
        return copy_code(secret, &found.label);
    }
    let (code, lasts) = current(secret)?;
    warn(&[&found.label.line(), &", ", &lasts, &":"]);
    print(&[&safe(&code)])
}

/// Copies the current code, never the secret itself.
pub fn copy_code(secret: &str, label: &Label) -> Result<(), CliError> {
    let (code, lasts) = current(secret)?;
    let what = join(&[&"the current code of ", &label.line(), &", ", &lasts]);
    copy(&code, &what, "`mpass totp ITEM`")
}

/// The current code, and for how long it is valid, in words.
pub fn current(secret: &str) -> Result<(Zeroizing<String>, Safe), CliError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CliError::Io("the system clock is not set".to_owned()))?;
    let (code, left) = totp_now(secret, now.as_secs())?;
    let lasts = join(&[&"valid for another ", &safe(&left.to_string()), &" s"]);
    Ok((code, lasts))
}
