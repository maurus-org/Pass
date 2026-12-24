//! `passwd`: change the master password. However it ends, the user is told
//! which password is valid.

use maurus_core::{CoreError, PasswordChanged};

use super::{To, again, tell, tell_or_warn, unlock_with_password};
use crate::error::CliError;
use crate::prompt::{prompt_new_password, uninterrupted};
use crate::render::Piece;

pub fn run() -> Result<(), CliError> {
    let (mut session, old) = unlock_with_password(To::Change)?;
    let new = again(|| prompt_new_password(&"New master password (at least 12 characters): "))
        .map_err(unchanged)?;
    // Ctrl-C now would leave the user without an answer.
    let changed = uninterrupted(|| {
        // For the case that the program is killed, or the power fails.
        tell(&[
            &"Changing the master password. Keep the old one until this says that the new one is \
              in effect.",
        ])?;
        let changed = session.change_password(&old, &new);
        if let Ok(changed) = &changed {
            tell_or_warn(&in_effect(changed));
        }
        Ok(changed)
    });
    match changed {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(error)) => Err(failed(error)),
        // The change was not begun.
        Err(error) => Err(unchanged(error)),
    }
}

fn in_effect(changed: &PasswordChanged) -> Vec<&'static dyn Piece> {
    let mut parts: Vec<&dyn Piece> = vec![&"Your new master password is now in effect."];
    if !changed.wal_truncated {
        parts.push(
            &"\nAnother program was using the vault, or the disk is full. So your keys may remain \
              on this disk, locked with the old password, until the next change to the vault.",
        );
    }
    // The account keys stay the same: they are only sealed again.
    parts.push(
        &"\nMake a new backup under a new name, check that it opens, then delete the ones you \
          made before. Whoever has one of those and your old password can open not only that \
          backup, but any later copy of your vault too. `mpass export --help` tells how to make \
          a backup; see also `mpass passwd --help`.",
    );
    parts
}

/// An error of `Session::change_password`.
fn failed(error: CoreError) -> CliError {
    let text = match &error {
        CoreError::OutcomeUnknown(cause) => format!(
            "The disk failed during the change. Keep BOTH passwords and check which one unlocks. \
             ({cause})"
        ),
        CoreError::Busy => {
            "Nothing changed. Your old password is still valid. Try again.".to_owned()
        }
        CoreError::Changed => "This command changed nothing. The account was changed meanwhile, \
                               most likely by another `mpass passwd`. Check which password \
                               unlocks."
            .to_owned(),
        // Not that the vault is damaged, as elsewhere: perhaps the account or
        // the Secret Key file is just no longer the one that was unlocked.
        CoreError::Integrity(_) | CoreError::Crypto => format!(
            "This command changed nothing. Reason: {error}. The account may have been changed \
             elsewhere since you typed your password. Check which password unlocks."
        ),
        _ => return unchanged(error.into()),
    };
    CliError::Told(text, Box::new(error.into()))
}

/// Any error that came before the change, or does not depend on the account.
fn unchanged(error: CliError) -> CliError {
    let text =
        format!("This command changed nothing. Your old password is still valid. Reason: {error}");
    CliError::Told(text, Box::new(error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render::join;

    #[test]
    fn success_tells_what_the_old_password_still_opens() {
        let text = |wal_truncated| {
            let changed = PasswordChanged { wal_truncated };
            join(&in_effect(&changed)).text().to_owned()
        };
        for text in [text(true), text(false)] {
            assert!(text.starts_with("Your new master password is now in effect.\n"));
            assert!(text.contains(
                "\nMake a new backup under a new name, check that it opens, then delete the ones \
                 you made before."
            ));
            assert!(text.contains("any later copy of your vault too"));
        }
        assert!(!text(true).contains("remain on this disk"));
        assert!(text(false).contains("remain on this disk"));
    }

    #[test]
    fn every_failure_says_which_password_is_valid() {
        for (error, start, code) in [
            (
                CoreError::OutcomeUnknown("vault.db: other error".into()),
                "The disk failed during the change. Keep BOTH passwords and check which one \
                 unlocks. (vault.db: other error)",
                1,
            ),
            (
                CoreError::Busy,
                "Nothing changed. Your old password is still valid. Try again.",
                6,
            ),
            (
                CoreError::Changed,
                "This command changed nothing. The account was changed meanwhile, most likely by \
                 another `mpass passwd`. Check which password unlocks.",
                6,
            ),
            (
                CoreError::DiskFull,
                "This command changed nothing. Your old password is still valid. Reason: the \
                 disk is full",
                1,
            ),
            (
                CoreError::Io("x".into()),
                "This command changed nothing. Your old password is still valid. Reason: \
                 input/output error: x",
                1,
            ),
            (
                CoreError::OutOfMemory,
                "This command changed nothing. Your old password is still valid. Reason: not \
                 enough memory",
                1,
            ),
            (
                CoreError::Integrity("x"),
                "This command changed nothing. Reason: integrity check failed: x. The account \
                 may have been changed elsewhere",
                4,
            ),
            (
                CoreError::Crypto,
                "This command changed nothing. Reason: decryption or verification failed. The \
                 account may have been changed elsewhere",
                4,
            ),
        ] {
            let error = failed(error);
            assert!(error.to_string().starts_with(start), "{error}");
            assert_eq!(error.exit_code(), code, "{error}");
        }
    }
}
