//! `init` and `emergency-kit`.

use maurus_core::{DataDir, KdfParams, SecretKey, Session};

use super::{Present, To, again, export::shown, failed_write, look_for_vault, tell, unlock};
use crate::error::CliError;
use crate::prompt::{print_to_tty, prompt_line, prompt_new_password};
use crate::render::{Piece, join, safe, say, warn};

const KEEP_IT_SAFE: &str = "\
Write this down and keep it safe. You need it plus your master password to \
unlock on a new device. Losing both this key and every device means losing \
your account.";

/// Creates the account and shows its Secret Key.
pub fn init(warnings: &[&'static str]) -> Result<(), CliError> {
    let mut dir = DataDir::resolve()?;
    // Checked again by `Session::init`; here it saves typing a password.
    if look_for_vault(&mut dir)? != Present::Nothing {
        return Err(CliError::Usage(format!(
            "there is already a vault in {}; nothing was changed. `mpass emergency-kit` shows its \
             Secret Key",
            // Line breaks in the text of this error are kept.
            shown(&dir.root).text()
        )));
    }
    let nothing_made = |error| failed_write(error, "no vault was created");
    dir.check_writable().map_err(nothing_made)?;
    for warning in warnings {
        warn(&[&"warning: ", warning]);
    }
    tell(&[&"Your vault will be created in ", &shown(&dir.root)])?;
    let (session, key) = {
        let password =
            again(|| prompt_new_password(&"New master password (at least 12 characters): "))?;
        Session::init(&dir, &password, KdfParams::DEFAULT).map_err(nothing_made)?
    };
    // Everything is on disk. Whatever happens from here on, the vault stays.
    drop(session);
    if show_key(&key).and_then(|()| confirm_key(&key)) == Ok(true) {
        say(&[&"Your vault is ready. Add a first login with `mpass add login`."]);
    } else {
        warn(&[
            &"Your vault is ready, but the Secret Key is unconfirmed. Run `mpass emergency-kit` \
              to see it again, and write it down.",
        ]);
    }
    Ok(())
}

/// Shows the Secret Key again.
pub fn emergency_kit() -> Result<(), CliError> {
    let session = unlock(To::Read)?;
    show_key(&session.secret_key()?)
}

/// On the terminal only, wherever standard output goes.
fn show_key(key: &SecretKey) -> Result<(), CliError> {
    print_to_tty(&join(&[
        &"\nYour Secret Key:\n\n    ",
        &safe(&key.to_display()),
        &"\n\n",
        &KEEP_IT_SAFE,
        &"\n\n",
    ]))
}

/// Lets the user show that the key is written down. Three attempts.
fn confirm_key(key: &SecretKey) -> Result<bool, CliError> {
    for _ in 0..3 {
        let typed = prompt_line(
            &"To confirm it, type its last group of five characters (the one before the final \
              two): ",
        )?;
        if is_group(&typed, &key.last_group()) {
            return Ok(true);
        }
        tell(&[&"That does not match."])?;
    }
    Ok(false)
}

/// Whether `typed` is `group`, in any case. The key has no I, L or O, so these
/// stand for the digits they look like, as when a key is entered.
fn is_group(typed: &str, group: &str) -> bool {
    let digit = |c: char| match c.to_ascii_uppercase() {
        'I' | 'L' => '1',
        'O' => '0',
        other => other,
    };
    typed.trim().chars().map(digit).eq(group.chars())
}

#[cfg(test)]
mod tests {
    use super::is_group;

    #[test]
    fn group_is_matched_as_a_key_is() {
        for typed in ["A01B1", " a01b1 ", "aoiBl"] {
            assert!(is_group(typed, "A01B1"), "{typed}");
        }
        for typed in ["", "A01B", "A01B12", "A02B1"] {
            assert!(!is_group(typed, "A01B1"), "{typed}");
        }
    }
}
