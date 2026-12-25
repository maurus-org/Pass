//! `import`: the vaults of an encrypted export, added to those there are.
//!
//! Whoever made the file is not trusted. The core bounds and checks what is in
//! it; here, everything from it is shortened and escaped, and nothing is added
//! before the user has seen what would be.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use maurus_core::export::MAX_EXPORT_FILE;
use maurus_core::{
    Clashes, CoreError, ExportKind, ImportPlan, PlannedVault, Session, Zeroizing, decrypt_export,
    inspect_export,
};
use rustix::fs::OFlags;

use super::export::{io_error, shown};
use super::item::can_copy_controls;
use super::{To, again, confirm, name_entry, retrying, tell, tell_or_warn, unlock};
use crate::error::CliError;
use crate::prompt::{prompt_secret, tty_width, uninterrupted};
use crate::render::{
    Piece, Row, Safe, Width, error_width, join, name_in_row, safe, short_id, warn,
};

/// Vaults that are listed one by one.
const LISTED: usize = 20;
/// Items above which commands get slow.
const MANY: usize = 5000;
const NOT_YET: &str = "Nothing is imported yet.";

pub fn run(path: &Path) -> Result<(), CliError> {
    // Whatever is wrong with the file itself, before any password.
    let file = read(path)?;
    let mut session = unlock(To::Change)?;
    let plan = open(&mut session, &file).map_err(nothing_imported)?;
    drop(file);
    if plan.vaults().is_empty() {
        tell_or_warn(&[&"The export holds no vaults: there is nothing to import."]);
        return Ok(());
    }
    ask(&plan).map_err(nothing_imported)?;
    import(&mut session, &plan)?;
    let done = |width| {
        join(&[
            &"Imported ",
            &totals(plan.vaults()),
            &":\n",
            &list(plan.vaults(), after, width),
            &"\n",
            &shown(path),
            &" still holds all of it: keep it safe, or delete it. Importing it again makes a \
              second copy.",
        ])
    };
    // As `tell_or_warn`, but how the rows look depends on where they go.
    if tell(&[&done(tty_width())]).is_err() {
        warn(&[&done(error_width())]);
    }
    Ok(())
}

/// The whole file, if it can be an encrypted export.
fn read(path: &Path) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let io_error = |error| io_error(path, &error);
    let refused = |why: &str| {
        // Line breaks in the text of this error are kept.
        CliError::Usage(format!("{} {why}", shown(path).text()))
    };
    let mut file: File = OpenOptions::new()
        .read(true)
        // Does not wait for someone to write to a pipe, nor take over a terminal.
        .custom_flags((OFlags::NONBLOCK | OFlags::NOCTTY).bits().cast_signed())
        .open(path)
        .map_err(io_error)?;
    if !file.metadata().map_err(io_error)?.is_file() {
        return Err(refused("is not a regular file."));
    }
    // It may hold secrets if it is no encrypted export. Never grows, so that no
    // copy is left behind, whatever the size of the file is by now.
    let mut bytes = Zeroizing::new(vec![0; MAX_EXPORT_FILE + 1]);
    let mut len = 0;
    while len < bytes.len() {
        match file.read(&mut bytes[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(io_error(error)),
        }
    }
    bytes.truncate(len);
    match inspect_export(&bytes) {
        ExportKind::Encrypted if len > MAX_EXPORT_FILE => Err(refused(
            "is larger than any export that mpass makes (64 MiB), so it was not made by mpass.",
        )),
        ExportKind::Encrypted => Ok(bytes),
        ExportKind::Plaintext => Err(refused(
            "is a plaintext export. mpass can only import encrypted ones, made with `mpass \
             export --encrypted FILE`.",
        )),
        ExportKind::NotAnExport => Err(refused("is not an export made by mpass.")),
        ExportKind::NewerVersion => Err(refused(
            "was made by a newer version of mpass. Update mpass to import it.",
        )),
        ExportKind::BadParameters => Err(refused(
            "is not genuine: it looks like an export, but no mpass writes one like this. Do not \
             use it.",
        )),
    }
}

/// Asks for the passphrase and finds out what the import would do.
fn open(session: &mut Session, file: &[u8]) -> Result<ImportPlan, CliError> {
    let passphrase = again(|| prompt_secret(&"Passphrase of the export: "))?;
    retrying(NOT_YET, || {
        // This takes a moment. Ctrl-C then would end mpass without a word.
        uninterrupted(|| {
            let export = decrypt_export(file, &passphrase).map_err(|error| match error {
                // Not that the vault is damaged, as elsewhere.
                CoreError::Crypto => CliError::Usage(
                    "Could not open the export: wrong passphrase, or the file is damaged."
                        .to_owned(),
                ),
                // Only a limit of one item. Earlier versions exported such ones.
                error @ CoreError::BadEntry { .. } => {
                    let error = name_entry(error);
                    let text = format!(
                        "{error}. If you made this file, export again with the present version \
                         of mpass: it names the item to change."
                    );
                    CliError::Told(text, Box::new(error))
                }
                error => error.into(),
            })?;
            session.plan_import(export).map_err(name_entry)
        })
    })
}

/// Shows what would happen, and asks for it.
fn ask(plan: &ImportPlan) -> Result<(), CliError> {
    let width = tty_width();
    tell(&[
        &"The import would add:\n",
        &list(plan.vaults(), before, width),
        &"\nIn all: ",
        &totals(plan.vaults()),
        &". Nothing that you have is changed.",
    ])?;
    tell(&[
        &"Whoever made this file chose everything in it. Import only files you made or trust.",
    ])?;
    if let Some(warning) = clash_warning(plan.clashes(), plan.vaults().len(), width) {
        tell(&[&warning])?;
    }
    let items = || plan.vaults().iter().flat_map(|vault| &vault.items);
    let with_controls = items().filter(|item| can_copy_controls(item)).count();
    if let Some(warning) = controls_warning(with_controls) {
        tell(&[&warning])?;
    }
    if let Some(warning) = many_warning(plan.items_after()) {
        tell(&[&warning])?;
    }
    if let Some(limit) = plan.export_limit() {
        tell(&[&too_large_to_export(limit)])?;
    }
    tell(&[
        &"An import cannot be undone in one step. To be safe, answer n and make a backup of the \
          data directory first: `mpass export --help` tells how.",
    ])?;
    if confirm(&"Import? [y/N] ", false)? {
        Ok(())
    } else {
        Err(CliError::Cancelled)
    }
}

/// For `count` items with something that `mpass get` would ask about.
fn controls_warning(count: usize) -> Option<Safe> {
    let what = match count {
        0 => return None,
        1 => " to import has",
        _ => " to import have",
    };
    Some(join(&[
        &"Careful: ",
        &items(count),
        &what,
        &" a password or another value with control characters. Pasted into a terminal, it could \
          run commands.",
    ]))
}

/// If the user would have `count` items, their own included.
fn many_warning(count: usize) -> Option<Safe> {
    let text = join(&[
        &"You would then have ",
        &items(count),
        &". That is a lot: `mpass list` and most other commands will be slow with them, and items \
          can only be removed one by one.",
    ]);
    (count > MANY).then_some(text)
}

fn too_large_to_export(limit: &'static str) -> Safe {
    join(&[
        &"After this import, `mpass export --encrypted` would refuse to export your vaults: ",
        &limit,
        &". A backup of the data directory would still work.",
    ])
}

fn import(session: &mut Session, plan: &ImportPlan) -> Result<(), CliError> {
    let done = retrying(NOT_YET, || {
        // Ctrl-C now would leave the user without an answer.
        let done = uninterrupted(|| {
            tell(&[&"Importing..."])?;
            Ok(session.import(plan))
        })?;
        match done {
            Err(error @ (CoreError::Busy | CoreError::DiskFull)) => Err(error.into()),
            done => Ok(done),
        }
    });
    // An error here came before the import, or it never got its turn.
    done.map_err(nothing_imported)?.map_err(failed)
}

/// An error of [`Session::import`].
fn failed(error: CoreError) -> CliError {
    match &error {
        // The only one after which something may have been imported.
        CoreError::OutcomeUnknown(cause) => {
            let text = format!(
                "The disk failed during the import. It may or may not have been saved: check \
                 `mpass list` before trying again. ({cause})"
            );
            CliError::Told(text, Box::new(error.into()))
        }
        CoreError::Changed => nothing_imported(CliError::Conflict(
            "the vault was changed by another mpass meanwhile. Run the import again.".to_owned(),
        )),
        _ => nothing_imported(name_entry(error)),
    }
}

/// Any error after unlocking and before something could have been imported.
fn nothing_imported(error: CliError) -> CliError {
    let text = format!("Nothing was imported. Reason: {error}");
    CliError::Told(text, Box::new(error))
}

/// A line for each of the first vaults, and one for the others.
fn list(vaults: &[PlannedVault], line: fn(&PlannedVault) -> Row, width: Option<Width>) -> Safe {
    let (listed, others) = vaults.split_at(vaults.len().min(LISTED));
    let mut lines: Vec<Safe> = listed
        .iter()
        .enumerate()
        // Two names can look the same once they are cut. There are no ids yet.
        .map(|(n, vault)| line(vault).numbered(n + 1).shown(width))
        .collect();
    if !others.is_empty() {
        lines.push(join(&[&"  and ", &totals(others), &" more"]));
    }
    join_lines(&lines)
}

fn join_lines(lines: &[Safe]) -> Safe {
    let mut parts: Vec<&dyn Piece> = Vec::new();
    for line in lines {
        if !parts.is_empty() {
            parts.push(&"\n");
        }
        parts.push(line);
    }
    join(&parts)
}

/// What would become of a vault. First where its items go, which matters most.
fn before(vault: &PlannedVault) -> Row {
    let items = items(vault.items.len());
    let new_name = name_in_row(&vault.new_name, None).cut;
    let keep = match vault.fills_existing {
        // With its id: the user has it already.
        Some(id) => join(&[
            &items,
            &" to your empty vault ",
            &short_id(&id),
            &" ",
            &new_name,
        ]),
        None => join(&[&items, &" to new vault ", &new_name]),
    };
    // Not the same name twice: if the second one were cut, it would look like
    // another one.
    if vault.exported_name == vault.new_name {
        return Row::new(keep, join(&[]));
    }
    let from = name_in_row(&vault.exported_name, None).cut;
    Row::new(keep, join(&[&", from ", &from]))
}

/// What has become of a vault.
fn after(vault: &PlannedVault) -> Row {
    let new_name = name_in_row(&vault.new_name, None).cut;
    let keep = join(&[&items(vault.items.len()), &" in vault ", &new_name]);
    Row::new(keep, join(&[]))
}

fn totals(vaults: &[PlannedVault]) -> Safe {
    let count = vaults.iter().map(|vault| vault.items.len()).sum();
    let what = if vaults.len() == 1 {
        " vault with "
    } else {
        " vaults with "
    };
    join(&[&number(vaults.len()), &what, &items(count)])
}

fn items(count: usize) -> Safe {
    let what = if count == 1 { " item" } else { " items" };
    join(&[&number(count), &what])
}

fn number(n: usize) -> Safe {
    safe(&n.to_string())
}

/// Which imported items could be found in place of the user's own, of all that
/// would come in `vaults` vaults, for a terminal of `width` columns.
fn clash_warning(clashes: &Clashes, vaults: usize, width: Option<Width>) -> Option<Safe> {
    const LIMITED: &str = "There were too many titles to compare them all, so other imported \
                           items may have a title that is a part of one of yours. ";
    const EXAMPLE: &str = "For example, `mpass get bank` would find an imported “bank” before \
                           your own “Bank of Mars”. `mpass list` shows the vault of each item. ";
    let Clashes {
        count,
        titles,
        examples,
        complete,
    } = clashes;
    if *count == 0 && *complete {
        return None;
    }
    let mut lines = Vec::new();
    if *count > 0 {
        let what = if *count == 1 {
            " to import has a title that is the same as one of yours, or a part of it:"
        } else {
            " to import have a title that is the same as one of yours, or a part of it:"
        };
        lines.push(join(&[&"Careful: ", &items(*count), &what]));
        // Each in a line of its own, which it cannot leave.
        for title in examples {
            let title = join(&[&"  ", &name_in_row(title, None).cut]);
            lines.push(Row::new(title, join(&[])).shown(width));
        }
        let others = titles - examples.len();
        if others > 0 {
            let what = if others == 1 {
                " other title"
            } else {
                " other titles"
            };
            lines.push(join(&[&"  and ", &number(others), &what]));
        }
    }
    let limited = if *complete { "" } else { LIMITED };
    // There are only clashes if there are items, and then no vault is filled.
    let into = if vaults > LISTED {
        "This import puts its items only into new vaults. Their names all end in “(imported)” or \
         “(imported N)”, and only the first are listed above."
    } else {
        "This import puts its items only into the new vaults named above."
    };
    lines.push(join(&[
        &limited,
        &EXAMPLE,
        &into,
        &" Use the id prefix of the item you mean.",
    ]));
    Some(join_lines(&lines))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failures_say_whether_something_was_imported() {
        for (error, text, code) in [
            (
                CoreError::OutcomeUnknown("x".into()),
                "The disk failed during the import. It may or may not have been saved: check \
                 `mpass list` before trying again. (x)",
                1,
            ),
            (
                CoreError::ReadOnly,
                "Nothing was imported. Reason: the data directory can't be written: it, or its \
                 disk, is read-only",
                1,
            ),
            (
                CoreError::Changed,
                "Nothing was imported. Reason: the vault was changed by another mpass meanwhile. \
                 Run the import again.",
                6,
            ),
            (
                CoreError::OverLimit("an export can have at most 1,000 vaults"),
                "Nothing was imported. Reason: over a limit: an export can have at most 1,000 \
                 vaults",
                1,
            ),
            (
                CoreError::BadEntry {
                    vault: 0,
                    item: Some(2),
                    title: "\u{1b}[2J".to_owned() + &"x".repeat(100),
                    reason: "the title holds a line break",
                },
                "Nothing was imported. Reason: item 3 of vault 1, \
                 “\\u{1b}[2Jxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx…” [shortened]: the title holds a line \
                 break",
                1,
            ),
        ] {
            let error = failed(error);
            assert_eq!(error.to_string(), text);
            assert_eq!(error.exit_code(), code);
        }
        let damaged = failed(CoreError::Integrity("reason"));
        assert_eq!(damaged.exit_code(), 4);
        let text = damaged.to_string();
        assert!(text.starts_with("Nothing was imported. Reason: Vault integrity"));
    }

    #[test]
    fn many_items_are_warned_about() {
        assert!(many_warning(5000).is_none());
        let text = many_warning(5001).unwrap();
        assert!(
            text.text()
                .starts_with("You would then have 5001 items. That is a lot: ")
        );
        assert!(text.text().ends_with("only be removed one by one."));
        assert!(controls_warning(0).is_none());
        let text = controls_warning(1).unwrap();
        assert!(text.text().starts_with("Careful: 1 item to import has a"));
    }

    #[test]
    fn a_vault_that_keeps_its_name_is_named_once() {
        let line = |exported: &str, new: &str| {
            let vault = PlannedVault {
                exported_name: exported.to_owned(),
                new_name: new.to_owned(),
                fills_existing: None,
                items: vec![],
            };
            before(&vault).shown(None).text().to_owned()
        };
        assert_eq!(line("Work", "Work"), "0 items to new vault “Work”");
        for (exported, new) in [("Work", "Work (imported)"), ("work", "Work")] {
            let expected = format!("0 items to new vault “{new}”, from “{exported}”");
            assert_eq!(line(exported, new), expected);
        }
    }

    #[test]
    fn clash_warning_says_how_many_and_which() {
        let text = |count, titles, examples: &[&str], complete, vaults| {
            let examples = examples.iter().map(|&title| title.to_owned()).collect();
            let clashes = Clashes {
                count,
                titles,
                examples,
                complete,
            };
            clash_warning(&clashes, vaults, None).map(|text| text.text().to_owned())
        };
        assert_eq!(text(0, 0, &[], true, 1), None);
        let one = text(1, 1, &["bank"], true, 1).unwrap();
        assert!(
            one.starts_with(
                "Careful: 1 item to import has a title that is the same as one of yours, or a \
                 part of it:\n  “bank”\nFor example, "
            ),
            "{one}"
        );
        assert!(
            one.contains("only into the new vaults named above."),
            "{one}"
        );
        // Copies of the same five titles: nothing else to name.
        let five = ["\u{202e}a", "b", "c", "d", "e"];
        let copies = text(10, 5, &five, true, 20).unwrap();
        assert!(
            copies.contains("10 items to import have a title"),
            "{copies}"
        );
        assert!(
            copies.contains("it:\n  “\\u{202e}a”\n  “b”\n  “c”\n  “d”\n  “e”\nFor"),
            "{copies}"
        );
        assert!(copies.contains("only into the new vaults named above."));
        for (titles, more) in [(6, "  and 1 other title\n"), (7, "  and 2 other titles\n")] {
            let many = text(10, titles, &five, true, 21).unwrap();
            assert!(many.contains(&format!("“e”\n{more}For")), "{many}");
            assert!(
                many.contains("only into new vaults. Their names all end"),
                "{many}"
            );
            assert!(!many.contains("named above") && !many.contains("too many"));
        }
        // Whether any is missing that is a part of one is not known then.
        for (count, examples) in [(0, &[][..]), (1, &["a"])] {
            let text = text(count, count, examples, false, 1).unwrap();
            assert!(
                text.contains("too many titles to compare them all"),
                "{text}"
            );
            assert!(text.contains("`mpass get bank`"), "{text}");
            assert!(!text.contains("None is"), "{text}");
        }
        let long = "\u{65e5}".repeat(100);
        let narrow = text(1, 1, &[&long], true, 1).unwrap();
        assert!(narrow.contains(&format!("\n  “{}…”\n", &long[..60])));
    }
}
