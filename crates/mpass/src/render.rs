//! What the program shows.
//!
//! Text from a vault can be hostile: a shared vault may hold a title that
//! rewrites the screen or sets the clipboard. So everything shown, prompts
//! included, is made of [`Piece`]s, and only two things are one: a literal of
//! this program, and [`Safe`], which only the functions here can make. There
//! is no way from a `String` or a borrowed `&str` to the terminal but [`safe`].
//!
//! The rest of the program must not write to the standard streams itself;
//! `clippy.toml` and the lints in `main.rs` refuse it.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::os::fd::AsFd;

use maurus_core::{Id, Zeroizing};
use rustix::io::{Errno, retry_on_intr};
use rustix::termios::{isatty, tcgetwinsize};
use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;
use unicode_width::UnicodeWidthChar;

use crate::error::CliError;

/// Shown in place of a secret, whatever its length.
pub const MASK: &str = "\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}";
/// Digits of an id that are shown.
pub const ID_DIGITS: usize = 8;

/// Around names in this program's own text. Unlike ' they are rare in names, where
/// they are escaped.
const QUOTES: [&str; 2] = ["“", "”"];
/// Columns of a name that [`Label::line`] shows, once escaped.
pub const SHORT: usize = 40;
/// Columns that a title, a user name or a web address takes in a [`Row`] on a
/// terminal, once escaped.
const COLUMN: usize = 80;
/// Follows a name that was cut.
const SHORTENED: &str = " [shortened]";
/// Marks where something was cut.
const CUT_OFF: &str = "\u{2026}";
/// Tells a terminal to stay in the last column at the end of a line (DECAWM).
const WRAP_OFF: &str = "\x1b[?7l";
/// To go on in the next line again, as terminals do at first.
const WRAP_ON: &str = "\x1b[?7h";
/// Assumed of a terminal that does not say how wide it is.
const DEFAULT_WIDTH: usize = 80;

/// How wide a terminal is, in columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Width {
    Known(usize),
    /// It does not say, as on some serial lines.
    Unknown,
}

impl Width {
    /// To cut lines to: a guess if it is not known.
    pub fn columns(self) -> usize {
        match self {
            Self::Known(columns) => columns,
            Self::Unknown => DEFAULT_WIDTH,
        }
    }
}

/// A part of the output that is safe to show.
pub trait Piece: private::Sealed {
    fn text(&self) -> &str;
}

mod private {
    pub trait Sealed {}
    impl Sealed for &'static str {}
    impl Sealed for super::Safe {}
}

/// A literal. Text read at run time does not live long enough.
impl Piece for &'static str {
    fn text(&self) -> &str {
        self
    }
}

impl Piece for Safe {
    fn text(&self) -> &str {
        &self.text
    }
}

/// Text that can do nothing to the terminal but appear on it. Wiped when
/// dropped, as it may be a secret.
pub struct Safe {
    text: Zeroizing<String>,
    exact: bool,
}

impl Safe {
    /// Whether nothing had to be escaped.
    pub fn is_exact(&self) -> bool {
        self.exact
    }
}

/// Escapes control characters, among them newlines, and characters that are
/// invisible or change the direction of text, as `\u{..}`.
pub fn safe(text: &str) -> Safe {
    escape(text, |_, c, _| needs_escape(c))
}

/// [`safe`], but newlines are kept: for notes and help texts.
pub fn safe_lines(text: &str) -> Safe {
    escape(text, |_, c, _| needs_escape(c) && c != '\n')
}

/// A title, or the name of a user, a vault or a field, in full. Besides what
/// [`safe`] escapes, also what this program sets names apart with: “ and ”, and
/// spaces that are at either end or next to another one. So a name can neither
/// pretend to end nor fill a line to go on in the next one.
pub fn name(text: &str) -> Safe {
    escape(text, needs_escape_in_name)
}

/// [`name()`] between “ and ”.
pub fn quoted(text: &str) -> Safe {
    join(&[&QUOTES[0], &name(text), &QUOTES[1]])
}

/// The first digits of an id, enough to name it in a command.
pub fn short_id(id: &Id) -> Safe {
    safe(&id.to_string()[..ID_DIGITS])
}

/// Puts pieces together.
pub fn join(parts: &[&dyn Piece]) -> Safe {
    // Allocated once, so that no copy is left behind.
    let len = parts.iter().map(|part| part.text().len()).sum();
    let mut text = Zeroizing::new(String::with_capacity(len));
    for part in parts {
        text.push_str(part.text());
    }
    Safe { text, exact: true }
}

/// `unwanted` is given a character with those before and after it.
fn escape(text: &str, unwanted: impl Fn(Option<char>, char, Option<char>) -> bool) -> Safe {
    let chars = || {
        let mut before = None;
        text.char_indices().map(move |(at, c)| {
            let after = text[at + c.len_utf8()..].chars().next();
            (c, before.replace(c), after)
        })
    };
    let len = chars()
        .map(|(c, before, after)| match unwanted(before, c, after) {
            true => c.escape_unicode().len(),
            false => c.len_utf8(),
        })
        .sum();
    // Allocated once, so that no copy is left behind.
    let mut escaped = Zeroizing::new(String::with_capacity(len));
    for (c, before, after) in chars() {
        if unwanted(before, c, after) {
            escaped.extend(c.escape_unicode());
        } else {
            escaped.push(c);
        }
    }
    Safe {
        exact: *escaped == text,
        text: escaped,
    }
}

/// Control characters, and those that Unicode wants to be invisible (its
/// `Default_Ignorable_Code_Point` property), which covers the zero-width ones
/// and the controls of text direction, plus the other separators and format
/// controls that show nothing. Also all that looks empty or like an ordinary
/// space but is not one, and what has no meaning of its own: private-use
/// characters and noncharacters. Combining marks are left alone: many languages
/// need them.
fn needs_escape(c: char) -> bool {
    c.is_control()
        // Noncharacters: the last two of every plane.
        || c as u32 & 0xFFFE == 0xFFFE
        || matches!(
            c,
            '\u{A0}'
                | '\u{AD}'
                | '\u{34F}'
                | '\u{61C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{1680}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{2000}'..='\u{200F}'
                | '\u{2028}'..='\u{202F}'
                | '\u{205F}'..='\u{206F}'
                | '\u{2800}'
                | '\u{3000}'
                | '\u{3164}'
                | '\u{E000}'..='\u{F8FF}'
                | '\u{FDD0}'..='\u{FDEF}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF0}'..='\u{FFFC}'
                | '\u{13430}'..='\u{1343F}'
                | '\u{16FE4}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D159}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E0FFF}'
                | '\u{F0000}'..='\u{10FFFF}'
        )
}

fn needs_escape_in_name(before: Option<char>, c: char, after: Option<char>) -> bool {
    let lone = |next: Option<char>| next.is_some_and(|next| next != ' ');
    needs_escape(c) || matches!(c, '“' | '”') || (c == ' ' && !(lone(before) && lone(after)))
}

/// What names an item, or a vault, wherever one is mentioned: the start of its
/// id, which nobody can choose, before the names, which can be forged.
#[derive(Clone, PartialEq, Eq)]
pub struct Label {
    pub id: Id,
    /// The title of an item or the name of a vault.
    pub name: String,
    pub username: Option<String>,
    /// The name of the vault that holds an item.
    pub vault: Option<String>,
    /// The id of that vault, if its name alone could be taken for that of
    /// another one ([`look_alikes`]).
    pub vault_id: Option<Id>,
}

impl Label {
    pub fn vault(id: Id, name: &str) -> Self {
        Self {
            id,
            name: name.to_owned(),
            username: None,
            vault: None,
            vault_id: None,
        }
    }

    /// For a list of several, in place of [`Label::line`].
    pub fn row(&self) -> Row {
        let vault = self.vault.as_deref();
        let vault = vault.map(|vault| name_in_row(vault, self.vault_id.as_ref()));
        let username = self.username.iter().filter(|name| !name.is_empty());
        Row::item("  ", &self.id, vault, &self.name, username)
    }

    /// `020a76d9 “Mail” (“alice”, vault “Personal”)`, with long names cut.
    pub fn line(&self) -> Safe {
        let username = self.username.as_deref().filter(|name| !name.is_empty());
        let username = username.map(short_quoted);
        let vault = self.vault.as_deref().map(|name| {
            let name = short_quoted(name);
            match &self.vault_id {
                Some(id) => join(&[&name, &" ", &short_id(id)]),
                None => name,
            }
        });
        let mut parts: Vec<&dyn Piece> = vec![];
        let (id, name) = (short_id(&self.id), self.short_name());
        parts.extend([&id as &dyn Piece, &" ", &name]);
        if username.is_some() || vault.is_some() {
            parts.push(&" (");
        }
        if let Some(username) = &username {
            parts.push(username);
        }
        if username.is_some() && vault.is_some() {
            parts.push(&", ");
        }
        if let Some(vault) = &vault {
            parts.extend([&"vault " as &dyn Piece, vault]);
        }
        if username.is_some() || vault.is_some() {
            parts.push(&")");
        }
        join(&parts)
    }

    /// The title or name in quotes, cut if long.
    pub fn short_name(&self) -> Safe {
        short_quoted(&self.name)
    }
}

/// Ids only: names are private.
impl std::fmt::Debug for Label {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Label({})", self.id)
    }
}

/// [`name()`], cut to [`SHORT`] columns and marked as such, so that hostile text
/// cannot push the rest of a line off the screen.
///
/// What an import adds to the name of a vault stays visible, however long the
/// name is: `Personal and mo… (imported 2)`. Without it, the vault could pass for
/// one of the user's own.
pub fn short(text: &str) -> Safe {
    let (text, is_whole) = cut(text, SHORT);
    let end = if is_whole { "" } else { SHORTENED };
    join(&[&text, &end])
}

/// [`quoted`], cut like [`short`].
pub fn short_quoted(text: &str) -> Safe {
    let (text, is_whole) = cut(text, SHORT);
    let end = if is_whole { "" } else { SHORTENED };
    join(&[&QUOTES[0], &text, &QUOTES[1], &end])
}

/// The name of a vault for a [`Row`]. Only the “…” in it says that it was cut:
/// there is little room.
pub struct RowName {
    pub cut: Safe,
    /// For output that is not cut.
    whole: Safe,
}

/// The name in quotes, with the `id` of the vault if it is needed.
pub fn name_in_row(name: &str, id: Option<&Id>) -> RowName {
    let with_id = |name: &Safe| {
        let name = join(&[&QUOTES[0], name, &QUOTES[1]]);
        match id {
            Some(id) => join(&[&name, &" ", &short_id(id)]),
            None => name,
        }
    };
    RowName {
        cut: with_id(&cut(name, SHORT).0),
        whole: with_id(&self::name(name)),
    }
}

/// Those of the vaults whose names look the same as they are shown in a row: both
/// were cut, or they differ only in case or in how accents are encoded.
pub fn look_alikes(vaults: &[(Id, String)]) -> HashSet<Id> {
    let mut seen: HashMap<String, Id> = HashMap::new();
    let mut found = HashSet::new();
    for (id, name) in vaults {
        let shown = name_in_row(name, None).cut;
        let shown = shown.text().to_lowercase().nfc().collect();
        if let Some(other) = seen.insert(shown, *id) {
            found.extend([other, *id]);
        }
    }
    found
}

/// [`name()`], cut to `width` columns, and whether that is all of it.
fn cut(text: &str, width: usize) -> (Safe, bool) {
    let whole = name(text);
    if columns(whole.text()) <= width {
        return (whole, true);
    }
    // At the end of `whole` too: its space follows a letter, or it is escaped
    // and then no mark.
    let mark = import_mark(whole.text());
    let start = &whole.text()[..whole.text().len() - mark.len()];
    let start = clip(start, width.saturating_sub(mark.len()));
    (join(&[&start, &CUT_OFF, &clip(mark, width)]), false)
}

/// The start of text that is safe already, at most `width` columns wide. An
/// escape is kept whole or not at all.
fn clip(text: &str, width: usize) -> Safe {
    let mut left = width;
    let mut end = 0;
    while let Some(c) = text[end..].chars().next() {
        // `\u{10ffff}` is the longest. ASCII, so one column a byte.
        let escape = text[end..]
            .starts_with(r"\u{")
            .then(|| text[end..].find('}'))
            .flatten()
            .filter(|&close| close < 10);
        let (len, width) = match escape {
            Some(close) => (close + 1, close + 1),
            None => (c.len_utf8(), char_columns(c)),
        };
        if width > left {
            break;
        }
        left -= width;
        end += len;
    }
    Safe {
        text: Zeroizing::new(text[..end].to_owned()),
        exact: true,
    }
}

/// How many columns of a terminal the text takes at most.
fn columns(text: &str) -> usize {
    text.chars().map(char_columns).sum()
}

/// Terminals do not agree on this. A character counted too narrow would let a row
/// wrap, so the most that any is known to use is what counts: 2 for what is wide
/// only in East Asian settings (which “, ” and … are too), and for all symbols that
/// may be shown as emoji. Letters are not wide for that reason alone: Greek and
/// Cyrillic ones count as 1. Marks that combine with the letter before take no
/// column in most terminals, but some give those that show something of their own,
/// such as vowel signs, a column too.
fn char_columns(c: char) -> usize {
    match c {
        ' '..='~' => 1,
        // Accented Latin letters. Most terminals give them one, but counted like
        // this, as in [`most_columns`], they never need [`WRAP_OFF`].
        '\u{A1}'..='\u{24F}' => 2,
        '\u{2190}'..='\u{2BFF}' | '\u{1F000}'.. => 2,
        // Marks for East Asian letters, as wide as those.
        '\u{302A}'..='\u{302F}' | '\u{3099}'..='\u{309A}' | '\u{16FE0}'..='\u{16FFF}' => 2,
        _ => match c.width_cjk() {
            Some(0) if is_combining_mark(c) => 1,
            // Letters that join the one before, if the terminal knows how.
            Some(0) | None => 2,
            Some(width) => width,
        },
    }
}

/// How many columns the text takes at the very most, without relying on what is
/// known about characters: none is wider than two, or, in a terminal that does not
/// know UTF-8, than it has bytes. Of the marks of this program only the first byte
/// shows there, and of “…” the last one.
fn most_columns(text: &str) -> usize {
    text.chars()
        .map(|c| match c {
            '“' | '”' | '…' => 2,
            c => c.len_utf8(),
        })
        .sum()
}

/// Whether a terminal of the kind `term` knows [`WRAP_OFF`] and [`WRAP_ON`].
fn knows_codes(term: Option<&OsStr>) -> bool {
    term.is_some_and(|term| !term.is_empty() && term != "dumb")
}

/// To be written before a question: what makes this terminal wrap lines again, if a
/// command was stopped in the middle of a [`Row`]. Else the end of a long secret
/// could be missing from what is shown after it, unnoticed.
pub fn wrap_again() -> &'static str {
    if knows_codes(std::env::var_os("TERM").as_deref()) {
        WRAP_ON
    } else {
        ""
    }
}

/// One of several lines, each about an item or a vault. On a terminal it never
/// takes more than one line there: if it wrapped, what comes after could look
/// like a line of its own, about something else.
///
/// Elsewhere, such as in a file, nothing is cut: one whole line for each, escaped,
/// that a script can use.
pub struct Row {
    /// Nothing cut.
    whole: Safe,
    /// What names it, and must be seen.
    keep: Safe,
    rest: Safe,
    /// To be shown instead if there is not even room for `keep`.
    narrow: Safe,
}

impl Row {
    /// Of names that are cut already. `narrow` is all of it.
    pub fn new(keep: Safe, rest: Safe) -> Self {
        let all = || join(&[&keep, &rest]);
        Self {
            whole: all(),
            narrow: all(),
            keep,
            rest,
        }
    }

    /// A vault, with room for `width` columns of its name on a terminal.
    pub fn vault(id: &Id, name: &str, width: usize) -> Self {
        let row = |name: &Safe| Self::new(short_id(id), join(&[&"  ", name]));
        Self {
            whole: row(&self::name(name)).whole,
            ..row(&cut(name, width).0)
        }
    }

    /// The id comes first, which nobody can choose, and then the vault. Only
    /// after them comes what whoever made the item has chosen.
    pub fn item<'a>(
        indent: &'static str,
        id: &Id,
        vault: Option<RowName>,
        title: &str,
        others: impl IntoIterator<Item = &'a String>,
    ) -> Self {
        let id = join(&[&indent, &short_id(id)]);
        let vault = vault.map(|vault| RowName {
            cut: join(&[&"  ", &vault.cut]),
            whole: join(&[&"  ", &vault.whole]),
        });
        let others: Vec<&String> = others.into_iter().collect();
        let texts = |shown: &dyn Fn(&str) -> Safe| {
            let texts = std::iter::once(title).chain(others.iter().map(|text| text.as_str()));
            let texts: Vec<Safe> = texts.map(|text| join(&[&"  ", &shown(text)])).collect();
            let texts: Vec<&dyn Piece> = texts.iter().map(|text| text as _).collect();
            join(&texts)
        };
        let column = |text: &str| cut(text, COLUMN).0;
        let (keep, whole) = match &vault {
            Some(vault) => (join(&[&id, &vault.cut]), join(&[&id, &vault.whole])),
            None => (join(&[&id]), join(&[&id])),
        };
        Self {
            whole: join(&[&whole, &texts(&name)]),
            keep,
            rest: texts(&column),
            narrow: join(&[&id, &"  ", &column(title)]),
        }
    }

    /// `  3. ` before it.
    pub fn numbered(self, n: usize) -> Self {
        let n = safe(&n.to_string());
        let start = join(&[&"  ", &n, &". "]);
        Self {
            whole: join(&[&start, &self.whole]),
            keep: join(&[&start, &self.keep]),
            rest: self.rest,
            narrow: join(&[&start, &self.narrow]),
        }
    }

    /// The line as it is written to a terminal of this `width`, or to something else.
    ///
    /// If the terminal could draw it wider than [`char_columns`] says, or its own width
    /// is not known, it is told not to wrap it: then the end of the line is lost, but
    /// nothing of it comes into the next one. Not told so otherwise, because Ctrl-C
    /// makes the terminal's driver drop what is not shown yet, and with it the code
    /// to wrap lines again. That also happens after `mpass` has ended, so that it
    /// could not prevent it.
    pub fn shown(&self, width: Option<Width>) -> Safe {
        self.shown_on(width, std::env::var_os("TERM").as_deref())
    }

    /// `term` is the kind of the terminal, if it is known.
    fn shown_on(&self, width: Option<Width>, term: Option<&OsStr>) -> Safe {
        let line = self.fit(width.map(Width::columns));
        let could_wrap = match width {
            Some(Width::Known(columns)) => most_columns(line.text()) > columns,
            Some(Width::Unknown) => true,
            None => false,
        };
        if could_wrap && knows_codes(term) {
            join(&[&WRAP_OFF, &line, &WRAP_ON])
        } else {
            line
        }
    }

    /// Cut to `width`, if there is one.
    fn fit(&self, width: Option<usize>) -> Safe {
        let Some(width) = width else {
            return join(&[&self.whole]);
        };
        let line = join(&[&self.keep, &self.rest]);
        if columns(line.text()) <= width {
            return line;
        }
        let room = width.saturating_sub(columns(CUT_OFF));
        if columns(self.keep.text()) <= room {
            join(&[&clip(line.text(), room), &CUT_OFF])
        } else if room >= 20 {
            // At least an id and a few letters.
            join(&[&clip(self.narrow.text(), room), &CUT_OFF])
        } else {
            clip(self.narrow.text(), width)
        }
    }
}

/// The width of the terminal that `stream` is, or `None` if it is none.
pub fn terminal_width(stream: impl AsFd) -> Option<Width> {
    isatty(&stream).then(|| {
        let size = tcgetwinsize(&stream).ok();
        let width = size.map(|size| usize::from(size.ws_col));
        let width = width.filter(|&width| width > 0);
        width.map_or(Width::Unknown, Width::Known)
    })
}

/// [`terminal_width`] of standard output.
#[expect(clippy::disallowed_methods, reason = "writes nothing")]
pub fn output_width() -> Option<Width> {
    terminal_width(std::io::stdout())
}

/// ` (imported)` or ` (imported 2)` at the end of `text`, as
/// `Session::plan_import` writes it, or nothing. Never long.
fn import_mark(text: &str) -> &str {
    const START: &str = " (imported";
    let mark = text.rfind(START).map_or("", |at| &text[at..]);
    let number = mark
        .strip_prefix(START)
        .and_then(|rest| rest.strip_suffix(')'));
    let is_mark = number.is_some_and(|number| {
        number.is_empty()
            || number.strip_prefix(' ').is_some_and(|digits| {
                (1..=8).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
            })
    });
    if is_mark { mark } else { "" }
}

/// Writes a line to standard output: what the user asked for.
///
/// If the reader has closed the pipe, as `head -1` does, it wants no more, and
/// that is no error.
///
/// # Errors
/// [`CliError::Io`] if the output is lost for another reason.
#[expect(clippy::disallowed_methods, reason = "the one place that may")]
pub fn print(parts: &[&dyn Piece]) -> Result<(), CliError> {
    write_line(std::io::stdout(), parts)
}

/// [`print()`] for a value that is shown without any question before it, which
/// would do what [`wrap_again`] is for.
///
/// # Errors
/// As [`print()`].
pub fn print_first(value: &Safe) -> Result<(), CliError> {
    match output_width() {
        Some(_) => print(&[&wrap_again(), value]),
        None => print(&[value]),
    }
}

/// [`terminal_width`] of standard error.
#[expect(clippy::disallowed_methods, reason = "writes nothing")]
pub fn error_width() -> Option<Width> {
    terminal_width(std::io::stderr())
}

/// [`print()`] for one line of a list.
///
/// # Errors
/// As [`print()`].
pub fn print_row(row: &Row) -> Result<(), CliError> {
    print(&[&row.shown(output_width())])
}

/// [`warn`] for one line of a list.
pub fn warn_row(row: &Row) {
    warn(&[&row.shown(error_width())]);
}

/// Writes a line to standard output about a change that is already made. That
/// this cannot be shown must not look as if the change had failed.
pub fn say(parts: &[&dyn Piece]) {
    let _ = print(parts);
}

/// Writes a line to standard error, best effort.
#[expect(clippy::disallowed_methods, reason = "the one place that may")]
pub fn warn(parts: &[&dyn Piece]) {
    let _ = write_line(std::io::stderr(), parts);
}

/// Writes past the buffer of the standard library, which would keep a copy of
/// a secret that nothing wipes.
fn write_line(stream: impl AsFd, parts: &[&dyn Piece]) -> Result<(), CliError> {
    let line = join(&[&join(parts), &"\n"]);
    let mut left = line.text().as_bytes();
    while !left.is_empty() {
        match retry_on_intr(|| rustix::io::write(&stream, left)) {
            Ok(written) => left = &left[written..],
            Err(Errno::PIPE) => return Ok(()),
            Err(error) => {
                let kind = std::io::Error::from(error).kind();
                return Err(CliError::Io(kind.to_string()));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(text: &str) -> String {
        safe(text).text().to_owned()
    }

    #[test]
    fn controls_and_invisible_characters_are_escaped() {
        let controls = ('\0'..='\u{1F}').chain('\u{7F}'..='\u{9F}');
        let direction = ['\u{61C}', '\u{200E}', '\u{200F}']
            .into_iter()
            .chain('\u{202A}'..='\u{202E}')
            .chain('\u{2066}'..='\u{2069}');
        let invisible = [
            '\u{AD}',
            '\u{200B}',
            '\u{200C}',
            '\u{200D}',
            '\u{2028}',
            '\u{2029}',
            '\u{2060}',
            '\u{FE0F}',
            '\u{FEFF}',
            '\u{E0041}',
        ];
        let blank = [
            '\u{A0}',
            '\u{1680}',
            '\u{2003}',
            '\u{202F}',
            '\u{205F}',
            '\u{3000}',
            '\u{2800}',
            '\u{3164}',
            '\u{FFA0}',
            '\u{115F}',
            '\u{1160}',
            '\u{1D159}',
            '\u{16FE4}',
        ];
        let meaningless = [
            '\u{FFFC}',
            '\u{E000}',
            '\u{F8FF}',
            '\u{F0000}',
            '\u{10FFFD}',
            '\u{FDD0}',
            '\u{FFFE}',
            '\u{FFFF}',
            '\u{1FFFE}',
            '\u{10FFFF}',
        ];
        let all = controls.chain(direction).chain(invisible);
        for c in all.chain(blank).chain(meaningless) {
            let text = safe(&format!("a{c}b"));
            assert_eq!(text.text(), format!("a\\u{{{:x}}}b", c as u32));
            assert!(!text.is_exact());
        }
        assert_eq!(shown("\u{1b}[2J\r"), r"\u{1b}[2J\u{d}");
    }

    #[test]
    fn ordinary_text_is_kept() {
        for text in [
            "",
            r#"p\u{1b} "w" 'x' `y` $z"#,
            "caf\u{e9} e\u{301} \u{65e5}\u{672c} \u{1f511}",
            // Right-to-left letters need no controls.
            "\u{5e2}\u{5d1}\u{5e8}\u{5d9}\u{5ea}",
        ] {
            assert_eq!(shown(text), text);
            assert!(safe(text).is_exact());
        }
    }

    #[test]
    fn only_notes_keep_newlines() {
        assert_eq!(shown("a\nb"), r"a\u{a}b");
        let notes = safe_lines("a\nb\r\n\tc");
        assert_eq!(notes.text(), "a\nb\\u{d}\n\\u{9}c");
        assert!(!notes.is_exact());
        assert!(safe_lines("a\nb").is_exact());
    }

    #[test]
    fn labels_start_with_the_id_and_stay_short() {
        let label = |name: &str, username: Option<&str>, vault: Option<&str>| {
            let own = |text: &str| text.to_owned();
            let label = Label {
                id: Id([0xab; 16]),
                name: own(name),
                username: username.map(own),
                vault: vault.map(own),
                vault_id: None,
            };
            label.line().text().to_owned()
        };
        assert_eq!(
            label("Mail", Some("alice"), Some("Work")),
            "abababab “Mail” (“alice”, vault “Work”)"
        );
        assert_eq!(
            label("Mail", Some(""), Some("W")),
            "abababab “Mail” (vault “W”)"
        );
        assert_eq!(label("Work", None, None), "abababab “Work”");
        assert!(label(&"x".repeat(40), None, None).ends_with("x”"));
        let long = "x".repeat(41);
        let cut = format!("{}\u{2026}", "x".repeat(40));
        assert_eq!(
            label(&long, Some(&long), Some(&long)),
            format!(
                "abababab “{cut}” [shortened] (“{cut}” [shortened], vault “{cut}” [shortened])"
            )
        );
        // A name cannot end early and go on as another part of the line.
        assert_eq!(
            label("a” (bob, vault “W”)", Some("x, vault “W”"), Some("P”")),
            r"abababab “a\u{201d} (bob, vault \u{201c}W\u{201d})” (“x, vault \u{201c}W\u{201d}”, vault “P\u{201d}”)"
        );
        // Ordinary quotes are left as they are.
        assert_eq!(
            label("O'Brien \"x\"", Some("o'b"), None),
            "abababab “O'Brien \"x\"” (“o'b”)"
        );
        // Counted as shown, and never cut inside an escape.
        let escapes = "\u{1b}".repeat(9);
        assert_eq!(
            label(&escapes, None, None),
            format!("abababab “{}\u{2026}” [shortened]", r"\u{1b}".repeat(6))
        );
    }

    #[test]
    fn shortened_names_keep_the_mark_of_an_import() {
        let short = |text: &str| short(text).text().to_owned();
        let long = "Personal and more".repeat(4);
        let start = |len| &long[..len];
        for mark in [" (imported)", " (imported 2)", " (imported 1000)"] {
            let name = format!("{long}{mark}");
            let expected = format!("{}\u{2026}{mark}", start(40 - mark.len()));
            assert_eq!(short(&name), format!("{expected} [shortened]"));
            assert_eq!(
                short_quoted(&name).text(),
                format!("\u{201c}{expected}\u{201d} [shortened]")
            );
            assert_eq!(
                name_in_row(&name, None).cut.text(),
                format!("\u{201c}{expected}\u{201d}")
            );
            let label = Label {
                id: Id([0xab; 16]),
                name: name.clone(),
                username: Some(name.clone()),
                vault: Some(name),
                vault_id: None,
            };
            assert_eq!(label.line().text().matches(mark).count(), 3);
            assert_eq!(label.row().fit(None).text().matches(mark).count(), 3);
        }
        // Escapes count as they are shown, and spaces cannot push it away.
        for (c, escaped) in [('\u{200b}', r"\u{200b}"), (' ', r"\u{20}")] {
            let hostile = format!("Pers{}x (imported)", c.to_string().repeat(60));
            let count = (29 - 4) / escaped.len();
            let expected = format!(
                "Pers{}\u{2026} (imported) [shortened]",
                escaped.repeat(count)
            );
            assert_eq!(short(&hostile), expected);
        }
        // Not everything that looks like it: a mark is short.
        for end in [
            " (imported 123456789)",
            " (imported x)",
            " (imported ",
            " (imported 1) ",
            "(imported)",
        ] {
            let name = format!("{long}{end}");
            assert_eq!(short(&name), format!("{}\u{2026} [shortened]", start(40)));
        }
        // Nothing changes for one that fits.
        assert_eq!(short("Work (imported)"), "Work (imported)");
        // Two of them: the last one counts.
        let twice = format!("{long} (imported) (imported 3)");
        assert!(short(&twice).ends_with("\u{2026} (imported 3) [shortened]"));
    }

    #[test]
    fn names_cannot_imitate_columns() {
        for (text, shown) in [
            ("Bank of Mars", "Bank of Mars"),
            ("a  b", r"a\u{20}\u{20}b"),
            (" a b ", r"\u{20}a b\u{20}"),
            (" ", r"\u{20}"),
            (
                "a   \u{201c}W\u{201d}",
                r"a\u{20}\u{20}\u{20}\u{201c}W\u{201d}",
            ),
            ("a \u{a0} b", r"a \u{a0} b"),
        ] {
            assert_eq!(name(text).text(), shown);
            assert_eq!(quoted(text).text(), format!("\u{201c}{shown}\u{201d}"));
        }
        // Values keep them: they have to be exact.
        assert_eq!(shown("a  b "), "a  b ");
    }

    /// Whether a terminal shows the start of a row about an item in a vault.
    fn looks_like_a_row(line: &str) -> bool {
        let line = line.trim_start();
        let digits = line.chars().take_while(char::is_ascii_hexdigit).count();
        digits == 8 && line[8..].trim_start().starts_with('\u{201c}')
    }

    /// The lines that a terminal makes of `text`, if a character takes as many
    /// columns as `measure` says.
    fn wrapped(text: &str, width: usize, measure: fn(char) -> usize) -> Vec<String> {
        let mut lines = Vec::new();
        for line in text.split('\n') {
            let (mut shown, mut used) = (String::new(), 0);
            for c in line.chars() {
                if used + measure(c) > width {
                    lines.push(std::mem::take(&mut shown));
                    used = 0;
                }
                shown.push(c);
                used += measure(c);
            }
            lines.push(shown);
        }
        lines
    }

    /// What terminals make of a character: tmux and xterm, which give some marks a
    /// column or two of their own; the usual; the East Asian setting; and one that
    /// shows all symbols as emoji.
    const MEASURES: [fn(char) -> usize; 4] = [
        // Written out, so as not to depend on the tables that are tested.
        |c| match c {
            '\u{302e}' | '\u{302f}' => 2,
            '\u{93e}' | '\u{bbe}' | '\u{1b04}' | '\u{a9c0}' => 1,
            c => c.width().unwrap_or(0),
        },
        |c| c.width().unwrap_or(0),
        |c| c.width_cjk().unwrap_or(0),
        |c| match c {
            '\u{2190}'..='\u{2bff}' | '\u{1f000}'.. => 2,
            c => c.width().unwrap_or(0),
        },
    ];

    /// The title fills the line, and the user name goes on with what looks like
    /// an item of the user's own.
    #[test]
    fn no_row_wraps_or_draws_another() {
        const FORGED: &str = "deadbeef  \u{201c}Personal\u{201d}  Bank of Mars  alice";
        let id = Id([0xab; 16]);
        for width in [1, 9, 12, 20, 33, 40, 41, 57, 80, 81, 200] {
            for filler in [
                "x",
                " ",
                "x ",
                "\u{65e5}",
                "e\u{301}",
                "\u{301}",
                "\u{1f511}",
                "\u{44f}",
                "\u{200b}",
                "\u{2026}",
                "\u{260e}",
                "\u{1100}",
                "\u{11a8}",
                "\u{fdfd}",
                "\u{2e3b}",
                "\u{1f1e9}",
                "\u{bbe}",
                "\u{b95}\u{bbe}",
                "\u{302e}",
                "\u{302f}",
                "\u{93e}\u{1b04}\u{a9c0}",
                "\u{915}\u{94d}",
                "\u{1b}[80C",
                "\\u{",
                "}",
            ] {
                for count in 0..=width + 2 {
                    let filled = filler.repeat(count);
                    let forged = format!("{filled}{FORGED}");
                    let label = |vault: &str, vault_id| Label {
                        id,
                        name: filled.clone(),
                        username: Some(FORGED.to_owned()),
                        vault: Some(vault.to_owned()),
                        vault_id,
                    };
                    let others = [forged.clone(), FORGED.to_owned()];
                    let vault = || Some(name_in_row(&forged, Some(&id)));
                    let rows = [
                        label("Personal (imported)", None).row(),
                        label(&forged, Some(id)).row(),
                        Row::item("", &id, vault(), &filled, &others),
                        Row::item("", &id, None, &forged, &others),
                        Row::vault(&id, &forged, SHORT),
                        Row::new(
                            join(&[&"1 item to new vault ", &vault().unwrap().cut]),
                            name(&forged),
                        )
                        .numbered(12),
                    ];
                    for (n, row) in rows.iter().enumerate() {
                        let line = row.fit(Some(width));
                        for measure in MEASURES {
                            let lines = wrapped(line.text(), width, measure);
                            assert_eq!(lines.len(), 1, "{width} {n}: {lines:?}");
                        }
                        // Not even if a character is as wide as it has bytes, or the
                        // terminal is told not to wrap it.
                        let shown =
                            row.shown_on(Some(Width::Known(width)), Some(OsStr::new("xterm")));
                        if !shown.text().starts_with(WRAP_OFF) {
                            let bytes = |c: char| match c {
                                '\u{201c}' | '\u{201d}' | '\u{2026}' => 2,
                                c => c.len_utf8(),
                            };
                            let lines = wrapped(shown.text(), width, bytes);
                            assert_eq!(lines.len(), 1, "{width} {n}: {lines:?}");
                        }
                    }
                    // Elsewhere it may wrap, and the rest still is no such row.
                    for text in [name(&forged), label(&forged, None).line()] {
                        for line in &wrapped(text.text(), width.max(20), MEASURES[0])[1..] {
                            assert!(!looks_like_a_row(line), "{line}");
                        }
                    }
                }
            }
        }
        // The check itself finds one.
        assert!(looks_like_a_row(FORGED));
        let before = format!("{:<80}{FORGED}", "ab".repeat(4));
        assert!(looks_like_a_row(&wrapped(&before, 80, MEASURES[1])[1]));
    }

    /// Every mark there is, by its general category and not by any width.
    #[test]
    fn combining_marks_take_a_column() {
        let marks = ('\0'..=char::MAX).filter(|&c| is_combining_mark(c));
        assert!(marks.clone().count() > 2000);
        for mark in marks {
            assert!(char_columns(mark) >= 1, "{:x}", mark as u32);
        }
        assert_eq!(columns("\u{302e}\u{302f}"), 4);
    }

    /// Only if it is needed: whoever presses Ctrl-C in the middle of such a row
    /// has a terminal that no longer wraps.
    #[test]
    fn a_terminal_is_told_not_to_wrap_a_row_that_could() {
        let id = Id([0xab; 16]);
        let row = |title: &str| Row::item("", &id, None, title, &[]);
        let shown = |title: &str, width: Option<usize>, term: Option<&str>| {
            let shown = row(title).shown_on(width.map(Width::Known), term.map(OsStr::new));
            shown.text().to_owned()
        };
        // Characters of three and four bytes, cut or just not. Two columns each, but
        // three and four in a terminal that does not know UTF-8.
        for (title, width) in [
            ("\u{65e5}".repeat(50), 80),
            ("\u{65e5}".repeat(20), 69),
            ("\u{1f511}".repeat(20), 89),
            ("\u{bbe}".repeat(30), 80),
        ] {
            let line = row(&title).fit(Some(width)).text().to_owned();
            let expected = format!("\x1b[?7l{line}\x1b[?7h");
            assert_eq!(shown(&title, Some(width), Some("xterm-256color")), expected);
            for term in [None, Some(""), Some("dumb")] {
                assert_eq!(shown(&title, Some(width), term), line);
            }
            // Not a terminal, whatever it is called.
            assert!(!shown(&title, None, Some("xterm")).contains('\u{1b}'));
        }
        // Letters whose width is certain, however many, and others with room enough.
        for (title, width) in [
            ("Mail".to_owned(), 14),
            ("x".repeat(100), 80),
            ("Contrase\u{f1}a ".repeat(20), 80),
            ("\u{65e5}".repeat(20), 70),
            ("\u{1f511}".repeat(20), 90),
        ] {
            let line = row(&title).fit(Some(width)).text().to_owned();
            assert_eq!(shown(&title, Some(width), Some("xterm")), line);
        }
    }

    /// One that reports no width gets the code for every row, whatever is in it: it
    /// may be narrower than the usual 80 columns.
    #[test]
    fn a_terminal_of_unknown_width_is_told_not_to_wrap_any_row() {
        let row = Row::item("", &Id([0xab; 16]), None, &"x".repeat(100), &[]);
        let cut = row.fit(Some(80)).text().to_owned();
        let shown = |width, term: &str| {
            let shown = row.shown_on(Some(width), Some(OsStr::new(term)));
            shown.text().to_owned()
        };
        let codes = format!("\x1b[?7l{cut}\x1b[?7h");
        assert_eq!(shown(Width::Unknown, "xterm"), codes);
        assert_eq!(shown(Width::Unknown, "dumb"), cut);
        assert_eq!(shown(Width::Known(80), "xterm"), cut);
    }

    #[test]
    fn rows_are_cut_from_the_right() {
        let id = Id([0xab; 16]);
        let url = "https://mars.example/a/long/address/of/a/page";
        let row = |vault: &str| {
            let vault = Some(name_in_row(vault, None));
            Row::item(
                "",
                &id,
                vault,
                "Bank of Mars",
                &["carol".to_owned(), url.to_owned()],
            )
        };
        let fit = |vault: &str, width| row(vault).fit(width).text().to_owned();
        let whole = format!("abababab  “Personal”  Bank of Mars  carol  {url}");
        assert_eq!(fit("Personal", None), whole);
        // Wide enough: “ and ” may take two columns.
        assert_eq!(fit("Personal", Some(whole.chars().count() + 2)), whole);
        assert_eq!(
            fit("Personal", Some(80)),
            "abababab  “Personal”  Bank of Mars  carol  https://mars.example/a/long/addre…"
        );
        assert_eq!(
            fit("Personal", Some(40)),
            "abababab  “Personal”  Bank of Mars  …"
        );
        assert_eq!(fit("Personal", Some(30)), "abababab  “Personal”  Bank…");
        // The vault is left out only if there is no room for it.
        let long = "long ".repeat(9);
        assert_eq!(fit(&long, Some(40)), "abababab  Bank of Mars…");
        assert_eq!(fit("Personal", Some(20)), "abababab  Bank of Ma");
        // Even with the longest names, the vault is there at 80 columns.
        let vault = format!("{} (imported 1000)", "\u{65e5}".repeat(60));
        for id in [None, Some(&id)] {
            let vault = Some(name_in_row(&vault, id));
            let row = Row::item("  ", &Id([0xab; 16]), vault, "x", &[]);
            let line = row.fit(Some(80));
            assert!(line.text().contains("(imported 1000)\u{201d}"));
        }
    }

    /// Each text is cut on a terminal, however wide it is, and none elsewhere.
    #[test]
    fn rows_are_whole_unless_on_a_terminal() {
        let id = Id([0xab; 16]);
        let long = "x ".repeat(100) + "\u{1b}";
        let whole = "x ".repeat(100) + r"\u{1b}";
        let vault = Some(name_in_row(&long, None));
        let row = Row::item("", &id, vault, &long, std::slice::from_ref(&long));
        assert_eq!(
            row.fit(None).text(),
            format!("abababab  “{whole}”  {whole}  {whole}")
        );
        assert_eq!(
            row.fit(Some(1000)).text(),
            format!("abababab  “{0}…”  {1}…  {1}…", &whole[..40], &whole[..80])
        );
        let row = Row::vault(&id, &long, 20);
        assert_eq!(row.fit(None).text(), format!("abababab  {whole}"));
        let cut = format!("abababab  {}…", &whole[..20]);
        assert_eq!(row.fit(Some(1000)).text(), cut);
    }

    #[test]
    fn vaults_that_look_alike_are_told_apart() {
        let id = |n: u8| Id([n; 16]);
        let long = "Personal and more".repeat(4);
        let vaults = [
            (id(1), format!("{long}1 (imported)")),
            (id(2), "Work".to_owned()),
            (id(3), format!("{long}2 (imported)")),
            (id(4), format!("{long} (imported 2)")),
            (id(5), "Cafe\u{301}".to_owned()),
            (id(6), "Caf\u{e9}".to_owned()),
        ];
        let found = look_alikes(&vaults);
        assert_eq!(found, HashSet::from([id(1), id(3), id(5), id(6)]));
        assert!(
            name_in_row(&vaults[0].1, Some(&id(1)))
                .cut
                .text()
                .ends_with("” 01010101")
        );
        let label = Label {
            id: id(9),
            name: "Mail".into(),
            username: None,
            vault: Some("Caf\u{e9}".into()),
            vault_id: Some(id(6)),
        };
        assert_eq!(
            label.line().text(),
            "09090909 “Mail” (vault “Caf\u{e9}” 06060606)"
        );
        assert_eq!(
            label.row().fit(None).text(),
            "  09090909  “Caf\u{e9}” 06060606  Mail"
        );
    }

    /// A buffer that grew would have left a copy of a secret behind.
    #[test]
    fn buffers_never_grow() {
        let text = "\u{1b}\u{e0041}\u{e9}x".repeat(100);
        let escaped = safe(&text);
        assert_eq!(escaped.text.capacity(), escaped.text.len());
        let joined = join(&[&"a", &escaped, &"b"]);
        assert_eq!(joined.text.capacity(), joined.text.len());
    }
}
