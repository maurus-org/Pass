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

use std::os::fd::AsFd;

use maurus_core::{Id, Zeroizing};
use rustix::io::{Errno, retry_on_intr};

use crate::error::CliError;

/// Shown in place of a secret, whatever its length.
pub const MASK: &str = "\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}";
/// Digits of an id that are shown.
pub const ID_DIGITS: usize = 8;

/// Around names in this program's own text. Unlike ' they are rare in names, where
/// they are escaped.
const QUOTES: [&str; 2] = ["“", "”"];
/// Characters of a name that [`Label::line`] shows, once escaped.
const SHORT: usize = 40;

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
    escape(text, needs_escape)
}

/// [`safe`], but newlines are kept: for notes and help texts.
pub fn safe_lines(text: &str) -> Safe {
    escape(text, |c| needs_escape(c) && c != '\n')
}

/// [`safe`] between “ and ”. Those in the text are escaped as well, so that
/// it cannot pretend to end and to be followed by something else.
pub fn quoted(text: &str) -> Safe {
    join(&[
        &QUOTES[0],
        &escape(text, needs_escape_in_quotes),
        &QUOTES[1],
    ])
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

fn escape(text: &str, unwanted: fn(char) -> bool) -> Safe {
    let len = text
        .chars()
        .map(|c| match unwanted(c) {
            true => c.escape_unicode().len(),
            false => c.len_utf8(),
        })
        .sum();
    // Allocated once, so that no copy is left behind.
    let mut escaped = Zeroizing::new(String::with_capacity(len));
    for c in text.chars() {
        if unwanted(c) {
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

fn needs_escape_in_quotes(c: char) -> bool {
    needs_escape(c) || matches!(c, '“' | '”')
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
}

impl Label {
    pub fn vault(id: Id, name: &str) -> Self {
        Self {
            id,
            name: name.to_owned(),
            username: None,
            vault: None,
        }
    }

    /// `020a76d9 “Mail” (“alice”, vault “Personal”)`, with long names cut.
    pub fn line(&self) -> Safe {
        let username = self.username.as_deref().filter(|name| !name.is_empty());
        let username = username.map(short_quoted);
        let vault = self.vault.as_deref().map(short_quoted);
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

/// [`safe`], cut to [`SHORT`] characters and marked as such, so that hostile
/// text cannot push the rest of a line off the screen.
pub fn short(text: &str) -> Safe {
    cut(text, needs_escape, ["", ""])
}

/// [`quoted`], cut like [`short`].
pub fn short_quoted(text: &str) -> Safe {
    cut(text, needs_escape_in_quotes, QUOTES)
}

fn cut(text: &str, unwanted: fn(char) -> bool, [open, close]: [&'static str; 2]) -> Safe {
    let mut left = SHORT;
    let mut end = 0;
    for c in text.chars() {
        let width = if unwanted(c) {
            c.escape_unicode().len()
        } else {
            1
        };
        if width > left {
            break;
        }
        left -= width;
        end += c.len_utf8();
    }
    let kept = escape(&text[..end], unwanted);
    if end == text.len() {
        join(&[&open, &kept, &close])
    } else {
        join(&[&open, &kept, &"\u{2026}", &close, &" [shortened]"])
    }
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
