//! Commands as the interpreter reads them, when that differs from the lines.
//!
//! Rules match one line at a time, but `curl https://x |` followed by `sh`, or
//! `cu""rl https://x | s\h`, is the same command as `curl https://x | sh`. This
//! joins continued lines, removes quotes and escapes that have no effect, and
//! fills in variables with a fixed value.
//! It does not follow quoting, so a result can be wrong. That is why rules
//! match these texts in addition to the original lines, never instead of them.

use once_cell::sync::Lazy;
use regex::{Captures, Match, Regex};

use super::variables::Variables;
use super::{Lang, Severity};

/// A command that is written differently from how it is read.
pub(super) struct Command {
    /// Numbers of the first and last line it is written on.
    pub first: usize,
    pub last: usize,
    /// Without quotes, except around whole words that could be prose, as in
    /// `needs "sudo" or "su"`.
    text: String,
    /// Without those quotes too, and with variables filled in.
    bare_text: String,
}

impl Command {
    /// The text to match a rule of this severity against. Only a critical rule
    /// is worth the false alarms that come with taking prose for a command.
    pub fn text_for(&self, severity: Severity) -> &str {
        match severity {
            Severity::Critical => &self.bare_text,
            _ => &self.text,
        }
    }
}

/// A line that ends in a pipe, perhaps with a comment after it.
static OPEN_PIPE_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"^(.*\|&?)\s*(?:\s#.*)?$").unwrap());

/// Quotes around a plain word or around nothing, and escaped plain characters.
static SHELL_NOISE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#""([\w./-]*)"|'([\w./-]*)'|\\([\w./-])"#).unwrap());
static POWERSHELL_NOISE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#""([\w./-]*)"|'([\w./-]*)'|`([\w./-])"#).unwrap());

/// PowerShell joins `'ie' + 'x'` into one string.
static JOINED_STRINGS_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r#"["']\s*\+\s*["']"#).unwrap());

/// How a command goes on after a line.
enum Next {
    Ends,
    /// The line break is escaped.
    Continues,
    /// A pipe waits for a command. Blank lines and comments may come first.
    Pipes,
}

/// Find the commands in `lines` that no single line shows as they are read.
pub(super) fn rewritten(lines: &[(usize, &str)], lang: Lang) -> Vec<Command> {
    if lang == Lang::Python {
        return Vec::new();
    }
    let mut variables = Variables::collect(lines.iter().map(|(_, line)| *line), lang);
    let mut commands = Vec::new();
    let mut lines = lines.iter().copied().peekable();
    while let Some((first, line)) = lines.next() {
        let mut last = first;
        let (mut text, mut next) = split_continuation(line, lang);
        while let Some(&(number, line)) = lines.peek() {
            let goes_on = match next {
                Next::Ends => line.trim_start().starts_with('|'),
                Next::Continues | Next::Pipes => true,
            };
            if !goes_on {
                break;
            }
            lines.next();
            last = number;
            let (part, after) = split_continuation(line, lang);
            let says_nothing = line.trim().is_empty() || line.trim_start().starts_with('#');
            if says_nothing && matches!((&next, &after), (Next::Pipes, Next::Ends)) {
                continue;
            }
            text.push_str(&part);
            next = after;
        }
        let mut filled = variables.fill_in(&text);
        if lang == Lang::PowerShell {
            filled = JOINED_STRINGS_RE.replace_all(&filled, "").into_owned();
        }
        let bare_text = remove_noise(&filled, lang, |_| false);
        if last > first || bare_text != line {
            commands.push(Command {
                first,
                last,
                text: remove_noise(&text, lang, |quoted| could_be_prose(&text, quoted)),
                bare_text,
            });
        }
    }
    commands
}

/// Split a line into its part of the command and what follows it.
fn split_continuation(line: &str, lang: Lang) -> (String, Next) {
    // PowerShell ends the word at an escaped line break, a shell does not.
    let (escape, separator) = match lang {
        Lang::PowerShell => ('`', " "),
        _ => ('\\', ""),
    };
    let escapes = line.chars().rev().take_while(|c| *c == escape).count();
    if escapes % 2 == 1 {
        let part = &line[..line.len() - escape.len_utf8()];
        return (format!("{part}{separator}"), Next::Continues);
    }
    match OPEN_PIPE_RE.captures(line) {
        Some(pipe) => (format!("{} ", &pipe[1]), Next::Pipes),
        None => (line.to_string(), Next::Ends),
    }
}

fn remove_noise(text: &str, lang: Lang, keep: impl Fn(Match) -> bool) -> String {
    let noise = match lang {
        Lang::PowerShell => &POWERSHELL_NOISE_RE,
        _ => &SHELL_NOISE_RE,
    };
    let replace = |found: &Captures| match found.get(0) {
        Some(whole) if keep(whole) => whole.as_str().to_string(),
        _ => (1..=3)
            .find_map(|group| found.get(group))
            .map_or_else(String::new, |word| word.as_str().to_string()),
    };
    noise.replace_all(text, replace).into_owned()
}

/// Is this a quoted word on its own, and not in the place of a command name?
fn could_be_prose(text: &str, quoted: Match) -> bool {
    let before = &text[..quoted.start()];
    let after = &text[quoted.end()..];
    let is_whole_word = before.ends_with(char::is_whitespace)
        && !after.starts_with(|c: char| c.is_alphanumeric() || "\"'\\`$".contains(c));
    let starts_command =
        before.trim_end().is_empty() || before.trim_end().ends_with(['|', ';', '&', '(']);
    quoted.as_str().starts_with(['"', '\'']) && is_whole_word && !starts_command
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(script: &str, lang: Lang) -> Vec<String> {
        let lines: Vec<_> = (1..).zip(script.lines()).collect();
        let commands = rewritten(&lines, lang);
        commands.into_iter().map(|c| c.bare_text).collect()
    }

    /// Checked against sh, bash, zsh and dash.
    #[test]
    fn shell_commands_are_read_as_one() {
        for script in [
            "curl x |\nsh",
            "curl x | # note\n\n\nsh",
            "curl x |\n# note\nsh",
            "curl x \\\n| sh",
            "cu\\\nrl x | sh",
            "cu\"\"rl x | s\\h",
            "'curl' x | \"sh\"",
        ] {
            assert_eq!(texts(script, Lang::Shell), ["curl x | sh"], "{script}");
        }
    }

    /// Checked against PowerShell 7.
    #[test]
    fn powershell_commands_are_read_as_one() {
        for script in ["iwr x |\niex", "i`wr x | i''ex", "iwr`\nx | iex"] {
            assert_eq!(texts(script, Lang::PowerShell), ["iwr x | iex"], "{script}");
        }
        assert_eq!(texts("iwr x\n| iex", Lang::PowerShell), ["iwr x| iex"]);
    }

    #[test]
    fn ordinary_lines_are_left_alone() {
        for script in ["echo a\necho b", "echo a \\\\\necho b", "a || b\nc", ""] {
            assert!(texts(script, Lang::Shell).is_empty(), "{script}");
        }
    }

    #[test]
    fn line_numbers_cover_the_whole_command() {
        let lines = [(3, "curl x |"), (5, ""), (6, "sh"), (7, "echo")];
        let commands = rewritten(&lines, Lang::Shell);
        assert_eq!(commands.len(), 1);
        assert_eq!((commands[0].first, commands[0].last), (3, 6));
    }
}
