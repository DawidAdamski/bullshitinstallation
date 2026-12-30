//! Which lines of a script are really comments?
//!
//! Rules skip comments, so calling a line a comment when the interpreter would
//! run it hides it from the scanner. A line that starts with `#` is ordinary
//! code inside a multi-line string or a here-document, and scripts can use
//! that on purpose. This tracks enough syntax to catch those cases. It is not
//! a parser, which is why the scan also reports dangerous commands in lines
//! that still count as comments.

use once_cell::sync::Lazy;
use regex::Regex;

use super::Lang;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LineKind {
    Code,
    Comment,
    /// Part of the `<# ... #>` help that opens a PowerShell script.
    Help,
}

/// What is still open when a line begins.
enum Open {
    Nothing,
    Quote(char),
    Heredoc {
        delimiter: String,
        /// `<<EOF` expands `$(...)` in its body, `<<'EOF'` does not.
        expands: bool,
    },
    /// The previous line ended in a line continuation.
    Continuation,
}

static HEREDOC_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"^<<-?[ \t]*(["'\\]?)([A-Za-z_][A-Za-z0-9_]*)["']?"#).unwrap());

/// Classify every line of a script, in order.
pub(super) fn classify(lines: &[&str], lang: Lang) -> Vec<LineKind> {
    let mut kinds = match lang {
        Lang::PowerShell => classify_help_header(lines),
        _ => Vec::new(),
    };
    let mut open = Open::Nothing;
    for line in &lines[kinds.len()..] {
        let looks_like_comment = looks_like_comment(line, lang);
        if looks_like_comment && !may_execute(line, &open, lang) {
            kinds.push(LineKind::Comment);
        } else {
            kinds.push(LineKind::Code);
        }
        let is_plain_comment = looks_like_comment && matches!(open, Open::Nothing);
        if !is_plain_comment && lang != Lang::Python {
            open = open_after(line, open, lang);
        }
    }
    kinds
}

/// Classify the comments and help blocks before the first line of code.
///
/// Later `<# ... #>` blocks count as code. Once code has started, telling a
/// real block from `<#` inside a string takes a full PowerShell parser, and
/// flagging an example in a comment is the cheaper mistake.
fn classify_help_header(lines: &[&str]) -> Vec<LineKind> {
    let mut kinds = Vec::new();
    let mut in_block = false;
    for line in lines {
        let text = line.trim_start();
        in_block |= text.starts_with("<#");
        if in_block {
            let after = line.split_once("#>").map(|(_, after)| after.trim());
            if after.is_some_and(|code| !code.is_empty()) {
                break;
            }
            in_block = after.is_none();
            kinds.push(LineKind::Help);
        } else if looks_like_comment(line, Lang::PowerShell) {
            kinds.push(LineKind::Comment);
        } else if text.is_empty() || text.starts_with("#Requires") {
            kinds.push(LineKind::Code);
        } else {
            break;
        }
    }
    kinds
}

fn looks_like_comment(line: &str, lang: Lang) -> bool {
    let text = line.trim_start();
    match lang {
        // `#>` may close a block comment, with code after it on the same line.
        Lang::PowerShell => {
            text.starts_with('#') && !text.starts_with("#Requires") && !text.starts_with("#>")
        }
        _ => text.starts_with('#') && !text.starts_with("#!"),
    }
}

/// Could a line starting with `#` run something, given what is open before it?
fn may_execute(line: &str, open: &Open, lang: Lang) -> bool {
    let substitutes = line.contains("$(") || (lang != Lang::PowerShell && line.contains('`'));
    match open {
        Open::Nothing => false,
        Open::Continuation => true,
        // Either something expands inside the string, or the string ends here
        // and code follows it.
        Open::Quote(quote) => line.contains(*quote) || (*quote == '"' && substitutes),
        Open::Heredoc { expands, .. } => *expands && substitutes,
    }
}

/// Does the line contain anything that ends a string or `${...}`, or expands
/// inside one? Without that, text in a string stays text.
pub(super) fn can_leave_string(line: &str) -> bool {
    line.contains(['"', '\'', '`', '}']) || line.contains("$(")
}

/// What is open after `line`, given what was open before it.
fn open_after(line: &str, open: Open, lang: Lang) -> Open {
    let mut quote = match open {
        Open::Heredoc { ref delimiter, .. } if line.trim() != delimiter => return open,
        Open::Heredoc { .. } => return Open::Nothing,
        Open::Quote(quote) => Some(quote),
        Open::Nothing | Open::Continuation => None,
    };
    let escape = if lang == Lang::PowerShell { '`' } else { '\\' };
    let mut heredoc = None;
    let mut after_space = false;
    let mut chars = line.char_indices();
    while let Some((i, c)) = chars.next() {
        match (quote, c) {
            (Some('\''), '\'') => quote = None,
            (Some('\''), _) => {}
            (_, c) if c == escape => {
                if chars.next().is_none() && quote.is_none() {
                    return Open::Continuation;
                }
            }
            (Some(open_quote), c) if c == open_quote => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'') => quote = Some(c),
            (None, '#') if after_space => break,
            (None, '<') if heredoc.is_none() && lang != Lang::PowerShell => {
                heredoc = heredoc_at(&line[i..]);
            }
            (None, _) => {}
        }
        after_space = c.is_whitespace();
    }
    match quote {
        Some(quote) => Open::Quote(quote),
        None => heredoc.unwrap_or(Open::Nothing),
    }
}

fn heredoc_at(text: &str) -> Option<Open> {
    let (_, [quote, delimiter]) = HEREDOC_RE.captures(text)?.extract();
    Some(Open::Heredoc {
        delimiter: delimiter.to_string(),
        expands: quote.is_empty(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The kind of the last line of `script`.
    fn last_kind(script: &str, lang: Lang) -> LineKind {
        let lines: Vec<&str> = script.lines().collect();
        let kinds = classify(&lines, lang);
        assert_eq!(kinds.len(), lines.len());
        *kinds.last().unwrap()
    }

    /// Checked against sh, bash, zsh and dash: all of them run `evil` here.
    #[test]
    fn shell_lines_that_only_look_like_comments_are_code() {
        for script in [
            "x=\"\n# $(evil)\"",
            "x=\"\n# `evil`\"",
            "x=\"\n# \"; evil",
            "x='\n# '; evil",
            "x='it\\'\ny='\n# '; evil",
            "cat <<EOF\n# $(evil)",
            "cat <<-EOF\n# `evil`",
            "echo a\\\n#b; evil",
        ] {
            assert_eq!(last_kind(script, Lang::Shell), LineKind::Code, "{script}");
        }
    }

    #[test]
    fn real_shell_comments_are_comments() {
        for script in [
            "echo ok\n# usage: \"$(curl x)\"",
            "x=\"a\nb\"\n# $(evil)",
            "echo \"it's\"\n# $(evil)",
            "echo don\\'t\n# $(evil)",
            "echo ok # don't\n# $(evil)",
            "# don't\n# $(evil)",
            "cat <<'EOF'\n# $(evil)",
            "cat <<EOF\nit's\nEOF\n# $(evil)",
            "x=${y#z}\n# $(evil)",
        ] {
            assert_eq!(
                last_kind(script, Lang::Shell),
                LineKind::Comment,
                "{script}"
            );
        }
    }

    #[test]
    fn powershell_strings_hide_nothing() {
        let kind = |script| last_kind(script, Lang::PowerShell);
        assert_eq!(kind("$x = \"\n# $(evil)\""), LineKind::Code);
        assert_eq!(kind("$x = '\n# '; evil"), LineKind::Code);
        assert_eq!(kind("$x = \"a`\"b\"\n# $(evil)"), LineKind::Comment);
    }
}
