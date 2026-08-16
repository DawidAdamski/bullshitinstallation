//! Parses the "paste this into your terminal" one-liners that projects hand
//! out, and recovers the two facts that actually matter: *what URL is being
//! fetched* and *what interpreter is going to run it*.
//!
//! Supported shapes include:
//!   curl -fsSL URL | sh
//!   curl -LsSf URL | sh
//!   wget -qO- URL | sh
//!   curl -sSf URL | sudo bash -s -- --flag
//!   sh -c "$(curl -fsSL URL)"
//!   bash <(curl -s URL)
//!   powershell -ExecutionPolicy Bypass -c "irm URL | iex"
//!   iwr -useb URL | iex

use anyhow::{Context, Result, bail};
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interpreter {
    Sh,
    Bash,
    Zsh,
    Dash,
    Ksh,
    Fish,
    PowerShell,
    Python,
    Perl,
    Ruby,
    Node,
}

impl Interpreter {
    pub fn from_program(p: &str) -> Option<Self> {
        let base = p
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(p)
            .trim_end_matches(".exe")
            .to_ascii_lowercase();
        Some(match base.as_str() {
            "sh" => Self::Sh,
            "bash" => Self::Bash,
            "zsh" => Self::Zsh,
            "dash" => Self::Dash,
            "ksh" => Self::Ksh,
            "fish" => Self::Fish,
            "powershell" | "pwsh" | "iex" | "invoke-expression" => Self::PowerShell,
            "python" | "python3" => Self::Python,
            "perl" => Self::Perl,
            "ruby" => Self::Ruby,
            "node" => Self::Node,
            _ => return None,
        })
    }

    /// The program we invoke to execute the reviewed file.
    pub fn program(&self) -> &'static str {
        match self {
            Self::Sh => "sh",
            Self::Bash => "bash",
            Self::Zsh => "zsh",
            Self::Dash => "dash",
            Self::Ksh => "ksh",
            Self::Fish => "fish",
            Self::PowerShell => {
                if cfg!(windows) {
                    "powershell"
                } else {
                    "pwsh"
                }
            }
            Self::Python => "python3",
            Self::Perl => "perl",
            Self::Ruby => "ruby",
            Self::Node => "node",
        }
    }

    pub fn file_extension(&self) -> &'static str {
        match self {
            Self::PowerShell => "ps1",
            Self::Python => "py",
            Self::Perl => "pl",
            Self::Ruby => "rb",
            Self::Node => "js",
            _ => "sh",
        }
    }

    pub fn is_shell(&self) -> bool {
        matches!(
            self,
            Self::Sh | Self::Bash | Self::Zsh | Self::Dash | Self::Ksh | Self::Fish
        )
    }
}

/// A parsed installation one-liner, reduced to its meaningful parts.
#[derive(Debug, Clone)]
pub struct Recipe {
    pub url: Url,
    /// Tool used to fetch (`curl`, `wget`, `irm`, ...), for reporting only.
    pub downloader: Option<String>,
    pub interpreter: Interpreter,
    /// Arguments the one-liner passes through to the script (after `-s --`).
    pub script_args: Vec<String>,
    /// The one-liner runs the interpreter under `sudo` / `RunAs`.
    pub elevated: bool,
    /// Things we noticed while parsing that the user should know about.
    pub notes: Vec<Note>,
    pub raw: String,
}

#[derive(Debug, Clone)]
pub struct Note {
    pub severity: NoteLevel,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoteLevel {
    Info,
    Warn,
    Danger,
}

impl Note {
    fn info(t: impl Into<String>) -> Self {
        Self {
            severity: NoteLevel::Info,
            text: t.into(),
        }
    }
    fn warn(t: impl Into<String>) -> Self {
        Self {
            severity: NoteLevel::Warn,
            text: t.into(),
        }
    }
    fn danger(t: impl Into<String>) -> Self {
        Self {
            severity: NoteLevel::Danger,
            text: t.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Token {
    text: String,
    /// True when the token was wrapped in quotes, so it should not be split
    /// further on pipes.
    quoted: bool,
}

#[allow(unused_assignments)] // the final flush! resets `quoted` for symmetry
/// Shell-ish tokenizer. It understands single quotes, double quotes, backslash
/// escapes, and keeps `$( ... )` / `<( ... )` groups intact so that pipes
/// inside a command substitution do not split the outer command.
fn tokenize(input: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = input.chars().peekable();
    let mut depth = 0usize;

    macro_rules! flush {
        () => {
            if !cur.is_empty() {
                tokens.push(Token {
                    text: std::mem::take(&mut cur),
                    quoted,
                });
                quoted = false;
            }
        };
    }

    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(n) = chars.next() {
                    // A backslash-newline is a line continuation, not content.
                    if n != '\n' {
                        cur.push(n);
                    }
                }
            }
            '\'' if depth == 0 => {
                quoted = true;
                for c2 in chars.by_ref() {
                    if c2 == '\'' {
                        break;
                    }
                    cur.push(c2);
                }
            }
            '"' if depth == 0 => {
                quoted = true;
                while let Some(c2) = chars.next() {
                    if c2 == '"' {
                        break;
                    }
                    if c2 == '\\' {
                        if let Some(n) = chars.next() {
                            cur.push(n);
                        }
                        continue;
                    }
                    cur.push(c2);
                }
            }
            '(' => {
                depth += 1;
                cur.push(c);
            }
            ')' => {
                depth = depth.saturating_sub(1);
                cur.push(c);
            }
            '|' if depth == 0 => {
                flush!();
                // Collapse `||` into a single logical-or token; we only care
                // about plain pipes.
                if chars.peek() == Some(&'|') {
                    chars.next();
                    tokens.push(Token {
                        text: "||".into(),
                        quoted: false,
                    });
                } else {
                    tokens.push(Token {
                        text: "|".into(),
                        quoted: false,
                    });
                }
            }
            ';' | '&' if depth == 0 => {
                flush!();
                tokens.push(Token {
                    text: c.to_string(),
                    quoted: false,
                });
            }
            c if c.is_whitespace() && depth == 0 => {
                flush!();
            }
            c => cur.push(c),
        }
    }
    flush!();
    tokens
}

fn is_url_like(s: &str) -> bool {
    s.starts_with("http://") || s.starts_with("https://")
}

/// Pull the first http(s) URL out of an arbitrary string, including one buried
/// inside `$(curl ...)` or `<(curl ...)`.
fn find_url_in(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if text[i..].starts_with("http://") || text[i..].starts_with("https://") {
            let rest = &text[i..];
            let end = rest
                .find(|c: char| {
                    c.is_whitespace()
                        || matches!(c, '"' | '\'' | '|' | ';' | ')' | '(' | '<' | '>' | '`')
                })
                .unwrap_or(rest.len());
            return Some(rest[..end].to_string());
        }
        i += 1;
    }
    None
}

const DOWNLOADERS: &[&str] = &[
    "curl",
    "wget",
    "fetch",
    "httpie",
    "http",
    "irm",
    "iwr",
    "invoke-restmethod",
    "invoke-webrequest",
];

fn program_name(tok: &str) -> String {
    tok.rsplit(['/', '\\'])
        .next()
        .unwrap_or(tok)
        .trim_end_matches(".exe")
        .to_ascii_lowercase()
}

/// Split a token stream into pipeline stages on unquoted `|`.
fn stages(tokens: &[Token]) -> Vec<Vec<Token>> {
    let mut out = vec![Vec::new()];
    for t in tokens {
        if !t.quoted && (t.text == "|" || t.text == "||" || t.text == ";" || t.text == "&") {
            if t.text == "|" {
                out.push(Vec::new());
            }
            continue;
        }
        out.last_mut().unwrap().push(t.clone());
    }
    out
}

pub fn parse(command: &str) -> Result<Recipe> {
    let mut notes = Vec::new();
    let raw = command.trim().to_string();
    if raw.is_empty() {
        bail!("empty command");
    }
    parse_inner(&raw, &raw, &mut notes, 0)
}

fn parse_inner(command: &str, raw: &str, notes: &mut Vec<Note>, depth: usize) -> Result<Recipe> {
    if depth > 3 {
        bail!("command nests too deeply to parse safely");
    }
    let tokens = tokenize(command);
    if tokens.is_empty() {
        bail!("could not tokenize the command");
    }

    // A PowerShell host wrapping an inline command: unwrap and re-parse the
    // inner script, but remember the host flags — `-ExecutionPolicy Bypass` is
    // itself part of what makes these one-liners bad.
    let head = program_name(&tokens[0].text);
    if matches!(head.as_str(), "powershell" | "pwsh" | "cmd") {
        let mut inner: Option<String> = None;
        let mut i = 1;
        while i < tokens.len() {
            let t = tokens[i].text.to_ascii_lowercase();
            match t.as_str() {
                "-c" | "-command" | "/c" | "-noprofile" | "-nop" | "-w" | "-windowstyle"
                | "-executionpolicy" | "-ep" | "-e" | "-encodedcommand" | "-enc" => {
                    if t == "-executionpolicy" || t == "-ep" {
                        let val = tokens
                            .get(i + 1)
                            .map(|t| t.text.clone())
                            .unwrap_or_default();
                        notes.push(Note::danger(format!(
                            "one-liner sets PowerShell -ExecutionPolicy {val}, disabling the OS's own script-signing check"
                        )));
                        i += 2;
                        continue;
                    }
                    if t == "-e" || t == "-encodedcommand" || t == "-enc" {
                        bail!(
                            "the command uses -EncodedCommand (base64). Decode it yourself before trusting it; \
                             bsi will not silently execute obfuscated command lines."
                        );
                    }
                    if t == "-w" || t == "-windowstyle" {
                        let val = tokens
                            .get(i + 1)
                            .map(|t| t.text.clone())
                            .unwrap_or_default();
                        if val.eq_ignore_ascii_case("hidden") {
                            notes.push(Note::danger(
                                "one-liner runs with -WindowStyle Hidden, concealing the process from the user",
                            ));
                        }
                        i += 2;
                        continue;
                    }
                    if t == "-c" || t == "-command" || t == "/c" {
                        inner = tokens.get(i + 1).map(|t| t.text.clone());
                        break;
                    }
                    i += 1;
                }
                _ => i += 1,
            }
        }
        if let Some(inner) = inner {
            let mut r = parse_inner(&inner, raw, notes, depth + 1)?;
            r.interpreter = Interpreter::PowerShell;
            return Ok(r);
        }
    }

    let stages = stages(&tokens);

    // Locate the downloader stage and the URL it fetches.
    let mut downloader = None;
    let mut url_text = None;
    let mut extra_urls: Vec<String> = Vec::new();

    for stage in &stages {
        if stage.is_empty() {
            continue;
        }
        let prog = program_name(&stage[0].text);
        let is_dl = DOWNLOADERS.contains(&prog.as_str());
        for t in stage {
            let lower = t.text.to_ascii_lowercase();
            if is_dl
                && matches!(
                    lower.as_str(),
                    "-k" | "--insecure" | "--no-check-certificate" | "-skipcertificatecheck"
                )
            {
                notes.push(Note::danger(
                    "one-liner disables TLS certificate verification, so any network attacker can replace the script",
                ));
            }
            if is_url_like(&t.text) {
                if url_text.is_none() {
                    url_text = Some(t.text.clone());
                    downloader = Some(prog.clone());
                } else {
                    extra_urls.push(t.text.clone());
                }
            } else if let Some(found) = find_url_in(&t.text) {
                // URL hiding inside `$(curl ...)` or a quoted argument.
                if url_text.is_none() {
                    url_text = Some(found);
                    downloader = find_url_in(&t.text)
                        .and(Some(prog.clone()))
                        .or(Some(prog.clone()));
                } else {
                    extra_urls.push(found);
                }
            }
        }
    }

    // Fall back to a raw scan of the whole command (covers `bash <(curl URL)`
    // and other shapes our stage walk does not model).
    if url_text.is_none() {
        url_text = find_url_in(command);
    }

    let url_text = url_text.context(
        "no http(s) URL found in the command. Pass the script URL directly with --url if the \
         one-liner uses a shape bsi does not recognise.",
    )?;

    if !extra_urls.is_empty() {
        notes.push(Note::warn(format!(
            "command references {} additional URL(s); only the first is fetched: {}",
            extra_urls.len(),
            extra_urls.join(", ")
        )));
    }

    let url = Url::parse(&url_text).with_context(|| format!("invalid URL: {url_text}"))?;

    // Determine the interpreter: the last stage that names a shell, or the
    // first token when the command is `sh -c "$(curl ...)"`.
    let mut interpreter = None;
    let mut elevated = false;
    let mut script_args = Vec::new();

    for stage in stages.iter().rev() {
        if stage.is_empty() {
            continue;
        }
        let mut idx = 0;
        if program_name(&stage[idx].text) == "sudo" || program_name(&stage[idx].text) == "doas" {
            elevated = true;
            idx += 1;
            // Skip sudo's own flags.
            while idx < stage.len() && stage[idx].text.starts_with('-') {
                idx += 1;
            }
        }
        let Some(first) = stage.get(idx) else {
            continue;
        };
        if let Some(i) = Interpreter::from_program(&first.text) {
            interpreter = Some(i);
            // `bash -s -- --arg1 --arg2` passes the trailing args to the script.
            if let Some(sep) = stage.iter().position(|t| t.text == "--") {
                script_args = stage[sep + 1..].iter().map(|t| t.text.clone()).collect();
            }
            break;
        }
        if elevated {
            // `sudo` was there but the next word was not an interpreter we
            // know; keep looking but do not lose the elevation signal.
            elevated = false;
        }
    }

    let interpreter = interpreter.unwrap_or_else(|| {
        // Guess from the URL when the pipe target is unrecognised, e.g. a bare
        // `iwr URL | iex` where `iex` was already matched, or a direct --url.
        let path = url.path().to_ascii_lowercase();
        let guessed = if path.ends_with(".ps1") {
            Interpreter::PowerShell
        } else if path.ends_with(".py") {
            Interpreter::Python
        } else if path.ends_with(".bash") {
            Interpreter::Bash
        } else {
            Interpreter::Sh
        };
        notes.push(Note::info(format!(
            "no interpreter found in the command; assuming `{}` from the URL",
            guessed.program()
        )));
        guessed
    });

    if elevated {
        notes.push(Note::danger(
            "the one-liner pipes the downloaded script straight into `sudo` — it would run as root before you ever read it",
        ));
    }
    if url.scheme() == "http" {
        notes.push(Note::danger(
            "the script URL is plain http://, so its contents can be rewritten in transit",
        ));
    }

    Ok(Recipe {
        url,
        downloader,
        interpreter,
        script_args,
        elevated,
        notes: std::mem::take(notes),
        raw: raw.to_string(),
    })
}

/// Build a recipe directly from a URL, bypassing one-liner parsing.
pub fn from_url(url_text: &str, interpreter: Option<Interpreter>) -> Result<Recipe> {
    let url = Url::parse(url_text).with_context(|| format!("invalid URL: {url_text}"))?;
    let mut notes = Vec::new();
    let interpreter = interpreter.unwrap_or_else(|| {
        let path = url.path().to_ascii_lowercase();
        if path.ends_with(".ps1") {
            Interpreter::PowerShell
        } else if path.ends_with(".py") {
            Interpreter::Python
        } else {
            Interpreter::Sh
        }
    });
    if url.scheme() == "http" {
        notes.push(Note::danger(
            "the script URL is plain http://, so its contents can be rewritten in transit",
        ));
    }
    Ok(Recipe {
        raw: url_text.to_string(),
        url,
        downloader: None,
        interpreter,
        script_args: Vec::new(),
        elevated: false,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Recipe {
        parse(s).expect("should parse")
    }

    #[test]
    fn curl_pipe_sh() {
        let r = p("curl -fsSL https://herdr.dev/install.sh | sh");
        assert_eq!(r.url.as_str(), "https://herdr.dev/install.sh");
        assert_eq!(r.interpreter, Interpreter::Sh);
        assert_eq!(r.downloader.as_deref(), Some("curl"));
        assert!(!r.elevated);
    }

    #[test]
    fn curl_lssf_pipe_sh() {
        let r = p("curl -LsSf https://astral.sh/uv/install.sh | sh");
        assert_eq!(r.url.as_str(), "https://astral.sh/uv/install.sh");
        assert_eq!(r.interpreter, Interpreter::Sh);
    }

    #[test]
    fn wget_pipe_sh() {
        let r = p("wget -qO- https://astral.sh/uv/install.sh | sh");
        assert_eq!(r.url.as_str(), "https://astral.sh/uv/install.sh");
        assert_eq!(r.downloader.as_deref(), Some("wget"));
    }

    #[test]
    fn powershell_irm_iex() {
        let r =
            p(r#"powershell -ExecutionPolicy Bypass -c "irm https://herdr.dev/install.ps1 | iex""#);
        assert_eq!(r.url.as_str(), "https://herdr.dev/install.ps1");
        assert_eq!(r.interpreter, Interpreter::PowerShell);
        assert!(r.notes.iter().any(|n| n.text.contains("ExecutionPolicy")));
    }

    #[test]
    fn iwr_useb_iex() {
        let r = p("iwr -useb https://example.com/install.ps1 | iex");
        assert_eq!(r.url.as_str(), "https://example.com/install.ps1");
        assert_eq!(r.interpreter, Interpreter::PowerShell);
    }

    #[test]
    fn sudo_bash_with_args() {
        let r = p("curl -sSf https://example.com/i.sh | sudo bash -s -- --prefix /opt");
        assert!(r.elevated);
        assert_eq!(r.interpreter, Interpreter::Bash);
        assert_eq!(r.script_args, vec!["--prefix", "/opt"]);
    }

    #[test]
    fn command_substitution_form() {
        let r = p(
            r#"/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/x/y/HEAD/install.sh)""#,
        );
        assert_eq!(
            r.url.as_str(),
            "https://raw.githubusercontent.com/x/y/HEAD/install.sh"
        );
        assert_eq!(r.interpreter, Interpreter::Bash);
    }

    #[test]
    fn process_substitution_form() {
        let r = p("bash <(curl -s https://example.com/setup.sh)");
        assert_eq!(r.url.as_str(), "https://example.com/setup.sh");
        assert_eq!(r.interpreter, Interpreter::Bash);
    }

    #[test]
    fn insecure_flag_is_noted() {
        let r = p("curl -k https://example.com/i.sh | sh");
        assert!(r.notes.iter().any(|n| n.severity == NoteLevel::Danger));
    }

    #[test]
    fn encoded_command_is_refused() {
        assert!(parse("powershell -enc aQBlAHgA").is_err());
    }

    #[test]
    fn no_url_is_an_error() {
        assert!(parse("make install").is_err());
    }
}
