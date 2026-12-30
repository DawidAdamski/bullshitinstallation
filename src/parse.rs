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
use once_cell::sync::Lazy;
use regex::Regex;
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
    let start = ["http://", "https://"]
        .iter()
        .filter_map(|scheme| text.find(scheme))
        .min()?;
    let url = text[start..]
        .split(|c: char| {
            c.is_whitespace() || matches!(c, '"' | '\'' | '|' | ';' | ')' | '(' | '<' | '>' | '`')
        })
        .next()?;
    Some(url.to_string())
}

static BARE_ADDRESS_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?i)\b(?:curl|wget|irm|iwr|invoke-restmethod|invoke-webrequest)\s+(?:-\S+\s+)*["']?((?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:/[^\s"'`|;()<>]*)?)"#,
    )
    .unwrap()
});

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
    if let Some(inner) = unwrap_powershell(&tokens, notes)? {
        let mut recipe = parse_inner(&inner, raw, notes, depth + 1)?;
        recipe.interpreter = Interpreter::PowerShell;
        return Ok(recipe);
    }

    let stages = stages(&tokens);
    let (url, downloader) = find_download(&stages, command, notes)?;
    let target = find_target(&stages);
    let interpreter = target
        .interpreter
        .unwrap_or_else(|| guess_interpreter(&url, notes));

    if target.elevated {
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
        script_args: target.script_args,
        elevated: target.elevated,
        notes: std::mem::take(notes),
        raw: raw.to_string(),
    })
}

/// If the command is a PowerShell host wrapping an inline command, return that
/// inner command. The host flags are noted on the way, because
/// `-ExecutionPolicy Bypass` is itself part of what makes these one-liners bad.
fn unwrap_powershell(tokens: &[Token], notes: &mut Vec<Note>) -> Result<Option<String>> {
    let host = program_name(&tokens[0].text);
    if !matches!(host.as_str(), "powershell" | "pwsh" | "cmd") {
        return Ok(None);
    }
    let mut i = 1;
    while let Some(flag) = tokens.get(i) {
        let value = tokens.get(i + 1).map(|t| t.text.as_str());
        match flag.text.to_ascii_lowercase().as_str() {
            "-c" | "-command" | "/c" => return Ok(value.map(str::to_string)),
            "-e" | "-enc" | "-encodedcommand" => bail!(
                "the command uses -EncodedCommand (base64). Decode it yourself before trusting it; \
                 bsi will not silently execute obfuscated command lines."
            ),
            "-ep" | "-executionpolicy" => {
                notes.push(Note::danger(format!(
                    "one-liner sets PowerShell -ExecutionPolicy {}, disabling the OS's own script-signing check",
                    value.unwrap_or_default()
                )));
                i += 2;
            }
            "-w" | "-windowstyle" => {
                if value.is_some_and(|v| v.eq_ignore_ascii_case("hidden")) {
                    notes.push(Note::danger(
                        "one-liner runs with -WindowStyle Hidden, concealing the process from the user",
                    ));
                }
                i += 2;
            }
            _ => i += 1,
        }
    }
    Ok(None)
}

/// Find the URL being fetched and the program that fetches it.
fn find_download(
    stages: &[Vec<Token>],
    command: &str,
    notes: &mut Vec<Note>,
) -> Result<(Url, Option<String>)> {
    let mut found: Vec<(String, String)> = Vec::new();
    for stage in stages.iter().filter(|s| !s.is_empty()) {
        let program = program_name(&stage[0].text);
        let is_downloader = DOWNLOADERS.contains(&program.as_str());
        for token in stage {
            if is_downloader && disables_tls(&token.text) {
                notes.push(Note::danger(
                    "one-liner disables TLS certificate verification, so any network attacker can replace the script",
                ));
            }
            if let Some(url) = token_url(&token.text) {
                found.push((url, program.clone()));
            }
        }
    }

    let mut found = found.into_iter();
    let (url_text, downloader) = match found.next() {
        Some((url, program)) => (url, Some(program)),
        // Fall back to a raw scan of the whole command, for shapes the stage
        // walk does not model.
        None => (find_url_in(command).or_else(|| find_bare_address(command, notes)).context(
            "no http(s) URL found in the command. Pass the script URL directly with --url if the \
             one-liner uses a shape bsi does not recognise.",
        )?, None),
    };

    let extra_urls: Vec<String> = found.map(|(url, _)| url).collect();
    if !extra_urls.is_empty() {
        notes.push(Note::warn(format!(
            "command references {} additional URL(s); only the first is fetched: {}",
            extra_urls.len(),
            extra_urls.join(", ")
        )));
    }

    let url = Url::parse(&url_text).with_context(|| format!("invalid URL: {url_text}"))?;
    Ok((url, downloader))
}

fn disables_tls(flag: &str) -> bool {
    matches!(
        flag.to_ascii_lowercase().as_str(),
        "-k" | "--insecure" | "--no-check-certificate" | "-skipcertificatecheck"
    )
}

/// An address without `https://`, as in `irm bun.sh/install.ps1 | iex`. Every
/// downloader starts with plain HTTP then, so that is what this returns.
fn find_bare_address(command: &str, notes: &mut Vec<Note>) -> Option<String> {
    let address = BARE_ADDRESS_RE.captures(command)?.get(1)?.as_str();
    notes.push(Note::warn(format!(
        "the address `{address}` does not say https://, so the download starts unencrypted"
    )));
    Some(format!("http://{address}"))
}

/// The URL a token is, or the one hiding inside it, as in `$(curl ...)`.
fn token_url(token: &str) -> Option<String> {
    if is_url_like(token) {
        return Some(token.to_string());
    }
    find_url_in(token)
}

/// What the downloaded script is handed to.
struct Target {
    interpreter: Option<Interpreter>,
    script_args: Vec<String>,
    elevated: bool,
}

/// Find the last stage that names an interpreter. For `sh -c "$(curl ...)"`
/// that is the only stage.
fn find_target(stages: &[Vec<Token>]) -> Target {
    let mut elevated = false;
    for stage in stages.iter().rev() {
        let (has_sudo, program) = skip_sudo(stage);
        elevated |= has_sudo;
        let Some(program) = program else {
            continue;
        };
        if let Some(interpreter) = Interpreter::from_program(&program.text) {
            return Target {
                interpreter: Some(interpreter),
                script_args: script_args(stage),
                elevated,
            };
        }
        // `sudo` ran something other than an interpreter, so it does not
        // elevate the script.
        elevated = false;
    }
    Target {
        interpreter: None,
        script_args: Vec::new(),
        elevated,
    }
}

/// Whether a stage starts with sudo, and the program it really runs.
fn skip_sudo(stage: &[Token]) -> (bool, Option<&Token>) {
    let Some(first) = stage.first() else {
        return (false, None);
    };
    if !matches!(program_name(&first.text).as_str(), "sudo" | "doas") {
        return (false, Some(first));
    }
    let program = stage[1..].iter().find(|t| !t.text.starts_with('-'));
    (true, program)
}

/// `bash -s -- --arg1 --arg2` passes the trailing arguments to the script.
fn script_args(stage: &[Token]) -> Vec<String> {
    stage
        .iter()
        .skip_while(|t| t.text != "--")
        .skip(1)
        .map(|t| t.text.clone())
        .collect()
}

/// Guess from the URL when the pipe target is unrecognised.
fn guess_interpreter(url: &Url, notes: &mut Vec<Note>) -> Interpreter {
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

    /// Both are the official commands, from the Bun and WinUtil websites.
    #[test]
    fn address_without_a_scheme_is_plain_http() {
        for (command, url) in [
            (
                r#"powershell -c "irm bun.sh/install.ps1|iex""#,
                "http://bun.sh/install.ps1",
            ),
            ("irm christitus.com/win | iex", "http://christitus.com/win"),
            ("curl -fsSL get.example.com | sh", "http://get.example.com/"),
        ] {
            let r = p(command);
            assert_eq!(r.url.as_str(), url);
            assert!(
                r.notes
                    .iter()
                    .any(|n| n.text.contains("does not say https://"))
            );
        }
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
    fn non_ascii_text_before_the_url_is_fine() {
        let r = p("„curl https://example.com/i.sh | sh");
        assert_eq!(r.url.as_str(), "https://example.com/i.sh");
        assert!(parse("zażółć").is_err());
    }

    #[test]
    fn no_url_is_an_error() {
        assert!(parse("make install").is_err());
    }
}
