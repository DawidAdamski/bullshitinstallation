//! Checks on the *shape* of a script, as opposed to the per-line pattern rules
//! in [`super::rules`]. Each check looks for one thing and returns at most one
//! finding.

use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::BTreeSet;

use super::{Category, Endpoint, Finding, Hit, Lang, LineKind, Script, Severity, finding};
use crate::ui;

const MAX_LINE_CHARS: usize = 1000;
const HIDDEN_TAIL_BLANK_LINES: usize = 30;

/// Their presence means the script checks something it downloads.
const VERIFICATION_COMMANDS: &[&str] = &[
    "sha256sum",
    "shasum",
    "Get-FileHash",
    "sha256 -c",
    "openssl dgst",
    "gpg --verify",
    "minisign",
    "cosign verify",
];

static B64_BLOB_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"[A-Za-z0-9+/]{180,}={0,2}").unwrap());

static SECRET_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9]{32,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|AIza[0-9A-Za-z\-_]{35})",
    )
    .unwrap()
});

/// A variable that receives the output of a download.
static DOWNLOADED_TEXT_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"\b(\w+)="?(?:\$\(|`)\s*(?:curl|wget|fetch)\b"#).unwrap());

/// A variable whose content is run by a shell.
static RUN_VARIABLE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?:echo|printf)\b[^|]*\$\{?(\w+)\}?["']?\s*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|(?:\beval|sh\s+-c)\s+["']?\$\{?(\w+)"#,
    )
    .unwrap()
});

/// Checks on the text of the script itself.
pub(super) fn check_text(script: &Script, valid_utf8: bool) -> Vec<Finding> {
    [
        invalid_utf8(valid_utf8),
        terminal_escapes(script),
        invisible_unicode(script),
        long_lines(script),
        encoded_blobs(script),
        hidden_tail(script),
        downloaded_text_is_run(script),
        mixed_line_endings(script),
        html_page(script),
        hardcoded_secrets(script),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// Checks on where the script downloads from.
pub(super) fn check_endpoints(
    script: &Script,
    endpoints: &[Endpoint],
    source_host: Option<&str>,
) -> Vec<Finding> {
    [
        bare_ip(endpoints),
        plain_http(endpoints),
        url_shortener(endpoints),
        source_host.and_then(|source| third_party_hosts(endpoints, source)),
        unverified_downloads(script, endpoints),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// Combinations of pattern rules. Individually these are common; together they
/// are worth escalating.
pub(super) fn check_combinations(rule_findings: &[Finding]) -> Vec<Finding> {
    [
        credential_upload(rule_findings),
        privileged_binary(rule_findings),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// Decoded data only hides code if something runs it, and those two steps are
/// rarely on the same line.
pub(super) fn decoded_code(rule_findings: &[Finding], runs_text: Vec<Hit>) -> Option<Finding> {
    if !has_any(rule_findings, &["PS026"]) {
        return None;
    }
    finding(
        "GEN018",
        Severity::Critical,
        Category::Obfuscation,
        "Decodes data and can run it as code",
        "The script decodes base64 and also has a way to execute text or write it to a program file. Together that is how a hidden payload is started. Decode the data before approving.",
        runs_text,
    )
}

// -------------------------------------------------------------------- text

/// Something is being smuggled, or the server sent us a binary. Either way
/// this is not a script a human reviewed.
fn invalid_utf8(valid_utf8: bool) -> Option<Finding> {
    if valid_utf8 {
        return None;
    }
    finding(
        "GEN001",
        Severity::High,
        Category::Obfuscation,
        "File is not valid UTF-8",
        "A text script should decode cleanly. Invalid bytes either hide content from review tools or mean the server sent something other than a script.",
        vec![Hit::whole_file("invalid byte sequence in downloaded file")],
    )
}

/// A script containing escape sequences can overwrite what your terminal
/// already printed — including this tool's own output — or hide lines entirely
/// when you `cat` the file.
fn terminal_escapes(script: &Script) -> Option<Finding> {
    // ESC itself is below 0x20, so this covers escape sequences too.
    let is_control = |c: char| u32::from(c) < 0x20 && c != '\t';
    finding(
        "GEN002",
        Severity::Critical,
        Category::Obfuscation,
        "Contains terminal control/escape characters",
        "Escape sequences let a file rewrite your terminal display, so what you see when you `cat` it is not what runs. There is no legitimate reason for these in an install script.",
        lines_containing(script, is_control),
    )
}

/// Bidirectional and invisible Unicode ("Trojan Source"): reorders how the
/// source reads without changing how it executes.
fn invisible_unicode(script: &Script) -> Option<Finding> {
    let is_invisible = |c: char| {
        matches!(c,
            '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}')
    };
    finding(
        "GEN003",
        Severity::Critical,
        Category::Obfuscation,
        "Contains bidirectional or invisible Unicode characters",
        "These characters make the code read differently to a human than it executes. This is the 'Trojan Source' technique.",
        lines_containing(script, is_invisible),
    )
}

/// Minified or generated content nobody reviewed.
fn long_lines(script: &Script) -> Option<Finding> {
    let hits = script
        .numbered_lines()
        .map(|(line, text)| (line, text.chars().count()))
        .filter(|&(_, length)| length > MAX_LINE_CHARS)
        .map(|(line, length)| Hit {
            line,
            text: format!("line is {length} characters long"),
        })
        .collect();
    finding(
        "GEN004",
        Severity::High,
        Category::Obfuscation,
        "Contains extremely long lines",
        "Lines this long are not written by hand. They usually hold packed or generated code that no reviewer has read.",
        hits,
    )
}

fn encoded_blobs(script: &Script) -> Option<Finding> {
    let hits = script
        .numbered_lines()
        .filter_map(|(line, text)| {
            let blob = B64_BLOB_RE.find(text)?;
            Some(Hit {
                line,
                text: format!("{}-character encoded blob", blob.len()),
            })
        })
        .collect();
    finding(
        "GEN005",
        Severity::High,
        Category::Obfuscation,
        "Contains a large encoded blob",
        "A long base64 run embedded in an install script is a payload. Decode it and review it before approving.",
        hits,
    )
}

/// `x=$(curl https://...)` and later `echo "$x" | sh`: the same as piping the
/// download into a shell, in two steps.
fn downloaded_text_is_run(script: &Script) -> Option<Finding> {
    if script.lang != Lang::Shell {
        return None;
    }
    let downloads: BTreeSet<&str> = script
        .lines_of(LineKind::Code)
        .flat_map(|(_, text)| DOWNLOADED_TEXT_RE.captures_iter(text))
        .filter_map(|found| Some(found.get(1)?.as_str()))
        .collect();
    let hits = script
        .lines_of(LineKind::Code)
        .filter(|(_, text)| {
            let mut uses = RUN_VARIABLE_RE.captures_iter(text);
            uses.any(|found| {
                let name = found.iter().skip(1).flatten().next();
                name.is_some_and(|name| downloads.contains(name.as_str()))
            })
        })
        .map(|(line, text)| Hit {
            line,
            text: text.trim().to_string(),
        })
        .collect();
    finding(
        "GEN019",
        Severity::Critical,
        Category::Obfuscation,
        "Downloads another script into a variable and runs it",
        "The script you are reviewing fetches a second script and executes it unseen. Reviewing this file gives you no assurance about what actually runs.",
        hits,
    )
}

/// Content hidden far below the visible end of the file.
fn hidden_tail(script: &Script) -> Option<Finding> {
    finding(
        "GEN006",
        Severity::High,
        Category::Obfuscation,
        "Code appears after a large block of blank lines",
        "Padding pushes content out of view for anyone who skims the top of the file. Scroll to the end before approving.",
        find_hidden_tail(script).into_iter().collect(),
    )
}

/// Find the first real content that follows a long run of blank lines.
fn find_hidden_tail(script: &Script) -> Option<Hit> {
    let mut blanks = 0;
    for (line, text) in script.numbered_lines() {
        if text.trim().is_empty() {
            blanks += 1;
            continue;
        }
        if blanks >= HIDDEN_TAIL_BLANK_LINES {
            let content = ui::truncate(text.trim(), 80);
            return Some(Hit {
                line,
                text: format!("{blanks} blank lines, then: {content}"),
            });
        }
        blanks = 0;
    }
    None
}

/// Mixed line endings sometimes indicate the file was assembled from parts.
fn mixed_line_endings(script: &Script) -> Option<Finding> {
    let crlf = script.text.matches("\r\n").count();
    let is_mixed = crlf > 0 && crlf < script.lines.len().saturating_sub(1);
    if !is_mixed || script.lang != Lang::Shell {
        return None;
    }
    finding(
        "GEN007",
        Severity::Low,
        Category::Integrity,
        "Mixed line endings",
        "Some lines end CRLF and others LF, which suggests the file was concatenated from more than one source.",
        vec![Hit::whole_file(format!(
            "{crlf} CRLF line ending(s) in an otherwise LF file"
        ))],
    )
}

fn html_page(script: &Script) -> Option<Finding> {
    let head: String = script.text.chars().take(400).collect();
    let head = head.to_ascii_lowercase();
    if !head.contains("<!doctype html") && !head.contains("<html") {
        return None;
    }
    finding(
        "GEN008",
        Severity::Critical,
        Category::Integrity,
        "Server returned an HTML page, not a script",
        "You are about to execute a web page. This usually means the URL is wrong, the file moved, or a captive portal/proxy intercepted the request.",
        vec![Hit {
            line: 1,
            text: ui::truncate(script.lines.first().unwrap_or(&""), 100),
        }],
    )
}

fn hardcoded_secrets(script: &Script) -> Option<Finding> {
    let hits = script
        .numbered_lines()
        .filter(|(_, text)| SECRET_RE.is_match(text))
        .map(|(line, _)| Hit {
            line,
            text: "possible credential redacted".into(),
        })
        .collect();
    finding(
        "GEN013",
        Severity::Medium,
        Category::Credentials,
        "Contains something shaped like an API key or private key",
        "Either a secret was committed by mistake, or the script authenticates to somewhere you were not told about.",
        hits,
    )
}

/// Lines with a matching character, sanitised so they are safe to print.
fn lines_containing(script: &Script, matches: impl Fn(char) -> bool) -> Vec<Hit> {
    script
        .numbered_lines()
        .filter(|(_, text)| text.chars().any(&matches))
        .map(|(line, text)| Hit {
            line,
            text: ui::sanitize(text.trim()),
        })
        .collect()
}

// --------------------------------------------------------------- endpoints

fn bare_ip(endpoints: &[Endpoint]) -> Option<Finding> {
    finding(
        "GEN009",
        Severity::High,
        Category::Network,
        "Downloads from a bare IP address",
        "A raw IP has no certificate identity you can reason about and no owner you can look up. Legitimate distribution uses a domain name.",
        endpoint_hits(endpoints, |e| e.is_ip),
    )
}

fn plain_http(endpoints: &[Endpoint]) -> Option<Finding> {
    finding(
        "GEN010",
        Severity::High,
        Category::Transport,
        "Fetches over plain HTTP",
        "Anything downloaded over http:// can be replaced in transit by anyone on the network path.",
        endpoint_hits(endpoints, |e| e.scheme == "http"),
    )
}

fn url_shortener(endpoints: &[Endpoint]) -> Option<Finding> {
    finding(
        "GEN011",
        Severity::Medium,
        Category::Network,
        "Uses a URL shortener",
        "A shortened link hides the real destination and can be repointed after you approve the script.",
        endpoint_hits(endpoints, |e| e.is_shortener),
    )
}

/// The script pulls from somewhere other than where it came from.
fn third_party_hosts(endpoints: &[Endpoint], source: &str) -> Option<Finding> {
    let is_third_party =
        |e: &Endpoint| !e.host.is_empty() && e.host != source && !same_site(&e.host, source);
    let hosts: BTreeSet<&str> = endpoints
        .iter()
        .filter(|e| is_third_party(e))
        .map(|e| e.host.as_str())
        .collect();
    let hosts = hosts.into_iter().collect::<Vec<_>>().join(", ");
    finding(
        "GEN012",
        Severity::Medium,
        Category::SupplyChain,
        "Downloads from hosts other than the install URL",
        &format!(
            "Trusting {source} does not mean trusting {hosts}. Each additional host is a separate party that can change what you install."
        ),
        endpoint_hits(endpoints, is_third_party),
    )
}

/// `cdn.example.com` and `example.com` count as the same party; `evil.com`
/// does not. Deliberately naive — it errs toward reporting.
fn same_site(a: &str, b: &str) -> bool {
    let ta: Vec<&str> = a.rsplit('.').take(2).collect();
    let tb: Vec<&str> = b.rsplit('.').take(2).collect();
    ta == tb && ta.len() == 2
}

/// A missing checksum is not a vulnerability by itself, but it means a
/// compromised mirror would go unnoticed.
fn unverified_downloads(script: &Script, endpoints: &[Endpoint]) -> Option<Finding> {
    let verifies = VERIFICATION_COMMANDS
        .iter()
        .any(|command| script.text.contains(command));
    if verifies || endpoints.is_empty() {
        return None;
    }
    finding(
        "GEN016",
        Severity::Low,
        Category::SupplyChain,
        "Script does not verify what it downloads",
        "It fetches remote content but never checks a hash or signature, so a compromised CDN or mirror would go unnoticed.",
        vec![Hit::whole_file(format!(
            "{} remote endpoint(s), no checksum or signature check found",
            endpoints.len()
        ))],
    )
}

fn endpoint_hits(endpoints: &[Endpoint], matches: impl Fn(&Endpoint) -> bool) -> Vec<Hit> {
    endpoints
        .iter()
        .filter(|e| matches(e))
        .map(|e| Hit {
            line: e.line,
            text: e.url.clone(),
        })
        .collect()
}

// ------------------------------------------------------------ combinations

/// The shape of a credential stealer.
fn credential_upload(rule_findings: &[Finding]) -> Option<Finding> {
    let reads_secrets = has_any(rule_findings, &["SH014", "PS013", "PS012"]);
    let uploads = has_any(rule_findings, &["SH015", "PS018"]);
    if !reads_secrets || !uploads {
        return None;
    }
    finding(
        "GEN014",
        Severity::Critical,
        Category::Exfiltration,
        "Reads credential files and sends data to the network",
        "The script both touches secret material and has a way to upload it. Treat this as credential theft until proven otherwise.",
        vec![Hit::whole_file(
            "credential access + network upload in the same script",
        )],
    )
}

fn privileged_binary(rule_findings: &[Finding]) -> Option<Finding> {
    let downloads_binary = has_any(rule_findings, &["SH032"]);
    let elevates = has_any(rule_findings, &["SH002", "PS011"]);
    if !downloads_binary || !elevates {
        return None;
    }
    finding(
        "GEN015",
        Severity::High,
        Category::SupplyChain,
        "Fetches an executable and runs privileged commands",
        "The binary this pulls down is the code that actually runs, and it is not visible in this review. Check that its own checksum is verified below.",
        vec![Hit::whole_file(
            "downloads executable + uses elevated privileges",
        )],
    )
}

fn has_any(findings: &[Finding], ids: &[&str]) -> bool {
    findings.iter().any(|f| ids.contains(&f.id.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_site_subdomains_are_not_third_party() {
        assert!(same_site("cdn.example.com", "example.com"));
        assert!(!same_site("evil.com", "example.com"));
    }
}
