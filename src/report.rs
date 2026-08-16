//! Rendering. Everything the user sees before they decide.
//!
//! Rule of thumb followed here: lead with the decision, then the evidence.
//! A reviewer who reads only the first screen should already know whether to
//! be worried.

use std::collections::BTreeMap;
use std::io::Write;

use crate::assess::{Assessment, PinState, Verdict};
use crate::fetch::{Consistency, Fetched, HttpMeta};
use crate::parse::Recipe;
use crate::scan::{Finding, ScanReport, Severity};
use crate::ui::{self, *};

pub fn severity_color(s: Severity, text: &str) -> String {
    match s {
        Severity::Critical => on_red(text),
        Severity::High => bold_red(text),
        Severity::Medium => yellow(text),
        Severity::Low => blue(text),
        Severity::Info => dim(text),
    }
}

fn severity_tag(s: Severity) -> String {
    severity_color(s, &format!(" {:<8} ", s.label()))
}

/// What we are about to do, before any network access.
pub fn print_plan(recipe: &Recipe) {
    println!("{}", heading("what this command actually does"));
    println!(
        "{}",
        field(
            "you pasted",
            &dim(&truncate(&recipe.raw, width().saturating_sub(20)))
        )
    );
    println!(
        "{}",
        field(
            "downloads",
            &format!(
                "{}{}",
                cyan(recipe.url.as_str()),
                recipe
                    .downloader
                    .as_deref()
                    .map(|d| dim(&format!("  (via {d})")))
                    .unwrap_or_default()
            )
        )
    );
    println!(
        "{}",
        field(
            "then runs it in",
            &format!(
                "{}{}",
                bold(recipe.interpreter.program()),
                if recipe.elevated {
                    red("  as root (sudo)")
                } else {
                    String::new()
                }
            )
        )
    );
    if !recipe.script_args.is_empty() {
        println!("{}", field("with arguments", &recipe.script_args.join(" ")));
    }
    println!(
        "{}",
        field(
            "instead, bsi will",
            "download it, hash it, read it, show you what it changes, and only then ask"
        )
    );
}

pub fn print_transfer(meta: &HttpMeta, fetched: &Fetched) {
    println!("{}", heading("transfer"));
    println!("{}", field("final URL", meta.final_url.as_str()));
    if !meta.redirects.is_empty() {
        for (i, r) in meta.redirects.iter().enumerate() {
            println!("{}", field(if i == 0 { "redirects" } else { "" }, &dim(r)));
        }
    }
    println!(
        "{}",
        field(
            "size",
            &format!(
                "{} ({} bytes)",
                bytes_human(fetched.bytes.len() as u64),
                fetched.bytes.len()
            )
        )
    );
    if let Some(ct) = &meta.content_type {
        println!("{}", field("content-type", ct));
    }
    if let Some(s) = &meta.server {
        println!("{}", field("server", s));
    }
    if let Some(lm) = &meta.last_modified {
        println!("{}", field("last-modified", lm));
    }
    let consistency = match &fetched.consistency {
        Consistency::Stable => green("identical across repeat fetches and across User-Agents"),
        Consistency::Skipped => dim("not checked (--no-cloaking-check)"),
        Consistency::Nondeterministic { .. } => {
            yellow("content changes between identical requests")
        }
        Consistency::Cloaked { .. } => on_red(" DIFFERENT CONTENT SERVED TO A BROWSER "),
    };
    println!("{}", field("consistency", &consistency));
}

pub fn print_integrity(a: &Assessment) {
    println!("{}", heading("integrity"));
    println!("{}", field("sha256", &bold(&a.integrity.sha256)));
    match (&a.integrity.expected, a.integrity.expected_matched) {
        (Some(_), Some(true)) => {
            println!(
                "{}",
                field("expected", &green("matches the digest you supplied"))
            )
        }
        (Some(e), Some(false)) => {
            println!("{}", field("expected", &red(e)));
            println!("{}", field("", &on_red(" MISMATCH ")));
        }
        _ => println!(
            "{}",
            field(
                "expected",
                &dim("none supplied — pass --sha256 <digest> to pin it")
            )
        ),
    }
    let pin = match &a.integrity.pin {
        PinState::Unpinned => dim("pin check skipped"),
        PinState::FirstUse => yellow("first time seen — approving will pin this digest"),
        PinState::Match { approvals, .. } => green(&format!(
            "unchanged since your last review ({approvals} prior approval(s))"
        )),
        PinState::Changed {
            previous_sha256, ..
        } => on_red(&format!(
            " CHANGED since you approved {}… ",
            &previous_sha256[..12.min(previous_sha256.len())]
        )),
    };
    println!("{}", field("your pin", &pin));
}

/// The behaviour summary: what the script touches, in plain language.
pub fn print_summary(scan: &ScanReport) {
    println!("{}", heading("what the script does"));
    println!(
        "{}",
        field(
            "language",
            &format!(
                "{} · {} lines{}",
                scan.lang.label(),
                scan.lines,
                scan.shebang
                    .as_deref()
                    .map(|s| format!(" · #!{s}"))
                    .unwrap_or_default()
            )
        )
    );

    let cats = scan.by_category();
    if cats.is_empty() {
        println!("{}", field("behaviour", &dim("nothing notable matched")));
    } else {
        for (i, (cat, sev, n)) in cats.iter().enumerate() {
            println!(
                "{}",
                field(
                    if i == 0 { "behaviour" } else { "" },
                    &format!(
                        "{} {} {}",
                        severity_color(*sev, "●"),
                        format_args!("{:<18}", cat.label()),
                        dim(&format!("{n} finding(s)"))
                    )
                )
            );
        }
    }

    if !scan.install_paths.is_empty() {
        for (i, p) in scan.install_paths.iter().take(8).enumerate() {
            println!("{}", field(if i == 0 { "writes to" } else { "" }, p));
        }
        if scan.install_paths.len() > 8 {
            println!(
                "{}",
                field(
                    "",
                    &dim(&format!("… and {} more", scan.install_paths.len() - 8))
                )
            );
        }
    }

    if !scan.endpoints.is_empty() {
        // Group by host so a script hitting one host 20 times reads as one row.
        let mut hosts: BTreeMap<&str, (usize, bool, bool, &str)> = BTreeMap::new();
        for e in &scan.endpoints {
            let entry = hosts.entry(&e.host).or_insert((0, false, false, &e.scheme));
            entry.0 += 1;
            entry.1 |= e.is_ip;
            entry.2 |= e.is_shortener;
        }
        for (i, (host, (n, is_ip, is_short, scheme))) in hosts.iter().enumerate() {
            let mut tags = Vec::new();
            if *scheme == "http" {
                tags.push(red("plain http"));
            }
            if *is_ip {
                tags.push(red("bare IP"));
            }
            if *is_short {
                tags.push(yellow("shortener"));
            }
            let suffix = if tags.is_empty() {
                String::new()
            } else {
                format!("  [{}]", tags.join(", "))
            };
            println!(
                "{}",
                field(
                    if i == 0 { "contacts" } else { "" },
                    &format!("{host} {}{suffix}", dim(&format!("({n}×)")))
                )
            );
        }
    }
}

pub fn print_findings(scan: &ScanReport, verbose: bool) {
    let shown: Vec<&Finding> = scan
        .findings
        .iter()
        .filter(|f| verbose || f.severity > Severity::Info)
        .collect();

    println!("{}", heading("findings"));
    if shown.is_empty() {
        println!("  {}", dim("nothing above informational severity"));
        return;
    }

    let w = width();
    for f in shown {
        println!(
            "\n  {} {} {}",
            severity_tag(f.severity),
            bold(&f.title),
            dim(&format!("[{} · {}]", f.id, f.category.label()))
        );
        for line in wrap_text(&f.why, w.saturating_sub(6)) {
            println!("      {}", dim(&line));
        }
        for hit in &f.hits {
            let loc = if hit.line > 0 {
                format!("line {:<5}", hit.line)
            } else {
                "         ".to_string()
            };
            // Split first, then sanitize each line: sanitizing whole would turn
            // our own line breaks into <U+000A>. Splitting untrusted content on
            // newlines is still safe — every other control character is escaped.
            for (i, part) in hit.text.split('\n').enumerate() {
                let part = ui::sanitize(part);
                if i == 0 {
                    println!(
                        "      {} {}",
                        cyan(&loc),
                        truncate(&part, w.saturating_sub(20))
                    );
                } else {
                    println!("               {}", truncate(&part, w.saturating_sub(20)));
                }
            }
        }
        if f.total_hits > f.hits.len() {
            println!(
                "      {}",
                dim(&format!(
                    "… and {} more occurrence(s)",
                    f.total_hits - f.hits.len()
                ))
            );
        }
    }
}

pub fn print_verdict(a: &Assessment) {
    let scan = &a.scan;
    let counts = [
        (Severity::Critical, scan.count(Severity::Critical)),
        (Severity::High, scan.count(Severity::High)),
        (Severity::Medium, scan.count(Severity::Medium)),
        (Severity::Low, scan.count(Severity::Low)),
    ];
    let tally: Vec<String> = counts
        .iter()
        .filter(|(_, n)| *n > 0)
        .map(|(s, n)| severity_color(*s, &format!("{n} {}", s.label().to_lowercase())))
        .collect();

    let banner = match a.verdict {
        Verdict::Blocked => on_red(&format!("  {}  ", a.verdict.label())),
        Verdict::Dangerous => bold_red(&format!("  {}  ", a.verdict.label())),
        Verdict::Caution => yellow(&format!("  {}  ", a.verdict.label())),
        Verdict::Routine => green(&format!("  {}  ", a.verdict.label())),
    };
    println!("{}", heading("verdict"));
    println!("  {banner}  {}", a.verdict.headline());
    if !tally.is_empty() {
        println!("  {}", tally.join(dim(" · ").as_str()));
    }
}

/// Print the script itself, with the flagged lines marked.
pub fn render_script(bytes: &[u8], scan: &ScanReport) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut marks: BTreeMap<usize, Severity> = BTreeMap::new();
    for f in &scan.findings {
        for h in &f.hits {
            if h.line > 0 {
                let e = marks.entry(h.line).or_insert(f.severity);
                *e = (*e).max(f.severity);
            }
        }
    }
    let mut out = String::new();
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let marker = match marks.get(&n) {
            Some(s) => severity_color(*s, "▌"),
            None => " ".to_string(),
        };
        out.push_str(&format!(
            "{} {}  {}\n",
            marker,
            dim(&format!("{n:>5}")),
            ui::sanitize(line)
        ));
    }
    out
}

/// A unified diff between the previously approved script and this one.
pub fn render_diff(old: &[u8], new: &[u8]) -> String {
    use similar::{ChangeTag, TextDiff};
    let old_s = String::from_utf8_lossy(old);
    let new_s = String::from_utf8_lossy(new);
    let diff = TextDiff::from_lines(old_s.as_ref(), new_s.as_ref());
    let mut out = String::new();
    for group in diff.grouped_ops(3) {
        out.push_str(&dim("  ┄┄┄┄┄┄┄┄\n"));
        for op in group {
            for change in diff.iter_changes(&op) {
                let value = ui::sanitize(change.value().trim_end_matches('\n'));
                let line = match change.tag() {
                    ChangeTag::Delete => red(&format!("- {value}")),
                    ChangeTag::Insert => green(&format!("+ {value}")),
                    ChangeTag::Equal => dim(&format!("  {value}")),
                };
                out.push_str(&line);
                out.push('\n');
            }
        }
    }
    if out.is_empty() {
        out.push_str(&dim("  (no textual differences)\n"));
    }
    out
}

/// Send long output through the user's pager when we have a terminal.
pub fn page(text: &str) {
    let interactive = std::io::IsTerminal::is_terminal(&std::io::stdout());
    let long = text.lines().count() > 40;
    if interactive && long {
        let pager = std::env::var("PAGER").unwrap_or_else(|_| "less".to_string());
        let mut parts = pager.split_whitespace();
        if let Some(prog) = parts.next() {
            let mut cmd = std::process::Command::new(prog);
            cmd.args(parts);
            if prog == "less" {
                // -R keeps our colours, -F exits immediately for short output.
                cmd.arg("-RF");
            }
            if let Ok(mut child) = cmd.stdin(std::process::Stdio::piped()).spawn() {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(text.as_bytes());
                }
                let _ = child.wait();
                return;
            }
        }
    }
    print!("{text}");
    let _ = std::io::stdout().flush();
}

fn wrap_text(s: &str, w: usize) -> Vec<String> {
    let mut out = Vec::new();
    for para in s.split('\n') {
        let mut line = String::new();
        for word in para.split_whitespace() {
            if !line.is_empty() && line.chars().count() + 1 + word.chars().count() > w {
                out.push(std::mem::take(&mut line));
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
        if !line.is_empty() {
            out.push(line);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_respects_width() {
        let w = wrap_text("aaa bbb ccc ddd", 7);
        assert_eq!(w, vec!["aaa bbb", "ccc ddd"]);
    }

    #[test]
    fn diff_shows_changes() {
        let d = render_diff(b"a\nb\n", b"a\nc\n");
        assert!(d.contains("b"));
        assert!(d.contains("c"));
    }
}
