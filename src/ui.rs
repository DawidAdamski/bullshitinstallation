//! Terminal presentation helpers: colour, width, truncation.
//!
//! We deliberately avoid a colour crate so the binary stays small and the
//! escape sequences we emit are the only ones on screen — this tool's whole
//! job is to be paranoid about terminal escapes, so it should not be sloppy
//! about the ones it writes itself.

use std::io::IsTerminal;
use std::sync::atomic::{AtomicBool, Ordering};

static COLOR: AtomicBool = AtomicBool::new(true);

pub fn init_color(force_off: bool) {
    let on = !force_off
        && std::io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var("TERM").map(|t| t != "dumb").unwrap_or(true);
    COLOR.store(on, Ordering::Relaxed);
}

pub fn color_enabled() -> bool {
    COLOR.load(Ordering::Relaxed)
}

fn wrap(code: &str, s: &str) -> String {
    if color_enabled() {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

pub fn bold(s: &str) -> String {
    wrap("1", s)
}
pub fn dim(s: &str) -> String {
    wrap("2", s)
}
pub fn red(s: &str) -> String {
    wrap("31", s)
}
pub fn green(s: &str) -> String {
    wrap("32", s)
}
pub fn yellow(s: &str) -> String {
    wrap("33", s)
}
pub fn blue(s: &str) -> String {
    wrap("34", s)
}
pub fn cyan(s: &str) -> String {
    wrap("36", s)
}
pub fn bold_red(s: &str) -> String {
    wrap("1;31", s)
}
pub fn on_red(s: &str) -> String {
    wrap("1;37;41", s)
}

/// Usable terminal width, clamped to something readable.
pub fn width() -> usize {
    terminal_size::terminal_size()
        .map(|(terminal_size::Width(w), _)| w as usize)
        .unwrap_or(100)
        .clamp(60, 120)
}

/// Render a heading with a rule underneath it.
pub fn heading(title: &str) -> String {
    let w = width();
    let line = "─".repeat(w.saturating_sub(title.chars().count() + 3));
    format!("\n{} {} {}", bold(title), dim(&line), "")
        .trim_end()
        .to_string()
}

/// Truncate to `max` display columns, appending an ellipsis when cut.
pub fn truncate(s: &str, max: usize) -> String {
    let count = s.chars().count();
    if count <= max {
        return s.to_string();
    }
    let take = max.saturating_sub(1);
    let mut out: String = s.chars().take(take).collect();
    out.push('…');
    out
}

/// Replace anything that could move the cursor, clear the screen, or otherwise
/// let untrusted script content forge our own output. Every byte of downloaded
/// script that reaches the terminal goes through here first.
pub fn sanitize(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\t' => out.push_str("    "),
            // C0 controls, DEL, and C1 controls.
            c if (c as u32) < 0x20
                || (c as u32) == 0x7f
                || ((c as u32) >= 0x80 && (c as u32) <= 0x9f) =>
            {
                out.push_str(&format!("<U+{:04X}>", c as u32));
            }
            // Bidirectional overrides and invisible formatting characters
            // (the "Trojan Source" family) get spelled out, never rendered.
            '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}' => {
                out.push_str(&format!("<U+{:04X}>", ch as u32));
            }
            c => out.push(c),
        }
    }
    out
}

pub fn bytes_human(n: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// Two-column key/value line used throughout the report.
pub fn field(key: &str, value: &str) -> String {
    format!("  {:<16} {}", dim(key), value)
}
