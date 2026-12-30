//! The decision point.
//!
//! A pipe-to-shell asks you nothing. This asks you once, with the evidence
//! already on screen, and makes the dangerous answer harder to give than the
//! safe one.

use anyhow::Result;
use std::io::{IsTerminal, Write};

use crate::assess::{Assessment, PinState, Verdict};
use crate::report;
use crate::ui::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Run,
    Abort,
    SaveOnly,
}

pub struct ReviewOptions {
    /// `--yes`: skip the prompt for anything short of Dangerous.
    pub assume_yes: bool,
    /// `--force`: allow running despite a critical finding.
    pub force: bool,
}

/// Decide whether to run, asking the user when appropriate.
pub fn decide(
    a: &Assessment,
    bytes: &[u8],
    previous: Option<&[u8]>,
    opts: &ReviewOptions,
) -> Result<Decision> {
    // Critical findings are a hard stop. `--force` exists so that a user who
    // has genuinely understood the finding is not locked out, but it must be
    // a separate, deliberate act — never something a prompt can talk you into.
    if a.verdict == Verdict::Blocked && !opts.force {
        print_refusal(a);
        return Ok(Decision::Abort);
    }
    let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    if !interactive {
        return Ok(decide_unattended(a.verdict, opts));
    }
    if opts.assume_yes && a.verdict != Verdict::Dangerous {
        return Ok(Decision::Run);
    }
    prompt(a, bytes, previous)
}

fn print_refusal(a: &Assessment) {
    println!();
    println!(
        "  {} {}",
        on_red(" REFUSING TO RUN "),
        bold("a critical finding is present")
    );
    println!(
        "  {}",
        dim("Read the findings above. If you have understood them and still want to proceed,")
    );
    println!("  {}", dim("re-run the same command with --force."));
    if matches!(a.integrity.pin, PinState::Changed { .. }) {
        println!(
            "  {}",
            dim("For a changed script, `bsi diff <command>` shows exactly what changed.")
        );
    }
}

/// Without a terminal there is nobody to ask, so only the flags count.
fn decide_unattended(verdict: Verdict, opts: &ReviewOptions) -> Decision {
    if !opts.assume_yes {
        println!();
        println!(
            "  {}",
            yellow("not a terminal and --yes was not given; not running anything")
        );
        return Decision::Abort;
    }
    if verdict == Verdict::Dangerous && !opts.force {
        println!();
        println!(
            "  {}",
            red("--yes is not enough for a script this invasive; --force is required")
        );
        return Decision::Abort;
    }
    Decision::Run
}

/// Ask until the user picks something that settles it.
fn prompt(a: &Assessment, bytes: &[u8], previous: Option<&[u8]>) -> Result<Decision> {
    loop {
        print_menu(previous.is_some())?;
        let Some(input) = read_answer()? else {
            println!();
            return Ok(Decision::Abort);
        };
        match input.as_str() {
            "v" | "view" => report::page(&report::render_script(bytes, &a.scan)),
            "d" | "diff" => match previous {
                Some(old) => report::page(&report::render_diff(old, bytes)),
                None => println!(
                    "  {}",
                    dim("no previously approved version to compare against")
                ),
            },
            "f" | "findings" => report::print_findings(&a.scan, true),
            "s" | "save" => return Ok(Decision::SaveOnly),
            "n" | "no" | "q" | "quit" | "abort" | "" => return Ok(Decision::Abort),
            "y" | "yes" | "run" if a.verdict == Verdict::Dangerous => return confirm_dangerous(),
            "y" | "yes" | "run" => return Ok(Decision::Run),
            other => println!("  {}", dim(&format!("unrecognised choice: {other}"))),
        }
    }
}

fn print_menu(can_diff: bool) -> Result<()> {
    let mut choices = vec![
        format!("{} run it", green(&bold("[y]"))),
        format!("{} view the script", bold("[v]")),
    ];
    if can_diff {
        choices.push(format!("{} diff vs approved", bold("[d]")));
    }
    choices.extend([
        format!("{} all findings", bold("[f]")),
        format!("{} save, don't run", bold("[s]")),
        format!("{} abort", bold("[n]")),
    ]);
    println!();
    println!("  {}", choices.join(dim("   ").as_str()));
    print!("  {} ", bold("›"));
    std::io::stdout().flush()?;
    Ok(())
}

/// Make the risky answer cost more than one keystroke.
fn confirm_dangerous() -> Result<Decision> {
    println!();
    println!(
        "  {}",
        bold_red("This script makes serious, lasting changes to your system.")
    );
    print!(
        "  Type {} to confirm, anything else to abort: ",
        bold("run it")
    );
    std::io::stdout().flush()?;
    if read_answer()?.as_deref() == Some("run it") {
        return Ok(Decision::Run);
    }
    println!("  {}", dim("aborted"));
    Ok(Decision::Abort)
}

/// One trimmed, lowercased line from stdin, or `None` when it is closed.
fn read_answer() -> Result<Option<String>> {
    let mut input = String::new();
    if std::io::stdin().read_line(&mut input)? == 0 {
        return Ok(None);
    }
    Ok(Some(input.trim().to_ascii_lowercase()))
}
