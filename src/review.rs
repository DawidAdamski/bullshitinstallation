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
        return Ok(Decision::Abort);
    }

    let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();

    if !interactive {
        if !opts.assume_yes {
            println!();
            println!(
                "  {}",
                yellow("not a terminal and --yes was not given; not running anything")
            );
            return Ok(Decision::Abort);
        }
        if a.verdict == Verdict::Dangerous && !opts.force {
            println!();
            println!(
                "  {}",
                red("--yes is not enough for a script this invasive; --force is required")
            );
            return Ok(Decision::Abort);
        }
        return Ok(Decision::Run);
    }

    if opts.assume_yes && a.verdict != Verdict::Dangerous {
        return Ok(Decision::Run);
    }

    loop {
        println!();
        let mut choices = vec![
            format!("{} view the script", bold("[v]")),
            format!("{} all findings", bold("[f]")),
            format!("{} save, don't run", bold("[s]")),
            format!("{} abort", bold("[n]")),
        ];
        if previous.is_some() {
            choices.insert(1, format!("{} diff vs approved", bold("[d]")));
        }
        choices.insert(0, format!("{} run it", green(&bold("[y]"))));
        println!("  {}", choices.join(dim("   ").as_str()));
        print!("  {} ", bold("›"));
        std::io::stdout().flush()?;

        let mut input = String::new();
        if std::io::stdin().read_line(&mut input)? == 0 {
            println!();
            return Ok(Decision::Abort);
        }
        match input.trim().to_ascii_lowercase().as_str() {
            "v" | "view" => {
                report::page(&report::render_script(bytes, &a.scan));
            }
            "d" | "diff" => match previous {
                Some(old) => report::page(&report::render_diff(old, bytes)),
                None => println!(
                    "  {}",
                    dim("no previously approved version to compare against")
                ),
            },
            "f" | "findings" => {
                report::print_findings(&a.scan, true);
            }
            "s" | "save" => return Ok(Decision::SaveOnly),
            "n" | "no" | "q" | "quit" | "abort" | "" => return Ok(Decision::Abort),
            "y" | "yes" | "run" => {
                if a.verdict == Verdict::Dangerous {
                    // Make the risky answer cost more than one keystroke.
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
                    let mut c = String::new();
                    std::io::stdin().read_line(&mut c)?;
                    if c.trim().eq_ignore_ascii_case("run it") {
                        return Ok(Decision::Run);
                    }
                    println!("  {}", dim("aborted"));
                    return Ok(Decision::Abort);
                }
                return Ok(Decision::Run);
            }
            other => {
                println!("  {}", dim(&format!("unrecognised choice: {other}")));
            }
        }
    }
}
