//! bsi — turn `curl … | sh` into something you can actually review.
//!
//! The problem with a pipe-to-shell installer is not that shell scripts are
//! dangerous. It is that the pipe removes every checkpoint at once: you never
//! see the code, you cannot check it against a published digest, you cannot
//! tell whether it changed since last week, and the server can serve you
//! something different from what it serves everyone else. This tool puts those
//! checkpoints back and then runs the same script.

mod assess;
#[cfg(test)]
mod evals;
mod exec;
mod fetch;
mod parse;
mod report;
mod review;
mod scan;
mod trust;
mod ui;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use std::time::Duration;

use assess::{AssessInput, PinState, Verdict};
use parse::{Interpreter, Recipe};
use trust::TrustStore;

/// Exit codes, so this is usable in scripts and CI.
mod exit {
    pub const OK: i32 = 0;
    pub const ERROR: i32 = 1;
    pub const ABORTED: i32 = 2;
    pub const BLOCKED: i32 = 3;
}

#[derive(Parser)]
#[command(
    name = "bsi",
    version,
    about = "Review and verify install scripts instead of piping them into a shell",
    long_about = "bsi takes the one-liner a project told you to paste — curl … | sh, irm … | iex, \
                  wget -qO- … | sh — and does it properly: download once, hash it, check the hash \
                  against a digest you supply and against what you approved last time, scan the \
                  contents, show you what it changes, and only then run it from a file you have read.",
    after_help = "EXAMPLES:\n  \
        bsi run 'curl -fsSL https://herdr.dev/install.sh | sh'\n  \
        bsi audit 'curl -LsSf https://astral.sh/uv/install.sh | sh'\n  \
        bsi run 'wget -qO- https://astral.sh/uv/install.sh | sh' --sha256 <digest>\n  \
        bsi run 'powershell -ExecutionPolicy Bypass -c \"irm https://herdr.dev/install.ps1 | iex\"'\n  \
        bsi pin 'curl -LsSf https://astral.sh/uv/install.sh | sh'\n\
        \nEXIT CODES:\n  \
        0 ok   1 error   2 aborted by user   3 blocked by policy"
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Review an install one-liner and, if you approve, run it.
    Run(RunArgs),
    /// Download and review, but never run. Useful in CI.
    Audit(AuditArgs),
    /// Download, verify, and write the script to a file.
    Fetch(FetchArgs),
    /// Print the digest and a pinned command you can commit to your repo.
    Pin(CommonArgs),
    /// Show what changed at a URL since you last approved it.
    Diff(CommonArgs),
    /// Inspect the record of what you have approved.
    #[command(subcommand)]
    Trust(TrustCmd),
}

#[derive(Subcommand)]
enum TrustCmd {
    /// List every pinned URL.
    List,
    /// Forget the pin for a URL, so the next run is treated as first use.
    Forget {
        /// The URL exactly as `bsi trust list` prints it.
        url: String,
    },
    /// Remove every pin.
    Clear {
        /// Required, because this discards your entire review history.
        #[arg(long)]
        yes: bool,
    },
    /// Print where the trust store lives.
    Path,
}

#[derive(Args, Clone)]
struct CommonArgs {
    /// The one-liner to sanitise. Quote it, or your shell will eat the pipe.
    #[arg(value_name = "COMMAND", required_unless_present = "url")]
    command: Vec<String>,

    /// Skip one-liner parsing and fetch this URL directly.
    #[arg(long, value_name = "URL")]
    url: Option<String>,

    /// Interpreter to use, when it cannot be inferred.
    #[arg(long, value_enum)]
    interpreter: Option<InterpArg>,

    /// Expected SHA-256 of the script. A mismatch is fatal.
    #[arg(long, value_name = "HEX")]
    sha256: Option<String>,

    /// URL of a SHA256SUMS-style file to take the expected digest from.
    #[arg(long, value_name = "URL", conflicts_with = "sha256")]
    sha256_url: Option<String>,

    /// Allow plain http:// (and https→http redirects). Rarely a good idea.
    #[arg(long)]
    allow_http: bool,

    /// Skip the repeat-fetch check that detects User-Agent cloaking.
    #[arg(long)]
    no_cloaking_check: bool,

    /// Network timeout in seconds.
    #[arg(long, default_value_t = 30, value_name = "SECS")]
    timeout: u64,

    /// Refuse scripts larger than this many bytes.
    #[arg(long, default_value_t = 8 * 1024 * 1024, value_name = "BYTES")]
    max_size: u64,

    /// Extra request header, repeatable: --header 'Name: value'
    #[arg(long, value_name = "HEADER")]
    header: Vec<String>,

    /// Machine-readable output.
    #[arg(long)]
    json: bool,

    /// Never emit colour.
    #[arg(long)]
    no_color: bool,
}

#[derive(Args, Clone)]
struct RunArgs {
    #[command(flatten)]
    common: CommonArgs,

    /// Argument to pass to the script, repeatable. Overrides any parsed from
    /// the one-liner.
    #[arg(long = "arg", value_name = "ARG")]
    args: Vec<String>,

    /// Do not prompt; approve anything that is not Dangerous or Blocked.
    #[arg(long, short = 'y')]
    yes: bool,

    /// Run despite a critical finding. Deliberately separate from --yes.
    #[arg(long)]
    force: bool,

    /// Ignore the stored pin for this URL.
    #[arg(long)]
    ignore_pin: bool,

    /// Show informational findings too.
    #[arg(long, short = 'v')]
    verbose: bool,

    /// Run under bubblewrap with the filesystem read-only except $HOME
    /// (Linux only).
    #[arg(long)]
    sandbox: bool,
}

#[derive(Args, Clone)]
struct AuditArgs {
    #[command(flatten)]
    common: CommonArgs,

    /// Show informational findings too.
    #[arg(long, short = 'v')]
    verbose: bool,

    /// Exit 3 when a finding at this severity or above is present.
    #[arg(long, value_enum, default_value = "critical")]
    fail_on: FailOn,
}

#[derive(Args, Clone)]
struct FetchArgs {
    #[command(flatten)]
    common: CommonArgs,

    /// Where to write the script.
    #[arg(long, short = 'o', value_name = "PATH")]
    output: PathBuf,
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum FailOn {
    Critical,
    High,
    Medium,
    Low,
    Never,
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum InterpArg {
    Sh,
    Bash,
    Zsh,
    Dash,
    Fish,
    Powershell,
    Python,
    Perl,
    Ruby,
    Node,
}

impl From<InterpArg> for Interpreter {
    fn from(a: InterpArg) -> Self {
        match a {
            InterpArg::Sh => Interpreter::Sh,
            InterpArg::Bash => Interpreter::Bash,
            InterpArg::Zsh => Interpreter::Zsh,
            InterpArg::Dash => Interpreter::Dash,
            InterpArg::Fish => Interpreter::Fish,
            InterpArg::Powershell => Interpreter::PowerShell,
            InterpArg::Python => Interpreter::Python,
            InterpArg::Perl => Interpreter::Perl,
            InterpArg::Ruby => Interpreter::Ruby,
            InterpArg::Node => Interpreter::Node,
        }
    }
}

fn main() {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            ui::init_color(false);
            eprintln!("{} {e}", ui::bold_red("error:"));
            for cause in e.chain().skip(1) {
                eprintln!("  {} {cause}", ui::dim("caused by:"));
            }
            std::process::exit(exit::ERROR);
        }
    }
}

fn dispatch(cli: Cli) -> Result<i32> {
    match cli.command {
        Cmd::Run(a) => cmd_run(a),
        Cmd::Audit(a) => cmd_audit(a),
        Cmd::Fetch(a) => cmd_fetch(a),
        Cmd::Pin(a) => cmd_pin(a),
        Cmd::Diff(a) => cmd_diff(a),
        Cmd::Trust(c) => cmd_trust(c),
    }
}

// ----------------------------------------------------------------- helpers

fn build_recipe(c: &CommonArgs) -> Result<Recipe> {
    let interp = c.interpreter.map(Interpreter::from);
    if let Some(u) = &c.url {
        return parse::from_url(u, interp);
    }
    let joined = c.command.join(" ");
    let joined = if joined.trim() == "-" {
        let mut buf = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)
            .context("could not read the command from stdin")?;
        buf
    } else {
        joined
    };
    let mut r = parse::parse(&joined).context(
        "could not understand that command. Quote the whole one-liner, or pass --url <URL> \
         and --interpreter instead.",
    )?;
    if let Some(i) = interp {
        r.interpreter = i;
    }
    Ok(r)
}

fn fetch_options(c: &CommonArgs) -> Result<fetch::FetchOptions> {
    let mut extra_headers = Vec::new();
    for h in &c.header {
        let (k, v) = h
            .split_once(':')
            .with_context(|| format!("malformed --header (expected 'Name: value'): {h}"))?;
        extra_headers.push((k.trim().to_string(), v.trim().to_string()));
    }
    Ok(fetch::FetchOptions {
        timeout: Duration::from_secs(c.timeout),
        max_bytes: c.max_size,
        allow_http: c.allow_http,
        check_cloaking: !c.no_cloaking_check,
        extra_headers,
    })
}

fn expected_digest(
    c: &CommonArgs,
    r: &Recipe,
    opts: &fetch::FetchOptions,
) -> Result<Option<String>> {
    if let Some(s) = &c.sha256 {
        let s = s.trim().to_ascii_lowercase();
        if s.len() != 64 || !s.chars().all(|ch| ch.is_ascii_hexdigit()) {
            bail!(
                "--sha256 must be 64 hex characters, got {} characters",
                s.len()
            );
        }
        return Ok(Some(s));
    }
    if let Some(u) = &c.sha256_url {
        let url = url::Url::parse(u).with_context(|| format!("invalid --sha256-url: {u}"))?;
        let name = r
            .url
            .path_segments()
            .and_then(|mut s| s.next_back())
            .unwrap_or("")
            .to_string();
        let d = fetch::fetch_checksum(&url, &name, opts)
            .context("could not obtain the expected digest from --sha256-url")?;
        return Ok(Some(d));
    }
    Ok(None)
}

/// Everything up to (but not including) the decision.
struct Prepared {
    recipe: Recipe,
    fetched: fetch::Fetched,
    assessment: assess::Assessment,
    trust: TrustStore,
    previous: Option<Vec<u8>>,
}

fn prepare(c: &CommonArgs, ignore_pin: bool) -> Result<Prepared> {
    ui::init_color(c.no_color || c.json);
    let recipe = build_recipe(c)?;
    if !c.json {
        report::print_plan(&recipe);
    }

    let opts = fetch_options(c)?;
    let expected = expected_digest(c, &recipe, &opts)?;
    let fetched = fetch::fetch(&recipe.url, &opts)?;

    let trust = TrustStore::load()?;
    let scan = scan::scan(&fetched.bytes, recipe.interpreter, recipe.url.host_str());
    let assessment = assess::assess(AssessInput {
        recipe: &recipe,
        fetched: &fetched,
        scan,
        expected_sha: expected,
        trust: &trust,
        ignore_pin,
    });

    // If the pin changed and we kept a copy, load it so a diff is available.
    let previous = match &assessment.integrity.pin {
        PinState::Changed { diffable: true, .. } => trust
            .lookup(recipe.url.as_str())
            .and_then(|e| e.script_file.as_deref())
            .and_then(trust::read_stored),
        _ => None,
    };

    Ok(Prepared {
        recipe,
        fetched,
        assessment,
        trust,
        previous,
    })
}

fn print_full_report(p: &Prepared, verbose: bool) {
    report::print_transfer(&p.fetched.meta, &p.fetched);
    report::print_integrity(&p.assessment);
    report::print_summary(&p.assessment.scan);
    report::print_findings(&p.assessment.scan, verbose);
    report::print_verdict(&p.assessment);
}

fn print_json(p: &Prepared) -> Result<()> {
    let out = serde_json::json!({
        "command": p.recipe.raw,
        "url": p.assessment.url,
        "interpreter": p.assessment.interpreter,
        "elevated": p.assessment.elevated,
        "http": p.fetched.meta,
        "consistency": p.fetched.consistency,
        "integrity": p.assessment.integrity,
        "verdict": p.assessment.verdict,
        "score": p.assessment.scan.score,
        "scan": p.assessment.scan,
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

// ---------------------------------------------------------------- commands

fn cmd_run(a: RunArgs) -> Result<i32> {
    let p = prepare(&a.common, a.ignore_pin)?;

    if a.common.json {
        print_json(&p)?;
        return Ok(match p.assessment.verdict {
            Verdict::Blocked => exit::BLOCKED,
            _ => exit::OK,
        });
    }

    print_full_report(&p, a.verbose);

    let decision = review::decide(
        &p.assessment,
        &p.fetched.bytes,
        p.previous.as_deref(),
        &review::ReviewOptions {
            assume_yes: a.yes,
            force: a.force,
        },
    )?;

    let ext = p.recipe.interpreter.file_extension();
    match decision {
        review::Decision::Abort => {
            println!("  {}", ui::dim("nothing was executed"));
            Ok(if p.assessment.verdict == Verdict::Blocked && !a.force {
                exit::BLOCKED
            } else {
                exit::ABORTED
            })
        }
        review::Decision::SaveOnly => {
            let name = trust::store_script(&p.assessment.integrity.sha256, ext, &p.fetched.bytes)?;
            let path = trust::scripts_dir()?.join(name);
            println!("  {} {}", ui::green("saved:"), path.display());
            println!("  {}", ui::dim("nothing was executed"));
            Ok(exit::OK)
        }
        review::Decision::Run => {
            let name = trust::store_script(&p.assessment.integrity.sha256, ext, &p.fetched.bytes)?;
            let path = trust::scripts_dir()?.join(&name);

            // Record the approval before running: it reflects your decision,
            // not the script's exit status.
            let mut store = p.trust;
            store.approve(
                p.recipe.url.as_str(),
                &p.assessment.integrity.sha256,
                &p.fetched.meta.final_url,
                p.recipe.interpreter.program(),
                Some(name),
            );
            if let Err(e) = store.save() {
                eprintln!("{} could not record the pin: {e}", ui::yellow("warning:"));
            }

            let script_args = if a.args.is_empty() {
                p.recipe.script_args.clone()
            } else {
                a.args
            };
            println!("{}", ui::heading("running"));
            let (prog, argv) = exec::plan(p.recipe.interpreter, &path, &script_args);
            println!(
                "  {} {}",
                ui::dim("$"),
                format_args!("{prog} {}", argv.join(" "))
            );
            println!();

            let code = exec::run(
                p.recipe.interpreter,
                &path,
                &script_args,
                &exec::RunOptions {
                    sandbox: a.sandbox,
                    extra_env: Vec::new(),
                },
            )?;
            println!();
            if code == 0 {
                println!(
                    "  {} {}",
                    ui::green("done."),
                    ui::dim(&format!("script kept at {}", path.display()))
                );
            } else {
                println!(
                    "  {} {}",
                    ui::red(&format!("script exited {code}.")),
                    ui::dim(&format!("script kept at {}", path.display()))
                );
            }
            Ok(code)
        }
    }
}

fn cmd_audit(a: AuditArgs) -> Result<i32> {
    let p = prepare(&a.common, false)?;
    if a.common.json {
        print_json(&p)?;
    } else {
        print_full_report(&p, a.verbose);
        println!();
        println!("  {}", ui::dim("audit only — nothing was executed"));
    }

    let threshold = match a.fail_on {
        FailOn::Critical => Some(scan::Severity::Critical),
        FailOn::High => Some(scan::Severity::High),
        FailOn::Medium => Some(scan::Severity::Medium),
        FailOn::Low => Some(scan::Severity::Low),
        FailOn::Never => None,
    };
    if let (Some(t), Some(max)) = (threshold, p.assessment.scan.max_severity())
        && max >= t
    {
        return Ok(exit::BLOCKED);
    }
    Ok(exit::OK)
}

fn cmd_fetch(a: FetchArgs) -> Result<i32> {
    ui::init_color(a.common.no_color || a.common.json);
    let recipe = build_recipe(&a.common)?;
    let opts = fetch_options(&a.common)?;
    let expected = expected_digest(&a.common, &recipe, &opts)?;
    let fetched = fetch::fetch(&recipe.url, &opts)?;

    if let Some(exp) = &expected
        && !exp.eq_ignore_ascii_case(&fetched.sha256)
    {
        bail!(
            "checksum mismatch — refusing to write the file\n  expected {exp}\n  actual   {}",
            fetched.sha256
        );
    }
    if let fetch::Consistency::Cloaked { .. } = fetched.consistency {
        bail!(
            "this URL serves different content to curl than to a browser (User-Agent cloaking); \
             refusing to save it as if it were a single trustworthy file"
        );
    }

    trust::write_private(&a.output, &fetched.bytes)?;
    if a.common.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "path": a.output, "sha256": fetched.sha256, "bytes": fetched.bytes.len(),
                "http": fetched.meta,
            }))?
        );
    } else {
        println!("{}", ui::field("saved", &a.output.display().to_string()));
        println!("{}", ui::field("sha256", &fetched.sha256));
        println!(
            "{}",
            ui::field(
                "verified",
                &if expected.is_some() {
                    ui::green("matches the digest you supplied")
                } else {
                    ui::dim("no digest supplied")
                }
            )
        );
    }
    Ok(exit::OK)
}

fn cmd_pin(c: CommonArgs) -> Result<i32> {
    ui::init_color(c.no_color || c.json);
    let recipe = build_recipe(&c)?;
    let opts = fetch_options(&c)?;
    let fetched = fetch::fetch(&recipe.url, &opts)?;

    if c.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "url": recipe.url.as_str(), "sha256": fetched.sha256,
                "consistency": fetched.consistency,
            }))?
        );
        return Ok(exit::OK);
    }

    if let fetch::Consistency::Nondeterministic { .. } = fetched.consistency {
        eprintln!(
            "{} this URL returns different bytes on each request, so a pinned digest will not \
             hold. Ask the publisher for a versioned, immutable URL.",
            ui::yellow("warning:")
        );
    }

    println!("{}", ui::heading("pinned command"));
    println!("{}", ui::field("sha256", &ui::bold(&fetched.sha256)));
    println!();
    println!(
        "  bsi run '{}' \\\n    --sha256 {}",
        recipe.raw, fetched.sha256
    );
    println!();
    println!(
        "  {}",
        ui::dim("Commit that line. Anyone who runs it gets a hard failure if the script changes.")
    );
    Ok(exit::OK)
}

fn cmd_diff(c: CommonArgs) -> Result<i32> {
    let p = prepare(&c, false)?;
    match &p.assessment.integrity.pin {
        PinState::Match { .. } => {
            println!("{}", ui::heading("diff"));
            println!("  {}", ui::green("identical to the version you approved"));
            Ok(exit::OK)
        }
        PinState::FirstUse | PinState::Unpinned => {
            println!("{}", ui::heading("diff"));
            println!(
                "  {}",
                ui::yellow(
                    "no approved version on record for this URL — nothing to compare against"
                )
            );
            Ok(exit::OK)
        }
        PinState::Changed {
            previous_sha256,
            last_approved,
            ..
        } => {
            println!("{}", ui::heading("diff"));
            println!(
                "  {} {} → {}",
                ui::dim(&format!("approved {last_approved}:")),
                ui::red(&previous_sha256[..12.min(previous_sha256.len())]),
                ui::green(&p.assessment.integrity.sha256[..12])
            );
            match &p.previous {
                Some(old) => report::page(&report::render_diff(old, &p.fetched.bytes)),
                None => println!(
                    "  {}",
                    ui::dim(
                        "the approved copy is no longer on disk, so only the digests differ here"
                    )
                ),
            }
            Ok(exit::BLOCKED)
        }
    }
}

fn cmd_trust(c: TrustCmd) -> Result<i32> {
    ui::init_color(false);
    match c {
        TrustCmd::Path => {
            println!("{}", TrustStore::path()?.display());
        }
        TrustCmd::List => {
            let s = TrustStore::load()?;
            if s.entries.is_empty() {
                println!("  {}", ui::dim("nothing pinned yet"));
                return Ok(exit::OK);
            }
            for e in &s.entries {
                println!("\n  {}", ui::bold(&e.url));
                println!("{}", ui::field("sha256", &e.sha256));
                println!("{}", ui::field("approvals", &e.approvals.to_string()));
                println!("{}", ui::field("first seen", &e.first_seen));
                println!("{}", ui::field("last approved", &e.last_approved));
                if e.final_url != e.url {
                    println!("{}", ui::field("resolved to", &e.final_url));
                }
            }
        }
        TrustCmd::Forget { url } => {
            let mut s = TrustStore::load()?;
            if s.forget(&url) {
                s.save()?;
                println!("  {} {url}", ui::green("forgotten:"));
            } else {
                println!("  {} {url}", ui::yellow("not pinned:"));
                return Ok(exit::ERROR);
            }
        }
        TrustCmd::Clear { yes } => {
            if !yes {
                bail!("this discards every pin you have approved; re-run with --yes to confirm");
            }
            let s = TrustStore::default();
            s.save()?;
            println!("  {}", ui::green("trust store cleared"));
        }
    }
    Ok(exit::OK)
}
