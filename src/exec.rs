//! Running the approved script.
//!
//! The important difference from `curl | sh` is not that we run it differently
//! — it is that we run *a file on disk that you have read*, rather than a
//! stream the server can vary. Two side benefits fall out of that: the script
//! keeps its stdin (so it can prompt you), and the exact bytes that executed
//! are still on disk afterwards for you to inspect.

use anyhow::{Context, Result, bail};
use std::path::Path;
use std::process::Command;

use crate::parse::Interpreter;

pub struct RunOptions {
    pub sandbox: bool,
    pub extra_env: Vec<(String, String)>,
}

/// Build the command line we will execute, without running it.
pub fn plan(interp: Interpreter, script: &Path, args: &[String]) -> (String, Vec<String>) {
    let path = script.to_string_lossy().to_string();
    match interp {
        Interpreter::PowerShell => {
            let prog = if cfg!(windows) { "powershell" } else { "pwsh" };
            let mut a = vec![
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                // The execution policy is bypassed for *this file only*, and
                // only after you read it. That is a different act from the
                // `-ExecutionPolicy Bypass` in the original one-liner, which
                // bypassed the check for code nobody had seen.
                "-ExecutionPolicy".to_string(),
                "Bypass".to_string(),
                "-File".to_string(),
                path,
            ];
            a.extend(args.iter().cloned());
            (prog.to_string(), a)
        }
        i => {
            let mut a = vec![path];
            a.extend(args.iter().cloned());
            (i.program().to_string(), a)
        }
    }
}

/// Wrap the command in bubblewrap: the whole filesystem read-only, with
/// `$HOME` and `/tmp` writable. Enough to stop an installer from touching
/// `/etc` or `/usr` behind your back; not a security boundary against a
/// determined attacker.
fn sandbox_wrap(prog: String, args: Vec<String>) -> Result<(String, Vec<String>)> {
    if !cfg!(target_os = "linux") {
        bail!(
            "--sandbox is only implemented on Linux (via bubblewrap). On this platform, run the \
             script in a VM or container if you need isolation."
        );
    }
    if which("bwrap").is_none() {
        bail!(
            "--sandbox needs bubblewrap (`bwrap`), which was not found on PATH. \
             Install it (e.g. `apt install bubblewrap`) or drop --sandbox."
        );
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
    let mut a: Vec<String> = vec![
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/var/tmp",
        "--die-with-parent",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    a.push("--bind".into());
    a.push(home.clone());
    a.push(home);
    a.push("--".into());
    a.push(prog);
    a.extend(args);
    Ok(("bwrap".to_string(), a))
}

fn which(prog: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(prog))
        .find(|p| p.is_file())
}

/// Execute the script, streaming its output straight through. Returns its
/// exit code.
pub fn run(interp: Interpreter, script: &Path, args: &[String], opts: &RunOptions) -> Result<i32> {
    let (mut prog, mut argv) = plan(interp, script, args);

    if which(&prog).is_none() && !prog.contains(['/', '\\']) {
        bail!(
            "`{prog}` was not found on PATH. The script needs it to run; install it, or pass \
             --interpreter to choose a different one."
        );
    }

    if opts.sandbox {
        let (p, a) = sandbox_wrap(prog, argv)?;
        prog = p;
        argv = a;
    }

    let mut cmd = Command::new(&prog);
    cmd.args(&argv);
    // Let the script know it is running under review, so well-behaved
    // installers can skip their own "pipe detected" heuristics.
    cmd.env("BSI", "1");
    for (k, v) in &opts.extra_env {
        cmd.env(k, v);
    }

    let status = cmd
        .status()
        .with_context(|| format!("failed to execute `{prog}`"))?;

    Ok(status.code().unwrap_or_else(|| {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            status.signal().map(|s| 128 + s).unwrap_or(1)
        }
        #[cfg(not(unix))]
        {
            1
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn shell_plan_runs_a_file_not_a_pipe() {
        let (prog, args) = plan(
            Interpreter::Bash,
            &PathBuf::from("/tmp/x.sh"),
            &["--a".into()],
        );
        assert_eq!(prog, "bash");
        assert_eq!(args, vec!["/tmp/x.sh", "--a"]);
    }

    #[test]
    fn powershell_plan_uses_file_not_iex() {
        let (_, args) = plan(Interpreter::PowerShell, &PathBuf::from("C:\\x.ps1"), &[]);
        assert!(args.contains(&"-File".to_string()));
        assert!(args.contains(&"-NoProfile".to_string()));
        assert!(!args.iter().any(|a| a.contains("iex")));
    }
}
