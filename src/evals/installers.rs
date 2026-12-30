//! Honest installers: how many false alarms do we raise?

use serde::Deserialize;
use std::fmt::Write;

use super::{check_baseline, evals_dir, finding_ids, judge};
use crate::fetch::sha256_hex;
use crate::parse::Interpreter;

#[derive(Deserialize)]
struct Manifest {
    installer: Vec<Installer>,
}

#[derive(Deserialize)]
struct Installer {
    name: String,
    /// Pinned to a commit, so the content never changes.
    url: String,
    sha256: String,
}

/// Needs the files that `scripts/fetch-eval-installers.py` downloads.
#[test]
#[ignore = "needs scripts/fetch-eval-installers.py"]
fn installers_match_the_baseline() {
    let manifest = std::fs::read_to_string(evals_dir().join("installers.toml")).unwrap();
    let manifest: Manifest = toml::from_str(&manifest).unwrap();
    let cache = evals_dir().join("../target/eval-installers");
    let mut table = String::from("# installer | verdict | findings\n");
    for installer in &manifest.installer {
        let name = &installer.name;
        let script = std::fs::read(cache.join(&installer.sha256))
            .unwrap_or_else(|_| panic!("{name} is missing, run scripts/fetch-eval-installers.py"));
        assert_eq!(sha256_hex(&script), installer.sha256, "{name}");
        let interpreter = match name.rsplit('.').next() {
            Some("ps1") => Interpreter::PowerShell,
            Some("py") => Interpreter::Python,
            _ => Interpreter::Sh,
        };
        let result = judge(&script, interpreter, &installer.url);
        writeln!(
            table,
            "{name} | {} | {}",
            result.verdict.label(),
            finding_ids(&result)
        )
        .unwrap();
    }
    print!("{table}");
    check_baseline("installers.txt", &table);
}
