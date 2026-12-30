//! Install scripts that nobody should run: real incidents and made-up test cases.

use std::fmt::Write;
use std::path::Path;

use super::{check_baseline, evals_dir, finding_ids, judge, judge_recipe};
use crate::assess::{Assessment, Verdict};
use crate::parse::{self, Interpreter};

/// A file from `evals/bullshit/`, without the lines that describe it.
struct Sample {
    interpreter: Interpreter,
    /// The one-liner that people were told to paste.
    command: Option<String>,
    script: String,
}

impl Sample {
    fn read(path: &Path, interpreter: Interpreter) -> Self {
        // Git may check the file out with CRLF on Windows.
        let text = std::fs::read_to_string(path).unwrap().replace('\r', "");
        let field = |name: &str| {
            let prefix = format!("# {name}: ");
            text.lines()
                .find_map(|line| line.strip_prefix(&prefix))
                .map(str::to_string)
        };
        for required in ["Why", "Seen"] {
            assert!(field(required).is_some(), "{path:?} has no {required} line");
        }
        let is_description = |line: &&str| {
            ["# Why: ", "# Seen: ", "# Command: "]
                .iter()
                .any(|prefix| line.starts_with(prefix))
        };
        let script = text.split_inclusive('\n').skip_while(is_description);
        Self {
            interpreter,
            command: field("Command"),
            script: script.collect(),
        }
    }

    fn judge(&self) -> Assessment {
        let script = self.script.as_bytes();
        match &self.command {
            Some(command) => judge_recipe(script, &parse::parse(command).expect("valid Command")),
            None => judge(script, self.interpreter, "https://example.com/install"),
        }
    }
}

#[test]
fn bullshit_matches_the_baseline() {
    let folder = evals_dir().join("bullshit");
    let mut paths: Vec<_> = ["made-up", "real"]
        .iter()
        .flat_map(|kind| std::fs::read_dir(folder.join(kind)).unwrap())
        .map(|entry| entry.unwrap().path())
        .collect();
    paths.sort();
    let mut table = String::from("# script | verdict | findings\n");
    let mut missed = 0;
    for path in &paths {
        let name = path.strip_prefix(&folder).unwrap().to_string_lossy();
        let name = name.replace('\\', "/");
        let interpreter = match path.extension().and_then(|e| e.to_str()) {
            Some("sh") => Interpreter::Sh,
            Some("ps1") => Interpreter::PowerShell,
            Some("py") => Interpreter::Python,
            _ => panic!("{name} is not a .sh, .ps1 or .py file"),
        };
        let result = Sample::read(path, interpreter).judge();
        missed += usize::from(result.verdict == Verdict::Routine);
        let ids = finding_ids(&result);
        writeln!(table, "{name} | {} | {ids}", result.verdict.label()).unwrap();
    }
    print!("{table}");
    println!(
        "bullshit: {} total, {missed} missed",
        table.lines().count() - 1
    );
    check_baseline("bullshit.txt", &table);
}
