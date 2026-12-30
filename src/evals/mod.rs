//! Evals: how well does the scanner separate attacks from honest installers?
//!
//! Unlike the unit tests, these measure outcomes over a set of scripts and
//! compare them with a recorded baseline in `evals/`. A baseline may contain
//! misses. They are listed there on purpose, so that a known gap is visible
//! and a new one shows up as a diff. See `evals/README.md`.

mod attacks;
mod bullshit;
mod installers;
#[cfg(unix)]
mod oracle;

use std::path::{Path, PathBuf};

use crate::assess::{AssessInput, Assessment, assess};
use crate::fetch::{Consistency, Fetched, HttpMeta, sha256_hex};
use crate::parse::{self, Interpreter, Recipe};
use crate::trust::TrustStore;

/// Judge a script as if it had just been downloaded without any problems.
fn judge(script: &[u8], interpreter: Interpreter, url: &str) -> Assessment {
    let recipe = parse::from_url(url, Some(interpreter)).expect("valid URL");
    judge_recipe(script, &recipe)
}

/// The same, for a script that came from a pasted command.
fn judge_recipe(script: &[u8], recipe: &Recipe) -> Assessment {
    let url = recipe.url.as_str();
    let fetched = Fetched {
        sha256: sha256_hex(script),
        bytes: script.to_vec(),
        consistency: Consistency::Stable,
        meta: HttpMeta {
            requested_url: url.into(),
            final_url: url.into(),
            status: 200,
            redirects: vec![],
            content_type: Some("text/plain".into()),
            content_length: None,
            server: None,
            last_modified: None,
            etag: None,
        },
    };
    let scan = crate::scan::scan(script, recipe.interpreter, recipe.url.host_str());
    assess(AssessInput {
        recipe,
        fetched: &fetched,
        scan,
        expected_sha: None,
        trust: &TrustStore::default(),
        ignore_pin: true,
    })
}

/// Finding ids, most severe first.
fn finding_ids(assessment: &Assessment) -> String {
    let ids: Vec<&str> = assessment
        .scan
        .findings
        .iter()
        .map(|f| f.id.as_str())
        .collect();
    ids.join(" ")
}

fn evals_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("evals")
}

/// Compare results with the recorded baseline, or record them when
/// `BSI_EVAL_UPDATE` is set.
fn check_baseline(file: &str, actual: &str) {
    let path = evals_dir().join(file);
    if std::env::var_os("BSI_EVAL_UPDATE").is_some() {
        std::fs::write(&path, actual).expect("baseline is writable");
        return;
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_default();
    // Git may check the file out with CRLF on Windows.
    let changed: Vec<String> = diff_lines(&expected.replace('\r', ""), actual);
    assert!(
        changed.is_empty(),
        "results differ from evals/{file}:\n{}\nIf this is intended, rerun with BSI_EVAL_UPDATE=1 and commit the diff.",
        changed.join("\n")
    );
}

fn diff_lines(expected: &str, actual: &str) -> Vec<String> {
    similar::TextDiff::from_lines(expected, actual)
        .iter_all_changes()
        .filter(|change| change.tag() != similar::ChangeTag::Equal)
        .map(|change| format!("{}{}", change.tag(), change.value().trim_end()))
        .collect()
}
