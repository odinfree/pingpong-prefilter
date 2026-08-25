//! Wrapper-only evaluator output binding.
//!
//! This module is inserted into the private evaluator source snapshot by
//! `hunt.sh`.  It is not an official challenge evaluator and its evidence is
//! admissible only as local wrapper confirmation.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static RESULTS_PATH: OnceLock<PathBuf> = OnceLock::new();
static SCORE_PATH: OnceLock<PathBuf> = OnceLock::new();

fn canonical_runtime_path(raw: String, option: &str, expected_name: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(raw);
    if !path.is_absolute() {
        return Err(format!("{option} must be absolute"));
    }
    if path.file_name().and_then(|name| name.to_str()) != Some(expected_name) {
        return Err(format!("{option} must name {expected_name}"));
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("{option} has no parent"))?;
    let metadata = std::fs::symlink_metadata(parent)
        .map_err(|error| format!("{option} parent is unavailable: {error}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(format!("{option} parent must be a regular directory"));
    }
    let canonical = std::fs::canonicalize(parent)
        .map_err(|error| format!("{option} parent cannot be canonicalized: {error}"))?;
    if canonical != parent {
        return Err(format!("{option} parent is not canonical"));
    }
    if let Ok(target) = std::fs::symlink_metadata(&path) {
        if target.file_type().is_symlink() || !target.is_file() {
            return Err(format!("{option} target must be absent or regular"));
        }
    }
    Ok(path)
}

pub(crate) fn parse_runtime_args() -> Result<String, String> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let mut note = None;
    let mut results = None;
    let mut score = None;
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        let (kind, value) = if matches!(argument.as_str(), "--note" | "--results-path" | "--score-path") {
            index += 1;
            let value = arguments
                .get(index)
                .cloned()
                .ok_or_else(|| format!("{argument} requires a value"))?;
            (argument.as_str(), value)
        } else if let Some(value) = argument.strip_prefix("--note=") {
            ("--note", value.to_string())
        } else if let Some(value) = argument.strip_prefix("--results-path=") {
            ("--results-path", value.to_string())
        } else if let Some(value) = argument.strip_prefix("--score-path=") {
            ("--score-path", value.to_string())
        } else {
            return Err(format!("unknown evaluator argument: {argument}"));
        };
        if value.is_empty() {
            return Err(format!("{kind} requires a nonempty value"));
        }
        match kind {
            "--note" => {
                if note.is_some() {
                    return Err("duplicate --note".to_string());
                }
                note = Some(value);
            }
            "--results-path" => {
                if results.is_some() {
                    return Err("duplicate --results-path".to_string());
                }
                results = Some(value);
            }
            "--score-path" => {
                if score.is_some() {
                    return Err("duplicate --score-path".to_string());
                }
                score = Some(value);
            }
            _ => unreachable!(),
        }
        index += 1;
    }

    let results = canonical_runtime_path(
        results.ok_or_else(|| "missing required --results-path".to_string())?,
        "--results-path",
        "results.tsv",
    )?;
    let score = canonical_runtime_path(
        score.ok_or_else(|| "missing required --score-path".to_string())?,
        "--score-path",
        "score.json",
    )?;
    RESULTS_PATH
        .set(results)
        .map_err(|_| "results path was already initialized".to_string())?;
    SCORE_PATH
        .set(score)
        .map_err(|_| "score path was already initialized".to_string())?;
    Ok(note
        .unwrap_or_default()
        .replace('\t', " ")
        .replace('\n', " "))
}

pub(crate) fn results_path() -> &'static Path {
    RESULTS_PATH
        .get()
        .expect("results path initialized")
        .as_path()
}

pub(crate) fn score_path() -> &'static Path {
    SCORE_PATH.get().expect("score path initialized").as_path()
}
