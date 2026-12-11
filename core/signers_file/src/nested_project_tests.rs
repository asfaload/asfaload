//! Tests for the refusal of nested projects: a project whose directory is
//! inside the directory of another project.
//!
//! The nearest signers file applies to an artifact. Thus a nested project
//! would take the artifacts in its directory from the parent project.
//! An attacker who controls the publishing account could register a nested
//! project with their own keys, and sign artifacts in the parent project.

#![cfg(test)]

use std::fs;
use std::path::Path;

use anyhow::Result;
use common::errors::SignersFileError;
use constants::{PENDING_SIGNERS_DIR, SIGNERS_DIR, SIGNERS_HISTORY_FILE};
use signers_file_types::HistoryFile;
use tempfile::TempDir;
use test_helpers::TestKeys;
use test_helpers::signers_setup::{
    artifact_signers_only_config, write_pending_signers_config, write_signers_config,
};

use crate::initialize_signers_file;

const PARENT_KEY: usize = 0;
const ATTACKER_KEY: usize = 1;

/// Try to register a project in `project_dir` with a signers file that
/// contains only the attacker key.
fn register_with_attacker_key(project_dir: &Path, keys: &TestKeys) -> Result<(), SignersFileError> {
    let config = artifact_signers_only_config(keys, &[ATTACKER_KEY], 1).unwrap();
    let json = serde_json::to_string_pretty(&config).unwrap();
    let metadata_json = common::to_posix_json(&test_helpers::test_metadata()).unwrap();
    fs::create_dir_all(project_dir).unwrap();
    initialize_signers_file(
        project_dir,
        json,
        metadata_json,
        keys.pub_key(ATTACKER_KEY).unwrap(),
    )
}

fn assert_nested_registration_refused(nested_dir: &Path, keys: &TestKeys, state: &str) {
    let result = register_with_attacker_key(nested_dir, keys);
    assert!(
        matches!(result, Err(SignersFileError::InitialisationError(_))),
        "nested registration must be refused when the parent project {state}, got {result:?}"
    );
    assert!(
        !nested_dir.join(PENDING_SIGNERS_DIR).exists(),
        "no pending signers file must be written when the parent project {state}"
    );
}

#[test]
fn nested_registration_refused_under_active_project() -> Result<()> {
    let temp_dir = TempDir::new()?;
    let keys = TestKeys::new(2);
    let parent_dir = temp_dir.path().join("tool");

    let parent_config = artifact_signers_only_config(&keys, &[PARENT_KEY], 1)?;
    write_signers_config(&parent_dir, &parent_config);
    HistoryFile::new().save_to_file(parent_dir.join(SIGNERS_HISTORY_FILE))?;

    assert_nested_registration_refused(&parent_dir.join("v2"), &keys, "is active");
    // Not only the direct sub-directories
    assert_nested_registration_refused(&parent_dir.join("releases").join("v2"), &keys, "is active");
    Ok(())
}

#[test]
fn nested_registration_refused_under_pending_project() -> Result<()> {
    let temp_dir = TempDir::new()?;
    let keys = TestKeys::new(2);
    let parent_dir = temp_dir.path().join("tool");

    // The first registration of the parent project is not complete yet.
    let parent_config = artifact_signers_only_config(&keys, &[PARENT_KEY], 1)?;
    write_pending_signers_config(&parent_dir, &parent_config);
    HistoryFile::new().save_to_file(parent_dir.join(SIGNERS_HISTORY_FILE))?;

    assert_nested_registration_refused(&parent_dir.join("v2"), &keys, "is pending");
    Ok(())
}

// `activate_signers_file` first moves the active signers file to the history
// and removes the active signers directory, and then renames the pending
// directory. If the activation stops between these two steps, only the
// history file stays.
#[test]
fn nested_registration_refused_under_project_with_history_only() -> Result<()> {
    let temp_dir = TempDir::new()?;
    let keys = TestKeys::new(2);
    let parent_dir = temp_dir.path().join("tool");

    fs::create_dir_all(&parent_dir)?;
    HistoryFile::new().save_to_file(parent_dir.join(SIGNERS_HISTORY_FILE))?;
    assert!(!parent_dir.join(SIGNERS_DIR).exists());
    assert!(!parent_dir.join(PENDING_SIGNERS_DIR).exists());

    assert_nested_registration_refused(&parent_dir.join("v2"), &keys, "has only a history");
    Ok(())
}

// A project next to another project is not nested, and is accepted.
#[test]
fn sibling_registration_accepted() -> Result<()> {
    let temp_dir = TempDir::new()?;
    let keys = TestKeys::new(2);
    let tool_dir = temp_dir.path().join("tool");

    let tool_config = artifact_signers_only_config(&keys, &[PARENT_KEY], 1)?;
    write_signers_config(&tool_dir, &tool_config);
    HistoryFile::new().save_to_file(tool_dir.join(SIGNERS_HISTORY_FILE))?;

    let other_dir = temp_dir.path().join("other");
    register_with_attacker_key(&other_dir, &keys)?;
    assert!(other_dir.join(PENDING_SIGNERS_DIR).exists());
    Ok(())
}
