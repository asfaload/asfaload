use constants::{PENDING_SIGNERS_DIR, SIGNERS_DIR, SIGNERS_FILE, SIGNERS_HISTORY_FILE};
use features_lib::AsfaloadSignatures;
use kameo::message::Context;
use kameo::prelude::{Actor, Message};
use rest_api_types::errors::ApiError;
use signatures::keys::AsfaloadPublicKeyTrait;
use signatures::types::AsfaloadPublicKeys;
use signers_file_types::HistoryFile;
use std::path::{Path, PathBuf};

use crate::file_auth::actors::forge_signers_validator::{MetadataInfo, SignersInfo};
use rest_api_types::path_validation::NormalisedPaths;

const ACTOR_NAME: &str = "signers_initialiser";
#[derive(Debug)]
pub struct InitialiseSignersRequest {
    pub project_path: NormalisedPaths,
    pub signers_info: SignersInfo,
    pub signers_signature: AsfaloadSignatures,
    pub metadata_info: MetadataInfo,
    pub metadata_signature: AsfaloadSignatures,
    pub git_repo_path: PathBuf,
    pub request_id: String,
    pub pubkey: AsfaloadPublicKeys,
}

#[derive(Debug, Clone)]
pub struct InitialiseSignersResult {
    pub project_path: NormalisedPaths,
    pub required_signers: Vec<String>,
    pub signers_file_path: NormalisedPaths,
    pub request_id: String,
}

#[derive(Debug, Clone)]
pub struct CleanupSignersRequest {
    pub signers_file_path: NormalisedPaths,
    /// `None` when cleaning up after a failed update (the project dir
    /// already existed and must not be removed).
    pub project_dir: Option<NormalisedPaths>,
    pub pending_dir: NormalisedPaths,
    pub request_id: String,
}

#[derive(Debug)]
pub struct ProposeSignersRequest {
    pub project_path: NormalisedPaths,
    pub signers_info: SignersInfo,
    pub signers_signature: AsfaloadSignatures,
    pub metadata_info: MetadataInfo,
    pub metadata_signature: AsfaloadSignatures,
    pub request_id: String,
    pub pubkey: AsfaloadPublicKeys,
}

#[derive(Debug, Clone)]
pub struct ProposeSignersResult {
    pub project_path: NormalisedPaths,
    pub required_signers: Vec<String>,
    pub signers_file_path: NormalisedPaths,
    pub request_id: String,
}

pub struct SignersInitialiser;

impl Actor for SignersInitialiser {
    type Args = ();
    type Error = String;

    async fn on_start(
        _args: Self::Args,
        _actor_ref: kameo::prelude::ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        tracing::info!("SignersInitialiser starting");
        Ok(Self)
    }
}

impl Message<InitialiseSignersRequest> for SignersInitialiser {
    type Reply = Result<InitialiseSignersResult, ApiError>;

    #[tracing::instrument(skip(self, msg, _ctx))]
    async fn handle(
        &mut self,
        msg: InitialiseSignersRequest,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let project_id = msg
            .project_path
            .relative_path()
            .to_string_lossy()
            .to_string();
        tracing::info!(
            request_id = %msg.request_id,
            project_id = %project_id,
            "SignersInitialiser received initialisation request"
        );

        let project_normalised_paths = msg.project_path;
        //
        // Even though the handler checks the existence, we need to test it here
        // just in case the handler gets the second request before we create the
        // directory here. The second message the handler sends us will detect
        // here that the project dir was already created.
        let project_dir = project_normalised_paths.absolute_path();
        if tokio::fs::try_exists(&project_dir).await? {
            tracing::warn!(
                request_id = %msg.request_id,
                project_id = %project_id,
                "Project directory structure already exists, indicating a pending or completed registration."
            );
            return Err(ApiError::ProjectAlreadyRegistered(format!(
                "Project '{}' is already registered or registration is in progress.",
                project_id
            )));
        }

        tracing::debug!(
                request_id = %msg.request_id,
                project_id = %project_id,
            project_normalised_paths_relative = %project_normalised_paths.relative_path().display(),
            project_normalised_paths_absolute = %project_normalised_paths.absolute_path().display(),
            "Computed normalised paths for project"
        );

        let signers_normalised_paths = project_normalised_paths
            .join(PENDING_SIGNERS_DIR)
            .await?
            .join(SIGNERS_FILE)
            .await?;
        let history_normalised_paths = project_normalised_paths.join(SIGNERS_HISTORY_FILE).await?;

        let highest_created_dir = highest_missing_ancestor(&project_dir).await?;
        // Create the project directory (initialize_signers_file will create PENDING_SIGNERS_DIR inside it)
        tokio::fs::create_dir_all(&project_dir).await.map_err(|e| {
            tracing::error!(
                request_id = %msg.request_id,
                error = %e,
                path = %project_dir.display(),
                "Failed to create project directory"
            );
            ApiError::DirectoryCreationFailed(format!(
                "Failed to create directory {}: {}",
                project_dir.display(),
                e
            ))
        })?;

        // A left-over project dir blocks later registrations of the project,
        // so it is removed if any of the next steps fails.
        let project_dir = project_dir.to_path_buf();
        let request_id = msg.request_id.clone();
        let result = async {
            // Use initialize_signers_file from signers_file crate to create the
            // pending signers directory, write the signers file, and metadata.
            let dir = project_dir.clone();
            let json = msg.signers_info.json();
            let meta_json = msg.metadata_info.json();
            let pubkey = msg.pubkey.clone();
            tokio::task::spawn_blocking(move || {
                signers_file::initialize_signers_file(&dir, &json, meta_json, &pubkey)
            })
            .await??;

            // Record the client-provided signatures
            let signature_with_state = {
                let signers_path = signers_normalised_paths.absolute_path().to_path_buf();
                let signature = msg.signers_signature.clone();
                let metadata_signature = msg.metadata_signature.clone();
                let pubkey = msg.pubkey.clone();
                tokio::task::spawn_blocking(move || {
                    signers_file::sign_signers_and_metadata_file(
                        &signers_path,
                        &signature,
                        &pubkey,
                        &metadata_signature,
                    )
                })
                .await??
            };

            // Write the history file (initialize_signers_file does not create this)
            let history_json = HistoryFile::new().to_json()?;
            tokio::fs::write(&history_normalised_paths, history_json)
                .await
                .map_err(|e| {
                    tracing::error!(
                        request_id = %msg.request_id,
                        error = %e,
                        path = %history_normalised_paths,
                        "Failed to write history file"
                    );
                    ApiError::FileWriteFailed(format!(
                        "Failed to write history file {}: {}",
                        history_normalised_paths, e
                    ))
                })?;

            tracing::debug!(
                request_id = %msg.request_id,
                file_path = %history_normalised_paths,
                "Wrote history file to disk"
            );

            let (required_signers, signers_updated_normalised_paths): (
                Vec<String>,
                NormalisedPaths,
            ) = if signature_with_state.is_complete() {
                // If the signature is complete, the signers file has been activated, hence renamed
                // dropping the pending suffix
                let signers_file_path = project_normalised_paths
                    .join(SIGNERS_DIR)
                    .await?
                    .join(SIGNERS_FILE)
                    .await?;
                (vec![], signers_file_path)
            } else {
                let pending_signers_path = signers_normalised_paths.absolute_path().to_path_buf();
                let missing_signers = tokio::task::spawn_blocking(move || {
                    features_lib::aggregate_signature_helpers::get_missing_signers(
                        &pending_signers_path,
                    )
                })
                .await?
                .map_err(|e| {
                    tracing::error!(
                        request_id = %msg.request_id,
                        error = %e,
                        path = %signers_normalised_paths,
                        "Failed to compute missing signers"
                    );
                    ApiError::ActorOperationFailed(format!(
                        "Failed to compute missing signers: {}",
                        e
                    ))
                })?
                .into_iter()
                .map(|key: AsfaloadPublicKeys| key.to_base64())
                .collect();
                (missing_signers, signers_normalised_paths)
            };

            tracing::info!(
                request_id = %msg.request_id,
                project_id = %project_id,
                required_signers_count = required_signers.len(),
                "Successfully initialised signers"
            );

            Ok(InitialiseSignersResult {
                project_path: project_normalised_paths,
                required_signers,
                signers_file_path: signers_updated_normalised_paths,
                request_id: msg.request_id,
            })
        }
        .await;

        if result.is_err() {
            if let Err(e) = tokio::fs::remove_dir_all(&project_dir).await {
                tracing::error!(
                    request_id = %request_id,
                    error = %e,
                    path = %project_dir.display(),
                    "Failed to remove project directory after failed initialisation"
                );
            }
            remove_empty_parents(&project_dir, &highest_created_dir).await;
        }

        result
    }
}

impl Message<ProposeSignersRequest> for SignersInitialiser {
    type Reply = Result<ProposeSignersResult, ApiError>;

    #[tracing::instrument(skip(self, msg, _ctx))]
    async fn handle(
        &mut self,
        msg: ProposeSignersRequest,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let project_id = msg
            .project_path
            .relative_path()
            .to_string_lossy()
            .to_string();
        tracing::info!(
            actor = %ACTOR_NAME,
            request_id = %msg.request_id,
            project_id = %project_id,
            "SignersInitialiser received propose signers request"
        );

        let project_dir = msg.project_path.absolute_path();

        // For updates, the project directory must already exist
        if !tokio::fs::try_exists(&project_dir).await? {
            tracing::error!(
                actor = %ACTOR_NAME,
                request_id = %msg.request_id,
                project_id = %project_id,
                "Project is not registered yet, which is required for a signers update."
            );
            return Err(ApiError::InvalidRequestBody(format!(
                "Project '{}' is not registered. Register the repo first.",
                project_id
            )));
        }

        let json = msg.signers_info.json();
        let meta_json = msg.metadata_info.json();
        let dir = project_dir.clone();
        let pubkey = msg.pubkey.clone();
        tokio::task::spawn_blocking(move || {
            signers_file::propose_signers_file(&dir, &json, &meta_json, &pubkey)
        })
        .await
        .map_err(|e| {
            tracing::error!(
                actor = %ACTOR_NAME,
                request_id = %msg.request_id,
                project_id = %project_id,
                error = %e,
                "Spawn error"
            );
            e
        })?
        .map_err(|e| {
            tracing::error!(
                actor = %ACTOR_NAME,
                request_id = %msg.request_id,
                project_id = %project_id,
                error = %e,
                "propose_signers_file error"
            );
            e
        })?;

        tracing::info!(
            request_id = %msg.request_id,
            project_id = %project_id,
            "Successfully proposed signers file update"
        );
        let project_normalised_paths = msg.project_path.clone();
        let signers_normalised_paths = project_normalised_paths
            .join(PENDING_SIGNERS_DIR)
            .await?
            .join(SIGNERS_FILE)
            .await?;

        // Record the client-provided signatures
        let signature_with_state = {
            let signers_path = signers_normalised_paths.absolute_path().to_path_buf();
            let signature = msg.signers_signature.clone();
            let metadata_signature = msg.metadata_signature.clone();
            let pubkey = msg.pubkey.clone();
            tokio::task::spawn_blocking(move || {
                signers_file::sign_signers_and_metadata_file(
                    &signers_path,
                    &signature,
                    &pubkey,
                    &metadata_signature,
                )
            })
            .await??
        };

        let (required_signers, signers_file_path): (Vec<String>, NormalisedPaths) =
            if signature_with_state.is_complete() {
                // If the signature is complete, the signers file has been activated: the
                // previous active signers file was moved to the history, and the proposed
                // file renamed, dropping the pending suffix.
                let active_signers_path = project_normalised_paths
                    .join(SIGNERS_DIR)
                    .await?
                    .join(SIGNERS_FILE)
                    .await?;
                (vec![], active_signers_path)
            } else {
                // Collect required signers from the *proposed* config
                // (these are the admin/master keys that need to sign to activate)
                let pending_signers_path = signers_normalised_paths.absolute_path().to_path_buf();
                let missing_signers = tokio::task::spawn_blocking(move || {
                    features_lib::aggregate_signature_helpers::get_missing_signers(
                        &pending_signers_path,
                    )
                })
                .await?
                .map_err(|e| {
                    tracing::error!(
                        request_id = %msg.request_id,
                        error = %e,
                        path = %signers_normalised_paths,
                        "Failed to compute missing signers"
                    );
                    ApiError::ActorOperationFailed(format!(
                        "Failed to compute missing signers: {}",
                        e
                    ))
                })?
                .into_iter()
                .map(|key: AsfaloadPublicKeys| key.to_base64())
                .collect();
                (missing_signers, signers_normalised_paths)
            };

        Ok(ProposeSignersResult {
            project_path: msg.project_path,
            required_signers,
            signers_file_path,
            request_id: msg.request_id,
        })
    }
}

/// The topmost missing directory among `dir` and its ancestors.
async fn highest_missing_ancestor(dir: &Path) -> std::io::Result<PathBuf> {
    let mut highest_missing = dir.to_path_buf();
    for ancestor in dir.ancestors().skip(1) {
        if tokio::fs::try_exists(ancestor).await? {
            break;
        }
        highest_missing = ancestor.to_path_buf();
    }
    Ok(highest_missing)
}

/// Remove empty parents of `project_dir` up to `highest_created_dir`.
/// Non-empty ones can hold files of another project.
async fn remove_empty_parents(project_dir: &Path, highest_created_dir: &Path) {
    for parent in project_dir
        .ancestors()
        .skip(1)
        .take_while(|ancestor| ancestor.starts_with(highest_created_dir))
    {
        if tokio::fs::remove_dir(parent).await.is_err() {
            break;
        }
    }
}

/// A missing dir is not an error: activating the signers file already renames the pending dir.
async fn remove_dir_if_exists(path: PathBuf) -> std::io::Result<()> {
    match tokio::fs::remove_dir_all(path).await {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

impl Message<CleanupSignersRequest> for SignersInitialiser {
    type Reply = Result<(), ApiError>;

    #[tracing::instrument(skip(self, msg, _ctx))]
    async fn handle(
        &mut self,
        msg: CleanupSignersRequest,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        tracing::info!(
            request_id = %msg.request_id,
            signers_file_path = %msg.signers_file_path,
            project_dir = ?msg.project_dir,
            pending_dir = %msg.pending_dir,
            "Cleaning up signers files"
        );

        let mut had_error = false;

        if let Err(e) = remove_dir_if_exists(msg.pending_dir.absolute_path()).await {
            had_error = true;
            tracing::warn!(
                request_id = %msg.request_id,
                path = %msg.pending_dir,
                error = %e,
                "Failed to remove pending directory during cleanup"
            );
        }

        // A left-over project dir blocks later registrations of the project.
        if let Some(ref project_dir) = msg.project_dir
            && let Err(e) = remove_dir_if_exists(project_dir.absolute_path()).await
        {
            had_error = true;
            tracing::warn!(
                request_id = %msg.request_id,
                path = %project_dir,
                error = %e,
                "Failed to remove project directory during cleanup"
            );
        }

        tracing::info!(
            request_id = %msg.request_id,
            "Cleanup completed"
        );

        if had_error {
            Err(ApiError::ActorOperationFailed("Cleanup failed".to_string()))
        } else {
            Ok(())
        }
    }
}

#[cfg(all(test, not(feature = "test-utils")))]
mod tests {
    use crate::file_auth::github::get_project_normalised_paths;

    use super::*;
    use anyhow::Result;
    use common::fs::names::metadata_path_for;
    use features_lib::SignersConfig;
    use kameo::actor::Spawn;
    use signers_file_types::SignersConfigMetadata;
    use signers_file_types::{Forge, VerifiedForgeContent};

    /// Helper to create test InitialiseSignersRequest.
    fn build_test_init_request(
        project_path: NormalisedPaths,
        config: &SignersConfig,
        test_keys: &test_helpers::TestKeys,
        git_repo_path: std::path::PathBuf,
        request_id: &str,
    ) -> InitialiseSignersRequest {
        let signers_json = serde_json::to_string_pretty(config).unwrap();
        let signers_info = SignersInfo::from_string(&signers_json).unwrap();
        let metadata = SignersConfigMetadata::new(
            Forge::Github,
            "https://github.com/test/repo/blob/main/signers.json".to_string(),
            VerifiedForgeContent::new_for_test(
                "https://github.com/test/repo/blob/main/signers.json".to_string(),
                "test_hash_placeholder".to_string(),
            ),
            chrono::Utc::now(),
        );
        // The signatures a registering client sends: over the signers file
        // content and over the metadata, both made with key 0. They verify
        // against the files on disk, which hold the exact bytes sent here.
        let metadata_json = serde_json::to_string_pretty(&metadata).unwrap();
        let metadata_info = MetadataInfo::from_string(&metadata_json).unwrap();
        let signers_signature = {
            use features_lib::AsfaloadSecretKeyTrait;
            let digest = common::sha512_for_content(signers_json.as_bytes()).unwrap();
            test_keys.sec_key(0).unwrap().sign(&digest).unwrap()
        };
        let metadata_signature = {
            use features_lib::AsfaloadSecretKeyTrait;
            let digest = common::sha512_for_content(metadata_json.as_bytes()).unwrap();
            test_keys.sec_key(0).unwrap().sign(&digest).unwrap()
        };
        InitialiseSignersRequest {
            project_path,
            signers_info,
            signers_signature,
            metadata_info,
            metadata_signature,
            git_repo_path,
            request_id: request_id.to_string(),
            pubkey: test_keys.pub_key(0).unwrap().clone(),
        }
    }

    #[tokio::test]
    async fn test_signers_initialiser_creates_directory_structure() -> Result<()> {
        let temp = tempfile::TempDir::new().unwrap();
        let git_path = temp.path().to_path_buf();

        // Use 2 signers so the signature stays pending after init (only key 0 signs).
        // With 1 signer, initialize_signers_file completes the signature immediately
        // and activates the signers file, renaming pending -> active.
        let test_keys = test_helpers::TestKeys::new(2);

        let config = SignersConfig::with_artifact_signers_only(
            1,
            (
                vec![
                    test_keys.pub_key(0).unwrap().clone(),
                    test_keys.pub_key(1).unwrap().clone(),
                ],
                2,
            ),
        )
        .unwrap();

        let project_path = get_project_normalised_paths(&git_path, "github.com/test/repo").await?;
        let request = build_test_init_request(
            project_path,
            &config,
            &test_keys,
            git_path.clone(),
            "test-123",
        );

        let actor_ref = SignersInitialiser::spawn(());
        let result = actor_ref.ask(request).await;

        assert!(result.is_ok());
        let init_result = result.unwrap();

        let project_dir = git_path.join("github.com/test/repo");
        let signers_pending_dir = project_dir.join("asfaload.signers.pending");
        assert!(signers_pending_dir.exists());
        assert!(init_result.signers_file_path.absolute_path().exists());
        let history_file_path = project_dir.join(SIGNERS_HISTORY_FILE);
        assert!(history_file_path.exists());

        // Verify metadata file was created
        let metadata_path = metadata_path_for(init_result.signers_file_path.absolute_path())
            .expect("Failed to build metadata path");
        assert!(metadata_path.exists(), "metadata file should exist");

        let history_content = tokio::fs::read_to_string(&history_file_path).await.unwrap();
        let history =
            HistoryFile::from_json(&history_content).expect("History file should be valid JSON");
        assert!(
            history.entries().is_empty(),
            "History file should have no entries"
        );

        let signers_content =
            tokio::fs::read_to_string(&init_result.signers_file_path.absolute_path())
                .await
                .unwrap();
        let parsed_config: SignersConfig = serde_json::from_str(&signers_content).unwrap();
        assert_eq!(parsed_config.artifact_signers().len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn test_signers_initialiser_extract_public_keys() -> Result<()> {
        let temp = tempfile::TempDir::new().unwrap();
        let git_path = temp.path().to_path_buf();

        let test_keys = test_helpers::TestKeys::new(2);

        let config = SignersConfig::with_artifact_signers_only(
            1,
            (
                vec![
                    test_keys.pub_key(0).unwrap().clone(),
                    test_keys.pub_key(1).unwrap().clone(),
                ],
                2,
            ),
        )
        .unwrap();
        let project_path = get_project_normalised_paths(&git_path, "github.com/test/repo").await?;

        let request = build_test_init_request(
            project_path,
            &config,
            &test_keys,
            git_path.clone(),
            "test-456",
        );

        let actor_ref = SignersInitialiser::spawn(());
        let result = actor_ref.ask(request).await;

        assert!(result.is_ok());
        let init_result = result.unwrap();

        // The submitter's (key 0) signatures are recorded at initialisation,
        // so only key 1 is still missing.
        assert_eq!(init_result.required_signers.len(), 1);
        assert!(
            init_result
                .required_signers
                .contains(&test_keys.pub_key(1).unwrap().to_base64()),
            "Key 1 should be in required_signers"
        );
        assert!(
            !init_result
                .required_signers
                .contains(&test_keys.pub_key(0).unwrap().to_base64()),
            "Key 0 signed at initialisation, should not be in required_signers"
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_signers_initialiser_handles_existing_directory() -> Result<()> {
        let temp = tempfile::TempDir::new().unwrap();
        let git_path = temp.path().to_path_buf();

        let project_dir = git_path.join("github.com/test/existing");
        let signers_pending_dir = project_dir.join("asfaload.signers.pending");
        tokio::fs::create_dir_all(&project_dir).await.unwrap();
        tokio::fs::write(&signers_pending_dir, "").await.unwrap();

        let test_keys = test_helpers::TestKeys::new(1);
        let public_key = test_keys.pub_key(0).unwrap().clone();

        let config = SignersConfig::with_artifact_signers_only(1, (vec![public_key], 1)).unwrap();
        let project_path =
            get_project_normalised_paths(&git_path, "github.com/test/existing").await?;

        let request = build_test_init_request(
            project_path,
            &config,
            &test_keys,
            git_path.clone(),
            "test-exists-001",
        );

        let actor_ref = SignersInitialiser::spawn(());
        let result = actor_ref.ask(request).await;

        match result {
            Ok(_) => panic!("Expected error for existing directory"),
            Err(send_error) => match send_error {
                kameo::error::SendError::HandlerError(api_error) => match api_error {
                    ApiError::ProjectAlreadyRegistered(msg) => {
                        assert!(msg.contains("already registered"));
                    }
                    _ => panic!("Expected ProjectAlreadyRegistered error for existing directory"),
                },
                _ => panic!("Expected HandlerError for existing directory"),
            },
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_signers_initialiser_nested_refusal_removes_created_parents() -> Result<()> {
        let temp = tempfile::TempDir::new().unwrap();
        let git_path = temp.path().to_path_buf();

        let parent_project_dir = git_path.join("github.com/test");
        tokio::fs::create_dir_all(parent_project_dir.join(SIGNERS_DIR)).await?;

        let test_keys = test_helpers::TestKeys::new(1);
        let public_key = test_keys.pub_key(0).unwrap().clone();
        let config = SignersConfig::with_artifact_signers_only(1, (vec![public_key], 1)).unwrap();
        let project_path =
            get_project_normalised_paths(&git_path, "github.com/test/sub/repo").await?;
        let request = build_test_init_request(
            project_path,
            &config,
            &test_keys,
            git_path.clone(),
            "test-nested-001",
        );

        let actor_ref = SignersInitialiser::spawn(());
        let result = actor_ref.ask(request).await;

        match result {
            Err(kameo::error::SendError::HandlerError(ApiError::SignersFileError(
                common::errors::SignersFileError::InitialisationError(msg),
            ))) => {
                assert!(msg.contains("inside another project"), "{msg}");
            }
            Err(e) => panic!("Expected SignersFileError but got {}", e),
            Ok(_) => panic!("Expected SignersFileError, got ok value"),
        }
        assert!(!parent_project_dir.join("sub").exists());
        assert!(parent_project_dir.join(SIGNERS_DIR).exists());
        Ok(())
    }

    #[tokio::test]
    async fn test_remove_empty_parents_keeps_non_empty_dirs() -> Result<()> {
        let temp = tempfile::TempDir::new().unwrap();
        let highest_created_dir = temp.path().join("a");
        let project_dir = highest_created_dir.join("b").join("c");
        tokio::fs::create_dir_all(&project_dir).await?;
        // Written by another project after the creation of the directories
        tokio::fs::write(highest_created_dir.join("release.bin"), "data").await?;
        tokio::fs::remove_dir(&project_dir).await?;

        remove_empty_parents(&project_dir, &highest_created_dir).await;

        assert!(!highest_created_dir.join("b").exists());
        assert!(highest_created_dir.join("release.bin").exists());
        Ok(())
    }

    #[tokio::test]
    async fn test_highest_missing_ancestor() -> Result<()> {
        let temp = tempfile::TempDir::new().unwrap();
        let existing = temp.path().join("a");
        tokio::fs::create_dir_all(&existing).await?;

        let cases = [
            (existing.join("b").join("c"), existing.join("b")),
            (existing.join("b"), existing.join("b")),
        ];
        for (dir, expected) in cases {
            assert_eq!(highest_missing_ancestor(&dir).await?, expected, "{dir:?}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_cleanup_succeeds_when_signers_file_was_activated() -> Result<()> {
        let temp = tempfile::TempDir::new().unwrap();
        let git_path = temp.path().to_path_buf();

        // With 1 signer, the signature completes at init and the pending dir is renamed.
        let test_keys = test_helpers::TestKeys::new(1);
        let config = SignersConfig::with_artifact_signers_only(
            1,
            (vec![test_keys.pub_key(0).unwrap().clone()], 1),
        )
        .unwrap();
        let project_path = get_project_normalised_paths(&git_path, "github.com/test/repo").await?;
        let request = build_test_init_request(
            project_path,
            &config,
            &test_keys,
            git_path.clone(),
            "test-cleanup-001",
        );

        let actor_ref = SignersInitialiser::spawn(());
        let init_result = actor_ref.ask(request).await?;
        let pending_dir = init_result.project_path.join(PENDING_SIGNERS_DIR).await?;
        assert!(!pending_dir.absolute_path().exists());

        let cleanup_request = CleanupSignersRequest {
            signers_file_path: init_result.signers_file_path.clone(),
            project_dir: Some(init_result.project_path.clone()),
            pending_dir,
            request_id: "test-cleanup-001".to_string(),
        };
        let cleanup_result = actor_ref.ask(cleanup_request).await;

        assert!(
            cleanup_result.is_ok(),
            "Cleanup should succeed, got {:?}",
            cleanup_result
        );
        assert!(!init_result.project_path.absolute_path().exists());
        Ok(())
    }

    /// Helper to create test ProposeSignersRequest.
    fn build_test_propose_request(
        project_path: NormalisedPaths,
        config: &SignersConfig,
        test_keys: &test_helpers::TestKeys,
        signer_index: usize,
        request_id: &str,
    ) -> ProposeSignersRequest {
        let signers_json = serde_json::to_string_pretty(config).unwrap();
        let signers_info = SignersInfo::from_string(&signers_json).unwrap();
        let metadata = SignersConfigMetadata::new(
            Forge::Github,
            "https://github.com/test/repo/blob/main/signers.json".to_string(),
            VerifiedForgeContent::new_for_test(
                "https://github.com/test/repo/blob/main/signers.json".to_string(),
                "test_hash_placeholder".to_string(),
            ),
            chrono::Utc::now(),
        );
        // The signatures the updating client sends: over the proposed signers
        // file content and over the metadata, both made with the key that
        // signs the update (the request pubkey). They verify against the
        // files on disk, which hold the exact bytes sent here.
        let metadata_json = serde_json::to_string_pretty(&metadata).unwrap();
        let metadata_info = MetadataInfo::from_string(&metadata_json).unwrap();
        let signers_signature = {
            use features_lib::AsfaloadSecretKeyTrait;
            let digest = common::sha512_for_content(signers_json.as_bytes()).unwrap();
            test_keys
                .sec_key(signer_index)
                .unwrap()
                .sign(&digest)
                .unwrap()
        };
        let metadata_signature = {
            use features_lib::AsfaloadSecretKeyTrait;
            let digest = common::sha512_for_content(metadata_json.as_bytes()).unwrap();
            test_keys
                .sec_key(signer_index)
                .unwrap()
                .sign(&digest)
                .unwrap()
        };
        ProposeSignersRequest {
            project_path,
            signers_info,
            signers_signature,
            metadata_info,
            metadata_signature,
            request_id: request_id.to_string(),
            pubkey: test_keys.pub_key(signer_index).unwrap().clone(),
        }
    }

    #[tokio::test]
    async fn test_propose_signers_returns_missing_signers() -> Result<()> {
        let temp = tempfile::TempDir::new().unwrap();
        let git_path = temp.path().to_path_buf();

        let test_keys = test_helpers::TestKeys::new(3);

        // Step 1: Initialize with a 1-signer config.
        let init_config = SignersConfig::with_artifact_signers_only(
            1,
            (vec![test_keys.pub_key(0).unwrap().clone()], 1),
        )
        .unwrap();

        let project_path = get_project_normalised_paths(&git_path, "github.com/test/repo").await?;
        let init_request = build_test_init_request(
            project_path,
            &init_config,
            &test_keys,
            git_path.clone(),
            "init-001",
        );

        let actor_ref = SignersInitialiser::spawn(());
        let init_result = actor_ref.ask(init_request).await;
        assert!(
            init_result.is_ok(),
            "Init should succeed: {:?}",
            init_result
        );

        // With a 1-signer config, initialisation records the submitter's
        // signature and activates the signers file at once: no signing step
        // is needed here.
        init_result.unwrap();

        // Step 2: Propose an update with 3 signers, signed by key0.
        // key0 is valid for updates because admin_keys() falls back to
        // artifact_signers when no explicit admin keys are set.
        let propose_config = SignersConfig::with_artifact_signers_only(
            2,
            (
                vec![
                    test_keys.pub_key(0).unwrap().clone(),
                    test_keys.pub_key(1).unwrap().clone(),
                    test_keys.pub_key(2).unwrap().clone(),
                ],
                2,
            ),
        )
        .unwrap();

        // Re-obtain project_path (the original was moved into init_request)
        let project_path = get_project_normalised_paths(&git_path, "github.com/test/repo").await?;
        let propose_request = build_test_propose_request(
            project_path,
            &propose_config,
            &test_keys,
            0, // key0 signs the proposal
            "propose-001",
        );

        let result = actor_ref.ask(propose_request).await;
        assert!(result.is_ok(), "Propose should succeed: {:?}", result);
        let propose_result = result.unwrap();

        // Step 3: Verify required_signers.
        // The proposer's (key0) signatures are recorded with the proposal,
        // so only key1 and key2 are still missing.
        let key0_b64 = test_keys.pub_key(0).unwrap().to_base64();
        let key1_b64 = test_keys.pub_key(1).unwrap().to_base64();
        let key2_b64 = test_keys.pub_key(2).unwrap().to_base64();

        assert_eq!(
            propose_result.required_signers.len(),
            2,
            "Should have 2 missing signers (key1 and key2), got: {:?}",
            propose_result.required_signers
        );
        assert!(
            !propose_result.required_signers.contains(&key0_b64),
            "key0 signed the proposal, should not be in required_signers"
        );
        assert!(
            propose_result.required_signers.contains(&key1_b64),
            "key1 has not signed yet, should be in required_signers"
        );
        assert!(
            propose_result.required_signers.contains(&key2_b64),
            "key2 has not signed yet, should be in required_signers"
        );

        Ok(())
    }
}
