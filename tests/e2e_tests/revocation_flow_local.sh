#!/bin/bash
set -euo pipefail

# E2E test: revocation scenarios, using a local file server.
# It checks that:
# - a pending revocation does not prevent the download of a fully signed artifact,
# - a complete revocation prevents the download of a fully signed artifact,
# - a partially signed artifact can be revoked. While the revocation is
#   pending, signatures are still collected for the artifact. After the
#   revocation is complete, no additional signature is collected for it.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/lib/helpers.sh"
# Override URL functions with local file server variants
. "$SCRIPT_DIR/lib/urls_local.sh"

# --- Cleanup trap ---

SERVER_PID=""
FILE_SERVER_PID=""
E2E_GIT_REPO_PATH="${E2E_GIT_REPO_PATH:-}"
background_pids=()
to_delete_on_filesystem=()

cleanup() {
    if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
        kill "$SERVER_PID" 2>/dev/null
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    if [[ -n "$FILE_SERVER_PID" ]] && kill -0 "$FILE_SERVER_PID" 2>/dev/null; then
        kill "$FILE_SERVER_PID" 2>/dev/null
        wait "$FILE_SERVER_PID" 2>/dev/null || true
    fi
    for pid in "${background_pids[@]}"; do
        if kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
        fi
    done
    for path in "${to_delete_on_filesystem[@]}"; do
        if [[ -e "$path" ]]; then
            rm -rf "$path"
        fi
    done
}
trap cleanup EXIT

# --- Setup ---

base_dir="$(git rev-parse --show-toplevel)"

# --- Generate fixture files for the local file server ---

FILE_SERVER_DIR=$(mktemp -d)
to_delete_on_filesystem+=("$FILE_SERVER_DIR")
FS_PROJECT_DIR="$FILE_SERVER_DIR/e2e_project"
mkdir -p "$FS_PROJECT_DIR/$HIDDEN_SIGNERS_DIR"
mkdir -p "$FS_PROJECT_DIR/releases/v0.1"
mkdir -p "$FS_PROJECT_DIR/releases/v0.2"

printf '%sGenerating fixture files...%s ' "$DIM" "$RESET"

# 3 artifact signers (threshold 3) and 3 revocation keys (threshold 2).
# With a revocation threshold of 2, a revocation stays pending after the
# signature of its initiator. With an artifact threshold of 3, an artifact
# stays pending after 2 signatures, so an artifact signature can be collected
# while a revocation is pending.
cargo run --quiet --manifest-path "$base_dir/client-cli/Cargo.toml" -- new-signers-file \
    --artifact-signers-file "$KEY_0.pub" \
    --artifact-signers-file "$KEY_1.pub" \
    --artifact-signers-file "$KEY_2.pub" \
    -A 3 \
    --revocation-key "$(pubkey_of "$KEY_4")" \
    --revocation-key "$(pubkey_of "$KEY_5")" \
    --revocation-key "$(pubkey_of "$KEY_6")" \
    -R 2 \
    -o "$FS_PROJECT_DIR/$HIDDEN_SIGNERS_DIR/signers_file_1${_SIGNERS_SUFFIX}.json"

# Generate artifact binaries
dd if=/dev/urandom of="$FS_PROJECT_DIR/releases/v0.1/artifact.bin" bs=1024 count=4 2>/dev/null
dd if=/dev/urandom of="$FS_PROJECT_DIR/releases/v0.2/artifact.bin" bs=1024 count=4 2>/dev/null

# Generate SHA256SUMS files
(cd "$FS_PROJECT_DIR/releases/v0.1" && sha256sum artifact.bin > SHA256SUMS)
(cd "$FS_PROJECT_DIR/releases/v0.2" && sha256sum artifact.bin > SHA256SUMS)

printf '%s✓%s\n' "$GREEN" "$RESET"

# --- Build and start file server ---

printf '%sBuilding test-file-server...%s ' "$DIM" "$RESET"
cargo build -p test-file-server --quiet
printf '%s✓%s\n' "$GREEN" "$RESET"

FILE_SERVER_LOG="$FILE_SERVER_DIR/file_server.log"
"${base_dir}/target/debug/test-file-server" --dir "$FILE_SERVER_DIR" > "$FILE_SERVER_LOG" 2>&1 &
FILE_SERVER_PID=$!

# Wait for file server to emit its port
printf '%sWaiting for file server...%s ' "$DIM" "$RESET"
FILE_SERVER_PORT=""
for i in $(seq 1 30); do
    if [[ -f "$FILE_SERVER_LOG" ]]; then
        FILE_SERVER_PORT=$(grep -oP 'LISTENING_PORT=\K[0-9]+' "$FILE_SERVER_LOG" 2>/dev/null || true)
        if [[ -n "$FILE_SERVER_PORT" ]]; then
            break
        fi
    fi
    if ! kill -0 "$FILE_SERVER_PID" 2>/dev/null; then
        printf '%s✗%s\n' "$RED" "$RESET"
        printf '%sFile server process died unexpectedly.%s\n' "$RED" "$RESET"
        exit 1
    fi
    sleep 0.2
done

if [[ -z "$FILE_SERVER_PORT" ]]; then
    printf '%s✗%s\n' "$RED" "$RESET"
    printf '%sFile server did not report a port in time.%s\n' "$RED" "$RESET"
    exit 1
fi

FILE_SERVER_URL="http://localhost:${FILE_SERVER_PORT}"
printf '%s✓ %s%s\n' "$GREEN" "$FILE_SERVER_URL" "$RESET"

if [[ -n $debug ]]; then
    tail -f "$FILE_SERVER_LOG" &
    background_pids+=($!)
fi

# --- Set backend assertion overrides ---
export PROJECT_DIR_OVERRIDE="http/localhost/${FILE_SERVER_PORT}/e2e_project"
export RELEASE_DIR_TEMPLATE="releases/v%s"

# --- Start backend ---

# The assertions read the git repo of the backend, so this test always starts
# its own backend.
port="${ASFALOAD_SERVER_PORT:-$((3000 + RANDOM % 1000))}"
export ASFALOAD_SERVER_PORT="$port"
backend="http://localhost:$port"

E2E_GIT_REPO_PATH=$(mktemp -d)
to_delete_on_filesystem+=("$E2E_GIT_REPO_PATH")
init_backend_repo "$E2E_GIT_REPO_PATH"
export ASFALOAD_GIT_REPO_PATH="$E2E_GIT_REPO_PATH"

build_rest_api
"${base_dir}/target/debug/rest-api" > $E2E_GIT_REPO_PATH/server.log &
SERVER_PID=$!
if [[ -n $debug ]]; then
    tail -f  $E2E_GIT_REPO_PATH/server.log &
    background_pids+=($!)
fi

printf '%sWaiting for backend at %s with repo %s ...%s ' "$DIM" "$backend" "$ASFALOAD_GIT_REPO_PATH" "$RESET"
for i in $(seq 1 30); do
    if curl "$backend" --silent > /dev/null 2>&1; then
        printf '%s✓%s\n\n' "$GREEN" "$RESET"
        break
    fi
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        printf '%s✗%s\n' "$RED" "$RESET"
        printf '%sBackend process died unexpectedly.%s\n' "$RED" "$RESET"
        exit 1
    fi
    sleep 0.5
done

# Final check if the loop exhausted without connecting
if ! curl "$backend" --silent > /dev/null 2>&1; then
    printf '%s✗%s\n' "$RED" "$RESET"
    printf '%sBackend at %s did not become ready in 15s.%s\n' "$RED" "$backend" "$RESET"
    exit 1
fi

cd "$base_dir/client-cli/"

# The download command has no JSON output. Succeed only if the download fails
# and its output reports the revocation, so a failure for another reason is
# not taken as a revocation.
download_fails_as_revoked() {
    local output
    if output=$("$@" 2>&1); then
        echo "Download succeeded, but a revocation was expected"
        return 1
    fi
    if ! grep -q "has been revoked" <<<"$output"; then
        echo "Download failed, but not because of a revocation:"
        echo "$output"
        return 1
    fi
}

################################################################################
section "Repo Registration and Signers File Activation"
################################################################################

DIGEST=$(cargo run --quiet -- get-digest --json "$(signers_file 1)" | jq -r .digest)

run_step_json "Register repo with key0" \
    '.success == true' \
    cargo run --quiet -- register-repo --secret-key "$KEY_0" -u $backend --password $key_password --digest "$DIGEST" $(signers_file 1)

# All keys of the initial signers file must sign it.
for key in "$KEY_1" "$KEY_2" "$KEY_4" "$KEY_5"; do
    run_step_json "Sign signers file with $(basename "$key")" \
        '.is_complete == false' \
        cargo run --quiet -- sign-pending --secret-key "$key" -u "$backend" --password $key_password --digest "$DIGEST" $(pending_signers_file)
done

run_step_json "Sign signers file with key_6 (completes signature)" \
    '.is_complete == true' \
    cargo run --quiet -- sign-pending --secret-key "$KEY_6" -u "$backend" --password $key_password --digest "$DIGEST" $(pending_signers_file)

assert_signers_active

################################################################################
section "Fully Signed Release v0.1"
################################################################################

run_step_json "Register release v0.1 with key2 (which signs it)" \
    '.success == true' \
    cargo run --quiet -- register-assets --secret-key "$KEY_2" -u "$backend" --password $key_password --csum-file $(csum_file_url 0.1)
RELEASE_0_1_DIGEST=$(jq -r .index_digest <<<"$LAST_STEP_OUTPUT")

run_step_json "Sign release v0.1 index with key0 (2 of 3 signatures)" \
    '.is_complete == false' \
    cargo run --quiet -- sign-pending --secret-key "$KEY_0" -u "$backend" --password $key_password --digest "$RELEASE_0_1_DIGEST" $(release_index 0.1)

run_step_json "Sign release v0.1 index with key1 (completes, threshold=3)" \
    '.is_complete == true' \
    cargo run --quiet -- sign-pending --secret-key "$KEY_1" -u "$backend" --password $key_password --digest "$RELEASE_0_1_DIGEST" $(release_index 0.1)

assert_release_index_active "0.1"

DOWNLOAD_V01="$(mktemp)"
to_delete_on_filesystem+=("$DOWNLOAD_V01")
run_step "Download artifact v0.1 (fully signed)" \
    cargo run --quiet -- download -o "$DOWNLOAD_V01" -u "$backend" --type fileserver $(artifact_url 0.1)
assert_artifact_hash_matches "0.1" "artifact.bin" "$DOWNLOAD_V01"

################################################################################
section "Pending Revocation Does Not Prevent Download"
################################################################################

pk5="$(pubkey_of "$KEY_5")"
pk6="$(pubkey_of "$KEY_6")"
run_step_json "Initiate revocation of v0.1 with key4 (pending, key5 and key6 can still sign)" \
    ".required_signers | length == 2 and any(. == \"$pk5\") and any(. == \"$pk6\")" \
    cargo run --quiet -- revoke --secret-key "$KEY_4" -p $key_password -u "$backend" --digest "$RELEASE_0_1_DIGEST" $(release_index 0.1)
REVOCATION_0_1_DIGEST=$(jq -r .revocation_digest <<<"$LAST_STEP_OUTPUT")

V01_INDEX="$(_release_dir "0.1")/$INDEX_FILE"
assert_file_exists "$V01_INDEX.$REVOCATION_SUFFIX.$PENDING_SUFFIX" \
    "Release v0.1 pending revocation file"
assert_file_not_exists "$V01_INDEX.$REVOCATION_SUFFIX" \
    "Release v0.1 complete revocation file"
assert_release_index_active "0.1"

DOWNLOAD_V01_PENDING_REVOCATION="$(mktemp)"
to_delete_on_filesystem+=("$DOWNLOAD_V01_PENDING_REVOCATION")
run_step "Download artifact v0.1 (revocation pending)" \
    cargo run --quiet -- download -o "$DOWNLOAD_V01_PENDING_REVOCATION" -u "$backend" --type fileserver $(artifact_url 0.1)
assert_artifact_hash_matches "0.1" "artifact.bin" "$DOWNLOAD_V01_PENDING_REVOCATION"

################################################################################
section "Complete Revocation Prevents Download"
################################################################################

run_step_json "Sign revocation of v0.1 with key5 (completes, threshold=2)" \
    '.is_complete == true' \
    cargo run --quiet -- sign-pending --secret-key "$KEY_5" -p $key_password -u "$backend" --digest "$REVOCATION_0_1_DIGEST" "$(release_index 0.1).$REVOCATION_SUFFIX.$PENDING_SUFFIX"

assert_release_index_revoked "0.1"
assert_revocation_signers "0.1" "$KEY_4" "$KEY_5" "$KEY_6"
assert_last_commit_contains "$REVOCATION_SUFFIX"

tmp=$(mktemp); to_delete_on_filesystem+=("$tmp")
run_step "Download artifact v0.1 fails because it is revoked" \
    download_fails_as_revoked \
    cargo run --quiet -- download -o "$tmp" -u "$backend" --type fileserver $(artifact_url 0.1)

################################################################################
section "Revocation of a Partially Signed Release v0.2"
################################################################################

run_step_json "Register release v0.2 with key2 (1 of 3 signatures)" \
    '.success == true' \
    cargo run --quiet -- register-assets --secret-key "$KEY_2" -u "$backend" --password $key_password --csum-file $(csum_file_url 0.2)
RELEASE_0_2_DIGEST=$(jq -r .index_digest <<<"$LAST_STEP_OUTPUT")

assert_release_index_pending "0.2"
assert_release_index_signature_count "0.2" 1

run_step_json "Initiate revocation of v0.2 with key4 (pending)" \
    ".required_signers | length == 2 and any(. == \"$pk5\") and any(. == \"$pk6\")" \
    cargo run --quiet -- revoke --secret-key "$KEY_4" -p $key_password -u "$backend" --digest "$RELEASE_0_2_DIGEST" $(release_index 0.2)
REVOCATION_0_2_DIGEST=$(jq -r .revocation_digest <<<"$LAST_STEP_OUTPUT")

V02_INDEX="$(_release_dir "0.2")/$INDEX_FILE"
assert_file_exists "$V02_INDEX.$REVOCATION_SUFFIX.$PENDING_SUFFIX" \
    "Release v0.2 pending revocation file"

# A pending revocation does not stop the signature collection of the index.
run_step_json "Sign v0.2 index with key0 while the revocation is pending (2 of 3 signatures)" \
    '.is_complete == false' \
    cargo run --quiet -- sign-pending --secret-key "$KEY_0" -u "$backend" --password $key_password --digest "$RELEASE_0_2_DIGEST" $(release_index 0.2)

assert_release_index_pending "0.2"
assert_release_index_signature_count "0.2" 2
assert_file_exists "$V02_INDEX.$REVOCATION_SUFFIX.$PENDING_SUFFIX" \
    "Release v0.2 revocation still pending"

run_step_json "Sign revocation of v0.2 with key6 (completes, threshold=2)" \
    '.is_complete == true' \
    cargo run --quiet -- sign-pending --secret-key "$KEY_6" -p $key_password -u "$backend" --digest "$REVOCATION_0_2_DIGEST" "$(release_index 0.2).$REVOCATION_SUFFIX.$PENDING_SUFFIX"

# The signatures collected for the index are moved to the revoked path, and
# the index never gets a complete signature.
assert_file_exists "$V02_INDEX.$REVOCATION_SUFFIX" \
    "Release v0.2 revocation file"
assert_file_exists "$V02_INDEX.$REVOCATION_SUFFIX.$SIGNATURES_SUFFIX" \
    "Release v0.2 revocation signatures"
assert_file_exists "$V02_INDEX.$PENDING_SIGNATURES_SUFFIX.$REVOKED_SUFFIX" \
    "Release v0.2 pending signatures marked revoked"
assert_file_not_exists "$V02_INDEX.$PENDING_SIGNATURES_SUFFIX" \
    "Release v0.2 pending signatures removed"
assert_file_not_exists "$V02_INDEX.$SIGNATURES_SUFFIX" \
    "Release v0.2 complete signatures"
assert_json_field "$V02_INDEX.$PENDING_SIGNATURES_SUFFIX.$REVOKED_SUFFIX" \
    '.entries | keys | length == 2' \
    "Release v0.2 revoked pending signatures keep the signatures of key2 and key0"

# Key1 is the only artifact signer that did not sign the v0.2 index.
run_step_json "List pending for key1 (revoked v0.2 index not listed)" \
    '.pending_files | length == 0' \
    cargo run --quiet -- list-pending --secret-key "$KEY_1" -u "$backend" --password $key_password

expect_fail_json "Sign revoked v0.2 index with key1" \
    '.error | contains("Cannot sign a revoked file")' \
    cargo run --quiet -- sign-pending --secret-key "$KEY_1" -u "$backend" --password $key_password --digest "$RELEASE_0_2_DIGEST" $(release_index 0.2)

# The failed signature attempt must not change the collected signatures.
assert_json_field "$V02_INDEX.$PENDING_SIGNATURES_SUFFIX.$REVOKED_SUFFIX" \
    '.entries | keys | length == 2' \
    "Release v0.2 revoked pending signatures unchanged"
assert_file_not_exists "$V02_INDEX.$PENDING_SIGNATURES_SUFFIX" \
    "Release v0.2 pending signatures not recreated"
assert_file_not_exists "$V02_INDEX.$SIGNATURES_SUFFIX" \
    "Release v0.2 complete signatures not created"

# The index never got a complete signature, so it has no local signers copy
# and the backend cannot give the artifact info. The client reports the
# artifact as not signed, not as revoked.
tmp=$(mktemp); to_delete_on_filesystem+=("$tmp")
expect_fail "Download artifact v0.2 (revoked before complete signature)" \
    cargo run --quiet -- download -o "$tmp" -u "$backend" --type fileserver $(artifact_url 0.2)

################################################################################
print_summary
