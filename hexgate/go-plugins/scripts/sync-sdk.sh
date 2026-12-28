#!/usr/bin/env bash
set -euo pipefail

# Sync pkg/vfsplugin from the public Hexgate repository into ./sdk/vfsplugin.
# Usage:
#   ./scripts/sync-sdk.sh                                    # pull from GitHub main
#   ./scripts/sync-sdk.sh --ref v1.2.0                       # pull a specific tag/branch/commit
#   ./scripts/sync-sdk.sh --local ../Hexgate/pkg/vfsplugin   # copy from a local checkout

REPO_URL="${HEXGATE_REPO_URL:-https://github.com/Qoo-330ml/Hexgate.git}"
REF="${HEXGATE_REF:-main}"
LOCAL_PATH=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo) REPO_URL="$2"; shift 2 ;;
    --ref) REF="$2"; shift 2 ;;
    --local) LOCAL_PATH="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: $0 [--repo <git_url>] [--ref <branch|tag|sha>] [--local <path/to/pkg/vfsplugin>]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
TARGET_DIR="$REPO_ROOT/sdk/vfsplugin"

if [[ -n "$LOCAL_PATH" ]]; then
  if [[ ! -f "$LOCAL_PATH/go.mod" ]]; then
    echo "Error: $LOCAL_PATH/go.mod not found" >&2
    exit 1
  fi
  rm -rf "$TARGET_DIR"
  mkdir -p "$(dirname "$TARGET_DIR")"
  cp -R "$LOCAL_PATH" "$TARGET_DIR"
  echo "Synced sdk/vfsplugin from local path: $LOCAL_PATH"
  exit 0
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Sparse-checking out pkg/vfsplugin from $REPO_URL (ref: $REF)..."
git clone --depth 1 --filter=blob:none --sparse --branch "$REF" "$REPO_URL" "$TMP_DIR/hexgate" >/dev/null
git -C "$TMP_DIR/hexgate" sparse-checkout set pkg/vfsplugin >/dev/null

if [[ ! -f "$TMP_DIR/hexgate/pkg/vfsplugin/go.mod" ]]; then
  echo "Error: pkg/vfsplugin/go.mod not found in $REPO_URL@$REF" >&2
  exit 1
fi

COMMIT_SHA="$(git -C "$TMP_DIR/hexgate" rev-parse --short HEAD)"
rm -rf "$TARGET_DIR"
mkdir -p "$(dirname "$TARGET_DIR")"
cp -R "$TMP_DIR/hexgate/pkg/vfsplugin" "$TARGET_DIR"
echo "Synced sdk/vfsplugin from $REPO_URL@$REF ($COMMIT_SHA)"
