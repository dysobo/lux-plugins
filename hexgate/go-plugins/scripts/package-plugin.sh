#!/usr/bin/env bash
set -euo pipefail

# Generic Hexgate external plugin packager.
# Builds a Go plugin module for one or more OS/ARCH targets, packages each binary
# into a .tar.gz archive, computes SHA-256 checksums, writes a hexgate.plugin.v1
# manifest.json, and updates/creates a hexgate.registry.v1 registry.json.

usage() {
  cat <<'EOF'
Usage:
  scripts/package-plugin.sh --dir <plugin_dir> [options]

Options:
  --dir <path>           Path to plugin Go module directory (required)
  --out <path>           Output directory (default: dist/plugins)
  --targets <list>       Comma-separated GOOS/GOARCH list (default: current host platform)
                         Example: linux/amd64,linux/arm64,darwin/arm64
  --base-url <url>       Base URL prefix for artifact/manifest URLs in JSON
                         (default: relative path, works with relative URL resolution)
  --id <plugin_id>       Override plugin ID (auto-detected from source if omitted)
  --category <cat>       Override category: storage|source|downloader (auto-detected)
  --name <display_name>  Override display name (auto-detected)
  --version <ver>        Override version (auto-detected)
  --desc <description>   Override description
  --registry-name <name> Name written into registry.json (default: "Hexgate External Plugins")
  -h, --help             Show this help
EOF
}

PLUGIN_DIR=""
OUT_DIR="dist/plugins"
TARGETS=""
BASE_URL=""
OVERRIDE_ID=""
OVERRIDE_CATEGORY=""
OVERRIDE_NAME=""
OVERRIDE_VERSION=""
OVERRIDE_DESC=""
REGISTRY_NAME="Hexgate External Plugins"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir) PLUGIN_DIR="$2"; shift 2 ;;
    --out) OUT_DIR="$2"; shift 2 ;;
    --targets) TARGETS="$2"; shift 2 ;;
    --base-url) BASE_URL="${2%/}"; shift 2 ;;
    --id) OVERRIDE_ID="$2"; shift 2 ;;
    --category) OVERRIDE_CATEGORY="$2"; shift 2 ;;
    --name) OVERRIDE_NAME="$2"; shift 2 ;;
    --version) OVERRIDE_VERSION="$2"; shift 2 ;;
    --desc) OVERRIDE_DESC="$2"; shift 2 ;;
    --registry-name) REGISTRY_NAME="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
done

if [[ -z "$PLUGIN_DIR" ]]; then
  echo "Error: --dir is required" >&2
  usage >&2
  exit 1
fi

if [[ ! -d "$PLUGIN_DIR" || ! -f "$PLUGIN_DIR/go.mod" ]]; then
  echo "Error: $PLUGIN_DIR is not a valid Go plugin module directory" >&2
  exit 1
fi

GO_BIN="${GO:-$(command -v go || true)}"
if [[ -z "$GO_BIN" ]]; then
  echo "Error: go binary not found in PATH" >&2
  exit 1
fi

if [[ -z "$TARGETS" ]]; then
  HOST_OS="$("$GO_BIN" env GOOS)"
  HOST_ARCH="$("$GO_BIN" env GOARCH)"
  TARGETS="${HOST_OS}/${HOST_ARCH}"
fi

ABS_PLUGIN_DIR="$(cd "$PLUGIN_DIR" && pwd)"
mkdir -p "$OUT_DIR"
ABS_OUT_DIR="$(cd "$OUT_DIR" && pwd)"

# Extract metadata from plugin main.go (can be overridden by CLI flags)
META_JSON="$(python3 - "$ABS_PLUGIN_DIR" "$OVERRIDE_ID" "$OVERRIDE_CATEGORY" "$OVERRIDE_NAME" "$OVERRIDE_VERSION" "$OVERRIDE_DESC" <<'PY'
import json, os, re, sys

plugin_dir, ov_id, ov_cat, ov_name, ov_ver, ov_desc = sys.argv[1:7]
src = ""
main_go = os.path.join(plugin_dir, "main.go")
if os.path.isfile(main_go):
    with open(main_go, "r", encoding="utf-8") as f:
        src = f.read()

def find_first(patterns, default="", flags=0):
    for pat in patterns:
        m = re.search(pat, src, flags)
        if m:
            return m.group(1).strip()
    return default

pid = ov_id or find_first([
    r'pluginID\s*=\s*"([^"]+)"',
    r'ID\s*:\s*"([^"]+)"',
], os.path.basename(plugin_dir))

ver = ov_ver or find_first([
    r'pluginVersion\s*=\s*"([^"]+)"',
    r'Version\s*:\s*"([^"]+)"',
], "0.1.0")

name = ov_name or find_first([
    r'DisplayName\s*:\s*"([^"]+)"',
], pid)

desc = ov_desc or find_first([
    r'UIEntry\s*:.*?Description\s*:\s*"([^"]+)"',
], "", flags=re.S)

cat = ov_cat
if not cat:
    if "CategorySource" in src:
        cat = "source"
    elif "CategoryDownloader" in src:
        cat = "downloader"
    elif "CategoryStorage" in src:
        cat = "storage"
    else:
        parent = os.path.basename(os.path.dirname(plugin_dir)).lower()
        if parent == "sources":
            cat = "source"
        elif parent == "downloaders":
            cat = "downloader"
        else:
            cat = "storage"

print(json.dumps({
    "id": pid.lower(),
    "category": cat,
    "display_name": name,
    "version": ver,
    "description": desc,
}))
PY
)"

PLUGIN_ID="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["id"])' "$META_JSON")"
PLUGIN_CATEGORY="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["category"])' "$META_JSON")"
PLUGIN_NAME="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["display_name"])' "$META_JSON")"
PLUGIN_VERSION="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["version"])' "$META_JSON")"
PLUGIN_DESC="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["description"])' "$META_JSON")"

case "$PLUGIN_CATEGORY" in
  storage) BIN_PREFIX="hexgate-driver" ;;
  source) BIN_PREFIX="hexgate-source" ;;
  downloader) BIN_PREFIX="hexgate-downloader" ;;
  *) echo "Error: unsupported category '$PLUGIN_CATEGORY'" >&2; exit 1 ;;
esac

PLUGIN_OUT_DIR="${ABS_OUT_DIR}/${PLUGIN_ID}"
mkdir -p "$PLUGIN_OUT_DIR"

TMP_BASE="${TMPDIR:-${ABS_OUT_DIR}/.tmp}"
mkdir -p "$TMP_BASE"
TMP_STAGE="$(mktemp -d "${TMP_BASE%/}/hexgate-pkg.XXXXXX")"
trap 'rm -rf "$TMP_STAGE"' EXIT

ARTIFACTS_FILE="${TMP_STAGE}/artifacts.jsonl"
: > "$ARTIFACTS_FILE"

IFS=',' read -r -a TARGET_ARR <<< "$TARGETS"
for target in "${TARGET_ARR[@]}"; do
  target="$(echo "$target" | tr -d '[:space:]')"
  [[ -z "$target" ]] && continue
  GOOS="${target%%/*}"
  GOARCH="${target##*/}"
  if [[ -z "$GOOS" || -z "$GOARCH" || "$GOOS" == "$target" ]]; then
    echo "Error: invalid target '$target' (expected GOOS/GOARCH)" >&2
    exit 1
  fi

  BIN_NAME="${BIN_PREFIX}-${PLUGIN_ID}"
  if [[ "$GOOS" == "windows" ]]; then
    BIN_NAME="${BIN_NAME}.exe"
  fi

  ARCHIVE_NAME="${BIN_PREFIX}-${PLUGIN_ID}-${PLUGIN_VERSION}-${GOOS}-${GOARCH}.tar.gz"
  case "${GOOS}/${GOARCH}" in
    */amd64) LUX_ARCH="x86_64" ;;
    darwin/arm64) LUX_ARCH="arm64" ;;
    */arm64) LUX_ARCH="aarch64" ;;
    *) LUX_ARCH="$GOARCH" ;;
  esac
  ZIP_NAME="org.hexgate.${PLUGIN_ID}-${PLUGIN_VERSION}-${GOOS}-${LUX_ARCH}.zip"
  STAGE_BIN_DIR="${TMP_STAGE}/${GOOS}_${GOARCH}"
  mkdir -p "$STAGE_BIN_DIR"

  echo "==> Building ${PLUGIN_ID} (${PLUGIN_CATEGORY}) v${PLUGIN_VERSION} for ${GOOS}/${GOARCH}..."
  (
    cd "$ABS_PLUGIN_DIR"
    GOWORK=off CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" \
      "$GO_BIN" build -ldflags="-s -w" -o "${STAGE_BIN_DIR}/${BIN_NAME}" .
  )
  chmod 0755 "${STAGE_BIN_DIR}/${BIN_NAME}"

  ARCHIVE_PATH="${PLUGIN_OUT_DIR}/${ARCHIVE_NAME}"
  tar -czf "$ARCHIVE_PATH" -C "$STAGE_BIN_DIR" "$BIN_NAME"

  ZIP_PATH="${PLUGIN_OUT_DIR}/${ZIP_NAME}"
  python3 - "$META_JSON" "$STAGE_BIN_DIR/$BIN_NAME" "$BIN_NAME" "$ZIP_PATH" <<'PY'
import hashlib, json, sys
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

meta = json.loads(sys.argv[1])
bin_path, bin_name, zip_path = sys.argv[2:5]
raw = open(bin_path, "rb").read()
bin_sha = hashlib.sha256(raw).hexdigest()
cat_map = {
    "storage": ("STORAGE", "vfs_storage", "vfs.storage"),
    "source": ("SOURCE", "vfs_source", "vfs.source"),
    "downloader": ("DOWNLOADER", "vfs_downloader", "vfs.downloader"),
}
upper_cat, ptype, cap = cat_map.get(meta["category"], ("STORAGE", "vfs_storage", "vfs.storage"))
manifest = {
    "formatVersion": 2,
    "id": f"org.hexgate.{meta['id']}",
    "aliases": [meta["id"]],
    "name": meta["display_name"],
    "version": meta["version"],
    "apiVersion": 3,
    "description": meta["description"],
    "runtime": {
        "kind": "process",
        "transport": "uds-http",
        "entrypoint": f"bin/{bin_name}",
    },
    "type": ptype,
    "category": upper_cat,
    "compatibleEditions": ["lux-hexgate"],
    "capabilities": [cap],
    "files": [{"path": f"bin/{bin_name}", "sha256": bin_sha}],
}
manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

def zinfo(name, mode):
    zi = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    zi.compress_type = ZIP_DEFLATED
    zi.create_system = 3
    zi.external_attr = (mode & 0xFFFF) << 16
    return zi

with ZipFile(zip_path, "w", compression=ZIP_DEFLATED) as zf:
    zf.writestr(zinfo(f"bin/{bin_name}", 0o100755), raw)
    zf.writestr(zinfo("manifest.json", 0o100644), manifest_bytes)
PY

  if command -v shasum >/dev/null 2>&1; then
    SHA256="$(shasum -a 256 "$ARCHIVE_PATH" | awk '{print $1}')"
    ZIP_SHA256="$(shasum -a 256 "$ZIP_PATH" | awk '{print $1}')"
  else
    SHA256="$(sha256sum "$ARCHIVE_PATH" | awk '{print $1}')"
    ZIP_SHA256="$(sha256sum "$ZIP_PATH" | awk '{print $1}')"
  fi
  SIZE_BYTES="$(wc -c < "$ARCHIVE_PATH" | tr -d '[:space:]')"
  ZIP_SIZE_BYTES="$(wc -c < "$ZIP_PATH" | tr -d '[:space:]')"

  if [[ -n "$BASE_URL" ]]; then
    ART_URL="${BASE_URL}/${PLUGIN_ID}/${ARCHIVE_NAME}"
    MANIFEST_ZIP_URL="${BASE_URL}/${PLUGIN_ID}/${ZIP_NAME}"
    ZIP_URL="${BASE_URL}/${PLUGIN_ID}/${ZIP_NAME}"
  else
    ART_URL="./${ARCHIVE_NAME}"
    MANIFEST_ZIP_URL="./${ZIP_NAME}"
    ZIP_URL="./${PLUGIN_ID}/${ZIP_NAME}"
  fi

  python3 - "$target" "$GOOS" "$LUX_ARCH" "$ART_URL" "$SHA256" "$SIZE_BYTES" "$ZIP_URL" "$MANIFEST_ZIP_URL" "$ZIP_SHA256" "$ZIP_SIZE_BYTES" >> "$ARTIFACTS_FILE" <<'PY'
import json, sys
print(json.dumps({
    "platform": sys.argv[1],
    "os": sys.argv[2],
    "lux_arch": sys.argv[3],
    "url": sys.argv[4],
    "sha256": sys.argv[5],
    "size": int(sys.argv[6]),
    "zip_url": sys.argv[7],
    "manifest_zip_url": sys.argv[8],
    "zip_sha256": sys.argv[9],
    "zip_size": int(sys.argv[10]),
}))
PY
done

MANIFEST_PATH="${PLUGIN_OUT_DIR}/manifest.json"
REGISTRY_PATH="${ABS_OUT_DIR}/registry.json"

python3 - "$META_JSON" "$ARTIFACTS_FILE" "$MANIFEST_PATH" "$REGISTRY_PATH" "$BASE_URL" "$REGISTRY_NAME" "${BIN_PREFIX}-${PLUGIN_ID}" <<'PY'
import datetime, json, os, sys

meta = json.loads(sys.argv[1])
artifacts_file, manifest_path, registry_path, base_url, registry_name, binary_name = sys.argv[2:8]
now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

artifacts = {}
platforms = []
with open(artifacts_file, "r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        item = json.loads(line)
        platforms.append(item["platform"])
        artifacts[item["platform"]] = {
            "url": item["manifest_zip_url"],
            "sha256": item["zip_sha256"],
            "size": item["zip_size"],
            "released_at": now,
        }

manifest = {
    "schema": "hexgate.plugin.v1",
    "id": meta["id"],
    "unified_id": f"org.hexgate.{meta['id']}",
    "category": meta["category"],
    "display_name": meta["display_name"],
    "version": meta["version"],
    "protocol": "lux-uds.v1",
    "api_version": "vfs.v1",
    "transport": "uds-http",
    "binary": binary_name,
    "description": meta["description"],
    "released_at": now,
    "compatibleEditions": ["lux-hexgate"],
    "artifacts": artifacts,
}

with open(manifest_path, "w", encoding="utf-8") as f:
    json.dump(manifest, f, ensure_ascii=False, indent=2)
    f.write("\n")

registry = {
    "schema": "hexgate.registry.v1",
    "name": registry_name,
    "updated_at": now,
    "plugins": [],
}
if os.path.isfile(registry_path):
    try:
        with open(registry_path, "r", encoding="utf-8") as f:
            loaded = json.load(f)
            if isinstance(loaded, dict) and isinstance(loaded.get("plugins"), list):
                registry = loaded
    except Exception:
        pass

manifest_url = f"{base_url}/{meta['id']}/manifest.json" if base_url else f"./{meta['id']}/manifest.json"
entry = {
    "id": meta["id"],
    "unified_id": f"org.hexgate.{meta['id']}",
    "category": meta["category"],
    "display_name": meta["display_name"],
    "version": meta["version"],
    "latest_version": meta["version"],
    "protocol": "lux-uds.v1",
    "api_version": "vfs.v1",
    "transport": "uds-http",
    "compatibleEditions": ["lux-hexgate"],
    "description": meta["description"],
    "manifest_url": manifest_url,
    "platforms": platforms,
}

plugins = [p for p in registry.get("plugins", []) if str(p.get("id", "")).lower() != meta["id"]]
plugins.append(entry)
plugins.sort(key=lambda p: (str(p.get("category", "")), str(p.get("id", ""))))

registry["schema"] = "hexgate.registry.v1"
registry["name"] = registry_name
registry["updated_at"] = now
registry["plugins"] = plugins

with open(registry_path, "w", encoding="utf-8") as f:
    json.dump(registry, f, ensure_ascii=False, indent=2)
    f.write("\n")

index_path = os.path.join(os.path.dirname(registry_path), "index.json")
index_doc = {
    "formatVersion": 1,
    "name": registry_name,
    "description": registry_name,
    "hexgateRegistry": "registry.json",
    "plugins": [],
}
if os.path.isfile(index_path):
    try:
        with open(index_path, "r", encoding="utf-8") as f:
            loaded = json.load(f)
            if isinstance(loaded, dict) and isinstance(loaded.get("plugins"), list):
                index_doc = loaded
    except Exception:
        pass

cat_meta = {
    "storage": ("STORAGE", "vfs_storage", "vfs.storage"),
    "source": ("SOURCE", "vfs_source", "vfs.source"),
    "downloader": ("DOWNLOADER", "vfs_downloader", "vfs.downloader"),
}
upper_cat, ptype, cap = cat_meta.get(meta["category"], ("STORAGE", "vfs_storage", "vfs.storage"))
packages = []
with open(artifacts_file, "r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        item = json.loads(line)
        packages.append({
            "platform": item["os"],
            "arch": item["lux_arch"],
            "url": item["zip_url"],
            "sha256": item["zip_sha256"],
        })

unified_id = f"org.hexgate.{meta['id']}"
index_entry = {
    "id": unified_id,
    "name": meta["display_name"],
    "description": meta["description"],
    "type": ptype,
    "category": upper_cat,
    "version": meta["version"],
    "runtime": "process",
    "transport": "uds-http",
    "aliases": [meta["id"]],
    "compatibleEditions": ["lux-hexgate"],
    "capabilities": [cap],
    "manifestUrl": manifest_url,
    "packages": packages,
}
idx_plugins = [p for p in index_doc.get("plugins", []) if str(p.get("id", "")) != unified_id]
idx_plugins.append(index_entry)
idx_plugins.sort(key=lambda p: str(p.get("id", "")))
index_doc["plugins"] = idx_plugins
with open(index_path, "w", encoding="utf-8") as f:
    json.dump(index_doc, f, ensure_ascii=False, indent=2)
    f.write("\n")
PY

echo "==> Packaged ${PLUGIN_ID} v${PLUGIN_VERSION}"
echo "    Manifest: ${MANIFEST_PATH}"
echo "    Registry: ${REGISTRY_PATH}"
echo "    Index:    ${ABS_OUT_DIR}/index.json"
