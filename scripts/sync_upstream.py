#!/usr/bin/env python3
"""Additive-only upstream sync for dysobo/lux-plugins from Qoo-330ml/Lux-plugins.

Design guarantees:
1. Additive-only ("只增不删"):
   - Never deletes any plugin from index.json or hexgate/registry.json (protects hdhive AND any
     other plugin like hdhaven if upstream ever removes it later).
   - Never deletes existing manifest/source files when upstream deletes them.
2. Never imports upstream `.github/**` workflows (prevents upstream CI from wiping custom plugins).
3. Anti-half-baked guard:
   - Defers cleanly (exit 0, no changes) if upstream main has in_progress/queued CI runs.
   - Verifies all new/updated upstream Release zip assets download & match SHA-256 before modifying
     local files or pushing main.
4. Zero 404 window:
   - Uploads all new/updated Release zip assets to dysobo/lux-plugins concurrently and verifies
     HTTP 200 + exact Content-Length on all new assets AND hdhive assets BEFORE pushing main.
"""

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone, timedelta

UPSTREAM_REPO = os.environ.get("UPSTREAM_REPO", "Qoo-330ml/Lux-plugins")
TARGET_REPO = os.environ.get("TARGET_REPO", "dysobo/lux-plugins")
STATE_FILE = ".upstream-sync-sha"
PROTECTED_PATHS = (
    ".github",
    "scripts/sync_upstream.py",
    STATE_FILE,
    "hexgate/hdhive",
    "hexgate/go-plugins/sources/hdhive",
)
SKIP_COPY_FILES = {
    "index.json",
    "hexgate/registry.json",
    "plugins.json",
    "hexgate/plugins.json",
    "scripts/sync_upstream.py",
    STATE_FILE,
}
UPSTREAM_RE = re.compile(re.escape(UPSTREAM_REPO), re.IGNORECASE)
BJT = timezone(timedelta(hours=8))


def log(msg: str) -> None:
    ts = datetime.now(BJT).strftime("%Y-%m-%d %H:%M:%S UTC+8")
    print(f"[{ts}] {msg}", flush=True)


def parse_semver(ver: str) -> tuple:
    nums = [int(x) for x in re.findall(r"\d+", ver or "0")]
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums[:4])


def replace_repo_refs(obj):
    if isinstance(obj, str):
        return UPSTREAM_RE.sub(TARGET_REPO, obj)
    if isinstance(obj, list):
        return [replace_repo_refs(x) for x in obj]
    if isinstance(obj, dict):
        return {k: replace_repo_refs(v) for k, v in obj.items()}
    return obj


def is_protected(rel: str) -> bool:
    rel = rel.replace("\\", "/")
    while rel.startswith("./"):
        rel = rel[2:]
    rel = rel.lstrip("/")
    for p in PROTECTED_PATHS:
        if rel == p or rel.startswith(p + "/"):
            return True
    return False


def merge_plugin_array_additive(local_list: list, upstream_list: list, ver_key: str = "version") -> list:
    """Additive-only merge for JSON arrays of plugin objects keyed by 'id'."""
    order = []
    merged = {}
    for item in local_list:
        pid = item["id"]
        order.append(pid)
        merged[pid] = item
    for up_item in upstream_list:
        pid = up_item["id"]
        if pid not in merged:
            order.append(pid)
            merged[pid] = up_item
        else:
            cur_v = merged[pid].get(ver_key, "")
            up_v = up_item.get(ver_key, "")
            if parse_semver(up_v) >= parse_semver(cur_v):
                merged[pid] = up_item
    return [merged[pid] for pid in order]


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def gh_request(method: str, url: str, token: str = "", body=None, content_type: str = "application/json", timeout: int = 120):
    headers = {
        "User-Agent": "dysobo-lux-plugins-auto-sync",
        "Accept": "application/vnd.github+json",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode("utf-8")
        else:
            data = body
        headers["Content-Type"] = content_type

    last_err = None
    for attempt in range(1, 5):
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
                parsed = json.loads(raw.decode("utf-8")) if raw else {}
                return resp.status, parsed
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", "replace")
            if e.code in (500, 502, 503, 504) and attempt < 4:
                log(f"Retry HTTP {e.code} ({attempt}/4) for {method} {url}")
                time.sleep(2 * attempt)
                last_err = e
                continue
            try:
                parsed = json.loads(err_body) if err_body.strip() else {}
            except Exception:
                parsed = {"raw": err_body[:500]}
            return e.code, parsed
        except Exception as e:
            last_err = e
            if attempt < 4:
                log(f"Retry error ({attempt}/4) for {method} {url}: {e}")
                time.sleep(2 * attempt)
                continue
            raise
    raise last_err


def check_upstream_ci_busy(token: str) -> bool:
    """Return True if upstream main currently has queued or in_progress workflow runs."""
    url = f"https://api.github.com/repos/{UPSTREAM_REPO}/actions/runs?branch=main&per_page=8"
    status, data = gh_request("GET", url, token=token, timeout=30)
    if status != 200:
        log(f"Warning: could not inspect upstream CI runs (HTTP {status}); continuing with asset checks.")
        return False
    for run in data.get("workflow_runs", []):
        if run.get("status") in ("queued", "in_progress", "waiting", "requested", "pending"):
            log(f"Upstream CI run busy: id={run.get('id')} name={run.get('name')!r} status={run.get('status')}")
            return True
    return False


def download_and_verify_one(asset: dict, assets_dir: str) -> tuple[dict, str, int]:
    dst = os.path.join(assets_dir, asset["name"])
    tmp = dst + ".part"
    last_err = None
    for attempt in range(1, 5):
        try:
            req = urllib.request.Request(
                asset["src_url"],
                headers={"User-Agent": "dysobo-lux-plugins-auto-sync"},
            )
            with urllib.request.urlopen(req, timeout=180) as r, open(tmp, "wb") as out:
                shutil.copyfileobj(r, out)
            got = sha256_file(tmp)
            if got != asset["sha256"]:
                raise RuntimeError(
                    f"SHA256 mismatch for {asset['name']}: got={got}, expected={asset['sha256']}"
                )
            os.replace(tmp, dst)
            sz = os.path.getsize(dst)
            log(f"DOWNLOAD_VERIFIED: {asset['name']} ({sz} bytes)")
            return asset, dst, sz
        except Exception as e:
            last_err = e
            if os.path.exists(tmp):
                os.remove(tmp)
            if attempt < 4:
                log(f"Retry download ({attempt}/4) {asset['name']}: {e}")
                time.sleep(2 * attempt)
    raise RuntimeError(f"Failed downloading {asset['name']}: {last_err}")


def ensure_release(tag: str, title: str, token: str) -> dict:
    url = f"https://api.github.com/repos/{TARGET_REPO}/releases/tags/{tag}"
    status, rel = gh_request("GET", url, token=token, timeout=30)
    if status == 200:
        if rel.get("name") != title:
            ps, updated = gh_request(
                "PATCH",
                f"https://api.github.com/repos/{TARGET_REPO}/releases/{rel['id']}",
                token=token,
                body={"name": title},
                timeout=30,
            )
            if ps == 200:
                log(f"RELEASE_TITLE_UPDATED: {tag} -> {title}")
                rel = updated
        return rel
    if status != 404:
        raise RuntimeError(f"GET release {tag} failed: HTTP {status} {rel}")
    status, rel = gh_request(
        "POST",
        f"https://api.github.com/repos/{TARGET_REPO}/releases",
        token=token,
        body={
            "tag_name": tag,
            "target_commitish": "main",
            "name": title,
            "body": f"Auto-synced prebuilt package release for `{tag}` from upstream.",
            "draft": False,
            "prerelease": False,
        },
        timeout=30,
    )
    if status not in (200, 201):
        raise RuntimeError(f"Create release {tag} failed: HTTP {status} {rel}")
    log(f"RELEASE_CREATED: {tag} (id={rel['id']})")
    return rel


def upload_one_asset(asset: dict, rel: dict, fpath: str, fsize: int, token: str) -> None:
    payload = open(fpath, "rb").read()
    cur_rel = rel
    for attempt in range(1, 4):
        existing = {x["name"]: x for x in cur_rel.get("assets", [])}
        if (
            asset["name"] in existing
            and existing[asset["name"]].get("size") == fsize
            and existing[asset["name"]].get("state") == "uploaded"
        ):
            log(f"ASSET_ALREADY_UPLOADED: {asset['tag']}/{asset['name']} ({fsize} bytes)")
            return
        if asset["name"] in existing:
            aid = existing[asset["name"]]["id"]
            ds, derr = gh_request(
                "DELETE",
                f"https://api.github.com/repos/{TARGET_REPO}/releases/assets/{aid}",
                token=token,
                timeout=30,
            )
            if ds not in (200, 204, 404):
                raise RuntimeError(f"Failed deleting stale asset {aid}: HTTP {ds} {derr}")
        upload_base = cur_rel["upload_url"].split("{")[0]
        upload_url = f"{upload_base}?name={asset['name']}"
        us, up_resp = gh_request(
            "POST",
            upload_url,
            token=token,
            body=payload,
            content_type="application/zip",
            timeout=180,
        )
        if us in (200, 201) and up_resp.get("state") == "uploaded":
            log(f"UPLOAD_OK: {asset['tag']}/{asset['name']} ({up_resp.get('size')} bytes)")
            return
        if attempt < 3:
            log(f"Retry upload ({attempt}/3) for {asset['tag']}/{asset['name']}: HTTP {us} {up_resp}")
            time.sleep(2 * attempt)
            rs, refreshed = gh_request(
                "GET",
                f"https://api.github.com/repos/{TARGET_REPO}/releases/{cur_rel['id']}",
                token=token,
                timeout=30,
            )
            if rs == 200:
                cur_rel = refreshed
            continue
        raise RuntimeError(f"Upload failed {asset['tag']}/{asset['name']}: HTTP {us} {up_resp}")


class HeadRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Preserve HEAD method across 301/302/303/307/308 redirects (avoid downloading asset body)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None and req.get_method() == "HEAD":
            new_req.method = "HEAD"
        return new_req


HEAD_OPENER = urllib.request.build_opener(HeadRedirectHandler())


def head_verify(url: str, expected_size: int | None = None) -> tuple[int, int]:
    last_err = None
    for attempt in range(1, 5):
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "dysobo-lux-plugins-auto-sync"},
            method="HEAD",
        )
        try:
            with HEAD_OPENER.open(req, timeout=30) as r:
                cl = int(r.headers.get("Content-Length", "-1"))
                if r.status != 200:
                    raise RuntimeError(f"HTTP {r.status}")
                if expected_size is not None and cl != expected_size:
                    raise RuntimeError(f"Content-Length {cl} != expected {expected_size}")
                return r.status, cl
        except Exception as e:
            last_err = e
            if attempt < 4:
                time.sleep(2 * attempt)
    raise RuntimeError(f"HEAD verify failed for {url}: {last_err}")


def write_summary(lines: list[str]) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="Check diff & validate without uploading/pushing")
    ap.add_argument("--repo-dir", default=os.getcwd(), help="Path to dysobo/lux-plugins checkout")
    args = ap.parse_args()

    repo_dir = os.path.abspath(args.repo_dir)
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not args.dry_run and not token:
        raise RuntimeError("GITHUB_TOKEN is required unless --dry-run is set")

    # 1. Read last synced upstream SHA
    state_path = os.path.join(repo_dir, STATE_FILE)
    prev_sha = open(state_path, "r", encoding="utf-8").read().strip() if os.path.exists(state_path) else ""

    # 2. Query upstream HEAD commit
    st, up_commit = gh_request(
        "GET", f"https://api.github.com/repos/{UPSTREAM_REPO}/commits/main", token=token, timeout=30
    )
    if st != 200:
        raise RuntimeError(f"Failed fetching upstream HEAD: HTTP {st} {up_commit}")
    up_sha = up_commit["sha"]
    up_short = up_sha[:7]
    log(f"Upstream main HEAD: {up_short} ({up_commit['commit']['message'].splitlines()[0]})")
    log(f"Last synced SHA:    {prev_sha[:7] if prev_sha else '<none>'}")

    if prev_sha and (up_sha == prev_sha or up_sha.startswith(prev_sha) or prev_sha.startswith(up_sha)):
        log("NO_UPSTREAM_CHANGE: already up to date.")
        write_summary([f"### No upstream updates", f"- Upstream `{UPSTREAM_REPO}` remains at `{up_short}`."])
        return 0

    # 3. Anti-half-baked guard: defer if upstream CI is currently building
    if check_upstream_ci_busy(token):
        log("DEFERRED: upstream CI build in progress; will sync cleanly on next run.")
        write_summary([f"### Deferred (upstream CI busy)", f"- Upstream `{up_short}` currently has active CI runs; skipping to avoid half-baked release."])
        return 0

    with tempfile.TemporaryDirectory(prefix="lux-auto-sync-") as tmpdir:
        up_dir = os.path.join(tmpdir, "upstream")
        assets_dir = os.path.join(tmpdir, "assets")
        os.makedirs(assets_dir, exist_ok=True)

        # 4. Clone upstream (shallow enough to cover prev_sha if present; fallback to full depth if needed)
        clone_url = f"https://github.com/{UPSTREAM_REPO}.git"
        subprocess.check_call(["git", "clone", "--depth", "100", "--branch", "main", clone_url, up_dir])
        actual_up_sha = subprocess.check_output(["git", "-C", up_dir, "rev-parse", "HEAD"], text=True).strip()
        actual_short = actual_up_sha[:7]

        # 5. Load current dysobo & upstream catalogs
        dy_idx_path = os.path.join(repo_dir, "index.json")
        dy_reg_path = os.path.join(repo_dir, "hexgate/registry.json")
        dy_idx = json.load(open(dy_idx_path, "r", encoding="utf-8"))
        dy_reg = json.load(open(dy_reg_path, "r", encoding="utf-8"))
        up_idx_raw = json.load(open(os.path.join(up_dir, "index.json"), "r", encoding="utf-8"))
        up_reg_raw = json.load(open(os.path.join(up_dir, "hexgate/registry.json"), "r", encoding="utf-8"))

        up_idx_rewritten = replace_repo_refs(up_idx_raw)
        up_reg_rewritten = replace_repo_refs(up_reg_raw)

        # 6. Additive-only merge for index.json (never delete existing plugins!)
        dy_by_id = {p["id"]: p for p in dy_idx["plugins"]}
        up_raw_by_id = {p["id"]: p for p in up_idx_raw["plugins"]}
        merged_by_id = dict(dy_by_id)

        added_plugins = []
        upgraded_plugins = []
        unchanged_or_newer = []
        assets_to_sync = []

        for up_p in up_idx_rewritten["plugins"]:
            pid = up_p["id"]
            if pid not in dy_by_id:
                merged_by_id[pid] = up_p
                added_plugins.append((pid, up_p.get("version", ""), up_p.get("name", pid)))
                for pkg in up_raw_by_id[pid].get("packages", []):
                    assets_to_sync.append((pid, up_p.get("version", ""), pkg))
            else:
                cur_p = dy_by_id[pid]
                cur_ver = cur_p.get("version", "")
                up_ver = up_p.get("version", "")
                if parse_semver(up_ver) < parse_semver(cur_ver):
                    log(f"SKIP_DOWNGRADE: {pid} local={cur_ver} > upstream={up_ver}")
                    unchanged_or_newer.append(pid)
                    continue
                if json.dumps(cur_p, sort_keys=True) != json.dumps(up_p, sort_keys=True):
                    merged_by_id[pid] = up_p
                    upgraded_plugins.append((pid, cur_ver, up_ver, up_p.get("name", pid)))
                    cur_pkg_map = {(x.get("url"), x.get("sha256")) for x in cur_p.get("packages", [])}
                    for pkg_raw, pkg_rew in zip(
                        up_raw_by_id[pid].get("packages", []), up_p.get("packages", [])
                    ):
                        if (pkg_rew.get("url"), pkg_rew.get("sha256")) not in cur_pkg_map:
                            assets_to_sync.append((pid, up_ver, pkg_raw))

        preserved_only_local = sorted(set(dy_by_id) - {p["id"] for p in up_idx_rewritten["plugins"]})
        log(
            f"Catalog diff: added={len(added_plugins)}, upgraded={len(upgraded_plugins)}, "
            f"preserved_local_only={preserved_only_local}, assets_to_sync={len(assets_to_sync)}"
        )

        # Build asset descriptors
        release_assets = []
        for pid, ver, pkg in assets_to_sync:
            url = pkg["url"]
            m = re.search(r"/releases/download/([^/]+)/([^/]+)$", url)
            if not m:
                raise RuntimeError(f"Unexpected release asset URL for {pid}: {url}")
            tag, fname = m.group(1), m.group(2)
            release_assets.append({
                "plugin_id": pid,
                "version": ver,
                "tag": tag,
                "title": f"{pid} ({ver})",
                "name": fname,
                "src_url": url,
                "sha256": pkg["sha256"],
            })

        # 7. Additive-only merge for hexgate/registry.json (never delete existing entries!)
        dy_reg_by_id = {p["id"]: p for p in dy_reg["plugins"]}
        merged_reg_by_id = dict(dy_reg_by_id)
        for up_rp in up_reg_rewritten["plugins"]:
            rid = up_rp["id"]
            if rid not in dy_reg_by_id:
                merged_reg_by_id[rid] = up_rp
            else:
                cur_rv = dy_reg_by_id[rid].get("latest_version", "")
                up_rv = up_rp.get("latest_version", "")
                if parse_semver(up_rv) >= parse_semver(cur_rv):
                    merged_reg_by_id[rid] = up_rp

        # 8. Download & SHA-256 verify all changed/new release assets FIRST (anti-half-baked gate)
        downloaded = []
        if release_assets:
            log(f"Downloading & verifying {len(release_assets)} release assets concurrently...")
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                futs = [pool.submit(download_and_verify_one, a, assets_dir) for a in release_assets]
                for fut in concurrent.futures.as_completed(futs):
                    downloaded.append(fut.result())

        if args.dry_run:
            log("DRY_RUN_OK: all upstream assets verified; skipping upload/commit/push.")
            return 0

        # 9. Upload all assets to dysobo/lux-plugins Releases BEFORE modifying/pushing main
        if downloaded:
            # Ensure releases sequentially per unique tag (avoid duplicate creation races)
            rel_cache = {}
            for a, _, _ in downloaded:
                if a["tag"] not in rel_cache:
                    rel_cache[a["tag"]] = ensure_release(a["tag"], a["title"], token)

            log(f"Uploading {len(downloaded)} release assets concurrently...")
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                futs = [
                    pool.submit(upload_one_asset, a, rel_cache[a["tag"]], fpath, fsize, token)
                    for a, fpath, fsize in downloaded
                ]
                for fut in concurrent.futures.as_completed(futs):
                    fut.result()

            # Verify every single new/updated download link returns HTTP 200 + exact Content-Length
            log(f"Verifying {len(downloaded)} dysobo download URLs...")
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                checks = []
                for a, _, fsize in downloaded:
                    dl_url = f"https://github.com/{TARGET_REPO}/releases/download/{a['tag']}/{a['name']}"
                    checks.append((a, dl_url, pool.submit(head_verify, dl_url, fsize)))
                for a, dl_url, fut in checks:
                    code, cl = fut.result()
                    log(f"DOWNLOAD_LINK_OK: {a['tag']}/{a['name']} (HTTP {code}, {cl} bytes)")

        # Always spot-check hdhive links remain 200 OK
        if "org.hexgate.hdhive" in merged_by_id:
            for pkg in merged_by_id["org.hexgate.hdhive"].get("packages", []):
                code, cl = head_verify(pkg["url"])
                log(f"HDHIVE_LINK_OK: {os.path.basename(pkg['url'])} (HTTP {code}, {cl} bytes)")

        # 10. Sync source/manifest files from upstream (additive-only: NEVER delete files, NEVER touch protected paths)
        copied_files = 0
        have_prev = False
        if prev_sha:
            rc = subprocess.call(
                ["git", "-C", up_dir, "cat-file", "-e", f"{prev_sha}^{{commit}}"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            have_prev = rc == 0

        if have_prev:
            diff_lines = subprocess.check_output(
                ["git", "-C", up_dir, "diff", "--name-status", f"{prev_sha}..{actual_up_sha}"],
                text=True,
            ).splitlines()
            rel_candidates = []
            for ln in diff_lines:
                if not ln.strip():
                    continue
                parts = ln.split("\t")
                status = parts[0]
                if status.startswith("D"):
                    log(f"SKIP_UPSTREAM_DELETE (additive-only): {parts[-1]}")
                    continue
                rel_candidates.append(parts[-1])
        else:
            # Fallback: walk entire upstream tree (additive-only)
            rel_candidates = subprocess.check_output(
                ["git", "-C", up_dir, "ls-files"], text=True
            ).splitlines()

        for rel in rel_candidates:
            rel = rel.strip()
            if not rel or rel in SKIP_COPY_FILES or is_protected(rel):
                continue
            src = os.path.join(up_dir, rel)
            if not os.path.isfile(src):
                continue
            dst = os.path.join(repo_dir, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            if rel.endswith(".json") or rel == "README.md":
                txt = UPSTREAM_RE.sub(TARGET_REPO, open(src, "r", encoding="utf-8").read())
                if not os.path.exists(dst) or open(dst, "r", encoding="utf-8").read() != txt:
                    open(dst, "w", encoding="utf-8").write(txt)
                    copied_files += 1
            else:
                if not os.path.exists(dst) or sha256_file(src) != sha256_file(dst):
                    shutil.copy2(src, dst)
                    copied_files += 1

        # 10b. Additive-only merge for plugins.json and hexgate/plugins.json (if present)
        for rel_arr in ("plugins.json", "hexgate/plugins.json"):
            up_arr_path = os.path.join(up_dir, rel_arr)
            dy_arr_path = os.path.join(repo_dir, rel_arr)
            if os.path.isfile(up_arr_path):
                up_arr = replace_repo_refs(json.load(open(up_arr_path, "r", encoding="utf-8")))
                local_arr = json.load(open(dy_arr_path, "r", encoding="utf-8")) if os.path.isfile(dy_arr_path) else []
                merged_arr = merge_plugin_array_additive(local_arr, up_arr, ver_key="version")
                assert len(merged_arr) >= len(local_arr), f"Additive invariant violated on {rel_arr}!"
                with open(dy_arr_path, "w", encoding="utf-8") as f:
                    json.dump(merged_arr, f, ensure_ascii=False, indent=2)
                    f.write("\n")

        # 11. Write merged index.json, hexgate/registry.json, and .upstream-sync-sha
        new_idx = dict(up_idx_rewritten)
        new_idx["plugins"] = sorted(merged_by_id.values(), key=lambda p: p["id"])
        with open(dy_idx_path, "w", encoding="utf-8") as f:
            json.dump(new_idx, f, ensure_ascii=False, indent=2)
            f.write("\n")

        new_reg = dict(up_reg_rewritten)
        new_reg["plugins"] = sorted(merged_reg_by_id.values(), key=lambda p: p["id"])
        with open(dy_reg_path, "w", encoding="utf-8") as f:
            json.dump(new_reg, f, ensure_ascii=False, indent=2)
            f.write("\n")

        with open(state_path, "w", encoding="utf-8") as f:
            f.write(actual_up_sha + "\n")

        # 12. Strict final safety assertions before commit/push
        assert len(new_idx["plugins"]) >= len(dy_idx["plugins"]), "Additive invariant violated on index.json!"
        assert len(new_reg["plugins"]) >= len(dy_reg["plugins"]), "Additive invariant violated on hexgate/registry.json!"
        final_map = {p["id"]: p for p in new_idx["plugins"]}
        assert "org.hexgate.hdhive" in final_map, "org.hexgate.hdhive missing from index.json!"
        assert any(p["id"] == "hdhive" for p in new_reg["plugins"]), "hdhive missing from hexgate/registry.json!"
        assert os.path.exists(os.path.join(repo_dir, "hexgate/hdhive/manifest.json")), "hdhive manifest missing!"
        assert os.path.exists(os.path.join(repo_dir, "hexgate/go-plugins/sources/hdhive/main.go")), "hdhive source missing!"

        gh_dirty = subprocess.check_output(
            ["git", "-C", repo_dir, "status", "--porcelain", "--", ".github"], text=True
        ).strip()
        assert not gh_dirty, f"Sync script must never touch .github: {gh_dirty}"

        leaks = []
        up_lower = UPSTREAM_REPO.lower()
        for root, _, files in os.walk(repo_dir):
            if ".git" in root.split(os.sep):
                continue
            for fn in files:
                if fn.endswith(".json"):
                    fp = os.path.join(root, fn)
                    if up_lower in open(fp, "r", encoding="utf-8").read().lower():
                        leaks.append(os.path.relpath(fp, repo_dir))
        assert not leaks, f"Unrewritten upstream repo references found in JSON: {leaks}"

        # 13. Commit & push
        subprocess.check_call(["git", "-C", repo_dir, "config", "user.name", "dysobo-sync-bot"])
        subprocess.check_call(["git", "-C", repo_dir, "config", "user.email", "dysobo@users.noreply.github.com"])
        subprocess.check_call(["git", "-C", repo_dir, "add", "-A"])
        porcelain = subprocess.check_output(["git", "-C", repo_dir, "status", "--porcelain"], text=True).strip()
        if not porcelain:
            log("NO_LOCAL_DIFF_TO_COMMIT")
            return 0

        title_parts = []
        if added_plugins:
            title_parts.append(f"+{len(added_plugins)} added")
        if upgraded_plugins:
            title_parts.append(f"^{len(upgraded_plugins)} upgraded")
        if not title_parts:
            title_parts.append("source/meta sync")
        summary_tag = ", ".join(title_parts)

        body_lines = [f"chore(sync): auto-sync upstream {actual_short} ({summary_tag})", ""]
        for pid, ver, name in added_plugins:
            body_lines.append(f"- Add {pid} v{ver} ({name})")
        for pid, old_v, new_v, name in upgraded_plugins:
            body_lines.append(f"- Upgrade {pid} {old_v} -> {new_v} ({name})")
        body_lines.append(f"- Preserved local-only plugins: {', '.join(preserved_only_local) or 'none'}")
        body_lines.append(f"- Total plugins: index={len(new_idx['plugins'])}, hexgate_registry={len(new_reg['plugins'])}, files_updated={copied_files}")

        subprocess.check_call(["git", "-C", repo_dir, "commit", "-m", "\n".join(body_lines)])
        subprocess.check_call(["git", "-C", repo_dir, "push", "origin", "main"])

        pushed_sha = subprocess.check_output(["git", "-C", repo_dir, "rev-parse", "--short", "HEAD"], text=True).strip()
        log(f"AUTO_SYNC_SUCCESS: main @ {pushed_sha} (upstream {actual_short}, {summary_tag})")

        md = [
            f"### Auto-sync succeeded (`{pushed_sha}`)",
            f"- Upstream commit: `{UPSTREAM_REPO}@{actual_short}`",
            f"- Index count: **{len(new_idx['plugins'])}** plugins (`hexgate/registry.json`: **{len(new_reg['plugins'])}**)",
            f"- Preserved local-only plugins: `{', '.join(preserved_only_local) or 'none'}`",
        ]
        if added_plugins:
            md.append("- Added: " + ", ".join(f"`{pid}` v{ver}" for pid, ver, _ in added_plugins))
        if upgraded_plugins:
            md.append("- Upgraded: " + ", ".join(f"`{pid}` {ov}→{nv}" for pid, ov, nv, _ in upgraded_plugins))
        write_summary(md)
        return 0


if __name__ == "__main__":
    sys.exit(main())
