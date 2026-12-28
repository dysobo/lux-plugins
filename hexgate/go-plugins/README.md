# Hexgate Private Plugins

独立维护与分发 Hexgate 私有外置插件的 **Private** 仓库，与公开主仓库 `Qoo-330ml/Hexgate` 完全隔离。

## 目录结构

```text
.
├── .github/workflows/build-and-release.yml  # 自动测试、跨平台打包与多渠道发布
├── Makefile                                 # 本地 test / vet / package / sync-sdk
├── scripts/
│   ├── package-plugin.sh                    # 通用多平台打包脚本（生成 manifest.json / registry.json）
│   └── sync-sdk.sh                          # 从公开 Hexgate 仓库同步 pkg/vfsplugin 到 sdk/vfsplugin
├── sdk/
│   └── vfsplugin/                           # Hexgate 插件协议包副本（零业务代码）
└── sources/
    └── hdhive/                              # 影巢（RE0 / HDHive）影视库资源源插件
```

> 后续新增私有插件时，按类别放入 `sources/<id>/`、`drivers/<id>/` 或 `downloaders/<id>/`，并在其 `go.mod` 中将 `github.com/dysobo/lux-plugins/hexgate/go-plugins/sdk/vfsplugin` 指向 `../../sdk/vfsplugin`，`Makefile` 与 GitHub Actions 会**自动发现、测试并打包**，无需修改脚本。

---

## 一、在 Hexgate 中安装与升级私有插件

每次推送到 `main` 后，GitHub Actions 会自动完成测试、跨平台打包，并更新单提交孤儿分支 `dist`（推送 `v*` 标签或手动运行工作流时同时创建 GitHub Release）。

### 方式 1：免额外服务器，直接通过私有仓库 `dist` 分支链接安装（推荐）

1. 在 GitHub `Settings → Developer settings → Personal access tokens → Fine-grained tokens` 创建一个**最小权限 Token**：
   - Repository access：仅勾选本私有仓库（`Only select repositories → Hexgate-plugins`）
   - Repository permissions：`Contents: Read-only`
2. 打开 Hexgate **设置中心 → 插件包管理 → 通过链接安装**：
   - **插件清单 / 仓库索引链接**：
     ```text
     https://raw.githubusercontent.com/dysobo/lux-plugins/dist/registry.json
     ```
   - **自定义鉴权头（Authorization）**：
     ```text
     Bearer github_pat_xxxxxxxxxxxx
     ```
   - 点击「解析链接」即可一键热安装；后续仓库更新后在列表中点「检查更新 / 一键升级」即可免重启热替换。

### 方式 2：手动下载并上传 `.tar.gz`

- 推送标签（如 `git tag v0.1.0 && git push origin v0.1.0`）或在 Actions 页面手动点击 `Run workflow` 勾选 `publish_release`，即可在 Releases 页面下载对应平台的 `hexgate-*.tar.gz`。
- 在 Hexgate **设置中心 → 插件包管理 → 手动上传** 中拖入 `.tar.gz` 完成热安装。

### 方式 3：托管到自有静态站 / Cloudflare R2 / S3

- 在本仓库 GitHub `Settings → Secrets and variables → Actions` 配置以下参数后，Actions 会自动把 `dist/` 同步至你的对象存储：
  - Variables：`S3_BUCKET`、`S3_ENDPOINT`（R2 必填）、`S3_REGION`（R2 填 `auto`）、`S3_PREFIX`（可选）、`PLUGIN_BASE_URL`（可选，不填默认相对路径）
  - Secrets：`S3_ACCESS_KEY_ID`、`S3_SECRET_ACCESS_KEY`
- 如不希望维护 `dist` 分支，可设置 Repository Variable：`PUBLISH_DIST_BRANCH=false`。

---

## 二、本地常用命令

```bash
# 运行全部插件单测与 vet
make test
make vet

# 本地打包多平台产物到 dist/
make package
# 或指定平台
make package TARGETS=darwin/arm64,linux/amd64,linux/arm64

# 当公开 Hexgate 主仓库更新了 pkg/vfsplugin 协议时，一键同步 SDK
./scripts/sync-sdk.sh
# 或直接从本地主仓库目录同步
./scripts/sync-sdk.sh --local ../Hexgate/pkg/vfsplugin
```
