# 如何上传 GitHub 并注册为 CPA 可搜索安装的插件

CLIProxyAPI（CPA）的插件商店机制（对应源码 `internal/pluginstore/registry.go` 与 `github.go`）支持两条路线：
1. **自定义插件源（秒搜即装，无需等官方审核）** —— 推送 GitHub Release 后，你的云端 CPA **立即可搜到并一键安装**；
2. **提交 PR 收录进官方默认商店** —— 合并后全球所有 CPA 实例默认商店都能直接搜索 `qoder` 安装。

---

## 第一步：推送到你的 GitHub 并由 Actions 自动编译 6 平台 Release

你本地电脑**不需要安装 Go 或交叉编译器**，本仓库已配好 [`.github/workflows/release.yml`](../.github/workflows/release.yml)，推送 `v*` 标签后 GitHub 云端会自动跑完单元测试并产出 CPA 商店要求的全部标准产物：

- `qoder_<版本>_linux_amd64.zip`（内含 `qoder.so`，锁定 `x86-64` v1 基线，兼容各类云主机 CPU）
- `qoder_<版本>_linux_arm64.zip`（内含 `qoder.so`）
- `qoder_<版本>_darwin_amd64.zip`（内含 `qoder.dylib`）
- `qoder_<版本>_darwin_arm64.zip`（内含 `qoder.dylib`）
- `qoder_<版本>_windows_amd64.zip`（内含 `qoder.dll`）
- `qoder_<版本>_windows_arm64.zip`（内含 `qoder.dll`）
- `checksums.txt`（全部 `.zip` 的 SHA-256 校验清单）

### 执行命令

> 若你的 GitHub 用户名不是 `baize7815`，先将 `registry.json` 与 `internal/cpa/plugin.go` 中的 `baize7815` 替换为你的 GitHub 用户名。

1. 在 GitHub 新建一个 **Public 公开仓库**：`cpa-plugin-qoder-oauth`（不勾选初始化 README）。
2. 在本地 PowerShell 执行：

```powershell
cd D:\webcodex\1203\cpa-plugin-qoder-oauth
git init
git branch -M main
git add .
git commit -m "feat: initial release of cpa-plugin-qoder-oauth"
git remote add origin https://github.com/baize7815/cpa-plugin-qoder-oauth.git
git push -u origin main

# 打 v0.1.0 标签并推送，自动触发 GitHub Actions 编译全平台动态库并创建 Release
git tag v0.1.0
git push origin v0.1.0
```

等待约 2～3 分钟，GitHub 仓库的 **Releases** 页即会出现 `v0.1.0` 及 6 个平台的 `.zip` 与 `checksums.txt`。

---

## 第二步（立即可用）：在你的云端 CPA 直接搜索安装

本项目的 [`registry.json`](../registry.json) 使用了 CPA v8 原生 `"install": { "type": "github-release" }` 模式，会自动拉取仓库最新 GitHub Release 与 `checksums.txt`（后续发 `v0.1.1` 新标签也无需手动改 `sha256`）：

1. 打开云端 CPA 管理后台 → **插件商店（Plugin Store）** → **插件源管理（Sources）**；
2. 添加你的仓库 Raw 地址：
   ```text
   https://raw.githubusercontent.com/baize7815/cpa-plugin-qoder-oauth/main/registry.json
   ```
3. 刷新插件商店，搜索 **`qoder`**，点击「安装」即可自动匹配你云端服务器架构（如 `linux/amd64`）完成下载、SHA-256 校验与加载！

---

## 第三步（全网公开可搜）：提交 PR 到 CPA 官方插件商店

如果你想让所有 CPA 用户在官方默认源中直接搜到 `qoder`：

1. Fork 官方插件商店仓库：`https://github.com/router-for-me/CLIProxyAPI-Plugins-Store`
2. 编辑其根目录 `registry.json`，在 `"plugins": [ ... ]` 末尾追加本项目 `registry.json` 中 `plugins[0]` 的对象条目；
3. 提交 Pull Request（与千问办公插件 [PR #405](https://github.com/router-for-me/CLIProxyAPI-Plugins-Store/pull/405) 流程完全一致）。官方合并后，所有 CPA 实例均可直接搜索 `qoder` 安装。
