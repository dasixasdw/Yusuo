# 06-03 代码签名与自动化发布流水线配置指南

本仓库已内置全自动签名发布流水线 [`.github/workflows/release.yml`](../../.github/workflows/release.yml)、Android 正式发布签名配置 [`build.gradle.kts`](../../apps/client/src-tauri/gen/android/app/build.gradle.kts) 与 Windows Authenticode 签名钩子 [`scripts/sign_windows.ps1`](../../scripts/sign_windows.ps1)。

> **安全原则**：所有签名私钥与口令均通过 GitHub Actions **Secrets**（或本地 gitignore 的 `keystore.properties`）注入，**绝不入库**；缺少凭证时流水线会如实产出未签名/debug 预览包并在 Release 正文明确标注，绝不以未签名包冒充正式签名版。

---

## 一、配置 Android 正式发布签名（零成本）

### 1. 生成发布 Keystore（仅执行一次，务必离线备份）

```powershell
keytool -genkeypair -v `
  -keystore yusuo-release.jks `
  -alias yusuo-release `
  -keyalg RSA -keysize 4096 -validity 10000
```

### 2. 导出为 Base64 并写入 GitHub Repository Secrets

```powershell
[Convert]::ToBase64String([IO.File]::ReadAllBytes(".\yusuo-release.jks")) | Set-Clipboard
```

在 GitHub 仓库 **Settings → Secrets and variables → Actions** 中新增以下 4 个 Secrets：

| Secret 名称 | 说明 |
| :--- | :--- |
| `ANDROID_KEYSTORE_BASE64` | 上一步剪贴板中的 `.jks` 单行 Base64 字符串 |
| `ANDROID_KEYSTORE_PASSWORD` | Keystore 存储口令 |
| `ANDROID_KEY_ALIAS` | 密钥别名（如 `yusuo-release`） |
| `ANDROID_KEY_PASSWORD` | 密钥口令 |

配置完成后，推送 `v*` 标签时 `release.yml` 会自动产出并通过 `apksigner verify --verbose` 校验：
- `Yusuo_<ver>_android-arm64-release.apk`（v1–v4 全方案签名）

> **发布策略（2026-12-19）**：不再构建或发布 Android `.aab`；Release 只提供可直接安装的 `.apk`（以及 Windows 安装包、`SHA256SUMS` 与抗量子签名）。如后续需要上架 Play Store，再单独评估从源码构建 `.aab` 的流程。

*(本地如需打包签名版，可在 `apps/client/src-tauri/gen/android/keystore.properties` 中写入 `storeFile` / `storePassword` / `keyAlias` / `keyPassword`，该文件已被 `.gitignore` 忽略。)*

---

## 二、零成本抗量子发行清单签名（`Ed25519 + ML-DSA-65`）

Windows 安装包暂不购买商业 Authenticode 证书时，推荐直接对 `SHA256SUMS` 执行抗量子混合签名（复用本仓库 `yusuo-core::crypto::HybridSigningKey`，零成本、免审核）：

### 1. 生成发行签名密钥对（仅执行一次，私钥务必离线备份）

```powershell
cargo run -p yusuo-core --no-default-features --example release_sign -- `
  keygen yusuo-release-seed.b64 yusuo-release-pub.json
```

### 2. 录入 GitHub Secret 并公开公钥

- 将 `yusuo-release-seed.b64` 的内容复制到 GitHub Repository Secret **`YUSUO_RELEASE_SIGNING_SEED_B64`**（切勿提交私钥文件到 Git）。
- `yusuo-release-pub.json` 可安全公开，供用户离线验真：

```powershell
cargo run -p yusuo-core --no-default-features --example release_sign -- `
  verify SHA256SUMS SHA256SUMS.yusuo-sig.json yusuo-release-pub.json
```

配置好 Secret 后，`release.yml` 会在发布 Release 时自动签名并附带 `SHA256SUMS.yusuo-sig.json`。

*(注：该方式提供强密码学防篡改能力，但无法消除 Windows SmartScreen「未知发布者」弹窗；用户点击「更多信息 → 仍要运行」即可安装。)*

---

## 三、配置 Windows Authenticode 正式代码签名（可选）

本仓库 [`.github/workflows/release.yml`](../../.github/workflows/release.yml) 支持 **SignPath.io（开源免费推荐）**、**Azure Trusted Signing** 与 **自定义 `WINDOWS_SIGN_COMMAND`** 三种方式，任选其一配置即可自动生效，并在签名后强制校验 `Get-AuthenticodeSignature == Valid`。

### 方案 A：SignPath.io（Apache-2.0 开源项目免费）

1. 在 [SignPath.io](https://signpath.io/) 申请 **Open Source** 组织（关联 `dasixasdw/Yusuo` 仓库，许可证 Apache-2.0）。
2. 在 SignPath 控制台创建：
   - **Project**：记下 `project-slug`（如 `yusuo`）
   - **Signing Policy**：如 `release-signing`（可选配置人工审批或自动审批）
   - **Artifact Configuration**（可选）：匹配 `*-setup.exe` 的 PE 签名规则
   - **CI User**：生成并保存 API Token（赋予该项目的 Submitter 权限）
3. 在 GitHub 仓库 **Settings → Secrets and variables → Actions** 中录入：

| 类型 | 名称 | 说明 |
| :--- | :--- | :--- |
| **Secret** | `SIGNPATH_API_TOKEN` | SignPath CI User 的 API Token |
| **Variable** | `SIGNPATH_ORGANIZATION_ID` | SignPath 组织 GUID |
| **Variable** | `SIGNPATH_PROJECT_SLUG` | 项目 Slug（如 `yusuo`） |
| **Variable** | `SIGNPATH_SIGNING_POLICY_SLUG` | 可选，默认 `release-signing` |
| **Variable** | `SIGNPATH_ARTIFACT_CONFIG_SLUG` | 可选，Artifact Configuration Slug |

配置完成后，推送 `v*` 标签时 `release.yml` 会自动上传未签名 NSIS 安装包、调用 `signpath/github-action-submit-signing-request@v3` 提交签名请求并等待回传，本地校验 `Authenticode == Valid` 后直接发布。

### 方案 B：Azure Trusted Signing

| Secret 名称 | 说明 |
| :--- | :--- |
| `AZURE_TENANT_ID` | Azure Entra ID 租户 ID |
| `AZURE_CLIENT_ID` | 服务主体 App ID |
| `AZURE_CLIENT_SECRET` | 服务主体密钥 |
| `AZURE_SIGNING_ENDPOINT` | Trusted Signing 区域端点（如 `https://eus.codesigning.azure.net/`） |
| `AZURE_SIGNING_ACCOUNT` | Trusted Signing 账户名 |
| `AZURE_SIGNING_PROFILE` | 证书配置文件名 |
| `WINDOWS_TIMESTAMP_URL` | 可选，默认 `http://timestamp.acs.microsoft.com` |

### 方案 C：自定义 `WINDOWS_SIGN_COMMAND`（云 HSM / DigiCert KeyLocker / SSL.com eSigner）

仅需在 GitHub Secrets 中配置：
- `WINDOWS_SIGN_COMMAND`：完整签名命令行模板，使用 `%1` 作为待签名文件占位符（如 `signtool sign /fd sha256 /tr http://timestamp.digicert.com /td sha256 %1`）。

---

## 三、触发自动化发布

```powershell
# 1. 更新各包版本号并提交推送 main
# 2. 打 Annotated Tag 并推送，自动触发 release.yml 构建、签名、生成 SHA256SUMS 并发布 Release
git tag -a v1.1.2 -m "Yusuo V1.1.2"
git push origin v1.1.2
```

发布完成后，现有的 `sync-site-release.yml` 会自动抓取新 Release 资产与校验和，同步更新官网 `apps/site/data/latest-release.json`。
