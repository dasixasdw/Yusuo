<#
.SYNOPSIS
    语梭 Yusuo Windows Authenticode 代码签名钩子（供 Tauri v2 bundle.windows.signCommand 调用）。
.DESCRIPTION
    支持两种模式（按优先级）：
      1. Azure Trusted Signing（需设置 AZURE_SIGNING_ENDPOINT、AZURE_SIGNING_ACCOUNT、
         AZURE_SIGNING_PROFILE 及 Azure 认证环境变量，如 AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET）。
      2. 自定义签名命令（设置 WINDOWS_SIGN_COMMAND，其中 %1 会被替换为目标二进制路径，
         可用于 SSL.com eSigner、DigiCert KeyLocker 或本机硬件 Token signtool.exe）。
    严禁静默跳过签名：若被调用但未检测到有效签名配置或签名后校验状态非 Valid，立即非零退出。
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$TargetPath
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $TargetPath)) {
    throw "待签名文件不存在：$TargetPath"
}

$resolvedPath = (Resolve-Path -LiteralPath $TargetPath).Path
$timestampUrl = if ($env:WINDOWS_TIMESTAMP_URL) { $env:WINDOWS_TIMESTAMP_URL } else { "http://timestamp.acs.microsoft.com" }

if ($env:AZURE_SIGNING_ENDPOINT -and $env:AZURE_SIGNING_ACCOUNT -and $env:AZURE_SIGNING_PROFILE) {
    Write-Host "[sign_windows] 使用 Azure Trusted Signing 签名：$resolvedPath"
    $cli = Get-Command "trusted-signing-cli" -ErrorAction SilentlyContinue
    if (-not $cli) {
        throw "未找到 trusted-signing-cli，请在 CI 中先执行 cargo install trusted-signing-cli 或配置官方 SignTool dlib。"
    }
    & $cli.Source `
        -e $env:AZURE_SIGNING_ENDPOINT `
        -a $env:AZURE_SIGNING_ACCOUNT `
        -c $env:AZURE_SIGNING_PROFILE `
        -t $timestampUrl `
        $resolvedPath
    if ($LASTEXITCODE -ne 0) {
        throw "Azure Trusted Signing 签名失败（exit code $LASTEXITCODE）"
    }
} elseif ($env:WINDOWS_SIGN_COMMAND) {
    Write-Host "[sign_windows] 使用自定义 WINDOWS_SIGN_COMMAND 签名：$resolvedPath"
    $quoted = '"' + $resolvedPath + '"'
    $cmdLine = $env:WINDOWS_SIGN_COMMAND.Replace("%1", $quoted)
    cmd.exe /d /c $cmdLine
    if ($LASTEXITCODE -ne 0) {
        throw "自定义 Windows 签名命令失败（exit code $LASTEXITCODE）"
    }
} else {
    throw "未配置 Windows 代码签名凭证（缺少 AZURE_SIGNING_* 或 WINDOWS_SIGN_COMMAND），拒绝静默跳过签名。"
}

$sig = Get-AuthenticodeSignature -FilePath $resolvedPath
if ($sig.Status -ne "Valid") {
    throw "Authenticode 签名校验未通过（Status=$($sig.Status), Message=$($sig.StatusMessage)）：$resolvedPath"
}

Write-Host "[sign_windows] Authenticode 校验通过（Valid）：$resolvedPath"
