param(
    [string]$RepoName = "freefire-aim-companion",
    [ValidateSet("private", "public")]
    [string]$Visibility = "private"
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

function Update-PathFromRegistry {
    $machine = [Environment]::GetEnvironmentVariable("Path", "Machine")
    $user = [Environment]::GetEnvironmentVariable("Path", "User")
    $env:Path = "$machine;$user"
}

if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
    Write-Host "GitHub CLI not found. Installing via winget..."
    winget install --id GitHub.cli -e --accept-source-agreements --accept-package-agreements
    Update-PathFromRegistry

    if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
        throw "gh installed, but it is not in PATH yet. Open a new terminal and run this script again."
    }
}

cmd /c "gh auth status >nul 2>nul"
if ($LASTEXITCODE -ne 0) {
    Write-Host "Log in to GitHub in the browser..."
    gh auth login --hostname github.com --git-protocol https --web
    if ($LASTEXITCODE -ne 0) {
        throw "GitHub login failed."
    }
}

cmd /c "gh auth setup-git >nul 2>nul"

$owner = (gh api user --jq .login).Trim()
$fullRepo = "$owner/$RepoName"

if (-not (Test-Path ".git")) {
    git init -b main | Out-Null
}

$gitName = git config --get user.name
if (-not $gitName) {
    git config user.name "Aim Companion"
}

$gitEmail = git config --get user.email
if (-not $gitEmail) {
    git config user.email "aim-companion@users.noreply.github.com"
}

git add .
$status = git status --porcelain
if ($status) {
    git commit -m "Build aim companion" | Out-Null
}

cmd /c "gh repo view $fullRepo >nul 2>nul"
$repoExists = ($LASTEXITCODE -eq 0)

if (-not $repoExists) {
    Write-Host "Creating GitHub repo $fullRepo and pushing..."
    gh repo create $RepoName "--$Visibility" --source=. --remote=origin --push
    if ($LASTEXITCODE -ne 0) {
        throw "Could not create or push repository $fullRepo."
    }
} else {
    if (-not (git remote)) {
        git remote add origin "https://github.com/$fullRepo.git"
    }
    Write-Host "Pushing to $fullRepo..."
    git push -u origin HEAD
    if ($LASTEXITCODE -ne 0) {
        throw "Could not push to $fullRepo."
    }
}

Write-Host "Waiting for GitHub Actions (macOS runner) to start..."
Start-Sleep -Seconds 5

$runId = ""
for ($i = 0; $i -lt 30; $i++) {
    $runs = gh run list --repo $fullRepo --workflow build-ipa.yml --limit 1 --json databaseId | ConvertFrom-Json
    if ($runs.Count -gt 0) {
        $runId = [string]$runs[0].databaseId
        break
    }
    Start-Sleep -Seconds 3
}

if (-not $runId) {
    throw "Workflow did not start. Open https://github.com/$fullRepo/actions and check the Actions tab."
}

Write-Host "Build is running: https://github.com/$fullRepo/actions/runs/$runId"
gh run watch $runId --repo $fullRepo --exit-status
if ($LASTEXITCODE -ne 0) {
    throw "Build failed. Open the Actions tab for logs: https://github.com/$fullRepo/actions"
}

$dist = Join-Path $PSScriptRoot "dist"
if (Test-Path $dist) {
    Remove-Item $dist -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $dist | Out-Null

gh run download $runId --repo $fullRepo -n FreeFireAimCompanion-unsigned-ipa -D $dist

$ipa = Get-ChildItem $dist -Recurse -Filter "*.ipa" | Select-Object -First 1
if (-not $ipa) {
    throw "The artifact was downloaded, but no .ipa was found inside."
}

$target = Join-Path $dist "FreeFireAimCompanion-unsigned.ipa"
if ($ipa.FullName -ne $target) {
    Copy-Item $ipa.FullName $target -Force
}

Write-Host ""
Write-Host "Done."
Write-Host "IPA: $target"
Write-Host "Sign/install on Windows with Sideloadly or AltStore using your Apple ID."
