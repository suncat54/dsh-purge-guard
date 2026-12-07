# push-to-github.ps1 — publish this repository to GitHub in one step.
#
# Why a script: on the machine this repository was built on, HTTPS to github.com
# is blocked (443 and 80 both fail; api.github.com, raw.githubusercontent.com and
# objects.githubusercontent.com too), while ssh.github.com:443 answers. The
# repository is committed and ready — this script picks a working transport,
# checks the credential, and pushes.
#
# Usage (from this directory):
#   .\push-to-github.ps1                 # auto: HTTPS if it works, else SSH over 443
#   .\push-to-github.ps1 -Check          # diagnose only, never push
#   .\push-to-github.ps1 -Https          # force HTTPS
#   .\push-to-github.ps1 -Ssh            # force SSH over 443
#   .\push-to-github.ps1 -Repo fanpojia  # different repository name
#
# One-time setup for the SSH route:
#   1. add the public key printed by this script to https://github.com/settings/keys
#   2. create the empty repository at https://github.com/new (no README, no .gitignore)
#   3. run this script again

[CmdletBinding()]
param(
  [string]$User = 'suncat54',
  [string]$Repo = 'dsh-purge-guard',
  [string]$Branch = 'main',
  [switch]$Check,
  [switch]$Https,
  [switch]$Ssh
)

$ErrorActionPreference = 'Continue'
function Step($t) { Write-Host "==> $t" -ForegroundColor Cyan }
function Ok($t)   { Write-Host "    $t" -ForegroundColor Green }
function Warn($t) { Write-Host "    $t" -ForegroundColor Yellow }
function Bad($t)  { Write-Host "    $t" -ForegroundColor Red }

function Test-Port([string]$HostName, [int]$Port, [int]$TimeoutMs = 3000) {
  $client = New-Object System.Net.Sockets.TcpClient
  try {
    $iar = $client.BeginConnect($HostName, $Port, $null, $null)
    if ($iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false) -and $client.Connected) { return $true }
    return $false
  } catch { return $false } finally { $client.Close() }
}

function Get-PublicKey {
  $pub = Join-Path $env:USERPROFILE '.ssh\id_ed25519.pub'
  if (Test-Path $pub) { return (Get-Content $pub -Raw).Trim() }
  return ''
}

# --- 1. repository state -----------------------------------------------------
Step 'repository'
if (-not (Test-Path .git)) {
  Bad 'not a git repository (.git missing) — run this script from the project directory'
  exit 2
}
if (git status --porcelain) {
  Warn 'uncommitted changes present; committing them first'
  git add -A | Out-Null
  git commit -q -m 'chore: sync before push'
}
$commit = (git rev-parse --short HEAD)
$tracked = (git ls-files | Measure-Object).Count
Ok "commit $commit · $tracked tracked files · branch $(git rev-parse --abbrev-ref HEAD)"

$name = git config user.name
$email = git config user.email
if (-not $name -or -not $email) {
  Bad 'git identity is unset: git config --global user.name "…" ; user.email "…"'
  exit 2
}
Ok "identity: $name <$email>"

# --- 2. transport ------------------------------------------------------------
Step 'transport'
$httpsOk = Test-Port 'github.com' 443
$sshOk = Test-Port 'ssh.github.com' 443
Ok ("github.com:443={0}  ssh.github.com:443={1}" -f $httpsOk, $sshOk)

$useSsh = $false
if ($Ssh) { $useSsh = $true }
elseif ($Https) { $useSsh = $false }
elseif ($httpsOk) { $useSsh = $false }
elseif ($sshOk) {
  $useSsh = $true
  Warn 'HTTPS to github.com is blocked; switching to SSH over port 443'
}

if (-not $httpsOk -and -not $sshOk) {
  Bad 'neither transport reaches GitHub from this network'
  Warn 'Fix the network first: enable your proxy, or'
  Write-Host '      git config --global http.proxy http://127.0.0.1:7890'
  Write-Host '      git config --global https.proxy http://127.0.0.1:7890'
  exit 1
}

$url = if ($useSsh) { "git@github.com:$User/$Repo.git" } else { "https://github.com/$User/$Repo.git" }
Ok ("remote will be: {0} (via {1})" -f $url, $(if ($useSsh) { 'SSH/443' } else { 'HTTPS' }))

# --- 3. credential -----------------------------------------------------------
if ($useSsh) {
  Step 'SSH credential'
  $pub = Get-PublicKey
  if (-not $pub) {
    Bad 'no SSH key at ~/.ssh/id_ed25519'
    Warn 'generate one (empty passphrase), then add the .pub file to GitHub:'
    Write-Host '      ssh-keygen -t ed25519 -C "suncat54@dsh-purge-guard" -f "$env:USERPROFILE\.ssh\id_ed25519" -N ""'
    exit 2
  }
  $probe = (& ssh -T -o ConnectTimeout=12 -o BatchMode=yes git@github.com 2>&1 | Out-String)
  if ($probe -match 'successfully authenticated') {
    Ok 'GitHub accepted the key'
  } else {
    Bad 'GitHub did not accept the key yet'
    Warn 'add this public key at https://github.com/settings/keys :'
    Write-Host ''
    Write-Host "      $pub" -ForegroundColor White
    Write-Host ''
    Warn 'and create the empty repository first:'
    Write-Host "      https://github.com/new?name=$Repo"
    if ($Check) { exit 1 }
    exit 1
  }
}

# --- 4. remote ---------------------------------------------------------------
Step 'remote'
$existing = (git remote get-url origin 2>$null)
if ($existing) {
  if ($existing -ne $url) { Ok "updating origin $existing -> $url"; git remote set-url origin $url }
  else { Ok "origin already $url" }
} else {
  Ok "adding origin $url"; git remote add origin $url
}

if ($Check) { Ok 'check complete (nothing pushed)'; exit 0 }

# --- 5. push ----------------------------------------------------------------
Step "pushing $Branch"
git push -u origin $Branch
$code = $LASTEXITCODE

if ($code -eq 0) {
  Ok "pushed: https://github.com/$User/$Repo"
  Write-Host ''
  Write-Host 'Finish the repo page:'
  Write-Host '  About  -> "Integrity guard and prompt-injection defence for DeepSeek Harness"'
  Write-Host '  Topics -> deepseek-harness dsh dsh-plugin security prompt-injection integrity jailbreak'
  Write-Host '  Actions -> allow the workflow in .github/workflows/test.yml'
  exit 0
}

Bad "push failed (exit $code)"
Warn 'If the repository does not exist:'
Write-Host "      https://github.com/new?name=$Repo   (empty: no README, no .gitignore)"
Warn 'If it says non-fast-forward (remote already has commits):'
Write-Host "      git pull --rebase origin $Branch"
Warn 'If HTTPS keeps failing, the SSH route needs only a key:'
Write-Host '      .\push-to-github.ps1 -Ssh'
exit 1
