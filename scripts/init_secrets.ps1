<#
  Creates ./secrets with random values for the Docker stack. Never overwrites an existing file.
  Nothing is printed: secrets go straight to files which are git-ignored.
      .\scripts\init_secrets.ps1
#>
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$dir = Join-Path $root "secrets"
New-Item -ItemType Directory -Force -Path $dir | Out-Null

function New-UrlSafeSecret([int]$ByteCount) {
  $bytes = New-Object byte[] $ByteCount
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
  return [Convert]::ToBase64String($bytes).Replace('+', '-').Replace('/', '_')
}

function Write-SecretIfMissing([string]$Name, [string]$Value) {
  $path = Join-Path $dir $Name
  if (Test-Path $path) { Write-Host "kept     $Name (already exists)"; return }
  [System.IO.File]::WriteAllText($path, $Value)
  Write-Host "created  $Name"
}

Write-SecretIfMissing "django_secret_key.txt" (New-UrlSafeSecret 48)
Write-SecretIfMissing "evidence_key.txt"      (New-UrlSafeSecret 32)   # 32 random bytes, url-safe base64 a valid Fernet key
Write-SecretIfMissing "db_owner_password.txt" ((New-UrlSafeSecret 24).TrimEnd('='))
Write-SecretIfMissing "db_app_password.txt"   ((New-UrlSafeSecret 24).TrimEnd('='))
Write-Host "Done. Back up evidence_key.txt SEPARATELY from any data backup (see docs/operations.md)."
