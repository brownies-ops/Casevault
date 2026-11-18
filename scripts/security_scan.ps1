<#
  Runs CaseVault's automated assurance tools and saves the RAW output under
  docs/evidence/scans/<timestamp>/ together with the exact commit it describes.

  Raw output is evidence, not a conclusion. Triage every finding in
  docs/findings-register.md (true/false positive, severity, fix, retest).

  Run from the project root with the virtual environment active, ideally with a
  CLEAN working tree so the evidence matches a real commit:
      .\scripts\security_scan.ps1
#>
$ErrorActionPreference = "Continue"
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$out = Join-Path "docs/evidence/scans" $stamp
New-Item -ItemType Directory -Force -Path $out | Out-Null

function Section($name) { Write-Host "`n=== $name ===" -ForegroundColor Cyan }

# Native tools write progress to stderr, which PowerShell wraps in red "NativeCommandError" text.
# Converting each line to a plain string keeps both the console and the saved evidence clean.
function Invoke-Tool([string]$OutFile, [scriptblock]$Command) {
  & $Command 2>&1 | ForEach-Object { if ($_ -is [System.Management.Automation.ErrorRecord]) { $_.Exception.Message } else { "$_" } } | Tee-Object -FilePath $OutFile
}

# --- tie the evidence to an exact version of the code ---
Section "Environment"
$dirty = git status --porcelain
$isClean = [string]::IsNullOrWhiteSpace(($dirty | Out-String))
$envLines = @(
  "Date (UTC): $((Get-Date).ToUniversalTime().ToString('s'))Z",
  "Python: $(python --version 2>&1)",
  "Commit: $(git rev-parse HEAD)",
  "Working tree clean: $isClean"
)
if (-not $isClean) { $envLines += "Uncommitted files:"; $envLines += $dirty }
$envLines | Tee-Object "$out/environment.txt"
if (-not $isClean) {
  Write-Host "WARNING: uncommitted changes. Commit first so this evidence matches a real commit." -ForegroundColor Yellow
}
pip freeze | Out-File "$out/pip-freeze.txt"

Section "Tests and coverage"
Invoke-Tool "$out/pytest-coverage.txt" { pytest --cov=accounts --cov=audit --cov=cases --cov-report=term-missing }

Section "Bandit (static analysis)"
Invoke-Tool "$out/bandit.txt" { bandit -r accounts audit cases config -c bandit.yaml }
bandit -r accounts audit cases config -c bandit.yaml -f json -o "$out/bandit.json" -q 2>&1 | Out-Null

Section "pip-audit (known vulnerabilities in dependencies)"
Invoke-Tool "$out/pip-audit.txt" { pip-audit -r requirements.txt }
pip-audit -r requirements.txt -f json -o "$out/pip-audit.json" 2>&1 | Out-Null

Section "Django deployment check (production-like settings)"
$names = "DJANGO_DEBUG", "DJANGO_SECRET_KEY", "EVIDENCE_ENCRYPTION_KEYS", "DJANGO_ALLOWED_HOSTS"
$saved = @{}
foreach ($n in $names) { $saved[$n] = [Environment]::GetEnvironmentVariable($n) }
$env:DJANGO_DEBUG = "false"
$env:DJANGO_SECRET_KEY = (python -c "import secrets; print(secrets.token_urlsafe(64))")
$env:EVIDENCE_ENCRYPTION_KEYS = (python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")
$env:DJANGO_ALLOWED_HOSTS = "example.test"
Invoke-Tool "$out/django-check-deploy.txt" { python manage.py check --deploy }
foreach ($n in $names) { [Environment]::SetEnvironmentVariable($n, $saved[$n]) }

Section "Gitleaks (secrets in git history)"
if (Get-Command gitleaks -ErrorAction SilentlyContinue) {
  Invoke-Tool "$out/gitleaks.txt" { gitleaks detect --source . --no-banner --redact --verbose --report-format json --report-path "$out/gitleaks.json" }
} else {
  "gitleaks is not installed, so this step was skipped. Install it (winget install gitleaks) and re-run." | Tee-Object "$out/gitleaks.txt"
}

Section "Done"
Write-Host "Raw output saved in $out"
Write-Host "Next: triage every finding in docs/findings-register.md, then commit this folder."
