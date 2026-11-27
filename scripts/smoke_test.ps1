<#
  Post-deployment smoke test through the public edge (uses curl.exe, built into Windows 10/11).
      .\scripts\smoke_test.ps1
#>
$base = "https://localhost:8443"
$plain = "http://localhost:8080"
$script:fail = 0
function Check([string]$Name, [bool]$Ok) {
  $Ok = [bool]$Ok
  if ($Ok) { Write-Host "PASS  $Name" -ForegroundColor Green } else { Write-Host "FAIL  $Name" -ForegroundColor Red; $script:fail++ }
}
function Native-Text([scriptblock]$Command) { (& $Command 2>&1 | ForEach-Object { "$_" }) -join "`n" }

$headers = Native-Text { curl.exe -sk -D - -o NUL "$base/login/" }
$cookie = (($headers -split "`n") | Where-Object { $_ -match "(?i)^set-cookie: csrftoken=" } | Select-Object -First 1)
Check "login page returns 200"                 ($headers -match "(?m)^HTTP/\S+ 200")
Check "HTTP redirects to HTTPS"                ((Native-Text { curl.exe -s -o NUL -w "%{http_code} %{redirect_url}" "$plain/" }) -eq "301 https://localhost:8443/")
Check "unauthenticated root redirects to login" ((Native-Text { curl.exe -sk -o NUL -w "%{http_code}" "$base/" }) -eq "302")
Check "Django admin is not reachable"          ((Native-Text { curl.exe -sk -o NUL -w "%{http_code}" "$base/admin/" }) -eq "404")
Check "health probe is not exposed"            ((Native-Text { curl.exe -sk -o NUL -w "%{http_code}" "$base/healthz/" }) -eq "404")
Check "CSP header present"                     ($headers -match "(?im)^content-security-policy: default-src 'none'")
Check "nosniff header present"                 ($headers -match "(?im)^x-content-type-options: nosniff")
Check "frame denial header present"            ($headers -match "(?im)^x-frame-options: DENY")
Check "permissions policy present"             ($headers -match "(?im)^permissions-policy:")
Check "responses are not cacheable"            ($headers -match "(?im)^cache-control:.*no-store")
Check "HSTS header present"                    ($headers -match "(?im)^strict-transport-security: max-age=")
Check "server version not disclosed"           (-not ($headers -match "(?im)^server: nginx/"))
Check "CSRF cookie is Secure"                  ($cookie -match "(?i);\s*secure")
Check "CSRF cookie is SameSite=Lax"            ($cookie -match "(?i)samesite=lax")

# Real database round trip as the restricted application role (exercises the audit append).
$jar = New-TemporaryFile
curl.exe -sk -c $jar -o NUL "$base/login/" | Out-Null
$line = Get-Content $jar | Where-Object { $_ -match "csrftoken" } | Select-Object -First 1
$token = ($line -split "`t")[-1]
$code = Native-Text { curl.exe -sk -b $jar -o NUL -w "%{http_code}" -H "Referer: $base/login/" -H "Origin: $base" --data-urlencode "csrfmiddlewaretoken=$token" -d "username=smoke-test&password=wrong-password-123" "$base/login/" }
Check "login form round trip works (audit write succeeds as app role)" ($code -eq "200")
Remove-Item $jar -Force

# Database-level protection of the audit table, proven with the application's own credentials.
$pwFile = Join-Path (Split-Path -Parent $PSScriptRoot) "secrets\db_app_password.txt"
if (Test-Path $pwFile) {
  $pw = (Get-Content $pwFile -Raw).Trim()
  function Psql-App([string]$Sql) { Native-Text { docker compose exec -T -e PGPASSWORD=$pw db psql -U casevault_app -d casevault -c $Sql } }
  Check "app role can read the audit table"           ((Psql-App "SELECT count(*) FROM audit_auditevent") -match "count")
  Check "app role cannot UPDATE the audit table"      ((Psql-App "UPDATE audit_auditevent SET action = 'x'") -match "permission denied")
  Check "app role cannot DELETE from the audit table" ((Psql-App "DELETE FROM audit_auditevent") -match "permission denied")
  Check "app role cannot TRUNCATE the audit table"    ((Psql-App "TRUNCATE audit_auditevent") -match "permission denied")
}

# Oversized upload refused at the edge.
$big = New-TemporaryFile
[System.IO.File]::WriteAllBytes($big, (New-Object byte[] 12582912))
$code = Native-Text { curl.exe -sk -o NUL -w "%{http_code}" --max-time 30 -X POST --data-binary "@$big" "$base/login/" }
Remove-Item $big -Force
Check "oversized body is rejected (413)" ($code -eq "413")

# Run last: deliberately trips the edge rate limit on /login/.
$codes = 1..25 | ForEach-Object { Native-Text { curl.exe -sk -o NUL -w "%{http_code}" -X POST "$base/login/" } }
Check "edge rate limit returns 429 on rapid login attempts" ($codes -contains "429")

if ($script:fail -eq 0) { Write-Host "ALL CHECKS PASSED" -ForegroundColor Green } else { Write-Host "$script:fail CHECK(S) FAILED" -ForegroundColor Red; exit 1 }
