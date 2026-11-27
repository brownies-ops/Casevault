<#
  Creates a self-signed TLS certificate for https://localhost:8443 using OpenSSL inside a throwaway
  container (so OpenSSL need not be installed on Windows). For local demos only.
      .\scripts\make_dev_cert.ps1
#>
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$certs = Join-Path $root "deploy\certs"
New-Item -ItemType Directory -Force -Path $certs | Out-Null
if ((Test-Path "$certs\server.crt") -and (Test-Path "$certs\server.key")) {
  Write-Host "Certificate already exists in deploy\certs. Delete it to regenerate."; exit 0
}
docker run --rm -v "${certs}:/certs" alpine/openssl req -x509 -newkey rsa:2048 -nodes `
  -keyout /certs/server.key -out /certs/server.crt -days 90 `
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
if ($LASTEXITCODE -ne 0) { throw "OpenSSL container failed" }
docker run --rm -v "${certs}:/certs" --entrypoint chmod alpine/openssl 644 /certs/server.key
Write-Host "Created deploy\certs\server.crt and server.key (self-signed, valid 90 days)."
