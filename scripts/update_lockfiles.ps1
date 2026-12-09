$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
docker run --rm -v "${root}:/work" -w /work python:3.12-slim-bookworm sh -c "pip install --quiet pip-tools && pip-compile --quiet --generate-hashes --allow-unsafe --output-file requirements.lock requirements.txt && pip-compile --quiet --generate-hashes --allow-unsafe --output-file requirements-dev.lock requirements-dev.txt"
if ($LASTEXITCODE -ne 0) { throw "pip-compile failed" }
Write-Host "Wrote requirements.lock and requirements-dev.lock. Review the diff, then commit both."
