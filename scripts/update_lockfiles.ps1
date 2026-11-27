<#
  Regenerates the hash-pinned lock files inside a Python 3.12 Linux container, so they match what CI and the
  Docker image install. Run after changing requirements.txt or requirements-dev.txt, then commit both .lock files.
      .\scripts\update_lockfiles.ps1
  The lock files are for Linux (CI, Docker). On Windows, install from requirements-dev.txt as before.
#>
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
docker run --rm -v "${root}:/work" -w /work python:3.12-slim-bookworm sh -c "pip install --quiet pip-tools && pip-compile --quiet --generate-hashes --allow-unsafe --output-file requirements.lock requirements.txt && pip-compile --quiet --generate-hashes --allow-unsafe --output-file requirements-dev.lock requirements-dev.txt"
if ($LASTEXITCODE -ne 0) { throw "pip-compile failed" }
Write-Host "Wrote requirements.lock and requirements-dev.lock. Review the diff, then commit both."
