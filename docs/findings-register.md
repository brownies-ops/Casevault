# Findings register

Every scanner or manual finding is triaged here. Raw output is not evidence; interpretation is.
Severity is judged in this system's context, not by the tool's label.

- **Baseline scan:** `docs/evidence/scans/20261118-040646/` (commit `48e5135`, working tree not clean).
- **Retest scan:** `docs/evidence/scans/20261118-042642/` (commit `e365591`, working tree clean, 202 tests passing).
- **Secrets scan:** `docs/evidence/scans/20261118-043648/` (commit `107fc3b`; the only uncommitted content was an earlier scan-output folder, no code changes). Gitleaks: 8 commits scanned, no leaks found. Gitleaks reads committed history only, so it cannot see the untracked local `.env`, which is excluded from git by design.

## Coverage before and after

| Measure | Baseline | After fixes |
|---------|----------|-------------|
| Tests | 184 | 202 |
| Statements missed | 40 of 969 | 7 of 969 |
| Total coverage | 96% | 99% |

Coverage measures what the tests execute, not whether the system is secure. It is used here
as a to-do list of untested security behaviour, not as a quality claim.

## Register

| ID | Source | Finding | Valid? | Severity and reasoning | Decision / fix (commit) | Retest evidence | Status |
|----|--------|---------|--------|------------------------|-------------------------|-----------------|--------|
| F-001 | `manage.py check --deploy` | W021: `SECURE_HSTS_PRELOAD` not set | True warning, not a vulnerability | Informational. HSTS preload is a public, effectively irreversible commitment that needs HTTPS on a registered domain and all its subdomains. Not meaningful for a localhost prototype. | **Accept**; revisit if deployed on a real domain | Retest scan `django-check-deploy.txt`: still the only warning; every other Django deployment check passes | Accepted |
| F-002 | Coverage review | `verify_audit_chain` command: 0% covered | True gap (test debt) | Medium-low. It is the tool used to demonstrate audit integrity (operations and viva); untested integrity tooling could fail silently. | Success and tamper-detection tests. Commit `e365591` | Retest scan: `verify_audit_chain.py` 0% to 100%; `test_verify_command_reports_an_intact_chain`, `test_verify_command_fails_loudly_on_tampering` | Fixed and verified |
| F-003 | Coverage review | Audit admin read-only methods never executed | True gap | Medium. Supports T8/T23: a superuser must not be able to edit or delete audit events through `/admin/`. | Test that add, delete and change are refused (403). Commit `e365591` | Retest scan: `audit/admin.py` 77% to 100%; `test_audit_events_are_read_only_even_for_superusers_in_django_admin` | Fixed and verified |
| F-004 | Coverage review | Remediation endpoints: client 403, closed-case freeze, invalid-value and invalid-form branches untested | True gap in the authorisation matrix | Medium. Authorisation-critical: a client updating remediation status was not proven blocked. | Six tests added. Commit `e365591` | Retest scan: `cases/views.py` 97% to 99%; lines 120, 184, 193, 197, 206 now executed; `test_client_cannot_update_remediation_status` and 5 others | Fixed and verified |
| F-005 | Coverage review | Evidence: `hash_mismatch`, bounded-read and empty-content branches untested; `os.chmod` failure branch also uncovered | True gap (first three); last is platform-specific | Medium. Integrity and resource-exhaustion defences must be demonstrated, not assumed. The `chmod` branch is cosmetic and OS-dependent. | Tests for the first three (commit `e365591`). **Accept** the `chmod` branch | Retest scan: `cases/evidence.py` 93% to 97%; lines 68, 70, 105 now executed; lines 88-89 remain (accepted) | Fixed and verified; one branch accepted |
| F-006 | Coverage review | Default-deny fallbacks in `cases/access.py` never executed (inactive/anonymous, client without organisation, other-tenant client, auditor) | True gap, though unreachable over HTTP today | Medium. Defence in depth behind `login_required` and scoping; if either upstream layer regressed, these are what still hold. | Direct unit tests of the authorisation functions. Commit `e365591` | Retest scan: `cases/access.py` 87% to 100%; `test_anonymous_and_inactive_callers_get_nothing` and 2 others | Fixed and verified |
| F-007 | Coverage review | `client_ip` malformed-address and unauthenticated-actor branches untested; audit-log actor filter untested | True gap | Low-medium. Protects log integrity: a spoofed or newline-laden address must never reach the audit record. | Tests added. Commit `e365591` | Retest scan: `audit/services.py` 92% to 100%; `audit/views.py` 98% to 100%; `test_malformed_client_addresses_are_never_logged` and 3 others | Fixed and verified |
| F-008 | Own review of scan output | `.gitignore` listed `.venv/` but the environment is `.venv-1/`, so `git add .` would have committed the whole virtual environment | True positive, caught before commit | Medium. Would commit thousands of third-party files and local paths, and swamp secret scanning. | Rule changed to `.venv*/` and `venv/`. Commit `e4e8697` | Retest scan `environment.txt`: working tree clean while `.venv-1/` is present | Fixed and verified |
| F-009 | pip-audit / supply chain | `requirements.txt` uses version ranges, so pip-audit checked what resolves *today*, not a fixed artefact | Valid observation | Medium (supply chain). A build next month can differ from this one, and nothing verifies package hashes. | **Defer to deployment step**: hash-pinned lock file, then audit that | n/a | Open |
| F-010 | Bandit | 0 issues across ~1,300 lines (both scans) | Not a finding | Informational. Absence of findings is **not** evidence of absence of authorisation flaws: Bandit has no model of who may see what. | Mutation experiment to demonstrate the limit (`docs/evidence/mutation-experiment.md`) | Pending | Open |
| F-011 | Gitleaks | Not run in the first two scans: installed but not resolvable from the VS Code terminal | Tooling gap | Medium (assurance coverage). Secrets scanning is a required activity and was unevidenced locally. | Environment refreshed so `gitleaks` resolves; scan re-run | Scan `20261118-043648`, `gitleaks.txt`: 8 commits (about 218 KB) scanned, no leaks found | Fixed and verified |
| F-012 | Coverage review (retest) | Seven statements still uncovered: `__str__` in `audit/models.py` and `cases/models.py`; the unreachable fallback in `cases/upload_rules.py` line 58; the `PermissionDenied` guards in `cases/views.py` lines 216 and 247; the `chmod` fallback in `cases/evidence.py` lines 88-89 | Assessed individually | Low. `__str__` is cosmetic. Lines 58, 216 and 247 are defence-in-depth guards that no request can reach today (anyone who passes case scoping already passes the evidence check), and would matter only if scoping were loosened. Lines 88-89 are OS-dependent. | **Accept**. Optional later: test the view guards by forcing the permission function to return False | Retest scan `pytest-coverage.txt` | Accepted |
