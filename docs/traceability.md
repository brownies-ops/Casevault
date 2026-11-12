# Traceability matrix: threat -> control -> code -> evidence

Living document. Update the status column as work lands.

| ID | Threat (from brief) | Control | Code | Evidence (test / scan) | Status |
|----|---------------------|---------|------|------------------------|--------|
| T1 | Client accesses another organisation's case | Role + tenant scoping, 404 for out-of-scope | `cases/access.py` | `tests/test_tenant_isolation.py` (matrix) | Implemented, tested |
| T2 | Low-privilege account escalates | Role-only authorisation; `is_superuser` ignored; server-side org on create; manager-only assign/status; owner must be an active analyst | `cases/access.py`, `cases/views.py`, `cases/forms.py` | `test_only_managers_can_manage`, `test_cannot_assign_a_non_analyst`, `test_superuser_flag_grants_nothing...`, `test_client_cannot_forge_organisation...` | Implemented, tested |
| T3 | Case ID / request manipulation (IDOR) | UUID keys (defence in depth) + central scoping | `cases/models.py`, `cases/access.py` | `test_unknown_case_id_is_404`, matrix | Implemented, tested |
| T4 | Malicious input in notes/search/reports | Django auto-escaping, ORM parameterisation, length validation | templates, forms | `test_note_content_is_escaped`, `test_case_title_is_escaped_in_list`, `test_overlong_note_is_rejected` | Partial (search and reports to come) |
| T5 | Disguised / unauthorised file upload | Extension allowlist, magic-byte and UTF-8/JSON content checks, size and per-case caps, random storage names, outside web root, download as attachment | `cases/upload_rules.py`, `cases/evidence.py`, `cases/views.py` | `tests/test_evidence.py` (rejection matrix, path traversal, headers) | Implemented, tested (no AV scanning: residual risk) |
| T6 | Credential/secret exposure | Secrets from env, `.env` git-ignored, no raw passwords/usernames in logs | `config/settings.py`, `audit/signals.py` | `test_failed_login_never_records_the_password`; Gitleaks (TBD) | Partial |
| T7 | Vulnerable dependencies | Pinned ranges, pip-audit, SBOM | `requirements*.txt` | pip-audit (TBD) | Planned |
| T8 | Audit tampering / deletion | Append-only ORM, hash chain, verification command; DB role restrictions at deployment | `audit/models.py`, `audit/services.py` | `tests/test_audit_log.py` | Implemented, tested (DB-role hardening planned) |
| T9 | Log / error information leakage | DEBUG off by default, generic errors, no secrets in audit detail | `config/settings.py` | TBD (error-page test) | Partial |
| T10 | Automated login / enumeration | Three-key throttle, identical block message, hashed usernames | `accounts/throttle.py`, `accounts/forms.py` | `tests/test_login_throttle.py` | Implemented, tested |
| T11 | Authorised insider misuse | Auditor has no case content; assignment, status, notes and remediation are audited (no note text logged) | `cases/access.py`, `cases/views.py`, audit | Matrix (auditor rows), `test_note_text_never_reaches_the_audit_log`, `test_remediation_status_update_is_audited` | Partial (admin actions to come) |
| T12 | Cross-site request forgery | Django CSRF middleware; POST-only state changes | `config/settings.py`, `cases/views.py` | `test_csrf_is_enforced_on_state_changes`, `test_state_changing_endpoints_reject_get` | Implemented, tested |
| T13 | Identifier probing goes unnoticed | `access.denied` audit events on scoped-fetch misses | `cases/views.py` | `test_idor_probe_is_audited` | Implemented, tested |
| T14 | Sub-object IDOR (remediation id from another case) | Sub-objects fetched only through the scoped case | `cases/views.py` | `test_remediation_id_from_another_case_is_404` | Implemented, tested |
| T15 | Evidence theft from disk or backups | Fernet authenticated encryption, keys from environment, rotation via MultiFernet | `cases/evidence.py`, `config/settings.py` | `test_stored_file_is_encrypted_at_rest` | Implemented, tested (key sits on same host: residual risk) |
| T16 | Evidence tampering or substitution | SHA-256 recorded at upload, verified with Fernet authentication on every download; failures audited | `cases/evidence.py` | `test_tampered_file_is_refused_and_audited`, `test_missing_file_is_refused_and_audited` | Implemented, tested |
| T17 | Upload abuse / resource exhaustion | Per-user attempt limit (429), per-case file cap, size cap, bounded read | `cases/evidence.py`, `cases/views.py` | `test_upload_rate_limit`, `test_per_case_file_cap`, `test_oversize_file_rejected` | Implemented, tested (web-server body limit at deployment) |
