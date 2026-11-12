# Traceability matrix: threat -> control -> code -> evidence

Living document. Update the status column as work lands.

| ID | Threat (from brief) | Control | Code | Evidence (test / scan) | Status |
|----|---------------------|---------|------|------------------------|--------|
| T1 | Client accesses another organisation's case | Role + tenant scoping, 404 for out-of-scope | `cases/access.py` | `tests/test_tenant_isolation.py` (matrix) | Implemented, tested |
| T2 | Low-privilege account escalates | Role-only authorisation; `is_superuser` ignored; server-side org on create | `cases/access.py`, `cases/views.py` | `test_superuser_flag_grants_nothing...`, `test_client_cannot_forge_organisation...` | Partial (notes/status/assignment to come) |
| T3 | Case ID / request manipulation (IDOR) | UUID keys (defence in depth) + central scoping | `cases/models.py`, `cases/access.py` | `test_unknown_case_id_is_404`, matrix | Implemented, tested |
| T4 | Malicious input in notes/search/reports | Django auto-escaping, ORM parameterisation, validation | templates, forms | TBD (XSS tests) | Planned |
| T5 | Disguised / unauthorised file upload | Validation, random names, storage outside web root | TBD | TBD | Planned |
| T6 | Credential/secret exposure | Secrets from env, `.env` git-ignored, no raw passwords/usernames in logs | `config/settings.py`, `audit/signals.py` | `test_failed_login_never_records_the_password`; Gitleaks (TBD) | Partial |
| T7 | Vulnerable dependencies | Pinned ranges, pip-audit, SBOM | `requirements*.txt` | pip-audit (TBD) | Planned |
| T8 | Audit tampering / deletion | Append-only ORM, hash chain, verification command; DB role restrictions at deployment | `audit/models.py`, `audit/services.py` | `tests/test_audit_log.py` | Implemented, tested (DB-role hardening planned) |
| T9 | Log / error information leakage | DEBUG off by default, generic errors, no secrets in audit detail | `config/settings.py` | TBD (error-page test) | Partial |
| T10 | Automated login / enumeration | Three-key throttle, identical block message, hashed usernames | `accounts/throttle.py`, `accounts/forms.py` | `tests/test_login_throttle.py` | Implemented, tested |
| T11 | Authorised insider misuse | Auditor has no case content; audit of privileged actions | `cases/access.py`, audit | Matrix (auditor rows); privileged-action audit TBD | Partial |
