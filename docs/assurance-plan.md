# Assurance plan

Assurance is risk-led: each technique is chosen for the threats it can actually see, and
its blind spots are stated. Raw tool output is stored as evidence; conclusions live in
`findings-register.md`.

## Techniques, coverage and limits

| Technique | Tool | What it can see | What it cannot see | Evidence |
|-----------|------|-----------------|--------------------|----------|
| Automated functional and security tests | pytest | Authorisation matrix, IDOR, CSRF, escaping, upload rejection, audit integrity, throttling | Anything nobody thought to test; business-logic flaws outside the matrix | `tests/`, CI, coverage report |
| Coverage | pytest-cov | Which lines the tests execute | Whether the assertions are meaningful. 100% coverage does not mean secure | `pytest-coverage.txt` |
| Static analysis (generic) | Bandit | Dangerous calls, weak crypto, hard-coded secrets, unsafe deserialisation | **Missing authorisation checks**: it has no model of who may see what | `bandit.txt` / `.json` |
| Static analysis (rules) | Semgrep (registry + `.semgrep/casevault.yml`) | Django/Python anti-patterns; our own invariants (no direct `.objects` in views, no `csrf_exempt`) | Flaws that need runtime context; templates only partly | CI log |
| Dependency analysis | pip-audit, Dependabot | Known CVEs in direct and transitive Python packages | Unknown (zero-day) flaws; malicious packages with no advisory | `pip-audit.txt` / `.json`, `sbom.json` |
| Secrets scanning | Gitleaks | Credentials committed anywhere in git history | Secrets outside git; low-entropy or unusual formats | `gitleaks.txt` |
| Configuration check | `manage.py check --deploy` | Insecure Django settings (cookies, HSTS, SSL redirect, debug) | Reverse-proxy, OS and container configuration | `django-check-deploy.txt` |
| Dynamic analysis | OWASP ZAP (authenticated, two tenants) | Missing headers, reflected XSS, error disclosure, some access-control issues | Cross-tenant logic unless configured with sessions for both tenants | Planned |
| Manual testing | Browser, curl/Burp | Authentication flow, IDOR by hand, input handling, business logic | Scale; repeatability | Planned |
| Mutation experiment | Manual (see `evidence/mutation-experiment.md`) | Shows which technique catches a deliberately removed security control | n/a (it measures the other tools) | Planned |

## Key argument

Generic scanners are blind to the highest-risk threat in this system: a missing
tenant check. The mutation experiment demonstrates this directly: the tenant-isolation
tests fail when a scoping filter is removed, while Bandit and Semgrep stay green.
The project therefore relies on (1) its own authorisation test matrix and (2) custom
Semgrep rules encoding project invariants, and uses the generic tools only for the
classes of flaw they do understand.

## Triage method

For every finding record, in `findings-register.md`:
1. **Source** (tool or manual) and the exact location.
2. **Validity**: true positive, false positive, or accepted risk, with the reasoning.
3. **Severity** from likelihood x impact in this system's context (CVSS for dependencies), not the tool's label.
4. **Decision**: fix, accept (with justification), or defer.
5. **Fix** as a separate commit, linked to the finding ID.
6. **Retest**: a test that failed before and passes after, or a re-run of the tool, with the evidence path.

Order the work by severity, then by exploitability in the deployed architecture.
