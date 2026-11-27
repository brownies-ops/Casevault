# ADR 0006: Deployment architecture

**Decision.** Docker Compose on a single host: unprivileged Nginx (TLS, limits) in front of gunicorn/Django,
with PostgreSQL behind it. Two internal networks keep the application and database off the internet.

**Why Compose, not Kubernetes or a PaaS.** The brief needs a documented, reproducible, hardened deployment of a
prototype, not scale. Compose is readable end to end, which matters for a viva. The cost is no high availability
or orchestrated secret management; both are listed as limitations.

**Key choices**
1. **Hash-pinned lock files**, generated inside a Python 3.12 Linux container so they match what CI and the image
   install, and installed with `--require-hashes`. Removes version drift between machines (finding F-009) and
   blocks a swapped or tampered package.
2. **Python 3.12.** 3.10 is past end of life, and a 3.10.0 interpreter crashed the test runner on one machine (F-013).
3. **Two database roles.** Migrations run as the owner; the application runs as a role that cannot UPDATE, DELETE
   or TRUNCATE the audit table. The grants are applied and *verified* on every deploy. This closes the weakness
   recorded in ADR 0001 (ORM protection is not database protection) for application-level compromise.
4. **The audit append uses an advisory lock, not `SELECT ... FOR UPDATE`.** PostgreSQL requires UPDATE privilege
   for `FOR UPDATE`, which the application role deliberately lacks, so the original implementation would have
   failed every audit write (and therefore every login) under the restricted role (F-020). A transaction-scoped
   advisory lock gives the same serialisation (no forked hash chain) without that privilege.
5. **Secrets as files** (`*_FILE`), so they are absent from the environment, `docker inspect` and the image.
   Startup rejects placeholder or short secrets and malformed encryption keys (F-014).
6. **Trusted-proxy handling.** Behind a proxy every request appears to come from the proxy. The real client
   address is read from `X-Real-IP` only when the TCP peer is inside the configured proxy network, and Nginx
   overwrites the header. Without this, all users would share one login-throttle bucket and the audit log would
   record the proxy's address (F-018).
7. **Django admin off by default**, not routed in production and blocked again at the edge (closes T23).
8. **Security headers in Django, not Nginx.** They are then covered by tests and apply however the app is
   deployed. Nginx handles TLS, limits and rate limits.
9. **Local demo specifics:** ports bound to localhost; HSTS set to 300 seconds so a browser does not pin
   `localhost` to HTTPS and break local development. The proxy's health check uses a loopback-only endpoint so
   it never consumes the login rate-limit bucket.

**Trade-offs**
- Fixed edge subnet (172.28.10.0/24) so the proxy network can be trusted by address.
- `read_only` containers with tmpfs for `/tmp` need care when adding features that write files.
- The edge rate limit (10 requests/minute on `/login/`) and the application throttle overlap deliberately.

**Verification:** the stack was built and run on 2026-11-27. The first run found a proxy key-permission defect (F-022), and the CI `container` job's Trivy scan found a fixable base-image CVE (F-021); both were fixed. The smoke test (21 checks) and a restore drill now pass (`docs/evidence/restore-drill-2026-11-27.md`).

**Residual risks:** see `docs/operations.md` section 9.
