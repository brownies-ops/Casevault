# Operations runbook

How to deploy, back up, roll back, rotate secrets, monitor and respond to incidents. Commands are PowerShell
(Windows) unless stated. The stack: Nginx (TLS) -> gunicorn (Django) -> PostgreSQL, all in Docker Compose.

```mermaid
flowchart LR
  user[Browser] -- HTTPS 8443 --> proxy[Nginx, unprivileged]
  subgraph edge [edge network - internal]
    proxy --> web[gunicorn / Django]
  end
  subgraph backend [backend network - internal]
    web --> db[(PostgreSQL)]
  end
  web --- vol[(evidence volume: encrypted files)]
```

Trust boundaries: browser to proxy (TLS), proxy to application (internal network, headers overwritten at the
proxy), application to database (restricted role). The application and database have no route to the internet.

## 1. First-time setup

```powershell
.\scripts\update_lockfiles.ps1     # hash-pinned requirements.lock / requirements-dev.lock (Python 3.12 container)
git add requirements.lock requirements-dev.lock   # CI and the Docker build both need these committed
.\scripts\init_secrets.ps1         # random secrets into .\secrets (git-ignored); prints nothing
.\scripts\make_dev_cert.ps1        # self-signed certificate for https://localhost:8443
docker compose build
docker compose up -d
.\scripts\smoke_test.ps1           # checks headers, redirects, rate limits, DB privileges
```

`docker compose build` must run before `up` (the one-shot `migrate` job reuses the image built for `web`).

Create accounts (the Django admin is disabled; each command prompts for the password):

```powershell
docker compose exec web python manage.py create_account auditor1 --role auditor --organisation "Northbridge" --internal
docker compose exec web python manage.py create_account manager1 --role manager --organisation "Northbridge"
docker compose exec web python manage.py create_account client1  --role client  --organisation "Acme Ltd"
```

Open https://localhost:8443 (accept the self-signed certificate warning).

## 2. Day-to-day

| Task | Command |
|------|---------|
| Status and health | `docker compose ps` |
| Application logs | `docker compose logs -f web` |
| Edge logs | `docker compose logs -f proxy` |
| Stop (keeps data) | `docker compose down` |
| Verify audit chain | `docker compose exec web python manage.py verify_audit_chain` |

## 3. Backup and restore

Back up **three things separately**: the database, the evidence volume, and the secrets.

```powershell
New-Item -ItemType Directory -Force backups | Out-Null
$stamp = Get-Date -Format yyyyMMdd-HHmmss

# Database (copied out of the container so PowerShell cannot corrupt the binary stream)
docker compose exec -T db pg_dump -U casevault_owner -d casevault -Fc -f /tmp/casevault.dump
docker compose cp db:/tmp/casevault.dump "backups\db-$stamp.dump"

# Evidence files (ciphertext only)
docker run --rm -v casevault_evidence:/data:ro -v "${PWD}\backups:/backup" alpine tar czf "/backup/evidence-$stamp.tgz" -C /data .
```

Rules:
- **Never store `secrets\evidence_key.txt` with the evidence backup.** The files are encrypted, so a stolen backup
  alone is useless; keep the key in a different place (for example an offline password manager).
- The database dump holds password hashes and audit data: treat it as sensitive and encrypt it at rest.
- **Record the audit head hash outside the system** after each backup (output of `verify_audit_chain`). It is the
  only way to detect deletion of the newest events.

Restore:

```powershell
docker compose cp "backups\db-<stamp>.dump" db:/tmp/restore.dump
docker compose exec -T db pg_restore -U casevault_owner -d casevault --clean --if-exists /tmp/restore.dump
docker compose run --rm migrate          # re-applies and re-verifies the least-privilege grants
docker compose exec web python manage.py verify_audit_chain
```

Then download one evidence file and one report to prove the restore is usable. **A backup is not trusted until a
restore has been rehearsed.** A drill was performed on 2026-11-27 and passed; see
`docs/evidence/restore-drill-2026-11-27.md`.

## 4. Rollback

Keep the previous image before every deployment, and take a database backup first (migrations are forward-only).

```powershell
docker tag casevault:local casevault:previous
# ...rebuild and deploy the new version...
```

| Situation | Action |
|-----------|--------|
| New version misbehaves, no schema change | `docker tag casevault:previous casevault:local`, then `docker compose up -d --no-build` |
| New version includes a migration | Stop, restore the pre-deployment database backup, retag the previous image, `docker compose up -d --no-build` |
| Bad configuration | Revert the commit, `docker compose up -d` |

## 5. Secret rotation

| Secret | Procedure | Effect |
|--------|-----------|--------|
| Django secret key | Replace `secrets\django_secret_key.txt`, `docker compose up -d --force-recreate web` | All sessions end (users log in again) |
| Database passwords | `ALTER ROLE casevault_app PASSWORD '...'` in psql, update the file, recreate `web` and `migrate` | Brief reconnect |
| Evidence key | Put the **new key first**: `new,old` in `evidence_key.txt`, recreate `web` | New uploads use the new key; old files still decrypt. **Re-encryption of old files is not implemented** |

## 6. Monitoring

There is no external monitoring stack. Signals available today:
- `docker compose ps` shows health (web, db, proxy have health checks).
- Logs: gunicorn access and error logs on stdout; Django `django.request` warnings (403s and 404s).
- The auditor console's 24-hour summary: failed and blocked logins, access denials, rejected uploads,
  integrity failures. **Investigate:** any `evidence.integrity_failure`; a burst of `access.denied` from one user
  (identifier probing); repeated `auth.login_blocked` for one account (guessing or lock-out abuse);
  any `access.anomaly` (scoping was bypassed or broken: treat as a defect and an incident); `audit.verified` with `ok: false` (treat as a security incident).
- Schedule `verify_audit_chain` (Windows Task Scheduler or cron) and compare the head hash with the stored one.

## 7. Incident response

| Scenario | First actions |
|----------|---------------|
| Suspected account compromise | Auditor console: disable the account (revokes its sessions), review its audit events, reset the password after investigation |
| Audit chain verification fails | Stop changes; take a database backup as evidence; compare with the externally stored head hash; find the first broken event id; treat as tampering until proven otherwise |
| `evidence.integrity_failure` | Identify the file from the event; restore it from backup; check disk and database access logs; verify the backup copy |
| Secret exposed (repo, chat, logs) | Rotate it (section 5) immediately; for the Django key all sessions end; search history with Gitleaks |
| Cross-tenant access suspected | Disable the affected accounts, review `access.denied` and `access.anomaly` events, and `case.viewed` events for the cases involved; check recent deployments (compare with the previous image) |
| Denial of service / abuse | Check edge `429` rates in proxy logs; block the source at the firewall; the edge and application throttles continue to protect login |
| Lost or stolen workstation | Rotate every secret; treat local backups as exposed; evidence remains encrypted without the key |

Keep a timeline (who, what, when) and record it as an incident note. Under UK GDPR a personal-data breach may need
reporting to the ICO within 72 hours; case data here is synthetic, but a real deployment would need a named owner
for that decision.

## 8. Hardening summary

| Layer | Controls |
|-------|----------|
| Supply chain | Hash-pinned lock files installed with `--require-hashes`; Dependabot for pip, Actions, Docker and Compose; `pip-audit` on the exact pinned set; SBOM artefact; Trivy image scan; Gitleaks |
| Image | Multi-stage build, slim base, non-root user (uid 10001), explicit `COPY` (no secrets or history), read-only code, no compiler or pip needed at runtime, build revision label |
| Container | Read-only root filesystem, all capabilities dropped, `no-new-privileges`, memory and process limits, health checks |
| Network | Only the proxy is published (localhost only); web and database on internal networks with no internet route |
| Edge | TLS 1.2/1.3 only, no session tickets, 10 MB body cap, request timeouts, per-IP rate limits, `/admin/` and `/healthz/` blocked, server version hidden |
| Application | CSP, Permissions-Policy, COOP/CORP, no-store, HSTS, secure cookies, CSRF, Django admin off, startup rejects placeholder secrets |
| Secrets | Docker secret files, never environment values, never in the image, git-ignored |
| Database | Separate owner and application roles; the application cannot UPDATE, DELETE or TRUNCATE the audit table (verified on every deploy and by the smoke test) |

## 9. Known limitations and residual risks

- **Self-signed certificate** (demo). Production needs a CA-issued certificate and automated renewal.
- **Compose file secrets are bind mounts** with host permissions; an orchestrator's secret store or a KMS is stronger.
- **Evidence key and application share a host.** Anyone with host access gets both.
- **Single host, no high availability, no automated backups, no log shipping or alerting.**
- **CSP allows inline styles** because the templates use them; moving styles to a served stylesheet would remove that.
- **Base images are pinned by tag, not digest;** the Trivy scanner image is unpinned (finding F-019).
- **On Docker Desktop the client address seen by the proxy is the VM gateway,** so audit IPs are not meaningful in this local demo; on a Linux host with direct port publishing they are.
- **Evidence re-encryption after key rotation is not implemented.** The restore drill covered one host and one dataset only (see its limitations).
- **The dev certificate key is world-readable** so the unprivileged proxy can load it. Production should use a CA certificate with a root-owned key and matching group, or a secret store.
- **No antivirus scanning of uploads** (see ADR 0004).
