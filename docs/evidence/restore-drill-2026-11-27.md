# Restore drill: 27 November 2026

**Purpose.** Show that the backup procedure in `docs/operations.md` section 3 produces a usable restore, that tamper-evidence survives it, and that the least-privilege controls are intact afterwards. Closes traceability item T30.

**Environment.** Local Docker Compose stack (PostgreSQL 16, gunicorn, Nginx), Windows 11 with Docker Desktop. Synthetic data only.

## Procedure and observations

| Step | Action | Observation |
|------|--------|-------------|
| 1 | Created case `RESTORE-DRILL` as `client1` and attached an encrypted evidence file | Case and evidence visible in the application |
| 2 | `verify_audit_chain` | Intact, 16 events, head `8078354998a0b96deb7d377374972573597ea29a0e02743004bc85f463759cfa` |
| 3 | `pg_dump -Fc` (69,862 bytes) and `tar` of the evidence volume (5,767 bytes, ciphertext only) | Both files created in `backups/` |
| 4 | `docker compose down -v` | Database and evidence volumes destroyed. `secrets/` untouched, so the evidence key survived |
| 5 | `docker compose up -d`, `pg_restore --clean --if-exists`, evidence archive extracted, `docker compose run --rm migrate`, restart `web` | No migrations to apply; grants re-applied and verified: `casevault_app` can only SELECT and INSERT on `audit_auditevent` |
| 6 | `verify_audit_chain` | Intact, 16 events, **identical head hash** |
| 7 | Smoke test | 21 of 21 checks passed, including the app role being denied UPDATE, DELETE and TRUNCATE on the audit table |
| 8 | Logged in, opened the case, downloaded and opened the evidence file | Case and evidence intact; decryption worked with the surviving key |

**Recovery time** from `down -v` to a verified running stack: about two minutes (about 3 minutes including the browser checks). This is a small dataset on one machine and is not a service-level figure.

## Result

Pass. The audit chain, case data and encrypted evidence were restored, and the database privilege model was re-established by the deploy path without manual steps.

## What this does and does not show

- It shows the procedure works end to end and that restore preserves the audit hash chain.
- It does **not** test restoring onto a different host, a corrupted or partial backup, restoring after an evidence-key rotation (re-encryption is not implemented), or deletion of the newest audit events. That last case is only detectable by comparing against a head hash stored outside the system, as the runbook requires.
- Backups were taken on the same machine and are unencrypted. The runbook says to encrypt them at rest and store the evidence key separately; that was not exercised here.
- `check --deploy` reported `security.W021` (HSTS preload). Deliberately not enabled: preload is irreversible in practice and unsuitable for a `localhost` demo.
