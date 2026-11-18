# ADR 0005: Search, reports and the auditor console

## Search
- Filters run on the **already-scoped** queryset, so they can only narrow what the user may see.
- Only **title and description** are searched. Internal notes are not, because a client could otherwise infer note content from whether a search matched (a search oracle).
- Input is validated by a form (length caps, choice fields). Invalid input shows nothing. The ORM parameterises queries and escapes LIKE wildcards. Results are paginated.

## Reports
- A report is an **immutable text snapshot**. Its SHA-256 is stored and re-checked on download.
- It **excludes** internal notes, usernames and evidence contents. Evidence appears as metadata only (name, size, hash prefix).
- Free text has control characters stripped and obvious credentials redacted (key=value pairs, PEM private keys, AWS key ids).
- **Four-eyes approval:** a manager approves, and cannot approve a report they generated. Clients see approved reports only; drafts are a 404 for them.
- Delivered as `text/plain` attachment with nosniff and a sandbox CSP.

## Auditor console
- Role-only access (`auditor`). Denied attempts are audited as `access.denied`.
- Disabling an account **revokes its sessions immediately**, rather than waiting for expiry. Force-logout does the same without disabling.
- Every administrative action needs a reason (stored in the audit event). Acting on your own account is blocked.
- The audit log view is read-only (no edit or delete endpoints). A "verify integrity" button recomputes the chain and records the result.
- A 24-hour security summary (failed and blocked logins, access denials, rejected uploads, integrity failures) serves as the system-health view.

## Residual risks
- **Redaction is heuristic.** A password written in prose ("the password was hunter2") is not caught. A human reviewer (the approving manager) is the backstop; that is why approval exists.
- **Django admin bypasses all of this.** It can edit users and cases without our authorisation rules or audit events. It must be removed or network-restricted at deployment (tracked as T23).
- **Separation-of-duties tension:** the brief combines "auditor" and "administrator". The same role reviews the log and administers accounts. The mitigations are that those actions are themselves audited, the hash chain detects tampering, and the head hash should be recorded outside the system.
- **Session revocation scans live sessions** (O(n)). Fine here; production would index sessions by user.
- **Viewing the audit log is not itself logged** (only integrity checks are), to avoid noise. Revisit if insider misuse by the auditor role is a priority.
- A single manager cannot approve a report they generated, so a one-manager deployment needs an analyst to generate reports.
