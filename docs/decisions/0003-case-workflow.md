# ADR 0003: Case workflow rules

**Decisions**
1. **Notes are internal.** Only analysts and managers see investigation notes. Clients see case metadata and remediation actions. *Why:* working notes can contain speculation or sensitive detail not meant for the client; the brief says clients "view their organisation's cases", which this still satisfies. *To confirm with the tutor.*
2. **Notes are append-only.** No edit or delete view. Preserves investigative integrity.
3. **Only managers assign and change status.** Owners must be active analysts, validated server-side (a forged id is an invalid choice).
4. **Status moves along a defined path** (open -> investigating -> remediation -> closed, reopen to investigating). Illegal jumps are rejected.
5. **Closed cases accept no new notes or remediation.** Reopen first.
6. **Out of scope = 404; in scope but not permitted = 403.** The 404 avoids confirming that another tenant's case exists.
7. **Sub-objects are reached only through a scoped case** (`case.remediation_actions`), so an id belonging to another case cannot be used.
8. **Access misses are audited** (`access.denied`) to give visibility of IDOR probing.

**Residual risks**
- A flood of probing requests can fill the audit log (resource exhaustion). A general request rate limit is planned.
- Audit rows for `access.denied` include an attacker-supplied UUID. It is type-validated by the URL converter and bounded in size.
- A manager is highly trusted: they can see every case and change any status. Their actions are audited but not restricted further.
