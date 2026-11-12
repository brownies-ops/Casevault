# ADR 0001: Audit log design

**Decision.** A database table of append-only events, each carrying `prev_hash` and `hash` (SHA-256 over the previous hash plus a canonical JSON of the event). The ORM refuses updates and deletes. `manage.py verify_audit_chain` recomputes the chain.

**Why.** The brief asks for a *protected* audit log and names tampering and deletion as threats. A hash chain makes silent edits and mid-chain deletions detectable.

**Choices.**
- No foreign key to users: actor identity is a snapshot, so account changes never alter history.
- `record()` fails closed: if the audit write fails, the action fails. Chosen over availability because unaudited security events are worse for this system.
- Failed logins record only a keyed-hash prefix of the username when the account is unknown.
- IP is `REMOTE_ADDR` only; behind Nginx this needs trusted-proxy handling (deployment stage).

**Limitations (residual risk, state these in the report).**
- ORM protection is not database protection. Anyone with DB write access can edit rows, and can recompute the whole chain. Mitigations: a restricted DB role (INSERT/SELECT only on the audit table) at deployment, and recording the head hash externally.
- Deleting the *newest* events leaves a valid chain. Only an externally stored head hash detects truncation.
- Only authentication events are logged so far.
