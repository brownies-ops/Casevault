class Action:
    LOGIN_SUCCESS = "auth.login_success"
    LOGIN_FAILED = "auth.login_failed"
    LOGIN_BLOCKED = "auth.login_blocked"
    LOGOUT = "auth.logout"

    CASE_CREATED = "case.created"
    CASE_ASSIGNED = "case.assigned"
    CASE_STATUS_CHANGED = "case.status_changed"
    NOTE_ADDED = "case.note_added"
    REMEDIATION_ADDED = "case.remediation_added"
    REMEDIATION_STATUS_CHANGED = "case.remediation_status_changed"

    ACCESS_DENIED = "access.denied"
    ACCESS_ANOMALY = "access.anomaly"
    CASE_VIEWED = "case.viewed"

    EVIDENCE_UPLOADED = "evidence.uploaded"
    EVIDENCE_REJECTED = "evidence.rejected"
    EVIDENCE_DOWNLOADED = "evidence.downloaded"
    EVIDENCE_INTEGRITY_FAILURE = "evidence.integrity_failure"
    EVIDENCE_RATE_LIMITED = "evidence.rate_limited"

    REPORT_GENERATED = "report.generated"
    REPORT_APPROVED = "report.approved"
    REPORT_DOWNLOADED = "report.downloaded"
    REPORT_INTEGRITY_FAILURE = "report.integrity_failure"

    ACCOUNT_DISABLED = "account.disabled"
    ACCOUNT_ENABLED = "account.enabled"
    ACCOUNT_SESSIONS_REVOKED = "account.sessions_revoked"

    AUDIT_VERIFIED = "audit.verified"
    ACCOUNT_CREATED = "account.created"
