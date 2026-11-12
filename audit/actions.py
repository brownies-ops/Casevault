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

    EVIDENCE_UPLOADED = "evidence.uploaded"
    EVIDENCE_REJECTED = "evidence.rejected"
    EVIDENCE_DOWNLOADED = "evidence.downloaded"
    EVIDENCE_INTEGRITY_FAILURE = "evidence.integrity_failure"
    EVIDENCE_RATE_LIMITED = "evidence.rate_limited"
