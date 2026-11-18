"""Report generation. A report is an immutable text SNAPSHOT: what is approved is exactly what clients see."""
import hashlib

from django.utils import timezone

from .report_rules import sanitise_text


def build_report(case):
    """
    Included: case metadata, description, remediation actions, evidence METADATA.
    Deliberately excluded: internal investigation notes, usernames and other personal
    identifiers, evidence content.
    """
    lines = [
        "CASEVAULT REMEDIATION REPORT",
        "",
        f"Case reference: {str(case.pk)[:8]}",
        f"Organisation: {sanitise_text(case.organisation.name, 200)}",
        f"Title: {sanitise_text(case.title, 200)}",
        f"Category: {case.get_category_display()}",
        f"Severity: {case.get_severity_display()}",
        f"Status: {case.get_status_display()}",
        f"Opened: {case.created_at:%Y-%m-%d}",
        "",
        "SUMMARY",
        sanitise_text(case.description),
        "",
        "REMEDIATION ACTIONS",
    ]
    actions = list(case.remediation_actions.all())
    if not actions:
        lines.append("None recorded.")
    for i, item in enumerate(actions, 1):
        lines.append(f"{i}. [{item.get_status_display()}] {sanitise_text(item.title, 200)}")
        if item.description:
            lines.append("   " + sanitise_text(item.description, 2000).replace("\n", "\n   "))
    lines += ["", "EVIDENCE (metadata only; contents are not included)"]
    evidence = list(case.evidence_items.all())
    if not evidence:
        lines.append("None uploaded.")
    for e in evidence:
        lines.append(f"- {sanitise_text(e.original_name, 150)} ({e.size} bytes, SHA-256 {e.sha256[:16]}...)")
    lines += ["", f"Generated (UTC): {timezone.now():%Y-%m-%d %H:%M}",
              "Internal investigation notes are not included in this report."]
    return "\n".join(lines) + "\n"


def create_report(case, user):
    content = build_report(case)
    return case.reports.create(
        generated_by=user, content=content, content_sha256=hashlib.sha256(content.encode("utf-8")).hexdigest()
    )
