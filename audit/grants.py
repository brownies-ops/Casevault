"""
Least-privilege database grants for the application role.

The application connects as a role that can read and write ordinary tables but can only SELECT and INSERT
on the audit table not allolwing UPDATE, DELETE or TRUNCATE. A compromised application (or SQL injection) therefore
cannot rewrite or erase audit history. Migrations run under a separate owner role.
"""
from .models import AuditEvent


def quote_identifier(name):
    return '"' + name.replace('"', '""') + '"'


def build_grant_statements(app_role, audit_table=None):
    role = quote_identifier(app_role)
    audit = quote_identifier(audit_table or AuditEvent._meta.db_table)
    return [
        f"GRANT USAGE ON SCHEMA public TO {role}",
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {role}",
        f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {role}",
        f"REVOKE UPDATE, DELETE, TRUNCATE ON TABLE {audit} FROM {role}",
    ]
