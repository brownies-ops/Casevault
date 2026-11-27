import os

from django.core.management.base import BaseCommand, CommandError
from django.db import connection

from audit.grants import build_grant_statements
from audit.models import AuditEvent

# privilege -> must the application role hold it on the audit table?
EXPECTED = {"SELECT": True, "INSERT": True, "UPDATE": False, "DELETE": False, "TRUNCATE": False}


class Command(BaseCommand):
    help = "Apply least-privilege grants for the application database role, then verify them (PostgreSQL only)."

    def handle(self, *args, **options):
        if connection.vendor != "postgresql":
            self.stdout.write("Not PostgreSQL: nothing to do.")
            return
        role = os.environ.get("DB_APP_ROLE", "casevault_app")
        table = AuditEvent._meta.db_table
        with connection.cursor() as cursor:
            for statement in build_grant_statements(role):
                cursor.execute(statement)
            for privilege, expected in EXPECTED.items():
                cursor.execute("SELECT has_table_privilege(%s, %s, %s)", [role, table, privilege])
                if cursor.fetchone()[0] != expected:
                    raise CommandError(
                        f"Grant verification failed: {role} {'lacks' if expected else 'still has'} "
                        f"{privilege} on {table}."
                    )
        self.stdout.write(self.style.SUCCESS(
            f"Grants applied and verified: {role} can only SELECT and INSERT on {table}."))
