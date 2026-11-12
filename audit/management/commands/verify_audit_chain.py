from django.core.management.base import BaseCommand, CommandError

from audit.services import verify_chain


class Command(BaseCommand):
    help = "Verify the audit log hash chain and print the head hash (record it somewhere external)."

    def handle(self, *args, **options):
        status = verify_chain()
        if not status.ok:
            raise CommandError(f"Audit chain BROKEN at event id {status.broken_at}")
        self.stdout.write(self.style.SUCCESS(f"Audit chain intact: {status.count} events"))
        self.stdout.write(f"Head hash: {status.head}")
