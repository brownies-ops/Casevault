import getpass

from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from accounts.models import Organisation, Role, User
from audit.actions import Action
from audit.services import record


class Command(BaseCommand):
    help = "Create an application account. The Django admin is disabled in production, so this is the bootstrap path."

    def add_arguments(self, parser):
        parser.add_argument("username")
        parser.add_argument("--role", choices=[r.value for r in Role], required=True)
        parser.add_argument("--organisation", required=True, help="Organisation name (created if it does not exist)")
        parser.add_argument("--internal", action="store_true",
                            help="Mark a newly created organisation as Northbridge-internal (for staff roles)")

    def handle(self, *args, **options):
        username, role = options["username"], options["role"]
        if User.objects.filter(username=username).exists():
            raise CommandError("That username already exists.")
        # Passwords are read interactively, never from the command line (shell history, process list).
        password = getpass.getpass("Password: ")
        if password != getpass.getpass("Confirm password: "):
            raise CommandError("The passwords do not match.")
        user = User(username=username, role=role)
        try:
            validate_password(password, user)
        except ValidationError as exc:
            raise CommandError("; ".join(exc.messages))
        with transaction.atomic():  # a rejected combination leaves nothing behind
            org, created = Organisation.objects.get_or_create(
                name=options["organisation"], defaults={"is_internal": options["internal"]})
            staff = role != Role.CLIENT
            if staff and not org.is_internal:
                raise CommandError("Staff roles must belong to an internal organisation.")
            if not staff and org.is_internal:
                raise CommandError("Client users cannot belong to an internal organisation.")
            user.organisation = org
            user.set_password(password)
            user.save()
            record(Action.ACCOUNT_CREATED, target=user,
                   detail={"via": "management command", "role": role, "organisation_created": created})
        self.stdout.write(self.style.SUCCESS(f"Created {role} account '{username}' in {org.name}."))
