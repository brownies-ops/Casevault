from django.contrib.auth.models import AbstractUser
from django.db import models


class Organisation(models.Model):
    """A tenant. Northbridge's own staff belong to the internal organisation."""
    name = models.CharField(max_length=200, unique=True)
    is_internal = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.name


class Role(models.TextChoices):
    CLIENT = "client", "Client user"
    ANALYST = "analyst", "Security analyst"
    MANAGER = "manager", "Case manager"
    AUDITOR = "auditor", "Auditor/administrator"


class User(AbstractUser):
    # Default is the LEAST privileged role (fail safe).
    role = models.CharField(max_length=20, choices=Role.choices, default=Role.CLIENT)
    organisation = models.ForeignKey(
        Organisation, on_delete=models.PROTECT, null=True, blank=True, related_name="users"
    )
    # is_active (inherited) is the account-disable switch for the admin function.

    def __str__(self):
        return f"{self.username} ({self.role})"
