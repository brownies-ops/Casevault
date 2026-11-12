from django.contrib import admin
from django.contrib.auth.admin import UserAdmin

from .models import Organisation, User


@admin.register(User)
class CaseVaultUserAdmin(UserAdmin):
    fieldsets = UserAdmin.fieldsets + (("CaseVault", {"fields": ("role", "organisation")}),)
    list_display = ("username", "role", "organisation", "is_active")


admin.site.register(Organisation)
