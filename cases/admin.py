from django.contrib import admin

from .models import Case, Note, RemediationAction

admin.site.register(Case)
admin.site.register(Note)
admin.site.register(RemediationAction)
