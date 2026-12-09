from django.contrib import admin

from .models import Case, Evidence, Note, RemediationAction, Report

admin.site.register(Case)
admin.site.register(Note)
admin.site.register(RemediationAction)
admin.site.register(Report)
admin.site.register(Evidence)  # metadata only; content is encrypted on disk
