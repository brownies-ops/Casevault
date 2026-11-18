from django.urls import path

from . import views

urlpatterns = [
    path("console/audit/", views.audit_log, name="audit-log"),
    path("console/audit/verify/", views.audit_verify, name="audit-verify"),
]
