from django.urls import path

from . import views

urlpatterns = [
    path("", views.case_list, name="case-list"),
    path("cases/new/", views.case_create, name="case-create"),
    path("cases/<uuid:pk>/", views.case_detail, name="case-detail"),
    path("cases/<uuid:pk>/manage/", views.case_manage, name="case-manage"),
    path("cases/<uuid:pk>/notes/add/", views.note_add, name="note-add"),
    path("cases/<uuid:pk>/remediation/add/", views.remediation_add, name="remediation-add"),
    path("cases/<uuid:pk>/remediation/<int:rid>/status/", views.remediation_status, name="remediation-status"),
    path("cases/<uuid:pk>/evidence/upload/", views.evidence_upload, name="evidence-upload"),
    path("cases/<uuid:pk>/evidence/<uuid:eid>/download/", views.evidence_download, name="evidence-download"),
    path("cases/<uuid:pk>/reports/generate/", views.report_generate, name="report-generate"),
    path("cases/<uuid:pk>/reports/<int:rid>/", views.report_detail, name="report-detail"),
    path("cases/<uuid:pk>/reports/<int:rid>/approve/", views.report_approve, name="report-approve"),
    path("cases/<uuid:pk>/reports/<int:rid>/download/", views.report_download, name="report-download"),
]
