from django.urls import path

from . import views

urlpatterns = [
    path("", views.case_list, name="case-list"),
    path("cases/new/", views.case_create, name="case-create"),
    path("cases/<uuid:pk>/", views.case_detail, name="case-detail"),
]
