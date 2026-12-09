from django.conf import settings
from django.contrib import admin
from django.contrib.auth import views as auth_views
from django.urls import include, path

from accounts.forms import ThrottledAuthenticationForm

from .health import healthz

urlpatterns = [
    path("healthz/", healthz, name="healthz"),
    path("login/", auth_views.LoginView.as_view(authentication_form=ThrottledAuthenticationForm), name="login"),
    path("logout/", auth_views.LogoutView.as_view(), name="logout"),  # POST only
    path("", include("accounts.urls")),
    path("", include("audit.urls")),
    path("", include("cases.urls")),
]

# The Django admin bypasses application authorisation and audit events, so it is only routed when
# explicitly enabled (default is DEBUG only). Production sets DJANGO_ENABLE_ADMIN=false.
if settings.ENABLE_DJANGO_ADMIN:
    urlpatterns.insert(0, path("admin/", admin.site.urls))
