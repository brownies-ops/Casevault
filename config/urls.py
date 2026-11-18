from django.contrib import admin
from django.contrib.auth import views as auth_views
from django.urls import include, path

from accounts.forms import ThrottledAuthenticationForm

urlpatterns = [
    path("admin/", admin.site.urls),  # DEV ONLY: bypasses app-level auditing; remove for production
    path("login/", auth_views.LoginView.as_view(authentication_form=ThrottledAuthenticationForm), name="login"),
    path("logout/", auth_views.LogoutView.as_view(), name="logout"),  # POST only
    path("", include("accounts.urls")),
    path("", include("audit.urls")),
    path("", include("cases.urls")),
]
