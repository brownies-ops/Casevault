from django.urls import path

from . import views

urlpatterns = [
    path("console/accounts/", views.account_list, name="account-list"),
    path("console/accounts/<int:uid>/disable/", views.account_disable, name="account-disable"),
    path("console/accounts/<int:uid>/enable/", views.account_enable, name="account-enable"),
    path("console/accounts/<int:uid>/logout/", views.account_force_logout, name="account-force-logout"),
]
