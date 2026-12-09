from django import forms
from django.contrib.auth.forms import AuthenticationForm

from audit.actions import Action
from audit.services import record

from .throttle import client_ip, is_blocked, username_hash


class ThrottledAuthenticationForm(AuthenticationForm):
    """Refuses to even check credentials once the throttle trips."""

    def clean(self):
        username = self.cleaned_data.get("username")
        if username and is_blocked(client_ip(self.request), username):
            record(Action.LOGIN_BLOCKED, request=self.request,
                   detail={"username_hash": username_hash(username)[:12]})
            # Deliberately identical for existing and non-existing accounts.
            raise forms.ValidationError(
                "Too many failed sign-in attempts. Please try again later.", code="throttled"
            )
        return super().clean()


class ReasonForm(forms.Form):
    """Accountability: every administrative action carries a short, mandatory reason."""
    reason = forms.CharField(max_length=200, strip=True)
