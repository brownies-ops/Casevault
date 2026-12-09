from django import forms

from .actions import Action

ACTION_CHOICES = [("", "Any action")] + sorted((v, v) for k, v in vars(Action).items() if not k.startswith("_"))


class AuditFilterForm(forms.Form):
    action = forms.ChoiceField(required=False, choices=ACTION_CHOICES)
    actor = forms.CharField(required=False, max_length=150, strip=True)
