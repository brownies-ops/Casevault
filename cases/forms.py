from django import forms

from .models import Case


class CaseForm(forms.ModelForm):
    """Client form. Organisation is NOT a field: it is set server-side."""
    class Meta:
        model = Case
        fields = ["title", "description", "category", "severity"]


class ManagerCaseForm(CaseForm):
    class Meta(CaseForm.Meta):
        fields = CaseForm.Meta.fields + ["organisation"]
