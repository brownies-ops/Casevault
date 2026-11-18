from django import forms

from accounts.models import Role, User

from .models import Case, Note, RemediationAction


class CaseForm(forms.ModelForm):
    """Client form. Organisation is NOT a field: it is set server-side."""
    class Meta:
        model = Case
        fields = ["title", "description", "category", "severity"]


class ManagerCaseForm(CaseForm):
    class Meta(CaseForm.Meta):
        fields = CaseForm.Meta.fields + ["organisation"]


class ManageCaseForm(forms.ModelForm):
    """Manager-only: assign an owner and change status."""
    S = Case.Status
    ALLOWED_TRANSITIONS = {
        S.OPEN: {S.INVESTIGATING, S.CLOSED},
        S.INVESTIGATING: {S.REMEDIATION, S.CLOSED},
        S.REMEDIATION: {S.INVESTIGATING, S.CLOSED},
        S.CLOSED: {S.INVESTIGATING},  # reopen
    }

    class Meta:
        model = Case
        fields = ["owner", "status"]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Only active analysts can own a case. A forged owner id is rejected as an invalid choice.
        self.fields["owner"].queryset = User.objects.filter(role=Role.ANALYST, is_active=True)
        self.fields["owner"].required = False
        self.fields["owner"].empty_label = "Unassigned"
        self._original_status = self.instance.status

    def clean_status(self):
        new = self.cleaned_data["status"]
        if new != self._original_status and new not in self.ALLOWED_TRANSITIONS[self._original_status]:
            raise forms.ValidationError("That status change is not allowed.")
        return new


class NoteForm(forms.ModelForm):
    class Meta:
        model = Note
        fields = ["body"]


class RemediationForm(forms.ModelForm):
    class Meta:
        model = RemediationAction
        fields = ["title", "description"]


class RemediationStatusForm(forms.ModelForm):
    class Meta:
        model = RemediationAction
        fields = ["status"]


class EvidenceUploadForm(forms.Form):
    file = forms.FileField()  # rejects missing and empty files; real checks are in cases/evidence.py


class CaseFilterForm(forms.Form):
    """Search/filter input. Every value is validated; nothing is interpolated into SQL."""
    q = forms.CharField(required=False, max_length=100, strip=True, label="Search")
    severity = forms.ChoiceField(required=False, choices=[("", "Any severity")] + Case.Severity.choices)
    status = forms.ChoiceField(required=False, choices=[("", "Any status")] + Case.Status.choices)
    category = forms.ChoiceField(required=False, choices=[("", "Any category")] + Case.Category.choices)
