from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.shortcuts import redirect, render

from accounts.models import Role

from .access import can_create_case, cases_for_user, get_case_for_user
from .forms import CaseForm, ManagerCaseForm


@login_required
def case_list(request):
    cases = cases_for_user(request.user).select_related("organisation", "owner")
    return render(request, "cases/case_list.html", {"cases": cases, "can_create": can_create_case(request.user)})


@login_required
def case_detail(request, pk):
    case = get_case_for_user(request.user, pk)
    return render(request, "cases/case_detail.html", {"case": case})


@login_required
def case_create(request):
    user = request.user
    if not can_create_case(user):
        raise PermissionDenied
    form_class = ManagerCaseForm if user.role == Role.MANAGER else CaseForm
    form = form_class(request.POST or None)
    if request.method == "POST" and form.is_valid():
        case = form.save(commit=False)
        if user.role == Role.CLIENT:
            case.organisation = user.organisation  # never trust client-supplied org
        case.created_by = user
        case.save()
        return redirect("case-detail", pk=case.pk)
    return render(request, "cases/case_form.html", {"form": form})
