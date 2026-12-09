from types import SimpleNamespace

import pytest

from accounts.models import Organisation, Role, User
from cases.models import Case


@pytest.fixture
def world(db):
    nb = Organisation.objects.create(name="Northbridge", is_internal=True)
    acme = Organisation.objects.create(name="Acme Ltd")
    globex = Organisation.objects.create(name="Globex Ltd")

    def mk(name, role, org):
        return User.objects.create_user(username=name, password="x" * 14, role=role, organisation=org)

    w = SimpleNamespace(nb=nb, acme=acme, globex=globex)
    w.client_a = mk("client_a", Role.CLIENT, acme)
    w.client_b = mk("client_b", Role.CLIENT, globex)
    w.analyst1 = mk("analyst1", Role.ANALYST, nb)
    w.analyst2 = mk("analyst2", Role.ANALYST, nb)
    w.manager = mk("manager", Role.MANAGER, nb)
    w.auditor = mk("auditor", Role.AUDITOR, nb)

    def case(title, org, owner, creator):
        return Case.objects.create(title=title, description="synthetic", organisation=org, owner=owner, created_by=creator)

    w.case_a = case("Acme case", acme, w.analyst1, w.client_a)
    w.case_b = case("Globex case", globex, w.analyst2, w.client_b)
    return w


@pytest.fixture(autouse=True)
def evidence_root(settings, tmp_path):
    """Every test gets a throwaway evidence directory."""
    settings.EVIDENCE_ROOT = tmp_path / "evidence_store"
