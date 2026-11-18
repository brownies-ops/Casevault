"""Search and filter: scoping, oracle resistance, input handling."""
import pytest
from django.urls import reverse

from cases.models import Case, Note


def make_case(world, title, severity="medium", status="open", category="other", org=None, owner=None,
              description="synthetic"):
    return Case.objects.create(title=title, description=description, severity=severity, status=status,
                               category=category, organisation=org or world.acme, owner=owner,
                               created_by=world.client_a)


def search(client, user, **params):
    client.force_login(user)
    return client.get(reverse("case-list"), params)


def titles(resp):
    return [c.title for c in resp.context["page_obj"]]


def test_search_matches_title_and_description_case_insensitively(client, world):
    make_case(world, "Ransom note found", description="encrypted shares")
    assert "Ransom note found" in titles(search(client, world.client_a, q="ransom"))
    assert "Ransom note found" in titles(search(client, world.client_a, q="ENCRYPTED"))


def test_search_cannot_reach_another_tenant(client, world):
    assert titles(search(client, world.client_a, q="Globex")) == []
    assert titles(search(client, world.client_b, q="Acme")) == []


def test_filters_narrow_results(client, world):
    make_case(world, "crit-open", severity="critical")
    make_case(world, "low-closed", severity="low", status="closed", category="phishing")
    assert titles(search(client, world.client_a, severity="critical")) == ["crit-open"]
    assert titles(search(client, world.client_a, status="closed", category="phishing")) == ["low-closed"]


def test_analyst_search_is_limited_to_assigned_cases(client, world):
    assert titles(search(client, world.analyst1, q="case")) == ["Acme case"]
    assert sorted(titles(search(client, world.manager, q="case"))) == ["Acme case", "Globex case"]


def test_auditor_search_returns_nothing(client, world):
    assert titles(search(client, world.auditor, q="case")) == []


@pytest.mark.parametrize("user", ["client_a", "analyst1", "manager"])
def test_internal_notes_are_not_searchable(client, world, user):
    """If notes were searchable, a match would reveal note content to people who may not read notes."""
    Note.objects.create(case=world.case_a, author=world.analyst1, body="UNIQUE-NOTE-TERM-777")
    assert titles(search(client, getattr(world, user), q="UNIQUE-NOTE-TERM-777")) == []


def test_like_wildcards_are_treated_literally(client, world):
    make_case(world, "100% match")
    assert titles(search(client, world.client_a, q="%")) == ["100% match"]


def test_sql_injection_string_is_inert(client, world):
    resp = search(client, world.client_a, q="' OR '1'='1")
    assert resp.status_code == 200 and titles(resp) == []


def test_invalid_filter_value_shows_nothing_not_an_error(client, world):
    resp = search(client, world.client_a, severity="bogus")
    assert resp.status_code == 200 and titles(resp) == []


def test_overlong_query_is_rejected(client, world):
    assert titles(search(client, world.client_a, q="a" * 101)) == []


def test_search_text_is_escaped_when_echoed(client, world):
    html = search(client, world.client_a, q="<script>alert(1)</script>").content.decode()
    assert "<script>alert(1)</script>" not in html


def test_pagination(client, world):
    for i in range(25):
        make_case(world, f"bulk {i}")
    client.force_login(world.client_a)
    url = reverse("case-list")
    assert len(client.get(url).context["page_obj"]) == 20
    assert len(client.get(url, {"page": 2}).context["page_obj"]) == 6
    assert client.get(url, {"page": "abc"}).context["page_obj"].number == 1
    assert client.get(url, {"page": 999}).context["page_obj"].number == 2
