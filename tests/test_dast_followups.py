"""Regression tests for items raised by the ZAP baseline scan (docs/evidence/dast-2026-11-27.md)."""

PAYLOAD = '"><script>alert(1)</script>'


def test_csrf_cookie_is_not_readable_by_scripts(client, db, settings):
    assert settings.CSRF_COOKIE_HTTPONLY is True
    cookie = client.get("/login/").cookies["csrftoken"]
    assert cookie["httponly"]


def test_cross_origin_embedder_policy_is_sent(client, db):
    assert client.get("/login/")["Cross-Origin-Embedder-Policy"] == "require-corp"


def test_next_parameter_is_never_reflected_into_the_login_page(client, db):
    """ZAP rule 10031 flagged ?next=. The page does not render it at all, so a payload cannot reach the markup."""
    body = client.get("/login/", {"next": PAYLOAD}).content.decode()
    assert "<script>alert(1)" not in body
    assert "alert(1)" not in body


def test_login_does_not_redirect_to_another_site(client, world):
    for evil in ("https://evil.example/", "//evil.example/", "javascript:alert(1)"):
        resp = client.post(f"/login/?next={evil}", {"username": "client_a", "password": "x" * 14})
        assert resp.status_code == 302
        assert "evil.example" not in resp["Location"] and "javascript" not in resp["Location"]
        client.logout()
