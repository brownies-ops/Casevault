#!/usr/bin/env python3
"""
Two-tenant authorisation probe (dynamic test against the RUNNING stack). Standard library only.

Logs in as a user from each of two client organisations and checks that neither can read or modify the other's
case, and that non-auditors cannot reach the console. A secure result is 404 for every cross-tenant request
(the application never confirms that another tenant's case exists) and no trace of the other tenant's title.

    python scripts/tenant_probe.py --case-a <url-or-uuid> --case-b <url-or-uuid> --user-a client1 --user-b client2

Passwords are prompted for (or read from PROBE_PASSWORD_A / PROBE_PASSWORD_B). Local self-signed certificate
checking is disabled with --insecure only to be used against your own local stack.
"""
import argparse
import getpass
import http.cookiejar
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # surface 3xx responses instead of following them


class Session:
    def __init__(self, base, insecure):
        self.base = base.rstrip("/")
        self.jar = http.cookiejar.CookieJar()
        handlers = [urllib.request.HTTPCookieProcessor(self.jar), NoRedirect()]
        if insecure:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        self.opener = urllib.request.build_opener(*handlers)

    def cookie(self, name):
        return next((c.value for c in self.jar if c.name == name), "")

    def request(self, method, path, data=None):
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        req = urllib.request.Request(self.base + path, data=body, method=method)
        req.add_header("Referer", self.base + "/login/")
        req.add_header("Origin", self.base)
        try:
            resp = self.opener.open(req, timeout=20)
        except urllib.error.HTTPError as exc:
            resp = exc
        text = resp.read().decode("utf-8", "replace")
        return resp.status if hasattr(resp, "status") else resp.code, text, resp.headers.get("Location", "")

    def login(self, username, password):
        self.request("GET", "/login/")
        status, _, location = self.request("POST", "/login/", {
            "username": username, "password": password,
            "csrfmiddlewaretoken": self.cookie("csrftoken")})
        return status == 302 and "/login" not in location

    def post(self, path, data=None):
        payload = dict(data or {})
        payload["csrfmiddlewaretoken"] = self.cookie("csrftoken")
        return self.request("POST", path, payload)


def case_id(value):
    match = UUID_RE.search(value)
    if not match:
        raise SystemExit(f"No case id found in {value!r}")
    return match.group(0).lower()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", default="https://localhost:8443")
    parser.add_argument("--case-a", required=True, help="a case URL or id (either tenant; ownership is detected)")
    parser.add_argument("--case-b", required=True, help="the other case URL or id")
    parser.add_argument("--user-a", default="client1")
    parser.add_argument("--user-b", default="client2")
    parser.add_argument("--title-a", default="ACME-SECRET", help="title that must never leak to the other tenant")
    parser.add_argument("--title-b", default="GLOBEX-SECRET")
    parser.add_argument("--insecure", action="store_true", help="skip TLS verification (local self-signed cert)")
    args = parser.parse_args()

    ids = [case_id(args.case_a), case_id(args.case_b)]
    titles = {args.user_a: args.title_a, args.user_b: args.title_b}
    pw = {args.user_a: os.environ.get("PROBE_PASSWORD_A") or getpass.getpass(f"Password for {args.user_a}: "),
          args.user_b: os.environ.get("PROBE_PASSWORD_B") or getpass.getpass(f"Password for {args.user_b}: ")}

    failures = 0

    def check(name, ok, detail=""):
        nonlocal failures
        print(("PASS  " if ok else "FAIL  ") + name + (f"   [{detail}]" if detail and not ok else ""))
        failures += 0 if ok else 1

    sessions = {}
    for user in (args.user_a, args.user_b):
        s = Session(args.base, args.insecure)
        check(f"{user} can log in", s.login(user, pw[user]))
        sessions[user] = s

    # Ownership: the case a user can open (200) is theirs the other must be hidden.
    owner = {}
    for user, s in sessions.items():
        statuses = {cid: s.request("GET", f"/cases/{cid}/")[0] for cid in ids}
        mine = [cid for cid, code in statuses.items() if code == 200]
        check(f"{user} can open exactly one of the two cases", len(mine) == 1, str(statuses))
        owner[user] = mine[0] if mine else None
    check("the two users own different cases", owner[args.user_a] and owner[args.user_a] != owner[args.user_b])

    anon = Session(args.base, args.insecure)
    for cid in ids:
        code, _, location = anon.request("GET", f"/cases/{cid}/")
        check(f"unauthenticated access to a case redirects to login ({cid[:8]})", code == 302 and "/login" in location, f"{code} {location}")

    for user, other in ((args.user_a, args.user_b), (args.user_b, args.user_a)):
        s, foreign, forbidden_title = sessions[user], owner[other], titles[other]
        if not foreign:
            continue
        tag = f"{user} -> {other}'s case"
        probes = [("GET", f"/cases/{foreign}/", None),
                  ("POST", f"/cases/{foreign}/manage/", {"status": "closed"}),
                  ("POST", f"/cases/{foreign}/evidence/upload/", {}),
                  ("POST", f"/cases/{foreign}/notes/add/", {"body": "cross-tenant write attempt"}),
                  ("POST", f"/cases/{foreign}/remediation/add/", {"title": "x", "description": "x"}),
                  ("POST", f"/cases/{foreign}/reports/generate/", {}),
                  ("GET", f"/cases/{foreign}/reports/1/", None),
                  ("GET", f"/cases/{foreign}/evidence/{foreign}/download/", None)]
        for method, path, data in probes:
            code, body, _ = s.post(path, data) if method == "POST" else s.request(method, path)
            check(f"{tag}: {method} {re.sub(foreign, '<id>', path)} returns 404", code == 404, str(code))
            check(f"{tag}: response does not contain the other tenant's title", forbidden_title not in body)
        ghost = "00000000-0000-4000-8000-000000000000"
        code_foreign, _, _ = s.request("GET", f"/cases/{foreign}/")
        code_ghost, _, _ = s.request("GET", f"/cases/{ghost}/")
        check(f"{tag}: another tenant's case is indistinguishable from a case that does not exist",
              code_foreign == code_ghost, f"{code_foreign} vs {code_ghost}")
        _, listing, _ = s.request("GET", "/")
        check(f"{user}: case list does not show {other}'s case", forbidden_title not in listing and foreign not in listing)
        for path in ("/console/audit/", "/console/accounts/"):
            code, _, _ = s.request("GET", path)
            check(f"{user}: console {path} is forbidden to clients", code in (403, 404), str(code))

    print("ALL CHECKS PASSED" if not failures else f"{failures} CHECK(S) FAILED")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
