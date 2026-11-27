class SecurityHeadersMiddleware:
    """
    Headers Django does not send by default. A header already set by a view is never overridden
    (for example the sandbox CSP on evidence downloads).
    """
    # The app serves server-rendered pages with no scripts, images or fonts, so the policy is tight.
    # style-src allows inline styles because the templates use them (a known, documented trade-off).
    CSP = ("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
           "frame-ancestors 'none'; base-uri 'none'")
    PERMISSIONS = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        if not request.path.startswith("/admin/"):  # the Django admin (dev only) needs inline scripts
            response.headers.setdefault("Content-Security-Policy", self.CSP)
        response.headers.setdefault("Permissions-Policy", self.PERMISSIONS)
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        response.headers.setdefault("Cache-Control", "no-store")  # pages hold incident data: never cache
        response.headers.setdefault("Cross-Origin-Embedder-Policy", "require-corp")
        return response
