from django.http import HttpResponse
from django.views.decorators.http import require_safe


@require_safe
def healthz(request):
    """Liveness probe for the container runtime. Reveals nothing and touches no data. Not routed by the edge proxy."""
    return HttpResponse("ok", content_type="text/plain")
