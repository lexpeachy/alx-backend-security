from celery import shared_task
from django.utils.timezone import now, timedelta
from .models import RequestLog, SuspiciousIP

SENSITIVE_PATHS = ["/admin", "/login"]


@shared_task
def detect_suspicious_ips():
    one_hour_ago = now() - timedelta(hours=1)

    # 1. Detect IPs exceeding 100 requests/hour
    heavy_users = (
        RequestLog.objects.filter(timestamp__gte=one_hour_ago)
        .values("ip_address")
        .annotate(request_count=models.Count("id"))
        .filter(request_count__gt=100)
    )

    for entry in heavy_users:
        ip = entry["ip_address"]
        reason = f"Exceeded 100 requests in the last hour ({entry['request_count']} requests)"
        SuspiciousIP.objects.get_or_create(ip_address=ip, reason=reason)

    # 2. Detect IPs accessing sensitive paths
    sensitive_logs = RequestLog.objects.filter(
        timestamp__gte=one_hour_ago, path__in=SENSITIVE_PATHS
    ).values_list("ip_address", "path")

    for ip, path in sensitive_logs:
        reason = f"Accessed sensitive path: {path}"
        SuspiciousIP.objects.get_or_create(ip_address=ip, reason=reason)
