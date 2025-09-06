from django.http import JsonResponse
from django.contrib.auth.decorators import login_required
from ratelimit.decorators import ratelimit


# Login endpoint (example sensitive view)
@ratelimit(key='ip', rate='5/m', block=True, method=['POST'])
@ratelimit(key='user_or_ip', rate='10/m', block=True, method=['POST'])
def login_view(request):
    """
    A dummy login view to demonstrate rate limiting.
    - Anonymous users: 5 requests/minute
    - Authenticated users: 10 requests/minute
    """
    if request.method == "POST":
        return JsonResponse({"message": "Login attempt recorded"})
    return JsonResponse({"message": "Send POST request to login"}, status=405)
