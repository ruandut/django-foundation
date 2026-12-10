class PermissionsPolicyMiddleware:
    """Turns off browser features the app never uses, so injected content can't ask for them."""

    OFF = (
        "accelerometer",
        "autoplay",
        "camera",
        "display-capture",
        "geolocation",
        "gyroscope",
        "magnetometer",
        "microphone",
        "midi",
        "payment",
        "usb",
        "xr-spatial-tracking",
    )
    # Security keys and passkeys (foundation.mfa): adding one calls navigator.credentials.create()
    # and signing in with one calls .get(). Allowed for the site's own pages, not for frames
    # from elsewhere.
    SELF = ("publickey-credentials-create", "publickey-credentials-get")
    POLICY = ", ".join([*(f"{f}=()" for f in OFF), *(f"{f}=(self)" for f in SELF)])

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response.setdefault("Permissions-Policy", self.POLICY)
        return response
