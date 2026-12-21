from collections.abc import Mapping

from rest_framework.exceptions import ParseError


def fields(request) -> Mapping:
    """The request's body, or a 400 when it's JSON but not an object, such as `[]`."""
    if not isinstance(request.data, Mapping):
        raise ParseError("Send a JSON object.")
    return request.data
