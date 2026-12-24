from django.apps import apps
from django.db import close_old_connections
from hatchet_sdk import Context
from pydantic import BaseModel

from foundation.jobs.hatchet import get_hatchet

hatchet = get_hatchet()


class FlushInput(BaseModel):
    """Nothing: the cron starts it."""


@hatchet.task(name="flush-expired-tokens", input_validator=FlushInput, on_crons=["17 3 * * *"])
def flush_expired_tokens(input: FlushInput, ctx: Context) -> dict:
    """Daily: deletes the blacklist's rows for refresh tokens that have expired."""
    from .services import flush_expired

    close_old_connections()
    try:
        flush_expired()
        return {"outcome": "flushed"}
    finally:
        close_old_connections()


# Without the blacklist there's nothing to flush.
TASKS = (
    [flush_expired_tokens] if apps.is_installed("rest_framework_simplejwt.token_blacklist") else []
)
