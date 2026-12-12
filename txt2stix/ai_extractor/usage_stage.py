"""Track the extraction stage without loading provider libraries."""

from contextlib import contextmanager
from contextvars import ContextVar

current_usage_stage = ContextVar("provider_usage_stage", default=None)


@contextmanager
def provider_usage_stage(stage):
    """Attribute synchronous model calls to the stage that requested them."""
    token = current_usage_stage.set(stage)
    try:
        yield
    finally:
        current_usage_stage.reset(token)
