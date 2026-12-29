"""Bound temporary GET failures to one budget per saved report."""
import logging
import time
from contextlib import contextmanager
from contextvars import ContextVar
from email.utils import parsedate_to_datetime

import requests

logger = logging.getLogger(__name__)
_TRANSIENT = {408, 429, 500, 502, 503, 504, 520, 521, 522, 523, 524}
_budget = ContextVar("catalog_retry_budget", default=None)


class CatalogUnavailable(RuntimeError):
    """The replay must fail before publication, even for a source error."""


class _Budget:
    def __init__(self):
        self.delays = iter((3, 7, 15, 25))
        self.deadline = None
        self.failed = False


@contextmanager
def replay_catalog_retries():
    budget = _Budget()
    token = _budget.set(budget)
    try:
        yield
        # Observable conversion can turn exceptions into per-item diagnostics.
        if budget.failed:
            raise CatalogUnavailable("Replay catalog unavailable")
    finally:
        _budget.reset(token)


def _retry_after(value):
    if not value:
        return 0
    if value.isdigit():
        return int(value) if len(value) < 10 else 61
    try:
        return max(0, parsedate_to_datetime(value).timestamp() - time.time())
    except (TypeError, ValueError, OverflowError):
        return 0


def catalog_get(session, catalog, url, **kwargs):
    budget = _budget.get()
    if budget is None:
        return session.get(url, **kwargs)
    if budget.failed:
        raise CatalogUnavailable("Replay catalog unavailable")
    started = time.monotonic()
    while True:
        minimum = 0
        try:
            response = session.get(url, **kwargs)
        except requests.exceptions.SSLError:
            raise
        except (requests.ConnectionError, requests.Timeout) as exc:
            reason = type(exc).__name__
        else:
            if response.status_code not in _TRANSIENT:
                return response
            reason = response.status_code
            minimum = _retry_after(response.headers.get("Retry-After"))
        if budget.deadline is None:
            budget.deadline = started + 60
        delay = next(budget.delays, None)
        if delay is None or time.monotonic() + max(delay, minimum) >= budget.deadline:
            budget.failed = True
            logger.warning("Replay catalog exhausted catalog=%s reason=%s", catalog, reason)
            raise CatalogUnavailable("Replay catalog unavailable")
        delay = max(delay, minimum)
        logger.warning("Replay catalog retry catalog=%s reason=%s delay=%s", catalog, reason, delay)
        time.sleep(delay)
