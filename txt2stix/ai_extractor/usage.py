"""Report provider-returned token counts without logging model content."""

import json
import logging
import os
from collections import deque
from contextlib import contextmanager
from contextvars import ContextVar
from threading import Lock

from llama_index.core.callbacks import CallbackManager, CBEventType, EventPayload
from llama_index.core.callbacks.base_handler import BaseCallbackHandler

logger = logging.getLogger(__name__)
_usage_sink = ContextVar("provider_usage_sink", default=None)
_usage_stage = ContextVar("provider_usage_stage", default=None)


@contextmanager
def provider_usage_stage(stage):
    """Attribute synchronous model calls to the stage that requested them."""
    token = _usage_stage.set(stage)
    try:
        yield
    finally:
        _usage_stage.reset(token)


@contextmanager
def collect_provider_usage(sink):
    """Send usage from extractors created in this scope to the caller's sink."""
    token = _usage_sink.set(sink)
    try:
        yield
    finally:
        _usage_sink.reset(token)


def _field(value, name):
    return value.get(name) if isinstance(value, dict) else getattr(value, name, None)


class _ProviderUsageHandler(BaseCallbackHandler):
    def __init__(self, provider, model, sink, log_usage):
        super().__init__(event_starts_to_ignore=[], event_ends_to_ignore=[])
        self.provider = provider
        self.model = model
        self._sink = sink
        self._log_usage = log_usage
        self._recent_responses = deque(maxlen=256)
        self._lock = Lock()

    def on_event_start(self, event_type, payload=None, event_id="", parent_id="", **kwargs):
        return event_id

    def on_event_end(self, event_type, payload=None, event_id="", **kwargs):
        if event_type != CBEventType.LLM or not payload:
            return
        response = payload.get(EventPayload.RESPONSE) or payload.get(EventPayload.COMPLETION)
        raw = _field(response, "raw")
        usage = _field(raw, "usage")
        input_tokens = _field(usage, "prompt_tokens")
        output_tokens = _field(usage, "completion_tokens")
        if any(type(count) is not int or count < 0 for count in (input_tokens, output_tokens)):
            return
        key = _field(raw, "id") or event_id
        if key:
            with self._lock:
                # Chat and completion callbacks can report the same response.
                if key in self._recent_responses:
                    return
                self._recent_responses.append(key)

        record = {
            "provider": self.provider,
            "model": self.model,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
        }
        cached = _field(_field(usage, "prompt_tokens_details"), "cached_tokens")
        if type(cached) is int and 0 <= cached <= input_tokens:
            record["cached_input_tokens"] = cached
        if self._log_usage:
            stage = _usage_stage.get()
            log_record = dict(record, stage=stage) if stage is not None else record
            logger.info("provider_usage %s", json.dumps(log_record, separators=(",", ":")))
        if self._sink is not None:
            self._sink(record)

    def start_trace(self, trace_id=None):
        pass

    def end_trace(self, trace_id=None, trace_map=None):
        pass


def add_usage_logging(llm, provider):
    log_usage = os.environ.get("TXT2STIX_LOG_PROVIDER_USAGE") == "true"
    sink = _usage_sink.get()
    if not log_usage and sink is None:
        return
    handlers = [
        *llm.callback_manager.handlers,
        _ProviderUsageHandler(provider, llm.model, sink, log_usage),
    ]
    llm.callback_manager = CallbackManager(handlers)
