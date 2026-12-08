"""Per-process assistant state: the model client, admission and telemetry (REV-79).

Built once in the application lifespan from ``KEEP_ASSISTANT_*``. Without usable
settings the assistant is off (``app.state.assistant`` is None) and start-up logs
one warning naming the setting, never its value; start-up never fails here.

Admission (assistant 4): one running turn per user (409 ``assistant_turn_running``)
and at most 8 turns at once per process, waiting at most 3 seconds for a slot (429
``assistant_busy``, Retry-After 10).
"""

from __future__ import annotations

import asyncio
import logging

from keep.observability.metrics import LONG, counter, histogram
from keep.shared.errors import AppError

log = logging.getLogger("keep.assistant")

SLOTS = 8
SLOT_WAIT_SECONDS = 3

# Closed labels only (observability 7): outcomes, the provider and the tool set.
TURNS = counter("keep_assistant_turns_total", "Assistant turns, by outcome.", ("outcome",))
MODEL_SECONDS = histogram(
    "keep_assistant_model_seconds",
    "Time one model call took, by provider.",
    ("provider",),
    buckets=LONG,
)
TOOL_CALLS = counter(
    "keep_assistant_tool_calls_total",
    "Tool calls the model made, by tool; names outside the tool set count as refused.",
    ("tool",),
)
ITEMS = counter("keep_assistant_items_total", "Approved proposal items, by outcome.", ("outcome",))


def busy():
    return AppError("assistant_busy", "The assistant is busy. Try again shortly.", 429)


def running():
    return AppError(
        "assistant_turn_running", "The assistant is still answering your last message.", 409
    )


class Admission:
    """One admitted turn; ``release`` is idempotent."""

    def __init__(self, assistant, key):
        self.assistant, self.key, self.released = assistant, key, False

    def release(self):
        if not self.released:
            self.released = True
            self.assistant.running.discard(self.key)
            self.assistant.slots.release()


class Assistant:
    def __init__(self, client, *, slots=SLOTS, slot_wait=SLOT_WAIT_SECONDS):
        self.client = client
        self.provider = client.provider
        self.slots = asyncio.Semaphore(slots)
        self.slot_wait = slot_wait
        self.running = set()

    def is_running(self, principal_id):
        return str(principal_id) in self.running

    async def admit(self, principal_id):
        key = str(principal_id)
        if key in self.running:
            raise running()
        try:
            async with asyncio.timeout(self.slot_wait):
                await self.slots.acquire()
        except TimeoutError:
            raise busy() from None
        if key in self.running:
            self.slots.release()
            raise running()
        self.running.add(key)
        return Admission(self, key)

    async def close(self):
        await self.client.close()


def configure(settings, *, transport=None):
    """The assistant, or None when it is off. Never raises."""
    from keep.config import assistant_endpoint, assistant_settings_problem
    from keep.assistant.providers import build_client, quiet_client_logs

    quiet_client_logs()
    problem = assistant_settings_problem(settings)
    if problem:
        log.warning(problem)
        return None
    endpoint = assistant_endpoint(settings)
    if endpoint is None:
        return None
    try:
        client = build_client(endpoint, transport=transport)
    except Exception:
        log.warning("The assistant's model client could not be created; the assistant is off")
        return None
    return Assistant(client)
