"""Model endpoint clients for the Keep assistant (REV-79, assistant 4 and 11).

One call: the system prompt, the conversation so far and the tool specifications go
in; the model's reply text and tool calls come out. ``OpenAIClient`` speaks chat
completions with tools through the OpenAI SDK (also any OpenAI-compatible endpoint);
``AnthropicClient`` speaks messages with tools through the Anthropic SDK. Each owns
one HTTP client: verification by the configured CA file alone (or the system trust
store), no redirects, no proxy or credentials from the environment, SDK retries off.

The endpoint address and key are secrets. Nothing here logs; failures surface as
``ModelUnavailable`` without the SDK's message, and the SDK and HTTP client loggers
are held at WARNING so request addresses are never written.

The conversation uses one neutral shape, converted per provider:

- ``{"role": "user", "text": str}``
- ``{"role": "assistant", "text": str, "tool_calls": [ToolCall, ...]}``
- ``{"role": "tool", "id": str, "name": str, "content": str}`` (a tool result)

A tool specification is ``{"name", "description", "parameters"}`` (JSON schema).
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import logging
import ssl
from typing import Protocol

# Each model call is bounded to 60 s (assistant 4); connecting gets 5 s of it.
MODEL_CALL_SECONDS = 60
CONNECT_SECONDS = 5
MAX_OUTPUT_TOKENS = 4096
# Loggers that could write request addresses or bodies.
QUIET_LOGGERS = ("httpx", "httpcore", "httpx2", "httpcore2", "openai", "anthropic")


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments: dict


@dataclass(frozen=True)
class Reply:
    text: str
    tool_calls: tuple[ToolCall, ...] = ()


class ModelUnavailable(Exception):
    """The endpoint refused, timed out or answered malformed (assistant 10).

    It carries only a fixed reason, never the SDK's message, which can hold the
    endpoint address or text from the conversation.
    """


class ModelClient(Protocol):
    provider: str

    async def complete(
        self, system: str, messages: list[dict], tools: list[dict], *, timeout: float
    ) -> Reply: ...

    async def close(self) -> None: ...


def quiet_client_logs():
    """SDK and HTTP client loggers stay at WARNING whatever OPENAI_LOG or the root says."""
    for name in QUIET_LOGGERS:
        logger = logging.getLogger(name)
        if logger.level < logging.WARNING:  # NOTSET would follow the root level
            logger.setLevel(logging.WARNING)


def verification(ca_file):
    """TLS verification: the system trust store, or only the configured CA file."""
    return ssl.create_default_context(cafile=str(ca_file)) if ca_file else True


def http_client(endpoint, transport=None):
    import httpx2

    return httpx2.AsyncClient(
        transport=transport,
        timeout=httpx2.Timeout(MODEL_CALL_SECONDS, connect=CONNECT_SECONDS),
        follow_redirects=False,
        trust_env=False,
        verify=verification(endpoint.ca_file),
        # Two for each turn the process runs at once: the answer and, beside a chat's
        # first one, its name.
        limits=httpx2.Limits(max_connections=16, max_keepalive_connections=8),
        headers={"User-Agent": "keep-api"},
    )


def _arguments(raw):
    """Tool arguments are a JSON object; anything else is a malformed answer."""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            value = json.loads(raw) if raw.strip() else {}
        except ValueError:
            raise ModelUnavailable("malformed_tool_arguments") from None
        if isinstance(value, dict):
            return value
    raise ModelUnavailable("malformed_tool_arguments")


def _checked(text, calls):
    # An empty reply is returned as it is: a model can write its answer next to a
    # tool call and end the turn with nothing more to say. The turn decides whether
    # it wrote any text at all (keep.assistant.turn).
    if not isinstance(text, str):
        raise ModelUnavailable("malformed_reply")
    for call in calls:
        if not isinstance(call.id, str) or not call.id or not isinstance(call.name, str):
            raise ModelUnavailable("malformed_tool_call")
    return Reply(text, tuple(calls))


class _Client:
    provider = ""

    def __init__(self, endpoint, *, transport=None):
        quiet_client_logs()
        self.model = endpoint.model
        self.http = http_client(endpoint, transport)
        # A keyless endpoint inside the closed network still gets an explicit
        # credential, so neither SDK reads one from the environment or files.
        self.key = endpoint.api_key or "unused"
        self.sdk = self._sdk(endpoint)
        quiet_client_logs()

    async def close(self):
        await self.http.aclose()

    async def complete(self, system, messages, tools, *, timeout):
        try:
            return await self._complete(system, messages, tools, timeout)
        except ModelUnavailable:
            raise
        except Exception as error:  # SDK, HTTP and validation errors alike
            raise ModelUnavailable(type(error).__name__) from None


class OpenAIClient(_Client):
    """Chat completions with tools (OpenAI SDK; any OpenAI-compatible endpoint)."""

    provider = "openai"

    def _sdk(self, endpoint):
        import openai

        return openai.AsyncOpenAI(
            api_key=self.key,
            base_url=endpoint.url,
            max_retries=0,
            timeout=MODEL_CALL_SECONDS,
            http_client=self.http,
        )

    @staticmethod
    def wire_messages(system, messages):
        result = [{"role": "system", "content": system}]
        for message in messages:
            if message["role"] == "user":
                result.append({"role": "user", "content": message["text"]})
            elif message["role"] == "assistant":
                entry = {"role": "assistant", "content": message.get("text") or None}
                if message.get("tool_calls"):
                    entry["tool_calls"] = [
                        {
                            "id": call.id,
                            "type": "function",
                            "function": {
                                "name": call.name,
                                "arguments": json.dumps(call.arguments, separators=(",", ":")),
                            },
                        }
                        for call in message["tool_calls"]
                    ]
                result.append(entry)
            else:
                result.append(
                    {"role": "tool", "tool_call_id": message["id"], "content": message["content"]}
                )
        return result

    async def _complete(self, system, messages, tools, timeout):
        options = {}
        if tools:
            options["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": tool["name"],
                        "description": tool["description"],
                        "parameters": tool["parameters"],
                    },
                }
                for tool in tools
            ]
        answer = await self.sdk.chat.completions.create(
            model=self.model,
            messages=self.wire_messages(system, messages),
            max_tokens=MAX_OUTPUT_TOKENS,
            timeout=timeout,
            **options,
        )
        if not answer.choices:
            raise ModelUnavailable("no_choice")
        message = answer.choices[0].message
        calls = [
            ToolCall(call.id, call.function.name, _arguments(call.function.arguments))
            for call in (message.tool_calls or [])
            if getattr(call, "function", None) is not None
        ]
        return _checked(message.content or "", calls)


class AnthropicClient(_Client):
    """Messages with tools (Anthropic SDK)."""

    provider = "anthropic"

    def _sdk(self, endpoint):
        import anthropic

        return anthropic.AsyncAnthropic(
            api_key=self.key,
            base_url=endpoint.url,
            max_retries=0,
            timeout=MODEL_CALL_SECONDS,
            http_client=self.http,
        )

    @staticmethod
    def wire_messages(messages):
        """Anthropic alternates user and assistant turns; tool results are user content."""
        result = []

        def add(role, blocks):
            if result and result[-1]["role"] == role:
                result[-1]["content"].extend(blocks)
            else:
                result.append({"role": role, "content": list(blocks)})

        for message in messages:
            if message["role"] == "user":
                add("user", [{"type": "text", "text": message["text"]}])
            elif message["role"] == "assistant":
                blocks = [{"type": "text", "text": message["text"]}] if message.get("text") else []
                blocks += [
                    {"type": "tool_use", "id": call.id, "name": call.name, "input": call.arguments}
                    for call in message.get("tool_calls") or ()
                ]
                if blocks:
                    add("assistant", blocks)
            else:
                add(
                    "user",
                    [
                        {
                            "type": "tool_result",
                            "tool_use_id": message["id"],
                            "content": message["content"],
                        }
                    ],
                )
        return result

    async def _complete(self, system, messages, tools, timeout):
        options = {}
        if tools:
            options["tools"] = [
                {
                    "name": tool["name"],
                    "description": tool["description"],
                    "input_schema": tool["parameters"],
                }
                for tool in tools
            ]
        answer = await self.sdk.messages.create(
            model=self.model,
            system=system,
            messages=self.wire_messages(messages),
            max_tokens=MAX_OUTPUT_TOKENS,
            timeout=timeout,
            **options,
        )
        # The SDK doesn't check the body: without a content list it isn't a message, while
        # an empty list is a model with nothing more to say.
        if not isinstance(answer.content, list):
            raise ModelUnavailable("malformed_reply")
        texts, calls = [], []
        for block in answer.content:
            if block.type == "text":
                texts.append(block.text)
            elif block.type == "tool_use":
                calls.append(ToolCall(block.id, block.name, _arguments(block.input)))
        return _checked("\n\n".join(texts), calls)


CLIENTS = {"openai": OpenAIClient, "anthropic": AnthropicClient}


def build_client(endpoint, *, transport=None):
    """The client for a usable ``keep.config.AssistantEndpoint``."""
    return CLIENTS[endpoint.provider](endpoint, transport=transport)
