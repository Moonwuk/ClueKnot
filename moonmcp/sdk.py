"""The single compatibility boundary for the supported MCP SDK lines.

Application modules use these functions rather than SDK private managers or
function metadata. Filtering uses the SDK's public remove_tool API. Native
validation and conversion take precedence over local record contracts.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Iterator, Mapping, Set
from contextlib import contextmanager
from dataclasses import asdict
from functools import wraps
from inspect import signature
from pathlib import Path
from threading import RLock
from types import MappingProxyType
from typing import Any

from mcp.types import CallToolResult, TextContent, Tool, ToolAnnotations

from .redaction import sensitive_field
from .registry import policy
from .report import contracts
from .result_status import RESULT_META, outcome

SDK2 = "is_error" in CallToolResult.model_fields
if SDK2:
    from mcp.server.mcpserver import MCPServer as FastMCP
    from mcp.server.mcpserver.context import Context as SDKContext
    from mcp.server.mcpserver.exceptions import ToolError as ToolError
else:
    from mcp.server.fastmcp import FastMCP
    from mcp.server.fastmcp.exceptions import ToolError as ToolError


def _local(tool: Any) -> bool:
    fn = getattr(tool, "fn", None)
    return getattr(fn, "__module__", "").startswith("moonmcp.") and getattr(fn, "__name__", "") == tool.name


def _manager(server: Any) -> Any:
    manager = getattr(server, "_tool_manager", None)
    if manager is None:
        raise RuntimeError("Unsupported MCP SDK: missing tool manager")
    return manager


def _metadata(tool: Any) -> Any:
    metadata = getattr(tool, "fn_metadata", None)
    if metadata is None:
        raise RuntimeError("Unsupported MCP SDK: missing tool function metadata")
    return metadata


def list_registered(server: Any) -> list[Any]:
    """Logical profile-filtered tools; includes compact tools with hidden schemas."""
    return list(_manager(server).list_tools())


def registered_tools(server: Any) -> dict[str, Any]:
    return {tool.name: tool for tool in list_registered(server)}


def get_registered(server: Any, name: str) -> Any:
    return _manager(server).get_tool(name)


def retain_tools(server: Any, allowed: set[str]) -> None:
    for name in set(registered_tools(server)) - allowed:
        server.remove_tool(name)


class ArgumentError(ValueError):
    """Arguments not accepted by the registered tool's public schema."""


def validate_argument_names(tool: Any, arguments: dict[str, Any]) -> None:
    fields = tool.parameters.get("properties", {})
    unknown = set(arguments) - set(fields)
    if not unknown:
        return
    # Suggest a common typo only when the entire message can be generated from
    # a short public schema key. Never interpolate arbitrary client keys or values.
    if len(unknown) == 1:
        for field in fields:
            if sensitive_field(field) or not re.fullmatch(r"[a-z][a-z_]{1,23}", field):
                continue
            for i in range(len(field) - 1):
                typo = field[:i] + field[i + 1] + field[i] + field[i + 2:]
                if typo in unknown and not sensitive_field(typo):
                    raise ArgumentError(f"Unknown argument '{typo}'. Did you mean '{field}'?")
    raise ArgumentError("Unknown argument. Check the tool schema.")


def rejection_detail(exc: ToolError) -> str:
    """Only our schema-derived diagnostics are intended for the client."""
    return str(exc.__cause__) if isinstance(exc.__cause__, ArgumentError) else "Tool call rejected."


async def call_registered(server: Any, name: str, arguments: dict[str, Any], *,
                          context: Any = None) -> Any:
    """Validate and invoke an already-gated callable, preserving Python results."""
    tool = get_registered(server, name)
    if tool is not None:
        try:
            validate_argument_names(tool, arguments)
        except ArgumentError as exc:
            raise ToolError(str(exc)) from exc
    if SDK2 and context is None:
        context = SDKContext(mcp_server=server)
    result = await _manager(server).call_tool(name, arguments, context=context, convert_result=False)
    return checked_result(tool, result)


def validate_arguments(tool: Any, arguments: dict[str, Any]) -> tuple[dict, dict]:
    metadata = _metadata(tool)
    validate_argument_names(tool, arguments)
    parsed = metadata.arg_model.model_validate(arguments, strict=True)
    return parsed.model_dump_one_level(), parsed.model_dump(mode="json")


def output_schema(tool: Any) -> dict[str, Any] | None:
    native = _metadata(tool).output_schema
    if native is None and _local(tool):
        return contracts.schema(tool.name)
    return native


def convert_result(tool: Any, result: Any) -> Any:
    return _metadata(tool).convert_result(result)


def checked_result(tool: Any, result: Any) -> Any:
    """Validate declared output once at each invocation boundary, before caching."""
    if (tool is None or isinstance(result, CallToolResult) or not outcome(result).ok
            or output_schema(tool) is None):
        return result
    try:
        if _metadata(tool).output_schema is None:
            model = contracts.adapter(tool.name)
            assert model is not None
            model.validate_python(result, strict=True)
        else:
            convert_result(tool, result)
    except ValueError:
        return {"error": "output_validation_error", "detail": "Record does not match the output schema."}
    return result


def requires_context(tool: Any) -> bool:
    return getattr(tool, "context_kwarg", None) is not None


def set_server_version(server: Any, version: str) -> None:
    lowlevel = server._lowlevel_server if SDK2 else server._mcp_server
    lowlevel.version = version


class MoonMCPFastMCP(FastMCP):
    """Adapt at the protocol boundary so nested Python calls remain compatible."""

    usage_directory: Path | None = None
    _journal_usage: Mapping[str, Path] = MappingProxyType({})
    compact_requested: bool = False
    advertised_tools: Set[str] | None = None

    # The SDK normally accepts duplicate registrations with a warning. Stop
    # before a second provider can silently inherit another handler's name.
    _static_uris: tuple[str, ...] = ()
    _prompt_names: frozenset[str] = frozenset()

    __signature__ = signature(FastMCP)

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._catalog_lock = RLock()
        self._registration_closed = False
        super().__init__(*args, **kwargs)

    @contextmanager
    def _registration(self) -> Iterator[None]:
        # A resource decorator may itself call add_resource on the same thread.
        with self._catalog_lock:
            if self._registration_closed:
                raise RuntimeError("catalog registration is closed")
            yield

    def close_registration(self) -> None:
        """Stop all additions before validating or narrowing the catalog."""
        with self._registration():
            self._registration_closed = True

    def bind_journal_usage(self, names: tuple[str, ...], directory: Path) -> None:
        """Keep unrelated tools on the host application's accounting path."""
        self._journal_usage = dict.fromkeys(names, directory)

    @property
    def static_resource_uris(self) -> tuple[str, ...]:
        """Static registration order, without running resource readers."""
        return self._static_uris

    def add_tool(self, fn: Any, name: str | None = None, *args: Any, **kwargs: Any) -> None:
        with self._registration():
            key = name or getattr(fn, "__name__", None)
            if key and get_registered(self, key) is not None:
                raise ValueError(f"duplicate tool name: {key}")
            super().add_tool(fn, name, *args, **kwargs)

    def add_prompt(self, prompt: Any) -> None:
        with self._registration():
            if prompt.name in self._prompt_names:
                raise ValueError(f"duplicate prompt name: {prompt.name}")
            super().add_prompt(prompt)
            self._prompt_names = self._prompt_names.union((prompt.name,))

    @wraps(FastMCP.resource)
    def resource(self, *args: Any, **kwargs: Any) -> Any:
        # The SDK stores URI templates directly, without calling add_resource.
        # Check at decoration time even if the decorator was obtained earlier.
        decorate = super().resource(*args, **kwargs)

        @wraps(decorate)
        def register(fn: Callable) -> Any:
            with self._registration():
                return decorate(fn)

        return register

    def add_resource(self, resource: Any) -> None:
        with self._registration():
            uri = str(resource.uri)
            if uri in self._static_uris:
                raise ValueError(f"duplicate resource URI: {uri}")
            super().add_resource(resource)
            self._static_uris += (uri,)

    async def list_tools(self) -> list[Tool]:
        tools = await super().list_tools()
        advertised = []
        for tool in tools:
            if self.advertised_tools is not None and tool.name not in self.advertised_tools:
                continue
            registered = get_registered(self, tool.name)
            if _local(registered):
                updates: dict[str, Any] = {"output_schema" if SDK2 else "outputSchema": output_schema(registered)}
                rule = policy(tool.name)
                if (tool.annotations is None and rule.read_hint
                        and rule.read_only and rule.accounting == "local"):
                    updates["annotations"] = ToolAnnotations(
                        readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
                tool = tool.model_copy(update=updates)
            advertised.append(tool)
        return advertised

    async def call_tool(self, name: str, arguments: dict[str, Any], context: Any = None) -> Any:
        from pydantic import ValidationError

        from . import usage

        started = time.monotonic()
        tool = get_registered(self, name)
        if self.advertised_tools is not None and name not in self.advertised_tools:
            result = {"error": "tool_not_advertised",
                      "detail": "Tool is not advertised."}
        elif tool is None:
            result = {"error": "unknown_tool", "detail": "Unknown tool."}
        else:
            try:
                result = await call_registered(self, name, arguments, context=context if SDK2 else self.get_context())
            except ToolError as exc:
                result = {"error": "invalid_input" if isinstance(exc.__cause__, (ValidationError, ArgumentError))
                          else "internal_error", "detail": rejection_detail(exc)}

        status = outcome(result)
        if isinstance(result, CallToolResult):
            protocol = result.model_copy(deep=True)
        elif isinstance(result, dict):
            protocol = CallToolResult(
                content=[TextContent(type="text", text=json.dumps(result, ensure_ascii=False))],
                structuredContent=result,
            )
        else:
            assert tool is not None
            try:
                converted = convert_result(tool, result)
                if isinstance(converted, CallToolResult):
                    protocol = converted.model_copy(deep=True)
                elif isinstance(converted, tuple):
                    protocol = CallToolResult(content=converted[0], structuredContent=converted[1])
                else:
                    protocol = CallToolResult(content=converted)
            except (ValidationError, ValueError):
                payload = {"error": "output_validation_error", "detail": "Invalid output schema."}
                status = outcome(payload)
                protocol = CallToolResult(
                    content=[TextContent(type="text", text=json.dumps(payload))],
                    structuredContent=payload,
                )
        metadata = dict(protocol.meta or {})
        metadata[RESULT_META] = status.metadata()
        # Retain the original error-only key for clients already consuming it.
        if status.error:
            metadata["moonmcp.outcome"] = asdict(status.error)
        protocol.meta = metadata
        protocol = protocol.model_copy(update={"is_error" if SDK2 else "isError": not status.ok})
        directory = self._journal_usage.get(name, self.usage_directory)
        usage.record(name, status.ok, started, directory=directory)
        return protocol
