"""Versioned execution outcomes shared by MCP, CLI and managed dispatch.

Payloads remain compatible. MCP exposes this contract in ``_meta[RESULT_META]``;
Python callers can use ``outcome(value)`` or ``envelope(value)`` explicitly.
Detector verdicts and errors nested in observations are never execution status.
"""

from __future__ import annotations

import functools
from collections.abc import Awaitable, Callable
from typing import Any

from mcp.types import CallToolResult

from .redaction import redact
from .result_status import RESULT_META as RESULT_META
from .result_status import Failure as Failure
from .result_status import Outcome as Outcome
from .result_status import OutcomeState as OutcomeState
from .result_status import TextFailure as TextFailure
from .result_status import outcome as outcome
from .scope import ScopeError
from .sdk import MoonMCPFastMCP as MoonMCPFastMCP


def failure(result: object) -> Failure | None:
    """Compatibility projection used by CLI, benchmarks and orchestration."""
    return outcome(result).error


def envelope(result: object) -> dict[str, Any]:
    """Opt-in JSON envelope; legacy data remains intact under `data`."""
    data = result.model_dump(mode="json", by_alias=True) if isinstance(result, CallToolResult) else result
    return {**outcome(result).metadata(), "data": data}


class ToolBlocked(Exception):
    """Raised when a tool is disabled by configuration (not a scope problem)."""


def safe_tool(func: Callable[..., Awaitable[Any]]) -> Callable[..., Awaitable[Any]]:
    """Wrap a tool so scope/validation failures return structured errors."""

    @functools.wraps(func)
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return await func(*args, **kwargs)
        except ScopeError as exc:
            return {"error": "out_of_scope", "detail": redact(str(exc)),
                    "hint": "Add the target to scope with scope_add, or check scope_list."}
        except ToolBlocked as exc:
            return {"error": "disabled", "detail": redact(str(exc))}
        except TimeoutError as exc:
            return {"error": "timeout", "detail": redact(str(exc)), "retryable": False}
        except ValueError as exc:
            return {"error": getattr(exc, "code", "invalid_input"), "detail": redact(str(exc))}
        except Exception:
            # Unknown exceptions can contain private data outside the redaction vocabulary.
            return {"error": "internal_error", "detail": "Tool call failed."}
    return wrapper
