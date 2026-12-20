"""Structural types for the shared, recursive document conversion."""

from __future__ import annotations

import dataclasses
from typing import Any, ClassVar, Protocol, TypeVar, overload

_Key = TypeVar("_Key")


class _Record(Protocol):
    __dataclass_fields__: ClassVar[dict[str, dataclasses.Field[Any]]]


@overload
def to_dict(obj: _Record, *, drop_none: bool = True) -> dict[str, object]: ...


@overload
def to_dict(obj: dict[_Key, Any], *, drop_none: bool = True) -> dict[_Key, object]: ...


@overload
def to_dict(obj: bytes, *, drop_none: bool = True) -> str: ...


@overload
def to_dict(obj: list[Any] | tuple[Any, ...] | set[Any], *, drop_none: bool = True) -> list[object]: ...


@overload
def to_dict(obj: object, *, drop_none: bool = True) -> object: ...


def to_dict(obj: object, *, drop_none: bool = True) -> object:
    """Recursively convert dataclasses/containers into JSON-friendly primitives."""

    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        out = {}
        for f in dataclasses.fields(obj):
            value = to_dict(getattr(obj, f.name), drop_none=drop_none)
            if drop_none and value is None:
                # Drop only None (truly-absent optionals). Empty lists/dicts are
                # kept — "zero open ports" must not be indistinguishable from
                # "field missing".
                continue
            out[f.name] = value
        return out
    if isinstance(obj, dict):
        return {k: to_dict(v, drop_none=drop_none) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [to_dict(v, drop_none=drop_none) for v in obj]
    if isinstance(obj, bytes):
        return obj.decode("utf-8", errors="replace")
    return obj
