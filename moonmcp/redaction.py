"""Common privacy projection for exported text and diagnostics. Never modify originals."""

import re

_MASK = "[redacted]"

# Drop the entire remainder of a credential line. Quoting, cookies, embedded
# spaces and separators make guessing the end of one value unsafe.
_FIELD = (
    r"""\b(?:authorization|(?:set-)?cookie|(?:x[-_])?api[-_]?key|password|passwd|pwd|"""
    r"""(?:access[-_]?|refresh[-_]?|id[-_]?)?token|(?:client[-_]?)?secret|session(?:id)?|"""
    r"""private[-_]?key|signature)"""
)
_CREDENTIAL = re.compile(_FIELD + r"""["']?[ \t]*[:=][^\r\n]*""", re.I)
_STANDALONE = re.compile(
    r"\b(?:sk-[a-zA-Z0-9_-]{16,}|gh[pousr]_[a-zA-Z0-9_]{20,}|github_pat_[a-zA-Z0-9_]{20,})"
)


def sensitive_field(key: object) -> bool:
    return isinstance(key, str) and bool(re.fullmatch(_FIELD, key.strip(), re.I))


_BEARER = re.compile(r"\bBearer[ \t]+\S+", re.I)
_USERINFO = re.compile(r"(://)[^/\s?#]*@")
_EMAIL = re.compile(r"(?<![\w.+%-])[\w.+%-]+@[\w-]+(?:\.[\w-]+)+")
_KEY = re.compile(r"-----BEGIN (?:[A-Z0-9 -]{1,48} )?PRIVATE KEY-----")


def redact(text: str) -> str:
    """Best effort for common pasted data. Use counts for a text-free export."""
    private = _KEY.search(text)
    if private:
        # A pasted private key may have no closing delimiter.
        text = text[:private.start()] + _MASK
    text = _STANDALONE.sub(_MASK, text)
    text = _USERINFO.sub(r"\1", text)
    text = _EMAIL.sub(_MASK, text)
    text = _BEARER.sub("Bearer " + _MASK, text)
    return _CREDENTIAL.sub(_MASK, text)
