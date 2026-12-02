"""Outbound Secret Shield: mask sensitive tokens and private keys before leaving localhost."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class _Rule:
    kind: str
    pattern: re.Pattern[str]
    group: int = 0
    skip_placeholders: bool = False


_PEM_BEGIN = "-" * 5 + "BEGIN "
_PEM_END = "-" * 5 + "END "
_PEM_TAIL = "PRIVATE KEY" + "-" * 5

_SKIP_PLACEHOLDERS = (
    "your_",
    "your-",
    "example",
    "placeholder",
    "changeme",
    "replace_me",
    "redacted",
    "<",
    "${",
    "xxxx",
    "****",
)


def _compile_rules() -> tuple[_Rule, ...]:
    pem_rx = re.compile(
        re.escape(_PEM_BEGIN)
        + r"(?:[A-Z0-9 ]+ )?"
        + re.escape(_PEM_TAIL)
        + r"[\s\S]*?"
        + re.escape(_PEM_END)
        + r"(?:[A-Z0-9 ]+ )?"
        + re.escape(_PEM_TAIL)
    )
    return (
        _Rule("PEM_KEY", pem_rx),
        _Rule(
            "API_KEY",
            re.compile(r"\bsk-(?:proj-|ant-[A-Za-z0-9_-]+-)?[A-Za-z0-9_-]{20,}\b"),
        ),
        _Rule(
            "GITHUB_TOKEN",
            re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        ),
        _Rule("GOOGLE_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
        _Rule("AWS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
        _Rule("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{15,}\b")),
        _Rule("STRIPE_KEY", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b")),
        _Rule(
            "JWT",
            re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        ),
        _Rule(
            "AUTH_HEADER",
            re.compile(r"(?i)\b(?:Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{20,})"),
            group=1,
            skip_placeholders=True,
        ),
        _Rule(
            "SECRET_KV",
            re.compile(
                r"(?im)\b(?:api[_-]?key|api[_-]?secret|access[_-]?token|refresh[_-]?token|"
                r"client[_-]?secret|secret[_-]?key|private[_-]?key|password|passwd|auth[_-]?token)"
                r"\s*[:=]\s*[\"']?([^\s\"'#,;]{10,})[\"']?"
            ),
            group=1,
            skip_placeholders=True,
        ),
    )


class SecretRedactor:
    """Scans outbound text and redacts likely credentials before returning to remote AI."""

    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled
        self._rules = _compile_rules()

    def redact(self, text: str) -> tuple[str, int]:
        """Return `(sanitized_text, redaction_count)`."""
        if not self.enabled or not text:
            return text, 0

        count = 0
        out = text
        for rule in self._rules:
            def _replace(match: re.Match[str], r: _Rule = rule) -> str:
                nonlocal count
                val = match.group(r.group)
                lower = val.lower()
                if "[redacted" in lower:
                    return match.group(0)
                if r.skip_placeholders and any(p in lower for p in _SKIP_PLACEHOLDERS):
                    return match.group(0)
                count += 1
                marker = f"[REDACTED:{r.kind}]"
                if r.group == 0:
                    return marker
                start, end = match.span(r.group)
                base = match.start(0)
                full = match.group(0)
                return full[: start - base] + marker + full[end - base :]

            out = rule.pattern.sub(_replace, out)

        return out, count
