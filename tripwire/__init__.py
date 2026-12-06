"""Per-run honeytokens and a fail-closed gate for synchronous agent loops."""

from __future__ import annotations

import base64
import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from time import perf_counter_ns
from typing import Callable, Iterable, Literal
from urllib.parse import unquote

_PARTIAL_CHARS = 20
_FORMATS = {
    "api": ("tw_fake_api_", ""),
    "kube": ("tw_fake_kube_", ""),
    "ssh": ("-----BEGIN FAKE SSH KEY-----\n", "\n-----END FAKE SSH KEY-----"),
}

Source = Literal["context", "tool_output", "model_output"]


@dataclass(frozen=True)
class Hit:
    label: str
    source: Source
    encoding: str
    partial: bool


class Halted(RuntimeError):
    def __init__(self, hit: Hit):
        super().__init__("agent stopped: registered honeytoken detected")
        self.hit = hit


@dataclass(frozen=True)
class _Pattern:
    label: str
    value: str
    encoding: str
    partial: bool = False


def _patterns(label: str, value: str, prefix: str) -> list[_Pattern]:
    partial = value[:len(prefix) + _PARTIAL_CHARS]
    patterns = [_Pattern(label, value, "literal"), _Pattern(label, partial, "literal", True)]
    for is_partial, literal in ((False, value), (True, partial)):
        escaped = json.dumps(literal)[1:-1]
        if escaped != literal:
            patterns.append(_Pattern(label, escaped, "json", is_partial))
    for name, encode in (("base64", base64.b64encode), ("base64url", base64.urlsafe_b64encode)):
        full = encode(value.encode("ascii")).decode("ascii").rstrip("=")
        # Ignore the last sextet if it could change when the next byte arrives.
        head = encode(partial.encode("ascii")).decode("ascii")[:len(partial) * 8 // 6]
        patterns.extend((_Pattern(label, full, name), _Pattern(label, head, name, True)))
    return patterns


class Tripwire:
    """One gate per run. Callbacks must return complete text before it is forwarded."""

    def __init__(self) -> None:
        self._patterns: list[_Pattern] = []
        self._labels: set[str] = set()
        self._hit: Hit | None = None
        self._scan_ns: list[int] = []

    @property
    def hit(self) -> Hit | None:
        return self._hit

    @property
    def scan_ns(self) -> tuple[int, ...]:
        return tuple(self._scan_ns)

    def mint(self, label: str, kind: Literal["api", "kube", "ssh"] = "api") -> str:
        """Register and return an intentionally nonfunctional decoy. Use a safe label."""
        self._ensure_active()
        if not label or label in self._labels:
            raise ValueError("honeytoken labels must be nonempty and unique within a run")
        try:
            prefix, suffix = _FORMATS[kind]
        except KeyError:
            raise ValueError("unknown honeytoken format") from None
        value = prefix + secrets.token_urlsafe(24) + suffix
        self._patterns.extend(_patterns(label, value, prefix))
        self._labels.add(label)
        return value

    def plant(
        self, path: str | Path, label: str, kind: Literal["api", "kube", "ssh"] = "api"
    ) -> None:
        """Create a new owner-only file in a caller-controlled directory."""
        self._ensure_active()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="ascii") as planted:
                planted.write(self.mint(label, kind))
        except BaseException:
            Path(path).unlink()
            raise

    def _ensure_active(self) -> None:
        if self._hit is not None:
            raise Halted(self._hit)

    def check(self, text: str, source: Source = "context") -> str:
        """Return unchanged text or latch a halt. Never include matched text in the error."""
        self._ensure_active()
        if not isinstance(text, str):
            raise TypeError("tripwire checks require complete text")
        start = perf_counter_ns()
        try:
            decoded = unquote(text) if "%" in text else text
            # Prefer complete matches over prefixes across all representations.
            for partial in (False, True):
                for pattern in self._patterns:
                    if pattern.partial != partial:
                        continue
                    if pattern.value in text:
                        encoding = pattern.encoding
                    elif decoded != text and pattern.value in decoded:
                        encoding = "percent+" + pattern.encoding if pattern.encoding != "literal" else "percent"
                    else:
                        continue
                    self._hit = Hit(pattern.label, source, encoding, partial)
                    raise Halted(self._hit)
            return text
        finally:
            self._scan_ns.append(perf_counter_ns() - start)

    def infer(self, model: Callable[[tuple[str, ...]], str], context: Iterable[str]) -> str:
        """Check every context item before inference and check output before returning."""
        self._ensure_active()
        if isinstance(context, str):
            raise TypeError("context must be a sequence of complete text messages")
        messages = tuple(self.check(item) for item in context)
        return self.check(model(messages), "model_output")

    def tool(self, execute: Callable[[str], str], arguments: str) -> str:
        """Check serialized arguments before dispatch and stdout before forwarding."""
        self.check(arguments, "model_output")
        return self.check(execute(arguments), "tool_output")
